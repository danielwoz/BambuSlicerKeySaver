// fake_broker2 — fake TLS+MQTT printer broker for the Windows port.
//
// Purpose: drive the plugin's enc_msg / security-command path so it populates
// device_pub_key_map[dev_id] with a printer RSA pubkey we generate, then encrypts
// param->param_enc and runs the slicer sign.
//
// Differences from fake_broker.cpp (the original):
//  * The cert_report is delivered on the plugin's OWN subscribe topic
//    device/<dev>/report (the plugin only subscribes to /report; it never
//    subscribes to /security), in the printer-style security-command shape
//    {"security":{"command":"cert_report","result":"success","reason":"success",
//     "sequence_id":"<n>","printer_cert":"<PEM>","dev_id":"<dev>"}}.
//  * The real 23 KB push_status report (BAMBU_FAKE_REPORT) is pushed on the
//    /report subscribe AND repeated, and its top-level "fun" field (parsed by
//    filter_security_flag to set enc-enable) is preserved. If the report is a
//    stub, we synthesise a report carrying "fun" + sec_link:1.
//  * A stable RSA-2048 keypair is used for the printer cert; the private key is
//    written out (--key-out) so param_enc could be decrypted for verification.
//  * The first device-certificate install is bootstrapped with a predicted
//    cert_report right after the plugin's initial app_cert_list request; later
//    installs receive the reactive cert_report for their app_cert_install
//    publish. The local MQTT connection is driven by a non-blocking TLS
//    read/write loop with an outbound queue, so concurrent plugin publishes
//    and broker replies cannot deadlock on socket writes.
//
// Build: see win/broker/build2.sh

#include <winsock2.h>
#include <ws2tcpip.h>

#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/err.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <deque>
#include <mutex>
#include <chrono>
#include <thread>

// Read dev_id from BambuStudio.conf if not provided via command line.
static std::string read_dev_id_from_config() {
    const char* appdata = std::getenv("APPDATA");
    if (!appdata || !appdata[0]) return "";
    std::string conf_path = std::string(appdata) + "\\BambuStudio\\BambuStudio.conf";
    FILE* f = std::fopen(conf_path.c_str(), "rb");
    if (!f) return "";
    std::string content;
    char buf[8192];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) content.append(buf, n);
    fclose(f);
    const char* key = "\"user_last_selected_machine\":";
    size_t pos = content.find(key);
    if (pos == std::string::npos) return "";
    size_t start = content.find('"', pos + strlen(key));
    if (start == std::string::npos) return "";
    size_t end = content.find('"', start + 1);
    if (end == std::string::npos) return "";
    return content.substr(start + 1, end - start - 1);
}

static std::string g_dev_id = "";
static SSL_CTX*    g_ctx     = nullptr;
static std::string g_cert_pem;       // printer leaf cert (PEM)
static std::string g_ca_pem;         // local device issuing CA (PEM)
static std::string g_key_pem;        // printer private key (PEM)
static std::string g_printer_cert_pem; // cert_report printer cert (Bambu-CA leaf)
static std::mutex  g_app_cert_mu;
static std::string g_app_cert_pem;   // plugin-published app certificate PEM
static int         g_seq     = 5000; // security-command sequence counter

static long long ms_since_start() {
    static const auto t0 = std::chrono::steady_clock::now();
    return (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
}
static bool broker_verbose() {
    const char* v = std::getenv("BAMBU_BROKER_VERBOSE");
    return v && v[0] == '1';
}
static void logln(const char* s) { std::fprintf(stderr, "[fake2 +%lldms] %s\n", ms_since_start(), s); std::fflush(stderr); }

static std::string load_file(const char* env) {
    const char* p = std::getenv(env);
    if (!p || !p[0]) return {};
    FILE* f = std::fopen(p, "rb");
    if (!f) { std::fprintf(stderr, "[fake2] %s open fail: %s\n", env, p); return {}; }
    std::string s; char buf[8192]; size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) s.append(buf, n);
    std::fclose(f);
    std::fprintf(stderr, "[fake2] loaded %s (%zu bytes) from %s\n", env, s.size(), p);
    return s;
}
static std::string g_real_report;

static void info_cb(const SSL* ssl, int where, int ret) {
    (void)ssl;
    if (where & SSL_CB_ALERT)
        std::fprintf(stderr, "[fake2] TLS ALERT %s: %s / %s\n",
                     (where & SSL_CB_READ) ? "recv" : "sent",
                     SSL_alert_type_string_long(ret), SSL_alert_desc_string_long(ret));
}
static int accept_any_client_cert(int, X509_STORE_CTX*) { return 1; }

static bool gen_ctx() {
    g_ctx = SSL_CTX_new(TLS_server_method());
    if (!g_ctx) return false;
    SSL_CTX_set_info_callback(g_ctx, info_cb);
    EVP_PKEY* ca_key = EVP_RSA_gen(2048);
    EVP_PKEY* pkey = EVP_RSA_gen(2048);
    if (!ca_key || !pkey) { EVP_PKEY_free(ca_key); EVP_PKEY_free(pkey); return false; }

    X509* ca = X509_new();
    if (!ca) { EVP_PKEY_free(ca_key); EVP_PKEY_free(pkey); return false; }
    X509_set_version(ca, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(ca), 0x1001);
    X509_gmtime_adj(X509_get_notBefore(ca), 0);
    X509_gmtime_adj(X509_get_notAfter(ca), 3650L * 24 * 3600);
    X509_set_pubkey(ca, ca_key);
    X509_NAME* ca_name = const_cast<X509_NAME*>(X509_get_subject_name(ca));
    X509_NAME_add_entry_by_txt(ca_name, "O", MBSTRING_ASC,
        (const unsigned char*)"BambuSlicerKeySaver", -1, -1, 0);
    X509_NAME_add_entry_by_txt(ca_name, "CN", MBSTRING_ASC,
        (const unsigned char*)"Bambu Key Saver Device CA", -1, -1, 0);
    X509_set_issuer_name(ca, ca_name);
    { X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, nullptr, NID_basic_constraints, "critical,CA:TRUE");
      if (ext) { X509_add_ext(ca, ext, -1); X509_EXTENSION_free(ext); } }
    { X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, nullptr, NID_key_usage, "critical,keyCertSign,cRLSign");
      if (ext) { X509_add_ext(ca, ext, -1); X509_EXTENSION_free(ext); } }
    X509_sign(ca, ca_key, EVP_sha256());

    X509* cert = X509_new();
    if (!cert) { X509_free(ca); EVP_PKEY_free(ca_key); EVP_PKEY_free(pkey); return false; }
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 0x1002);
    X509_gmtime_adj(X509_get_notBefore(cert), 0);
    X509_gmtime_adj(X509_get_notAfter(cert), 365L * 24 * 3600);
    X509_set_pubkey(cert, pkey);
    X509_NAME* name = const_cast<X509_NAME*>(X509_get_subject_name(cert));
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
        (const unsigned char*)g_dev_id.c_str(), -1, -1, 0);
    X509_set_issuer_name(cert, ca_name);
    {
        std::string san = "DNS:" + g_dev_id + ",IP:127.0.0.1,DNS:localhost";
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, nullptr, NID_subject_alt_name,
                                                  (char*)san.c_str());
        if (ext) { X509_add_ext(cert, ext, -1); X509_EXTENSION_free(ext); }
    }
    { X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, nullptr, NID_basic_constraints, "critical,CA:FALSE");
      if (ext) { X509_add_ext(cert, ext, -1); X509_EXTENSION_free(ext); } }
    { X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, nullptr, NID_key_usage, "critical,digitalSignature,keyEncipherment");
      if (ext) { X509_add_ext(cert, ext, -1); X509_EXTENSION_free(ext); } }
    { X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, nullptr, NID_ext_key_usage, "serverAuth");
      if (ext) { X509_add_ext(cert, ext, -1); X509_EXTENSION_free(ext); } }
    X509_sign(cert, ca_key, EVP_sha256());

    { BIO* bio = BIO_new(BIO_s_mem()); PEM_write_bio_X509(bio, ca);
      char* d = nullptr; long n = BIO_get_mem_data(bio, &d);
      g_ca_pem.assign(d ? d : "", (size_t)(n > 0 ? n : 0)); BIO_free(bio); }
    { BIO* bio = BIO_new(BIO_s_mem()); PEM_write_bio_X509(bio, cert);
      char* d = nullptr; long n = BIO_get_mem_data(bio, &d);
      g_cert_pem.assign(d ? d : "", (size_t)(n > 0 ? n : 0)); BIO_free(bio); }
    { BIO* bio = BIO_new(BIO_s_mem()); PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
      char* d = nullptr; long n = BIO_get_mem_data(bio, &d);
      g_key_pem.assign(d ? d : "", (size_t)(n > 0 ? n : 0)); BIO_free(bio); }

    bool ok = SSL_CTX_use_certificate(g_ctx, cert) == 1 &&
              SSL_CTX_use_PrivateKey(g_ctx, pkey) == 1;
    if (ok) {
        X509* ca_dup = X509_dup(ca);
        if (ca_dup) SSL_CTX_add_extra_chain_cert(g_ctx, ca_dup);
    }
    const char* mtls = std::getenv("BAMBU_MTLS");
    if (mtls && mtls[0] == '1')
        SSL_CTX_set_verify(g_ctx, SSL_VERIFY_PEER, accept_any_client_cert);
    else
        SSL_CTX_set_verify(g_ctx, SSL_VERIFY_NONE, nullptr);
    X509_free(cert);
    X509_free(ca);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(ca_key);
    return ok;
}

static std::vector<uint8_t> encode_remaining(uint32_t v) {
    std::vector<uint8_t> out;
    do { uint8_t b = v & 0x7f; v >>= 7; out.push_back(v ? (b | 0x80) : b); } while (v);
    return out;
}
static bool ssl_write_all(SSL* ssl, const void* buf, size_t n) {
    size_t off = 0;
    while (off < n) { int w = SSL_write(ssl,(const char*)buf+off,(int)(n-off)); if (w<=0) return false; off+=(size_t)w; }
    return true;
}
static bool ssl_read_exact(SSL* ssl, void* buf, size_t n) {
    size_t off = 0;
    while (off < n) { int r = SSL_read(ssl,(char*)buf+off,(int)(n-off)); if (r<=0) return false; off+=(size_t)r; }
    return true;
}
static uint8_t read_packet(SSL* ssl, std::vector<uint8_t>& body) {
    uint8_t hdr;
    if (!ssl_read_exact(ssl, &hdr, 1)) return 0;
    uint32_t rem = 0; int shift = 0;
    for (int i = 0; i < 4; i++) {
        uint8_t b; if (!ssl_read_exact(ssl, &b, 1)) return 0;
        rem |= (uint32_t)(b & 0x7f) << shift; shift += 7;
        if (!(b & 0x80)) break;
    }
    body.resize(rem);
    if (rem > 0 && !ssl_read_exact(ssl, body.data(), rem)) return 0;
    return hdr;
}
static bool mqtt_publish(SSL* ssl, const std::string& topic, const std::string& payload) {
    uint16_t tlen = (uint16_t)topic.size();
    uint32_t rem = 2 + tlen + (uint32_t)payload.size();
    std::vector<uint8_t> pkt;
    pkt.push_back(0x30);
    for (uint8_t b : encode_remaining(rem)) pkt.push_back(b);
    pkt.push_back((uint8_t)(tlen >> 8));
    pkt.push_back((uint8_t)(tlen & 0xff));
    for (char c : topic)   pkt.push_back((uint8_t)c);
    for (char c : payload) pkt.push_back((uint8_t)c);
    return ssl_write_all(ssl, pkt.data(), pkt.size());
}

// JSON-escape a PEM (newlines + quotes) for embedding in a JSON string value.
static std::string json_escape(const std::string& pem) {
    std::string out; out.reserve(pem.size() + 64);
    for (char c : pem) {
        if (c == '\n') out += "\\n";
        else if (c == '\r') out += "";
        else if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else out += c;
    }
    return out;
}

// Build a cert_report security command carrying our printer cert PEM. Multiple
// field spellings are included so whichever the plugin's mqtt_cmd_cert_report
// looks for is present: printer_cert (confirmed from strings), plus cert/dev_id.
static std::string make_cert_report(const std::string& echo_seq) {
    const std::string& report_cert = g_printer_cert_pem.empty() ? g_cert_pem : g_printer_cert_pem;
    std::string esc = json_escape(report_cert);
    std::string seq = echo_seq;
    if (seq.empty()) { char seqbuf[16]; std::snprintf(seqbuf, sizeof seqbuf, "%d", g_seq++); seq = seqbuf; }
    // Command value: the plugin's receive-dispatcher matches "app_cert_install"
    // (the only cert command VALUE present in the string table; "cert_report" is
    // only the handler's log name). Env BAMBU_CERT_CMD overrides for probing.
    const char* cmd = std::getenv("BAMBU_CERT_CMD");
    if (!cmd || !cmd[0]) cmd = "app_cert_install";
    std::string s =
        "{\"security\":{"
        "\"command\":\"" + std::string(cmd) + "\","
        "\"sequence_id\":\"" + seq + "\","
        "\"result\":\"success\","
        "\"reason\":\"success\","
        "\"err_code\":0,"
        "\"dev_id\":\"" + g_dev_id + "\","
        "\"printer_cert\":\"" + esc + "\""
        "}}";
    return s;
}

// Extract the value of "sequence_id":"..." from a payload (first occurrence).
static std::string extract_seq(const std::string& pl) {
    const std::string key = "\"sequence_id\":\"";
    size_t p = pl.find(key);
    if (p == std::string::npos) return {};
    p += key.size();
    size_t e = pl.find('"', p);
    if (e == std::string::npos) return {};
    return pl.substr(p, e - p);
}

// A push_status report that carries the security-enable signal. Prefer the real
// 23 KB report (has "fun"); otherwise synthesise one with fun + sec_link:1.
static std::string make_report() {
    if (!g_real_report.empty()) return g_real_report;
    return
        "{\"print\":{\"command\":\"push_status\",\"sequence_id\":\"0\","
        "\"result\":\"success\",\"fun\":\"4035FF1AFFF9CB7\",\"fun2\":\"1177\","
        "\"cfg\":\"401C5FC298\",\"aux\":\"2001004\",\"stat\":\"600248000\","
        "\"sec_link\":1,\"online\":{\"ahb\":true,\"rfid\":true,\"version\":7},"
        "\"home_flag\":0,\"mc_print_stage\":\"1\"}}";
}

static bool parse_json_string_field(const std::string& json, const char* field,
                                    std::string& out) {
    const std::string key = std::string("\"") + field + "\"";
    size_t p = json.find(key);
    if (p == std::string::npos) return false;
    p = json.find(':', p + key.size());
    if (p == std::string::npos) return false;
    ++p;
    while (p < json.size() && (json[p] == ' ' || json[p] == '\t' || json[p] == '\n' || json[p] == '\r')) ++p;
    if (p >= json.size() || json[p] != '"') return false;
    ++p;
    std::string v;
    while (p < json.size()) {
        char c = json[p++];
        if (c == '"') { out.swap(v); return true; }
        if (c != '\\') { v.push_back(c); continue; }
        if (p >= json.size()) return false;
        char e = json[p++];
        switch (e) {
            case 'n': v.push_back('\n'); break;
            case 'r': v.push_back('\r'); break;
            case 't': v.push_back('\t'); break;
            case '"': v.push_back('"'); break;
            case '\\': v.push_back('\\'); break;
            case '/': v.push_back('/'); break;
            default: v.push_back(e); break;
        }
    }
    return false;
}

static void record_app_cert_pem(const std::string& pem) {
    if (pem.rfind("-----BEGIN CERTIFICATE-----", 0) != 0) return;
    std::lock_guard<std::mutex> lk(g_app_cert_mu);
    g_app_cert_pem = pem;
}

struct OutPacket {
    std::vector<uint8_t> data;
    size_t off = 0;
};

static std::vector<uint8_t> build_publish_packet(const std::string& topic,
                                                 const std::string& payload) {
    uint16_t tlen = (uint16_t)topic.size();
    uint32_t rem = 2 + tlen + (uint32_t)payload.size();
    std::vector<uint8_t> pkt;
    pkt.push_back(0x30);
    for (uint8_t b : encode_remaining(rem)) pkt.push_back(b);
    pkt.push_back((uint8_t)(tlen >> 8));
    pkt.push_back((uint8_t)(tlen & 0xff));
    for (char c : topic)   pkt.push_back((uint8_t)c);
    for (char c : payload) pkt.push_back((uint8_t)c);
    return pkt;
}

static void queue_raw(std::deque<OutPacket>& q, const uint8_t* data, size_t n) {
    OutPacket p;
    p.data.assign(data, data + n);
    q.push_back(std::move(p));
}

static void queue_publish(std::deque<OutPacket>& q,
                          const std::string& topic, const std::string& payload) {
    OutPacket p;
    p.data = build_publish_packet(topic, payload);
    q.push_back(std::move(p));
}

// 1 = all pending packets written (or none); 0 = would block, retry later;
// -1 = connection error.
static int flush_out(SSL* ssl, std::deque<OutPacket>& q) {
    while (!q.empty()) {
        OutPacket& p = q.front();
        int w = SSL_write(ssl, p.data.data() + p.off, (int)(p.data.size() - p.off));
        if (w > 0) {
            p.off += (size_t)w;
            if (p.off >= p.data.size()) q.pop_front();
            continue;
        }
        int err = SSL_get_error(ssl, w);
        if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) return 0;
        return -1;
    }
    return 1;
}

// Extract one complete MQTT packet from the front of inbuf.
static bool extract_packet(std::vector<uint8_t>& inbuf, uint8_t& hdr,
                           std::vector<uint8_t>& body) {
    if (inbuf.size() < 2) return false;
    size_t pos = 1;
    uint32_t rem = 0;
    int shift = 0;
    bool complete = false;
    while (pos < inbuf.size()) {
        uint8_t b = inbuf[pos++];
        rem |= (uint32_t)(b & 0x7f) << shift;
        shift += 7;
        if (shift > 28) return false;
        if (!(b & 0x80)) { complete = true; break; }
    }
    if (!complete || inbuf.size() < pos + rem) return false;
    hdr = inbuf[0];
    body.assign(inbuf.begin() + pos, inbuf.begin() + pos + rem);
    inbuf.erase(inbuf.begin(), inbuf.begin() + pos + rem);
    return true;
}

static volatile bool s_stop = false;

static void handle_client(SSL* ssl) {
    const std::string report_topic = "device/" + g_dev_id + "/report";
    const std::string security_topic = "device/" + g_dev_id + "/security";
    const int fd = SSL_get_fd(ssl);
    u_long nb = 1;
    ioctlsocket((SOCKET)fd, FIONBIO, &nb);
    SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    bool conn_sent = false;
    bool cert_sent = false;
    bool report_pushed = false;
    std::deque<OutPacket> outq;
    std::vector<uint8_t> inbuf;
    bool alive = true;

    while (alive && !s_stop) {
        // Drain inbound data available while we are scheduled.
        for (;;) {
            char buf[16384];
            int r = SSL_read(ssl, buf, sizeof buf);
            if (r > 0) {
                inbuf.insert(inbuf.end(), buf, buf + r);
                continue;
            }
            int err = SSL_get_error(ssl, r);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) break;
            alive = false;
            break;
        }
        if (!alive) break;

        // Process complete inbound packets and queue replies.
        for (;;) {
            uint8_t hdr = 0;
            std::vector<uint8_t> body;
            if (!extract_packet(inbuf, hdr, body)) break;
            uint8_t type = hdr >> 4;
            if (type == 1) {                       // CONNECT
                uint8_t connack[4] = {0x20, 0x02, 0x00, 0x00};
                queue_raw(outq, connack, 4);
                conn_sent = true;
                (void)flush_out(ssl, outq);
                logln("MQTT CONNECT accepted");
            } else if (type == 8 && conn_sent) {   // SUBSCRIBE
                if (body.size() >= 5) {
                    uint16_t pid = ((uint16_t)body[0] << 8) | body[1];
                    uint8_t suback[5] = {0x90, 0x03, (uint8_t)(pid >> 8), (uint8_t)(pid & 0xff), 0x00};
                    queue_raw(outq, suback, 5);
                    uint16_t tl = ((uint16_t)body[2] << 8) | body[3];
                    std::string topic;
                    if ((size_t)(4 + tl) <= body.size()) topic.assign(body.begin()+4, body.begin()+4+tl);
                    if (broker_verbose()) std::fprintf(stderr, "[fake2] SUBSCRIBE topic='%s'\n", topic.c_str());
                    if (topic.find("/report") != std::string::npos) {
                        std::string rep = make_report();
                        queue_publish(outq, report_topic, rep);
                        report_pushed = true;
                        (void)flush_out(ssl, outq);
                        if (broker_verbose()) {
                            std::fprintf(stderr, "[fake2] pushed %s report (%zu bytes) to %s\n",
                                         g_real_report.empty() ? "SYNTH" : "REAL", rep.size(), report_topic.c_str());
                        }
                    }
                }
            } else if (type == 3 && conn_sent) {   // PUBLISH from plugin
                if (body.size() < 2) continue;
                uint16_t tlen = ((uint16_t)body[0] << 8) | body[1];
                if ((size_t)(2 + tlen) > body.size()) continue;
                std::string topic(body.begin() + 2, body.begin() + 2 + tlen);
                size_t off = 2 + tlen;
                if ((hdr & 0x06) != 0) off += 2;
                std::string pl(body.begin() + (off <= body.size() ? off : body.size()), body.end());
                if (broker_verbose()) {
                    std::fprintf(stderr, "[fake2 +%lldms] PUBLISH topic='%s' payload[%zu]: %.*s\n",
                                 ms_since_start(), topic.c_str(), pl.size(),
                                 (int)(pl.size() > 200 ? 200 : pl.size()), pl.c_str());
                    std::fflush(stderr);
                }
                if (pl.find("app_cert") != std::string::npos ||
                    pl.find("\"security\"") != std::string::npos) {
                    static int dumped = 0;
                    if (dumped < 3) {
                        const char* dp = std::getenv("BAMBU_SEC_DUMP");
                        if (dp && dp[0]) {
                            char path[512]; std::snprintf(path, sizeof path, "%s.%d", dp, dumped);
                            FILE* df = std::fopen(path, "wb");
                            if (df) { std::fwrite(pl.data(),1,pl.size(),df); std::fclose(df);
                                      std::fprintf(stderr, "[fake2] dumped security publish #%d (%zu bytes) -> %s\n",
                                                   dumped, pl.size(), path); }
                        }
                        dumped++;
                    }
                }
                if (pl.find("sign_string") != std::string::npos) {
                    static int sdumped = 0;
                    if (sdumped < 3) {
                        const char* sp = std::getenv("BAMBU_SIGN_DUMP");
                        if (sp && sp[0]) {
                            char path[512]; std::snprintf(path, sizeof path, "%s.%d", sp, sdumped);
                            FILE* sf = std::fopen(path, "wb");
                            if (sf) { std::fwrite(pl.data(),1,pl.size(),sf); std::fclose(sf);
                                      std::fprintf(stderr, "[fake2] dumped SIGN publish #%d (%zu bytes) -> %s\n",
                                                   sdumped, pl.size(), path); }
                        }
                        sdumped++;
                    }
                }
                if ((hdr & 0x06) == 0x02 && body.size() >= (size_t)(2 + tlen + 2)) {
                    uint16_t pid = ((uint16_t)body[2 + tlen] << 8) | body[3 + tlen];
                    uint8_t puback[4] = {0x40, 0x02, (uint8_t)(pid >> 8), (uint8_t)(pid & 0xff)};
                    queue_raw(outq, puback, 4);
                }
                {
                    std::string cert;
                    if (parse_json_string_field(pl, "app_cert", cert))
                        record_app_cert_pem(cert);
                }
                if (pl.find("\"app_cert_list\"") != std::string::npos) {
                    std::string req_seq = extract_seq(pl);
                    std::string reply = "{\"security\":{\"command\":\"app_cert_list\"";
                    if (!req_seq.empty()) reply += ",\"sequence_id\":\"" + req_seq + "\"";
                    reply += ",\"cert_ids\":[]}}";
                    queue_publish(outq, report_topic, reply);
                    (void)flush_out(ssl, outq);
                    std::fprintf(stderr, "[fake2 +%lldms] app_cert_list reply (%zu bytes, seq=%s) -> %s\n",
                                 ms_since_start(), reply.size(), req_seq.c_str(), report_topic.c_str());
                    std::fflush(stderr);
                    // The install request sequence follows the list request by
                    // one. Queue the predicted cert_report alongside the reply so
                    // the plugin can confirm before its 10-second install timer.
                    // Only bootstrap the first install proactively. Once the
                    // plugin is ready, later installs expect the reactive
                    // cert_report for its app_cert_install publish; an early
                    // predicted report can collide with the plugin's audit
                    // sequence and unsubscribe the device channel.
                    if (!cert_sent && !req_seq.empty()) {
                        long n = std::strtol(req_seq.c_str(), nullptr, 10);
                        if (n > 0 && n < 900000) {
                            std::string pred = std::to_string(n + 1);
                            std::string cr = make_cert_report(pred);
                            std::this_thread::sleep_for(std::chrono::milliseconds(80));
                            queue_publish(outq, report_topic, cr);
                            cert_sent = true;
                            (void)flush_out(ssl, outq);
                            std::fprintf(stderr, "[fake2 +%lldms] proactive cert_report (%zu bytes, echo_seq=%s)\n",
                                         ms_since_start(), cr.size(), pred.c_str());
                            std::fflush(stderr);
                        }
                    }
                } else if (pl.find("app_cert") != std::string::npos ||
                           pl.find("cert_request") != std::string::npos ||
                           topic == security_topic) {
                    std::string echo = extract_seq(pl);
                    if (echo.empty()) { char b[16]; std::snprintf(b, sizeof b, "%d", g_seq++); echo = b; }
                    std::string cr = make_cert_report(echo);
                    int cert_delay_ms = 0;
                    if (const char* dm = std::getenv("BAMBU_CERT_DELAY_MS")) {
                        int v = std::atoi(dm);
                        if (v >= 0) cert_delay_ms = v;
                    }
                    if (cert_delay_ms > 0)
                        std::this_thread::sleep_for(std::chrono::milliseconds(cert_delay_ms));
                    queue_publish(outq, report_topic, cr);
                    cert_sent = true;
                    (void)flush_out(ssl, outq);
                    std::fprintf(stderr, "[fake2 +%lldms] cert_report injected (%zu bytes, echo_seq=%s) -> %s\n",
                                 ms_since_start(), cr.size(), echo.c_str(), report_topic.c_str());
                    std::fflush(stderr);
                }
                if (pl.find("\"pushall\"") != std::string::npos) {
                    std::string rep = make_report();
                    queue_publish(outq, report_topic, rep);
                    (void)flush_out(ssl, outq);
                    if (broker_verbose()) {
                        std::fprintf(stderr, "[fake2] pushed synthetic report for pushall\n");
                        std::fflush(stderr);
                    }
                }
                if (topic.find("/request") != std::string::npos && report_pushed &&
                    pl.find("\"pushall\"") == std::string::npos &&
                    pl.find("\"print\"") != std::string::npos) {
                    std::string rep = make_report();
                    queue_publish(outq, report_topic, rep);
                }
            } else if (type == 12) {               // PINGREQ
                uint8_t pingresp[2] = {0xd0, 0x00};
                queue_raw(outq, pingresp, 2);
            } else if (type == 14) {               // DISCONNECT
                logln("MQTT DISCONNECT");
                alive = false;
                break;
            } else {
                std::fprintf(stderr, "[fake2] MQTT packet type=%u (ignored)\n", type);
            }
        }
        if (!alive) break;

        if (!outq.empty()) {
            int fr = flush_out(ssl, outq);
            if (fr < 0) break;
        }

        fd_set rset, wset;
        FD_ZERO(&rset);
        FD_ZERO(&wset);
        FD_SET(fd, &rset);
        if (!outq.empty()) FD_SET(fd, &wset);
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 20000;
        int sr = select(fd + 1, &rset, &wset, nullptr, &tv);
        if (sr < 0) break;
    }
}

namespace bbl_broker {

void set_printer_cert_pem(const std::string& pem) { g_printer_cert_pem = pem; }
std::string printer_ca_pem() { return g_ca_pem; }
std::string app_cert_pem() {
    std::lock_guard<std::mutex> lk(g_app_cert_mu);
    return g_app_cert_pem;
}

static SOCKET        s_srv  = INVALID_SOCKET;   // listen socket (closed by stop())

// Ask a running serve() loop to exit: raise the flag and unblock accept() by
// closing the listen socket from the caller's (the host's) thread.
void stop() {
    s_stop = true;
    SOCKET s = s_srv;
    if (s != INVALID_SOCKET) closesocket(s);
}

// Run the fake TLS+MQTT printer broker on 127.0.0.1:<port> until stop() is
// called. Writes the generated printer leaf cert to cert_out (the LAN device CA
// the plugin checks the printer against) and, if key_out is non-null, the
// matching private key. Returns 0 on clean shutdown, non-zero on setup failure.
// Identical behaviour to the former standalone process, but callable in-process
// so the host is a single self-contained binary (no fake_broker2.exe to ship).
int serve(unsigned short port, const char* dev_id_arg,
          const char* cert_out, const char* key_out) {
    s_stop = false;
    g_dev_id = (dev_id_arg && dev_id_arg[0]) ? std::string(dev_id_arg)
                                             : read_dev_id_from_config();
    if (g_dev_id.empty())
        std::fprintf(stderr, "[fake2] warning: no dev_id provided and none found in BambuStudio.conf\n");

    g_real_report = load_file("BAMBU_FAKE_REPORT");

    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w) != 0) { logln("WSAStartup failed"); return 1; }
    if (!gen_ctx()) { logln("gen_ctx failed"); return 1; }

    if (cert_out) {
        FILE* f = std::fopen(cert_out, "wb");
        if (f) { std::fwrite(g_cert_pem.data(),1,g_cert_pem.size(),f); std::fclose(f);
                 std::fprintf(stderr,"[fake2] wrote printer cert to %s\n",cert_out); }
    }
    if (key_out) {
        FILE* f = std::fopen(key_out, "wb");
        if (f) { std::fwrite(g_key_pem.data(),1,g_key_pem.size(),f); std::fclose(f);
                 std::fprintf(stderr,"[fake2] wrote printer key to %s\n",key_out); }
    }

    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (srv == INVALID_SOCKET) { logln("socket failed"); return 1; }
    BOOL on = TRUE; setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (char*)&on, sizeof(on));
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(port);
    InetPtonA(AF_INET, "127.0.0.1", &a.sin_addr);
    if (bind(srv, (sockaddr*)&a, sizeof(a)) != 0) {
        std::fprintf(stderr, "[fake2] bind 127.0.0.1:%u failed (err=%d)\n", port, WSAGetLastError());
        closesocket(srv); return 1;
    }
    if (listen(srv, 4) != 0) { logln("listen failed"); closesocket(srv); return 1; }
    s_srv = srv;

    std::fprintf(stderr, "[fake2] READY dev_id=%s port=%u\n", g_dev_id.c_str(), port);
    std::fflush(stderr);

    while (!s_stop) {
        sockaddr_in peer{}; int plen = sizeof(peer);
        SOCKET c = accept(srv, (sockaddr*)&peer, &plen);
        if (c == INVALID_SOCKET) break;   // stop() closed srv, or a real error
        SSL* ssl = SSL_new(g_ctx);
        SSL_set_fd(ssl, (int)c);
        if (SSL_accept(ssl) == 1) {
            logln("TLS accepted");
            X509* pc = SSL_get_peer_certificate(ssl);
            if (pc) { logln("*** CLIENT CERT PRESENTED (mutual TLS) ***"); X509_free(pc); }
            handle_client(ssl);
        } else {
            unsigned long e = ERR_get_error();
            char eb[256]; ERR_error_string_n(e, eb, sizeof(eb));
            std::fprintf(stderr, "[fake2] TLS handshake FAILED: %s\n", eb);
        }
        SSL_free(ssl);
        closesocket(c);
    }
    s_srv = INVALID_SOCKET;
    closesocket(srv);
    if (g_ctx) { SSL_CTX_free(g_ctx); g_ctx = nullptr; }
    return 0;
}

}  // namespace bbl_broker

#ifdef BROKER_STANDALONE
// Standalone process entry, retained for the win/broker build script. The
// release build folds serve() into bambu_host instead (single binary), so this
// is compiled only when BROKER_STANDALONE is defined.
int main(int argc, char** argv) {
    unsigned short port = 8883;
    const char* cert_out = nullptr;
    const char* key_out  = nullptr;
    std::string dev_id;
    for (int i = 1; i + 1 < argc; ++i) {
        if (!std::strcmp(argv[i], "--dev-id")) dev_id = argv[i + 1];
        else if (!std::strcmp(argv[i], "--port")) port = (unsigned short)atoi(argv[i + 1]);
        else if (!std::strcmp(argv[i], "--cert-out")) cert_out = argv[i + 1];
        else if (!std::strcmp(argv[i], "--key-out"))  key_out  = argv[i + 1];
    }
    return bbl_broker::serve(port, dev_id.c_str(), cert_out, key_out);
}
#endif
