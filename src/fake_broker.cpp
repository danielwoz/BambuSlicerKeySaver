#include "fake_broker.h"
#include "envelope.h"
#include "connect_redirect_embed.h"     // connect_redirect_embed_so + _len
#include "watchdog_defeat_v2_embed.h"   // watchdog_defeat_v2_embed_so + _len
#include "allow_ptrace_embed.h"         // allow_ptrace_embed_so + _len
#include "rdtsc_fake_embed.h"           // rdtsc_fake_embed_so + _len
#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#include <chrono>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/err.h>

namespace {
std::mutex g_app_cert_mu;
std::string g_app_cert_pem;
}
std::string fake_broker_app_cert_pem() {
    std::lock_guard<std::mutex> lk(g_app_cert_mu);
    return g_app_cert_pem;
}
static void record_app_cert_pem(const std::string& pem) {
    if (pem.rfind("-----BEGIN CERTIFICATE-----", 0) != 0) return;
    std::lock_guard<std::mutex> lk(g_app_cert_mu);
    g_app_cert_pem = pem;
}

std::string write_connect_redirect_memfd(int* out_fd) {
    *out_fd = -1;
    if (connect_redirect_embed_so_len == 0) return {};
    int fd = memfd_create("bambu_cr", 0);  // no MFD_CLOEXEC — daemon must inherit
    if (fd < 0) return {};
    size_t total = 0;
    while (total < connect_redirect_embed_so_len) {
        ssize_t n = write(fd,
            (const char*)connect_redirect_embed_so + total,
            connect_redirect_embed_so_len - total);
        if (n <= 0) { close(fd); return {}; }
        total += (size_t)n;
    }
    *out_fd = fd;
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    return std::string(path);
}

// Write an embedded shim to a REAL, recognisably-named temp file. Unlike
// connect_redirect (memfd is fine), the v2/allow_ptrace shims self-identify by
// their pathname in /proc/self/maps and re-inject into children by path, so a
// memfd ("/memfd:... (deleted)") breaks them. Caller unlinks by path on stop().
static std::string write_embedded_temp(const char* tag,
                                       const unsigned char* data, size_t len) {
    if (len == 0) return {};
    char path[96];
    snprintf(path, sizeof(path), "/tmp/%s.%d.so", tag, (int)getpid());
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0) return {};
    size_t total = 0;
    while (total < len) {
        ssize_t n = write(fd, data + total, len - total);
        if (n <= 0) { close(fd); unlink(path); return {}; }
        total += (size_t)n;
    }
    close(fd);
    return std::string(path);
}

// ---------------------------------------------------------------------------
// FakePrinterBroker implementation
// ---------------------------------------------------------------------------

bool FakePrinterBroker::start(const std::string& target_dev_id) {
    dev_id = target_dev_id;
    if (!gen_ctx()) return false;

    connect_redirect_so_path = write_connect_redirect_memfd(&connect_redirect_fd);
    if (connect_redirect_so_path.empty())
        LOG_W("connect_redirect shim unavailable (stub embed?) — TLS may fail");

    rdtsc_so_path        = write_embedded_temp("rdtsc_fake",
        rdtsc_fake_embed_so, rdtsc_fake_embed_so_len);
    watchdog_v2_so_path  = write_embedded_temp("watchdog_defeat_v2",
        watchdog_defeat_v2_embed_so, watchdog_defeat_v2_embed_so_len);
    allow_ptrace_so_path = write_embedded_temp("allow_ptrace",
        allow_ptrace_embed_so, allow_ptrace_embed_so_len);
    if (watchdog_v2_so_path.empty() || allow_ptrace_so_path.empty())
        LOG_W("watchdog/allow_ptrace shim unavailable — newer plugins may abort");

    if (!try_bind(8883)) {
        int free_port = find_free_port();
        if (free_port <= 0) return false;
        if (!try_bind(free_port)) return false;
        std::fprintf(stderr,
            "[fake-printer] port 8883 busy — redirecting via LD_PRELOAD shim to %d\n",
            free_port);
    }
    if (listen(srv_fd, 4) < 0) {
        close(srv_fd); srv_fd = -1; return false;
    }
    thr = std::thread([this]{ accept_loop(); });
    {
        std::unique_lock<std::mutex> lk(mu);
        cv.wait_for(lk, std::chrono::seconds(1), [this]{ return ready; });
    }
    return ready;
}

void FakePrinterBroker::stop() {
    int cfd = active_fd.exchange(-1);
    if (cfd >= 0) shutdown(cfd, SHUT_RDWR);
    if (srv_fd >= 0) { shutdown(srv_fd, SHUT_RDWR); close(srv_fd); srv_fd = -1; }
    if (thr.joinable()) thr.join();
    if (ctx) { SSL_CTX_free(ctx); ctx = nullptr; }
    if (connect_redirect_fd >= 0) {
        close(connect_redirect_fd);
        connect_redirect_fd = -1;
    }
    for (std::string* p : {&watchdog_v2_so_path, &allow_ptrace_so_path, &rdtsc_so_path}) {
        if (!p->empty() && p->rfind("/tmp/", 0) == 0) unlink(p->c_str());
        p->clear();
    }
}

FakePrinterBroker::~FakePrinterBroker() { stop(); }

int FakePrinterBroker::find_free_port() {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = inet_addr("127.0.0.1");
    sa.sin_port = 0;
    if (bind(fd, (sockaddr*)&sa, sizeof(sa)) < 0) { close(fd); return -1; }
    socklen_t len = sizeof(sa);
    getsockname(fd, (sockaddr*)&sa, &len);
    int p = ntohs(sa.sin_port);
    close(fd);
    return p;
}

bool FakePrinterBroker::try_bind(int p) {
    if (srv_fd >= 0) { close(srv_fd); srv_fd = -1; }
    srv_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (srv_fd < 0) return false;
    int yes = 1;
    setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = inet_addr("127.0.0.1");
    sa.sin_port = htons((uint16_t)p);
    if (bind(srv_fd, (sockaddr*)&sa, sizeof(sa)) < 0) {
        close(srv_fd); srv_fd = -1; return false;
    }
    port = p;
    return true;
}

static std::string broker_pem_x509(X509* cert) {
    BIO* bio = BIO_new(BIO_s_mem());
    if (!bio) return {};
    PEM_write_bio_X509(bio, cert);
    char* data = nullptr;
    long n = BIO_get_mem_data(bio, &data);
    std::string out(data ? data : "", (size_t)(n > 0 ? n : 0));
    BIO_free(bio);
    return out;
}

static void broker_add_ext(X509* cert, int nid, const char* value) {
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, nullptr, nid, (char*)value);
    if (ext) { X509_add_ext(cert, ext, -1); X509_EXTENSION_free(ext); }
}

bool FakePrinterBroker::gen_ctx() {
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
    ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return false;

    EVP_PKEY* ca_key = EVP_RSA_gen(2048);
    EVP_PKEY* leaf_key = EVP_RSA_gen(2048);
    if (!ca_key || !leaf_key) {
        EVP_PKEY_free(ca_key); EVP_PKEY_free(leaf_key);
        return false;
    }

    // Device-issuing CA: the printer leaf is signed by it and the plugin
    // verifies the printer_cert chain against the trust bundle in printer.cer.
    X509* ca = X509_new();
    if (!ca) { EVP_PKEY_free(ca_key); EVP_PKEY_free(leaf_key); return false; }
    X509_set_version(ca, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(ca), 0x1001);
    X509_gmtime_adj(X509_get_notBefore(ca), 0);
    X509_gmtime_adj(X509_get_notAfter(ca), 3650L * 24 * 3600);
    X509_set_pubkey(ca, ca_key);
    X509_NAME* ca_name = X509_get_subject_name(ca);
    X509_NAME_add_entry_by_txt(ca_name, "O", MBSTRING_ASC,
        (const unsigned char*)"BambuSlicerKeySaver", -1, -1, 0);
    X509_NAME_add_entry_by_txt(ca_name, "CN", MBSTRING_ASC,
        (const unsigned char*)"Bambu Key Saver Device CA", -1, -1, 0);
    X509_set_issuer_name(ca, ca_name);
    broker_add_ext(ca, NID_basic_constraints, "critical,CA:TRUE");
    broker_add_ext(ca, NID_key_usage, "critical,keyCertSign,cRLSign");
    X509_sign(ca, ca_key, EVP_sha256());

    X509* cert = X509_new();
    if (!cert) { X509_free(ca); EVP_PKEY_free(ca_key); EVP_PKEY_free(leaf_key); return false; }
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 0x1002);
    X509_gmtime_adj(X509_get_notBefore(cert), 0);
    X509_gmtime_adj(X509_get_notAfter(cert), 365L * 24 * 3600);
    X509_set_pubkey(cert, leaf_key);
    X509_NAME* name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
        (const unsigned char*)dev_id.c_str(), -1, -1, 0);
    X509_set_issuer_name(cert, ca_name);
    {
        std::string san = "DNS:" + dev_id + ",IP:127.0.0.1,DNS:localhost";
        broker_add_ext(cert, NID_subject_alt_name, san.c_str());
    }
    broker_add_ext(cert, NID_basic_constraints, "critical,CA:FALSE");
    broker_add_ext(cert, NID_key_usage, "critical,digitalSignature,keyEncipherment");
    broker_add_ext(cert, NID_ext_key_usage, "serverAuth");
    X509_sign(cert, ca_key, EVP_sha256());

    std::string ca_pem = broker_pem_x509(ca);
    std::string leaf_pem = broker_pem_x509(cert);
    // cert_report uses the configured BBL CA-signed printer certificate;
    // fall back to the generated leaf chain if none was supplied.
    printer_ca_pem = ca_pem;
    if (printer_cert_pem.empty()) printer_cert_pem = leaf_pem + ca_pem;

    bool ok = SSL_CTX_use_certificate(ctx, cert) == 1 &&
              SSL_CTX_use_PrivateKey(ctx, leaf_key) == 1;
    if (ok) {
        // Send the issuing CA alongside the leaf.
        X509* ca_dup = X509_dup(ca);
        if (ca_dup) SSL_CTX_add_extra_chain_cert(ctx, ca_dup);
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    X509_free(cert);
    X509_free(ca);
    EVP_PKEY_free(leaf_key);
    EVP_PKEY_free(ca_key);
    return ok;
}

std::vector<uint8_t> FakePrinterBroker::encode_remaining(uint32_t n) {
    std::vector<uint8_t> out;
    do {
        uint8_t b = n & 0x7f; n >>= 7;
        out.push_back(n ? (b | 0x80) : b);
    } while (n);
    return out;
}

bool FakePrinterBroker::ssl_write_all(SSL* ssl, const void* buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        int w = SSL_write(ssl, (const char*)buf + off, (int)(n - off));
        if (w <= 0) return false;
        off += (size_t)w;
    }
    return true;
}

bool FakePrinterBroker::ssl_read_exact(SSL* ssl, void* buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        int r = SSL_read(ssl, (char*)buf + off, (int)(n - off));
        if (r <= 0) return false;
        off += (size_t)r;
    }
    return true;
}

uint8_t FakePrinterBroker::read_packet(SSL* ssl, std::vector<uint8_t>& body) {
    uint8_t hdr;
    if (!ssl_read_exact(ssl, &hdr, 1)) return 0;
    uint32_t rem = 0; int shift = 0;
    for (int i = 0; i < 4; i++) {
        uint8_t b;
        if (!ssl_read_exact(ssl, &b, 1)) return 0;
        rem |= (uint32_t)(b & 0x7f) << shift;
        shift += 7;
        if (!(b & 0x80)) break;
    }
    body.resize(rem);
    if (rem > 0 && !ssl_read_exact(ssl, body.data(), rem)) return 0;
    return hdr;
}

bool FakePrinterBroker::mqtt_publish(SSL* ssl, const std::string& topic,
                                     const std::string& payload) {
    uint16_t tlen = (uint16_t)topic.size();
    uint32_t rem = 2 + tlen + payload.size();
    std::vector<uint8_t> pkt;
    pkt.push_back(0x30);
    for (uint8_t b : encode_remaining(rem)) pkt.push_back(b);
    pkt.push_back((uint8_t)(tlen >> 8));
    pkt.push_back((uint8_t)(tlen & 0xff));
    for (char c : topic) pkt.push_back((uint8_t)c);
    for (char c : payload) pkt.push_back((uint8_t)c);
    return ssl_write_all(ssl, pkt.data(), pkt.size());
}

void FakePrinterBroker::handle_client(SSL* ssl) {
    std::string security_topic = "device/" + dev_id + "/security";
    std::string report_topic   = "device/" + dev_id + "/report";
    bool conn_sent = false;
    bool report_pushed = false;
    while (true) {
        std::vector<uint8_t> body;
        uint8_t hdr = read_packet(ssl, body);
        if (!hdr) break;
        uint8_t type = hdr >> 4;
        if (type == 1) {  // CONNECT
            uint8_t connack[4] = {0x20, 0x02, 0x00, 0x00};
            ssl_write_all(ssl, connack, 4);
            conn_sent = true;
            std::fprintf(stderr, "[fake-printer] MQTT CONNECT accepted\n");
            std::fflush(stderr);
        } else if (type == 8 && conn_sent) {  // SUBSCRIBE
            if (body.size() >= 2) {
                uint16_t pid = ((uint16_t)body[0] << 8) | body[1];
                uint8_t suback[5] = {0x90, 0x03,
                    (uint8_t)(pid >> 8), (uint8_t)(pid & 0xff), 0x00};
                ssl_write_all(ssl, suback, 5);
                size_t off = 2;
                std::vector<std::string> topics;
                while (off + 2 <= body.size()) {
                    uint16_t tl = ((uint16_t)body[off] << 8) | body[off + 1];
                    off += 2;
                    if (off + tl + 1 > body.size()) break;
                    topics.emplace_back(body.begin() + off, body.begin() + off + tl);
                    off += tl + 1;  // topic + requested qos
                }
                std::string joined;
                for (auto& t : topics) { if (!joined.empty()) joined += ","; joined += t; }
                std::fprintf(stderr, "[fake-printer] SUBSCRIBE pid=%u topics=[%s]\n",
                             (unsigned)pid, joined.c_str());
                std::fflush(stderr);
                bool wants_report = false;
                for (auto& t : topics)
                    if (t.find("/report") != std::string::npos) wants_report = true;
                if (wants_report && !report_pushed) {
                    static const char kSyntheticReport[] =
                        "{\"print\":{\"command\":\"push_status\",\"sequence_id\":\"0\","
                        "\"result\":\"success\",\"fun\":\"4035FF1AFFF9CB7\",\"fun2\":\"1177\","
                        "\"cfg\":\"401C5FC298\",\"aux\":\"2001004\",\"stat\":\"600248000\","
                        "\"sec_link\":1,\"online\":{\"ahb\":true,\"rfid\":true,\"version\":7},"
                        "\"home_flag\":0,\"mc_print_stage\":\"1\"}}";
                    if (mqtt_publish(ssl, report_topic, kSyntheticReport)) {
                        report_pushed = true;
                        std::fprintf(stderr, "[fake-printer] pushed synthetic push_status report (%zu bytes) -> %s\n",
                                     sizeof(kSyntheticReport) - 1, report_topic.c_str());
                        std::fflush(stderr);
                    }
                }
            }
        } else if (type == 3 && conn_sent) {  // PUBLISH from daemon
            if (body.size() < 2) continue;
            uint16_t tlen = ((uint16_t)body[0] << 8) | body[1];
            if (2 + tlen > body.size()) continue;
            std::string topic(body.begin() + 2, body.begin() + 2 + tlen);
            unsigned qos = unsigned((hdr & 0x06) >> 1);
            size_t off = (size_t)2 + tlen + (qos ? 2u : 0u);
            if (off > body.size()) off = body.size();
            std::string pl(body.begin() + off, body.end());
            {
                std::string preview;
                for (size_t i = 0; i < pl.size() && preview.size() < 220; ++i) {
                    unsigned char c = (unsigned char)pl[i];
                    preview.push_back((c >= 0x20 && c < 0x7f) ? (char)c : '?');
                }
                std::fprintf(stderr, "[fake-printer] PUBLISH topic=%s qos=%u payload=%zu '%s'\n",
                             topic.c_str(), qos, pl.size(), preview.c_str());
                std::fflush(stderr);
            }
            {
                size_t ak = pl.find("\"app_cert\"");
                if (ak != std::string::npos) {
                    size_t colon = pl.find(':', ak);
                    if (colon != std::string::npos) {
                        size_t i = colon + 1;
                        mini_json::skip_ws(pl, i);
                        if (i < pl.size() && pl[i] == '"') {
                            std::string cert;
                            if (mini_json::parse_string(pl, i, cert)) record_app_cert_pem(cert);
                        }
                    }
                }
            }
            auto extract_seq = [&](const std::string& json) -> std::string {
                const std::string key = "\"sequence_id\":\"";
                size_t sp = json.find(key);
                if (sp == std::string::npos) return {};
                sp += key.size();
                size_t ep = json.find('"', sp);
                return ep == std::string::npos ? std::string() : json.substr(sp, ep - sp);
            };
            std::string pem_json;
            pem_json.reserve(printer_cert_pem.size() + 64);
            for (char c : printer_cert_pem) {
                if (c == '\n') { pem_json += "\\n"; }
                else if (c == '"') { pem_json += "\\\""; }
                else { pem_json += c; }
            }
            static const char kSyntheticReport[] =
                "{\"print\":{\"command\":\"push_status\",\"sequence_id\":\"0\","
                "\"result\":\"success\",\"fun\":\"4035FF1AFFF9CB7\",\"fun2\":\"1177\","
                "\"cfg\":\"401C5FC298\",\"aux\":\"2001004\",\"stat\":\"600248000\","
                "\"sec_link\":1,\"online\":{\"ahb\":true,\"rfid\":true,\"version\":7},"
                "\"home_flag\":0,\"mc_print_stage\":\"1\"}}";
            if (pl.find("\"app_cert_list\"") != std::string::npos) {
                std::string reply =
                    "{\"security\":{\"command\":\"app_cert_list\",\"cert_ids\":[]}}";
                if (mqtt_publish(ssl, report_topic, reply)) {
                    std::fprintf(stderr,
                        "[fake-printer] app_cert_list reply (%zu bytes) -> %s\n",
                        reply.size(), report_topic.c_str());
                    std::fflush(stderr);
                }
            } else if (pl.find("app_cert") != std::string::npos ||
                       pl.find("cert_request") != std::string::npos ||
                       topic == security_topic) {
                std::string seq = extract_seq(pl);
                if (seq.empty()) seq = "0";
                std::string cr_payload =
                    "{\"security\":{\"command\":\"app_cert_install\","
                    "\"result\":\"SUCCESS\",\"reason\":\"success\",\"err_code\":0,"
                    "\"sequence_id\":\"" + seq + "\","
                    "\"dev_id\":\"" + dev_id + "\","
                    "\"printer_cert\":\"" + pem_json + "\"}}";
                if (mqtt_publish(ssl, report_topic, cr_payload)) {
                    std::fprintf(stderr,
                        "[fake-printer] cert_report injected (%zu bytes seq=%s) -> %s\n",
                        cr_payload.size(), seq.c_str(), report_topic.c_str());
                    std::fflush(stderr);
                    if (!cert_sent) {
                        cert_sent = true;
                        std::lock_guard<std::mutex> lk(mu);
                        cv.notify_all();
                    }
                }
            }
            if (pl.find("\"pushall\"") != std::string::npos) {
                mqtt_publish(ssl, report_topic, kSyntheticReport);
                std::fprintf(stderr, "[fake-printer] pushed synthetic report for pushall\n");
                std::fflush(stderr);
            }
            if ((hdr & 0x06) == 0x02 && body.size() >= (size_t)(2 + tlen + 2)) {
                uint16_t pid = ((uint16_t)body[2+tlen] << 8) | body[3+tlen];
                uint8_t puback[4] = {0x40, 0x02,
                    (uint8_t)(pid >> 8), (uint8_t)(pid & 0xff)};
                ssl_write_all(ssl, puback, 4);
            }
        } else if (type == 12) {  // PINGREQ
            uint8_t pingresp[2] = {0xd0, 0x00};
            ssl_write_all(ssl, pingresp, 2);
        } else if (type == 14) {  // DISCONNECT
            std::fprintf(stderr, "[fake-printer] client MQTT DISCONNECT\n");
            std::fflush(stderr);
            break;
        } else {
            std::fprintf(stderr, "[fake-printer] packet type=%u body=%zu\n",
                         unsigned(type), body.size());
            std::fflush(stderr);
        }
    }
    std::fprintf(stderr, "[fake-printer] client loop ended (cert_sent=%d)\n",
                 cert_sent ? 1 : 0);
    std::fflush(stderr);
}

void FakePrinterBroker::accept_loop() {
    {
        std::lock_guard<std::mutex> lk(mu);
        ready = true;
    }
    cv.notify_all();
    while (srv_fd >= 0) {
        struct sockaddr_in peer{};
        socklen_t plen = sizeof(peer);
        int fd = accept(srv_fd, (sockaddr*)&peer, &plen);
        if (fd < 0) break;
        active_fd.store(fd);
        SSL* ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        if (SSL_accept(ssl) == 1) {
            std::fprintf(stderr, "[fake-printer] TLS accepted from %s\n",
                         inet_ntoa(peer.sin_addr));
            std::fflush(stderr);
            handle_client(ssl);
        } else {
            unsigned long e = ERR_get_error();
            char ebuf[256];
            ERR_error_string_n(e, ebuf, sizeof(ebuf));
            std::fprintf(stderr, "[fake-printer] TLS handshake failed: %s\n", ebuf);
            std::fflush(stderr);
        }
        SSL_free(ssl);
        close(fd);
        active_fd.store(-1);
    }
}

bool fake_broker_wait_cert(FakePrinterBroker& b, int timeout_ms) {
    std::unique_lock<std::mutex> lk(b.mu);
    return b.cv.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                         [&b]{ return b.cert_sent; });
}
