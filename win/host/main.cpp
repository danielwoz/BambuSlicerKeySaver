// One-click Windows extractor for the Bambu slicer RSA-2048 key.
//
// Mirrors the Linux tool's flow but uses the Windows-native method: the plugin
// is loaded in-process (host verification satisfied by the shim), driven to
// materialise its decrypted RSA key into the heap by signing against a LOCAL fake
// printer, then the key is recovered by a blind heap sweep + primality test and
// validated against embedded public signing envelopes. No real printer required.
//
//   bambu_host [--plugin <dll>] [--out <file>] [--dev-id <id>]
//              [--cert-dir <dir>] [--broker <exe>] [--attempts N]
//
// With no --plugin, the DLL is downloaded from the Bambu CDN (same endpoint and
// version as the Linux daemon; see src/plugin_source.h) and cached.

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#include "shim/verify_fake.hpp"
#include "bambu/BambuNetworkingPluginHandle.hpp"
#include "host/plugin_fetch.hpp"
#include "host/test_envelopes.h"
#include "host/verdict_flip.hpp"
#include "host/aes_tap.hpp"
#include "host/instr_cb.hpp"
#include "host/death_diag.hpp"
#include "host/cpu_probe.hpp"
#include "host/expshare.hpp"
#include "bambu_config.h"
#include "output.h"
#include "reconstruct.h"
#include "bigint.h"
#include "host/capture_ui.h"
#include "host/progress.hpp"
#include "appcert_recover.h"
#include "plugin_source.h"
#include "host/bambu_locate.hpp"
#include "host/printer_leaf_cert.hpp"

using Slic3r::bambu::BambuNetworkingPluginHandle;
using Slic3r::bambu::PluginHandleConfig;

namespace bbl { int find_log_key(const char* logpath, const char* keyout = nullptr); int find_config_key(const char* confpath, const char* outpath); }
namespace bbl { int run_get_app_cert(const char* conf_path, const char* config_key,
                                     const char* app_identity, const char* out_dir, const char* api_host); }
namespace bbl { std::string scan_app_identity(); }
// In-process fake-printer broker (win/broker/fake_broker2.cpp), folded into the
// host so it ships as a single binary. Declared at global scope so the anon-
// namespace helpers below bind to the real (external-linkage) definitions.
namespace bbl_broker { int serve(unsigned short port, const char* dev_id, const char* cert_out, const char* key_out); void stop();
                      void set_printer_cert_pem(const std::string& pem); std::string app_cert_pem();
                      std::string printer_ca_pem(); }

// Verification push-site frames captured by the plugin-message callback on the
// first 'unsigned_studio' push (defined in BambuNetworkingPluginHandle.cpp).
namespace Slic3r { namespace bambu {
extern std::vector<unsigned long long> g_unsigned_studio_plugin_frames;
extern bool g_unsigned_studio_captured;
}}

namespace {

const char* arg_value(int argc, char** argv, const char* key, const char* dflt) {
    for (int i = 1; i + 1 < argc; ++i)
        if (std::strcmp(argv[i], key) == 0) return argv[i + 1];
    return dflt;
}
bool has_flag(int argc, char** argv, const char* key) {
    for (int i = 1; i < argc; ++i) if (!std::strcmp(argv[i], key)) return true;
    return false;
}










// The signing trigger driven continuously by blind_extract's background thread.
// install_device_cert makes the plugin decrypt + use the slicer RSA key, which
// materialises p/q/dp/dq/d/N in the heap.
struct SignCtx { BambuNetworkingPluginHandle* h; std::string dev; };
void trigger_fn(void* p) {
    auto* s = static_cast<SignCtx*>(p);
    s->h->set_user_selected_machine(s->dev);
    // install_device_cert arms the enc_msg gate and drives the slicer-key path;
    // the gcode_file print command is the privileged signed command. NOTE: on
    // this build the plugin rejects print.* with rc=-2 headless.
    s->h->install_device_cert(s->dev, false);
    // The slicer key is exercised only by a PRIVILEGED print.* command whose
    // param is encrypted (param->param_enc) and then RSA-signed. `gcode_line`
    // (M105) is NOT signed. The Linux LanUplink uses a
    // print.command=gcode_file referencing a NON-EXISTENT file (no real print
    // starts, but the plugin still builds the encrypted+signed envelope, which
    // decrypts+uses the RSA private key). Mirror it exactly.
    static unsigned long seq = 100000;
    unsigned long long r = ((unsigned long long)std::rand() << 32) ^
                           ((unsigned long long)std::rand() << 16) ^ (unsigned long long)seq;
    char fname[80];
    std::snprintf(fname, sizeof(fname), "net_nonexistent_%016llx.gcode.3mf", r);
    // The signing trigger: print.command=ams_filament_setting. This exercises the
    // slicer RSA key. No file, no FTPS. gcode_file does not sign; this command
    // does.
    (void)fname;
    char buf[512];
    std::snprintf(buf, sizeof(buf),
        "{\"print\":{\"command\":\"ams_filament_setting\",\"sequence_id\":\"%lu\","
        "\"ams_id\":0,\"slot_id\":0,\"tray_id\":0,\"tray_info_idx\":\"GFL96\","
        "\"setting_id\":\"PFB67E5CD6E2C7C7B5\",\"tray_color\":\"%s\","
        "\"nozzle_temp_min\":190,\"nozzle_temp_max\":240,\"tray_type\":\"PLA\"}}",
        seq++, (seq & 1) ? "FF00FFAA" : "0000FFAA");
    int rc = s->h->send_message_to_printer(s->dev, buf, 1);
    if ((seq % 30) == 0)
        std::fprintf(stderr, "[host] trigger ams_filament_setting seq=%lu send rc=%d\n", seq, rc);
}

// Send only the signed print command. install_device_cert is called once at
// setup: calling it before every command makes the plugin re-request the device
// certificate, which clears its verified state when the fake broker sends
// cert_report only once.
void trigger_sign_only(void* p) {
    auto* s = static_cast<SignCtx*>(p);
    static unsigned long seq = 110000;
    char buf[512];
    std::snprintf(buf, sizeof(buf),
        "{\"print\":{\"command\":\"ams_filament_setting\",\"sequence_id\":\"%lu\","
        "\"ams_id\":0,\"slot_id\":0,\"tray_id\":0,\"tray_info_idx\":\"GFL96\","
        "\"setting_id\":\"PFB67E5CD6E2C7C7B5\",\"tray_color\":\"%s\","
        "\"nozzle_temp_min\":190,\"nozzle_temp_max\":240,\"tray_type\":\"PLA\"}}",
        seq++, (seq & 1) ? "FF00FFAA" : "0000FFAA");
    (void)s->h->send_message_to_printer(s->dev, buf, 1);
}

// Case-insensitive substring search.
bool contains_ci(const std::string& hay, const std::string& needle) {
    if (needle.empty()) return true;
    auto it = std::search(hay.begin(), hay.end(), needle.begin(), needle.end(),
        [](char a, char b){ return std::tolower((unsigned char)a) == std::tolower((unsigned char)b); });
    return it != hay.end();
}

// Extract a short window around the first case-insensitive occurrence of `needle`.
std::string window_around(const std::string& hay, const std::string& needle, size_t pad) {
    auto it = std::search(hay.begin(), hay.end(), needle.begin(), needle.end(),
        [](char a, char b){ return std::tolower((unsigned char)a) == std::tolower((unsigned char)b); });
    if (it == hay.end()) return {};
    size_t pos = (size_t)(it - hay.begin());
    size_t s = pos > pad ? pos - pad : 0;
    size_t e = std::min(hay.size(), pos + needle.size() + pad);
    return hay.substr(s, e - s);
}

// Fetch the account's cloud device list via the plugin's HTTPS bindpath and
// report whether the target serial appears + its online/bind status. This is
// the authoritative check for "is the H2S cloud-online and bound to this
// account", which the plugin requires before it will route+sign a command via
// the cloud relay.
struct PrintInfoResult {
    bool  called      = false;
    bool  ok          = false;   // plugin returned success (http 2xx)
    unsigned http_code = 0;
    bool  serial_seen = false;
    bool  online      = false;   // "online":true near the serial (best-effort)
    std::string body;
};

PrintInfoResult probe_print_info(BambuNetworkingPluginHandle& handle,
                                 const std::string& serial) {
    PrintInfoResult r;
    r.called = true;
    unsigned http = 0;
    std::string body;
    // The plugin performs a blocking HTTPS GET to the Bambu cloud
    // (api.bambulab.com /v1/iot-service/api/user/bind). Retry a few times to
    // ride out transient failures (the cloud is shared with another agent).
    for (int attempt = 0; attempt < 4; ++attempt) {
        http = 0; body.clear();
        r.ok = handle.get_user_print_info(&http, &body);
        r.http_code = http;
        r.body = body;
        std::fprintf(stderr, "[print-info] attempt %d: ok=%d http_code=%u body_len=%zu\n",
                     attempt, (int)r.ok, http, body.size());
        if (r.ok && !body.empty()) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    }
    // Dump the (possibly large) body so the device list is visible.
    if (!r.body.empty()) {
        std::fprintf(stderr, "[print-info] --- body begin ---\n%.*s\n[print-info] --- body end ---\n",
                     (int)std::min<size_t>(r.body.size(), 8000), r.body.c_str());
    }
    if (!serial.empty() && contains_ci(r.body, serial)) {
        r.serial_seen = true;
        std::string win = window_around(r.body, serial, 200);
        std::fprintf(stderr, "[print-info] serial %s FOUND in device list; context:\n  %s\n",
                     serial.c_str(), win.c_str());
        // Best-effort online detection: the cloud device-list uses "dev_online".
        if (contains_ci(win, "\"dev_online\":true") || contains_ci(win, "\"dev_online\": true") ||
            contains_ci(win, "\"online\":true")     || contains_ci(win, "\"online\": true"))
            r.online = true;
        std::fprintf(stderr, "[print-info] serial online (best-effort) = %d\n", (int)r.online);
    } else if (!serial.empty()) {
        std::fprintf(stderr, "[print-info] serial %s NOT found in device list "
                     "(device not bound to this account, or list not returned)\n",
                     serial.c_str());
    }
    return r;
}


// --- In-process fake-printer broker -------------------------------------------
// The broker (win/broker/fake_broker2.cpp) is compiled into this host and run on
// a background thread, so the tool ships as a SINGLE binary -- no fake_broker2.exe
// to locate or bundle. serve() blocks until stop() closes its listen socket;
// start_broker() launches it, stop_broker() stops + joins it. Teardown is
// idempotent (safe to call at any of the several capture-path exit points).
static std::thread g_broker_thread;

static bool start_broker(const char* dev_id, const std::string& cert_out) {
    std::string dev  = dev_id ? dev_id : "";
    std::string cert = cert_out;
    g_broker_thread = std::thread([dev, cert]() {
        bbl_broker::serve(8883, dev.c_str(), cert.c_str(), nullptr);
    });
    std::fprintf(stderr, "[host] fake printer (broker) running in-process on 127.0.0.1:8883\n");
    return true;
}
static void stop_broker() {
    bbl_broker::stop();
    if (g_broker_thread.joinable()) g_broker_thread.join();
}

std::string exe_dir() {
    char buf[MAX_PATH];
    GetModuleFileNameA(nullptr, buf, MAX_PATH);
    std::string s(buf);
    size_t p = s.find_last_of("\\/");
    return p == std::string::npos ? std::string(".") : s.substr(0, p);
}

bool exists(const std::string& p) {
    return GetFileAttributesA(p.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// Walk up from `start`, returning the first existing `start/.../rel`.
std::string find_up(std::string start, const char* rel, int levels) {
    for (int i = 0; i <= levels; ++i) {
        std::string cand = start + "\\" + rel;
        if (exists(cand)) return cand;
        size_t p = start.find_last_of("\\/");
        if (p == std::string::npos) break;
        start = start.substr(0, p);
    }
    return {};
}

static bool env_set(const char* k) {
    char b[8]; return GetEnvironmentVariableA(k, b, sizeof b) > 0;
}

// Locate (or, when allowed, download) a genuine Bambu Studio and point the
// verification shim at its signed binaries via BBL_GENUINE_EXE/DLL. Child
// workers inherit those env vars. Returns the located installation (ok()==false
// if none was found / downloaded).
static bbl::BambuStudio resolve_bambu(bool allow_download,
                                      const std::function<void(const char*)>& status = {}) {
    bbl::BambuStudio b = allow_download ? bbl::ensure_bambu_studio(true, status)
                                        : bbl::locate_bambu_studio();
    if (b.ok()) {
        if (!env_set("BBL_GENUINE_EXE")) SetEnvironmentVariableA("BBL_GENUINE_EXE", b.exe.c_str());
        if (!b.dll.empty() && !env_set("BBL_GENUINE_DLL"))
            SetEnvironmentVariableA("BBL_GENUINE_DLL", b.dll.c_str());
    }
    return b;
}

// Terminate every process with image name `image` except our own PID. The capture
// supervisor uses this to clear stragglers (previous worker + broker) so each
// attempt starts clean (each attempt wants a fresh plugin map).
void kill_by_name(const char* image) {
    DWORD self = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32 pe{}; pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            if (pe.th32ProcessID != self && _stricmp(pe.szExeFile, image) == 0) {
                HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
                if (h) { TerminateProcess(h, 1); CloseHandle(h); }
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
}
std::string abspath(const std::string& p) {
    char full[MAX_PATH];
    DWORD n = GetFullPathNameA(p.c_str(), MAX_PATH, full, nullptr);
    return (n > 0 && n < MAX_PATH) ? std::string(full) : p;
}

// Resolve the plugin DLL: explicit --plugin, else a cached/downloaded copy of
// the supported version, else an installed BambuStudio DLL only when it matches
// the supported build. If no supported copy exists it downloads one from the
// Bambu CDN automatically.
static std::string resolve_plugin_path(
    int argc, char** argv, bool auto_download = true,
    const std::function<void(std::uint64_t, std::uint64_t)>& on_progress = {}) {
    std::string plugin = arg_value(argc, argv, "--plugin", "");
    if (!plugin.empty()) return plugin;

    const std::string version = arg_value(argc, argv, "--plugin-version", "");
    std::string cached = bbl::cached_plugin_path(version);
    if (!cached.empty() && exists(cached)) return cached;

    std::string installed;
    if (const char* ad = std::getenv("APPDATA")) {
        std::string cand = std::string(ad) + "\\BambuStudio\\plugins\\bambu_networking.dll";
        if (exists(cand)) installed = cand;
    }
    if (!installed.empty() && bbl::plugin_file_matches_version(installed, version))
        return installed;

    if (auto_download) {
        std::string dl = bbl::download_plugin_win(version, on_progress);
        if (!dl.empty() && exists(dl)) return dl;
    }
    return installed;
}

// Spawn `cmd` in `work` with stdout+stderr redirected to `logpath`. A capture
// worker parks its own exiting thread (the early process-exit block) so it does not
// terminate cleanly on success; therefore we poll for `success_file` and, once it
// appears, kill the (now idle) worker rather than waiting out timeout_ms. Returns
// 0 if the file was produced, 1 on timeout, -1 on spawn failure.
static int run_worker(const std::string& cmd, const std::string& work,
                      const std::string& logpath, DWORD timeout_ms,
                      const std::string& success_file,
                      const std::function<void()>& on_tick = {}) {
    SECURITY_ATTRIBUTES sa{}; sa.nLength = sizeof(sa); sa.bInheritHandle = TRUE;
    HANDLE hlog = CreateFileA(logpath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    STARTUPINFOA si{}; si.cb = sizeof(si);
    if (hlog != INVALID_HANDLE_VALUE) {
        si.dwFlags |= STARTF_USESTDHANDLES;
        si.hStdError = hlog; si.hStdOutput = hlog; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    }
    PROCESS_INFORMATION pi{}; std::string mut = cmd; int rc = -1;
    if (CreateProcessA(nullptr, mut.data(), nullptr, nullptr, TRUE, 0, nullptr, work.c_str(), &si, &pi)) {
        const DWORD step = 500; DWORD waited = 0; rc = 1;
        for (;;) {
            if (on_tick) on_tick();
            if (WaitForSingleObject(pi.hProcess, step) == WAIT_OBJECT_0) {   // exited on its own
                rc = exists(success_file) ? 0 : 1; break;
            }
            if (on_tick) on_tick();
            waited += step;
            if (exists(success_file)) {                                     // done; worker is parked
                Sleep(400);                                                 // let the file flush
                TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 3000);
                rc = 0; break;
            }
            if (waited >= timeout_ms) {
                TerminateProcess(pi.hProcess, 1); WaitForSingleObject(pi.hProcess, 3000);
                rc = 1; break;
            }
        }
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    } else {
        std::fprintf(stderr, "[auto-capture] failed to spawn worker (err=%lu)\n", GetLastError());
    }
    if (hlog != INVALID_HANDLE_VALUE) CloseHandle(hlog);
    return rc;
}

// A worker's plugin init can hit transient VMProtect instability; retry with a
// fresh process (a lingering broker is cleared between tries) until the artifact
// lands or attempts run out. Returns 0 if the success_file was produced.
static int run_worker_retry(const std::string& cmd, const std::string& work,
                            const std::string& logbase, DWORD timeout_ms,
                            const std::string& success_file, int attempts,
                            const std::function<void()>& on_tick = {}) {
    for (int i = 1; i <= attempts; ++i) {
        if (exists(success_file)) return 0;
        if (on_tick) on_tick();
        kill_by_name("fake_broker2.exe"); Sleep(300);
        std::string logp = (i == 1) ? logbase : logbase + "." + std::to_string(i);
        run_worker(cmd, work, logp, timeout_ms, success_file, on_tick);
        if (exists(success_file)) return 0;
        if (i < attempts)
            std::fprintf(stderr, "[auto-capture]   attempt %d/%d did not land; retrying\n", i, attempts);
    }
    return exists(success_file) ? 0 : 1;
}

// Newest %APPDATA%\BambuStudio\log\debug_network_*.log.enc -- the oracle the
// log-key recovery decrypts against. Returns "" if none. Skips *.dec sidecars.
static std::string newest_debug_log() {
    const char* ad = std::getenv("APPDATA");
    if (!ad) return "";
    std::string dir = std::string(ad) + "\\BambuStudio\\log";
    WIN32_FIND_DATAA fd{};
    HANDLE h = FindFirstFileA((dir + "\\debug_network_*.log.enc").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return "";
    std::string best; FILETIME bt{};
    do {
        std::string nm = fd.cFileName;
        if (nm.size() < 8 || nm.compare(nm.size() - 8, 8, ".log.enc") != 0) continue;  // guard 8.3 matches
        if (CompareFileTime(&fd.ftLastWriteTime, &bt) > 0) { bt = fd.ftLastWriteTime; best = dir + "\\" + nm; }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return best;
}

// Parse the ascii key out of a find_config_key / find_log_key key file
// ("...\nascii: <16 chars>\n..."). Returns "" if not present.
static std::string parse_ascii_key(const std::string& path) {
    std::string s;
    if (FILE* f = std::fopen(path.c_str(), "rb")) {
        char b[512]; size_t n = std::fread(b, 1, sizeof b - 1, f); b[n] = 0; std::fclose(f); s = b;
    }
    size_t p = s.find("ascii:");
    if (p == std::string::npos) return "";
    p = s.find_first_not_of(" \t", p + 6);
    if (p == std::string::npos) return "";
    size_t e = s.find_first_of("\r\n", p);
    return s.substr(p, (e == std::string::npos ? s.size() : e) - p);
}

// Return the plugin version named in a worker log's UNSUPPORTED marker, if any.
static std::string unsupported_plugin_version_in_log(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return "";
    std::string s;
    char b[4096]; size_t n;
    while ((n = std::fread(b, 1, sizeof b, f)) > 0) s.append(b, n);
    std::fclose(f);
    const char* marker = "UNSUPPORTED plugin version ";
    size_t pos = s.find(marker);
    if (pos == std::string::npos) return "";
    pos += std::strlen(marker);
    size_t end = s.find_first_of("\r\n", pos);
    return s.substr(pos, (end == std::string::npos ? s.size() : end) - pos);
}

// ---- Key output publishing -------------------------------------------------
// A recovered key is written into the save location. When a file for that key
// already exists there, the newly recovered bytes are compared with the old
// file: identical content is just rewritten, and a different key first keeps
// the old file as a dated backup ("<name>.<YYYYMMDD><ext>", with "-2", "-3"...
// on same-day collisions) so a previous extraction is never silently lost.
static bool read_bytes_file(const std::string& path, std::string& out) {
    out.clear();
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    char b[8192]; size_t n;
    while ((n = std::fread(b, 1, sizeof b, f)) > 0) out.append(b, n);
    std::fclose(f);
    return true;
}

static std::string dated_backup_path(const std::string& path, const std::string& old_bytes) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char date[16];
    std::snprintf(date, sizeof date, "%04d%02d%02d", st.wYear, st.wMonth, st.wDay);
    size_t slash = path.find_last_of("\\/");
    size_t dot = path.find_last_of('.');
    std::string stem = path, ext;
    if (dot != std::string::npos && (slash == std::string::npos || dot > slash)) {
        stem = path.substr(0, dot);
        ext = path.substr(dot);
    }
    for (int n = 1; n < 1000; ++n) {
        std::string cand = stem + "." + date
                         + (n == 1 ? std::string() : "-" + std::to_string(n)) + ext;
        std::string have;
        if (!read_bytes_file(cand, have) || have == old_bytes) return cand;
    }
    return stem + "." + date + ext;
}

// Keep a dated copy of the file at `dst` when its content differs from `new_bytes`.
static void backup_old_key_file(const std::string& dst, const std::string& new_bytes) {
    std::string oldb;
    if (!read_bytes_file(dst, oldb) || oldb == new_bytes) return;
    std::string bak = dated_backup_path(dst, oldb);
    if (CopyFileA(dst.c_str(), bak.c_str(), FALSE))
        std::fprintf(stderr, "[auto-capture] previous key backed up -> %s\n", bak.c_str());
    else
        std::fprintf(stderr, "[auto-capture] could not back up previous key %s (err=%lu)\n",
                     dst.c_str(), GetLastError());
}

// Publish `src` to `dst`, backing up the old `dst` first when the new key differs.
static bool publish_key_file(const std::string& src, const std::string& dst) {
    std::string newb;
    if (!read_bytes_file(src, newb)) return false;
    backup_old_key_file(dst, newb);
    return CopyFileA(src.c_str(), dst.c_str(), FALSE) != 0;
}

// Same compare-and-back-up rule for key material held in memory.
static bool write_key_file(const std::string& dst, const std::string& data) {
    backup_old_key_file(dst, data);
    FILE* f = std::fopen(dst.c_str(), "wb");
    if (!f) return false;
    if (!data.empty()) std::fwrite(data.data(), 1, data.size(), f);
    std::fclose(f);
    return true;
}

// Full capture (the default action, both in the GUI and on the console). Uses
// what BambuStudio already stores and produces the three artifacts that are in
// use, with no manual configuration and no printer: the config + debug-log AES
// keys (blind, from the running plugin) and the slicer RSA key (printer-free
// exponent-share capture). The legacy cloud app certificate is only fetched
// when --app-cert is given (see stage 3).
int run_auto_capture(int argc, char** argv, const std::string& ed, const CaptureUI* ui) {
    // Optional UI hooks (GUI); no-ops when ui is null (console).
    auto ui_status = [&](const char* t) { if (ui && ui->on_status) ui->on_status(ui->ctx, t); };
    auto ui_result = [&](const char* k, bool ok, const std::string& p) {
        if (ui && ui->on_result) ui->on_result(ui->ctx, k, ok, ok ? p.c_str() : "");
    };
    // --app-cert also fetches the legacy cloud application certificate/key.
    const bool want_app_cert = has_flag(argc, argv, "--app-cert");
    const int total_artifacts = want_app_cert ? 4 : 3;
    // Stage-weighted percentage estimate; in console mode it also prints a
    // periodic progress line to stderr. Tick from the worker's poll loops so
    // progress stays live while plugin/host children are running.
    bbl_progress::ProgressTracker progress(ui, ui == nullptr, want_app_cert);
    auto progress_tick = [&]() { progress.tick(); };
    progress.begin(0);
    ui_status("Preparing supported network plugin…");
    std::string plugin = resolve_plugin_path(
        argc, argv, true,
        [&](std::uint64_t, std::uint64_t) { progress.tick(); });
    if (plugin.empty() || !exists(plugin)) {
        std::fprintf(stderr, "[auto-capture] could not obtain supported network plugin %s\n",
                     plugin_source::kVersion);
        ui_status("Could not obtain the supported BambuStudio network plugin.");
        progress.complete(0);
        progress.finish();
        if (ui && ui->on_done) ui->on_done(ui->ctx, 0);
        return 2;
    }
    // Genuine Bambu Studio supplies the signed binaries (for the plugin's
    // Authenticode check) and the public certs. Locate it, or download the
    // portable package when none is installed, so the tool works on any machine.
    ui_status("Locating Bambu Studio…");
    bbl::BambuStudio bambu = resolve_bambu(/*allow_download=*/true,
        [&](const char* m) { ui_status(m); progress.tick(); });

    ui_status("Checking BambuStudio setup…");
    char self[MAX_PATH] = {0};
    GetModuleFileNameA(nullptr, self, sizeof self);
    // Certificate directory: --cert-dir, then the located Bambu Studio's
    // resources\cert, then the repo's resources\cert for build-tree runs.
    std::string cert;
    if (const char* cert_arg = arg_value(argc, argv, "--cert-dir", nullptr)) {
        if (cert_arg[0] && exists(std::string(cert_arg) + "\\slicer_base64.cer"))
            cert = cert_arg;
    }
    if (cert.empty() && !bambu.cert_dir.empty() &&
        exists(bambu.cert_dir + "\\slicer_base64.cer"))
        cert = bambu.cert_dir;
    if (cert.empty()) {
        std::string cf = find_up(ed, "resources\\cert\\slicer_base64.cer", 6);
        if (cf.empty()) cf = find_up(ed, "win\\resources\\cert\\slicer_base64.cer", 6);
        if (!cf.empty()) cert = cf.substr(0, cf.find_last_of("\\/"));
    }
    if (cert.empty())
        std::fprintf(stderr, "[auto-capture] WARNING: no certificate resources found "
                             "(Bambu Studio not located); slicer capture may fail\n");
    const char* work_arg = arg_value(argc, argv, "--work-dir", nullptr);
    std::string base = work_arg ? std::string(work_arg) : (ed + "\\autocap");
    const char* out_arg = arg_value(argc, argv, "--out", nullptr);
    std::string out_final = out_arg ? std::string(out_arg) : (ed + "\\slicer_key.txt");
    const int max_runs = std::atoi(arg_value(argc, argv, "--attempts", "6"));
    progress.complete(0);

    // Survival env inherited by every spawned worker.
    SetEnvironmentVariableA("BBL_BLOCK_WATCHDOG", "1");
    SetEnvironmentVariableA("BBL_PARK_ALL", "1");
    SetEnvironmentVariableA("BBL_NO_FREEZE", "1");
    SetEnvironmentVariableA("BBL_REARM_MS", "50");
    SetEnvironmentVariableA("BBL_GATE_REGION_MB", "4");
    CreateDirectoryA(base.c_str(), nullptr);
    std::string res = base + "\\out";
    CreateDirectoryA(res.c_str(), nullptr);

    const std::string self_q = "\"" + std::string(self) + "\"";
    const std::string plug_q = " --plugin \"" + plugin + "\"";
    std::string conf_path;
    if (const char* ad = std::getenv("APPDATA"))
        conf_path = std::string(ad) + "\\BambuStudio\\BambuNetworkEngine.conf";

    bool ok_cfg = false, ok_log = false, ok_cert = false, ok_slicer = false;
    const std::string cfg_key_path = res + "\\config_key.txt";
    const std::string log_key_path = res + "\\log_key.txt";
    const std::string aid_path     = res + "\\app_identity.txt";
    const std::string appcert_dir  = res + "\\appcert_out";

    // Populate capture work dirs with certificate material. Workers also stage
    // from the BambuStudio profile when present; these copies supply the bundled
    // public cert and the cloud app cert/CRL recovered in stage 3 when the
    // profile does not contain them.
    auto stage_capture_certs = [&](const std::string& work) {
        CreateDirectoryA(work.c_str(), nullptr);
        std::string certs = work + "\\certs";
        CreateDirectoryA(certs.c_str(), nullptr);
        if (!cert.empty())
            CopyFileA((cert + "\\slicer_base64.cer").c_str(),
                      (work + "\\slicer_base64.cer").c_str(), FALSE);
        CopyFileA((appcert_dir + "\\app_cert.pem").c_str(),
                  (certs + "\\app_cert.pem").c_str(), FALSE);
        CopyFileA((appcert_dir + "\\app_crl.pem").c_str(),
                  (certs + "\\app_crl.pem").c_str(), FALSE);
    };

    // (1) config AES key (network_engine.key): recovered blind from the running
    // plugin, printer-free (fake broker). The conf itself is the decrypt oracle.
    progress.begin(1);
    {
        kill_by_name("fake_broker2.exe"); Sleep(300);
        std::string work = base + "\\cfgkey"; CreateDirectoryA(work.c_str(), nullptr);
        std::string cfg_tmp = work + "\\config_key.txt";
        DeleteFileA(cfg_tmp.c_str());   // a leftover must not count as a fresh recovery
        std::string cmd = self_q + plug_q + " --work-dir \"" + work + "\""
            + " --cloud-settle 4 --find-config-key --out \"" + cfg_tmp + "\"";
        std::fprintf(stderr, "[auto-capture] (1/%d) recovering config AES key (network_engine.key)...\n",
                     total_artifacts);
        ui_status("Recovering config AES key (network_engine.key)…");
        run_worker_retry(cmd, work, work + "\\w.err", 120000, cfg_tmp, 3, progress_tick);
        ok_cfg = exists(cfg_tmp) && publish_key_file(cfg_tmp, cfg_key_path);
        ui_result("Config AES key (network_engine.key)", ok_cfg, cfg_key_path);
    }
    progress.complete(1);

    // (2) debug-log AES key: recovered blind, printer-free, self-contained via the
    // embedded known-plaintext oracle -- no encrypted debug_network log is required,
    // so a clean install still yields the key. If one happens to exist it is passed
    // through so the worker also decrypts it to a sidecar.
    progress.begin(2);
    {
        kill_by_name("fake_broker2.exe"); Sleep(300);
        std::string work = base + "\\logkey"; CreateDirectoryA(work.c_str(), nullptr);
        std::string log_tmp = work + "\\log_key.txt";
        DeleteFileA(log_tmp.c_str());   // a leftover must not count as a fresh recovery
        std::string oracle = newest_debug_log();   // optional: enables the sidecar decrypt only
        std::string logarg = oracle.empty() ? std::string(" --find-log-key")
                                            : (" --find-log-key \"" + oracle + "\"");
        std::string cmd = self_q + plug_q + " --work-dir \"" + work + "\""
            + " --cloud-settle 4" + logarg + " --key-out \"" + log_tmp + "\"";
        std::fprintf(stderr, "[auto-capture] (2/%d) recovering debug-log AES key (embedded oracle)...\n",
                     total_artifacts);
        ui_status("Recovering debug-log AES key…");
        run_worker_retry(cmd, work, work + "\\w.err", 120000, log_tmp, 3, progress_tick);
        ok_log = exists(log_tmp) && publish_key_file(log_tmp, log_key_path);
        ui_result("Debug-log AES key", ok_log, log_key_path);
    }
    progress.complete(2);

    // (3) legacy cloud app cert via get_app_cert (opt-in: --app-cert). Recovers
    // this account's app_identity from the plugin heap (printer-free), then
    // fetches the cert with the token decrypted from the conf. BBL_APP_IDENTITY
    // overrides the heap scan. Not part of the default capture: the current
    // plugin signs with the embedded slicer key recovered in stage 4, not with
    // the legacy app key this fetches.
    if (want_app_cert) {
        progress.begin(3);
        ui_status("Fetching cloud app certificate…");
        std::string aid;
        if (const char* e = std::getenv("BBL_APP_IDENTITY")) if (e[0]) aid = e;
        // The app identity lives in an account login. When the config carries no
        // cloud token the profile is not signed in, so the identity scan cannot
        // succeed and is skipped instead of retried.
        std::string cfgk = parse_ascii_key(cfg_key_path);
        bool signed_in = false;
        if (cfgk.size() == 16 && !conf_path.empty()) {
            std::string tok, uid;
            signed_in = bbl::appcert::load_cloud_token(conf_path, cfgk, tok, uid);
        }
        if (aid.empty() && !signed_in) {
            std::fprintf(stderr, "[auto-capture] (3/4) BambuStudio profile is not signed in "
                         "(no cloud token); skipping app cert\n");
        } else {
            if (aid.empty()) {
                kill_by_name("fake_broker2.exe"); Sleep(300);
                std::string work = base + "\\appid"; CreateDirectoryA(work.c_str(), nullptr);
                // The app identity is materialized in plugin memory only by the
                // legacy 02.08 plugin build; the current build never builds a
                // get_app_cert request. Resolve (download once) the legacy build
                // for the identity scan.
                std::string aid_plugin = bbl::cached_plugin_path(plugin_source::kLegacyIdentityVersion);
                if (aid_plugin.empty()) {
                    std::fprintf(stderr, "[auto-capture] (3/4) downloading legacy plugin %s for the identity scan...\n",
                                 plugin_source::kLegacyIdentityVersion);
                    aid_plugin = bbl::download_plugin_win(plugin_source::kLegacyIdentityVersion,
                        [&](std::uint64_t, std::uint64_t) { progress_tick(); });
                }
                if (aid_plugin.empty()) {
                    std::fprintf(stderr, "[auto-capture] (3/4) legacy plugin unavailable; scanning with the current plugin\n");
                    aid_plugin = plugin;
                }
                std::string cmd = self_q + " --plugin \"" + aid_plugin + "\" --work-dir \"" + work + "\""
                    + " --cloud-settle 6 --find-app-identity --out \"" + aid_path + "\"";
                std::fprintf(stderr, "[auto-capture] (3/4) recovering app_identity from plugin...\n");
                // The identity only exists once the plugin has built a get_app_cert
                // request, which is a settled state rather than a race; a single
                // scan is conclusive and retrying the same scan only costs time.
                run_worker_retry(cmd, work, work + "\\w.err", 120000, aid_path, 1, progress_tick);
                if (FILE* f = std::fopen(aid_path.c_str(), "rb")) {
                    char b[128]; size_t n = std::fread(b, 1, sizeof b - 1, f); b[n] = 0; std::fclose(f); aid = b;
                }
                while (!aid.empty() && (aid.back() == '\n' || aid.back() == '\r' || aid.back() == ' ')) aid.pop_back();
            }
            if (aid.empty()) {
                std::fprintf(stderr, "[auto-capture] (3/4) app_identity not found; skipping app cert "
                             "(set BBL_APP_IDENTITY to force)\n");
            } else if (cfgk.size() != 16) {
                // Use the config (network_engine) AES key recovered blind in stage 1;
                // it decrypts the cloud token out of the conf. Never fall back to a
                // baked-in key -- if stage 1 did not recover it, skip the app cert.
                std::fprintf(stderr, "[auto-capture] (3/4) config key not recovered (stage 1); skipping app key\n");
            } else {
                // Deterministic REST path (default): fetch get_app_cert and DECODE the
                // response blob into the app RSA private key -- no plugin memory scan.
                std::fprintf(stderr, "[auto-capture] (3/4) fetching + decoding app key (get_app_cert REST) for %s...\n", aid.c_str());
                progress.tick();
                auto r = bbl::appcert::recover_from_config(aid, cfgk, conf_path, "");
                progress.tick();
                if (r.ok) {
                    CreateDirectoryA(appcert_dir.c_str(), nullptr);
                    write_key_file(appcert_dir + "\\app_cert.pem",    r.cert_pem);
                    write_key_file(appcert_dir + "\\app_cert_id.txt", r.cert_id);
                    if (!r.crl.empty()) write_key_file(appcert_dir + "\\app_crl.pem", r.crl);
                    write_key_file(appcert_dir + "\\app_key.pem",     r.app_key_pem);
                    ok_cert = !r.app_key_pem.empty();
                    std::fprintf(stderr, "[auto-capture] (3/4) app key recovered (cert_id=%s verified=%s)\n",
                                 r.cert_id.c_str(), r.verified ? "yes" : "no");
                } else {
                    std::fprintf(stderr, "[auto-capture] (3/4) get_app_cert failed (http=%ld): %s\n",
                                 r.http_status, r.error.c_str());
                }
            }
        }
        ui_result("Cloud app key (app_key.pem)", ok_cert, appcert_dir + "\\app_key.pem");
        progress.complete(3);
    }

    // (4) slicer RSA key: the per-installation signing key. Printer-free
    // exponent-share capture driven through the in-process fake printer -- it
    // needs no LAN printer, network, or report file (the broker synthesizes the
    // status report). Each attempt is a fresh process, so one landing suffices.
    progress.begin(4);
    ui_status("Capturing slicer RSA key (this is the slow step)…");
    std::string unsupported_ver;

    // Primary: printer-free exponent-share capture. Probabilistic, so retry
    // across fresh processes. The stepper auto-selects its sampling window from
    // a CPU-speed probe, so this is reliable on fast and slow machines alike.
    {
        std::string dev_pf = bbl_config::detect_last_machine();
        std::fprintf(stderr, "[auto-capture] (%d/%d) printer-free exponent-share capture (primary)\n",
                     want_app_cert ? 4 : 3, total_artifacts);
        for (int i = 1; i <= max_runs && !ok_slicer && unsupported_ver.empty(); ++i) {
            kill_by_name("fake_broker2.exe"); Sleep(300);
            std::string work = base + "\\pfree_" + std::to_string(i);
            stage_capture_certs(work);
            std::string out = work + "\\live_key.txt";
            DeleteFileA(out.c_str());   // a leftover must not count as a fresh capture
            std::string cmd = self_q + plug_q
                + (dev_pf.empty() ? std::string() : (" --dev-id " + dev_pf))
                + " --cert-dir \"" + cert + "\" --work-dir \"" + work + "\" --out \"" + out + "\""
                + " --exp-secs 120 --exp-capture";
            { char sb[128]; std::snprintf(sb, sizeof sb,
                "Capturing slicer RSA key (attempt %d/%d)…", i, max_runs);
              ui_status(sb); }
            std::fprintf(stderr, "[auto-capture] (%d/%d) printer-free exponent-share attempt %d/%d\n",
                         want_app_cert ? 4 : 3, total_artifacts, i, max_runs);
            run_worker(cmd, work, work + "\\cap.err", 180000, out, progress_tick);
            if (exists(out)) {
                publish_key_file(out, out_final);
                publish_key_file(out, res + "\\slicer_key.txt");
                publish_key_file(work + "\\slicer_key.pem", res + "\\slicer_key.pem");
                publish_key_file(work + "\\slicer_pubkey.pem", res + "\\slicer_pubkey.pem");
                ok_slicer = true;
                std::fprintf(stderr, "[auto-capture] *** SLICER KEY CAPTURED (printer-free) -> %s ***\n",
                             out_final.c_str());
            } else {
                unsupported_ver = unsupported_plugin_version_in_log(work + "\\cap.err");
                if (!unsupported_ver.empty()) {
                    std::fprintf(stderr, "[auto-capture] unsupported plugin version %s (need %s); "
                                         "skipping slicer capture\n",
                                 unsupported_ver.c_str(), plugin_source::kVersion);
                } else {
                    std::fprintf(stderr, "[auto-capture] printer-free attempt %d: no key; retrying\n", i);
                }
            }
        }
    }

    if (!unsupported_ver.empty())
        ui_status("Installed BambuStudio plugin version is not supported. Update Bambu Studio to the matching release and try again.");
    ui_result("Slicer RSA key", ok_slicer, out_final);
    progress.complete(4);

    kill_by_name("fake_broker2.exe");
    std::fprintf(stderr,
        "\n[auto-capture] ===== SUMMARY (outputs in %s) =====\n"
        "  slicer RSA key    : %s\n"
        "  config AES key    : %s\n"
        "  debug-log AES key : %s\n",
        res.c_str(),
        ok_slicer ? "OK (slicer_key.txt)"           : "MISSING",
        ok_cfg    ? "OK (config_key.txt)"           : "MISSING",
        ok_log    ? "OK (log_key.txt)"              : "MISSING");
    if (want_app_cert)
        std::fprintf(stderr, "  cloud app key     : %s\n",
                     ok_cert ? "OK (appcert_out\\app_key.pem)" : "MISSING");
    int have = (int)ok_slicer + (int)ok_cfg + (int)ok_log + (want_app_cert ? (int)ok_cert : 0);
    std::fprintf(stderr, "[auto-capture] %d/%d artifacts produced\n", have, total_artifacts);
    progress.finish();
    if (ui && ui->on_done) ui->on_done(ui->ctx, have);
    return (have == total_artifacts) ? 0 : 1;
}

// --calibrate-step-us: find the stepper per-sample window (BBL_HOOK_STEP_US)
// that reliably recovers all ten shares on THIS machine. The capture's sampling
// density depends on how many modular multiplications the CPU completes per
// window, so the best value is CPU-specific. Each trial is a fresh --exp-capture
// child (a fresh process is the only way repeated captures stay reliable); trials
// run sequentially because the in-process broker binds a fixed local port.
int run_calibrate(int argc, char** argv, const std::string& ed) {
    std::string plugin = resolve_plugin_path(argc, argv, true);
    if (plugin.empty() || !exists(plugin)) {
        std::fprintf(stderr, "[calibrate] could not obtain supported plugin %s\n", plugin_source::kVersion);
        return 2;
    }
    // Genuine binaries for the shim (inherited by children) + locate certs.
    resolve_bambu(/*allow_download=*/true);
    std::string cert;
    if (const char* ca = arg_value(argc, argv, "--cert-dir", nullptr))
        if (ca[0] && exists(std::string(ca) + "\\slicer_base64.cer")) cert = ca;
    if (cert.empty()) {
        bbl::BambuStudio b = bbl::locate_bambu_studio();
        if (!b.cert_dir.empty() && exists(b.cert_dir + "\\slicer_base64.cer")) cert = b.cert_dir;
    }

    const char* dev = arg_value(argc, argv, "--dev-id", "");
    std::string dev_auto;
    if (!dev[0]) { dev_auto = bbl_config::detect_last_machine(); if (!dev_auto.empty()) dev = dev_auto.c_str(); }
    if (!dev[0]) dev = "0000000000000";   // broker synthesises a fake printer; any id works

    // Candidate windows (microseconds), ascending.
    std::vector<int> cands;
    {
        std::string csv = arg_value(argc, argv, "--step-us-list", "6,10,16,20,24,32");
        size_t p = 0;
        while (p < csv.size()) {
            size_t c = csv.find(',', p);
            int v = std::atoi(csv.substr(p, c == std::string::npos ? std::string::npos : c - p).c_str());
            if (v > 0) cands.push_back(v);
            if (c == std::string::npos) break;
            p = c + 1;
        }
    }
    if (cands.empty()) { std::fprintf(stderr, "[calibrate] no candidate windows\n"); return 2; }
    std::sort(cands.begin(), cands.end());
    const int rounds   = std::max(1, std::atoi(arg_value(argc, argv, "--cal-rounds", "3")));
    const int per_secs = std::max(60, std::atoi(arg_value(argc, argv, "--exp-secs", "200")));

    const std::string base = std::string(arg_value(argc, argv, "--work-dir",
                                                    (ed + "\\calibrate").c_str()));
    CreateDirectoryA(base.c_str(), nullptr);
    const char* out_arg = arg_value(argc, argv, "--out", nullptr);
    const std::string report = out_arg ? std::string(out_arg) : (base + "\\step_us.txt");

    char self[MAX_PATH] = {0};
    GetModuleFileNameA(nullptr, self, sizeof self);
    const std::string self_q = "\"" + std::string(self) + "\"";
    const std::string plug_q = " --plugin \"" + plugin + "\"";
    const std::string cert_q = cert.empty() ? std::string() : (" --cert-dir \"" + cert + "\"");

    auto file_has_success10 = [](const std::string& path, int* chains_out) -> bool {
        FILE* f = std::fopen(path.c_str(), "rb");
        if (!f) return false;
        std::string s; char b[8192]; size_t n;
        while ((n = std::fread(b, 1, sizeof b, f)) > 0) s.append(b, n);
        std::fclose(f);
        if (chains_out) {
            size_t pos = s.rfind("chains=");
            if (pos != std::string::npos) *chains_out = std::atoi(s.c_str() + pos + 7);
        }
        return s.find("SUCCESS chains=10") != std::string::npos;
    };

    std::fprintf(stderr, "[calibrate] plugin=%s dev=%s cert=%s rounds=%d exp-secs=%d\n",
                 plugin.c_str(), dev, cert.empty() ? "(located-at-runtime)" : cert.c_str(), rounds, per_secs);
    std::fprintf(stderr, "[calibrate] windows(us):");
    for (int us : cands) std::fprintf(stderr, " %d", us);
    std::fprintf(stderr, "\n");

    std::vector<std::pair<int,std::pair<int,int>>> tally;   // us -> (ok,total)
    for (int us : cands) {
        int ok = 0, tot = 0;
        for (int r = 1; r <= rounds; ++r) {
            kill_by_name("fake_broker2.exe"); Sleep(300);
            std::string work = base + "\\us" + std::to_string(us) + "_" + std::to_string(r);
            CreateDirectoryA(work.c_str(), nullptr);
            std::string out = work + "\\live_key.txt";
            char usbuf[16]; std::snprintf(usbuf, sizeof usbuf, "%d", us);
            SetEnvironmentVariableA("BBL_HOOK_STEP_US", usbuf);
            std::string cmd = self_q + plug_q + cert_q
                + " --dev-id " + dev + " --work-dir \"" + work + "\" --out \"" + out + "\""
                + " --exp-secs " + std::to_string(per_secs) + " --exp-capture";
            run_worker(cmd, work, work + "\\cap.err", (DWORD)(per_secs * 1000 + 120000), out);
            int chains = 0;
            bool good = file_has_success10(work + "\\cap.err", &chains);
            ++tot; if (good) ++ok;
            std::fprintf(stderr, "[calibrate] window_us=%d round=%d -> chains=%d %s\n",
                         us, r, chains, good ? "OK" : "fail");
        }
        tally.push_back({us, {ok, tot}});
    }
    SetEnvironmentVariableA("BBL_HOOK_STEP_US", nullptr);
    kill_by_name("fake_broker2.exe");

    // Recommend the LARGEST window that is reliably complete (fewest suspends ->
    // fastest), else the best success ratio.
    std::string table = "window_us  ok/total\n";
    int recommend = 0;
    for (auto it = tally.rbegin(); it != tally.rend(); ++it) {
        char line[64];
        std::snprintf(line, sizeof line, "  %5d    %d/%d\n", it->first, it->second.first, it->second.second);
        table += line;
        if (!recommend && it->second.second >= 1 && it->second.first == it->second.second) recommend = it->first;
    }
    if (!recommend) {
        double bestr = -1.0;
        for (auto& kv : tally) {
            if (kv.second.second <= 0) continue;
            double rr = (double)kv.second.first / kv.second.second;
            if (rr > bestr || (rr == bestr && kv.first > recommend)) { bestr = rr; recommend = kv.first; }
        }
    }
    std::fprintf(stderr, "[calibrate] results:\n%s", table.c_str());
    std::fprintf(stderr, "[calibrate] recommended BBL_HOOK_STEP_US=%d\n", recommend);
    if (FILE* f = std::fopen(report.c_str(), "w")) {
        std::fprintf(f, "# Stepper window calibration for this machine\n");
        std::fprintf(f, "recommended_step_us=%d\n\n%s", recommend, table.c_str());
        std::fprintf(f, "\n# Use it by setting the environment variable before running:\n");
        std::fprintf(f, "#   set BBL_HOOK_STEP_US=%d\n", recommend);
        std::fclose(f);
        std::fprintf(stderr, "[calibrate] report -> %s\n", report.c_str());
    }
    return recommend > 0 ? 0 : 1;
}

}  // namespace

// ---------------------------------------------------------------------------
// Path A: hardware-breakpoint capture of the RSA-CRT exponent bytes (faithful
// port of the Linux src/capture.cpp). Discover the accumulator PC in the
// decrypted plugin code, arm Dr0/Dr7 on all plugin threads via VEH, drive
// continuous signing, collect 256 bytes (two 128-byte CRT halves), then
// reconstruct + validate against the public envelopes / N.
// ---------------------------------------------------------------------------
bool try_reconstruct_and_validate(const std::vector<uint8_t>& stream,
                                  const std::vector<Envelope>& envs,
                                  const char* n_hex, const char* out_path) {
    if (stream.size() < 256) {
        std::fprintf(stderr, "[capA] only %zu captured bytes (<256) -- cannot reconstruct\n",
                     stream.size());
        return false;
    }
    const bn::BigInt N = bn::from_hex(n_hex);
    // Try the 256-byte window in both endiannesses and both half orderings.
    // reconstruct_no_N internally tries both half orderings; we additionally
    // try a fully byte-reversed stream (LE limb order).
    std::vector<std::vector<uint8_t>> variants;
    variants.push_back(stream);                                   // as captured
    { std::vector<uint8_t> r(stream.rbegin(), stream.rend()); variants.push_back(r); }
    // per-half reversal (each 128-byte limb reversed independently)
    { std::vector<uint8_t> h = stream;
      std::reverse(h.begin(), h.begin() + 128);
      std::reverse(h.begin() + 128, h.end());
      variants.push_back(h); }
    for (size_t vi = 0; vi < variants.size(); ++vi) {
        DRecon rec = reconstruct_no_N(variants[vi], 65537, 65537);
        if (!rec.ok) continue;
        bn::BigInt Ncalc = bn::mul(rec.p, rec.q);
        bool n_ok = (bn::BigInt::cmp(Ncalc, N) == 0);
        int ff = -1;
        int passed = validate_envelopes(rec.d, Ncalc, envs, &ff);
        std::fprintf(stderr,
            "[capA] variant %zu: reconstruct ok mode=%s k=%d  N-consistent=%d  "
            "envelopes %d/%zu\n",
            vi, rec.mode.c_str(), rec.k_found, (int)n_ok, passed, envs.size());
        if (n_ok && passed == (int)envs.size()) {
            FILE* kf = std::fopen(out_path, "w");
            if (kf) {
                std::fprintf(kf,
                    "# Slicer RSA-2048 private key - HW-breakpoint capture (Windows, Path A)\n"
                    "N=%s\nE=65537\nd=%s\np=%s\nq=%s\ndp=%s\ndq=%s\n",
                    bn::to_hex_str(Ncalc, false).c_str(), bn::to_hex_str(rec.d, false).c_str(),
                    bn::to_hex_str(rec.p, false).c_str(), bn::to_hex_str(rec.q, false).c_str(),
                    bn::to_hex_str(rec.dp, false).c_str(), bn::to_hex_str(rec.dq, false).c_str());
                std::fclose(kf);
            }
            // Also emit a real PKCS#1 RSA PRIVATE KEY PEM (+ pubkey) via the shared
            // writer (src/output.cpp), byte-identical to the Linux tool's output.
            {
                std::string od(out_path);
                size_t sl = od.find_last_of("/\\");
                std::string pem = (sl == std::string::npos ? std::string()
                                                           : od.substr(0, sl + 1)) + "slicer_key.pem";
                if (write_pem_output(pem, rec, Ncalc))
                    std::fprintf(stderr, "[capA] slicer_key.pem written -> %s\n", pem.c_str());
            }
            std::fprintf(stderr, "[capA] *** KEY RECONSTRUCTED + VALIDATED "
                         "(%d/%zu envelopes, N consistent) -> %s ***\n",
                         passed, envs.size(), out_path);
            return true;
        }
    }
    std::fprintf(stderr, "[capA] captured bytes did not reconstruct to a valid key "
                 "(not the CRT exponent, or partial capture)\n");
    return false;
}

// Prove the capture->reconstruct->validate chain WITHOUT live signing: feed the
// CRT exponent halves (dp||dq, big-endian, 128 bytes each) through the same
// reconstruct+envelope-validate a real capture uses. This isolates "downstream is
// correct" from "the breakpoint has not fired yet". The halves are read at
// runtime from a hex file (dp then dq, 512 hex chars; whitespace ignored) so no
// key material is stored in the source tree. Point BBL_SELFTEST_DPDQ at the file;
// it defaults to "capture_selftest_dpdq.txt" in the working directory. Absent
// input skips the check rather than failing.
bool capture_downstream_selftest(const std::vector<Envelope>& envs, const char* n_hex) {
    const char* envp = std::getenv("BBL_SELFTEST_DPDQ");
    std::string path = (envp && *envp) ? envp : "capture_selftest_dpdq.txt";
    std::string raw;
    if (FILE* f = std::fopen(path.c_str(), "rb")) {
        char buf[4096]; size_t n;
        while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) raw.append(buf, n);
        std::fclose(f);
    }
    std::string hex;
    for (char c : raw)
        if ((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F')) hex.push_back(c);
    if (hex.size() < 512) {
        std::fprintf(stderr, "[capA-selftest] no CRT input at %s "
                     "(set BBL_SELFTEST_DPDQ to a file of dp||dq hex, 512 chars); skipping\n",
                     path.c_str());
        return true;   // input not provided -> skip, not a failure
    }
    auto hx = [](const std::string& h) {
        std::vector<uint8_t> v; for (size_t i = 0; i + 1 < h.size(); i += 2) {
            auto nib = [](char c){ return c<='9'?c-'0':(c|32)-'a'+10; };
            v.push_back((uint8_t)((nib(h[i])<<4)|nib(h[i+1]))); } return v; };
    std::vector<uint8_t> stream = hx(hex.substr(0, 512));   // dp||dq = 256 bytes
    std::fprintf(stderr, "[capA-selftest] feeding %zu CRT bytes through "
                 "reconstruct+validate\n", stream.size());
    return try_reconstruct_and_validate(stream, envs, n_hex, "capture_selftest_key.txt");
}

// ---------------------------------------------------------------------------
// On-disk cache (NOT provisioned by BambuStudio): %APPDATA%/BambuStudio/
// slicer_key.pem is written by a prior successful extraction (this tool or the
// Linux tool), so an already-recovered key can be reused without re-capturing.
// --from-disk re-reads that cached PKCS#1 PEM and re-validates it against the
// embedded public envelopes. It is a convenience for subsequent runs, NOT a
// fresh extraction: if the file is absent, run a live heap capture against the
// running plugin to produce it.
// ---------------------------------------------------------------------------
namespace {

bool read_file_bytes(const std::string& path, std::string& out) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    char buf[8192]; size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) out.append(buf, n);
    std::fclose(f);
    return true;
}

// Read one DER INTEGER (p must point at 0x02); advance p; strip sign byte.
bool der_read_int(const uint8_t*& p, const uint8_t* end, std::vector<uint8_t>& val) {
    if (p >= end || *p != 0x02) return false; ++p;
    if (p >= end) return false;
    size_t len = 0;
    if (*p < 0x80) { len = *p; ++p; }
    else { int nb = *p & 0x7f; ++p; if (nb < 1 || nb > 4 || p + nb > end) return false;
           for (int i = 0; i < nb; i++) len = (len << 8) | *p++; }
    if (p + len > end) return false;
    const uint8_t* v = p; size_t vl = len;
    while (vl > 1 && v[0] == 0x00) { ++v; --vl; }
    val.assign(v, v + vl);
    p += len;
    return true;
}

// Parse PKCS#1 RSAPrivateKey: SEQ { version, n, e, d, p, q, dp, dq, qinv }.
bool parse_rsa_pkcs1_der(const std::vector<uint8_t>& der,
                         bn::BigInt& N, bn::BigInt& D, bn::BigInt& P, bn::BigInt& Q) {
    const uint8_t* p = der.data(); const uint8_t* end = p + der.size();
    if (p >= end || *p != 0x30) return false; ++p;                 // SEQUENCE
    if (p >= end) return false;
    if (*p < 0x80) ++p; else { int nb = *p & 0x7f; ++p; p += nb; } // seq length
    std::vector<std::vector<uint8_t>> ints;
    for (int i = 0; i < 9 && p < end; i++) {
        std::vector<uint8_t> v; if (!der_read_int(p, end, v)) break; ints.push_back(std::move(v));
    }
    if (ints.size() < 6) return false;
    N = bn::from_bytes_be(ints[1].data(), ints[1].size());
    D = bn::from_bytes_be(ints[3].data(), ints[3].size());
    P = bn::from_bytes_be(ints[4].data(), ints[4].size());
    Q = bn::from_bytes_be(ints[5].data(), ints[5].size());
    return true;
}

int run_from_disk(const char* pem_path, const std::vector<Envelope>& envs, const char* out_path) {
    std::fprintf(stderr, "[disk] === on-disk extraction: %s ===\n", pem_path);
    std::string pem;
    if (!read_file_bytes(pem_path, pem)) {
        std::fprintf(stderr, "[disk] cannot read %s (no cached key yet -- run a capture to produce it, or pass --slicer-key)\n", pem_path);
        return 1;
    }
    size_t b = pem.find("-----BEGIN");
    size_t nl = (b == std::string::npos) ? std::string::npos : pem.find('\n', b);
    size_t e = pem.find("-----END");
    if (b == std::string::npos || e == std::string::npos || nl == std::string::npos) {
        std::fprintf(stderr, "[disk] not a PEM file\n"); return 1;
    }
    std::string b64 = pem.substr(nl + 1, e - nl - 1), clean;
    for (char c : b64) if (c != '\n' && c != '\r' && c != ' ' && c != '\t') clean += c;
    std::vector<uint8_t> der;
    if (!base64_decode(clean, der)) { std::fprintf(stderr, "[disk] base64 decode failed\n"); return 1; }
    bn::BigInt N, D, P, Q;
    if (!parse_rsa_pkcs1_der(der, N, D, P, Q)) {
        std::fprintf(stderr, "[disk] DER parse failed (expected PKCS#1 RSA PRIVATE KEY)\n"); return 1;
    }
    std::fprintf(stderr, "[disk] parsed key: N=%d-bit p=%d-bit q=%d-bit\n",
                 N.bit_length(), P.bit_length(), Q.bit_length());
    int ff = -1;
    int passed = validate_envelopes(D, N, envs, &ff);
    if (passed != (int)envs.size()) {
        std::fprintf(stderr, "[disk] key does NOT validate (%d/%zu envelopes, first fail #%d)\n",
                     passed, envs.size(), ff);
        return 1;
    }
    bn::BigInt dp = bn::mod(D, bn::sub(P, bn::BigInt(1)));
    bn::BigInt dq = bn::mod(D, bn::sub(Q, bn::BigInt(1)));
    FILE* kf = std::fopen(out_path, "w");
    if (kf) {
        std::fprintf(kf,
            "# Slicer RSA-2048 private key - re-read from cached slicer_key.pem (Windows)\n"
            "N=%s\nE=65537\nd=%s\np=%s\nq=%s\ndp=%s\ndq=%s\n",
            bn::to_hex_str(N, false).c_str(), bn::to_hex_str(D, false).c_str(),
            bn::to_hex_str(P, false).c_str(), bn::to_hex_str(Q, false).c_str(),
            bn::to_hex_str(dp, false).c_str(), bn::to_hex_str(dq, false).c_str());
        std::fclose(kf);
    }
    std::fprintf(stderr, "[disk] *** KEY EXTRACTED + VALIDATED (%d/%zu envelopes) -> %s ***\n",
                 passed, envs.size(), out_path);
    return 0;
}

}  // namespace

// External entry point for the GUI front-end (win/host/gui.cpp, a separate TU):
// run the full 4-artifact capture with UI callbacks. Defined here so it can
// reach run_auto_capture()/exe_dir() (internal linkage) from within this TU.
int run_capture_with_ui(const CaptureUI* ui) {
    std::string ed = exe_dir();
    char a0[] = "bambu_slicer_key_saver";
    char* argv[] = { a0, nullptr };
    return run_auto_capture(1, argv, ed, ui);
}

int main(int argc, char** argv) {
    // Capture-path logs are written to a redirected file on slow media; buffer
    // them for the run and flush before the final exit.
    static char errbuf[1 << 20];
    static char outbuf[1 << 16];
    const char* unbuf = std::getenv("BBL_UNBUFFERED");
    if (has_flag(argc, argv, "--exp-capture") && !(unbuf && unbuf[0])) {
        std::setvbuf(stderr, errbuf, _IOFBF, sizeof errbuf);
        std::setvbuf(stdout, outbuf, _IOFBF, sizeof outbuf);
    } else {
        std::setvbuf(stderr, nullptr, _IONBF, 0);
    }
    // Bare launch (double-click, no arguments) -> the friendly GUI, which runs the
    // full auto-capture and shows an estimated progress bar, elapsed/normal-range
    // timing, and a per-key success line, hiding the console log. Any argument
    // (a mode flag, or a spawned worker) uses the CLI.
    if (argc == 1) { extern int run_gui(); return run_gui(); }

    const char* out      = arg_value(argc, argv, "--out", "slicer_key_windows.txt");
    const char* dev_id   = arg_value(argc, argv, "--dev-id", "");
    // Auto-detect the device id from BambuStudio.conf when --dev-id is not given,
    // so a logged-in install needs no manual device argument.
    std::string dev_id_auto;
    if (!dev_id[0]) {
        dev_id_auto = bbl_config::detect_last_machine();
        if (!dev_id_auto.empty()) {
            dev_id = dev_id_auto.c_str();
            std::fprintf(stderr, "[host] auto-detected dev-id from BambuStudio.conf: %s\n", dev_id);
        }
    }
    const char* user     = arg_value(argc, argv, "--username", "bblp");
    const char* access   = arg_value(argc, argv, "--access-code", "offline");
    const char* work_arg = arg_value(argc, argv, "--work-dir", ".");
    // The broker writes its self-signed leaf to
    // <work-dir>\printer_trust\printer.cer, which the plugin validates the
    // broker's TLS leaf against. If --work-dir is RELATIVE, the broker (spawned
    // via CreateProcessA, inheriting cwd) resolves a different relative path,
    // never writes printer.cer, TLS fails, and the sign never runs. Force an
    // ABSOLUTE work dir here so this is consistent regardless of the caller.
    std::string work_abs;
    {
        char full[MAX_PATH];
        DWORD wl = GetFullPathNameA(work_arg, MAX_PATH, full, nullptr);
        work_abs = (wl > 0 && wl < MAX_PATH) ? std::string(full) : std::string(work_arg);
    }
    const char* work = work_abs.c_str();
    const int   attempts = std::atoi(arg_value(argc, argv, "--attempts", "8"));
    const std::string ed = exe_dir();

    // --instr-selftest: verify the ProcessInstrumentationCallback DR-register scrub
    // works against a direct-syscall context read, with NO plugin loaded. Runs
    // before death_diag so its exit hooks don't interfere. Confirms the scrub in
    // isolation before arming hardware breakpoints on the real plugin.
    if (has_flag(argc, argv, "--cpu-probe")) {
        double mops = bbl::cpu_probe_mops();
        int us = bbl::auto_step_us();
        std::fprintf(stderr, "[cpu-probe] mops=%.1f auto_step_us=%d\n", mops, us);
        std::printf("mops=%.1f auto_step_us=%d\n", mops, us);
        return 0;
    }
    if (has_flag(argc, argv, "--instr-selftest")) {
        int rc = bbl::instrumentation_selftest();
        std::fprintf(stderr, "[instr-selftest] result rc=%d (%s)\n", rc, rc == 0 ? "PASS" : "FAIL");
        return rc;
    }

    bbl::install_death_diag();   // log WHY the plugin dies: crash / self-terminate / hang

    if (has_flag(argc, argv, "--fetch-plugin")) {
        // Standalone, VISIBLE plugin download, deliberately decoupled from any
        // execution so a download and a run never happen in one process. Prints
        // the cached path on success.
        const char* pv = arg_value(argc, argv, "--plugin-version", "");
        std::fprintf(stderr, "[fetch] downloading plugin%s%s from Bambu CDN...\n",
                     (pv && pv[0]) ? " version " : "", (pv ? pv : ""));
        std::string p = bbl::download_plugin_win(pv ? std::string(pv) : std::string());
        if (p.empty()) { std::fprintf(stderr, "[fetch] FAILED\n"); return 1; }
        std::fprintf(stderr, "[fetch] plugin ready: %s\n", p.c_str());
        std::printf("%s\n", p.c_str());
        return 0;
    }
    if (has_flag(argc, argv, "--calibrate-step-us")) return run_calibrate(argc, argv, ed);
    if (has_flag(argc, argv, "--get-app-cert") || has_flag(argc, argv, "--get-app-key")) {
        // App-key path (no plugin, no memory scan): fetch the Studio app cert from
        // Bambu's cloud and decode the returned key blob into the app RSA private
        // key (bbl::appcert). Runs AFTER the network_engine config key is recovered --
        // by default the config key is read from its standard save location
        // (bbl::appcert::default_config_key_path()); override with --config-key,
        // --config-key-file, or BBL_CONFIG_KEY.
        std::string ck = arg_value(argc, argv, "--config-key", "");
        if (ck.empty()) if (const char* e = std::getenv("BBL_CONFIG_KEY")) ck = e;
        if (ck.empty()) {
            const char* kf = arg_value(argc, argv, "--config-key-file", nullptr);
            if (kf && kf[0]) ck = parse_ascii_key(kf);
        }
        // (an empty ck lets the library fall back to the default saved key file.)
        const char* aid = arg_value(argc, argv, "--app-identity", nullptr);
        if (!aid || !aid[0]) aid = std::getenv("BBL_APP_IDENTITY");
        if (!aid || !aid[0]) {
            std::fprintf(stderr, "[get-app-cert] need --app-identity (recover it with --find-app-identity).\n");
            return 2;
        }
        const std::string conf = arg_value(argc, argv, "--conf", "");
        const std::string api  = arg_value(argc, argv, "--api", "");
        const char* od = arg_value(argc, argv, "--out", "appcert_out");

        auto r = bbl::appcert::recover_from_config(aid, ck, conf, api);
        if (!r.ok) {
            std::fprintf(stderr, "[get-app-cert] FAILED (http=%ld): %s\n", r.http_status, r.error.c_str());
            return 1;
        }
        CreateDirectoryA(od, nullptr);
        const std::string dir(od);
        write_key_file(dir + "\\app_cert.pem",    r.cert_pem);
        write_key_file(dir + "\\app_cert_id.txt", r.cert_id);
        if (!r.crl.empty()) write_key_file(dir + "\\app_crl.pem", r.crl);
        write_key_file(dir + "\\app_key.pem",     r.app_key_pem);
        std::fprintf(stderr,
            "[get-app-cert] *** SUCCESS: cert_id=%s, app_key.pem recovered (verified=%s) -> %s ***\n",
            r.cert_id.c_str(), r.verified ? "yes" : "no", od);
        return 0;
    }
    // Downstream-only proof (no plugin): a correct 256-byte accumulator capture
    // reconstructs + validates the slicer key.
    if (has_flag(argc, argv, "--capture-selftest")) {
        bool ok = capture_downstream_selftest(embedded_test_envelopes(), SLICER_PUBLIC_N_HEX);
        std::fprintf(stderr, "[capA-selftest] %s\n", ok ? "PASS" : "FAIL");
        return ok ? 0 : 1;
    }

    // Reuse a previously-extracted key (no plugin, no printer): re-read the cached
    // slicer_key.pem and self-validate it against the public envelopes. The file
    // is written by a prior capture, NOT by BambuStudio. Default path is
    // %APPDATA%/BambuStudio/slicer_key.pem; override with --slicer-key.
    if (has_flag(argc, argv, "--from-disk") || arg_value(argc, argv, "--slicer-key", nullptr)) {
        std::string keypath = arg_value(argc, argv, "--slicer-key", "");
        if (keypath.empty()) {
            const char* appdata = std::getenv("APPDATA");
            if (appdata) keypath = std::string(appdata) + "\\BambuStudio\\slicer_key.pem";
        }
        return run_from_disk(keypath.c_str(), embedded_test_envelopes(), out);
    }

    // No single-mode flag was given: run the full capture (config, debug-log and
    // slicer keys, plus the legacy cloud app cert when --app-cert is passed) — the
    // same flow the GUI runs. Passing any argument uses the console instead of
    // the window; `--console` is a convenient no-op for that.
    if (!has_flag(argc, argv, "--exp-probe") && !has_flag(argc, argv, "--exp-capture") &&
        !has_flag(argc, argv, "--find-log-key") && !has_flag(argc, argv, "--find-config-key") &&
        !has_flag(argc, argv, "--find-app-identity")) {
        return run_auto_capture(argc, argv, ed, nullptr);
    }

    // 1. Resolve the plugin DLL (--plugin -> installed %APPDATA% DLL -> fetched cache).
    std::string plugin;
    if (has_flag(argc, argv, "--find-app-identity") && !has_flag(argc, argv, "--plugin")) {
        // The app identity is materialized in plugin memory only by the legacy
        // 02.08 plugin build; resolve it for the standalone scan as well.
        plugin = bbl::cached_plugin_path(plugin_source::kLegacyIdentityVersion);
        if (plugin.empty())
            plugin = bbl::download_plugin_win(plugin_source::kLegacyIdentityVersion);
        if (plugin.empty()) plugin = resolve_plugin_path(argc, argv, true);
    } else {
        plugin = resolve_plugin_path(argc, argv, true);
    }
    if (plugin.empty() || !exists(plugin)) {
        std::fprintf(stderr, "[host] could not obtain supported plugin %s; check network access or pass --plugin <path>.\n",
                     plugin_source::kVersion);
        return 2;
    }
    std::fprintf(stderr, "[host] plugin: %s\n", plugin.c_str());

    // 1a. Point the verification shim at a genuine signed Bambu Studio. A worker
    //     inherits BBL_GENUINE_EXE/DLL from the supervisor; a direct CLI run
    //     locates an installed copy here (no download in the worker path).
    bbl::BambuStudio bambu = resolve_bambu(/*allow_download=*/false);

    // 2. Resolve public certificate material: --cert-dir, then the located Bambu
    //    Studio's resources\cert, then the repo's resources\cert (build tree).
    std::string cert_arg = arg_value(argc, argv, "--cert-dir", "");
    std::string cert_src;
    if (!cert_arg.empty() && exists(cert_arg + "\\slicer_base64.cer"))
        cert_src = cert_arg + "\\slicer_base64.cer";
    if (cert_src.empty() && !bambu.cert_dir.empty() &&
        exists(bambu.cert_dir + "\\slicer_base64.cer"))
        cert_src = bambu.cert_dir + "\\slicer_base64.cer";
    if (cert_src.empty()) cert_src = find_up(ed, "resources\\cert\\slicer_base64.cer", 6);
    if (cert_src.empty()) cert_src = find_up(ed, "win\\resources\\cert\\slicer_base64.cer", 6);
    if (cert_src.empty()) {
        std::fprintf(stderr, "[host] cannot find slicer_base64.cer (install Bambu Studio "
                             "or pass --cert-dir <dir with slicer_base64.cer>)\n");
        return 2;
    }
    // Printer CA bundle (printer.cer) comes from the cert dir. The cert_report
    // leaf defaults to the embedded genuine printer leaf -- Bambu Studio does not
    // ship printer_leaf.cer and it cannot be downloaded -- and is overridden by an
    // external printer_leaf.cer when one is present beside the other certs.
    std::string upstream_printer_bundle;
    std::string printer_leaf_pem = bbl_printer_leaf::kPrinterLeafCer;
    std::string printer_leaf_label = "embedded";
    {
        size_t slash = cert_src.find_last_of("\\/");
        std::string cert_dir = (slash == std::string::npos) ? std::string(".") : cert_src.substr(0, slash);
        auto read_all = [](const std::string& p) -> std::string {
            std::string s; FILE* f = std::fopen(p.c_str(), "rb");
            if (f) { char b[8192]; size_t n; while ((n = std::fread(b, 1, sizeof b, f)) > 0) s.append(b, n); std::fclose(f); }
            return s;
        };
        std::string bundle = read_all(cert_dir + "\\printer.cer");
        if (!bundle.empty()) upstream_printer_bundle = bundle;
        std::string leaf = read_all(cert_dir + "\\printer_leaf.cer");
        if (!leaf.empty()) { printer_leaf_pem = leaf; printer_leaf_label = cert_dir + "\\printer_leaf.cer"; }
    }
    bbl_broker::set_printer_cert_pem(printer_leaf_pem);
    std::fprintf(stderr, "[host] cert_report printer certificate: %s\n", printer_leaf_label.c_str());

    // 3. The fake-printer broker is compiled into this binary and started
    //    in-process below (start_broker) -- there is no external fake_broker2.exe
    //    to locate or ship. --broker is accepted but ignored for backward compat.
    (void)arg_value(argc, argv, "--broker", "");

    // 4. Satisfy the plugin's host verification so this host may load it.
    // The full hook set masks debug registers while the verdict-flip
    // breakpoints are active; its startup thread-creation hook stays passive
    // until capture begins.
    std::fprintf(stderr, "[host] installing host-verification shim...\n");
    bbl::install_verify_fake();

    // 5. printer-trust cert dir: keep the REAL (pinned) slicer_base64.cer, and let
    //    the broker drop its self-signed leaf as printer.cer (the LAN device CA the
    //    plugin checks the printer against).
    CreateDirectoryA(work, nullptr);
    std::string trust_dir = std::string(work) + "\\printer_trust";
    CreateDirectoryA(trust_dir.c_str(), nullptr);
    CopyFileA(cert_src.c_str(), (trust_dir + "\\slicer_base64.cer").c_str(), FALSE);
    std::string printer_cer = trust_dir + "\\printer.cer";
    DeleteFileA(printer_cer.c_str());

    // --offline: skip the fake printer entirely (local RSA op still materialises
    // the key). --printer-ip <ip>: connect to a REAL printer instead of the fake
    // broker (the most reliable capture path -- the printer drives real signing).
    if (!dev_id[0]) { std::fprintf(stderr, "error: --dev-id is required (see --help)\n"); return 2; }
    const bool offline = has_flag(argc, argv, "--offline");
    const char* printer_ip = arg_value(argc, argv, "--printer-ip", nullptr);
    const bool use_broker = !offline && !printer_ip;
    bool broker_up = false;
    if (use_broker) {
        if (!start_broker(dev_id, printer_cer)) return 1;
        broker_up = true;
        for (int i = 0; i < 80 && !exists(printer_cer); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (exists(printer_cer)) {
            std::string bundle = bbl_broker::printer_ca_pem() + "\n" + upstream_printer_bundle;
            FILE* pf = std::fopen(printer_cer.c_str(), "wb");
            if (pf) { std::fwrite(bundle.data(), 1, bundle.size(), pf); std::fclose(pf);
                      std::fprintf(stderr, "[host] printer trust bundle written (%zu bytes): %s\n",
                                   bundle.size(), printer_cer.c_str()); }
        }
    } else if (printer_ip) {
        // Real printer: the plugin verifies the printer's TLS leaf against
        // printer.cer (a device-CA bundle). Supply a CA that validates it:
        //   --printer-cert <file>  -> use that file directly as printer.cer
        //                             (e.g. the printer's own leaf, or a CA bundle)
        //   else --cert-dir/<Bambu install>/printer.cer -> genuine device CA
        //         (6.6 KB bundle that chains the real H2S leaf; verified with
        //          openssl verify -CAfile printer.cer <leaf> == OK).
        const char* pcert = arg_value(argc, argv, "--printer-cert", nullptr);
        std::string ca_src;
        if (pcert && exists(pcert)) {
            ca_src = pcert;
        } else if (!cert_arg.empty() && exists(cert_arg + "\\printer.cer")) {
            ca_src = cert_arg + "\\printer.cer";
        } else if (!bambu.cert_dir.empty() && exists(bambu.cert_dir + "\\printer.cer")) {
            ca_src = bambu.cert_dir + "\\printer.cer";
        }
        if (!ca_src.empty() && CopyFileA(ca_src.c_str(), printer_cer.c_str(), FALSE))
            std::fprintf(stderr, "[host] printer device-CA: %s -> printer.cer\n", ca_src.c_str());
        else
            std::fprintf(stderr, "[host] WARNING: no device CA for real printer "
                                 "(TLS verify of printer will fail; give --printer-cert)\n");
    }

    // 6. Env vars the plugin reads (mirror the Linux daemon).
    SetEnvironmentVariableA("BAMBU_NET_RESIGN_MS", "3000");
    SetEnvironmentVariableA("BAMBU_NET_GCODE_CMD_MS", "2000");
    SetEnvironmentVariableA("BAMBU_NET_TARGET_DEV", dev_id);
    SetEnvironmentVariableA("BAMBU_NET_CLOUD_CERT_DIR", trust_dir.c_str());
    SetEnvironmentVariableA("BAMBU_NET_CLOUD_CERT_FILE", "slicer_base64.cer");

    // 6b. Stage the real BambuStudio config into our scratch config dir so the
    //     plugin can LOAD its signing key (slicer_key.pem), OAuth token
    //     (BambuNetworkEngine.conf) + cert id. Without these in config_dir the
    //     plugin has no key to sign with and no login state -> it never enters
    //     the RSA-CRT signing path (so the capture breakpoint never fires).
    //     We copy FROM the real dir so we never write to it. --no-stage disables.
    if (!has_flag(argc, argv, "--no-stage")) {
        CreateDirectoryA(work, nullptr);
        const char* appdata = std::getenv("APPDATA");
        std::string real = appdata ? std::string(appdata) + "\\BambuStudio" : "";
        std::string cfgd = arg_value(argc, argv, "--config-dir", real.c_str());
        const char* files[] = { "slicer_key.pem", "slicer_cert_id.txt",
                                "BambuNetworkEngine.conf", "slicer_base64.cer",
                                "BambuStudio.conf" };
        for (const char* f : files) {
            std::string src = cfgd + "\\" + f, dst = std::string(work) + "\\" + f;
            if (exists(src) && CopyFileA(src.c_str(), dst.c_str(), FALSE))
                std::fprintf(stderr, "[host] staged %s -> config_dir\n", f);
        }
        std::string certs_dst = std::string(work) + "\\certs";
        CreateDirectoryA(certs_dst.c_str(), nullptr);
        const char* cert_files[] = { "certs\\app_cert.pem", "certs\\app_crl.pem" };
        for (const char* f : cert_files) {
            std::string src = cfgd + "\\" + f, dst = std::string(work) + "\\" + f;
            if (exists(src) && CopyFileA(src.c_str(), dst.c_str(), FALSE))
                std::fprintf(stderr, "[host] staged %s -> config_dir\n", f);
        }
        std::string cert_dst = std::string(work) + "\\slicer_base64.cer";
        if (!exists(cert_dst))
            CopyFileA(cert_src.c_str(), cert_dst.c_str(), FALSE);
    }

    // 7. Load + initialise the plugin (full host contract).
    PluginHandleConfig cfg;
    cfg.plugin_path  = plugin;
    cfg.log_dir      = work;
    cfg.config_dir   = work;
    cfg.country_code = "US";
    cfg.cert_dir     = trust_dir;
    cfg.cert_file    = "slicer_base64.cer";

    // 7a. Studio fingerprint: inject the exact host-side X-BBL-* header block that
    //     genuine BambuStudio sets via bambu_network_set_extra_http_header
    //     (BBLCloudServiceAgent::get_extra_header). Makes this host a faithful,
    //     Cloudflare-JA4H-identical Studio for the genuine plugin's cloud REST.
    //     The ABI is a std::map (sorted keys) -> emitted in this order, which is
    //     exactly the genuine Linux-captured order. X-BBL-Executable-Env is NOT
    //     here: on the wire it lands AFTER the plugin's own headers, so it is
    //     plugin/separate, not part of this host map. Values overridable via env;
    //     --no-studio-headers disables (A/B).
    if (!has_flag(argc, argv, "--no-studio-headers")) {
        auto env_or = [](const char* k, const char* d) {
            const char* v = std::getenv(k); return std::string(v && v[0] ? v : d); };
        cfg.extra_http_headers = {
            {"X-BBL-Client-Name",    "BambuStudio"},
            {"X-BBL-Client-Type",    "slicer"},
            {"X-BBL-Client-Version", env_or("BBL_CLIENT_VERSION", "02.09.02.65")},
            {"X-BBL-Device-ID",      env_or("BBL_DEVICE_ID", "887b3544-9221-4b48-9838-cc01c35e6e8d")},
            {"X-BBL-Language",       env_or("BBL_LANGUAGE", "en-US")},
            {"X-BBL-OS-Type",        env_or("BBL_OS_TYPE", "windows")},
            {"X-BBL-OS-Version",     env_or("BBL_OS_VERSION", "10.0.26200")},
        };
        std::fprintf(stderr, "[host] Studio fingerprint: injecting %zu extra headers\n",
                     cfg.extra_http_headers.size());
        for (const auto& kv : cfg.extra_http_headers)
            std::fprintf(stderr, "[host]   %s: %s\n", kv.first.c_str(), kv.second.c_str());
    }

    std::fprintf(stderr, "[host] init plugin handle...\n");
    BambuNetworkingPluginHandle handle(cfg);
    if (!handle.init()) {
        std::fprintf(stderr, "[host] FAIL: handle.init()\n");
        if (broker_up) stop_broker();
        return 1;
    }

    const std::string plugin_ver = handle.plugin_version();
    std::fprintf(stderr, "[host] plugin version: %s\n", plugin_ver.c_str());
    if ((has_flag(argc, argv, "--exp-capture") || has_flag(argc, argv, "--flip-known")) &&
        plugin_ver != plugin_source::kVersion) {
        std::fprintf(stderr,
            "[host] UNSUPPORTED plugin version %s (expected %s)\n",
            plugin_ver.c_str(), plugin_source::kVersion);
        if (broker_up) stop_broker();
        return 2;
    }

    // Wait for the cloud session (login was staged from BambuNetworkEngine.conf).
    // The plugin may gate print.* signing on a live server session.
    for (int i = 0; i < 40 && !handle.is_server_connected(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    std::fprintf(stderr, "[host] after init: login=%d server_connected=%d\n",
                 (int)handle.is_user_login(), (int)handle.is_server_connected());

    // 7b. Fetch the account's cloud device list and report H2S online/bind
    //     status. This is the gate for cloud routing+signing: the plugin will
    //     only sign a command if it routes it via the cloud relay to a
    //     cloud-ONLINE device bound to this account. --dev-serial supplies the
    //     printer's MQTT serial to search for; falls back to
    //     --dev-id. Always run so the extraction log records the status; with
    //     --print-info as the sole action, print + exit.
    if (!has_flag(argc, argv, "--exp-probe") && !has_flag(argc, argv, "--exp-capture")) {
        const char* serial = arg_value(argc, argv, "--dev-serial", dev_id);
        PrintInfoResult pi = probe_print_info(handle, serial ? serial : "");
        std::fprintf(stderr,
            "[host] === get_user_print_info summary: http_code=%u ok=%d "
            "serial_seen=%d online=%d ===\n",
            pi.http_code, (int)pi.ok, (int)pi.serial_seen, (int)pi.online);

    }

    // 8. Connect to the printer (fake broker or real --printer-ip); wait for the
    //    local channel. Skipped entirely in --offline mode.
    if (!offline) {
        const char* ip = printer_ip ? printer_ip : "127.0.0.1";
        // Connect FIRST; the plugin's on_printer_connected callback performs the
        // set_user_selected_machine + install_device_cert once the tunnel is up.
        // (Calling set_user_selected_machine before connect makes the plugin
        //  fail-fast on the local connect.)
        std::fprintf(stderr, "[host] connect_printer(%s)...\n", ip);
        handle.connect_printer(dev_id, ip, user, access, true);
        handle.register_local_message_receiver(dev_id, [](std::string, std::vector<uint8_t>, uint8_t){});
        handle.register_receiver(dev_id, [](std::string, std::vector<uint8_t>, uint8_t){});
        for (int i = 0; i < 120 && !handle.is_local_connected(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            if (i == 39 || i == 79)
                std::fprintf(stderr, "[host] waiting for local connect... (%ds)\n", (i + 1) / 2);
        }
        std::fprintf(stderr, "[host] is_local_connected=%d\n", (int)handle.is_local_connected());
    }
    handle.set_user_selected_machine(dev_id);
    if (has_flag(argc, argv, "--exp-probe") || has_flag(argc, argv, "--exp-capture")) {
        SignCtx pctx{ &handle, dev_id };
        int secs = std::atoi(arg_value(argc, argv, "--probe-secs", "10"));
        pctx.h->set_user_selected_machine(pctx.dev);
        {
            // Wait for the plugin's device-certificate confirmation before
            // driving commands, and retry the install if the local broker
            // response was not accepted (otherwise signing never starts).
            bool installed = false;
            for (int attempt = 0; attempt < 4 && !installed; ++attempt) {
                unsigned before = pctx.h->device_cert_installed_count();
                pctx.h->install_device_cert(pctx.dev, false);
                for (int i = 0; i < 120; ++i) {
                    if (pctx.h->device_cert_installed_count() > before) { installed = true; break; }
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
                if (!installed)
                    std::fprintf(stderr, "[host] device cert install attempt %d not confirmed, retrying\n", attempt + 1);
            }
            std::fprintf(stderr, "[host] device_cert_installed=%d (attempts done)\n", (int)installed);
        }
        for (int i = 0; i < 300 && !Slic3r::bambu::g_unsigned_studio_captured; ++i)
            trigger_sign_only(&pctx);
        auto& fr = Slic3r::bambu::g_unsigned_studio_plugin_frames;
        int armed = bbl::arm_flip_from_frames(fr);
        std::string acert = bbl_broker::app_cert_pem();
        for (int i = 0; i < 100 && acert.empty(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            acert = bbl_broker::app_cert_pem();
        }
        if (acert.empty()) {
            // Keep the signing drive warm while the plugin completes its async
            // app-certificate exchange with the broker.
            for (int i = 0; i < 20 && acert.empty(); ++i) {
                trigger_sign_only(&pctx);
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
                acert = bbl_broker::app_cert_pem();
            }
        }
        if (has_flag(argc, argv, "--exp-capture")) {
            if (acert.empty()) {
                const char* af = arg_value(argc, argv, "--app-cert-file", "");
                if (!af || !af[0]) af = std::getenv("BBL_APP_CERT_PEM_FILE");
                if (af && af[0]) {
                    FILE* cf = std::fopen(af, "rb");
                    if (cf) {
                        char b[8192]; size_t n;
                        while ((n = std::fread(b, 1, sizeof b, cf)) > 0) acert.append(b, n);
                        std::fclose(cf);
                        std::fprintf(stderr, "[exp-capture] app certificate loaded from file %s (%zu bytes)\n",
                                     af, acert.size());
                    }
                }
            }
            int cap_secs = std::atoi(arg_value(argc, argv, "--exp-secs",
                                               arg_value(argc, argv, "--probe-secs", "300")));
            std::fprintf(stderr, "[exp-capture] armed=%d app_cert=%zu bytes secs=%d\n",
                         armed, acert.size(), cap_secs);
            auto r = bbl::capture_exp_shares_and_recover(
                acert, [&]() { trigger_sign_only(&pctx); }, cap_secs, out);
            std::fprintf(stderr, "[exp-capture] %s chains=%d detail=%s out=%s\n",
                         r.ok ? "SUCCESS" : "FAILED", r.chains, r.detail.c_str(), out);
            std::fflush(stderr);
            std::fflush(stdout);
            // The capture's trigger thread can still be inside a blocking plugin
            // send call; terminate the process directly once the key is written
            // rather than waiting for broker/plugin teardown to drain.
            TerminateProcess(GetCurrentProcess(), r.ok ? 0u : 1u);
            return r.ok ? 0 : 1;
        }
        std::fprintf(stderr, "[exp-probe] armed=%d app_cert=%zu bytes\n", armed, acert.size());
        bbl::probe_thread_stacks(acert, [&]() { trigger_sign_only(&pctx); }, secs);
        std::fprintf(stderr, "[exp-probe] done hits=%lld app_cert=%zu\n",
                     bbl::verdict_flip_hits(), bbl_broker::app_cert_pem().size());
        bbl::disarm_verdict_flip();
        if (broker_up) stop_broker();
        return 0;
    }
    // Bring up the cloud MQTT session exactly as BambuStudio does when its
    // window becomes active: connect_server (done in init) -> start_subscribe
    // ("app") -> add_subscribe(dev_list). WITHOUT start_subscribe("app") the
    // plugin's cloud MQTT is not connected, so cloud send_message returns
    // CONNECT_FAILED (-2) and never reaches the RSA-CRT signing path. Then wait
    // for the REAL (plugin) server-connected before publishing.
    int ss_rc = handle.start_subscribe("app");
    std::fprintf(stderr, "[host] start_subscribe(app) rc=%d\n", ss_rc);
    for (int i = 0; i < 60 && !handle.raw_is_server_connected(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        if (i == 19 || i == 39)
            std::fprintf(stderr, "[host] waiting for REAL cloud MQTT connect... (%ds) raw=%d\n",
                         (i + 1) / 2, (int)handle.raw_is_server_connected());
    }
    std::fprintf(stderr, "[host] raw_is_server_connected=%d (wrapped=%d)\n",
                 (int)handle.raw_is_server_connected(), (int)handle.is_server_connected());
    // Subscribe to the device via the CLOUD channel. The slicer signs commands
    // routed through the cloud relay (LAN commands go plaintext with just the
    // access code); a cloud-subscribed device is what puts send_message on the
    // signing path. Requires login=1 + server_connected=1 (staged config).
    int sub_rc = handle.subscribe_device(dev_id);
    std::fprintf(stderr, "[host] subscribe_device(%s) rc=%d\n", dev_id, sub_rc);
    // Diagnostic receiver: log ANY cloud message from the device. A real cloud
    // report proves the device<->plugin cloud channel is live (a precondition
    // for the plugin to accept a publish, i.e. rc != CONNECT_FAILED).
    static std::atomic<int> g_msg_count{0};
    handle.register_receiver(dev_id, [](std::string topic, std::vector<uint8_t> payload, uint8_t) {
        int n = ++g_msg_count;
        if (n <= 12)
            std::fprintf(stderr, "[cloud-rx #%d] topic=%s bytes=%zu head=%.120s\n",
                         n, topic.c_str(), payload.size(),
                         std::string(payload.begin(), payload.end()).c_str());
    });
    handle.install_device_cert(dev_id, false);
    // Wait for the device's cloud MQTT report to arrive AND probe a publish each
    // second so we can see WHEN (if ever) send_message stops returning
    // CONNECT_FAILED. A cloud report means the device topic is live; a probe
    // command_pushall (unprivileged) that returns 0 means the publish path is
    // open, at which point privileged signed commands will materialise the key.
    int settle_s = std::atoi(arg_value(argc, argv, "--cloud-settle", "20"));
    for (int i = 0; i < settle_s; ++i) {
        char probe[160];
        std::snprintf(probe, sizeof(probe),
            "{\"pushing\":{\"command\":\"pushall\",\"sequence_id\":\"%d\"}}", 900000 + i);
        int prc = handle.send_message_to_printer(dev_id, probe, 0);
        std::fprintf(stderr, "[host] cloud settle %ds: pushall probe rc=%d rx_msgs=%d raw_srv=%d\n",
                     i, prc, g_msg_count.load(), (int)handle.raw_is_server_connected());
        std::this_thread::sleep_for(std::chrono::milliseconds(1000));
    }

    // --appcert-dump: get_app_cert has fired during the cloud-settle loop above (each
    // pushall probe over the cloud channel is on the signed-command path). The
    // decrypted app material and its session keys are now resident, so snapshot the
    // plugin's memory (VirtualQuery copy -- no DR, no anti-debug trip). That single
    // snapshot holds the response-blob key R, the session key K, the request, and the
    // response blob together, so all four can be recovered + correlated offline
    // (decode-appcert-blob --dump). Answers "what is R" without reversing its
    // derivation: if R is resident contiguously, the GCM-tag scan finds it.
    // --appcert-hold-secs N: keep firing the signed trigger for N seconds so get_app_cert
    // repeatedly fetches+decrypts. Used with --aes-tap + BBL_AES_DWATCH_SCAN so the data
    // watch has a long window (and repeated decrypts) to arm on the blob and catch a read.
    SignCtx sctx{ &handle, dev_id };
    bool ok = false;   // must default false: a mode that doesn't set it must NOT print a false SUCCESS
    if (has_flag(argc, argv, "--find-log-key")) {
        // Recover the plugin's AES-128-ECB debug-log key from its LIVE memory
        // (it's resident now that the plugin is loaded + connected) via the embedded
        // known-plaintext oracle -- self-contained, no encrypted log file needed.
        // Drive a bit first so the key is materialised; if --find-log-key names a
        // real encrypted log, it is additionally decrypted to a sidecar.
        for (int i = 0; i < 60; ++i) trigger_fn(&sctx);
        const char* lk = arg_value(argc, argv, "--find-log-key", nullptr);
        if (lk && lk[0] == '-') lk = nullptr;   // bare flag -> self-contained (no log file)
        const char* ko = arg_value(argc, argv, "--key-out", nullptr);
        ok = (bbl::find_log_key(lk, ko) == 0);
    } else if (has_flag(argc, argv, "--find-config-key")) {
        // Recover the plugin's AES-128-ECB CONFIG key (network_engine.key)
        // BLIND from live memory, using BambuNetworkEngine.conf
        // as the decryption oracle. The config decrypt runs at plugin init, so no
        // sign/flip/printer is required; drive a few triggers so init has settled.
        for (int i = 0; i < 5; ++i) trigger_fn(&sctx);
        const char* cf = arg_value(argc, argv, "--find-config-key", nullptr);
        if (cf && cf[0] == '-') cf = nullptr;   // bare flag -> default path inside
        // Save to the standard config-key location by default so --get-app-cert finds
        // it with no extra flags; --out overrides.
        std::string cko = arg_value(argc, argv, "--out", "");
        if (cko.empty()) cko = bbl::appcert::default_config_key_path();
        ok = (bbl::find_config_key(cf, cko.c_str()) == 0);
    } else if (has_flag(argc, argv, "--find-app-identity")) {
        // Recover THIS account's app_identity ("GLOF<digits>-<hex...>") from the
        // plugin's live memory. It materialises when the plugin builds a get_app_cert
        // request, so drive the cloud session until it appears (get_app_cert runs
        // upstream of the verification check, so no printer sign is needed). Write it
        // to --out for the app-cert fetch step. No cloud secret is reproduced.
        std::string aid;
        for (int i = 0; i < 60 && aid.empty(); ++i) {
            trigger_fn(&sctx);
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            aid = bbl::scan_app_identity();
        }
        if (!aid.empty()) {
            std::fprintf(stderr, "[app-identity] recovered %s\n", aid.c_str());
            FILE* f = std::fopen(out, "wb");
            if (f) { std::fwrite(aid.data(), 1, aid.size(), f); std::fclose(f); }
            ok = true;
        } else {
            std::fprintf(stderr, "[app-identity] not found in plugin memory\n");
            ok = false;
        }
    }
    if (broker_up) stop_broker();

    const char* what = has_flag(argc, argv, "--find-config-key")  ? "recovered config key (network_engine.key)"
                     : has_flag(argc, argv, "--find-log-key")     ? "recovered debug-log key"
                     : has_flag(argc, argv, "--find-app-identity") ? "recovered app_identity"
                     : "validated slicer key";
    if (ok) std::fprintf(stderr, "[host] *** SUCCESS: %s -> %s ***\n", what, out);
    else    std::fprintf(stderr, "[host] extraction failed\n");
    return ok ? 0 : 1;
}
