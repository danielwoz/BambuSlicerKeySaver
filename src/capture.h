#pragma once
#include <atomic>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>
#include <sys/types.h>
#include "logging.h"
#include "version.h"

// ===========================================================================
// Capture module: recover RSA signing key material by observing the
// networking plugin's signing workers and caller stack.
// ===========================================================================

// Result of a capture run.
struct CaptureResult {
    bool ok = false;
    std::vector<uint8_t> stream;
    int total_traps = 0;
    int sign_cycles = 0;  // 256-byte chunks observed
    // RSA key material recovered from worker exponentiation shares. Each
    // field is a 256-byte big-endian integer (leading zero padding).
    bool have_exponent = false;
    std::vector<uint8_t> N_be;
    std::vector<uint8_t> p_be;
    std::vector<uint8_t> q_be;
    std::vector<uint8_t> d_be;
    std::vector<uint8_t> dp_be;
    std::vector<uint8_t> dq_be;
    // Decrypted BambuNetworkEngine.conf JSON blob(s) recovered from the
    // plugin's writable memory while attached (see scan_for_conf_json).
    std::vector<std::string> conf_candidates;
    // The fixed AES key that decrypts BambuNetworkEngine.conf, recovered from
    // plugin memory at runtime (empty if not found). Never hardcoded.
    std::vector<uint8_t> conf_key;
    // The fixed AES key that decrypts debug_network_*.log.enc, recovered from
    // plugin memory at runtime (empty if not found). Never hardcoded.
    std::vector<uint8_t> log_key;
};

// Memory map info for the plugin .so.
struct PluginMapInfo {
    uint64_t file_lo = 0;       // start of file-backed r-xp (lowest)
    uint64_t file_hi = 0;       // end   of file-backed r-xp
    uint64_t arena2_lo = 0;     // start of contiguous anonymous r-xp arena
    uint64_t arena2_hi = 0;     // end   of contiguous anonymous r-xp arena
};

// openat supervisor globals — defined in capture.cpp.
extern int g_openat_notif_fd;
extern int g_openat_notif_pipe_rd;
extern std::atomic<bool> g_notif_stop_flag;
extern std::thread g_notif_thread;
extern std::atomic<pid_t> g_libbambu_seen_pid;
extern std::string g_plugin_path_detect;

// openat supervisor thread — called from main.cpp to start the thread.
void openat_supervisor_thread(int notif_fd, std::atomic<bool>* stop_flag);
// Stops and joins the supervisor thread (idempotent).
void stop_openat_supervisor();

// Main entry point: sample an existing daemon process and recover the signing
// exponent and RSA factors.
CaptureResult drive_capture_attach(pid_t target,
                                   const std::string& plugin_path,
                                   int timeout_s,
                                   bool require_bytes,
                                   const VersionProfile* ver = nullptr);
