// main.cpp — Self-contained RSA-d key saver for libbambu_networking
// Phase 0: if _SELF_PRELOADED not set, write watchdog shim to memfd and re-exec with LD_PRELOAD.

// ---- Embedded assets ----
#include "watchdog_defeat_embed.h"   // watchdog_defeat_embed_so[] + _len

// ---- Phase 0: self-re-exec bootstrap ----
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern char** environ;

static void bootstrap_if_needed(int argc, char** argv) {
    if (getenv("_SELF_PRELOADED")) return;

    int fd = memfd_create("bambu_wd", 0);
    if (fd < 0) { perror("memfd_create"); _exit(1); }

    size_t total = 0;
    while (total < watchdog_defeat_embed_so_len) {
        ssize_t n = write(fd,
            (const char*)watchdog_defeat_embed_so + total,
            watchdog_defeat_embed_so_len - total);
        if (n <= 0) { perror("write shim"); _exit(1); }
        total += (size_t)n;
    }

    char preload_path[64];
    snprintf(preload_path, sizeof(preload_path), "/proc/self/fd/%d", fd);
    setenv("LD_PRELOAD", preload_path, 1);
    setenv("_SELF_PRELOADED", "1", 1);

    execve("/proc/self/exe", argv, environ);
    perror("execve"); _exit(1);
}

#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <sys/prctl.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/limits.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <map>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "vendored/Sha256Portable.hpp"
#include "vendored/BigIntModExp.hpp"
#include "bambu_config.h"

#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/rsa.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/err.h>

// Declaration headers (no definitions).
#include "logging.h"
#include "version.h"
#include "bigint.h"
#include "envelope.h"
#include "capture.h"
#include "reconstruct.h"
#include "output.h"
#include "fake_broker.h"
#include "daemon.h"

// ===========================================================================
// Logging globals (definitions; declared extern in logging.h)
// ===========================================================================
double g_t0 = 0;
bool g_verbose = false;

// ===========================================================================
// CLI parsing
// ===========================================================================
// Resolve the OS-specific BambuStudio user config directory (shared with the
// Windows host, see src/bambu_config.h).
static std::string bambustudio_config_dir() {
    return bbl_config::config_dir();
}

// Best-effort `mkdir -p` of the parent directory of a file path.
static void ensure_parent_dir(const std::string& file_path) {
    auto slash = file_path.rfind('/');
    if (slash == std::string::npos || slash == 0) return;
    const std::string dir = file_path.substr(0, slash);
    std::string acc;
    for (size_t i = 0; i < dir.size(); ++i) {
        acc += dir[i];
        if (dir[i] == '/' && acc.size() > 1) mkdir(acc.c_str(), 0700);
    }
    mkdir(dir.c_str(), 0700);
}

struct Args {
    std::string plugin_path;
    std::string cert_path;
    std::string envelopes_path;
    std::string modulus_n_hex;
    std::string dev_id;
    std::string access_code;
    std::string out_path;   // empty => default to the BambuStudio config dir
    bool verbose              = false;
    int timeout_s             = 60;
    bool  no_envelopes        = false;
};

static void usage_simple(const char* prog) {
    std::fprintf(stderr,
        "usage: %s [options]\n"
        "\n"
        "Optional:\n"
        "  --plugin PATH       libbambu_networking.so path (probes defaults)\n"
        "  --dev-id ID         Device ID (default: last device in BambuStudio.conf,\n"
        "                      or a synthetic placeholder if none is set)\n"
        "  --out PATH          Output path for the PKCS#1 RSA private key PEM\n"
        "                      (default: <BambuStudio config dir>/slicer_key.pem)\n"
        "  --timeout N         Seconds before giving up (default: 120)\n"
        "  --envelopes PATH    envelopes.json for validation (optional)\n"
        "  --verbose           Log every HW BP trap\n"
        "  --help              Show this message\n"
        "\n"
        "Example:\n"
        "  %s\n"
        "  %s --out slicer_key.pem\n",
        prog, prog, prog);
}

// Global daemon PID for signal handler cleanup.
static int g_cleanup_pipe[2] = {-1, -1};
static pid_t g_daemon_pid_atomic = 0;

static void cleanup_signal_handler(int /*sig*/) {
    pid_t dpid = g_daemon_pid_atomic;
    if (dpid > 0) {
        kill(dpid, SIGKILL);
        kill(-dpid, SIGKILL);
    }
    _exit(1);
}

int main(int argc, char** argv) {
    // Phase 0: re-exec with LD_PRELOAD shim if not already done.
    bootstrap_if_needed(argc, argv);

    // Phase 1 from here.
    g_t0 = now_s();

    // Install signal handler to clean up on SIGTERM/SIGINT.
    {
        struct sigaction sa{};
        sa.sa_handler = cleanup_signal_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_RESETHAND;
        sigaction(SIGTERM, &sa, nullptr);
        sigaction(SIGINT,  &sa, nullptr);
    }
    // A closed socket during shutdown must not terminate the process.
    signal(SIGPIPE, SIG_IGN);

    prctl(PR_SET_NAME, "bambustu_main", 0, 0, 0);

    {
        struct rlimit rl{0, 0};
        setrlimit(RLIMIT_CORE, &rl);
    }

    // ---- Parse simplified CLI ----
    Args args;
    args.no_envelopes = true;
    args.timeout_s    = 120;

    bool show_help = false;

    for (int i = 1; i < argc; ++i) {
        std::string s = argv[i];
        auto need = [&](std::string& slot) -> bool {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "missing value for %s\n", s.c_str());
                return false;
            }
            slot = argv[++i];
            return true;
        };
        if      (s == "--plugin")      { if (!need(args.plugin_path)) return 2; }
        else if (s == "--cert")        { if (!need(args.cert_path)) return 2; }
        else if (s == "--out")         { if (!need(args.out_path)) return 2; }
        else if (s == "--envelopes")   {
            if (!need(args.envelopes_path)) return 2;
            args.no_envelopes = false;
        }
        else if (s == "--timeout")     {
            std::string t; if (!need(t)) return 2;
            args.timeout_s = std::atoi(t.c_str());
        }
        else if (s == "--dev-id")      { if (!need(args.dev_id)) return 2; }
        else if (s == "--verbose")     { args.verbose = true; }
        else if (s == "--help" || s == "-h") { show_help = true; }
        else {
            std::fprintf(stderr, "unknown argument: %s\n", s.c_str());
            show_help = true;
        }
    }

    // Synthetic identifiers — no real printer required.
    args.access_code = "offline";
    std::string lan_ip = "127.0.0.1";

    if (show_help) {
        usage_simple(argv[0]);
        return 2;
    }

    // Auto-detect device ID from BambuStudio.conf; when no profile exists, fall
    // back to a synthetic placeholder so the tool runs without flags on a
    // fresh machine.
    if (args.dev_id.empty()) {
        args.dev_id = bbl_config::detect_last_machine();
        if (!args.dev_id.empty()) {
            LOG_I("auto-detected dev_id from BambuStudio.conf: %s", args.dev_id.c_str());
        } else {
            args.dev_id = "000000000000001";
            LOG_I("no BambuStudio profile found; using synthetic dev_id: %s",
                  args.dev_id.c_str());
        }
    }

    g_verbose = args.verbose;

    // Default output location: the OS BambuStudio user config directory.
    if (args.out_path.empty())
        args.out_path = bambustudio_config_dir() + "/slicer_key.pem";

    // Probe plugin path.
    if (args.plugin_path.empty()) {
        args.plugin_path = probe_plugin_path();
        if (args.plugin_path.empty()) {
            args.plugin_path = download_plugin_if_needed();
        }
        if (args.plugin_path.empty()) {
            LOG_E("--plugin: no local plugin found and auto-download failed. "
                  "Install BambuStudio or run with --plugin.");
            return 2;
        }
        LOG_I("plugin (auto): %s", args.plugin_path.c_str());
    }
    g_plugin_path_for_home = args.plugin_path;

    // ---- Identify plugin version from file size ----
    const VersionProfile* ver = identify_version(args.plugin_path);
    double warmup_s = 4.0;
    if (ver) {
        warmup_s = ver->warmup_s;
    }

    LOG_I("bambu_slicer_key_saver");
    LOG_I("mode      : no-printer (fake broker on 127.0.0.1:8883)");
    LOG_I("plugin    : %s", args.plugin_path.c_str());
    LOG_I("out       : %s", args.out_path.c_str());
    LOG_I("timeout   : %ds", args.timeout_s);
    if (ver) {
        LOG_I("version   : %s (size=%lu)", ver->tag, (unsigned long)ver->so_size);
    } else {
        struct stat vst{};
        stat(args.plugin_path.c_str(), &vst);
        LOG_W("version   : UNKNOWN (size=%lu) — using default profile", (unsigned long)(uint64_t)vst.st_size);
    }

    // ---- Locate slicer cert and copy to tmpdir ----
    std::string cert_dir = write_cert_tmpdir(getpid(), args.plugin_path, args.cert_path);
    if (cert_dir.empty()) {
        LOG_E("failed to locate slicer cert — see above for details");
        return 3;
    }
    LOG_I("cert dir  : %s", cert_dir.c_str());

    bn::BigInt N;
    if (!args.modulus_n_hex.empty()) {
        N = bn::from_hex(args.modulus_n_hex);
        if (!N.is_zero())
            LOG_I("--modulus cross-check provided (%d bits)", N.bit_length());
    }

    // ---- Load envelopes if given ----
    std::vector<Envelope> envs;
    if (!args.no_envelopes) {
        std::string body = slurp(args.envelopes_path);
        if (body.empty()) {
            LOG_E("envelopes file empty/missing: %s", args.envelopes_path.c_str());
            return 3;
        }
        if (!mini_json::parse_envelopes(body, envs)) {
            LOG_E("could not parse envelopes JSON");
            return 3;
        }
        LOG_I("envelopes: %zu", envs.size());
    } else {
        LOG_I("envelopes: none (validation skipped)");
    }

    // ---- Start fake printer broker ----
    LOG_I("starting fake TLS MQTT broker on 127.0.0.1:8883");
    FakePrinterBroker fake_broker;
    {
        // The plugin verifies the printer certificate reported during device
        // certificate installation against the Bambu CA chain.
        std::string leaf_path = find_cert_file(args.plugin_path, "printer_leaf.cer");
        if (!leaf_path.empty()) {
            std::string pem = slurp(leaf_path);
            if (!pem.empty()) {
                fake_broker.printer_cert_pem = pem;
                LOG_I("printer certificate: %s", leaf_path.c_str());
            }
        } else {
            LOG_W("printer_leaf.cer not found — device certificate verification may fail");
        }
    }
    if (!fake_broker.start(args.dev_id)) {
        LOG_E("failed to start fake printer broker on port 8883");
        return 4;
    }
    {
        // printer.cer is trust material for the plugin's TLS stack. Prepend
        // the broker's local issuing CA and keep the upstream Bambu CA bundle.
        std::string pcer = cert_dir + "/printer.cer";
        std::string existing;
        FILE* ef = fopen(pcer.c_str(), "rb");
        if (ef) {
            char b[8192]; size_t n;
            while ((n = fread(b, 1, sizeof(b), ef)) > 0) existing.append(b, n);
            fclose(ef);
        }
        int pfd = open(pcer.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (pfd >= 0) {
            std::string bundle = fake_broker.printer_ca_pem + "\n" + existing;
            (void)!write(pfd, bundle.data(), bundle.size());
            close(pfd);
            LOG_I("printer trust bundle written: %s", pcer.c_str());
        }
    }
    g_connect_redirect_so_path = fake_broker.connect_redirect_so_path;
    g_watchdog_v2_so_path      = fake_broker.watchdog_v2_so_path;
    g_allow_ptrace_so_path     = fake_broker.allow_ptrace_so_path;
    g_rdtsc_so_path            = fake_broker.rdtsc_so_path;
    g_fake_printer_port = fake_broker.port;

    // ---- Write daemon binary to memfd ----
    std::string daemon_exe = write_daemon_memfd();
    if (daemon_exe.empty()) {
        LOG_E("failed to write daemon binary to memfd");
        return 4;
    }
    LOG_I("daemon exe: %s", daemon_exe.c_str());

    // ---- Set up H2S home directory ----
    std::string h2s_home = setup_h2s_home(args.dev_id);
    if (h2s_home.empty()) {
        LOG_E("failed to set up H2S home directory");
        return 4;
    }

    // ---- Launch daemon ----
    double daemon_start_ts = now_s();
    std::string daemon_log = cert_dir + "/daemon.log";
    pid_t daemon_pid = launch_daemon(daemon_exe, h2s_home, args.plugin_path,
                                     args.dev_id, args.access_code, lan_ip,
                                     cert_dir, daemon_log);
    if (daemon_pid < 0) {
        LOG_E("failed to launch daemon");
        return 4;
    }
    g_daemon_pid_atomic = daemon_pid;
    LOG_I("daemon launched: PID %d", (int)daemon_pid);
    LOG_I("daemon log: %s", daemon_log.c_str());

    // ---- Read seccomp notif_fd from daemon constructor ----
    if (g_openat_notif_pipe_rd >= 0) {
        struct pollfd pf = { g_openat_notif_pipe_rd, POLLIN, 0 };
#ifdef USE_SECCOMP_UNOTIFY
        int pr = poll(&pf, 1, 3000);
#else
        int pr = poll(&pf, 1, 0);
#endif
        if (pr > 0 && (pf.revents & POLLIN)) {
            int daemon_notif_fd = -1;
            ssize_t nr = read(g_openat_notif_pipe_rd, &daemon_notif_fd, sizeof(int));
            if (nr == sizeof(int) && daemon_notif_fd >= 0) {
                LOG_I("openat: daemon notif_fd=%d (in daemon pid=%d)", daemon_notif_fd, daemon_pid);
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif
                long pidfd = syscall(SYS_pidfd_open, (pid_t)daemon_pid, 0);
                if (pidfd < 0) {
                    LOG_W("pidfd_open(daemon=%d) failed: %s — openat supervisor disabled",
                          daemon_pid, strerror(errno));
                } else {
                    long local_fd = syscall(SYS_pidfd_getfd, (int)pidfd, daemon_notif_fd, 0);
                    close((int)pidfd);
                    if (local_fd < 0) {
                        LOG_W("pidfd_getfd(notif_fd=%d) failed: %s — openat supervisor disabled",
                              daemon_notif_fd, strerror(errno));
                    } else {
                        g_openat_notif_fd = (int)local_fd;
                        LOG_I("openat notif_fd=%d stolen via pidfd_getfd (daemon fd was %d)",
                              (int)local_fd, daemon_notif_fd);
                    }
                }
            } else {
                LOG_W("notif pipe read failed nr=%zd daemon_notif_fd=%d", nr, daemon_notif_fd);
            }
        } else if (pr == 0) {
            LOG_W("notif pipe timeout — openat supervisor disabled");
        } else {
            LOG_W("notif pipe poll failed: %s — openat supervisor disabled", strerror(errno));
        }
        close(g_openat_notif_pipe_rd);
        g_openat_notif_pipe_rd = -1;
    }

    // ---- Start openat supervisor thread ----
    if (g_openat_notif_fd >= 0) {
        LOG_I("starting openat supervisor thread (notif_fd=%d)", g_openat_notif_fd);
        g_notif_stop_flag.store(false, std::memory_order_relaxed);
        int nfd = g_openat_notif_fd;
        g_notif_thread = std::thread([nfd]() {
            openat_supervisor_thread(nfd, &g_notif_stop_flag);
        });
    } else {
        LOG_I("openat supervisor not started (no notif_fd)");
    }
    // Keep the supervisor alive while capture attempts retry; it is stopped
    // when main exits.
    struct OpenatSupervisorGuard {
        ~OpenatSupervisorGuard() { stop_openat_supervisor(); }
    } openat_supervisor_guard;

    // ---- Wait for plugin to be loaded ----
    LOG_I("waiting for libbambu_networking to map (max 90s)...");
    pid_t target_pid = wait_for_libbambu(daemon_pid, args.plugin_path, 90);
    if (target_pid == 0) {
        LOG_E("libbambu_networking never mapped in daemon — bailing");
        LOG_I("daemon log tail:");
        {
            FILE* f = fopen(daemon_log.c_str(), "r");
            if (f) {
                fseek(f, 0, SEEK_END);
                long sz = ftell(f);
                long off = std::max(0L, sz - 4096L);
                fseek(f, off, SEEK_SET);
                char buf[4097];
                size_t n = fread(buf, 1, 4096, f);
                buf[n] = 0;
                fclose(f);
                std::fprintf(stderr, "%s\n", buf);
            }
        }
        kill(daemon_pid, SIGKILL);
        waitpid(daemon_pid, nullptr, 0);
        return 5;
    }
    LOG_I("libbambu mapped in PID %d", (int)target_pid);

    // ---- VMP warm-up ----
    {
        const char* env_delay = std::getenv("BBL_SEIZE_DELAY");
        if (env_delay) {
            double extra_delay = std::atof(env_delay);
            if (extra_delay > 0) {
                LOG_I("BBL_SEIZE_DELAY=%.1fs: letting VMP run untraced (self-test window)...", extra_delay);
                double deadline = now_s() + extra_delay;
                while (now_s() < deadline) {
                    usleep(500 * 1000);
                    if (kill(daemon_pid, 0) != 0) {
                        LOG_E("daemon died during seize delay");
                        return 7;
                    }
                }
                LOG_I("BBL_SEIZE_DELAY elapsed — attaching now");
            }
        } else {
            double elapsed = now_s() - daemon_start_ts;
            if (elapsed < warmup_s) {
                double wait_s = warmup_s - elapsed;
                LOG_I("VMP warm-up: waiting %.1fs (until %.0fs from daemon start)", wait_s, warmup_s);
                while (wait_s > 0.0) {
                    double slice = std::min(wait_s, 2.0);
                    usleep((useconds_t)(slice * 1e6));
                    wait_s -= slice;
                    if (kill(daemon_pid, 0) != 0) {
                        LOG_E("daemon died during warm-up wait");
                        return 7;
                    }
                }
                LOG_I("VMP warm-up complete");
            }
        }
    }

    // ---- Capture signing exponent ----
    LOG_I("capturing signing exponent from PID %d (timeout=%ds)...",
          (int)target_pid, args.timeout_s);

    bool require_bytes = true;
    int capture_attempts = 3;
    if (const char* ca = std::getenv("BBL_CAPTURE_ATTEMPTS")) {
        int v = std::atoi(ca);
        if (v > 0) capture_attempts = v;
    }
    CaptureResult cap;
    for (int attempt = 1; attempt <= capture_attempts; ++attempt) {
        cap = drive_capture_attach(target_pid, args.plugin_path,
                                   args.timeout_s, require_bytes, ver);
        if (cap.ok) break;
        if (attempt < capture_attempts)
            LOG_W("capture attempt %d/%d did not recover the exponent; retrying",
                  attempt, capture_attempts);
    }

    // Write any recovered BambuNetworkEngine.conf plaintext candidates next to
    // the key output (independent of whether the RSA capture succeeded).
    if (!cap.conf_candidates.empty()) {
        std::string dir = args.out_path;
        auto sl = dir.rfind('/');
        dir = (sl == std::string::npos) ? std::string(".") : dir.substr(0, sl);
        ensure_parent_dir(args.out_path);
        for (size_t i = 0; i < cap.conf_candidates.size(); ++i) {
            std::string p = dir + "/network_engine_conf_" + std::to_string(i) + ".json";
            int fd = open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (fd >= 0) {
                (void)!write(fd, cap.conf_candidates[i].data(), cap.conf_candidates[i].size());
                close(fd);
                LOG_I("network-engine conf candidate: %s (%zu bytes)",
                      p.c_str(), cap.conf_candidates[i].size());
            }
        }
    }

    // Write the recovered conf AES key (independent of the RSA capture outcome).
    if (!cap.conf_key.empty()) {
        std::string kp = args.out_path;
        auto sl = kp.rfind('/');
        kp = (sl == std::string::npos ? std::string(".") : kp.substr(0, sl))
             + "/network_engine.key";
        ensure_parent_dir(args.out_path);
        int kfd = open(kp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (kfd >= 0) {
            (void)!write(kfd, cap.conf_key.data(), cap.conf_key.size());
            close(kfd);
            LOG_I("network-engine conf key (%zu-bit) written: %s",
                  cap.conf_key.size() * 8, kp.c_str());
        }
    } else {
        LOG_W("network-engine conf key not recovered from plugin memory");
    }

    // Write the recovered log AES key (independent of the RSA capture outcome).
    if (!cap.log_key.empty()) {
        std::string lk = args.out_path;
        auto sl = lk.rfind('/');
        lk = (sl == std::string::npos ? std::string(".") : lk.substr(0, sl))
             + "/debug_log.key";
        ensure_parent_dir(args.out_path);
        int lkfd = open(lk.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (lkfd >= 0) {
            (void)!write(lkfd, cap.log_key.data(), cap.log_key.size());
            close(lkfd);
            LOG_I("debug-log key (%zu-bit) written: %s",
                  cap.log_key.size() * 8, lk.c_str());
        }
    } else {
        LOG_W("debug-log key not recovered from plugin memory");
    }

    // Shut down daemon.
    LOG_I("shutting down daemon...");
    kill(daemon_pid, SIGTERM);
    {
        int st = 0;
        for (int i = 0; i < 20; ++i) {
            pid_t r = waitpid(daemon_pid, &st, WNOHANG);
            if (r == daemon_pid || r < 0) break;
            usleep(100 * 1000);
        }
        kill(daemon_pid, SIGKILL);
        waitpid(daemon_pid, nullptr, 0);
    }

    if (!cap.ok) {
        LOG_E("capture failed: signing exponent was not recovered");
        LOG_I("daemon log tail:");
        {
            FILE* f = fopen(daemon_log.c_str(), "r");
            if (f) {
                fseek(f, 0, SEEK_END);
                long sz = ftell(f);
                long off = std::max(0L, sz - 4096L);
                fseek(f, off, SEEK_SET);
                char buf[4097];
                size_t n = fread(buf, 1, 4096, f);
                buf[n] = 0;
                fclose(f);
                std::fprintf(stderr, "%s\n", buf);
            }
        }
        return 5;
    }
    // ---- Reconstruct ----
    int min_matches = args.no_envelopes ? 0 : 3;

    DRecon R;
    bn::BigInt N_used;
    if (cap.have_exponent) {
        N_used = bn::from_bytes_be(cap.N_be.data(), cap.N_be.size());
        R.ok   = true;
        R.mode = "exponent_shares";
        R.p    = bn::from_bytes_be(cap.p_be.data(),  cap.p_be.size());
        R.q    = bn::from_bytes_be(cap.q_be.data(),  cap.q_be.size());
        R.d    = bn::from_bytes_be(cap.d_be.data(),  cap.d_be.size());
        R.dp   = bn::from_bytes_be(cap.dp_be.data(), cap.dp_be.size());
        R.dq   = bn::from_bytes_be(cap.dq_be.data(), cap.dq_be.size());
        LOG_I("recovered N from signing capture (%d bits)", N_used.bit_length());
        if (!N.is_zero()) {
            if (bn::BigInt::cmp(N_used, N) == 0)
                LOG_I("recovered N matches --modulus cross-check");
            else
                LOG_W("recovered N DIFFERS from --modulus — using recovered N");
        }
    } else {
        R = reconstruct_no_N(cap.stream, version_02_05_03_63::E_PUB,
                             version_02_05_03_63::MAX_K);
        if (R.ok) {
            N_used = bn::mul(R.p, R.q);
            LOG_I("recovered N from captured CRT factors (%d bits)", N_used.bit_length());
        }
    }
    if (!R.ok) {
        LOG_E("reconstruction failed (no valid recovery mode)");
        return 6;
    }
    LOG_I("factor recovery: k=%d mode=%s", R.k_found, R.mode.c_str());

    // ---- Envelope validation ----
    int env_pass = 0;
    if (!args.no_envelopes) {
        env_pass = validate_envelopes(R.d, N_used, envs);
        LOG_I("envelope validation: %d/%zu", env_pass, envs.size());
        if (env_pass < min_matches) {
            LOG_E("only %d envelopes matched (need >= %d)", env_pass, min_matches);
            return 7;
        }
    } else {
        LOG_I("envelope validation: skipped");
    }

    // ---- Print d to stdout ----
    std::string d_hex = bn::to_hex_str(R.d, false);
    std::printf("d=%s\n", d_hex.c_str());
    std::fflush(stdout);

    // ---- Write output ----
    ensure_parent_dir(args.out_path);
    if (!write_pem_output(args.out_path, R, N_used)) {
        return 8;
    }
    LOG_I("%s written", args.out_path.c_str());
    LOG_I("wall time: %.2f s", now_s() - g_t0);

    // Cleanup.
    {
        char cert_path[300];
        snprintf(cert_path, sizeof(cert_path), "%s/slicer_base64.cer", cert_dir.c_str());
        unlink(cert_path);
        char pc_path[300];
        snprintf(pc_path, sizeof(pc_path), "%s/printer.cer", cert_dir.c_str());
        unlink(pc_path);
        char dlog_path[300];
        snprintf(dlog_path, sizeof(dlog_path), "%s/daemon.log", cert_dir.c_str());
        unlink(dlog_path);
        rmdir(cert_dir.c_str());
    }

    (void)g_cleanup_pipe;  // suppress unused warning

    return 0;
}
