#include "capture.h"
#include "key_oracle.h"           // bbl_oracle:: oracles + scoring (pulls in conf_oracle.h)
#define OPENSSL_SUPPRESS_DEPRECATED
#include "fake_broker.h"
#include <openssl/aes.h>
#include <openssl/bn.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>
#include <arpa/inet.h>
#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <linux/limits.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sys/procfs.h>

// ============================================================================
// openat supervisor globals — definitions (declared extern in capture.h)
// ============================================================================
int g_openat_notif_fd = -1;
int g_openat_notif_pipe_rd = -1;
std::atomic<bool> g_notif_stop_flag{false};
std::thread g_notif_thread;
std::atomic<pid_t> g_libbambu_seen_pid{0};
std::string g_plugin_path_detect;

// ============================================================================
// ptrace helpers
// ============================================================================
static pid_t read_tracer_pid(pid_t pid) {
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    std::ifstream f(path);
    if (!f) return 0;
    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("TracerPid:", 0) == 0) {
            return (pid_t)std::atoi(line.c_str() + 10);
        }
    }
    return 0;
}

static std::vector<pid_t> enumerate_tids(pid_t pid) {
    std::vector<pid_t> out;
    char dirpath[64];
    std::snprintf(dirpath, sizeof(dirpath), "/proc/%d/task", (int)pid);
    DIR* d = opendir(dirpath);
    if (!d) return out;
    struct dirent* ent;
    while ((ent = readdir(d)) != nullptr) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        out.push_back((pid_t)std::atoi(ent->d_name));
    }
    closedir(d);
    return out;
}

PluginMapInfo read_plugin_map_info(pid_t pid, const std::string& plugin_path) {
    PluginMapInfo M;
    std::string bn;
    {
        size_t p = plugin_path.find_last_of('/');
        bn = (p == std::string::npos) ? plugin_path : plugin_path.substr(p + 1);
    }
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/maps", (int)pid);
    std::ifstream f(path);
    if (!f) return M;
    std::string line;
    bool found_file = false;
    while (std::getline(f, line)) {
        size_t dash = line.find('-');
        size_t sp = line.find(' ');
        size_t sp2 = line.find(' ', sp + 1);
        if (dash == std::string::npos || sp == std::string::npos || sp2 == std::string::npos) continue;
        uint64_t lo = std::stoull(line.substr(0, dash), nullptr, 16);
        uint64_t hi = std::stoull(line.substr(dash + 1, sp - dash - 1), nullptr, 16);
        std::string perms = line.substr(sp + 1, sp2 - sp - 1);
        if (perms.size() < 4 || perms[2] != 'x') continue;
        bool has_bn = line.find(bn) != std::string::npos;
        bool is_anon = (line.find('/') == std::string::npos);
        if (has_bn) {
            if (!found_file || lo < M.file_lo) M.file_lo = lo;
            if (hi > M.file_hi) M.file_hi = hi;
            found_file = true;
        } else if (is_anon && found_file && lo >= M.file_hi && lo < M.file_hi + 0x100000) {
            if (M.arena2_lo == 0) M.arena2_lo = lo;
            M.arena2_hi = hi;
        }
    }
    return M;
}

static bool read_tracee_mem(pid_t pid, uint64_t va, void* dst, size_t n) {
    struct iovec local{ dst, n };
    struct iovec remote{ (void*)va, n };
    ssize_t got = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    return got == (ssize_t)n;
}

// Scan the tracee's readable memory for two things:
//  (1) the decrypted BambuNetworkEngine.conf plaintext (printable JSON), and
//  (2) the fixed AES key that decrypts it — recovered at runtime (never
//      hardcoded) via a known fake plaintext/ciphertext oracle (conf_oracle.h):
//      the key K is the memory window for which AES-ECB-decrypt(kOracleCipher)
//      == kOraclePlain. A known plaintext/ciphertext pair cannot reveal K, so
//      the oracle is safe to embed/distribute.
static std::vector<std::string> scan_for_conf_json(pid_t pid,
                                                   std::vector<uint8_t>& out_key) {
    std::vector<std::string> hits;
    char mpath[64];
    std::snprintf(mpath, sizeof(mpath), "/proc/%d/maps", (int)pid);
    std::ifstream f(mpath);
    if (!f) return hits;

    std::vector<std::pair<uint64_t, uint64_t>> regions;
    std::string line;
    while (std::getline(f, line)) {
        size_t dash = line.find('-');
        size_t sp   = line.find(' ');
        size_t sp2  = line.find(' ', sp + 1);
        if (dash == std::string::npos || sp == std::string::npos || sp2 == std::string::npos)
            continue;
        std::string perms = line.substr(sp + 1, sp2 - sp - 1);
        if (perms.size() < 4 || perms[0] != 'r') continue;  // any readable region
        uint64_t lo = std::stoull(line.substr(0, dash), nullptr, 16);
        uint64_t hi = std::stoull(line.substr(dash + 1, sp - dash - 1), nullptr, 16);
        if (hi <= lo || (hi - lo) > (64ull << 20)) continue;  // skip empty / >64MB
        regions.push_back({lo, hi});
    }

    // Optional raw dump of the scanned rw regions (for offline AES-key search).
    const char* dump_path = std::getenv("BBL_DUMP_MEM");
    FILE* dump_fp = dump_path ? std::fopen(dump_path, "wb") : nullptr;

    std::vector<uint8_t> buf;
    for (auto& reg : regions) {
        uint64_t lo = reg.first, hi = reg.second;
        size_t rn = (size_t)(hi - lo);
        buf.assign(rn, 0);
        for (uint64_t cur = lo; cur < hi; cur += 4096) {
            size_t want = std::min<uint64_t>(4096, hi - cur);
            (void)read_tracee_mem(pid, cur, buf.data() + (cur - lo), want);  // gaps stay 0
        }
        if (dump_fp) std::fwrite(buf.data(), 1, rn, dump_fp);

        // AES-key recovery: find the window K whose inverse schedule maps the
        // oracle ciphertext block back to the oracle plaintext block.
        if (out_key.empty() && rn >= 16) {
            static const int klens[2] = {16, 32};
            // AES-ECB decrypt callback for key_oracle.h (n is a multiple of 16).
            auto dec = [](const uint8_t* key, int klen, const uint8_t* ct,
                          uint8_t* pt, int n) {
                AES_KEY dk;
                if (AES_set_decrypt_key(key, klen * 8, &dk) != 0) return false;
                for (int b = 0; b < n; b += 16) AES_decrypt(ct + b, pt + b, &dk);
                return true;
            };
            if (out_key.empty() && rn >= 16) {
                size_t n_off = (rn - 16) / 4 + 1;
                unsigned T = std::min<unsigned>(std::thread::hardware_concurrency()
                                                ? std::thread::hardware_concurrency() : 4u, 16u);
                if (n_off < 65536) T = 1;
                std::atomic<bool> found{false};
                std::mutex kmu;
                std::vector<std::thread> ths;
                for (unsigned ti = 0; ti < T; ++ti) {
                    ths.emplace_back([&, ti, T]() {
                        size_t beg = n_off * ti / T;
                        size_t end = n_off * (ti + 1) / T;
                        for (size_t oi = beg; oi < end && !found.load(std::memory_order_relaxed); ++oi) {
                            size_t o = oi * 4;
                            for (int ki = 0; ki < 2; ++ki) {
                                int kl = klens[ki];
                                if (o + (size_t)kl > rn) continue;
                                if (bbl_oracle::conf_key_matches(buf.data() + o, kl, dec)) {
                                    std::lock_guard<std::mutex> lk(kmu);
                                    if (out_key.empty())
                                        out_key.assign(buf.data() + o, buf.data() + o + kl);
                                    found.store(true, std::memory_order_relaxed);
                                    break;
                                }
                            }
                        }
                    });
                }
                for (auto& t : ths) t.join();
            }
        }

        for (size_t i = 0; i < rn; ++i) {
            if (buf[i] != '{') continue;
            int depth = 0; size_t j = i; bool printable = true;
            for (; j < rn && j < i + 8192; ++j) {
                uint8_t c = buf[j];
                if (c == '{') ++depth;
                else if (c == '}') { if (--depth == 0) { ++j; break; } }
                else if (!(c == 0x09 || c == 0x0a || c == 0x0d || (c >= 0x20 && c <= 0x7e))) {
                    printable = false; break;
                }
            }
            if (!printable || depth != 0 || j - i < 40) continue;
            if (j - i < 200) continue;  // the conf is ~700 bytes; skip fragments
            std::string s((const char*)buf.data() + i, j - i);
            // Only keep blobs that look like the network-engine conf itself.
            if (s.find("user_id") != std::string::npos ||
                s.find("refresh_token") != std::string::npos) {
                hits.push_back(std::move(s)); i = j;
            }
            if (hits.size() > 16) break;
        }
        if (hits.size() > 64) break;
    }
    if (dump_fp) std::fclose(dump_fp);
    std::sort(hits.begin(), hits.end());
    hits.erase(std::unique(hits.begin(), hits.end()), hits.end());
    return hits;
}


// Scan the tracee's readable memory for the AES-128-ECB debug-log key.
// Mirrors scan_for_conf_json: for each window in plugin memory, test it against
// the embedded known-plaintext oracle (log_oracle.h) — the key is the window
// that decrypts kLogOracleCipher back to kLogOraclePlain. Self-contained; needs
// no pre-existing encrypted debug_network_*.log.enc file.
static std::vector<uint8_t> scan_for_log_key(pid_t pid) {
    std::vector<uint8_t> out_key;

    char mpath[64];
    std::snprintf(mpath, sizeof(mpath), "/proc/%d/maps", (int)pid);
    std::ifstream f(mpath);
    if (!f) return {};

    std::vector<std::pair<uint64_t, uint64_t>> regions;
    std::string line;
    while (std::getline(f, line)) {
        size_t dash = line.find('-');
        size_t sp   = line.find(' ');
        size_t sp2  = line.find(' ', sp + 1);
        if (dash == std::string::npos || sp == std::string::npos || sp2 == std::string::npos)
            continue;
        std::string perms = line.substr(sp + 1, sp2 - sp - 1);
        if (perms.size() < 4 || perms[0] != 'r') continue;
        uint64_t lo = std::stoull(line.substr(0, dash), nullptr, 16);
        uint64_t hi = std::stoull(line.substr(dash + 1, sp - dash - 1), nullptr, 16);
        if (hi <= lo || (hi - lo) > (64ull << 20)) continue;
        regions.push_back({lo, hi});
    }

    auto dec = [](const uint8_t* key, int klen, const uint8_t* c,
                  uint8_t* p, int n) {
        AES_KEY dk;
        if (AES_set_decrypt_key(key, klen * 8, &dk) != 0) return false;
        for (int b = 0; b < n; b += 16) AES_decrypt(c + b, p + b, &dk);
        return true;
    };

    std::vector<uint8_t> buf;
    for (auto& reg : regions) {
        uint64_t lo = reg.first, hi = reg.second;
        size_t rn = (size_t)(hi - lo);
        buf.assign(rn, 0);
        for (uint64_t cur = lo; cur < hi; cur += 4096) {
            size_t want = std::min<uint64_t>(4096, hi - cur);
            (void)read_tracee_mem(pid, cur, buf.data() + (cur - lo), want);
        }
        if (out_key.empty() && rn >= 16) {
            size_t n_off = (rn - 16) / 4 + 1;
            unsigned T = std::min<unsigned>(std::thread::hardware_concurrency()
                                            ? std::thread::hardware_concurrency() : 4u, 16u);
            if (n_off < 65536) T = 1;
            std::atomic<bool> found{false};
            std::mutex kmu;
            std::vector<std::thread> ths;
            for (unsigned ti = 0; ti < T; ++ti) {
                ths.emplace_back([&, ti, T]() {
                    size_t beg = n_off * ti / T;
                    size_t end = n_off * (ti + 1) / T;
                    for (size_t oi = beg; oi < end && !found.load(std::memory_order_relaxed); ++oi) {
                        size_t o = oi * 4;
                        if (bbl_oracle::log_key_matches(buf.data() + o, dec)) {
                            std::lock_guard<std::mutex> lk(kmu);
                            if (out_key.empty())
                                out_key.assign(buf.data() + o, buf.data() + o + 16);
                            found.store(true, std::memory_order_relaxed);
                            break;
                        }
                    }
                });
            }
            for (auto& t : ths) t.join();
        }
        if (!out_key.empty()) break;
    }

    LOG_I("[log-key] scanned %zu regions, %s", regions.size(),
          out_key.empty() ? "no match" : "matched embedded oracle");
    return out_key;
}

// Scan memory for the byte_load+accumulator pair.
// ============================================================================
// openat supervisor thread
// ============================================================================
static void openat_supervisor_thread_fn(int notif_fd, std::atomic<bool>* stop_flag)
{
    struct seccomp_notif_sizes nsizes = {};
    if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &nsizes) < 0) {
        fprintf(stderr, "[openat_sup] SECCOMP_GET_NOTIF_SIZES failed: %s\n",
                strerror(errno));
        return;
    }

    size_t req_sz  = std::max((size_t)nsizes.seccomp_notif,      sizeof(struct seccomp_notif));
    size_t resp_sz = std::max((size_t)nsizes.seccomp_notif_resp, sizeof(struct seccomp_notif_resp));

    auto* req  = (struct seccomp_notif*)     calloc(1, req_sz);
    auto* resp = (struct seccomp_notif_resp*)calloc(1, resp_sz);
    if (!req || !resp) {
        fprintf(stderr, "[openat_sup] alloc failed\n");
        free(req); free(resp);
        return;
    }

    fprintf(stderr, "[openat_sup] started, notif_fd=%d\n", notif_fd);

    while (!stop_flag->load(std::memory_order_relaxed)) {
        struct pollfd pf = { notif_fd, POLLIN, 0 };
        int pr = poll(&pf, 1, 200);
        if (pr < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "[openat_sup] poll error errno=%d (%s)\n", errno, strerror(errno));
            break;
        }
        if (pr == 0) continue;
        if (!(pf.revents & POLLIN)) {
            if (pf.revents & POLLERR) {
                fprintf(stderr, "[openat_sup] poll POLLERR — fd invalid, stopping\n");
                break;
            }
            continue;
        }

        memset(req, 0, req_sz);
        if (ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_RECV, req) < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOENT) continue;
            fprintf(stderr, "[openat_sup] NOTIF_RECV failed errno=%d (%s)\n",
                    errno, strerror(errno));
            break;
        }

        memset(resp, 0, resp_sz);
        resp->id = req->id;

        uintptr_t path_addr = (uintptr_t)req->data.args[1];
        char path_buf[PATH_MAX] = {};
        bool is_status = false;

        if (path_addr != 0) {
            char mem_path[64];
            snprintf(mem_path, sizeof(mem_path), "/proc/%u/mem", req->pid);
            int mem_fd = open(mem_path, O_RDONLY | O_CLOEXEC);
            if (mem_fd >= 0) {
                ssize_t n = pread(mem_fd, path_buf, sizeof(path_buf) - 1, (off_t)path_addr);
                close(mem_fd);
                if (n > 0) {
                    path_buf[n] = '\0';
                    if (strstr(path_buf, "/status") &&
                        strncmp(path_buf, "/proc/", 6) == 0) {
                        is_status = true;
                    }
                }
            }
        }

        if (is_status) {
            char real_status_path[64];
            snprintf(real_status_path, sizeof(real_status_path),
                     "/proc/%u/status", req->pid);
            int real_status_fd = open(real_status_path, O_RDONLY | O_CLOEXEC);
            char fake_content[8192] = {};
            ssize_t fake_len = 0;
            if (real_status_fd >= 0) {
                fake_len = read(real_status_fd, fake_content, sizeof(fake_content) - 1);
                close(real_status_fd);
            }
            if (fake_len <= 0) {
                fake_len = snprintf(fake_content, sizeof(fake_content),
                                    "Name:\tprocess\nState:\tS (sleeping)\n"
                                    "Pid:\t%u\nTracerPid:\t0\n", req->pid);
            }
            const char* tp_label = "TracerPid:";
            char* tp_ptr = (char*)memmem(fake_content, (size_t)fake_len,
                                          tp_label, strlen(tp_label));
            if (tp_ptr) {
                char* val = tp_ptr + strlen(tp_label);
                while (val < fake_content + fake_len && (*val == ' ' || *val == '\t')) ++val;
                char* d = val;
                while (d < fake_content + fake_len && *d >= '0' && *d <= '9') ++d;
                if (d > val) {
                    val[0] = '0';
                    for (char* p = val + 1; p < d; ++p) *p = ' ';
                }
            }

            int mfd = memfd_create("status_fake", MFD_CLOEXEC);
            bool injected = false;
            if (mfd >= 0) {
                if (write(mfd, fake_content, (size_t)fake_len) == fake_len) {
                    lseek(mfd, 0, SEEK_SET);
                    struct seccomp_notif_addfd addfd = {};
                    addfd.id = req->id;
                    addfd.flags = 0;
                    addfd.srcfd = (uint32_t)mfd;
                    addfd.newfd = 0;
                    addfd.newfd_flags = O_RDONLY;
                    long new_daemon_fd = ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd);
                    if (new_daemon_fd >= 0) {
                        resp->val   = new_daemon_fd;
                        resp->error = 0;
                        resp->flags = 0;
                        injected = true;
                        fprintf(stderr, "[openat_sup] FAKED pid=%u path=%s -> daemon_fd=%ld\n",
                                req->pid, path_buf, new_daemon_fd);
                    } else {
                        fprintf(stderr, "[openat_sup] ADDFD failed errno=%d (%s) for path=%s\n",
                                errno, strerror(errno), path_buf);
                    }
                }
                close(mfd);
            }
            if (!injected) {
                resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                resp->error = 0;
                resp->val   = 0;
                fprintf(stderr, "[openat_sup] ADDFD fallback CONTINUE for path=%s\n", path_buf);
            }
        } else {
            resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            resp->error = 0;
            resp->val   = 0;
            static int pass_count = 0;
            ++pass_count;
            struct timespec ts2 = {};
            clock_gettime(CLOCK_MONOTONIC, &ts2);
            double t_ms = ts2.tv_sec * 1000.0 + ts2.tv_nsec / 1e6;
            fprintf(stderr, "[openat_sup] PASS#%d @%.1fms pid=%u path=%s\n",
                    pass_count, t_ms, req->pid, path_buf[0] ? path_buf : "(empty)");
            if (strstr(path_buf, "libbambu_networking") != nullptr) {
                pid_t expected = 0;
                pid_t proc_pid = (pid_t)req->pid;
                char tpid_path[64];
                snprintf(tpid_path, sizeof(tpid_path), "/proc/%u/status", req->pid);
                FILE* tf = fopen(tpid_path, "r");
                if (tf) {
                    char line[128];
                    while (fgets(line, sizeof(line), tf)) {
                        if (strncmp(line, "Tgid:", 5) == 0) {
                            proc_pid = (pid_t)atoi(line + 5);
                            break;
                        }
                    }
                    fclose(tf);
                }
                g_libbambu_seen_pid.compare_exchange_strong(expected, proc_pid);
                fprintf(stderr, "[openat_sup] libbambu_networking opened by tgid=%d\n", (int)proc_pid);
            }
        }

        if (ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_SEND, resp) < 0) {
            if (errno == ENOENT) continue;
            fprintf(stderr, "[openat_sup] NOTIF_SEND failed: %s\n", strerror(errno));
        }
    }

    fprintf(stderr, "[openat_sup] stopped\n");
    free(req);
    free(resp);
}

// Public wrapper used by main.cpp to start the thread.
// (The thread function takes (nfd, &g_notif_stop_flag).)
// Exposed as a lambda-capture in main.cpp:
//   g_notif_thread = std::thread([nfd]() {
//       openat_supervisor_thread(nfd, &g_notif_stop_flag);
//   });
// But we need it accessible so capture.cpp can call it internally too.
// Export via a free function:
void openat_supervisor_thread(int notif_fd, std::atomic<bool>* stop_flag) {
    openat_supervisor_thread_fn(notif_fd, stop_flag);
}

void stop_openat_supervisor() {
    g_notif_stop_flag.store(true, std::memory_order_relaxed);
    if (g_notif_thread.joinable()) {
        if (g_openat_notif_fd >= 0) {
            close(g_openat_notif_fd);
            g_openat_notif_fd = -1;
        }
        g_notif_thread.join();
    }
}

// ============================================================================
// drive_capture_attach
// ============================================================================
namespace {

struct StackRange {
    uint64_t lo = 0;
    uint64_t hi = 0;
};

static std::vector<StackRange> list_stack_ranges(pid_t pid) {
    std::vector<StackRange> out;
    char mp[64];
    std::snprintf(mp, sizeof(mp), "/proc/%d/maps", (int)pid);
    std::ifstream mf(mp);
    if (!mf) return out;
    std::string line;
    while (std::getline(mf, line)) {
        size_t dash = line.find('-');
        size_t sp   = line.find(' ');
        size_t sp2  = line.find(' ', sp + 1);
        if (dash == std::string::npos || sp == std::string::npos ||
            sp2 == std::string::npos) continue;
        std::string perms = line.substr(sp + 1, sp2 - sp - 1);
        if (perms != "rw-p") continue;
        uint64_t lo = std::stoull(line.substr(0, dash), nullptr, 16);
        uint64_t hi = std::stoull(line.substr(dash + 1, sp - dash - 1), nullptr, 16);
        uint64_t sz = hi - lo;
        std::string rest = line.substr(sp2 + 1);
        if (rest.find('/') != std::string::npos) continue;
        if (sz < 0x10000ull || sz > 0x800000ull || (sz & 0xfffull) != 0) continue;
        out.push_back({lo, hi});
    }
    std::sort(out.begin(), out.end(),
              [](const StackRange& a, const StackRange& b) { return a.lo < b.lo; });
    return out;
}

static bool read_stack_slice(pid_t pid, const StackRange& s, uint64_t chunk,
                             std::vector<uint8_t>& out) {
    uint64_t sz = std::min<uint64_t>(chunk, s.hi - s.lo);
    uint64_t start = s.hi - sz;
    out.assign((size_t)sz, 0);
    return read_tracee_mem(pid, start, out.data(), (size_t)sz);
}

static BIGNUM* bn_from_le256(const uint8_t* p) {
    return BN_lebin2bn(p, 256, nullptr);
}

static std::string bn_le_key(const BIGNUM* x) {
    uint8_t b[256];
    if (BN_bn2lebinpad(x, b, 256) != 256) return {};
    return std::string(reinterpret_cast<char*>(b), 256);
}

static BIGNUM* modulus_from_app_cert_pem(const std::string& pem) {
    if (pem.empty()) return nullptr;
    BIO* bio = BIO_new_mem_buf(pem.data(), (int)pem.size());
    if (!bio) return nullptr;
    X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!cert) return nullptr;
    EVP_PKEY* pk = X509_get_pubkey(cert);
    X509_free(cert);
    if (!pk) return nullptr;
    BIGNUM* n = nullptr;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    if (EVP_PKEY_get_bn_param(pk, "n", &n) != 1) n = nullptr;
#else
    const RSA* rsa = EVP_PKEY_get0_RSA(pk);
    if (rsa) n = BN_dup(RSA_get0_n(rsa));
#endif
    EVP_PKEY_free(pk);
    if (!n || BN_num_bits(n) != 2048) {
        if (n) BN_free(n);
        return nullptr;
    }
    return n;
}

static void free_bn_vector(std::vector<BIGNUM*>& v) {
    for (BIGNUM* b : v) if (b) BN_free(b);
    v.clear();
}

static bool find_table_base(const std::vector<BIGNUM*>& entries, const BIGNUM* N,
                            BN_CTX* ctx, BIGNUM** out_base) {
    *out_base = nullptr;
    for (size_t i = 0; i < entries.size(); ++i) {
        const BIGNUM* e = entries[i];
        if (!e || BN_is_zero(e) || BN_is_one(e)) continue;
        if (BN_cmp(e, N) >= 0) continue;
        std::vector<BIGNUM*> pw(16, nullptr);
        pw[0] = BN_new();
        if (!pw[0]) continue;
        BN_one(pw[0]);
        bool ok = true;
        for (int k = 1; k < 16; ++k) {
            pw[k] = BN_new();
            if (!pw[k] || !BN_mod_mul(pw[k], pw[k - 1], e, N, ctx)) { ok = false; break; }
        }
        if (ok) {
            std::vector<bool> used(entries.size(), false);
            bool all = true;
            for (int k = 0; k < 16; ++k) {
                bool hit = false;
                for (size_t j = 0; j < entries.size(); ++j) {
                    if (!used[j] && entries[j] && BN_cmp(pw[k], entries[j]) == 0) {
                        used[j] = true;
                        hit = true;
                        break;
                    }
                }
                if (!hit) { all = false; break; }
            }
            if (all) {
                *out_base = BN_dup(e);
                free_bn_vector(pw);
                return *out_base != nullptr;
            }
        }
        free_bn_vector(pw);
    }
    return false;
}

static constexpr int kMaxHiddenSquares = 20;
static constexpr uint32_t kMaxHiddenContribution = 65535;

static std::unordered_map<std::string, uint32_t>
build_contribution_map(const BIGNUM* base, const BIGNUM* N, BN_CTX* ctx,
                       std::vector<std::string>& invpow) {
    std::unordered_map<std::string, uint32_t> map;
    map.reserve((size_t)kMaxHiddenContribution + 1);
    invpow.clear();
    invpow.reserve((size_t)kMaxHiddenContribution + 1);
    BIGNUM* v = BN_new();
    BIGNUM* vi = BN_new();
    BIGNUM* invbase = BN_new();
    if (!v || !vi || !invbase || !BN_mod_inverse(invbase, base, N, ctx)) {
        if (v) BN_free(v);
        if (vi) BN_free(vi);
        if (invbase) BN_free(invbase);
        return map;
    }
    BN_one(v);
    BN_one(vi);
    for (uint32_t C = 0; C <= kMaxHiddenContribution; ++C) {
        std::string key = bn_le_key(v);
        if (!key.empty() && map.find(key) == map.end())
            map.emplace(std::move(key), C);
        invpow.push_back(bn_le_key(vi));
        if (C < kMaxHiddenContribution) {
            BN_mod_mul(v, v, base, N, ctx);
            BN_mod_mul(vi, vi, invbase, N, ctx);
        }
    }
    BN_free(v);
    BN_free(vi);
    BN_free(invbase);
    return map;
}

static bool match_contribution(const BIGNUM* inv_last, const BIGNUM* y,
                               const BIGNUM* N, BN_CTX* ctx,
                               const std::unordered_map<std::string, uint32_t>& cmap,
                               int* total_squares, uint32_t* contribution,
                               BIGNUM* out_invcur) {
    BIGNUM* invcur = BN_dup(inv_last);
    BIGNUM* r = BN_new();
    bool ok = false;
    if (!invcur || !r) { if (invcur) BN_free(invcur); if (r) BN_free(r); return false; }
    for (int k = 0; k <= kMaxHiddenSquares; ++k) {
        if (!BN_mod_mul(r, y, invcur, N, ctx)) break;
        std::string key = bn_le_key(r);
        auto it = cmap.find(key);
        if (it != cmap.end()) {
            *total_squares = k;
            *contribution = it->second;
            if (out_invcur) BN_copy(out_invcur, invcur);
            ok = true;
            break;
        }
        if (k < kMaxHiddenSquares) BN_mod_sqr(invcur, invcur, N, ctx);
    }
    BN_free(invcur);
    BN_free(r);
    return ok;
}

struct DescSnapshot {
    size_t epoch = 0;
    uint8_t desc_bytes[10][256] = {};
    uint32_t lo[10] = {};
    uint32_t hi[10] = {};
    uint8_t table[4096] = {};
    uint8_t em[256] = {};
    uint8_t a08[256] = {};
    uint8_t b08[256] = {};
};

static void read_u32(const uint8_t* p, uint32_t& v) {
    std::memcpy(&v, p, sizeof(v));
}

static bool reconstruct_share(const std::vector<std::array<uint8_t, 320>>& frames,
                              int offset, size_t first_epoch, size_t end_epoch,
                              const BIGNUM* N, const BIGNUM* base, const BIGNUM* final_val,
                              BN_CTX* ctx,
                              const std::unordered_map<std::string, uint32_t>& cmap,
                              const std::vector<std::string>& invpow,
                              int hi, BIGNUM** out_exp) {
    BIGNUM* last = BN_new();
    BIGNUM* invlast = BN_new();
    BIGNUM* exp = BN_new();
    BIGNUM* y = BN_new();
    BIGNUM* invcur = BN_new();
    BIGNUM* invc = BN_new();
    if (!last || !invlast || !exp || !y || !invcur || !invc) {
        if (last) BN_free(last); if (invlast) BN_free(invlast);
        if (exp) BN_free(exp); if (y) BN_free(y);
        if (invcur) BN_free(invcur); if (invc) BN_free(invc);
        return false;
    }
    BN_one(last);
    BN_one(invlast);
    BN_zero(exp);
    bool reached = false;
    int accepted = 0;
    bool inv_failed = false;
    size_t last_acc_ep = first_epoch;
    size_t max_gap_ep = 0;
    for (size_t e = first_epoch; e <= end_epoch && e < frames.size(); ++e) {
        const uint8_t* bytes = frames[e].data() + offset;
        if (!BN_lebin2bn(bytes, 256, y)) continue;
        if (BN_cmp(y, last) == 0) continue;
        if (BN_is_zero(y) || BN_cmp(y, N) >= 0) continue;
        int k = 0;
        uint32_t contribution = 0;
        if (!match_contribution(invlast, y, N, ctx, cmap, &k, &contribution, invcur)) continue;
        BN_lshift(exp, exp, k);
        BN_add_word(exp, contribution);
        BN_copy(last, y);
        ++accepted;
        if (e - last_acc_ep > max_gap_ep) max_gap_ep = e - last_acc_ep;
        last_acc_ep = e;
        if (BN_cmp(y, final_val) == 0) { reached = true; break; }
        if (contribution >= invpow.size() ||
            !BN_lebin2bn(reinterpret_cast<const uint8_t*>(invpow[contribution].data()), 256, invc) ||
            !BN_mod_mul(invlast, invcur, invc, N, ctx)) { inv_failed = true; break; }
    }
    bool anchored = false;
    if (!reached && !inv_failed) {
        // The final accumulator may be produced and overwritten between two
        // samples. Close the chain from the last accepted value to the final
        // value through the same hidden-step map.
        int k = 0;
        uint32_t contribution = 0;
        if (match_contribution(invlast, final_val, N, ctx, cmap, &k, &contribution, nullptr)) {
            BN_lshift(exp, exp, k);
            BN_add_word(exp, contribution);
            reached = true;
            anchored = true;
        }
    }
    bool ok = reached;
    int verify_cmp = -1;
    if (ok) {
        BIGNUM* verify = BN_new();
        BN_mod_exp(verify, base, exp, N, ctx);
        verify_cmp = BN_cmp(verify, final_val);
        if (verify_cmp != 0) ok = false;
        BN_free(verify);
        if (BN_num_bits(exp) > 4 * hi) ok = false;
    }
    if (ok) {
        LOG_I("[capture] share ok: offset=%d start=%zu accepted=%d expbits=%d max_gap_ep=%zu anchored=%d hi=%d",
              offset, first_epoch, accepted, BN_num_bits(exp), max_gap_ep,
              anchored ? 1 : 0, hi);
    }
    if (!ok) {
        LOG_W("[capture] share reconstruction failed: offset=%d delta=%d start=%zu end=%zu reached=%d anchored=%d inv_fail=%d accepted=%d expbits=%d verify_cmp=%d lastbits=%d last_ep=%zu max_gap_ep=%zu hi=%d",
              offset, offset - 32, first_epoch, end_epoch, reached ? 1 : 0, anchored ? 1 : 0, inv_failed ? 1 : 0,
              accepted, BN_num_bits(exp), verify_cmp, BN_num_bits(last), last_acc_ep, max_gap_ep, hi);
    }
    BN_free(last);
    BN_free(invlast);
    BN_free(y);
    BN_free(invcur);
    BN_free(invc);
    if (!ok) { BN_free(exp); return false; }
    *out_exp = exp;
    return true;
}

static bool factor_from_private_exponent(const BIGNUM* N, const BIGNUM* d, uint32_t E,
                                         BIGNUM** out_p, BIGNUM** out_q,
                                         BIGNUM** out_dp, BIGNUM** out_dq) {
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* t = BN_new();
    BIGNUM* x = BN_new();
    BIGNUM* y = BN_new();
    BIGNUM* a = BN_new();
    BIGNUM* xm1 = BN_new();
    BIGNUM* f = BN_new();
    BIGNUM* one = BN_new();
    BIGNUM* nm1 = BN_new();
    BIGNUM* p1 = BN_new();
    BIGNUM* q1 = BN_new();
    BIGNUM* dp = BN_new();
    BIGNUM* dq = BN_new();
    BIGNUM* q = BN_new();
    BIGNUM* prod = BN_new();
    BN_one(one);
    BN_copy(nm1, N);
    BN_sub_word(nm1, 1);
    BN_copy(t, d);
    BN_mul_word(t, E);
    BN_sub_word(t, 1);
    int s = 0;
    while (!BN_is_odd(t)) { BN_rshift1(t, t); ++s; }
    BIGNUM* p = nullptr;
    for (unsigned long ai = 2; ai < 200 && !p; ++ai) {
        BN_set_word(a, ai);
        if (!BN_mod_exp(x, a, t, N, ctx)) break;
        if (BN_cmp(x, one) == 0 || BN_cmp(x, nm1) == 0) continue;
        for (int r = 0; r < s; ++r) {
            BN_mod_sqr(y, x, N, ctx);
            if (BN_cmp(y, one) == 0) {
                BN_copy(xm1, x);
                BN_sub(xm1, xm1, one);
                BN_gcd(f, xm1, N, ctx);
                if (BN_cmp(f, one) > 0 && BN_cmp(f, N) < 0) p = BN_dup(f);
                break;
            }
            if (BN_cmp(y, nm1) == 0) break;
            BN_copy(x, y);
        }
    }
    bool ok = false;
    if (p) {
        BN_div(q, nullptr, N, p, ctx);
        BN_mul(prod, p, q, ctx);
        if (BN_cmp(prod, N) == 0) {
            BN_copy(p1, p); BN_sub_word(p1, 1);
            BN_copy(q1, q); BN_sub_word(q1, 1);
            BN_mod(dp, d, p1, ctx);
            BN_mod(dq, d, q1, ctx);
            ok = true;
        }
    }
    if (ok) {
        *out_p = p; *out_q = BN_dup(q);
        *out_dp = BN_dup(dp); *out_dq = BN_dup(dq);
    } else if (p) {
        BN_free(p);
    }
    BN_free(t); BN_free(x); BN_free(y); BN_free(a); BN_free(xm1); BN_free(f);
    BN_free(one); BN_free(nm1); BN_free(p1); BN_free(q1); BN_free(dp); BN_free(dq);
    BN_free(q); BN_free(prod);
    BN_CTX_free(ctx);
    return ok;
}

static std::vector<uint8_t> bn_be_fixed256(const BIGNUM* x) {
    std::vector<uint8_t> v(256, 0);
    BN_bn2binpad(x, v.data(), 256);
    return v;
}

}  // namespace

CaptureResult drive_capture_attach(pid_t target,
                                   const std::string& plugin_path,
                                   int timeout_s,
                                   bool require_bytes,
                                   const VersionProfile* ver) {
    CaptureResult R;
    (void)plugin_path;
    (void)require_bytes;
    (void)ver;
    (void)timeout_s;

    if (kill(target, 0) != 0) {
        LOG_E("[capture] pid %d not alive: %s", target, strerror(errno));
        return R;
    }

    // Stop any external tracer and seize the daemon so plugin threads run
    // freely while memory is sampled from the parent process.
    {
        pid_t watchdog = read_tracer_pid(target);
        if (watchdog > 0 && watchdog != getpid()) {
            LOG_I("[capture] stopping watchdog tracer pid=%d", watchdog);
            kill(watchdog, SIGKILL);
            for (int i = 0; i < 100 && read_tracer_pid(target) != 0; ++i) usleep(10 * 1000);
        }
    }
    std::vector<pid_t> seized;
    auto seize_tid = [&](pid_t tid) -> bool {
        if (ptrace(PTRACE_SEIZE, tid, 0, (void*)0) == 0) {
            seized.push_back(tid);
            return true;
        }
        return false;
    };
    bool traced_ok = seize_tid(target);
    if (traced_ok) {
        std::vector<pid_t> tids = enumerate_tids(target);
        for (pid_t t : tids) if (t != target) seize_tid(t);
    } else {
        LOG_W("[capture] PTRACE_SEIZE failed (%s); trying direct memory access",
              strerror(errno));
    }

    // Recover decryption material while the plugin is alive.
    R.conf_candidates = scan_for_conf_json(target, R.conf_key);
    if (!R.conf_key.empty())
        LOG_I("[conf] recovered %d-bit conf AES key from plugin memory",
              (int)R.conf_key.size() * 8);
    R.log_key = scan_for_log_key(target);
    if (!R.log_key.empty())
        LOG_I("[log-key] recovered %d-bit log AES key from plugin memory",
              (int)R.log_key.size() * 8);
    else
        LOG_W("[log-key] log AES key not found in plugin memory");

    std::atomic<bool> pump_stop{false};
    std::thread pump_thr;
    if (!seized.empty()) {
        pump_thr = std::thread([&]() {
            while (!pump_stop.load(std::memory_order_relaxed)) {
                for (;;) {
                    int st = 0;
                    pid_t r = waitpid(-1, &st, WNOHANG | __WALL);
                    if (r <= 0) break;
                    if (WIFSTOPPED(st)) {
                        int sig = WSTOPSIG(st);
                        unsigned event = unsigned((st >> 16) & 0xffff);
                        ptrace(PTRACE_CONT, r, 0,
                               (void*)(long)(event ? 0 : sig));
                    }
                }
                usleep(1000);
            }
        });
    }
    auto cleanup_detach = [&]() {
        if (R.conf_key.empty()) {
            auto late = scan_for_conf_json(target, R.conf_key);
            if (!late.empty()) R.conf_candidates = std::move(late);
            if (!R.conf_key.empty())
                LOG_I("[conf] recovered %d-bit conf AES key from plugin memory (late)",
                      (int)R.conf_key.size() * 8);
        }
        pump_stop.store(true, std::memory_order_relaxed);
        if (pump_thr.joinable()) pump_thr.join();
        for (pid_t t : seized) {
            bool detached = false;
            for (int round = 0; round < 5 && !detached; ++round) {
                if (ptrace(PTRACE_INTERRUPT, t, 0, 0) != 0) {
                    if (errno == ESRCH) detached = true;  // thread already gone
                    break;
                }
                int st = 0;
                bool stopped = false;
                for (int i = 0; i < 250; ++i) {
                    pid_t r = waitpid(t, &st, WNOHANG | __WALL);
                    if (r == t && WIFSTOPPED(st)) { stopped = true; break; }
                    if (r < 0) break;
                    usleep(2 * 1000);
                }
                if (stopped && ptrace(PTRACE_DETACH, t, 0, 0) == 0) detached = true;
            }
            if (!detached)
                LOG_W("[capture] could not detach tid=%d: %s", (int)t, strerror(errno));
        }
    };

    BIGNUM* N = nullptr;
    {
        std::string pem = fake_broker_app_cert_pem();
        if (pem.empty()) LOG_I("[capture] waiting for plugin app certificate...");
        for (int i = 0; i < 600 && pem.empty(); ++i) {
            usleep(50 * 1000);
            pem = fake_broker_app_cert_pem();
        }
        N = modulus_from_app_cert_pem(pem);
        if (!N) {
            LOG_E("[capture] could not obtain RSA modulus from plugin app certificate");
            cleanup_detach();
            return R;
        }
        LOG_I("[capture] modulus from app certificate (%d bits)", BN_num_bits(N));
    }
    // Wait until a signing frame is active on the caller stack.
    StackRange caller{};
    int64_t caller_shift = 0;
    {
        auto try_find_caller = [&](StackRange& out) -> bool {
            std::vector<StackRange> all_stacks = list_stack_ranges(target);
            BN_CTX* cctx = BN_CTX_new();
            std::vector<uint8_t> em(256), a_buf(256), b_buf(256);
            // Search a window around the expected caller-frame offset: the
            // signing frame depth depends on the caller build, so allow a few
            // hundred bytes of drift.
            const int64_t kScan = 1024;
            const size_t tbl_len = 4096 + (size_t)(2 * kScan);
            std::vector<uint8_t> tbl(tbl_len, 0);
            bool found = false;
            for (const auto& stk : all_stacks) {
                if (stk.hi < 0x8000 || stk.hi - stk.lo < 0x8000) continue;
                uint64_t chunk = stk.hi - 0x8000;
                uint64_t scan_start = chunk + 0x3d30 - kScan;
                if (!read_tracee_mem(target, scan_start, tbl.data(), tbl.size())) continue;
                for (int64_t off = 0; off <= 2 * kScan; off += 4) {
                    bool has_one = false;
                    for (int i = 0; i < 16 && !has_one; ++i) {
                        const uint8_t* p = tbl.data() + (size_t)off + i * 256;
                        if (p[0] != 1) continue;
                        bool zero = true;
                        for (int k = 1; k < 256; ++k) if (p[k] != 0) { zero = false; break; }
                        if (zero) has_one = true;
                    }
                    if (!has_one) continue;
                    int64_t delta = off - kScan;
                    std::vector<BIGNUM*> ent;
                    bool ent_ok = true;
                    for (int i = 0; i < 16; ++i) {
                        BIGNUM* e = bn_from_le256(tbl.data() + (size_t)off + i * 256);
                        if (!e || BN_is_zero(e) || BN_cmp(e, N) >= 0) {
                            if (e) BN_free(e);
                            ent_ok = false;
                            break;
                        }
                        ent.push_back(e);
                    }
                    BIGNUM* base = nullptr;
                    bool base_ok = ent_ok && find_table_base(ent, N, cctx, &base);
                    free_bn_vector(ent);
                    if (!base_ok) continue;
                    bool ok = read_tracee_mem(target, chunk + 0x58d0 + delta, em.data(), 256) &&
                              read_tracee_mem(target, chunk + 0x2ad8 + delta, a_buf.data(), 256) &&
                              read_tracee_mem(target, chunk + 0x2bd8 + delta, b_buf.data(), 256);
                    bool match = false;
                    if (ok) {
                        BIGNUM* em_bn = BN_bin2bn(em.data(), 256, nullptr);
                        BIGNUM* b08_bn = bn_from_le256(b_buf.data());
                        BIGNUM* prod = BN_new();
                        BN_mod_mul(prod, em_bn, b08_bn, N, cctx);
                        match = BN_cmp(prod, base) == 0;
                        BN_free(prod); BN_free(em_bn); BN_free(b08_bn);
                    }
                    BN_free(base);
                    if (match) {
                        out = stk;
                        caller_shift = delta;
                        found = true;
                        LOG_I("[capture] caller stack hi=0x%lx lo=0x%lx size=0x%lx shift=%ld",
                              (unsigned long)stk.hi, (unsigned long)stk.lo,
                              (unsigned long)(stk.hi - stk.lo), (long)delta);
                        break;
                    }
                }
                if (found) break;
            }
            BN_CTX_free(cctx);
            return found;
        };
        for (int attempt = 0; attempt < 600; ++attempt) {
            if (try_find_caller(caller)) break;
            usleep(100 * 1000);
        }
        if (caller.hi == 0) {
            LOG_E("[capture] could not locate caller stack with active signing frame");
            BN_free(N);
            cleanup_detach();
            return R;
        }
    }
    const uint64_t caller_chunk = caller.hi - 0x8000;
    const uint64_t table_va = caller_chunk + 0x3d30 + (uint64_t)caller_shift;
    const uint64_t desc_va  = caller_chunk + 0x4d30 + (uint64_t)caller_shift;
    const uint64_t em_va    = caller_chunk + 0x58d0 + (uint64_t)caller_shift;
    const uint64_t a08_va   = caller_chunk + 0x2ad8 + (uint64_t)caller_shift;
    const uint64_t b08_va   = caller_chunk + 0x2bd8 + (uint64_t)caller_shift;

    // Optional diagnostic dump of the probe and sampling data.
    const char* dump_dir_env = std::getenv("BBL_CAP_DUMP");
    std::string dump_dir = dump_dir_env ? dump_dir_env : "";
    std::vector<std::string> probe_log;
    std::vector<std::array<uint8_t, 10 * 0x120>> desc_hist;
    if (!dump_dir.empty()) {
        desc_hist.reserve(40000);
        if (FILE* fm = std::fopen((dump_dir + "/maps.txt").c_str(), "w")) {
            char mp[64];
            std::snprintf(mp, sizeof(mp), "/proc/%d/maps", (int)target);
            std::ifstream mf(mp);
            std::string line;
            while (std::getline(mf, line)) std::fprintf(fm, "%s\n", line.c_str());
            std::fprintf(fm, "# tids %zu\n", enumerate_tids(target).size());
            std::fclose(fm);
        }
    }

    // ---- Probe worker thread stacks -------------------------------------
    // Workers only run during part of each signing cycle, so a stack needs
    // to be watched across a full cycle or more to be seen changing with a
    // worker's large-integer profile.
    const uint64_t PROBE_CHUNK = 0x8000;
    const int kMinWorkerScore = 200;
    const size_t kExpectedWorkers = 10;
    struct CandStack { StackRange s; int best_score = -1; };
    std::vector<CandStack> cands;
    {
        double probe_max_seconds = 4.0;
        if (const char* ps = std::getenv("BBL_PROBE_SECS")) {
            double v = std::atof(ps);
            if (v > 0) probe_max_seconds = v;
        }
        std::vector<StackRange> stacks = list_stack_ranges(target);
        std::vector<std::vector<uint8_t>> prev(stacks.size());
        std::vector<int> best_sc(stacks.size(), 0);
        for (size_t i = 0; i < stacks.size(); ++i)
            read_stack_slice(target, stacks[i], PROBE_CHUNK, prev[i]);
        auto t_probe = std::chrono::steady_clock::now();
        int sweeps = 0;
        for (;;) {
            double elapsed = std::chrono::duration<double>(
                                 std::chrono::steady_clock::now() - t_probe).count();
            if (elapsed >= probe_max_seconds) break;
            if (elapsed >= 0.8) {
                size_t strong = 0;
                for (int sc : best_sc) if (sc >= kMinWorkerScore) ++strong;
                if (strong >= kExpectedWorkers) break;
            }
            if (sweeps > 0 && sweeps % 20 == 0) {
                std::vector<StackRange> now_stacks = list_stack_ranges(target);
                if (now_stacks.size() != stacks.size()) {
                    stacks = std::move(now_stacks);
                    prev.assign(stacks.size(), {});
                    best_sc.assign(stacks.size(), 0);
                    for (size_t i = 0; i < stacks.size(); ++i)
                        read_stack_slice(target, stacks[i], PROBE_CHUNK, prev[i]);
                }
            }
            for (size_t i = 0; i < stacks.size(); ++i) {
                std::vector<uint8_t> cur;
                if (!read_stack_slice(target, stacks[i], PROBE_CHUNK, cur)) continue;
                if (cur.size() != prev[i].size()) { prev[i].swap(cur); continue; }
                if (std::memcmp(cur.data(), prev[i].data(), cur.size()) == 0) continue;
                int sc = 0;
                uint64_t sz = cur.size();
                for (uint64_t off = 0; off + 256 <= sz; off += 4) {
                    if (std::memcmp(prev[i].data() + off, cur.data() + off, 256) == 0) continue;
                    const uint8_t* w = cur.data() + off;
                    if (w[255] != 0 && w[254] != 0 && w[253] != 0) {
                        int nz = 0;
                        for (int k = 0; k < 64; ++k)
                            if (w[k * 4] || w[k * 4 + 1] || w[k * 4 + 2] || w[k * 4 + 3]) ++nz;
                        if (nz >= 60) ++sc;
                    }
                }
                if (sc > best_sc[i]) {
                    best_sc[i] = sc;
                    if (!dump_dir.empty()) {
                        char ln[160];
                        std::snprintf(ln, sizeof(ln), "sweep %d lo 0x%llx hi 0x%llx score %d",
                                      sweeps, (unsigned long long)stacks[i].lo,
                                      (unsigned long long)stacks[i].hi, sc);
                        probe_log.push_back(ln);
                    }
                }
                prev[i].swap(cur);
            }
            ++sweeps;
            usleep(2000);
        }
        for (size_t i = 0; i < stacks.size(); ++i)
            if (best_sc[i] >= kMinWorkerScore)
                cands.push_back({stacks[i], best_sc[i]});
        LOG_I("[capture] probe sweeps=%d stacks=%zu candidates=%zu",
              sweeps, stacks.size(), cands.size());
    }
    std::sort(cands.begin(), cands.end(),
              [](const CandStack& a, const CandStack& b) { return a.best_score > b.best_score; });
    if (cands.size() > 24) cands.resize(24);

    // ---- Locate the caller stack that holds EM, power table and slots ----
    // ---- Record worker accumulator streams and descriptor completions ----
    struct WorkerRec {
        uint64_t hi = 0;
        std::vector<std::array<uint8_t, 320>> frames;
    };
    std::vector<WorkerRec> recs(cands.size());
    for (size_t i = 0; i < cands.size(); ++i) {
        recs[i].hi = cands[i].s.hi;
        recs[i].frames.reserve(40000);
    }
    std::vector<DescSnapshot> snaps;
    snaps.reserve(8);
    std::vector<uint8_t> descbuf(10 * 0x120, 0);
    std::vector<uint8_t> tmp_table(4096, 0), tmp_em(256, 0), tmp_a(256, 0), tmp_b(256, 0);
    bool prev_complete = false;
    const double duration = 5.2;
    const size_t snap_target = 4;
    useconds_t interval_us = 50;
    if (const char* su = std::getenv("BBL_SAMPLE_US")) {
        int v = std::atoi(su);
        if (v > 0) interval_us = (useconds_t)v;
    }
    const double t0 = now_s();
    size_t epoch = 0;
    std::vector<struct iovec> liov(recs.size() + 1), riov(recs.size() + 1);
    while (epoch < 40000 && (now_s() - t0 < duration || snaps.size() < snap_target)) {
        // Read the descriptor block together with the worker frames in one
        // call, descriptor first, so a worker finishing between the two
        // reads is still visible in the frame recorded for this epoch.
        for (size_t ci = 0; ci < recs.size(); ++ci) {
            recs[ci].frames.emplace_back();
            recs[ci].frames.back().fill(0);
        }
        liov[0].iov_base = descbuf.data();
        liov[0].iov_len = descbuf.size();
        riov[0].iov_base = (void*)desc_va;
        riov[0].iov_len = descbuf.size();
        size_t want_bytes = descbuf.size();
        for (size_t ci = 0; ci < recs.size(); ++ci) {
            auto& fr = recs[ci].frames.back();
            liov[ci + 1].iov_base = fr.data();
            liov[ci + 1].iov_len = fr.size();
            riov[ci + 1].iov_base = (void*)(recs[ci].hi - 0x17d0);
            riov[ci + 1].iov_len = fr.size();
            want_bytes += fr.size();
        }
        ssize_t got = process_vm_readv(target, liov.data(), (unsigned long)liov.size(),
                                       riov.data(), (unsigned long)riov.size(), 0);
        bool have_desc = got == (ssize_t)want_bytes;
        if (!have_desc) {
            // Fall back to individual reads if a region is unavailable.
            have_desc = read_tracee_mem(target, desc_va, descbuf.data(), descbuf.size());
            for (size_t ci = 0; ci < recs.size(); ++ci) {
                auto& fr = recs[ci].frames.back();
                if (!read_tracee_mem(target, recs[ci].hi - 0x17d0, fr.data(), fr.size()))
                    fr.fill(0);
            }
        }
        if (!dump_dir.empty()) {
            std::array<uint8_t, 10 * 0x120> d{};
            std::memcpy(d.data(), descbuf.data(), d.size());
            desc_hist.push_back(d);
        }
        bool all_ok = false;
        uint32_t cur_lo[10], cur_hi[10];
        if (have_desc) {
            all_ok = true;
            for (int j = 0; j < 10; ++j) {
                const uint8_t* b = descbuf.data() + j * 0x120;
                read_u32(b + 0x10, cur_lo[j]);
                read_u32(b + 0x14, cur_hi[j]);
                uint32_t cnt = 0;
                read_u32(b + 0x118, cnt);
                if (cnt != 1 || cur_lo[j] >= 10 ||
                    (cur_hi[j] != 128 && cur_hi[j] != 512)) {
                    all_ok = false;
                    break;
                }
            }
        }
        if (all_ok && !prev_complete && snaps.size() < 8) {
            DescSnapshot ds;
            ds.epoch = epoch;
            bool all_read = true;
            for (int j = 0; j < 10; ++j) {
                const uint8_t* b = descbuf.data() + j * 0x120;
                std::memcpy(ds.desc_bytes[j], b + 0x18, 256);
                ds.lo[j] = cur_lo[j];
                ds.hi[j] = cur_hi[j];
            }
            all_read &= read_tracee_mem(target, table_va, ds.table, sizeof(ds.table));
            all_read &= read_tracee_mem(target, em_va, ds.em, sizeof(ds.em));
            all_read &= read_tracee_mem(target, a08_va, ds.a08, sizeof(ds.a08));
            all_read &= read_tracee_mem(target, b08_va, ds.b08, sizeof(ds.b08));
            if (all_read) snaps.push_back(ds);
        }
        prev_complete = all_ok;
        ++epoch;
        usleep(interval_us);
    }
    LOG_I("[capture] recorded epochs=%zu candidates=%zu completions=%zu",
          epoch, recs.size(), snaps.size());
    if (!dump_dir.empty()) {
        if (FILE* fm = std::fopen((dump_dir + "/meta.txt").c_str(), "w")) {
            std::fprintf(fm, "epochs %zu\ninterval_us %u\n",
                         epoch, (unsigned)interval_us);
            std::fprintf(fm, "caller_lo 0x%llx\ncaller_hi 0x%llx\ncaller_shift %lld\n",
                         (unsigned long long)caller.lo, (unsigned long long)caller.hi,
                         (long long)caller_shift);
            for (const auto& l : probe_log) std::fprintf(fm, "%s\n", l.c_str());
            for (size_t i = 0; i < cands.size(); ++i)
                std::fprintf(fm, "cand %zu lo 0x%llx hi 0x%llx score %d\n", i,
                             (unsigned long long)cands[i].s.lo,
                             (unsigned long long)cands[i].s.hi, cands[i].best_score);
            for (size_t i = 0; i < recs.size(); ++i)
                std::fprintf(fm, "rec %zu hi 0x%llx frames %zu\n", i,
                             (unsigned long long)recs[i].hi, recs[i].frames.size());
            for (const auto& ds : snaps)
                std::fprintf(fm, "snap epoch %zu\n", ds.epoch);
            std::fclose(fm);
        }
        if (FILE* ff = std::fopen((dump_dir + "/frames.bin").c_str(), "wb")) {
            const std::array<uint8_t, 320> zero{};
            for (size_t e = 0; e < epoch; ++e) {
                for (size_t ci = 0; ci < recs.size(); ++ci) {
                    if (e < recs[ci].frames.size())
                        std::fwrite(recs[ci].frames[e].data(), 1, 320, ff);
                    else
                        std::fwrite(zero.data(), 1, 320, ff);
                }
            }
            std::fclose(ff);
        }
        if (FILE* fd = std::fopen((dump_dir + "/desc.bin").c_str(), "wb")) {
            for (const auto& d : desc_hist)
                std::fwrite(d.data(), 1, d.size(), fd);
            std::fclose(fd);
        }
        if (FILE* fs = std::fopen((dump_dir + "/snaps.txt").c_str(), "w")) {
            auto hexline = [&](const char* tag, const uint8_t* p, size_t n) {
                std::fprintf(fs, "%s ", tag);
                for (size_t i = 0; i < n; ++i) std::fprintf(fs, "%02x", p[i]);
                std::fprintf(fs, "\n");
            };
            for (const auto& ds : snaps) {
                std::fprintf(fs, "snap epoch %zu\n", ds.epoch);
                for (int j = 0; j < 10; ++j) {
                    std::fprintf(fs, "slot %d lo %u hi %u\n", j, ds.lo[j], ds.hi[j]);
                }
                hexline("table", ds.table, sizeof(ds.table));
                hexline("em", ds.em, sizeof(ds.em));
                hexline("a08", ds.a08, sizeof(ds.a08));
                hexline("b08", ds.b08, sizeof(ds.b08));
            }
            std::fclose(fs);
        }
    }
    if (snaps.empty()) {
        LOG_E("[capture] no completed signing cycle observed");
        BN_free(N);
        cleanup_detach();
        return R;
    }

    BN_CTX* ctx = BN_CTX_new();
    bool recovered = false;
    std::vector<uint8_t> final_p, final_q, final_dp, final_dq, final_d;

    for (const auto& ds : snaps) {
        std::vector<BIGNUM*> entries;
        for (int i = 0; i < 16; ++i) {
            BIGNUM* e = bn_from_le256(ds.table + i * 256);
            if (!e || BN_is_zero(e) || BN_cmp(e, N) >= 0) {
                if (e) BN_free(e);
                free_bn_vector(entries);
                entries.clear();
                break;
            }
            entries.push_back(e);
        }
        if (entries.size() != 16) {
            LOG_W("[capture] completion epoch=%zu has invalid power table", ds.epoch);
            continue;
        }
        BIGNUM* base = nullptr;
        if (!find_table_base(entries, N, ctx, &base)) {
            LOG_W("[capture] completion epoch=%zu power table has no unique base", ds.epoch);
            free_bn_vector(entries);
            continue;
        }
        free_bn_vector(entries);

        BIGNUM* em = BN_bin2bn(ds.em, 256, nullptr);
        BIGNUM* a08 = bn_from_le256(ds.a08);
        BIGNUM* b08 = bn_from_le256(ds.b08);
        if (!em || !a08 || !b08) { BN_free(base); if(em)BN_free(em); if(a08)BN_free(a08); if(b08)BN_free(b08); continue; }
        BIGNUM* tmp = BN_new();
        BN_mod_mul(tmp, em, b08, N, ctx);
        if (BN_cmp(tmp, base) != 0) {
            LOG_W("[capture] completion epoch=%zu EM*blinding != base", ds.epoch);
            BN_free(tmp); BN_free(em); BN_free(a08); BN_free(b08); BN_free(base);
            continue;
        }
        BN_free(tmp);

        std::vector<std::string> invpow;
        auto cmap = build_contribution_map(base, N, ctx, invpow);
        // Candidate chain starts for one accumulator stream: the most recent
        // epochs whose value is a small power of the base, i.e. the reset
        // state or a few steps after it, where the accumulated exponent still
        // fits the contribution map. Starting there needs no exact reset
        // frame. Up to three recent runs are kept since an older cycle can
        // also look like a start.
        auto find_starts = [&](int ci, int off, int64_t from_ep, std::vector<int64_t>& out) {
            const auto& frames = recs[ci].frames;
            bool in_run = false;
            for (int64_t ep = from_ep; ep >= 0 && out.size() < 3; --ep) {
                bool hit = false;
                if ((size_t)ep < frames.size()) {
                    std::string key(reinterpret_cast<const char*>(frames[(size_t)ep].data() + off), 256);
                    hit = cmap.find(key) != cmap.end();
                }
                if (hit && !in_run) out.push_back(ep);
                in_run = hit;
            }
        };
        struct SlotMap {
            int ci = -1;
            int off = -1;
            size_t first = 0;
            BIGNUM* exp = nullptr;
        };
        auto try_stream = [&](int ci, int off, int64_t from_ep, size_t end_ep,
                              const BIGNUM* f, int hi, SlotMap* out) -> bool {
            std::vector<int64_t> starts;
            find_starts(ci, off, from_ep, starts);
            for (int64_t e : starts) {
                BIGNUM* ex = nullptr;
                if (reconstruct_share(recs[ci].frames, off, (size_t)e, end_ep,
                                      N, base, f, ctx, cmap, invpow, hi, &ex)) {
                    if (out->exp) BN_free(out->exp);
                    out->ci = ci;
                    out->off = off;
                    out->first = (size_t)e;
                    out->exp = ex;
                    return true;
                }
            }
            return false;
        };
        // Locate each slot's final accumulator: one pass over the recorded
        // frames matching all slot values at once.
        std::vector<int> found_ci(10, -1), found_off(10, -1);
        std::vector<int64_t> found_ep(10, -1);
        {
            uint64_t pref[10];
            for (int j = 0; j < 10; ++j) std::memcpy(&pref[j], ds.desc_bytes[j], 8);
            int remaining = 10;
            for (size_t ep = 0; ep < epoch && remaining > 0; ++ep) {
                for (size_t ci = 0; ci < recs.size() && remaining > 0; ++ci) {
                    if (ep >= recs[ci].frames.size()) continue;
                    const auto& fr = recs[ci].frames[ep];
                    for (int off = 0; off + 256 <= 320 && remaining > 0; off += 4) {
                        uint64_t p = 0;
                        std::memcpy(&p, fr.data() + off, 8);
                        for (int j = 0; j < 10; ++j) {
                            if (found_ci[j] >= 0 || p != pref[j]) continue;
                            if (std::memcmp(fr.data() + off, ds.desc_bytes[j], 256) == 0) {
                                found_ci[j] = (int)ci;
                                found_off[j] = off;
                                found_ep[j] = (int64_t)ep;
                                --remaining;
                            }
                        }
                    }
                }
            }
        }
        std::vector<SlotMap> maps(10);
        int map_fails = 0;
        for (int j = 0; j < 10; ++j) {
            BIGNUM* f = bn_from_le256(ds.desc_bytes[j]);
            if (found_ci[j] < 0) {
                LOG_W("[capture] completion epoch=%zu slot=%d final accumulator not captured",
                      ds.epoch, j);
                ++map_fails;
            } else {
                size_t end_ep = std::max<size_t>(ds.epoch + 2, (size_t)found_ep[j] + 2);
                if (!try_stream(found_ci[j], found_off[j], found_ep[j], end_ep,
                                f, (int)ds.hi[j], &maps[j])) {
                    LOG_W("[capture] completion epoch=%zu slot=%d chain reconstruction failed from stack %d offset %d",
                          ds.epoch, j, found_ci[j], found_off[j]);
                    ++map_fails;
                }
            }
            BN_free(f);
            if (map_fails >= 3) {
                LOG_W("[capture] completion epoch=%zu: %d slots failed; skipping snapshot",
                      ds.epoch, map_fails);
                break;
            }
        }
        size_t unmapped = 0;
        for (int j = 0; j < 10; ++j) if (maps[j].ci < 0) ++unmapped;
        // Resolve a few remaining slots by chain reconstruction: either the
        // final value was produced and overwritten between two samples, or
        // the reset frame was missed. Match the remaining candidate stacks by
        // reconstructing their chains and checking the anchored exponent
        // against the slot's final value.
        if (unmapped > 0 && unmapped <= 2) {
            std::vector<bool> ci_used(recs.size(), false);
            for (int j = 0; j < 10; ++j)
                if (maps[j].ci >= 0) ci_used[maps[j].ci] = true;
            for (int j = 0; j < 10; ++j) {
                if (maps[j].ci >= 0) continue;
                BIGNUM* f = bn_from_le256(ds.desc_bytes[j]);
                bool done = false;
                for (size_t ci = 0; ci < recs.size() && !done; ++ci) {
                    if (ci_used[ci]) continue;
                    for (int off = 0; off + 256 <= 320 && !done; off += 4) {
                        if (try_stream((int)ci, off, (int64_t)ds.epoch, ds.epoch + 2,
                                       f, (int)ds.hi[j], &maps[j])) {
                            ci_used[ci] = true;
                            done = true;
                            LOG_I("[capture] completion epoch=%zu slot=%d matched stack %zu offset %d by chain",
                                  ds.epoch, j, ci, off);
                        }
                    }
                }
                BN_free(f);
            }
        }
        bool all_mapped = true;
        for (int j = 0; j < 10; ++j)
            if (maps[j].ci < 0) { all_mapped = false; break; }
        if (!all_mapped) {
            for (auto& m : maps) if (m.exp) BN_free(m.exp);
            BN_free(em); BN_free(a08); BN_free(b08); BN_free(base);
            continue;
        }
        LOG_I("[capture] completion epoch=%zu: all descriptor slots mapped", ds.epoch);

        BIGNUM* sum = BN_new();
        BN_zero(sum);
        bool all_shares = true;
        for (int j = 0; j < 10; ++j) {
            if (!maps[j].exp) { all_shares = false; break; }
            BN_add(sum, sum, maps[j].exp);
            BN_free(maps[j].exp);
            maps[j].exp = nullptr;
        }

        if (all_shares) {
            // Verify against the signature value recovered from the caller
            // stack: signature = product(slot powers) * unblinding factor.
            BIGNUM* prod = BN_new();
            BN_one(prod);
            for (int j = 0; j < 10; ++j) {
                BIGNUM* f = bn_from_le256(ds.desc_bytes[j]);
                BN_mod_mul(prod, prod, f, N, ctx);
                BN_free(f);
            }
            BIGNUM* sigval = BN_new();
            BN_mod_mul(sigval, prod, a08, N, ctx);
            BIGNUM* check = BN_new();
            BN_mod_exp(check, em, sum, N, ctx);
            bool valid = BN_cmp(check, sigval) == 0;
            if (valid) {
                BIGNUM* p = nullptr, *q = nullptr, *dp = nullptr, *dq = nullptr;
                if (factor_from_private_exponent(N, sum, version_02_05_03_63::E_PUB,
                                                 &p, &q, &dp, &dq)) {
                    final_p = bn_be_fixed256(p);
                    final_q = bn_be_fixed256(q);
                    final_dp = bn_be_fixed256(dp);
                    final_dq = bn_be_fixed256(dq);
                    final_d = bn_be_fixed256(sum);
                    R.have_exponent = true;
                    R.N_be  = bn_be_fixed256(N);
                    R.p_be  = final_p;
                    R.q_be  = final_q;
                    R.dp_be = final_dp;
                    R.dq_be = final_dq;
                    R.d_be  = final_d;
                    R.ok = true;
                    recovered = true;
                    LOG_I("[capture] exponent shares verified (d=%d bits); modulus factored",
                          BN_num_bits(sum));
                    BN_free(p); BN_free(q); BN_free(dp); BN_free(dq);
                } else {
                    LOG_W("[capture] signature verified but modulus factoring failed");
                }
            } else {
                LOG_W("[capture] signature self-check failed at epoch=%zu", ds.epoch);
            }
            BN_free(prod); BN_free(sigval); BN_free(check);
        }
        BN_free(sum);
        BN_free(em); BN_free(a08); BN_free(b08); BN_free(base);
        if (recovered) break;
    }

    BN_CTX_free(ctx);
    BN_free(N);
    cleanup_detach();
    return R;
}
