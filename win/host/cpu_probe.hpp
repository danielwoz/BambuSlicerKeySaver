#pragma once
#include <cstdint>
#include <windows.h>

namespace bbl {

// Single-thread CPU throughput probe. Runs a dependent 64-bit integer mix loop
// (a latency-bound chain) for a fixed iteration count and returns Mops (million
// iterations/second). Takes the best of a few samples so a scheduling hiccup or
// brief throttle does not understate the machine.
inline double cpu_probe_mops() {
    const uint64_t N = 20000000ULL;
    LARGE_INTEGER f; QueryPerformanceFrequency(&f);
    double best = 0.0;
    volatile uint64_t sink = 0;
    for (int s = 0; s < 5; ++s) {
        uint64_t x = 0x9e3779b97f4a7c15ULL;
        LARGE_INTEGER a, b; QueryPerformanceCounter(&a);
        for (uint64_t i = 0; i < N; ++i) {
            x ^= x >> 23;
            x *= 0x2545F4914F6CDD1DULL;
            x += i;
            x = (x << 7) | (x >> 57);
        }
        QueryPerformanceCounter(&b);
        sink ^= x;
        double secs = double(b.QuadPart - a.QuadPart) / double(f.QuadPart);
        if (secs > 0) { double mops = double(N) / 1e6 / secs; if (mops > best) best = mops; }
    }
    (void)sink;
    return best;
}

// Map measured throughput to the stepper per-sample window (microseconds). A
// faster core needs a smaller window so each signing worker is sampled finely
// enough to capture its whole exponent chain; a slower core needs a larger
// window so the worker makes progress between samples. Clamped to the band
// proven reliable from a fast desktop down to a virtualized server.
inline int auto_step_us() {
    double mops = cpu_probe_mops();
    if (mops < 1.0) mops = 1.0;
    // Two-point fit of the per-sample window to measured single-thread
    // throughput: a fast desktop core (~762 Mops) maps to ~13us and a
    // virtualized server core (~326 Mops) to ~18us. Clamped to the band that
    // recovered the key reliably on both ends of that range.
    int us = (int)(9.3 + 2850.0 / mops + 0.5);
    if (us < 12) us = 12;
    if (us > 20) us = 20;
    return us;
}

} // namespace bbl
