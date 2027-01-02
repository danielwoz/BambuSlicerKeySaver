#pragma once
// Estimated progress for the auto-capture flow.
//
// Each stage has a nominal reference duration and a normal-range budget set to
// twice that reference duration (slower end-user PCs). While a stage runs the
// bar advances from the stage floor toward 95% of the stage span based on the
// stage clock; when the stage finishes it snaps to the stage ceiling. This gives
// useful motion during long work while never claiming a key is done before it
// is extracted.
//
// The cloud app certificate stage is optional: when it is skipped its budget is
// left out of the totals so the bar still maps the remaining work to 0..100.

#include "capture_ui.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdio>

namespace bbl_progress {

struct StageBudget {
    const char* label;
    int reference_sec;   // nominal duration on the reference machine
    int normal_sec;      // expected duration on a slower PC (2 x reference)
};

inline constexpr int kStageCount = 5;
inline constexpr int kStageAppCert = 3;
inline constexpr std::array<StageBudget, kStageCount> kStages{{
    {"Checking BambuStudio setup\u2026", 15, 30},
    {"Recovering config AES key (network_engine.key)\u2026", 15, 30},
    {"Recovering debug-log AES key\u2026", 15, 30},
    {"Fetching cloud app certificate\u2026", 20, 40},
    {"Capturing slicer RSA key (this is the slow step)\u2026", 55, 110},
}};

inline constexpr int kMeasuredTotalSec = [] {
    int n = 0;
    for (const auto& s : kStages) n += s.reference_sec;
    return n;
}();
inline constexpr int kNormalTotalSec = [] {
    int n = 0;
    for (const auto& s : kStages) n += s.normal_sec;
    return n;
}();
static_assert(kMeasuredTotalSec == 120, "reference stage table changed unexpectedly");
static_assert(kNormalTotalSec == 240, "normal-range stage table changed unexpectedly");

class ProgressTracker {
public:
    using Clock = std::chrono::steady_clock;

    ProgressTracker(const CaptureUI* ui, bool console_progress, bool include_app_cert = true,
                    FILE* out = stderr)
        : ui_(ui), console_(console_progress), out_(out), start_(Clock::now()) {
        enabled_[kStageAppCert] = include_app_cert;
        for (int i = 0; i < kStageCount; ++i)
            if (enabled_[i]) normal_total_sec_ += kStages[i].normal_sec;
    }

    ProgressTracker(const ProgressTracker&) = delete;
    ProgressTracker& operator=(const ProgressTracker&) = delete;

    ~ProgressTracker() { finish(); }

    void begin(int stage) {
        if (finished_) return;
        if (stage < 0 || stage >= kStageCount || !enabled_[stage]) return;
        stage_ = stage;
        stage_start_ = Clock::now();
        stage_done_ = false;
        last_percent_ = std::max(last_percent_, (int)std::floor(stage_start_percent(stage)));
        emit(true);
    }

    void complete(int stage) {
        if (finished_) return;
        if (stage < 0 || stage >= kStageCount || !enabled_[stage]) return;
        int end = percent_for(stage, 0.0, true);
        last_percent_ = std::max(last_percent_, end);
        if (stage_ == stage) stage_done_ = true;
        emit(true);
    }

    void tick() {
        if (finished_ || stage_ < 0 || paused_) return;
        emit(false);
    }

    void pause() {
        if (paused_ || finished_) return;
        paused_at_ = Clock::now();
        paused_ = true;
    }

    void resume() {
        if (!paused_ || finished_) return;
        auto now = Clock::now();
        auto d = now - paused_at_;
        paused_total_ += d;
        start_ += d;
        stage_start_ += d;
        paused_ = false;
        emit(false);
    }

    void finish() {
        if (finished_) return;
        finished_ = true;
        if (last_percent_ < 100) {
            last_percent_ = 100;
            if (stage_ < 0) stage_ = kStageCount - 1;
            stage_done_ = true;
            emit(true);
        }
    }

    int percent() const { return current_percent(); }
    int elapsed_sec() const { return elapsed_active_sec(); }
    int normal_sec() const { return normal_total_sec_; }
    bool over_normal() const { return elapsed_active_sec() > normal_total_sec_; }

    static const char* stage_label(int stage) {
        return (stage >= 0 && stage < kStageCount) ? kStages[stage].label : "";
    }

private:
    double stage_start_percent(int stage) const {
        if (stage <= 0) return 0.0;
        int prefix = 0;
        for (int i = 0; i < stage && i < kStageCount; ++i)
            if (enabled_[i]) prefix += kStages[i].normal_sec;
        return 100.0 * (double)prefix / (double)normal_total_sec_;
    }

    double stage_span_percent(int stage) const {
        if (stage < 0 || stage >= kStageCount || !enabled_[stage]) return 0.0;
        return 100.0 * (double)kStages[stage].normal_sec / (double)normal_total_sec_;
    }

    // Percentage for a stage given its elapsed active time. A finished stage
    // snaps to its ceiling; an unfinished stage caps at 95% of its span so the
    // bar never reaches the next stage ceiling before that key's result arrives.
    int percent_for(int stage, double stage_elapsed_sec, bool finished_stage) const {
        if (stage < 0 || stage >= kStageCount || !enabled_[stage]) return last_percent_;
        double start = stage_start_percent(stage);
        double span = stage_span_percent(stage);
        double frac = finished_stage ? 1.0 : 0.95;
        if (!finished_stage) {
            double norm = (double)kStages[stage].normal_sec;
            frac = norm > 0.0 ? std::clamp(stage_elapsed_sec / norm, 0.0, 0.95) : 0.0;
        }
        int pct = (int)std::llround(start + span * frac);
        return std::clamp(pct, 0, 100);
    }

    double stage_elapsed_sec() const {
        if (stage_ < 0) return 0.0;
        Clock::time_point now = paused_ ? paused_at_ : Clock::now();
        return std::chrono::duration<double>(now - stage_start_).count();
    }

    int elapsed_active_sec() const {
        Clock::time_point now = paused_ ? paused_at_ : Clock::now();
        auto ns = now - start_ - paused_total_;
        long long sec = std::chrono::duration_cast<std::chrono::seconds>(ns).count();
        return (int)std::max<long long>(0, sec);
    }

    int current_percent() const {
        if (finished_) return 100;
        if (stage_ < 0 || stage_ >= kStageCount) return last_percent_;
        int pct = percent_for(stage_, stage_elapsed_sec(), stage_done_);
        if (pct < last_percent_) pct = last_percent_;
        if (!stage_done_ && pct > 99) pct = 99;
        return std::clamp(pct, 0, 100);
    }

    static void format_clock(char* buf, size_t n, int sec) {
        if (!buf || !n) return;
        if (sec < 0) sec = 0;
        std::snprintf(buf, n, "%d:%02d", sec / 60, sec % 60);
    }

    void emit(bool force) {
        int pct = current_percent();
        int elapsed = elapsed_active_sec();
        bool over = elapsed > normal_total_sec_;
        const char* label = (stage_ >= 0 && stage_ < kStageCount) ? kStages[stage_].label : "";

        if (ui_ && ui_->on_progress &&
            (force || pct != ui_last_pct_ || elapsed != ui_last_elapsed_ || over != ui_last_over_)) {
            ui_->on_progress(ui_->ctx, pct, elapsed, normal_total_sec_, over);
            ui_last_pct_ = pct;
            ui_last_elapsed_ = elapsed;
            ui_last_over_ = over;
        }

        if (console_ && out_ &&
            (force || elapsed - con_last_sec_ >= 5 || pct != con_last_pct_)) {
            char el[16], nm[16];
            format_clock(el, sizeof el, elapsed);
            format_clock(nm, sizeof nm, normal_total_sec_);
            std::fprintf(out_,
                "[auto-capture] progress %d%% (elapsed %s, normal up to %s, %s) \u2014 %s\n",
                pct, el, nm, over ? "longer than usual" : "within normal range", label);
            std::fflush(out_);
            con_last_sec_ = elapsed;
            con_last_pct_ = pct;
        }
    }

    const CaptureUI* ui_ = nullptr;
    bool console_ = false;
    FILE* out_ = nullptr;
    Clock::time_point start_{};
    Clock::time_point stage_start_{};
    Clock::time_point paused_at_{};
    std::chrono::steady_clock::duration paused_total_{};
    std::array<bool, kStageCount> enabled_ = {true, true, true, true, true};
    int normal_total_sec_ = 0;
    bool paused_ = false;
    bool finished_ = false;
    bool stage_done_ = false;
    int stage_ = -1;
    int last_percent_ = 0;
    int ui_last_pct_ = -1;
    int ui_last_elapsed_ = -1;
    bool ui_last_over_ = false;
    int con_last_sec_ = -1;
    int con_last_pct_ = -1;
};

}  // namespace bbl_progress
