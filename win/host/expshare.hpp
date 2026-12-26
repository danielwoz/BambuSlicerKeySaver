#pragma once
#include <functional>
#include <string>

namespace bbl {
// Diagnostic stack/memory probe for the exponent-share signing path.
void probe_thread_stacks(const std::string& app_cert_pem,
                         const std::function<void()>& trigger, int seconds);

struct ExpCaptureResult {
    bool ok = false;
    int chains = 0;
    std::string detail;
};

// Capture the signing workers' exponent-share accumulator stacks in-process,
// reconstruct the ten shares, factor the app-certificate modulus, and write
// the PKCS#1 key PEM (plus a sibling metadata file) at out_path.
ExpCaptureResult capture_exp_shares_and_recover(const std::string& app_cert_pem,
                                                const std::function<void()>& trigger,
                                                int seconds,
                                                const std::string& out_path);
}
