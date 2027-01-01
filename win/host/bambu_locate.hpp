#pragma once
#include <functional>
#include <string>

// Locate (or download) a genuine Bambu Studio installation to borrow its signed
// binaries and certificate resources. The key saver needs a genuine signed
// bambu-studio.exe / BambuStudio.dll for the plugin's Authenticode check and the
// public certs under resources\cert; this finds them on any machine, installed
// or not, rather than bundling version-specific copies.
namespace bbl {

struct BambuStudio {
    std::string dir;       // directory containing bambu-studio.exe
    std::string exe;       // bambu-studio.exe (signed)
    std::string dll;       // BambuStudio.dll (signed), empty if absent
    std::string cert_dir;  // resources\cert, empty if absent
    bool ok() const { return !exe.empty(); }
};

// Find an installed Bambu Studio via the registry and common install paths.
// Never touches the network.
BambuStudio locate_bambu_studio();

// Locate an installed Bambu Studio, or when none is found and allow_download is
// set, download and extract the official portable package (via curl + tar) into
// a %LOCALAPPDATA% cache and use that. status(), when set, receives short
// progress lines. Returns an empty struct (ok()==false) if nothing is available.
BambuStudio ensure_bambu_studio(bool allow_download,
                                const std::function<void(const char*)>& status = {});

}  // namespace bbl
