#pragma once
#include <cstdint>
#include <functional>
#include <string>

// Windows plugin download/cache helpers. Fetches bambu_networking.dll from the
// Bambu CDN with the system curl, and extracts the ZIP with the system tar
// (both ship with Windows 10+). The supported plugin build is cached under
// %LOCALAPPDATA% so later runs reuse it.
namespace bbl {

// version: full plugin version, e.g. "02.09.02.50"; empty -> tool default.
// The CDN resolves the version's minor-line channel. on_progress, when set, is
// called with (done, total) byte counts during the download.
std::string download_plugin_win(
    const std::string& version = "",
    const std::function<void(std::uint64_t, std::uint64_t)>& on_progress = {});

// Path to an already-downloaded plugin for `version` (empty -> tool default),
// or "" if not cached. Never downloads; use download_plugin_win() to fetch.
std::string cached_plugin_path(const std::string& version = "");

// True when `path` is the expected Windows DLL for `version` (identified by its
// on-disk size, the same signal version.cpp uses to recognise a build).
bool plugin_file_matches_version(const std::string& path, const std::string& version = "");

}  // namespace bbl
