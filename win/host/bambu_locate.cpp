#include "bambu_locate.hpp"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace bbl {
namespace {

std::string env(const char* k) {
    char buf[1024];
    DWORD n = GetEnvironmentVariableA(k, buf, sizeof buf);
    return (n > 0 && n < sizeof buf) ? std::string(buf, n) : std::string();
}

bool file_ok(const std::string& p) {
    DWORD a = GetFileAttributesA(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

bool dir_ok(const std::string& p) {
    DWORD a = GetFileAttributesA(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

std::string trim_slash(std::string s) {
    while (!s.empty() && (s.back() == '\\' || s.back() == '/')) s.pop_back();
    return s;
}

// Fill a BambuStudio from an install/extract directory if it holds the exe.
BambuStudio from_dir(const std::string& dir0) {
    BambuStudio b;
    std::string dir = trim_slash(dir0);
    if (dir.empty()) return b;
    std::string exe = dir + "\\bambu-studio.exe";
    if (!file_ok(exe)) return b;
    b.dir = dir;
    b.exe = exe;
    std::string dll = dir + "\\BambuStudio.dll";
    if (file_ok(dll)) b.dll = dll;
    std::string cert = dir + "\\resources\\cert";
    if (dir_ok(cert)) b.cert_dir = cert;
    return b;
}

// Read a REG_SZ value as a NUL-terminated std::string.
std::string reg_str(HKEY k, const char* name) {
    char buf[1024]; DWORD len = sizeof buf - 1, type = 0;
    if (RegQueryValueExA(k, name, nullptr, &type, reinterpret_cast<BYTE*>(buf), &len) != ERROR_SUCCESS)
        return {};
    if (type != REG_SZ && type != REG_EXPAND_SZ) return {};
    buf[len < sizeof buf ? len : sizeof buf - 1] = 0;
    return std::string(buf);
}

// Scan one Uninstall hive for a "Bambu Studio" entry and collect InstallLocation.
void scan_uninstall(HKEY root, REGSAM wow, std::vector<std::string>& out) {
    HKEY h;
    if (RegOpenKeyExA(root, "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
                      0, KEY_READ | wow, &h) != ERROR_SUCCESS)
        return;
    char name[512]; DWORD idx = 0;
    for (;;) {
        DWORD nlen = sizeof name;
        if (RegEnumKeyExA(h, idx++, name, &nlen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        HKEY sub;
        if (RegOpenKeyExA(h, name, 0, KEY_READ | wow, &sub) != ERROR_SUCCESS) continue;
        std::string display = reg_str(sub, "DisplayName");
        if (display.find("Bambu Studio") != std::string::npos) {
            std::string loc = reg_str(sub, "InstallLocation");
            if (!loc.empty()) out.push_back(loc);
            std::string icon = reg_str(sub, "DisplayIcon");  // often <dir>\bambu-studio.exe
            size_t sl = icon.find_last_of("\\/");
            if (sl != std::string::npos) out.push_back(icon.substr(0, sl));
        }
        RegCloseKey(sub);
    }
    RegCloseKey(h);
}

// Run a command line synchronously (hidden); return true iff exit code 0.
bool run(const std::string& cmd) {
    STARTUPINFOA si{}; si.cb = sizeof si;
    PROCESS_INFORMATION pi{};
    std::string mut = cmd;
    if (!CreateProcessA(nullptr, mut.data(), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return false;
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code == 0;
}

std::string slurp(const std::string& p) {
    FILE* f = std::fopen(p.c_str(), "rb");
    if (!f) return {};
    std::string s; char b[4096]; size_t n;
    while ((n = std::fread(b, 1, sizeof b, f)) > 0) s.append(b, n);
    std::fclose(f);
    return s;
}

void mkdirs(const std::string& path) {
    std::string acc;
    for (char c : path) { acc.push_back(c); if (c == '\\' || c == '/') CreateDirectoryA(acc.c_str(), nullptr); }
    CreateDirectoryA(path.c_str(), nullptr);
}

// First JSON string value for `key` at/after pos.
std::string json_str(const std::string& body, const char* key, size_t from = 0) {
    std::string pat = std::string("\"") + key + "\"";
    size_t k = body.find(pat, from);
    if (k == std::string::npos) return {};
    size_t c = body.find(':', k + pat.size());
    if (c == std::string::npos) return {};
    size_t q = body.find('"', c);
    if (q == std::string::npos) return {};
    size_t e = body.find('"', q + 1);
    if (e == std::string::npos) return {};
    return body.substr(q + 1, e - q - 1);
}

// Pick the Windows portable .zip asset URL from a GitHub release JSON body.
std::string pick_zip_asset(const std::string& body) {
    const char* key = "\"browser_download_url\":\"";
    size_t pos = 0;
    while ((pos = body.find(key, pos)) != std::string::npos) {
        size_t s = pos + std::strlen(key);
        size_t e = body.find('"', s);
        if (e == std::string::npos) break;
        std::string u = body.substr(s, e - s);
        pos = e;
        if (u.size() > 4 && u.substr(u.size() - 4) == ".zip") return u;
    }
    return {};
}

std::string studio_cache_root() {
    std::string base = env("LOCALAPPDATA");
    if (base.empty()) base = env("TEMP");
    if (base.empty()) return {};
    return base + "\\bambu_slicer_key_saver\\studio";
}

}  // namespace

BambuStudio locate_bambu_studio() {
    std::vector<std::string> cands;
    scan_uninstall(HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, cands);
    scan_uninstall(HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, cands);
    scan_uninstall(HKEY_CURRENT_USER, 0, cands);

    const std::string pf   = env("ProgramFiles");
    const std::string pfx  = env("ProgramFiles(x86)");
    const std::string lad  = env("LOCALAPPDATA");
    if (!pf.empty())  cands.push_back(pf + "\\Bambu Studio");
    if (!pfx.empty()) cands.push_back(pfx + "\\Bambu Studio");
    if (!lad.empty()) cands.push_back(lad + "\\Programs\\Bambu Studio");
    cands.push_back("C:\\Program Files\\Bambu Studio");

    // A cached portable extraction counts as installed for later runs.
    const std::string sc = studio_cache_root();
    if (dir_ok(sc)) {
        WIN32_FIND_DATAA fd{};
        HANDLE h = FindFirstFileA((sc + "\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                std::string n = fd.cFileName;
                if (n == "." || n == "..") continue;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) cands.push_back(sc + "\\" + n);
            } while (FindNextFileA(h, &fd));
            FindClose(h);
        }
    }

    for (const auto& c : cands) {
        BambuStudio b = from_dir(c);
        if (b.ok()) return b;
    }
    return {};
}

BambuStudio ensure_bambu_studio(bool allow_download,
                                const std::function<void(const char*)>& status) {
    BambuStudio b = locate_bambu_studio();
    if (b.ok()) {
        std::fprintf(stderr, "[bambu] located Bambu Studio: %s\n", b.dir.c_str());
        return b;
    }
    if (!allow_download) return {};

    const std::string cache = studio_cache_root();
    if (cache.empty()) return {};
    mkdirs(cache);

    if (status) status("Downloading Bambu Studio (one-time)…");
    std::fprintf(stderr, "[bambu] no installation found; fetching portable package...\n");

    // Resolve the current portable ZIP from the GitHub release feed.
    const std::string api = cache + "\\release.json";
    const std::string c1 =
        "curl --silent --location --max-time 60 "
        "-H \"User-Agent: BambuSlicerKeySaver\" "
        "-H \"Accept: application/vnd.github+json\" -o \"" + api +
        "\" \"https://api.github.com/repos/bambulab/BambuStudio/releases/latest\"";
    if (!run(c1)) { std::fprintf(stderr, "[bambu] release feed fetch failed\n"); return {}; }
    const std::string feed = slurp(api);
    DeleteFileA(api.c_str());
    const std::string tag = json_str(feed, "tag_name");
    const std::string url = pick_zip_asset(feed);
    if (url.empty()) { std::fprintf(stderr, "[bambu] no portable .zip asset in release feed\n"); return {}; }

    const std::string dir = cache + "\\" + (tag.empty() ? std::string("current") : tag);
    const std::string zip = cache + "\\studio.zip";
    mkdirs(dir);
    std::fprintf(stderr, "[bambu] downloading %s\n", url.c_str());
    const std::string c2 = "curl --silent --location --max-time 1800 -o \"" + zip + "\" \"" + url + "\"";
    if (!run(c2)) { std::fprintf(stderr, "[bambu] portable download failed\n"); DeleteFileA(zip.c_str()); return {}; }

    if (status) status("Extracting Bambu Studio…");
    std::fprintf(stderr, "[bambu] extracting portable package...\n");
    // Extract only what we need: the signed binaries and the cert resources.
    const std::string c3 = "tar -xf \"" + zip + "\" -C \"" + dir +
        "\" bambu-studio.exe BambuStudio.dll resources/cert";
    bool ex = run(c3);
    if (!ex) {
        // Older/newer archives may lay files out differently; fall back to a full extract.
        ex = run("tar -xf \"" + zip + "\" -C \"" + dir + "\"");
    }
    DeleteFileA(zip.c_str());
    if (!ex) { std::fprintf(stderr, "[bambu] extract failed\n"); return {}; }

    b = from_dir(dir);
    if (b.ok()) std::fprintf(stderr, "[bambu] portable Bambu Studio ready: %s\n", b.dir.c_str());
    else        std::fprintf(stderr, "[bambu] extraction did not yield bambu-studio.exe\n");
    return b;
}

}  // namespace bbl
