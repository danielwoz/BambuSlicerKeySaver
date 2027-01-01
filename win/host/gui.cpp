// Minimal Win32 GUI front-end for the one-click key capture. A bare double-click
// of bambu_slicer_key_saver.exe lands here (see main.cpp): it hides the console
// log noise behind a small window with an estimated progress bar and, as each
// key is recovered, a "checkmark  Key type  -  <output path>" line. All the
// heavy lifting is the same run_auto_capture flow the console uses; this only
// renders its progress.
#include <windows.h>
#include <commctrl.h>
#include <atomic>
#include <cstdio>
#include <string>
#include <thread>

#include "capture_ui.h"

// Defined in main.cpp (external linkage): runs the full 4-artifact capture with
// the given UI callbacks and returns when finished.
int run_capture_with_ui(const CaptureUI* ui);

namespace {

HWND        g_list = nullptr, g_status = nullptr, g_detail = nullptr;
HWND        g_bar = nullptr, g_close = nullptr;
HFONT       g_font = nullptr;
std::atomic<HWND> g_main{nullptr};
std::thread g_worker;

bool  g_done = false;
int   g_last_percent = 0;
int   g_last_elapsed = 0;
int   g_normal_sec = 0;
bool  g_over_normal = false;

// Worker -> UI thread messages.
enum { WM_RESULT = WM_APP + 1, WM_STATUS, WM_DONE, WM_PROGRESS };

#ifndef PBM_SETSTATE
#define PBM_SETSTATE (WM_USER + 16)
#endif
#ifndef PBST_NORMAL
#define PBST_NORMAL 0x0001
#define PBST_ERROR  0x0002
#define PBST_PAUSED 0x0003
#endif

struct ProgressUpdate {
    int  percent;
    int  elapsed_sec;
    int  normal_sec;
    bool over_normal;
};

std::wstring widen(const char* s) {
    if (!s || !*s) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, nullptr, 0);
    if (n <= 1) return L"";
    std::wstring w((size_t)n - 1, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s, -1, &w[0], n);
    return w;
}

std::wstring clock_text(int sec) {
    if (sec < 0) sec = 0;
    wchar_t buf[32];
    swprintf(buf, sizeof buf / sizeof buf[0], L"%d:%02d", sec / 60, sec % 60);
    return std::wstring(buf);
}

std::wstring progress_detail(int percent, int elapsed, int normal, bool over) {
    std::wstring s = std::to_wstring(percent) + L"% complete  \u00B7  "
                   + clock_text(elapsed) + L" elapsed";
    if (normal > 0) {
        s += L"  \u00B7  normal up to " + clock_text(normal);
        s += over ? L"  \u00B7  longer than usual, still working"
                  : L"  (within normal range)";
    }
    return s;
}

// ---- CaptureUI callbacks (invoked on the capture worker thread) ----
void post_text(UINT msg, std::wstring&& text) {
    auto* s = new std::wstring(std::move(text));
    HWND h = g_main.load(std::memory_order_acquire);
    if (!h || !PostMessageW(h, msg, 0, (LPARAM)s)) delete s;
}

void ui_result(void*, const char* key_type, bool ok, const char* path) {
    std::wstring line = ok ? L"\u2713  " : L"\u2717  ";   // check / ballot-X
    line += widen(key_type);
    if (ok && path && *path) { line += L"   \u2192   "; line += widen(path); }   // arrow
    else if (!ok)            { line += L"   \u2014   not extracted"; }           // em dash
    post_text(WM_RESULT, std::move(line));
}

void ui_status(void*, const char* text) {
    post_text(WM_STATUS, widen(text));
}

void ui_progress(void*, int percent, int elapsed_sec, int normal_sec, bool over_normal) {
    auto* p = new ProgressUpdate{percent, elapsed_sec, normal_sec, over_normal};
    HWND h = g_main.load(std::memory_order_acquire);
    if (!h || !PostMessageW(h, WM_PROGRESS, 0, (LPARAM)p)) delete p;
}

void ui_done(void*, int n) {
    HWND h = g_main.load(std::memory_order_acquire);
    if (h) PostMessageW(h, WM_DONE, (WPARAM)n, 0);
}

bool ui_confirm_no_printer(void*) {
    HWND h = g_main.load(std::memory_order_acquire);
    int r = MessageBoxW(h,
        L"No Bambu printer was found on your network.\n\n"
        L"The config, debug-log and app-certificate keys will still be extracted "
        L"normally. The slicer RSA key will be attempted WITHOUT a printer \u2014 a "
        L"slower, best-effort capture that can take several minutes and may not "
        L"succeed every run.\n\n"
        L"Continue?",
        L"No printer found", MB_YESNO | MB_ICONWARNING);
    return r == IDYES;
}

CaptureUI make_ui() {
    CaptureUI ui{};
    ui.on_result = ui_result;
    ui.on_status = ui_status;
    ui.on_progress = ui_progress;
    ui.on_done = ui_done;
    ui.confirm_no_printer = ui_confirm_no_printer;
    ui.ctx = nullptr;
    return ui;
}

void add_line(const std::wstring& s) {
    LRESULT i = SendMessageW(g_list, LB_ADDSTRING, 0, (LPARAM)s.c_str());
    // Keep long paths reachable via horizontal scroll.
    HDC dc = GetDC(g_list);
    HGDIOBJ old = SelectObject(dc, g_font);
    SIZE sz{}; GetTextExtentPoint32W(dc, s.c_str(), (int)s.size(), &sz);
    SelectObject(dc, old); ReleaseDC(g_list, dc);
    LRESULT ext = SendMessageW(g_list, LB_GETHORIZONTALEXTENT, 0, 0);
    if (sz.cx + 20 > ext) SendMessageW(g_list, LB_SETHORIZONTALEXTENT, sz.cx + 20, 0);
    if (i != LB_ERR) SendMessageW(g_list, LB_SETCURSEL, i, 0);
}

void free_pending_messages(HWND h) {
    MSG msg;
    while (PeekMessageW(&msg, h, WM_RESULT, WM_PROGRESS, PM_REMOVE)) {
        if (msg.message == WM_RESULT || msg.message == WM_STATUS)
            delete reinterpret_cast<std::wstring*>(msg.lParam);
        else if (msg.message == WM_PROGRESS)
            delete reinterpret_cast<ProgressUpdate*>(msg.lParam);
    }
}

LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_CREATE: {
        HINSTANCE hi = ((LPCREATESTRUCT)lp)->hInstance;
        g_done = false;
        g_last_percent = 0;
        g_last_elapsed = 0;
        g_normal_sec = 0;
        g_over_normal = false;

        HWND header = CreateWindowW(L"static", L"Recovering keys from the Bambu networking plugin\u2026",
            WS_CHILD | WS_VISIBLE, 16, 12, 508, 20, h, nullptr, hi, nullptr);
        g_status = CreateWindowW(L"static", L"Starting\u2026",
            WS_CHILD | WS_VISIBLE, 16, 36, 508, 20, h, nullptr, hi, nullptr);
        g_bar = CreateWindowExW(0, PROGRESS_CLASSW, nullptr,
            WS_CHILD | WS_VISIBLE, 16, 62, 508, 18, h, nullptr, hi, nullptr);
        SendMessageW(g_bar, PBM_SETRANGE32, 0, 100);
        SendMessageW(g_bar, PBM_SETPOS, 0, 0);
        SendMessageW(g_bar, PBM_SETSTATE, PBST_NORMAL, 0);
        g_detail = CreateWindowW(L"static", L"0% complete  \u00B7  waiting for capture to start",
            WS_CHILD | WS_VISIBLE, 16, 84, 508, 20, h, nullptr, hi, nullptr);
        g_list = CreateWindowExW(WS_EX_CLIENTEDGE, L"listbox", nullptr,
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | LBS_NOINTEGRALHEIGHT | LBS_NOSEL,
            16, 110, 508, 232, h, (HMENU)101, hi, nullptr);
        g_close = CreateWindowW(L"button", L"Close",
            WS_CHILD | WS_VISIBLE | WS_DISABLED | BS_DEFPUSHBUTTON,
            432, 350, 92, 28, h, (HMENU)IDOK, hi, nullptr);
        for (HWND c : { header, g_status, g_detail, g_list, g_close })
            SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
        return 0;
    }
    case WM_RESULT: { auto* s = (std::wstring*)lp; add_line(*s); delete s; return 0; }
    case WM_STATUS: { auto* s = (std::wstring*)lp; SetWindowTextW(g_status, s->c_str()); delete s; return 0; }
    case WM_PROGRESS: {
        auto* p = (ProgressUpdate*)lp;
        if (!g_done && p) {
            if (p->percent > g_last_percent) g_last_percent = p->percent;
            g_last_elapsed = p->elapsed_sec;
            g_normal_sec = p->normal_sec;
            g_over_normal = p->over_normal;
            SendMessageW(g_bar, PBM_SETPOS, g_last_percent, 0);
            SendMessageW(g_bar, PBM_SETSTATE, p->over_normal ? PBST_PAUSED : PBST_NORMAL, 0);
            std::wstring detail = progress_detail(g_last_percent, p->elapsed_sec,
                                                 p->normal_sec, p->over_normal);
            SetWindowTextW(g_detail, detail.c_str());
        }
        delete p;
        return 0;
    }
    case WM_DONE: {
        int n = (int)wp;
        g_done = true;
        SendMessageW(g_bar, PBM_SETSTATE, PBST_NORMAL, 0);
        SendMessageW(g_bar, PBM_SETPOS, 100, 0);
        wchar_t buf[96];
        wsprintfW(buf, L"Done \u2014 %d of 4 keys extracted.", n);
        SetWindowTextW(g_status, buf);
        std::wstring detail = L"100% complete";
        if (g_last_elapsed > 0) detail += L"  \u00B7  finished in " + clock_text(g_last_elapsed);
        if (g_normal_sec > 0) detail += L"  \u00B7  normal up to " + clock_text(g_normal_sec);
        SetWindowTextW(g_detail, detail.c_str());
        EnableWindow(g_close, TRUE);
        SetFocus(g_close);
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK || (HWND)lp == g_close) { DestroyWindow(h); return 0; }
        break;
    case WM_CLOSE: DestroyWindow(h); return 0;
    case WM_DESTROY:
        g_main.store(nullptr, std::memory_order_release);
        free_pending_messages(h);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

}  // namespace

// Entry from main.cpp for a bare (no-argument) launch. Shows the window, runs the
// capture on a background thread, and pumps messages until the user closes it.
int run_gui() {
    // Hide the console ONLY if we own it (double-click allocates a fresh console);
    // when launched from an existing terminal, leave that terminal alone.
    DWORD pids[2]; DWORD np = GetConsoleProcessList(pids, 2);
    if (np == 1) { HWND con = GetConsoleWindow(); if (con) ShowWindow(con, SW_HIDE); }

    INITCOMMONCONTROLSEX icc{ sizeof(icc), ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);

    NONCLIENTMETRICSW ncm{}; ncm.cbSize = sizeof(ncm);
    if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0))
        g_font = CreateFontIndirectW(&ncm.lfMessageFont);
    if (!g_font) g_font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);

    HINSTANCE hi = GetModuleHandleW(nullptr);
    WNDCLASSW wc{};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hi;
    wc.lpszClassName = L"BblKeySaverWnd";
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    RegisterClassW(&wc);

    RECT r{ 0, 0, 540, 406 };
    AdjustWindowRect(&r, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE);
    HWND hwnd = CreateWindowW(wc.lpszClassName, L"Bambu Slicer Key Saver",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, r.right - r.left, r.bottom - r.top,
        nullptr, nullptr, hi, nullptr);
    if (!hwnd) return 1;
    g_main.store(hwnd, std::memory_order_release);
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    g_worker = std::thread([]() {
        CaptureUI ui = make_ui();
        run_capture_with_ui(&ui);
    });

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) { TranslateMessage(&msg); DispatchMessageW(&msg); }

    // The capture threads spawn child workers; let them finish/exit on their own
    // as the process tears down rather than blocking the window close.
    if (g_worker.joinable()) g_worker.detach();
    return 0;
}
