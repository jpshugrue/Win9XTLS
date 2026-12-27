/*
 * w9xproxy_tray.c -- W9XPTRAY.EXE: W9XPROXY as an icon next to the clock.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Same proxy as W9XPROXY.EXE (tools/w9xproxy.c, built with -DW9XPROXY_TRAY)
 * but a Windows program instead of a console one: no window, just a padlock
 * icon in the taskbar's notification area. Its menu opens the status page,
 * turns "Start with Windows" on or off, and exits. Double-click = status.
 *
 * Windows 95 compatible: the original Shell_NotifyIcon structure (88 bytes),
 * an icon drawn at run time (no resource compiler needed), and the classic
 * HKCU\...\CurrentVersion\Run key for starting with Windows. The icon comes
 * back if Explorer restarts (the "TaskbarCreated" message, IE 4 shell and
 * later). The proxy runs in the current folder set to W9XPTRAY.EXE's own, so
 * W9XTLS.RND, ROOTS.PEM and relative --log / --ca paths live next to it.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "w9xtls.h"
#include "w9x_platform.h"
#include "w9xproxy_tray.h"

#define WM_TRAY         (WM_APP + 1)
#define ID_TRAY         1
#define ID_STATUS       100
#define ID_AUTOSTART    101
#define ID_EXIT         102
#define TIMER_TIP       1
#define RUN_KEY         "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
#define RUN_VALUE       "W9XPROXY"

/* The Windows 95 (shell 4.00) layout of NOTIFYICONDATA: newer headers'
 * larger structure is refused by the original shell. */
typedef struct {
    DWORD cbSize;
    HWND  hWnd;
    UINT  uID;
    UINT  uFlags;
    UINT  uCallbackMessage;
    HICON hIcon;
    CHAR  szTip[64];
} nid_v1;

static HINSTANCE      g_inst;
static HWND           g_wnd;
static HICON          g_icon;
static UINT           g_taskbar_created;
static unsigned short g_port;
static char           g_host[64];
static char           g_tip[64];

/* A 16x16 padlock: B black, W white, anything else transparent. */
static const char *const LOCK[16] = {
    "................",
    ".....BBBBBB.....",
    "....BB....BB....",
    "....B......B....",
    "....B......B....",
    "....B......B....",
    "..BBBBBBBBBBBB..",
    "..BWWWWWWWWWWB..",
    "..BWWWWBBWWWWB..",
    "..BWWWWBBWWWWB..",
    "..BWWWWWBWWWWB..",
    "..BWWWWWBWWWWB..",
    "..BWWWWWWWWWWB..",
    "..BBBBBBBBBBBB..",
    "................",
    "................"
};

static HICON make_icon(void)
{
    BYTE and_bits[32], xor_bits[32];
    int x, y;
    memset(and_bits, 0, sizeof(and_bits));
    memset(xor_bits, 0, sizeof(xor_bits));
    for (y = 0; y < 16; y++)
        for (x = 0; x < 16; x++) {
            BYTE bit = (BYTE)(0x80 >> (x & 7));
            char c = LOCK[y][x];
            if (c == 'W') xor_bits[y * 2 + x / 8] |= bit;          /* white */
            else if (c != 'B') and_bits[y * 2 + x / 8] |= bit;     /* clear */
        }
    return CreateIcon(g_inst, 16, 16, 1, 1, and_bits, xor_bits);
}

void tray_message(const char *text)
{
    MessageBoxA(NULL, text, "W9XPROXY", MB_OK | MB_ICONEXCLAMATION);
}

/* ---- Start with Windows ------------------------------------------------- */

static int autostart_on(void)
{
    HKEY k;
    DWORD type, len = 0;
    LONG r;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, RUN_KEY, 0, KEY_READ, &k) != ERROR_SUCCESS)
        return 0;
    r = RegQueryValueExA(k, RUN_VALUE, NULL, &type, NULL, &len);
    RegCloseKey(k);
    return r == ERROR_SUCCESS && len > 1;
}

/* The program's full path plus the options it was started with. */
static void autostart_command(char *out, size_t cap)
{
    char exe[MAX_PATH];
    const char *args = GetCommandLineA();
    DWORD n = GetModuleFileNameA(NULL, exe, sizeof(exe));
    if (n == 0 || n >= sizeof(exe)) exe[0] = '\0';
    else exe[n] = '\0';
    /* skip the program name as it was typed (quoted or not) */
    if (*args == '"') {
        args++;
        while (*args && *args != '"') args++;
        if (*args == '"') args++;
    } else {
        while (*args && *args != ' ' && *args != '\t') args++;
    }
    while (*args == ' ' || *args == '\t') args++;
    if (strchr(exe, ' ') != NULL)
        _snprintf(out, cap, "\"%s\"%s%s", exe, *args ? " " : "", args);
    else
        _snprintf(out, cap, "%s%s%s", exe, *args ? " " : "", args);
    out[cap - 1] = '\0';
}

static void autostart_set(int on)
{
    HKEY k;
    DWORD disp;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, RUN_KEY, 0, NULL, 0, KEY_WRITE, NULL,
                        &k, &disp) != ERROR_SUCCESS) {
        tray_message("Could not change the Start with Windows setting.");
        return;
    }
    if (on) {
        char cmd[MAX_PATH + 512];
        autostart_command(cmd, sizeof(cmd));
        RegSetValueExA(k, RUN_VALUE, 0, REG_SZ, (const BYTE *)cmd,
                       (DWORD)strlen(cmd) + 1);
    } else {
        RegDeleteValueA(k, RUN_VALUE);
    }
    RegCloseKey(k);
}

/* ---- The icon ------------------------------------------------------------- */

static void make_tip(char *tip)
{
    unsigned long req;
    int active;
    proxy_get_stats(&req, &active);
    _snprintf(tip, 64, "W9XPROXY %s:%u - %lu requests, %d active",
              g_host, (unsigned)g_port, req, active);
    tip[63] = '\0';
}

static void icon_update(DWORD msg)
{
    nid_v1 nid;
    memset(&nid, 0, sizeof(nid));
    nid.cbSize = sizeof(nid);
    nid.hWnd = g_wnd;
    nid.uID = ID_TRAY;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY;
    nid.hIcon = g_icon;
    make_tip(g_tip);
    strcpy(nid.szTip, g_tip);
    Shell_NotifyIconA(msg, (NOTIFYICONDATAA *)&nid);
}

static void open_status(void)
{
    char url[96];
    sprintf(url, "http://%s:%u/", g_host, (unsigned)g_port);
    if ((int)ShellExecuteA(NULL, "open", url, NULL, NULL, SW_SHOWNORMAL) <= 32)
        tray_message("Could not open the status page in a web browser.");
}

static void show_menu(void)
{
    HMENU m = CreatePopupMenu();
    POINT pt;
    char title[96];
    if (m == NULL) return;
    sprintf(title, "W9XPROXY %s on %s:%u", w9xtls_version(), g_host, (unsigned)g_port);
    AppendMenuA(m, MF_STRING | MF_GRAYED, 0, title);
    AppendMenuA(m, MF_SEPARATOR, 0, NULL);
    AppendMenuA(m, MF_STRING, ID_STATUS, "&Open status page");
    AppendMenuA(m, MF_STRING | (autostart_on() ? MF_CHECKED : MF_UNCHECKED),
                ID_AUTOSTART, "&Start with Windows");
    AppendMenuA(m, MF_SEPARATOR, 0, NULL);
    AppendMenuA(m, MF_STRING, ID_EXIT, "E&xit");
    SetMenuDefaultItem(m, ID_STATUS, FALSE);
    GetCursorPos(&pt);
    SetForegroundWindow(g_wnd);           /* so the menu closes when you click away */
    TrackPopupMenu(m, TPM_RIGHTBUTTON, pt.x, pt.y, 0, g_wnd, NULL);
    PostMessageA(g_wnd, WM_NULL, 0, 0);
    DestroyMenu(m);
}

static LRESULT CALLBACK wnd_proc(HWND w, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_TRAY) {
        if (lp == WM_RBUTTONUP) show_menu();
        else if (lp == WM_LBUTTONDBLCLK) open_status();
        return 0;
    }
    if (msg == g_taskbar_created && g_taskbar_created != 0) {
        icon_update(NIM_ADD);             /* Explorer restarted */
        return 0;
    }
    switch (msg) {
    case WM_TIMER: {
        char tip[64];
        make_tip(tip);
        if (strcmp(tip, g_tip) != 0) icon_update(NIM_MODIFY);
        return 0;
    }
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case ID_STATUS:    open_status(); break;
        case ID_AUTOSTART: autostart_set(!autostart_on()); break;
        case ID_EXIT:      DestroyWindow(w); break;
        }
        return 0;
    case WM_ENDSESSION:
        if (wp) proxy_save_seed();        /* Windows is shutting down */
        return 0;
    case WM_DESTROY:
        KillTimer(w, TIMER_TIP);
        {
            nid_v1 nid;
            memset(&nid, 0, sizeof(nid));
            nid.cbSize = sizeof(nid);
            nid.hWnd = w;
            nid.uID = ID_TRAY;
            Shell_NotifyIconA(NIM_DELETE, (NOTIFYICONDATAA *)&nid);
        }
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(w, msg, wp, lp);
}

int tray_run(unsigned short port, const char *host)
{
    WNDCLASSA wc;
    MSG m;

    g_port = port;
    strncpy(g_host, host, sizeof(g_host) - 1);
    g_host[sizeof(g_host) - 1] = '\0';
    g_icon = make_icon();
    if (g_icon == NULL) g_icon = LoadIcon(NULL, IDI_APPLICATION);

    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = g_inst;
    wc.hIcon = g_icon;
    wc.lpszClassName = "W9XPROXYTray";
    if (!RegisterClassA(&wc)) { tray_message("Could not create the tray icon."); return 2; }
    g_wnd = CreateWindowA(wc.lpszClassName, "W9XPROXY", 0, 0, 0, 0, 0, NULL, NULL,
                          g_inst, NULL);
    if (g_wnd == NULL) { tray_message("Could not create the tray icon."); return 2; }
    g_taskbar_created = RegisterWindowMessageA("TaskbarCreated");
    icon_update(NIM_ADD);
    SetTimer(g_wnd, TIMER_TIP, 2000, NULL);

    while (GetMessageA(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageA(&m);
    }
    proxy_save_seed();
    return 0;      /* returning ends the process, and the proxy threads */
}

/* Both Open Watcom's and Microsoft's C runtime parse the command line into
 * __argc / __argv for Windows programs too. */
#define PROG_ARGC __argc
#define PROG_ARGV __argv

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPSTR cmdline, int show)
{
    char dir[MAX_PATH];
    (void)prev; (void)cmdline; (void)show;
    g_inst = inst;
    if (w9xp_exe_dir(dir, sizeof(dir)) == 0) SetCurrentDirectoryA(dir);
    return proxy_main(PROG_ARGC, PROG_ARGV);
}
