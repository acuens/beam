/*
 * Windows: Winsock2, GetAdaptersAddresses, BCryptGenRandom, wide-character file
 * names, the Win32 clipboard, ShellExecuteW. System DLLs only: kernel32, ws2_32,
 * iphlpapi, bcrypt, shell32, user32 and the C runtime.
 * SPDX-License-Identifier: MIT
 */
#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <bcrypt.h>
#include <shellapi.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "plat.h"

#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif

/* ---------------------------------------------------------------- UTF-8 <-> UTF-16 */

static WCHAR *wide(const char *s)
{
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    WCHAR *w;
    if (n <= 0) return NULL;
    w = (WCHAR *)malloc((size_t)n * sizeof(WCHAR));
    if (w && MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n) <= 0) {
        free(w);
        return NULL;
    }
    return w;
}

static int narrow(const WCHAR *w, char *out, size_t cap)
{
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)cap, NULL, NULL);
    if (n <= 0) {
        if (cap) out[0] = 0;
        return -1;
    }
    return 0;
}

static char *narrow_alloc(const WCHAR *w, int wlen, size_t *len)
{
    int n = WideCharToMultiByte(CP_UTF8, 0, w, wlen, NULL, 0, NULL, NULL);
    char *s;
    if (n < 0) return NULL;
    s = (char *)malloc((size_t)n + 1);
    if (!s) return NULL;
    if (n) WideCharToMultiByte(CP_UTF8, 0, w, wlen, s, n, NULL, NULL);
    s[n] = 0;
    if (len) *len = (size_t)n;
    return s;
}

/* ---------------------------------------------------------------- sockets */

int plat_net_init(void)
{
    WSADATA w;
    return WSAStartup(MAKEWORD(2, 2), &w) ? -1 : 0;
}

bsock plat_listen(uint32_t ip, uint16_t port, uint16_t *bound)
{
    /* what socket() does, by its Winsock name (GCC's -fanalyzer takes socket() for a POSIX
       file descriptor and misreads the INVALID_SOCKET check) */
    SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    struct sockaddr_in a;
    int alen = sizeof a;
    BOOL excl = TRUE;
    if (s == INVALID_SOCKET) return BSOCK_BAD;
    SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
    /* No other process may bind the same port while we listen. */
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&excl, sizeof excl);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(ip);
    if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 64) || getsockname(s, (struct sockaddr *)&a, &alen)) {
        closesocket(s);
        return BSOCK_BAD;
    }
    *bound = ntohs(a.sin_port);
    return (bsock)s;
}

bsock plat_accept(bsock l, uint32_t *peer_ip)
{
    struct sockaddr_in a;
    int alen = sizeof a;
    SOCKET s;
    memset(&a, 0, sizeof a);
    s = WSAAccept((SOCKET)l, (struct sockaddr *)&a, &alen, NULL, 0); /* accept(), as WSASocketW above */
    if (s == INVALID_SOCKET) return BSOCK_BAD;
    SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
    *peer_ip = a.sin_family == AF_INET ? ntohl(a.sin_addr.s_addr) : 0;
    return (bsock)s;
}

int plat_wait_any(const bsock *socks, int n, int timeout_ms)
{
    fd_set r;
    struct timeval tv;
    int i, rc;
    FD_ZERO(&r);
    for (i = 0; i < n; i++) FD_SET((SOCKET)socks[i], &r);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    rc = select(0, &r, NULL, NULL, &tv);
    if (rc == 0) return -1;
    if (rc < 0) return -2;
    for (i = 0; i < n; i++)
        if (FD_ISSET((SOCKET)socks[i], &r)) return i;
    return -1;
}

long plat_recv(bsock s, void *buf, size_t n)
{
    int r = recv((SOCKET)s, (char *)buf, n > 0x40000000 ? 0x40000000 : (int)n, 0);
    return r < 0 ? -1 : (long)r;
}

int plat_send_all(bsock s, const void *buf, size_t n)
{
    const char *p = (const char *)buf;
    while (n) {
        int r = send((SOCKET)s, p, n > 0x40000000 ? 0x40000000 : (int)n, 0);
        if (r <= 0) return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

void plat_sock_timeouts(bsock s, int ms)
{
    DWORD t = (DWORD)ms;
    setsockopt((SOCKET)s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&t, sizeof t);
    setsockopt((SOCKET)s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&t, sizeof t);
}

void plat_sock_shutdown(bsock s) { shutdown((SOCKET)s, SD_BOTH); }
void plat_sock_close(bsock s) { closesocket((SOCKET)s); }

/* ---------------------------------------------------------------- interfaces */

int plat_ifaces(plat_iface *out, int max)
{
    ULONG len = 32768, rc = ERROR_BUFFER_OVERFLOW, flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                                         GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_GATEWAYS;
    IP_ADAPTER_ADDRESSES *buf = NULL, *a;
    int tries, n = 0;
    for (tries = 0; tries < 4 && rc == ERROR_BUFFER_OVERFLOW; tries++) {
        free(buf);
        buf = (IP_ADAPTER_ADDRESSES *)malloc(len);
        if (!buf) return 0;
        rc = GetAdaptersAddresses(AF_INET, flags, NULL, buf, &len);
    }
    if (rc != NO_ERROR) {
        free(buf);
        return 0;
    }
    for (a = buf; a && n < max; a = a->Next) {
        IP_ADAPTER_UNICAST_ADDRESS *u;
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        for (u = a->FirstUnicastAddress; u && n < max; u = u->Next) {
            plat_iface *f = &out[n];
            if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) continue;
            memset(f, 0, sizeof *f);
            f->ip = ntohl(((struct sockaddr_in *)u->Address.lpSockaddr)->sin_addr.s_addr);
            f->gateway = a->FirstGatewayAddress != NULL;
            f->wired_or_wifi = a->IfType == IF_TYPE_ETHERNET_CSMACD || a->IfType == IF_TYPE_IEEE80211;
            if (a->FriendlyName) narrow(a->FriendlyName, f->name, sizeof f->name);
            if (a->Description) narrow(a->Description, f->desc, sizeof f->desc);
            n++;
        }
    }
    free(buf);
    return n;
}

/* ---------------------------------------------------------------- threads */

void plat_mutex_init(plat_mutex *m) { InitializeSRWLock((PSRWLOCK)&m->p); }
void plat_mutex_lock(plat_mutex *m) { AcquireSRWLockExclusive((PSRWLOCK)&m->p); }
void plat_mutex_unlock(plat_mutex *m) { ReleaseSRWLockExclusive((PSRWLOCK)&m->p); }
void plat_cond_init(plat_cond *c) { InitializeConditionVariable((PCONDITION_VARIABLE)&c->p); }
void plat_cond_wait_ms(plat_cond *c, plat_mutex *m, int ms)
{
    SleepConditionVariableSRW((PCONDITION_VARIABLE)&c->p, (PSRWLOCK)&m->p, (DWORD)ms, 0);
}
void plat_cond_broadcast(plat_cond *c) { WakeAllConditionVariable((PCONDITION_VARIABLE)&c->p); }

typedef struct {
    void (*fn)(void *);
    void *arg;
} tstart;

static unsigned __stdcall thread_main(void *p)
{
    tstart t = *(tstart *)p;
    free(p);
    t.fn(t.arg);
    return 0;
}

int plat_thread(void (*fn)(void *), void *arg)
{
    tstart *t = (tstart *)malloc(sizeof *t);
    uintptr_t h;
    if (!t) return -1;
    t->fn = fn;
    t->arg = arg;
    h = _beginthreadex(NULL, 0, thread_main, t, 0, NULL);
    if (!h) {
        free(t);
        return -1;
    }
    CloseHandle((HANDLE)h);
    return 0;
}

/* ---------------------------------------------------------------- time, randomness */

uint64_t plat_mono_ms(void) { return GetTickCount64(); }

uint64_t plat_wall_ms(void)
{
    FILETIME ft;
    ULARGE_INTEGER u;
    GetSystemTimeAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return (u.QuadPart - 116444736000000000ULL) / 10000;
}

void plat_sleep_ms(int ms) { Sleep((DWORD)ms); }

int plat_random(void *buf, size_t n)
{
    return BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
}

/* ---------------------------------------------------------------- files */

bfile plat_open_read(const char *path, uint64_t *size)
{
    WCHAR *w = wide(path);
    HANDLE h;
    LARGE_INTEGER sz;
    if (!w) return BFILE_BAD;
    h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    free(w);
    if (h == INVALID_HANDLE_VALUE) return BFILE_BAD;
    if (GetFileType(h) != FILE_TYPE_DISK || !GetFileSizeEx(h, &sz)) {
        CloseHandle(h);
        return BFILE_BAD;
    }
    *size = (uint64_t)sz.QuadPart;
    return (bfile)h;
}

bfile plat_create_excl(const char *path)
{
    WCHAR *w = wide(path);
    HANDLE h;
    if (!w) return BFILE_BAD;
    h = CreateFileW(w, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    free(w);
    return h == INVALID_HANDLE_VALUE ? BFILE_BAD : (bfile)h;
}

long plat_read(bfile f, void *buf, size_t n)
{
    DWORD got = 0;
    if (!ReadFile((HANDLE)f, buf, n > 0x40000000 ? 0x40000000 : (DWORD)n, &got, NULL)) return -1;
    return (long)got;
}

int plat_write_all(bfile f, const void *buf, size_t n)
{
    const char *p = (const char *)buf;
    while (n) {
        DWORD put = 0;
        if (!WriteFile((HANDLE)f, p, n > 0x40000000 ? 0x40000000 : (DWORD)n, &put, NULL) || !put) return -1;
        p += put;
        n -= put;
    }
    return 0;
}

void plat_close(bfile f) { CloseHandle((HANDLE)f); }

int plat_remove(const char *path)
{
    WCHAR *w = wide(path);
    int ok;
    if (!w) return -1;
    ok = DeleteFileW(w);
    free(w);
    return ok ? 0 : -1;
}

int plat_rmdir(const char *path)
{
    WCHAR *w = wide(path);
    int ok;
    if (!w) return -1;
    ok = RemoveDirectoryW(w);
    free(w);
    return ok ? 0 : -1;
}

int plat_rename_noreplace(const char *from, const char *to)
{
    WCHAR *a = wide(from), *b = wide(to);
    int rc = -1;
    if (a && b) {
        if (MoveFileExW(a, b, 0)) rc = 0; /* without MOVEFILE_REPLACE_EXISTING: never replaces */
        else {
            DWORD e = GetLastError();
            rc = (e == ERROR_ALREADY_EXISTS || e == ERROR_FILE_EXISTS) ? 1 : -1;
        }
    }
    free(a);
    free(b);
    return rc;
}

static int is_sep(WCHAR c) { return c == L'\\' || c == L'/'; }

/* The root a path starts with, which is never created: "C:\", "C:", "\", "\\server\share\",
   "\\?\C:\", "\\?\UNC\server\share\", "\\?\Volume{...}\" ("\\.\" likewise). 0 if relative. */
static size_t root_len(const WCHAR *w)
{
    size_t i;
    int parts = 2;
    if (is_sep(w[0]) && is_sep(w[1])) {
        i = 2;
        if ((w[2] == L'?' || w[2] == L'.') && is_sep(w[3])) {
            i = 4;
            if ((w[4] | 32) == L'u' && (w[5] | 32) == L'n' && (w[6] | 32) == L'c' && is_sep(w[7])) i = 8;
            else if (w[4] && w[5] == L':') return is_sep(w[6]) ? 7 : 6;
            else parts = 1;
        }
        for (; parts; parts--) { /* server and share, or the volume */
            while (w[i] && !is_sep(w[i])) i++;
            if (w[i]) i++;
        }
        return i;
    }
    if (w[0] && w[1] == L':') return is_sep(w[2]) ? 3 : 2;
    return is_sep(w[0]) ? 1 : 0;
}

int plat_ensure_dir(const char *dir)
{
    WCHAR *w = wide(dir);
    size_t i, n, root;
    DWORD a;
    int rc = 0;
    if (!w || !w[0]) {
        free(w);
        return -1;
    }
    a = GetFileAttributesW(w);
    if (a != INVALID_FILE_ATTRIBUTES) { /* there already, or a file in the way */
        free(w);
        return (a & FILE_ATTRIBUTE_DIRECTORY) ? 0 : -1;
    }
    n = wcslen(w);
    root = root_len(w);
    while (n > root && n > 1 && is_sep(w[n - 1])) w[--n] = 0;
    for (i = root ? root : 1; i <= n && !rc; i++) {
        WCHAR c = w[i];
        if ((c && !is_sep(c)) || is_sep(w[i - 1])) continue;
        w[i] = 0;
        /* ERROR_ALREADY_EXISTS: there already, made by someone else just now, or a file of
           that name, which makes the next level or the final check fail */
        if (!CreateDirectoryW(w, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) rc = -1;
        w[i] = c;
    }
    if (!rc) {
        a = GetFileAttributesW(w);
        rc = a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) ? 0 : -1;
    }
    free(w);
    return rc;
}

int plat_mkdir_private(const char *path)
{
    WCHAR *w = wide(path);
    int ok;
    if (!w) return -1;
    ok = CreateDirectoryW(w, NULL); /* fails with ERROR_ALREADY_EXISTS: never reuse a directory */
    free(w);
    return ok ? 0 : -1;
}

int plat_is_dir(const char *path)
{
    WCHAR *w = wide(path);
    DWORD a;
    if (!w) return 0;
    a = GetFileAttributesW(w);
    free(w);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

int plat_file_size(const char *path, uint64_t *size)
{
    WCHAR *w = wide(path);
    WIN32_FILE_ATTRIBUTE_DATA d;
    int ok;
    if (!w) return -1;
    ok = GetFileAttributesExW(w, GetFileExInfoStandard, &d);
    free(w);
    if (!ok) return -1;
    if (d.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE)) return -2;
    *size = ((uint64_t)d.nFileSizeHigh << 32) | d.nFileSizeLow;
    return 0;
}

int plat_file_kind(const char *path, uint64_t *size)
{
    WCHAR *w = wide(path);
    WIN32_FILE_ATTRIBUTE_DATA d;
    DWORD e;
    if (!w) return PLAT_FILE_ERR;
    if (!GetFileAttributesExW(w, GetFileExInfoStandard, &d)) {
        e = GetLastError();
        free(w);
        return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND ? PLAT_FILE_GONE : PLAT_FILE_ERR;
    }
    free(w);
    /* a symbolic link or junction is a reparse point here: never followed */
    if (d.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE))
        return PLAT_FILE_OTHER;
    *size = ((uint64_t)d.nFileSizeHigh << 32) | d.nFileSizeLow;
    return PLAT_FILE_REG;
}

int plat_abspath(const char *in, char *out, size_t cap)
{
    WCHAR *w = wide(in), buf[4096];
    DWORD n;
    if (!w) return -1;
    n = GetFullPathNameW(w, 4096, buf, NULL);
    free(w);
    if (!n || n >= 4096) return -1;
    return narrow(buf, out, cap);
}

int plat_temp_dir(char *out, size_t cap)
{
    WCHAR buf[MAX_PATH + 2];
    DWORD n = GetTempPathW(MAX_PATH + 1, buf);
    if (!n || n > MAX_PATH) return -1;
    while (n > 3 && buf[n - 1] == L'\\') buf[--n] = 0;
    return narrow(buf, out, cap);
}

int plat_downloads_dir(char *out, size_t cap)
{
    WCHAR buf[MAX_PATH + 16];
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", buf, MAX_PATH);
    if (!n || n >= MAX_PATH) return -1;
    wcscpy(buf + n, L"\\Downloads");
    return narrow(buf, out, cap);
}

/* ---------------------------------------------------------------- clipboard */

static int open_clipboard(void)
{
    int i;
    for (i = 0; i < 20; i++) {
        if (OpenClipboard(NULL)) return 1;
        Sleep(25);
    }
    return 0;
}

int plat_clip_get(char **text, size_t *len)
{
    HANDLE h;
    const WCHAR *w;
    if (!IsClipboardFormatAvailable(CF_UNICODETEXT)) return 1;
    if (!open_clipboard()) return -1;
    h = GetClipboardData(CF_UNICODETEXT);
    w = h ? (const WCHAR *)GlobalLock(h) : NULL;
    if (!w) {
        CloseClipboard();
        return 1;
    }
    *text = narrow_alloc(w, -1, len);
    GlobalUnlock(h);
    CloseClipboard();
    if (!*text) return -1;
    if (*len && (*text)[*len - 1] == 0) (*len)--; /* the -1 length counts the NUL */
    if (!*len) {
        free(*text);
        *text = NULL;
        return 1;
    }
    return 0;
}

int plat_clip_set(const char *text, size_t len)
{
    int n = MultiByteToWideChar(CP_UTF8, 0, text, (int)len, NULL, 0);
    HGLOBAL g;
    WCHAR *w;
    if (n < 0 || (len && !n)) return -1;
    g = GlobalAlloc(GMEM_MOVEABLE, ((size_t)n + 1) * sizeof(WCHAR));
    if (!g) return -1;
    w = (WCHAR *)GlobalLock(g);
    if (n) MultiByteToWideChar(CP_UTF8, 0, text, (int)len, w, n);
    w[n] = 0;
    GlobalUnlock(g);
    if (!open_clipboard()) {
        GlobalFree(g);
        return -1;
    }
    EmptyClipboard();
    if (!SetClipboardData(CF_UNICODETEXT, g)) {
        CloseClipboard();
        GlobalFree(g);
        return -1;
    }
    CloseClipboard();
    return 0;
}

/* ---------------------------------------------------------------- console and process */

static UINT old_cp;
static DWORD old_mode;
static int mode_set;

/* An MSYS2 or Cygwin terminal (mintty, Git Bash) without a pseudo console hands a program
   a named pipe such as \msys-1888ae32e00d56aa-pty0-to-master: a terminal all the same,
   unlike a redirection or an anonymous pipe. */
static int is_msys_pty(HANDLE h)
{
    union {
        FILE_NAME_INFO info;
        char b[sizeof(FILE_NAME_INFO) + MAX_PATH * sizeof(WCHAR)];
    } u;
    WCHAR name[MAX_PATH + 1];
    size_t n;
    if (h == NULL || h == INVALID_HANDLE_VALUE || GetFileType(h) != FILE_TYPE_PIPE ||
        !GetFileInformationByHandleEx(h, FileNameInfo, &u, sizeof u))
        return 0;
    n = u.info.FileNameLength / sizeof(WCHAR);
    if (n > MAX_PATH) n = MAX_PATH;
    memcpy(name, u.b + offsetof(FILE_NAME_INFO, FileName), n * sizeof(WCHAR));
    name[n] = 0;
    return (wcsstr(name, L"msys-") || wcsstr(name, L"cygwin-")) && wcsstr(name, L"-pty");
}

static int env_set(const char *name)
{
    const char *v = getenv(name);
    return v && *v;
}

void plat_console_init(int *vt)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD m;
    old_cp = GetConsoleOutputCP();
    SetConsoleOutputCP(CP_UTF8);
    *vt = 0;
    if (GetConsoleMode(h, &m)) {
        old_mode = m;
        if (SetConsoleMode(h, m | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) {
            *vt = 1;
            mode_set = 1;
        }
    } else if (is_msys_pty(h)) { /* mintty draws ANSI colours itself */
        const char *term = getenv("TERM");
        *vt = !env_set("NO_COLOR") && !(term && !strcmp(term, "dumb"));
    }
}

void plat_console_restore(void)
{
    if (mode_set) SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), old_mode);
    if (old_cp) SetConsoleOutputCP(old_cp);
}

int plat_stdout_tty(void)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD m;
    return GetConsoleMode(h, &m) || is_msys_pty(h);
}

int plat_double_clicked(void)
{
    DWORD list[4];
    return GetConsoleProcessList(list, 4) == 1;
}

int plat_can_auto_open(void)
{
    if (env_set("CI") || env_set("SSH_CONNECTION") || env_set("SSH_TTY")) return 0;
    return plat_double_clicked() || plat_stdout_tty();
}

int plat_open_url(const char *url)
{
    WCHAR *w = wide(url);
    INT_PTR r;
    if (!w) return -1;
    r = (INT_PTR)ShellExecuteW(NULL, L"open", w, NULL, NULL, SW_SHOWNORMAL);
    free(w);
    return r > 32 ? 0 : -1;
}

/* ---- the Explorer window in front of the browser
   The click comes from the browser, the foreground window. beam is a background process,
   so Windows' foreground lock keeps the Explorer window it opens behind the browser (or
   only flashing on the taskbar). A short-lived thread finds that window and raises it. */

#define CABINETS_MAX 64

typedef struct {
    HWND h[CABINETS_MAX];
    int n;
} cabinets;

static BOOL CALLBACK add_cabinet(HWND h, LPARAM lp)
{
    cabinets *l = (cabinets *)lp;
    WCHAR cls[16];
    if (l->n < CABINETS_MAX && IsWindowVisible(h) && GetClassNameW(h, cls, 16) == 13 && !wcscmp(cls, L"CabinetWClass"))
        l->h[l->n++] = h;
    return TRUE;
}

/* The visible Explorer windows, front to back (EnumWindows goes in Z order). */
static void list_cabinets(cabinets *l)
{
    l->n = 0;
    EnumWindows(add_cabinet, (LPARAM)l);
}

static void raise_window(HWND h)
{
    DWORD cur_tid = GetCurrentThreadId(), fore_tid;
    BOOL attached = FALSE;
    if (IsIconic(h)) ShowWindow(h, SW_RESTORE);
    fore_tid = GetWindowThreadProcessId(GetForegroundWindow(), NULL);
    /* share the foreground thread's input state: SetForegroundWindow is then allowed */
    if (fore_tid && fore_tid != cur_tid) attached = AttachThreadInput(cur_tid, fore_tid, TRUE);
    AllowSetForegroundWindow(ASFW_ANY);
    BringWindowToTop(h);
    SetForegroundWindow(h);
    /* topmost for an instant, then back among the others: above the browser even if the
       focus stays locked */
    SetWindowPos(h, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
    SetWindowPos(h, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
    SetForegroundWindow(h);
    if (attached) AttachThreadInput(cur_tid, fore_tid, FALSE);
}

typedef struct {
    cabinets before;          /* the Explorer windows there before Explorer was started */
    WCHAR folder[MAX_PATH]; /* the folder's name: the title of a window that shows it */
} raise_job;

/* An Explorer window titled with the folder's name ("inbox", "inbox - File Explorer"). */
static HWND titled(const cabinets *l, const WCHAR *folder)
{
    size_t n = wcslen(folder);
    WCHAR t[MAX_PATH];
    int i;
    for (i = 0; n && i < l->n; i++)
        if (GetWindowTextW(l->h[i], t, MAX_PATH) > 0 && !wcsncmp(t, folder, n) && (!t[n] || t[n] == L' '))
            return l->h[i];
    return NULL;
}

/* Thread, every 40 ms: a new Explorer window is raised as soon as it appears (a cold start
   was measured at 2.5-2.7 s, so up to 4 s); after 1.2 s without one, a window already
   showing the folder (Explorer reused it or opened a tab); at the end, the frontmost one. */
static void raise_new_cabinet(void *arg)
{
    raise_job *job = (raise_job *)arg;
    cabinets now;
    HWND target = NULL;
    int t, i, j;
    for (t = 0; t < 100 && !target; t++) {
        Sleep(40);
        list_cabinets(&now);
        for (i = 0; i < now.n && !target; i++) {
            for (j = 0; j < job->before.n && job->before.h[j] != now.h[i]; j++) {}
            if (j == job->before.n) target = now.h[i];
        }
        if (!target && t >= 29) target = titled(&now, job->folder);
    }
    if (!target) {
        list_cabinets(&now);
        if (now.n) target = now.h[0];
    }
    if (target) raise_window(target);
    free(job);
}

/* Call before starting Explorer on dir: the windows already there. NULL if out of memory. */
static raise_job *raise_job_before(const char *dir)
{
    raise_job *job = (raise_job *)malloc(sizeof *job);
    WCHAR *w = wide(dir), *b, *e;
    if (!job) {
        free(w);
        return NULL;
    }
    job->folder[0] = 0;
    if (w) { /* the last path component, without trailing separators */
        e = w + wcslen(w);
        while (e > w && (e[-1] == L'\\' || e[-1] == L'/')) *--e = 0;
        b = e;
        while (b > w && b[-1] != L'\\' && b[-1] != L'/' && b[-1] != L':') b--;
        if ((size_t)(e - b) < MAX_PATH) wcscpy(job->folder, b);
        free(w);
    }
    list_cabinets(&job->before);
    return job;
}

/* Call after: raises the window in the background (the HTTP reply does not wait). */
static void raise_later(raise_job *job, int started)
{
    if (!job) return;
    if (!started || plat_thread(raise_new_cabinet, job)) free(job);
}

int plat_open_dir(const char *dir)
{
    WCHAR *w = wide(dir);
    INT_PTR r;
    DWORD a;
    raise_job *job;
    if (!w) return -1;
    a = GetFileAttributesW(w);
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) {
        free(w);
        return -1;
    }
    job = raise_job_before(dir);
    /* "explore" opens a folder window; it cannot launch a program */
    r = (INT_PTR)ShellExecuteW(NULL, L"explore", w, NULL, NULL, SW_SHOWNORMAL);
    free(w);
    raise_later(job, r > 32);
    return r > 32 ? 0 : -1;
}

int plat_reveal_file(const char *path, const char *dir)
{
    WCHAR *w = wide(path), exe[MAX_PATH + 16], *cmd;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD a;
    UINT n;
    int ok = 0;
    if (!w) return -1;
    a = GetFileAttributesW(w);
    n = GetWindowsDirectoryW(exe, MAX_PATH);
    /* an existing regular file, no quote that could end the /select argument */
    if (a == INVALID_FILE_ATTRIBUTES || (a & FILE_ATTRIBUTE_DIRECTORY) || wcschr(w, L'"') || !n || n >= MAX_PATH) {
        free(w);
        return -1;
    }
    wcscat(exe, L"\\explorer.exe");
    cmd = (WCHAR *)malloc((wcslen(exe) + wcslen(w) + 16) * sizeof(WCHAR));
    if (cmd) {
        /* explorer.exe itself, started directly (no cmd.exe): it selects the file, never runs it */
        wcscpy(cmd, L"\"");
        wcscat(cmd, exe);
        wcscat(cmd, L"\" /select,\"");
        wcscat(cmd, w);
        wcscat(cmd, L"\"");
        raise_job *job = raise_job_before(dir);
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        if (ok) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        raise_later(job, ok);
        free(cmd);
    }
    free(w);
    return ok ? 0 : -1;
}

static void (*stop_fn)(void);
static volatile LONG stop_finished;

static BOOL WINAPI ctrl_handler(DWORD type)
{
    int i;
    if (stop_fn) stop_fn();
    if (type == CTRL_CLOSE_EVENT || type == CTRL_LOGOFF_EVENT || type == CTRL_SHUTDOWN_EVENT)
        /* the process ends when this returns: let the main thread wipe and clean up first */
        for (i = 0; i < 90 && !stop_finished; i++) Sleep(50);
    return TRUE;
}

void plat_on_stop(void (*fn)(void))
{
    stop_fn = fn;
    SetConsoleCtrlHandler(ctrl_handler, TRUE);
}

void plat_stop_done(void) { InterlockedExchange(&stop_finished, 1); }

void plat_args_utf8(int *argc, char ***argv)
{
    int n, i;
    LPWSTR *w = CommandLineToArgvW(GetCommandLineW(), &n);
    char **a;
    if (!w) return;
    a = (char **)calloc((size_t)n + 1, sizeof *a);
    for (i = 0; a && i < n; i++)
        if (!(a[i] = narrow_alloc(w[i], -1, NULL))) { /* out of memory: the C runtime's argv stays */
            while (i--) free(a[i]);
            free(a);
            a = NULL;
        }
    LocalFree(w);
    if (!a) return;
    *argc = n;
    *argv = a;
}

void plat_wait_enter(void)
{
    int c;
    do c = getchar();
    while (c != '\n' && c != EOF);
}

#else
typedef int beam_plat_win_unused; /* not Windows: nothing to compile here */
#endif
