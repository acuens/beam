/*
 * The operating system, behind one small interface: sockets, network interfaces,
 * threads, clocks, the CSPRNG, files with UTF-8 paths, the clipboard and the console.
 * plat_posix.c: Linux and macOS (POSIX sockets, getifaddrs, pthreads).
 * plat_win.c: Windows (Winsock2, GetAdaptersAddresses, BCryptGenRandom, wide-char files).
 * SPDX-License-Identifier: MIT
 */
#ifndef BEAM_PLAT_H
#define BEAM_PLAT_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
typedef struct { void *p; } plat_mutex; /* SRWLOCK */
typedef struct { void *p; } plat_cond;  /* CONDITION_VARIABLE */
#define PLAT_SEP '\\'
#else
#include <pthread.h>
typedef struct { pthread_mutex_t m; } plat_mutex;
typedef struct { pthread_cond_t c; } plat_cond;
#define PLAT_SEP '/'
#endif

/* ---------------------------------------------------------------- sockets (IPv4) */

typedef intptr_t bsock;
#define BSOCK_BAD ((bsock)-1)

int plat_net_init(void);
/* Listens on ip:port (host byte order; port 0 = a free port chosen by the system). */
bsock plat_listen(uint32_t ip, uint16_t port, uint16_t *bound);
bsock plat_accept(bsock l, uint32_t *peer_ip);
/* Waits until one of n sockets can accept: its index, -1 on timeout, -2 on error. */
int plat_wait_any(const bsock *socks, int n, int timeout_ms);
/* > 0 bytes read, 0 closed by the peer, -1 error or timeout. */
long plat_recv(bsock s, void *buf, size_t n);
int plat_send_all(bsock s, const void *buf, size_t n); /* 0 or -1 */
void plat_sock_timeouts(bsock s, int ms);
void plat_sock_shutdown(bsock s);
void plat_sock_close(bsock s);

/* ---------------------------------------------------------------- network interfaces */

#define PLAT_IF_MAX 32
typedef struct {
    uint32_t ip;      /* host byte order */
    int gateway;      /* has a default gateway (Windows, Linux) */
    int wired_or_wifi;/* adapter type is Ethernet or 802.11 (Windows), or a typical name */
    int score;        /* filled in by the caller */
    char name[96];    /* UTF-8 */
    char desc[128];   /* adapter description (Windows), else empty */
} plat_iface;
/* IPv4 addresses of interfaces that are up and not loopback. */
int plat_ifaces(plat_iface *out, int max);

/* ---------------------------------------------------------------- threads */

void plat_mutex_init(plat_mutex *m);
void plat_mutex_lock(plat_mutex *m);
void plat_mutex_unlock(plat_mutex *m);
void plat_cond_init(plat_cond *c);
void plat_cond_wait_ms(plat_cond *c, plat_mutex *m, int ms);
void plat_cond_broadcast(plat_cond *c);
/* Starts fn(arg) on a detached thread: 0, or -1. */
int plat_thread(void (*fn)(void *), void *arg);

/* ---------------------------------------------------------------- time, randomness */

uint64_t plat_mono_ms(void);
uint64_t plat_wall_ms(void); /* milliseconds since 1970 */
void plat_sleep_ms(int ms);
/* OS CSPRNG: getrandom(2) (fallback /dev/urandom), arc4random_buf, BCryptGenRandom. 0 or -1. */
int plat_random(void *buf, size_t n);

/* ---------------------------------------------------------------- files, UTF-8 paths */

typedef intptr_t bfile;
#define BFILE_BAD ((bfile)-1)

bfile plat_open_read(const char *path, uint64_t *size);
bfile plat_create_excl(const char *path); /* fails if the file exists */
long plat_read(bfile f, void *buf, size_t n);
int plat_write_all(bfile f, const void *buf, size_t n); /* 0 or -1 */
void plat_close(bfile f);
int plat_remove(const char *path);
int plat_rmdir(const char *path);
/* Renames without ever replacing: 0 done, 1 the target exists, -1 other error. */
int plat_rename_noreplace(const char *from, const char *to);
/* Makes sure a directory exists, creating each missing level (POSIX mode 0755, the umask
   applies; Windows CreateDirectoryW with drive letters, \\server\share and \\?\ prefixes;
   another process creating a level at the same moment is fine). Fails, changing nothing,
   if the path or one of its levels exists but is not a directory (a regular file of the
   same name is never touched). Called only on paths beam chose itself (the inbox). 0 or -1. */
int plat_ensure_dir(const char *dir);
/* Creates one new directory that only this user can use (POSIX mode 0700; on Windows the
   inherited ACL of the user's temporary directory). Fails if it exists. 0 or -1. */
int plat_mkdir_private(const char *path);
int plat_is_dir(const char *path);
/* 0 regular file (size set), -1 missing, -2 not a regular file. */
int plat_file_size(const char *path, uint64_t *size);
/* What is at a path, links not followed (POSIX lstat, Windows GetFileAttributesExW, which
   reports a reparse point itself): PLAT_FILE_REG a regular file (size set), PLAT_FILE_GONE
   nothing there (ENOENT, ENOTDIR, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND),
   PLAT_FILE_OTHER something else (a directory, a symbolic link, a junction or other
   reparse point, a device), PLAT_FILE_ERR could not tell (access denied...). */
enum { PLAT_FILE_REG, PLAT_FILE_GONE, PLAT_FILE_OTHER, PLAT_FILE_ERR };
int plat_file_kind(const char *path, uint64_t *size);
int plat_abspath(const char *in, char *out, size_t cap);
int plat_temp_dir(char *out, size_t cap);
/* Windows only, for a double-click start: %USERPROFILE%\Downloads. -1 elsewhere. */
int plat_downloads_dir(char *out, size_t cap);

/* ---------------------------------------------------------------- clipboard */

/* 0 with a malloc'd UTF-8 string, 1 if empty, -1 if no clipboard is reachable. */
int plat_clip_get(char **text, size_t *len);
int plat_clip_set(const char *text, size_t len); /* 0 or -1 */

/* ---------------------------------------------------------------- console and process */

/* UTF-8 output; *vt = 1 if ANSI colours can be used on stdout. */
void plat_console_init(int *vt);
void plat_console_restore(void);
/* 1 if stdout is a terminal: a tty; on Windows a console or an MSYS2 / Cygwin terminal.
   0 for a file, a pipe or NUL. */
int plat_stdout_tty(void);
/* 1 if started from Windows Explorer (a double-click): the console is ours alone. */
int plat_double_clicked(void);
/* 1 if opening the console in the browser unasked suits this start: none of CI,
   SSH_CONNECTION, SSH_TTY is set, and stdout is a terminal (Windows: or a double-click;
   Linux and other systems: with DISPLAY or WAYLAND_DISPLAY set). */
int plat_can_auto_open(void);
/* Opens a URL in the default browser, without a shell: 0 or -1. */
int plat_open_url(const char *url);
/* Shows a directory in the file manager (Windows "explore", macOS open, xdg-open);
   never runs a file. 0 or -1. */
int plat_open_dir(const char *dir);
/* Shows a regular file selected in its folder: Windows explorer.exe /select, macOS open -R,
   elsewhere the folder `dir` itself. Never opens or runs the file. 0 or -1. */
int plat_reveal_file(const char *path, const char *dir);
/* Calls fn (which must only set a flag) on Ctrl+C, SIGTERM or the console closing. */
void plat_on_stop(void (*fn)(void));
/* Tells a console close handler that the cleanup is finished. */
void plat_stop_done(void);
/* Windows: argv in UTF-8 from GetCommandLineW. Elsewhere unchanged. */
void plat_args_utf8(int *argc, char ***argv);
void plat_wait_enter(void);

#endif
