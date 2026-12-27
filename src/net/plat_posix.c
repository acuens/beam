/*
 * Linux and macOS: POSIX sockets, getifaddrs, pthreads, getrandom(2) (fallback
 * /dev/urandom) or arc4random_buf, and the clipboard tools found on PATH
 * (pbcopy/pbpaste, wl-copy/wl-paste, xclip, xsel). Only the system C library.
 * SPDX-License-Identifier: MIT
 */
#ifndef _WIN32

#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
/* Not _GNU_SOURCE: with glibc 2.38+ it redirects sscanf and strtol to their C23
   versions (GLIBC_2.38 symbols), and the program would no longer start on glibc 2.34. */
#define _DEFAULT_SOURCE
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif

#include "plat.h"

extern char **environ;

static void cloexec(int fd) { fcntl(fd, F_SETFD, FD_CLOEXEC); }

/* ---------------------------------------------------------------- sockets */

int plat_net_init(void)
{
    signal(SIGPIPE, SIG_IGN);
    return 0;
}

bsock plat_listen(uint32_t ip, uint16_t port, uint16_t *bound)
{
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a;
    socklen_t alen = sizeof a;
    if (s < 0) return BSOCK_BAD;
    cloexec(s);
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(ip);
    if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 64) || getsockname(s, (struct sockaddr *)&a, &alen)) {
        close(s);
        return BSOCK_BAD;
    }
    *bound = ntohs(a.sin_port);
    return (bsock)s;
}

bsock plat_accept(bsock l, uint32_t *peer_ip)
{
    struct sockaddr_in a;
    socklen_t alen = sizeof a;
    int s = accept((int)l, (struct sockaddr *)&a, &alen);
    if (s < 0) return BSOCK_BAD;
    cloexec(s);
#ifdef SO_NOSIGPIPE
    {
        int one = 1;
        setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    }
#endif
    *peer_ip = a.sin_family == AF_INET ? ntohl(a.sin_addr.s_addr) : 0;
    return (bsock)s;
}

int plat_wait_any(const bsock *socks, int n, int timeout_ms)
{
    struct pollfd p[4];
    int i, rc;
    if (n > 4) n = 4;
    for (i = 0; i < n; i++) {
        p[i].fd = (int)socks[i];
        p[i].events = POLLIN;
        p[i].revents = 0;
    }
    rc = poll(p, (nfds_t)n, timeout_ms);
    if (rc == 0) return -1;
    if (rc < 0) return errno == EINTR ? -1 : -2;
    for (i = 0; i < n; i++)
        if (p[i].revents & POLLIN) return i;
    return -1;
}

long plat_recv(bsock s, void *buf, size_t n)
{
    ssize_t r;
    do r = recv((int)s, buf, n, 0);
    while (r < 0 && errno == EINTR);
    return r < 0 ? -1 : (long)r;
}

int plat_send_all(bsock s, const void *buf, size_t n)
{
    const char *p = (const char *)buf;
#ifdef MSG_NOSIGNAL
    const int flags = MSG_NOSIGNAL;
#else
    const int flags = 0;
#endif
    while (n) {
        ssize_t r = send((int)s, p, n, flags);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

void plat_sock_timeouts(bsock s, int ms)
{
    struct timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    setsockopt((int)s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt((int)s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

void plat_sock_shutdown(bsock s) { shutdown((int)s, SHUT_RDWR); }
void plat_sock_close(bsock s) { close((int)s); }

/* ---------------------------------------------------------------- interfaces */

#if defined(__linux__)
/* Next whitespace-separated field of a line: its start, length in *n. */
static const char *field(const char **p, size_t *n)
{
    const char *s = *p, *e;
    while (*s == ' ' || *s == '\t') s++;
    e = s;
    while (*e && *e != ' ' && *e != '\t' && *e != '\n') e++;
    *n = (size_t)(e - s);
    *p = e;
    return s;
}

static unsigned long hexval(const char *s, size_t n)
{
    unsigned long v = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        char c = s[i];
        v = v << 4 | (unsigned long)(c <= '9' ? c - '0' : (c | 32) - 'a' + 10);
    }
    return v;
}

/* 1 if the interface carries the IPv4 default route (/proc/net/route: Iface,
   Destination, Gateway, Flags; RTF_GATEWAY = 2). */
static int default_route(const char *name)
{
    FILE *f = fopen("/proc/net/route", "re");
    char line[256];
    int found = 0;
    if (!f) return 0;
    while (fgets(line, sizeof line, f)) {
        const char *p = line, *ifn, *dest, *gw, *flags;
        size_t ni, nd, ng, nf;
        ifn = field(&p, &ni);
        dest = field(&p, &nd);
        gw = field(&p, &ng);
        flags = field(&p, &nf);
        (void)gw;
        if (ni && ni == strlen(name) && !strncmp(ifn, name, ni) && nd == 8 && hexval(dest, nd) == 0 && nf &&
            (hexval(flags, nf) & 2))
            found = 1;
    }
    fclose(f);
    return found;
}
#else
static int default_route(const char *name)
{
    (void)name;
    return 0;
}
#endif

int plat_ifaces(plat_iface *out, int max)
{
    struct ifaddrs *list, *a;
    int n = 0;
    if (getifaddrs(&list)) return 0;
    for (a = list; a && n < max; a = a->ifa_next) {
        plat_iface *f = &out[n];
        const char *nm = a->ifa_name ? a->ifa_name : "";
        if (!a->ifa_addr || a->ifa_addr->sa_family != AF_INET) continue;
        if (!(a->ifa_flags & IFF_UP) || (a->ifa_flags & IFF_LOOPBACK)) continue;
        memset(f, 0, sizeof *f);
        f->ip = ntohl(((struct sockaddr_in *)a->ifa_addr)->sin_addr.s_addr);
        snprintf(f->name, sizeof f->name, "%s", nm);
        f->gateway = default_route(nm);
        f->wired_or_wifi = !strncmp(nm, "en", 2) || !strncmp(nm, "eth", 3) || !strncmp(nm, "wl", 2);
        n++;
    }
    freeifaddrs(list);
    return n;
}

/* ---------------------------------------------------------------- threads */

void plat_mutex_init(plat_mutex *m) { pthread_mutex_init(&m->m, NULL); }
void plat_mutex_lock(plat_mutex *m) { pthread_mutex_lock(&m->m); }
void plat_mutex_unlock(plat_mutex *m) { pthread_mutex_unlock(&m->m); }
void plat_cond_init(plat_cond *c) { pthread_cond_init(&c->c, NULL); }

void plat_cond_wait_ms(plat_cond *c, plat_mutex *m, int ms)
{
    struct timespec ts;
    struct timeval now;
    gettimeofday(&now, NULL);
    ts.tv_sec = now.tv_sec + ms / 1000;
    ts.tv_nsec = (long)now.tv_usec * 1000 + (long)(ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }
    pthread_cond_timedwait(&c->c, &m->m, &ts);
}

void plat_cond_broadcast(plat_cond *c) { pthread_cond_broadcast(&c->c); }

typedef struct {
    void (*fn)(void *);
    void *arg;
} tstart;

static void *thread_main(void *p)
{
    tstart t = *(tstart *)p;
    free(p);
    t.fn(t.arg);
    return NULL;
}

int plat_thread(void (*fn)(void *), void *arg)
{
    pthread_t th;
    pthread_attr_t at;
    tstart *t = (tstart *)malloc(sizeof *t);
    int rc;
    if (!t) return -1;
    t->fn = fn;
    t->arg = arg;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&at, 1024 * 1024);
    rc = pthread_create(&th, &at, thread_main, t);
    pthread_attr_destroy(&at);
    if (rc) {
        free(t);
        return -1;
    }
    return 0;
}

/* ---------------------------------------------------------------- time, randomness */

uint64_t plat_mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

uint64_t plat_wall_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000 + (uint64_t)tv.tv_usec / 1000;
}

void plat_sleep_ms(int ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) && errno == EINTR) {}
}

int plat_random(void *buf, size_t n)
{
#if defined(__APPLE__)
    arc4random_buf(buf, n);
    return 0;
#else
    unsigned char *p = (unsigned char *)buf;
    while (n) {
        ssize_t r = getrandom(p, n > 256 ? 256 : n, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        p += r;
        n -= (size_t)r;
    }
    if (n) { /* getrandom(2) missing (old kernel, seccomp): /dev/urandom */
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0) return -1;
        while (n) {
            ssize_t r = read(fd, p, n);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) {
                close(fd);
                return -1;
            }
            p += r;
            n -= (size_t)r;
        }
        close(fd);
    }
    return 0;
#endif
}

/* ---------------------------------------------------------------- files */

bfile plat_open_read(const char *path, uint64_t *size)
{
    struct stat st;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return BFILE_BAD;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
        close(fd);
        return BFILE_BAD;
    }
    *size = (uint64_t)st.st_size;
    return (bfile)fd;
}

bfile plat_create_excl(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
    return fd < 0 ? BFILE_BAD : (bfile)fd;
}

long plat_read(bfile f, void *buf, size_t n)
{
    ssize_t r;
    do r = read((int)f, buf, n);
    while (r < 0 && errno == EINTR);
    return (long)r;
}

int plat_write_all(bfile f, const void *buf, size_t n)
{
    const char *p = (const char *)buf;
    while (n) {
        ssize_t r = write((int)f, p, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

void plat_close(bfile f) { close((int)f); }
int plat_remove(const char *path) { return unlink(path) ? -1 : 0; }
int plat_rmdir(const char *path) { return rmdir(path) ? -1 : 0; }

int plat_rename_noreplace(const char *from, const char *to)
{
    int fd;
    /* link(2) fails with EEXIST instead of replacing: atomic and race-free */
    if (!link(from, to)) {
        unlink(from);
        return 0;
    }
    if (errno == EEXIST) return 1;
    /* file systems without hard links (FAT, exFAT, some network shares): reserve the
       name with O_EXCL, then rename over our own placeholder */
    fd = open(to, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
    if (fd < 0) return errno == EEXIST ? 1 : -1;
    close(fd);
    if (rename(from, to)) {
        unlink(to);
        return -1;
    }
    return 0;
}

int plat_ensure_dir(const char *dir)
{
    char buf[4096];
    size_t i, n = strlen(dir);
    struct stat st;
    if (!n || n >= sizeof buf) return -1;
    if (!stat(dir, &st)) return S_ISDIR(st.st_mode) ? 0 : -1; /* there already, or a file in the way */
    memcpy(buf, dir, n + 1);
    while (n > 1 && buf[n - 1] == '/') buf[--n] = 0;
    for (i = 1; i <= n; i++)
        if (buf[i] == '/' || buf[i] == 0) {
            char c = buf[i];
            if (i && buf[i - 1] == '/') continue; /* "a//b" */
            buf[i] = 0;
            /* EEXIST: there already, or made by someone else just now; a file of that name
               makes the next level or the final check fail */
            if (mkdir(buf, 0755) && errno != EEXIST) return -1;
            buf[i] = c;
        }
    return stat(buf, &st) == 0 && S_ISDIR(st.st_mode) ? 0 : -1;
}

int plat_mkdir_private(const char *path)
{
    return mkdir(path, 0700) ? -1 : 0; /* EEXIST included: never reuse a directory */
}

int plat_is_dir(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

int plat_file_size(const char *path, uint64_t *size)
{
    struct stat st;
    if (stat(path, &st)) return -1;
    if (!S_ISREG(st.st_mode)) return -2;
    *size = (uint64_t)st.st_size;
    return 0;
}

int plat_file_kind(const char *path, uint64_t *size)
{
    struct stat st;
    if (lstat(path, &st)) return errno == ENOENT || errno == ENOTDIR ? PLAT_FILE_GONE : PLAT_FILE_ERR;
    if (!S_ISREG(st.st_mode)) return PLAT_FILE_OTHER; /* S_ISLNK, S_ISDIR, devices, FIFOs */
    *size = (uint64_t)st.st_size;
    return PLAT_FILE_REG;
}

int plat_abspath(const char *in, char *out, size_t cap)
{
    char *r = realpath(in, NULL);
    int rc = -1;
    if (!r) return -1;
    if (strlen(r) < cap) {
        strcpy(out, r);
        rc = 0;
    }
    free(r);
    return rc;
}

int plat_temp_dir(char *out, size_t cap)
{
    const char *t = getenv("TMPDIR");
    size_t n;
    if (!t || !*t) t = "/tmp";
    n = strlen(t);
    while (n > 1 && t[n - 1] == '/') n--;
    if (n >= cap) return -1;
    memcpy(out, t, n);
    out[n] = 0;
    return 0;
}

int plat_downloads_dir(char *out, size_t cap)
{
    (void)out;
    (void)cap;
    return -1;
}

/* ---------------------------------------------------------------- clipboard */

#if !defined(__APPLE__) /* macOS has pbcopy and pbpaste: no search on PATH */
static int on_path(const char *tool)
{
    const char *p = getenv("PATH");
    char buf[1024];
    while (p && *p) {
        const char *e = strchr(p, ':');
        size_t n = e ? (size_t)(e - p) : strlen(p);
        if (n && n + strlen(tool) + 2 < sizeof buf) {
            memcpy(buf, p, n);
            buf[n] = '/';
            strcpy(buf + n + 1, tool);
            if (access(buf, X_OK) == 0) return 1;
        }
        p = e ? e + 1 : NULL;
    }
    return 0;
}
#endif

/* Fixed command lines only: nothing from the network reaches a shell. */
static const char *clip_cmd(int write)
{
#if defined(__APPLE__)
    return write ? "pbcopy" : "pbpaste";
#else
    const char *wl = getenv("WAYLAND_DISPLAY"), *x = getenv("DISPLAY");
    if (wl && *wl && on_path(write ? "wl-copy" : "wl-paste"))
        return write ? "wl-copy 2>/dev/null" : "wl-paste --no-newline 2>/dev/null";
    if (x && *x && on_path("xclip"))
        return write ? "xclip -selection clipboard -i 2>/dev/null" : "xclip -selection clipboard -o 2>/dev/null";
    if (x && *x && on_path("xsel"))
        return write ? "xsel --clipboard --input 2>/dev/null" : "xsel --clipboard --output 2>/dev/null";
    return NULL;
#endif
}

int plat_clip_get(char **text, size_t *len)
{
    const char *cmd = clip_cmd(0);
    FILE *p;
    char *buf = NULL;
    size_t n = 0, cap = 0;
    if (!cmd || !(p = popen(cmd, "r"))) return -1;
    for (;;) {
        size_t r;
        if (n + 4096 + 1 > cap) {
            char *nb;
            cap = cap ? cap * 2 : 8192;
            if (cap > 8u * 1048576u || !(nb = (char *)realloc(buf, cap))) break;
            buf = nb;
        }
        r = fread(buf + n, 1, 4096, p);
        if (!r) break;
        n += r;
    }
    pclose(p);
    if (!buf || !n) {
        free(buf);
        return 1;
    }
    buf[n] = 0;
    *text = buf;
    *len = n;
    return 0;
}

int plat_clip_set(const char *text, size_t len)
{
    const char *cmd = clip_cmd(1);
    FILE *p;
    int ok;
    if (!cmd || !(p = popen(cmd, "w"))) return -1;
    ok = fwrite(text, 1, len, p) == len;
    return pclose(p) == 0 && ok ? 0 : -1;
}

/* ---------------------------------------------------------------- console and process */

void plat_console_init(int *vt)
{
    const char *term = getenv("TERM"), *nc = getenv("NO_COLOR");
    *vt = isatty(1) && term && strcmp(term, "dumb") && !(nc && *nc);
}

void plat_console_restore(void) {}
int plat_stdout_tty(void) { return isatty(1); }
int plat_double_clicked(void) { return 0; }

static int env_set(const char *name)
{
    const char *v = getenv(name);
    return v && *v;
}

int plat_can_auto_open(void)
{
    if (env_set("CI") || env_set("SSH_CONNECTION") || env_set("SSH_TTY")) return 0;
#if defined(__APPLE__)
    return plat_stdout_tty();
#else /* a terminal without a display (a text console, a container) has no browser to show */
    return plat_stdout_tty() && (env_set("DISPLAY") || env_set("WAYLAND_DISPLAY"));
#endif
}

static void reap(void *arg)
{
    pid_t pid = (pid_t)(intptr_t)arg;
    int st;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
}

/* Runs argv[0] from PATH with these arguments: no shell, output discarded, reaped in the
   background. */
static int spawn_argv(char *const argv[])
{
    posix_spawn_file_actions_t fa;
    pid_t pid;
    int rc;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    rc = posix_spawnp(&pid, argv[0], &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (rc) return -1;
    if (plat_thread(reap, (void *)(intptr_t)pid)) reap((void *)(intptr_t)pid);
    return 0;
}

#if defined(__APPLE__)
#define OPENER "open"
#else
#define OPENER "xdg-open"
#endif

int plat_open_url(const char *url)
{
    char *const argv[] = {(char *)OPENER, (char *)url, NULL};
    return spawn_argv(argv);
}

int plat_open_dir(const char *dir)
{
    char *const argv[] = {(char *)OPENER, (char *)dir, NULL};
    /* an absolute path to an existing directory: never an option, never a file */
    if (dir[0] != '/' || !plat_is_dir(dir)) return -1;
    return spawn_argv(argv);
}

int plat_reveal_file(const char *path, const char *dir)
{
    uint64_t size;
    /* an absolute path to an existing regular file: never an option */
    if (path[0] != '/' || plat_file_size(path, &size)) return -1;
#if defined(__APPLE__)
    {
        char *const argv[] = {(char *)"open", (char *)"-R", (char *)path, NULL}; /* Finder selects it */
        (void)dir;
        return spawn_argv(argv);
    }
#else
    return plat_open_dir(dir); /* file managers differ in how to select a file: show its folder */
#endif
}

static void (*stop_fn)(void);

static void on_signal(int sig)
{
    (void)sig;
    if (stop_fn) stop_fn();
}

void plat_on_stop(void (*fn)(void))
{
    struct sigaction sa;
    stop_fn = fn;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
}

void plat_stop_done(void) {}
void plat_args_utf8(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
}

void plat_wait_enter(void) {}

#else
typedef int beam_plat_posix_unused; /* Windows: nothing to compile here */
#endif
