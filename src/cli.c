/*
 * beam: two-way file and text transfer between this computer and a phone on the
 * same network. The phone scans a QR code; nothing is installed on it and nothing
 * leaves the local network. See README.md and docs/PROTOCOL.md.
 * SPDX-License-Identifier: MIT
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/beam.h"
#include "net/plat.h"
#include "net/server.h"

static const char USAGE[] =
    "usage: beam [OPTIONS] [FILE ...]\n"
    "\n"
    "Two-way file and text transfer between this computer and a phone on the same\n"
    "network. The phone scans the QR code: no app, no account, no cloud. Files, file\n"
    "names and texts are end-to-end encrypted (ChaCha20-Poly1305) unless --plain.\n"
    "\n"
    "Examples:\n"
    "  beam                          start two-way hub (prints QR; opens the console in the browser)\n"
    "  beam photo.jpg archive.zip    queue files for the phone to download + stay open for uploads\n"
    "  beam -o ~/Downloads/inbox     save incoming files into a specific directory\n"
    "  beam -t \"https://...\"         pre-load a text/link message for the phone\n"
    "  beam --open                   explicitly open the desktop console in the default browser\n"
    "  beam --no-open                start without opening the browser\n"
    "  beam -p 8080 --bind 192.168.1.23\n"
    "  beam --plain                  disable AEAD payload encryption (LAN plaintext stream)\n"
    "  beam --ascii                  ASCII-only QR in terminal\n"
    "  beam --selftest               run built-in crypto, QR, and sanitizer known-answer tests\n"
    "  beam --version / -h, --help\n"
    "\n"
    "Options:\n"
    "  -o, --out DIR     where received files are saved (default: the current directory)\n"
    "  -t, --text TEXT   a text or link for the phone (can be repeated)\n"
    "  -c, --clip        send this computer's clipboard text to the phone at start\n"
    "  -p, --port PORT   listen on PORT (default: a free port)\n"
    "      --bind IP     listen on this address only (default: every address)\n"
    "      --open        open the console in the default browser, whatever the case\n"
    "      --no-open     do not open it (default: open it when started from a desktop\n"
    "                    terminal or a double-click; not over SSH, in CI or redirected;\n"
    "                    of --open and --no-open, the last one counts)\n"
    "      --plain       no payload encryption (requests are still authenticated)\n"
    "      --ascii       draw the QR code with ASCII characters only\n"
    "      --selftest    run the known-answer tests and exit\n"
    "  -V, --version     print the version and exit\n"
    "  -h, --help        print this help and exit\n";

static int double_clicked;

static void stop_now(void) { beam_server_stop(); }

static int fail(const char *msg, const char *arg)
{
    fprintf(stderr, "beam: %s%s%s\n", msg, arg ? " " : "", arg ? arg : "");
    if (double_clicked) {
        fprintf(stderr, "Press Enter to close.\n");
        plat_wait_enter();
    }
    return 1;
}

static int usage_error(const char *msg, const char *arg)
{
    fprintf(stderr, "beam: %s%s%s\n(beam --help for usage)\n", msg, arg ? " " : "", arg ? arg : "");
    return 2;
}

/* What follows the name of an option beam does not know may be a text ("--text=..." and "-t..."
   are not forms it takes): the message names the option alone. */
static int unknown_option(const char *a)
{
    if (!strncmp(a, "--text", 6)) return usage_error("a space goes between the option and its text: --text TEXT", NULL);
    if (!strncmp(a, "-t", 2)) return usage_error("a space goes between the option and its text: -t TEXT", NULL);
    fprintf(stderr, "beam: unknown option %.*s\n(beam --help for usage)\n", (int)strcspn(a, "= \t\r\n"), a);
    return 2;
}

#define QR_QUIET 2 /* light modules around the code in the terminal */

static void print_qr(const char *url, int ascii, int vt)
{
    beam_qr qr;
    char *txt = (char *)malloc(65536), *line, *nl;
    if (!txt || beam_qr_encode((const uint8_t *)url, strlen(url), &qr) ||
        !beam_qr_text(&qr, QR_QUIET, ascii ? BEAM_QR_ASCII : BEAM_QR_HALF, txt, 65536)) {
        free(txt);
        printf("  (the URL is too long for a QR code)\n");
        return;
    }
    /* black modules on a white background whatever the terminal's colours */
    for (line = txt; *line; line = nl + 1) {
        nl = strchr(line, '\n');
        if (!nl) break;
        *nl = 0;
        if (!vt) printf("  %s\n", line);
        else if (!ascii && !nl[1] && (qr.size + 2 * QR_QUIET) % 2 == 1 &&
                 strlen(line) == (size_t)(qr.size + 2 * QR_QUIET) && strspn(line, " ") == strlen(line)) {
            /* Half blocks draw two rows a line and the rows are an odd number, so the last line
               holds the last quiet-zone row alone. Its upper halves are drawn white and its lower
               halves keep the terminal's background: the quiet zone is QR_QUIET modules on every
               side, not one more at the bottom. */
            int x;
            fputs("  \x1b[97;49m", stdout);
            for (x = 0; x < qr.size + 2 * QR_QUIET; x++) fputs("\xe2\x96\x80", stdout);
            fputs("\x1b[0m\n", stdout);
        } else printf("  \x1b[30;107m%s\x1b[0m\n", line);
    }
    beam_memzero(txt, 65536);
    beam_memzero(&qr, sizeof qr);
    free(txt);
}

int main(int argc, char **argv)
{
    beam_opts o;
    const char *files[256], *texts[64], *inbox = NULL;
    int nfiles = 0, ntexts = 0, open = -1 /* -1: decided below */, auto_open, ascii = 0, clip = 0, i, vt = 0;
    char err[400], url[200], console[240], default_inbox[1400];
    memset(&o, 0, sizeof o);
    plat_args_utf8(&argc, &argv);

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            fputs(USAGE, stdout);
            return 0;
        } else if (!strcmp(a, "-V") || !strcmp(a, "--version")) {
            printf("beam %s\n", BEAM_VERSION);
            return 0;
        } else if (!strcmp(a, "--selftest")) {
            int f = beam_selftest() + beam_server_assets_check();
            printf("beam %s selftest: SHA-256, HMAC-SHA256, HKDF-SHA256, ChaCha20, Poly1305, ChaCha20-Poly1305, "
                   "base64url, QR encoder, file name sanitizer, embedded web assets (gunzip): %s\n",
                   BEAM_VERSION, f ? "FAIL" : "PASS");
            if (f) fprintf(stderr, "beam: %d known-answer test(s) failed\n", f);
            return f ? 1 : 0;
        } else if (!strcmp(a, "-o") || !strcmp(a, "--out")) {
            if (++i >= argc) return usage_error("missing directory after", a);
            inbox = argv[i];
        } else if (!strcmp(a, "-t") || !strcmp(a, "--text")) {
            if (++i >= argc) return usage_error("missing text after", a);
            if (ntexts == 64) return usage_error("too many texts", NULL);
            texts[ntexts++] = argv[i];
        } else if (!strcmp(a, "-p") || !strcmp(a, "--port")) {
            char *end;
            long p;
            if (++i >= argc) return usage_error("missing port after", a);
            p = strtol(argv[i], &end, 10);
            if (*end || p < 1 || p > 65535) return usage_error("bad port", argv[i]);
            o.port = (uint16_t)p;
        } else if (!strcmp(a, "--bind")) {
            unsigned b[4];
            char tail;
            if (++i >= argc) return usage_error("missing address after", a);
            if (sscanf(argv[i], "%u.%u.%u.%u%c", &b[0], &b[1], &b[2], &b[3], &tail) != 4 || b[0] > 255 || b[1] > 255 ||
                b[2] > 255 || b[3] > 255)
                return usage_error("bad IPv4 address", argv[i]);
            o.bind_ip = b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3];
        } else if (!strcmp(a, "-c") || !strcmp(a, "--clip")) clip = 1;
        else if (!strcmp(a, "--open")) open = 1;
        else if (!strcmp(a, "--no-open")) open = 0;
        else if (!strcmp(a, "--plain") || !strcmp(a, "--no-encrypt")) o.plain = 1;
        else if (!strcmp(a, "--ascii")) ascii = 1;
        else if (!strcmp(a, "--")) {
            while (++i < argc && nfiles < 256) files[nfiles++] = argv[i];
        } else if (a[0] == '-' && a[1]) return unknown_option(a);
        else {
            if (nfiles == 256) return usage_error("too many files (at most 256)", NULL);
            files[nfiles++] = a;
        }
    }

    plat_console_init(&vt);
    /* Started by a double-click in Explorer: open the console, and save into
       Downloads\beam (or beam-inbox next to the program) rather than wherever. */
    double_clicked = plat_double_clicked();
    /* Neither --open nor --no-open: open the console when beam runs at a desktop terminal or
       from a double-click, not over SSH, in CI or with its output redirected. */
    auto_open = open < 0;
    if (auto_open) open = double_clicked || plat_can_auto_open();
    if (double_clicked) {
        if (!inbox) {
            char dl[1300];
            if (!plat_downloads_dir(dl, sizeof dl) && plat_is_dir(dl))
                snprintf(default_inbox, sizeof default_inbox, "%s%cbeam", dl, PLAT_SEP);
            else snprintf(default_inbox, sizeof default_inbox, "beam-inbox");
            inbox = default_inbox;
        }
    }
    if (inbox && plat_ensure_dir(inbox)) return fail("cannot create the inbox directory", inbox);
    o.inbox = inbox;

    if (beam_server_init(&o, err, sizeof err)) return fail(err, NULL);
    for (i = 0; i < nfiles; i++)
        if (beam_server_queue_file(files[i], err, sizeof err)) {
            beam_server_cleanup();
            return fail(err, NULL);
        }
    for (i = 0; i < ntexts; i++)
        if (beam_server_add_text(texts[i], strlen(texts[i]))) {
            beam_server_cleanup();
            return fail("a --text must be valid UTF-8, 1 byte to 1 MiB", NULL);
        }
    if (clip) {
        char *t = NULL;
        size_t n = 0;
        int rc = plat_clip_get(&t, &n);
        if (rc < 0) fprintf(stderr, "beam: no clipboard tool found (--clip ignored)\n");
        else if (rc > 0) fprintf(stderr, "beam: the clipboard holds no text (--clip ignored)\n");
        else if (beam_server_add_text(t, n)) fprintf(stderr, "beam: clipboard text is not valid UTF-8 or over 1 MiB\n");
        if (t) {
            beam_memzero(t, n);
            free(t);
        }
    }

    beam_server_phone_url(beam_server_phone_ip(), url, sizeof url);
    beam_server_console_url(console, sizeof console);
    if (o.plain)
        printf("\nbeam %s  PLAIN LAN mode (--plain): payloads are NOT encrypted; anyone on this network can read them\n",
               BEAM_VERSION);
    else printf("\nbeam %s  AEAD encryption: ChaCha20-Poly1305, end to end (key only in the QR code)\n", BEAM_VERSION);
    printf("\n  Scan with the phone's camera (phone and computer on the same network):\n\n");
    print_qr(url, ascii, vt);
    printf("\n  %-8s %s\n", "phone", url);
    if (console[0]) printf("  %-8s %s\n", "console", console);
    printf("  %-8s %s\n", "inbox", beam_server_inbox());
    {
        const char *name;
        uint64_t size;
        char sz[32];
        for (i = 0; beam_server_out_file(i, &name, &size); i++) {
            beam_fmt_size(size, sz, sizeof sz);
            printf("  %-8s %s (%s)\n", i ? "" : "sending", name, sz);
        }
    }
    {
        const plat_iface *ifs;
        int n = beam_server_ifaces(&ifs), shown = 0;
        uint32_t used = beam_server_phone_ip();
        char ip[16];
        if (!n) printf("  %-8s %s\n", "warning", "no network interface is up: the phone cannot reach this computer");
        for (i = 0; i < n; i++) {
            if (ifs[i].ip == used || o.bind_ip) continue;
            beam_ip_str(ifs[i].ip, ip);
            printf("  %-8s %s (%s%s)\n", shown++ ? "" : "also on", ip, ifs[i].name,
                   ifs[i].score < 0 ? ", virtual" : "");
        }
        if (shown) printf("  %-8s %s\n", "", "switch in the console, or start with --bind IP");
    }
    printf("\n  Ctrl+C stops beam and wipes the session keys.\n\n");
    fflush(stdout);

    plat_on_stop(stop_now);
    if (open) {
        if (!console[0]) {
            if (!auto_open) fprintf(stderr, "beam: the console is not reachable on 127.0.0.1 (--open ignored)\n");
        } else if (plat_open_url(console)) fprintf(stderr, "beam: could not open a browser; open the console URL above\n");
    }
    beam_memzero(url, sizeof url);
    beam_memzero(console, sizeof console);
    beam_server_run();
    beam_server_cleanup();
    plat_console_restore();
    plat_stop_done();
    return 0;
}
