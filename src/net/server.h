/*
 * The beam hub: an HTTP/1.1 server with the API of docs/PROTOCOL.md, the embedded
 * web page, the upload inbox, the outgoing queue and the message ring.
 * SPDX-License-Identifier: MIT
 */
#ifndef BEAM_SERVER_H
#define BEAM_SERVER_H

#include <stddef.h>
#include <stdint.h>

#include "plat.h"

#ifndef BEAM_VERSION
#define BEAM_VERSION "1.1.1" /* the first entry of CHANGELOG.md; build.sh VERSION= overrides it */
#endif

typedef struct {
    int plain;          /* --plain: no AEAD on payloads */
    uint16_t port;      /* 0 = a free port */
    uint32_t bind_ip;   /* host byte order; 0 = every interface */
    const char *inbox;  /* NULL = the current directory */
} beam_opts;

int beam_server_init(const beam_opts *o, char *err, size_t errcap);
/* Queues a file for the phone (read in place when downloaded). */
int beam_server_queue_file(const char *path, char *err, size_t errcap);
/* Adds a message from the computer. 0, or -1 if empty, too long or not UTF-8. */
int beam_server_add_text(const char *text, size_t len);

/* Interfaces, best first. */
int beam_server_ifaces(const plat_iface **list);
/* The address the phone URL uses: --bind, else the best interface, else 127.0.0.1. */
uint32_t beam_server_phone_ip(void);
void beam_server_phone_url(uint32_t ip, char *out, size_t cap);
/* "" if the console is not reachable (no 127.0.0.1 listener). */
void beam_server_console_url(char *out, size_t cap);
const char *beam_server_inbox(void);
/* Inflates every embedded gzip asset (CRC-32 and length checked): the number that fail. */
int beam_server_assets_check(void);
uint16_t beam_server_port(void);
/* Outgoing files queued so far: name and size by index; 0 when past the end. */
int beam_server_out_file(int i, const char **name, uint64_t *size);

void beam_server_run(void);
void beam_server_stop(void); /* async-signal-safe */
/* Shuts every connection, deletes unfinished .part files and console uploads, wipes
   the keys and the messages. */
void beam_server_cleanup(void);

void beam_log(const char *fmt, ...);
void beam_fmt_size(uint64_t n, char *out, size_t cap);
void beam_ip_str(uint32_t ip, char *out); /* at least 16 bytes */

#endif
