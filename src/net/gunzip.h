/*
 * gunzip for the web assets embedded at build time (RFC 1952 around RFC 1951 inflate).
 * Only for those trusted bytes: never for input from the network.
 * SPDX-License-Identifier: MIT
 */
#ifndef BEAM_GUNZIP_H
#define BEAM_GUNZIP_H

#include <stddef.h>
#include <stdint.h>

/* Inflates one gzip member of in_len bytes into exactly out_len bytes. 0 only if the
   header is valid, the stream ends exactly with the 8-byte trailer, and the output has
   out_len bytes whose CRC-32 and length match the trailer; -1 otherwise. Never reads
   past in + in_len nor writes past out + out_len. */
int beam_gunzip(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len);

#endif
