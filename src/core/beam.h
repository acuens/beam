/*
 * acuens/beam core: pure C99, no libc, no allocation.
 * The same sources build the freestanding wasm32 module (beam_crypto.wasm)
 * and the native command-line tool. docs/PROTOCOL.md describes the wire format.
 * SPDX-License-Identifier: MIT
 */
#ifndef BEAM_H
#define BEAM_H

#include <stddef.h>
#include <stdint.h>

/* ---------------------------------------------------------------- memory */

/* The core never calls the C library. */
void beam_memcpy(void *dst, const void *src, size_t n);
void beam_memset(void *dst, int c, size_t n);
/* Zeroes through a volatile pointer, so the stores are not optimised away. */
void beam_memzero(void *dst, size_t n);
/* Wipes a secret before its memory is released or reused: beam_memzero, and nothing for
   NULL. The caller frees the buffer afterwards (the core has no allocator). */
void beam_wipe(void *p, size_t n);
/* Constant-time comparison: 1 if the n bytes are equal, 0 otherwise. */
int beam_ct_eq(const void *a, const void *b, size_t n);

/* ---------------------------------------------------------------- SHA-256 (FIPS 180-4) */

typedef struct {
    uint32_t h[8];
    uint64_t bytes;
    uint8_t buf[64];
    uint32_t used;
} beam_sha256_ctx;
void beam_sha256_init(beam_sha256_ctx *s);
void beam_sha256_update(beam_sha256_ctx *s, const void *data, size_t len);
void beam_sha256_final(beam_sha256_ctx *s, uint8_t out[32]);
void beam_sha256(const void *data, size_t len, uint8_t out[32]);

/* ---------------------------------------------------------------- HMAC-SHA256 (RFC 2104) */

typedef struct {
    beam_sha256_ctx inner;
    beam_sha256_ctx outer;
} beam_hmac_ctx;
void beam_hmac_init(beam_hmac_ctx *h, const uint8_t *key, size_t key_len);
void beam_hmac_update(beam_hmac_ctx *h, const void *data, size_t len);
void beam_hmac_final(beam_hmac_ctx *h, uint8_t out[32]);
void beam_hmac_sha256(const uint8_t *key, size_t key_len, const void *data, size_t len, uint8_t out[32]);

/* ---------------------------------------------------------------- HKDF-SHA256 (RFC 5869) */

void beam_hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len, uint8_t prk[32]);
/* Returns 0, or -1 if okm_len > 255 * 32. */
int beam_hkdf_expand(const uint8_t prk[32], const void *info, size_t info_len, uint8_t *okm, size_t okm_len);

/* ---------------------------------------------------------------- ChaCha20, Poly1305, AEAD (RFC 8439) */

void beam_chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]);
/* XORs the key stream that starts at block `counter` into buf. */
void beam_chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t *buf, size_t len);

typedef struct {
    uint32_t r[5], h[5], pad[4];
    uint8_t buf[16];
    uint32_t used;
} beam_poly1305_ctx;
void beam_poly1305_init(beam_poly1305_ctx *p, const uint8_t key[32]);
void beam_poly1305_update(beam_poly1305_ctx *p, const void *data, size_t len);
void beam_poly1305_final(beam_poly1305_ctx *p, uint8_t tag[16]);
void beam_poly1305(const uint8_t key[32], const void *msg, size_t len, uint8_t tag[16]);

/* ChaCha20-Poly1305 (RFC 8439, section 2.8), in place. open() checks the tag
   first and decrypts only if it is valid: 0 on success, -1 (buf untouched) if not. */
void beam_aead_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                    uint8_t *buf, size_t len, uint8_t tag[16]);
int beam_aead_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                   uint8_t *buf, size_t len, const uint8_t tag[16]);

/* ---------------------------------------------------------------- beam protocol (docs/PROTOCOL.md) */

#define BEAM_CHUNK 1048576u        /* plaintext bytes per AEAD chunk (1 MiB) */
#define BEAM_TAG 16u               /* Poly1305 tag */
#define BEAM_FRAME_OVERHEAD 20u    /* u32le(plain_len) || ciphertext || tag */
#define BEAM_NONCE 12u
#define BEAM_MSG_OVERHEAD 28u      /* nonce || ciphertext || tag */

#define BEAM_DIR_P2C 1u            /* phone (any browser client) to computer */
#define BEAM_DIR_C2P 2u            /* computer to phone */

#define BEAM_KIND_TEXT 1u          /* a text message */
#define BEAM_KIND_UPLOAD 2u        /* upload metadata: size, salt, file name */
#define BEAM_KIND_STATE 3u         /* the state document (JSON) */
#define BEAM_KIND_TICKET 4u        /* a one-time direct download token */

typedef struct {
    uint8_t auth[32]; /* HKDF-Expand(K, "acuens-beam-v1|auth", 32): request authentication */
    uint8_t p2c[32];  /* HKDF-Expand(K, "acuens-beam-v1|p2c", 32): file chunks to the computer */
    uint8_t c2p[32];  /* HKDF-Expand(K, "acuens-beam-v1|c2p", 32): file chunks to the phone */
    uint8_t msg[32];  /* HKDF-Expand(K, "acuens-beam-v1|msg", 32): texts and metadata, both ways */
} beam_keys;
void beam_derive_keys(const uint8_t master[32], beam_keys *k);

/* Number of AEAD chunks of a file (at least 1: an empty file is one empty final chunk),
   the plaintext length of chunk i, and the bytes of the whole framed stream. */
uint32_t beam_chunk_count(uint64_t size);
uint32_t beam_chunk_len(uint64_t size, uint32_t index);
uint64_t beam_stream_bytes(uint64_t size);

/* nonce = salt[0..3] || u32le(stream) || u32le(index)
   aad   = u8(dir) || u32le(stream) || u32le(index) || u8(is_final) */
void beam_chunk_nonce(const uint8_t salt[4], uint32_t stream, uint32_t index, uint8_t nonce[12]);
void beam_chunk_aad(uint32_t dir, uint32_t stream, uint32_t index, uint32_t is_final, uint8_t aad[10]);
void beam_chunk_seal(const uint8_t key[32], uint32_t dir, const uint8_t salt[4], uint32_t stream, uint32_t index,
                     uint32_t is_final, uint8_t *buf, size_t len, uint8_t tag[16]);
int beam_chunk_open(const uint8_t key[32], uint32_t dir, const uint8_t salt[4], uint32_t stream, uint32_t index,
                    uint32_t is_final, uint8_t *buf, size_t len, const uint8_t tag[16]);

/* Message envelope, in place: env = nonce[12] || data[len] || room for the tag.
   The caller puts a fresh random nonce in env[0..12). aad = u8(dir) || u8(kind).
   seal() returns the envelope length (len + 28); open() takes the envelope length
   and returns the plaintext length (plaintext at env + 12), or -1. */
size_t beam_msg_seal(const uint8_t key[32], uint32_t dir, uint32_t kind, uint8_t *env, size_t len);
long beam_msg_open(const uint8_t key[32], uint32_t dir, uint32_t kind, uint8_t *env, size_t env_len);

/* X-Beam-Auth before base64url: HMAC-SHA256(k_auth, method "\n" target "\n" nonce). */
void beam_auth_tag(const uint8_t key[32], const char *method, size_t method_len, const char *target,
                   size_t target_len, const char *nonce, size_t nonce_len, uint8_t out[32]);

/* ---------------------------------------------------------------- encodings */

/* Base64url without padding. encode() writes ceil(4n/3) characters (no NUL) and returns
   that count. decode() returns the byte count, or -1 on a bad character, bad length or
   a result longer than cap. */
size_t beam_b64url_encode(const uint8_t *in, size_t len, char *out);
long beam_b64url_decode(const char *in, size_t len, uint8_t *out, size_t cap);
/* Lower-case hex, 2n characters (no NUL). */
void beam_hex(const uint8_t *in, size_t len, char *out);

/* ---------------------------------------------------------------- file names */

#define BEAM_NAME_MAX 200 /* bytes of UTF-8, without the NUL */

/* A safe single file name from a name sent by a client: the last path component,
   valid UTF-8, no control or bidirectional-override characters, none of < > : " / \ | ? *,
   no leading dot, no trailing dot or space, Windows device names (CON, NUL, COM1, ...)
   prefixed with '_', at most BEAM_NAME_MAX bytes (the extension kept). An empty result
   becomes "unnamed". Writes a NUL-terminated name and returns its length. */
size_t beam_sanitize_name(const char *in, size_t len, char out[BEAM_NAME_MAX + 1]);
/* "stem (n).ext" for n >= 1, still at most BEAM_NAME_MAX bytes. */
size_t beam_name_variant(const char *name, uint32_t n, char out[BEAM_NAME_MAX + 1]);
/* 1 if s is well-formed UTF-8 (no overlongs, surrogates or values above U+10FFFF). */
int beam_utf8_valid(const uint8_t *s, size_t len);

/* ---------------------------------------------------------------- QR code (ISO/IEC 18004) */

#define BEAM_QR_MAX_VERSION 10
#define BEAM_QR_MAX_SIZE 57 /* 17 + 4 * 10 modules */

typedef struct {
    int version;  /* 1..10 */
    int size;     /* modules per side, 17 + 4 * version */
    int ecl;      /* 'L' or 'M' */
    int mask;     /* 0..7 */
    uint8_t m[BEAM_QR_MAX_SIZE][BEAM_QR_MAX_SIZE]; /* [y][x], 1 = dark */
} beam_qr;

/* Byte mode, the smallest version that holds the data at level M (L if M does not fit
   in version 10), the mask with the lowest penalty. Returns 0, or -1 if too long. */
int beam_qr_encode(const uint8_t *data, size_t len, beam_qr *qr);

#define BEAM_QR_HALF 0     /* UTF-8 half blocks, dark modules drawn */
#define BEAM_QR_ASCII 1    /* "##" per dark module, one line per row */
/* Text rendering with a quiet zone of `quiet` modules, lines ended by '\n'. Returns
   the length (NUL-terminated), or 0 if cap is too small. */
size_t beam_qr_text(const beam_qr *qr, int quiet, int style, char *out, size_t cap);
/* SVG: a white square, then one <rect> per horizontal run of dark modules. Returns
   the length (NUL-terminated), or 0 if cap is too small. */
size_t beam_qr_svg(const beam_qr *qr, int quiet, char *out, size_t cap);

/* ---------------------------------------------------------------- self-test */

/* Known-answer tests. Return 0 on success, otherwise the number of failures. */
int beam_selftest_crypto(void);
int beam_selftest(void); /* crypto, QR and file names */

#endif
