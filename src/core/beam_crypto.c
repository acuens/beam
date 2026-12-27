/*
 * SHA-256, HMAC-SHA256, HKDF-SHA256, ChaCha20, Poly1305 and ChaCha20-Poly1305,
 * the beam key schedule, chunk and message framing, base64url. No libc.
 * SPDX-License-Identifier: MIT
 */
#include "beam.h"

/* ---------------------------------------------------------------- memory */

void beam_memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
}

void beam_memset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    while (n--) *d++ = (uint8_t)c;
}

void beam_memzero(void *dst, size_t n)
{
    volatile uint8_t *d = (volatile uint8_t *)dst;
    while (n--) *d++ = 0;
}

void beam_wipe(void *p, size_t n)
{
    if (p) beam_memzero(p, n);
}

int beam_ct_eq(const void *a, const void *b, size_t n)
{
    const volatile uint8_t *x = (const volatile uint8_t *)a;
    const volatile uint8_t *y = (const volatile uint8_t *)b;
    uint32_t d = 0;
    size_t i;
    for (i = 0; i < n; i++) d |= (uint32_t)(x[i] ^ y[i]);
    return (int)(1 & ((d - 1) >> 8));
}

static uint32_t ld32le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void st32le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void st64le(uint8_t *p, uint64_t v)
{
    st32le(p, (uint32_t)v);
    st32le(p + 4, (uint32_t)(v >> 32));
}

/* ---------------------------------------------------------------- SHA-256 */

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(uint32_t h[8], const uint8_t *p)
{
    uint32_t w[64], a, b, c, d, e, f, g, k, t1, t2;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) | ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; k = h[7];
    for (i = 0; i < 64; i++) {
        t1 = k + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
    beam_memzero(w, sizeof w);
}

void beam_sha256_init(beam_sha256_ctx *s)
{
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    beam_memcpy(s->h, iv, sizeof iv);
    s->bytes = 0;
    s->used = 0;
}

void beam_sha256_update(beam_sha256_ctx *s, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    s->bytes += len;
    if (s->used) {
        while (len && s->used < 64) { s->buf[s->used++] = *p++; len--; }
        if (s->used < 64) return;
        sha256_block(s->h, s->buf);
        s->used = 0;
    }
    while (len >= 64) {
        sha256_block(s->h, p);
        p += 64;
        len -= 64;
    }
    while (len--) s->buf[s->used++] = *p++;
}

void beam_sha256_final(beam_sha256_ctx *s, uint8_t out[32])
{
    uint64_t bits = s->bytes * 8;
    int i;
    s->buf[s->used++] = 0x80;
    if (s->used > 56) {
        while (s->used < 64) s->buf[s->used++] = 0;
        sha256_block(s->h, s->buf);
        s->used = 0;
    }
    while (s->used < 56) s->buf[s->used++] = 0;
    for (i = 0; i < 8; i++) s->buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    sha256_block(s->h, s->buf);
    for (i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(s->h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(s->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(s->h[i] >> 8);
        out[4 * i + 3] = (uint8_t)s->h[i];
    }
    beam_memzero(s, sizeof *s);
}

void beam_sha256(const void *data, size_t len, uint8_t out[32])
{
    beam_sha256_ctx s;
    beam_sha256_init(&s);
    beam_sha256_update(&s, data, len);
    beam_sha256_final(&s, out);
}

/* ---------------------------------------------------------------- HMAC and HKDF */

void beam_hmac_init(beam_hmac_ctx *h, const uint8_t *key, size_t key_len)
{
    uint8_t k[64];
    int i;
    beam_memset(k, 0, sizeof k);
    if (key_len > 64) beam_sha256(key, key_len, k);
    else beam_memcpy(k, key, key_len);
    for (i = 0; i < 64; i++) k[i] ^= 0x36;
    beam_sha256_init(&h->inner);
    beam_sha256_update(&h->inner, k, 64);
    for (i = 0; i < 64; i++) k[i] ^= 0x36 ^ 0x5c;
    beam_sha256_init(&h->outer);
    beam_sha256_update(&h->outer, k, 64);
    beam_memzero(k, sizeof k);
}

void beam_hmac_update(beam_hmac_ctx *h, const void *data, size_t len)
{
    beam_sha256_update(&h->inner, data, len);
}

void beam_hmac_final(beam_hmac_ctx *h, uint8_t out[32])
{
    uint8_t d[32];
    beam_sha256_final(&h->inner, d);
    beam_sha256_update(&h->outer, d, 32);
    beam_sha256_final(&h->outer, out);
    beam_memzero(d, sizeof d);
}

void beam_hmac_sha256(const uint8_t *key, size_t key_len, const void *data, size_t len, uint8_t out[32])
{
    beam_hmac_ctx h;
    beam_hmac_init(&h, key, key_len);
    beam_hmac_update(&h, data, len);
    beam_hmac_final(&h, out);
}

void beam_hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len, uint8_t prk[32])
{
    static const uint8_t zero[32] = {0};
    if (!salt || !salt_len) {
        salt = zero;
        salt_len = 32;
    }
    beam_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
}

int beam_hkdf_expand(const uint8_t prk[32], const void *info, size_t info_len, uint8_t *okm, size_t okm_len)
{
    uint8_t t[32];
    uint8_t ctr = 1;
    size_t done = 0, n;
    beam_hmac_ctx h;
    if (okm_len > 255 * 32) return -1;
    while (done < okm_len) {
        beam_hmac_init(&h, prk, 32);
        if (ctr > 1) beam_hmac_update(&h, t, 32);
        beam_hmac_update(&h, info, info_len);
        beam_hmac_update(&h, &ctr, 1);
        beam_hmac_final(&h, t);
        n = okm_len - done < 32 ? okm_len - done : 32;
        beam_memcpy(okm + done, t, n);
        done += n;
        ctr++;
    }
    beam_memzero(t, sizeof t);
    return 0;
}

/* ---------------------------------------------------------------- ChaCha20 */

#define ROL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define QR(a, b, c, d)                    \
    a += b; d ^= a; d = ROL(d, 16);       \
    c += d; b ^= c; b = ROL(b, 12);       \
    a += b; d ^= a; d = ROL(d, 8);        \
    c += d; b ^= c; b = ROL(b, 7)

void beam_chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64])
{
    uint32_t s[16], x[16];
    int i;
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for (i = 0; i < 8; i++) s[4 + i] = ld32le(key + 4 * i);
    s[12] = counter;
    for (i = 0; i < 3; i++) s[13 + i] = ld32le(nonce + 4 * i);
    for (i = 0; i < 16; i++) x[i] = s[i];
    for (i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (i = 0; i < 16; i++) st32le(out + 4 * i, x[i] + s[i]);
    beam_memzero(s, sizeof s);
    beam_memzero(x, sizeof x);
}

void beam_chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t *buf, size_t len)
{
    uint8_t ks[64];
    size_t i, n;
    while (len) {
        beam_chacha20_block(key, counter++, nonce, ks);
        n = len < 64 ? len : 64;
        for (i = 0; i < n; i++) buf[i] ^= ks[i];
        buf += n;
        len -= n;
    }
    beam_memzero(ks, sizeof ks);
}

/* ---------------------------------------------------------------- Poly1305 (26-bit limbs) */

static void poly_blocks(beam_poly1305_ctx *p, const uint8_t *m, size_t len, uint32_t hibit)
{
    const uint32_t r0 = p->r[0], r1 = p->r[1], r2 = p->r[2], r3 = p->r[3], r4 = p->r[4];
    const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4], c;
    uint64_t d0, d1, d2, d3, d4;
    while (len >= 16) {
        h0 += ld32le(m) & 0x3ffffff;
        h1 += (ld32le(m + 3) >> 2) & 0x3ffffff;
        h2 += (ld32le(m + 6) >> 4) & 0x3ffffff;
        h3 += (ld32le(m + 9) >> 6) & 0x3ffffff;
        h4 += (ld32le(m + 12) >> 8) | hibit;
        d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
        h1 += c;
        m += 16;
        len -= 16;
    }
    p->h[0] = h0; p->h[1] = h1; p->h[2] = h2; p->h[3] = h3; p->h[4] = h4;
}

void beam_poly1305_init(beam_poly1305_ctx *p, const uint8_t key[32])
{
    int i;
    p->r[0] = ld32le(key) & 0x3ffffff;
    p->r[1] = (ld32le(key + 3) >> 2) & 0x3ffff03;
    p->r[2] = (ld32le(key + 6) >> 4) & 0x3ffc0ff;
    p->r[3] = (ld32le(key + 9) >> 6) & 0x3f03fff;
    p->r[4] = (ld32le(key + 12) >> 8) & 0x00fffff;
    for (i = 0; i < 5; i++) p->h[i] = 0;
    for (i = 0; i < 4; i++) p->pad[i] = ld32le(key + 16 + 4 * i);
    p->used = 0;
}

void beam_poly1305_update(beam_poly1305_ctx *p, const void *data, size_t len)
{
    const uint8_t *m = (const uint8_t *)data;
    size_t full;
    if (p->used) {
        while (len && p->used < 16) { p->buf[p->used++] = *m++; len--; }
        if (p->used < 16) return;
        poly_blocks(p, p->buf, 16, 1u << 24);
        p->used = 0;
    }
    full = len & ~(size_t)15;
    if (full) {
        poly_blocks(p, m, full, 1u << 24);
        m += full;
        len -= full;
    }
    while (len--) p->buf[p->used++] = *m++;
}

void beam_poly1305_final(beam_poly1305_ctx *p, uint8_t tag[16])
{
    uint32_t h0, h1, h2, h3, h4, g0, g1, g2, g3, g4, c, mask;
    uint64_t f;
    if (p->used) {
        uint32_t i = p->used;
        p->buf[i++] = 1;
        while (i < 16) p->buf[i++] = 0;
        poly_blocks(p, p->buf, 16, 0);
    }
    h0 = p->h[0]; h1 = p->h[1]; h2 = p->h[2]; h3 = p->h[3]; h4 = p->h[4];
    c = h1 >> 26; h1 &= 0x3ffffff;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
    h1 += c;
    /* g = h + 5 - 2^130; keep h if g is negative */
    g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    g4 = h4 + c - (1u << 26);
    mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;
    h0 = h0 | (h1 << 26);
    h1 = (h1 >> 6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 << 8);
    f = (uint64_t)h0 + p->pad[0]; h0 = (uint32_t)f;
    f = (uint64_t)h1 + p->pad[1] + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + p->pad[2] + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + p->pad[3] + (f >> 32); h3 = (uint32_t)f;
    st32le(tag, h0);
    st32le(tag + 4, h1);
    st32le(tag + 8, h2);
    st32le(tag + 12, h3);
    beam_memzero(p, sizeof *p);
}

void beam_poly1305(const uint8_t key[32], const void *msg, size_t len, uint8_t tag[16])
{
    beam_poly1305_ctx p;
    beam_poly1305_init(&p, key);
    beam_poly1305_update(&p, msg, len);
    beam_poly1305_final(&p, tag);
}

/* ---------------------------------------------------------------- ChaCha20-Poly1305 */

static void aead_tag(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                     const uint8_t *ct, size_t len, uint8_t tag[16])
{
    static const uint8_t zeros[16] = {0};
    uint8_t block[64], lens[16];
    beam_poly1305_ctx p;
    beam_chacha20_block(key, 0, nonce, block);
    beam_poly1305_init(&p, block);
    beam_memzero(block, sizeof block);
    beam_poly1305_update(&p, aad, aad_len);
    beam_poly1305_update(&p, zeros, (16 - (aad_len & 15)) & 15);
    beam_poly1305_update(&p, ct, len);
    beam_poly1305_update(&p, zeros, (16 - (len & 15)) & 15);
    st64le(lens, (uint64_t)aad_len);
    st64le(lens + 8, (uint64_t)len);
    beam_poly1305_update(&p, lens, 16);
    beam_poly1305_final(&p, tag);
}

void beam_aead_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                    uint8_t *buf, size_t len, uint8_t tag[16])
{
    beam_chacha20_xor(key, 1, nonce, buf, len);
    aead_tag(key, nonce, aad, aad_len, buf, len, tag);
}

int beam_aead_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                   uint8_t *buf, size_t len, const uint8_t tag[16])
{
    uint8_t want[16];
    int ok;
    aead_tag(key, nonce, aad, aad_len, buf, len, want);
    ok = beam_ct_eq(want, tag, 16);
    beam_memzero(want, sizeof want);
    if (!ok) return -1;
    beam_chacha20_xor(key, 1, nonce, buf, len);
    return 0;
}

/* ---------------------------------------------------------------- beam protocol */

void beam_derive_keys(const uint8_t master[32], beam_keys *k)
{
    /* K is 32 uniformly random bytes, so it serves directly as the HKDF PRK. */
    static const char auth[] = "acuens-beam-v1|auth", p2c[] = "acuens-beam-v1|p2c",
                      c2p[] = "acuens-beam-v1|c2p", msg[] = "acuens-beam-v1|msg";
    beam_hkdf_expand(master, auth, sizeof auth - 1, k->auth, 32);
    beam_hkdf_expand(master, p2c, sizeof p2c - 1, k->p2c, 32);
    beam_hkdf_expand(master, c2p, sizeof c2p - 1, k->c2p, 32);
    beam_hkdf_expand(master, msg, sizeof msg - 1, k->msg, 32);
}

uint32_t beam_chunk_count(uint64_t size)
{
    return size ? (uint32_t)((size + BEAM_CHUNK - 1) / BEAM_CHUNK) : 1;
}

uint32_t beam_chunk_len(uint64_t size, uint32_t index)
{
    uint64_t off = (uint64_t)index * BEAM_CHUNK;
    if (off >= size) return 0;
    return size - off < BEAM_CHUNK ? (uint32_t)(size - off) : BEAM_CHUNK;
}

uint64_t beam_stream_bytes(uint64_t size)
{
    return size + (uint64_t)beam_chunk_count(size) * BEAM_FRAME_OVERHEAD;
}

void beam_chunk_nonce(const uint8_t salt[4], uint32_t stream, uint32_t index, uint8_t nonce[12])
{
    beam_memcpy(nonce, salt, 4);
    st32le(nonce + 4, stream);
    st32le(nonce + 8, index);
}

void beam_chunk_aad(uint32_t dir, uint32_t stream, uint32_t index, uint32_t is_final, uint8_t aad[10])
{
    aad[0] = (uint8_t)dir;
    st32le(aad + 1, stream);
    st32le(aad + 5, index);
    aad[9] = (uint8_t)(is_final ? 1 : 0);
}

void beam_chunk_seal(const uint8_t key[32], uint32_t dir, const uint8_t salt[4], uint32_t stream, uint32_t index,
                     uint32_t is_final, uint8_t *buf, size_t len, uint8_t tag[16])
{
    uint8_t nonce[12], aad[10];
    beam_chunk_nonce(salt, stream, index, nonce);
    beam_chunk_aad(dir, stream, index, is_final, aad);
    beam_aead_seal(key, nonce, aad, sizeof aad, buf, len, tag);
}

int beam_chunk_open(const uint8_t key[32], uint32_t dir, const uint8_t salt[4], uint32_t stream, uint32_t index,
                    uint32_t is_final, uint8_t *buf, size_t len, const uint8_t tag[16])
{
    uint8_t nonce[12], aad[10];
    beam_chunk_nonce(salt, stream, index, nonce);
    beam_chunk_aad(dir, stream, index, is_final, aad);
    return beam_aead_open(key, nonce, aad, sizeof aad, buf, len, tag);
}

size_t beam_msg_seal(const uint8_t key[32], uint32_t dir, uint32_t kind, uint8_t *env, size_t len)
{
    uint8_t aad[2];
    aad[0] = (uint8_t)dir;
    aad[1] = (uint8_t)kind;
    beam_aead_seal(key, env, aad, 2, env + BEAM_NONCE, len, env + BEAM_NONCE + len);
    return len + BEAM_MSG_OVERHEAD;
}

long beam_msg_open(const uint8_t key[32], uint32_t dir, uint32_t kind, uint8_t *env, size_t env_len)
{
    uint8_t aad[2];
    size_t len;
    if (env_len < BEAM_MSG_OVERHEAD) return -1;
    len = env_len - BEAM_MSG_OVERHEAD;
    aad[0] = (uint8_t)dir;
    aad[1] = (uint8_t)kind;
    if (beam_aead_open(key, env, aad, 2, env + BEAM_NONCE, len, env + BEAM_NONCE + len)) return -1;
    return (long)len;
}

void beam_auth_tag(const uint8_t key[32], const char *method, size_t method_len, const char *target,
                   size_t target_len, const char *nonce, size_t nonce_len, uint8_t out[32])
{
    beam_hmac_ctx h;
    beam_hmac_init(&h, key, 32);
    beam_hmac_update(&h, method, method_len);
    beam_hmac_update(&h, "\n", 1);
    beam_hmac_update(&h, target, target_len);
    beam_hmac_update(&h, "\n", 1);
    beam_hmac_update(&h, nonce, nonce_len);
    beam_hmac_final(&h, out);
}

/* ---------------------------------------------------------------- encodings */

static const char B64URL[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

size_t beam_b64url_encode(const uint8_t *in, size_t len, char *out)
{
    size_t i, o = 0;
    for (i = 0; i + 2 < len; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = B64URL[v >> 18];
        out[o++] = B64URL[(v >> 12) & 63];
        out[o++] = B64URL[(v >> 6) & 63];
        out[o++] = B64URL[v & 63];
    }
    if (len - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = B64URL[v >> 18];
        out[o++] = B64URL[(v >> 12) & 63];
    } else if (len - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = B64URL[v >> 18];
        out[o++] = B64URL[(v >> 12) & 63];
        out[o++] = B64URL[(v >> 6) & 63];
    }
    return o;
}

static int b64url_val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

long beam_b64url_decode(const char *in, size_t len, uint8_t *out, size_t cap)
{
    size_t i, o = 0, need;
    uint32_t acc = 0;
    int bits = 0, v;
    if (len % 4 == 1) return -1;
    need = len / 4 * 3 + (len % 4 ? len % 4 - 1 : 0);
    if (need > cap) return -1;
    for (i = 0; i < len; i++) {
        v = b64url_val(in[i]);
        if (v < 0) return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (uint8_t)(acc >> bits);
        }
    }
    /* Canonical form only: the unused low bits of the last character must be zero. */
    if (bits && (acc & ((1u << bits) - 1))) return -1;
    return (long)o;
}

void beam_hex(const uint8_t *in, size_t len, char *out)
{
    static const char hx[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        out[2 * i] = hx[in[i] >> 4];
        out[2 * i + 1] = hx[in[i] & 15];
    }
}
