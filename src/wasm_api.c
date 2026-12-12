/*
 * beam_crypto.wasm: the browser side of the beam protocol. Freestanding wasm32,
 * no imports, a fixed memory that cannot grow. JavaScript writes the session key
 * K into beam_wasm_key(), calls beam_wasm_init() once (K is wiped right away),
 * then passes data through the I/O buffer at beam_wasm_io(). Randomness (message
 * nonces, chunk salts) comes from crypto.getRandomValues on the JavaScript side.
 * SPDX-License-Identifier: MIT
 */
#include "core/beam.h"

#define IO_CAP (4u * 1048576u + 64u)

static uint8_t io[IO_CAP];
static uint8_t master[32];
static beam_keys keys;
static int ready;

/* clang may lower struct copies and loops to these calls: keep them in the module. */
void *memcpy(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n)
{
    beam_memcpy(dst, src, n);
    return dst;
}
void *memset(void *dst, int c, size_t n)
{
    beam_memset(dst, c, n);
    return dst;
}

uint32_t beam_wasm_io(void) { return (uint32_t)(uintptr_t)io; }
uint32_t beam_wasm_io_cap(void) { return IO_CAP; }
uint32_t beam_wasm_key(void) { return (uint32_t)(uintptr_t)master; }

/* Derives the four session keys from K and wipes K. */
int beam_wasm_init(void)
{
    beam_derive_keys(master, &keys);
    beam_memzero(master, sizeof master);
    ready = 1;
    return 0;
}

/* io[0..len) = method "\n" target "\n" nonce; writes the 32-byte tag to io[0..32). */
int beam_wasm_auth(uint32_t len)
{
    uint8_t tag[32];
    if (!ready || len > IO_CAP) return -1;
    beam_hmac_sha256(keys.auth, 32, io, len, tag);
    beam_memcpy(io, tag, 32);
    beam_memzero(tag, sizeof tag);
    return 32;
}

static const uint8_t *chunk_key(uint32_t dir)
{
    return dir == BEAM_DIR_P2C ? keys.p2c : keys.c2p;
}

static void salt_bytes(uint32_t salt, uint8_t s[4])
{
    s[0] = (uint8_t)salt;
    s[1] = (uint8_t)(salt >> 8);
    s[2] = (uint8_t)(salt >> 16);
    s[3] = (uint8_t)(salt >> 24);
}

/* Encrypts io[0..len) in place and appends the tag: returns len + 16. salt is the
   four salt bytes read as a little-endian u32. */
int beam_wasm_seal_chunk(uint32_t dir, uint32_t stream, uint32_t index, uint32_t is_final, uint32_t salt,
                         uint32_t len)
{
    uint8_t s[4];
    if (!ready || (dir != BEAM_DIR_P2C && dir != BEAM_DIR_C2P) || len > BEAM_CHUNK) return -1;
    salt_bytes(salt, s);
    beam_chunk_seal(chunk_key(dir), dir, s, stream, index, is_final, io, len, io + len);
    return (int)(len + BEAM_TAG);
}

/* io[0..len) = ciphertext || tag. Decrypts in place: returns the plaintext length,
   or -1 if the tag is wrong (nothing decrypted). */
int beam_wasm_open_chunk(uint32_t dir, uint32_t stream, uint32_t index, uint32_t is_final, uint32_t salt,
                         uint32_t len)
{
    uint8_t s[4];
    if (!ready || (dir != BEAM_DIR_P2C && dir != BEAM_DIR_C2P) || len < BEAM_TAG || len > BEAM_CHUNK + BEAM_TAG)
        return -1;
    salt_bytes(salt, s);
    if (beam_chunk_open(chunk_key(dir), dir, s, stream, index, is_final, io, len - BEAM_TAG, io + len - BEAM_TAG))
        return -1;
    return (int)(len - BEAM_TAG);
}

/* io = nonce[12] || plaintext[len]: seals in place, returns the envelope length. */
int beam_wasm_seal_msg(uint32_t dir, uint32_t kind, uint32_t len)
{
    if (!ready || len > IO_CAP - BEAM_MSG_OVERHEAD) return -1;
    return (int)beam_msg_seal(keys.msg, dir, kind, io, len);
}

/* io = envelope[len]: returns the plaintext length (plaintext at io + 12), or -1. */
int beam_wasm_open_msg(uint32_t dir, uint32_t kind, uint32_t len)
{
    if (!ready || len > IO_CAP) return -1;
    return (int)beam_msg_open(keys.msg, dir, kind, io, len);
}

void beam_wasm_wipe(void)
{
    beam_memzero(master, sizeof master);
    beam_memzero(&keys, sizeof keys);
    beam_memzero(io, sizeof io);
    ready = 0;
}

int beam_wasm_selftest(void)
{
    return beam_selftest_crypto();
}
