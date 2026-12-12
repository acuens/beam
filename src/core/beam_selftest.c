/*
 * Known-answer tests, built into the CLI (--selftest) and the WASM module.
 * Vectors: FIPS 180-4 (SHA-256), RFC 4231 (HMAC), RFC 5869 (HKDF), RFC 8439
 * (ChaCha20, Poly1305, ChaCha20-Poly1305). test/test_core.c runs the full set.
 * SPDX-License-Identifier: MIT
 */
#include "beam.h"

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/* 1 if the n bytes of got equal the hex string want (2n characters). */
static int eq_hex(const uint8_t *got, const char *want, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        int hi = hexval(want[2 * i]), lo = hexval(want[2 * i + 1]);
        if (hi < 0 || lo < 0 || got[i] != (uint8_t)(hi * 16 + lo)) return 0;
    }
    return want[2 * n] == 0;
}

static size_t from_hex(const char *s, uint8_t *out)
{
    size_t n = 0;
    while (s[2 * n] && s[2 * n + 1]) {
        out[n] = (uint8_t)(hexval(s[2 * n]) * 16 + hexval(s[2 * n + 1]));
        n++;
    }
    return n;
}

static size_t slen(const char *s)
{
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static const char SUNSCREEN[] =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
static const char AEAD_CT[] =
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b"
    "1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
    "3ff4def08e4b7a9de576d26586cec64b6116";

int beam_selftest_crypto(void)
{
    uint8_t out[64], key[32], nonce[12], aad[12], buf[128], tag[16];
    int fail = 0, i;
    size_t n;

    beam_sha256("abc", 3, out);
    fail += !eq_hex(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 32);
    beam_sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, out);
    fail += !eq_hex(out, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", 32);

    beam_hmac_sha256((const uint8_t *)"Jefe", 4, "what do ya want for nothing?", 28, out);
    fail += !eq_hex(out, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32);

    {
        uint8_t ikm[22], salt[13], info[10], prk[32];
        beam_memset(ikm, 0x0b, sizeof ikm);
        for (i = 0; i < 13; i++) salt[i] = (uint8_t)i;
        for (i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
        beam_hkdf_extract(salt, sizeof salt, ikm, sizeof ikm, prk);
        fail += !eq_hex(prk, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", 32);
        fail += beam_hkdf_expand(prk, info, sizeof info, out, 42) != 0;
        fail += !eq_hex(out, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", 42);
    }

    for (i = 0; i < 32; i++) key[i] = (uint8_t)i;
    from_hex("000000090000004a00000000", nonce);
    beam_chacha20_block(key, 1, nonce, out);
    fail += !eq_hex(out, "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                         "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e", 64);

    from_hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key);
    beam_poly1305(key, "Cryptographic Forum Research Group", 34, tag);
    fail += !eq_hex(tag, "a8061dc1305136c6c22b8baf0c0127a9", 16);

    /* RFC 8439 2.8.2: seal, then open; a flipped tag bit or AAD bit is refused */
    for (i = 0; i < 32; i++) key[i] = (uint8_t)(0x80 + i);
    from_hex("070000004041424344454647", nonce);
    from_hex("50515253c0c1c2c3c4c5c6c7", aad);
    n = slen(SUNSCREEN);
    beam_memcpy(buf, SUNSCREEN, n);
    beam_aead_seal(key, nonce, aad, 12, buf, n, tag);
    fail += !eq_hex(buf, AEAD_CT, n);
    fail += !eq_hex(tag, "1ae10b594f09e26a7e902ecbd0600691", 16);
    tag[0] ^= 1;
    fail += beam_aead_open(key, nonce, aad, 12, buf, n, tag) != -1;
    tag[0] ^= 1;
    aad[11] ^= 0x80;
    fail += beam_aead_open(key, nonce, aad, 12, buf, n, tag) != -1;
    aad[11] ^= 0x80;
    fail += beam_aead_open(key, nonce, aad, 12, buf, n, tag) != 0;
    fail += !beam_ct_eq(buf, SUNSCREEN, n);

    /* base64url round trip and refusal of non-canonical input */
    {
        char b64[8];
        uint8_t dec[8];
        n = beam_b64url_encode((const uint8_t *)"\xfb\xff\x01", 3, b64);
        fail += n != 4 || b64[0] != '-' || b64[1] != '_' || b64[2] != '8' || b64[3] != 'B';
        fail += beam_b64url_decode(b64, 4, dec, sizeof dec) != 3 || dec[0] != 0xfb || dec[2] != 0x01;
        fail += beam_b64url_decode("AB", 2, dec, sizeof dec) != -1; /* unused bits set */
        fail += beam_b64url_decode("A=", 2, dec, sizeof dec) != -1;
    }
    beam_memzero(key, sizeof key);
    beam_memzero(buf, sizeof buf);
    return fail;
}

/* Structure of a fresh code: finder patterns, timing patterns, the dark module, and
   the format information (BCH code) naming the level and mask that were used. */
static int qr_check(void)
{
    static const char url[] = "http://192.168.1.23:52817/#k=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    beam_qr qr;
    int fail = 0, i, x, y, s, fmt = 0, data, rem;
    if (beam_qr_encode((const uint8_t *)url, sizeof url - 1, &qr) != 0) return 1;
    s = qr.size;
    fail += qr.version != 5 || s != 37 || qr.ecl != 'M';
    for (y = 0; y < 7; y++)
        for (x = 0; x < 7; x++) {
            int ring = (x == 0 || x == 6 || y == 0 || y == 6), core = (x >= 2 && x <= 4 && y >= 2 && y <= 4);
            int want = ring || core;
            fail += qr.m[y][x] != want || qr.m[y][s - 7 + x] != want || qr.m[s - 7 + y][x] != want;
        }
    for (i = 8; i < s - 8; i++) fail += qr.m[6][i] != (i % 2 == 0) || qr.m[i][6] != (i % 2 == 0);
    fail += qr.m[s - 8][8] != 1;
    for (i = 0; i <= 5; i++) fmt |= qr.m[i][8] << i;
    fmt |= qr.m[7][8] << 6 | qr.m[8][8] << 7 | qr.m[8][7] << 8;
    for (i = 9; i < 15; i++) fmt |= qr.m[8][14 - i] << i;
    fmt ^= 0x5412;
    data = fmt >> 10;
    rem = data;
    for (i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    fail += ((data << 10) | rem) != fmt;
    fail += (data >> 3) != 0 || (data & 7) != qr.mask; /* level M = 00 */
    /* too long for version 10 at level L */
    {
        static uint8_t big[300];
        fail += beam_qr_encode(big, 272, &qr) != -1;
        fail += beam_qr_encode(big, 271, &qr) != 0 || qr.version != 10 || qr.ecl != 'L';
    }
    return fail;
}

static int name_is(const char *in, const char *want)
{
    char out[BEAM_NAME_MAX + 1];
    size_t n = beam_sanitize_name(in, slen(in), out), i;
    if (n != slen(want)) return 0;
    for (i = 0; i <= n; i++)
        if (out[i] != want[i]) return 0;
    return 1;
}

static int names_check(void)
{
    int fail = 0;
    char out[BEAM_NAME_MAX + 1];
    fail += !name_is("../etc/passwd", "passwd");
    fail += !name_is("..\\a\\b", "b");
    fail += !name_is("CON.txt", "_CON.txt");
    fail += !name_is("lpt9", "_lpt9");
    fail += !name_is("", "unnamed");
    fail += !name_is("..", "unnamed");
    fail += !name_is(".bashrc", "_bashrc");
    fail += !name_is("a\x01<b>:c|d?*.txt", "a__b__c_d__.txt");
    fail += !name_is("photo.jpg. . ", "photo.jpg");
    fail += !name_is("\xe7\x85\xa7\xe7\x89\x87.jpg", "\xe7\x85\xa7\xe7\x89\x87.jpg");
    fail += !name_is("bad\xff\xfe.txt", "bad__.txt");
    beam_name_variant("photo.jpg", 2, out);
    fail += !name_is(out, "photo (2).jpg");
    return fail;
}

int beam_selftest(void)
{
    return beam_selftest_crypto() + qr_check() + names_check();
}
