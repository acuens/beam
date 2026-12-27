/*
 * Unit tests of the beam core (src/core). Standard vectors, tampering of the chunked
 * AEAD stream, file name edge cases, QR structure and determinism, the built-in
 * self-test, beam_wipe; and of the platform layer's inbox primitives (plat_ensure_dir,
 * plat_file_kind) on real directories in the temporary folder.
 *
 *   test_core            run every test
 *   test_core --kat      print deterministic outputs as JSON (test/e2e_test.py
 *                        compares them with the Python reference, test/beam_ref.py)
 *   test_core --qr       read lines on stdin, print "version size level mask" and the
 *                        matrix of each (decoded independently by test/qr_decode.py)
 * SPDX-License-Identifier: MIT
 */
#if !defined(_WIN32) && !defined(__APPLE__)
#define _POSIX_C_SOURCE 200809L /* symlink(2) */
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#include "../src/core/beam.h"
#include "../src/net/plat.h"

/* SHA-256 of the module matrix (rows of 0/1 bytes) for the 72-byte URL of test_qr(),
   independently decoded by test/qr_decode.py when it was pinned. */
#define QR_PIN_MASK 4
#define QR_PIN_SHA256 "9ccbbe044318dd38a3f32e384dbd6b8f4ee89e523b51fb1284411c829e9ac852"

static int checks, failures;

#define CHECK(cond, what)                                                  \
    do {                                                                   \
        checks++;                                                          \
        if (!(cond)) {                                                     \
            failures++;                                                    \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, what); \
        }                                                                  \
    } while (0)

static size_t unhex(const char *s, uint8_t *out)
{
    size_t n = 0;
    unsigned v;
    while (s[0] && s[1] && sscanf(s, "%2x", &v) == 1) {
        out[n++] = (uint8_t)v;
        s += 2;
    }
    return n;
}

static int eq_hex(const uint8_t *got, size_t n, const char *want)
{
    char h[1024];
    if (n * 2 >= sizeof h) return 0;
    beam_hex(got, n, h);
    h[2 * n] = 0;
    return !strcmp(h, want);
}

/* ---------------------------------------------------------------- standard vectors */

static void test_sha256(void)
{
    uint8_t d[32];
    char *big = malloc(1000000);
    beam_sha256_ctx s;
    int i;
    beam_sha256("", 0, d);
    CHECK(eq_hex(d, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), "SHA-256 empty");
    beam_sha256("abc", 3, d);
    CHECK(eq_hex(d, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "SHA-256 abc");
    beam_sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, d);
    CHECK(eq_hex(d, 32, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"), "SHA-256 448 bits");
    beam_sha256("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrst"
                "nopqrstu", 112, d);
    CHECK(eq_hex(d, 32, "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"), "SHA-256 896 bits");
    if (!big) {
        CHECK(0, "1 MB for the SHA-256 a x 10^6 vector");
        return;
    }
    memset(big, 'a', 1000000);
    beam_sha256(big, 1000000, d);
    CHECK(eq_hex(d, 32, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"), "SHA-256 a x 10^6");
    /* the same in pieces of awkward sizes */
    beam_sha256_init(&s);
    for (i = 0; i < 1000000;) {
        int n = 1 + (i * 7) % 131;
        if (i + n > 1000000) n = 1000000 - i;
        beam_sha256_update(&s, big + i, (size_t)n);
        i += n;
    }
    beam_sha256_final(&s, d);
    CHECK(eq_hex(d, 32, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"), "SHA-256 incremental");
    free(big);
}

static void test_hmac_hkdf(void)
{
    uint8_t key[131], data[160], d[82], prk[32], ikm[80], salt[80], info[80];
    int i;
    memset(key, 0x0b, 20);
    beam_hmac_sha256(key, 20, "Hi There", 8, d);
    CHECK(eq_hex(d, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"), "RFC 4231 case 1");
    beam_hmac_sha256((const uint8_t *)"Jefe", 4, "what do ya want for nothing?", 28, d);
    CHECK(eq_hex(d, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"), "RFC 4231 case 2");
    memset(key, 0xaa, 20);
    memset(data, 0xdd, 50);
    beam_hmac_sha256(key, 20, data, 50, d);
    CHECK(eq_hex(d, 32, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"), "RFC 4231 case 3");
    for (i = 0; i < 25; i++) key[i] = (uint8_t)(i + 1);
    memset(data, 0xcd, 50);
    beam_hmac_sha256(key, 25, data, 50, d);
    CHECK(eq_hex(d, 32, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"), "RFC 4231 case 4");
    memset(key, 0xaa, 131);
    beam_hmac_sha256(key, 131, "Test Using Larger Than Block-Size Key - Hash Key First", 54, d);
    CHECK(eq_hex(d, 32, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"), "RFC 4231 case 6");
    {
        static const char m7[] = "This is a test using a larger than block-size key and a larger than block-size data. "
                                 "The key needs to be hashed before being used by the HMAC algorithm.";
        beam_hmac_sha256(key, 131, m7, sizeof m7 - 1, d);
        CHECK(eq_hex(d, 32, "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"), "RFC 4231 case 7");
    }
    /* RFC 5869 */
    memset(ikm, 0x0b, 22);
    for (i = 0; i < 13; i++) salt[i] = (uint8_t)i;
    for (i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
    beam_hkdf_extract(salt, 13, ikm, 22, prk);
    CHECK(eq_hex(prk, 32, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"), "RFC 5869 case 1 PRK");
    beam_hkdf_expand(prk, info, 10, d, 42);
    CHECK(eq_hex(d, 42, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
          "RFC 5869 case 1 OKM");
    for (i = 0; i < 80; i++) {
        ikm[i] = (uint8_t)i;
        salt[i] = (uint8_t)(0x60 + i);
        info[i] = (uint8_t)(0xb0 + i);
    }
    beam_hkdf_extract(salt, 80, ikm, 80, prk);
    CHECK(eq_hex(prk, 32, "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"), "RFC 5869 case 2 PRK");
    beam_hkdf_expand(prk, info, 80, d, 82);
    CHECK(eq_hex(d, 82, "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09"
                        "da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"),
          "RFC 5869 case 2 OKM");
    memset(ikm, 0x0b, 22);
    beam_hkdf_extract(NULL, 0, ikm, 22, prk);
    CHECK(eq_hex(prk, 32, "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"), "RFC 5869 case 3 PRK");
    beam_hkdf_expand(prk, "", 0, d, 42);
    CHECK(eq_hex(d, 42, "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
          "RFC 5869 case 3 OKM");
    CHECK(beam_hkdf_expand(prk, "", 0, d, 255 * 32 + 1) == -1, "HKDF refuses more than 255 blocks");
}

static const char SUNSCREEN[] =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

static void test_chacha_poly(void)
{
    uint8_t key[32], nonce[12], out[64], buf[128], tag[16], aad[12];
    int i;
    for (i = 0; i < 32; i++) key[i] = (uint8_t)i;
    unhex("000000090000004a00000000", nonce);
    beam_chacha20_block(key, 1, nonce, out);
    CHECK(eq_hex(out, 64, "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b"
                          "02a2b5129cd1de164eb9cbd083e8a2503c4e"),
          "RFC 8439 2.3.2 block");
    unhex("000000000000004a00000000", nonce);
    memcpy(buf, SUNSCREEN, 114);
    beam_chacha20_xor(key, 1, nonce, buf, 114);
    CHECK(eq_hex(buf, 114, "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62"
                           "b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce9"
                           "1ab77937365af90bbf74a35be6b40b8eedf2785e42874d"),
          "RFC 8439 2.4.2 encryption");
    unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key);
    beam_poly1305(key, "Cryptographic Forum Research Group", 34, tag);
    CHECK(eq_hex(tag, 16, "a8061dc1305136c6c22b8baf0c0127a9"), "RFC 8439 2.5.2 Poly1305");
    memset(key, 0, 32);
    memset(buf, 0, 64);
    beam_poly1305(key, buf, 64, tag);
    CHECK(eq_hex(tag, 16, "00000000000000000000000000000000"), "RFC 8439 A.3 #1");
    /* 2.6.2: the one-time Poly1305 key is block 0 */
    for (i = 0; i < 32; i++) key[i] = (uint8_t)(0x80 + i);
    unhex("000000000001020304050607", nonce);
    beam_chacha20_block(key, 0, nonce, out);
    CHECK(eq_hex(out, 32, "8ad5a08b905f81cc815040274ab29471a833b637e3fd0da508dbb8e2fdd1a646"), "RFC 8439 2.6.2");
    /* 2.8.2 */
    unhex("070000004041424344454647", nonce);
    unhex("50515253c0c1c2c3c4c5c6c7", aad);
    memcpy(buf, SUNSCREEN, 114);
    beam_aead_seal(key, nonce, aad, 12, buf, 114, tag);
    CHECK(eq_hex(buf, 114, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da"
                           "92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585"
                           "808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"),
          "RFC 8439 2.8.2 ciphertext");
    CHECK(eq_hex(tag, 16, "1ae10b594f09e26a7e902ecbd0600691"), "RFC 8439 2.8.2 tag");
    CHECK(beam_aead_open(key, nonce, aad, 12, buf, 114, tag) == 0 && !memcmp(buf, SUNSCREEN, 114), "2.8.2 open");
    CHECK(beam_ct_eq("abc", "abc", 3) == 1 && beam_ct_eq("abc", "abd", 3) == 0 && beam_ct_eq("", "", 0) == 1, "ct_eq");
    {
        uint8_t z[37];
        memset(z, 0x5a, sizeof z);
        beam_memzero(z, sizeof z);
        for (i = 0; i < 37; i++)
            if (z[i]) break;
        CHECK(i == 37, "memzero");
    }
    {
        /* beam_wipe: exactly n bytes, NULL a no-op; a heap buffer wiped to its last byte
           (AddressSanitizer, in SANITIZE=1 runs, would see a byte too many) */
        uint8_t z[33];
        char *h = (char *)malloc(64);
        memset(z, 0xa5, sizeof z);
        beam_wipe(z, 32);
        for (i = 0; i < 32; i++)
            if (z[i]) break;
        CHECK(i == 32 && z[32] == 0xa5, "beam_wipe zeroes exactly n bytes");
        beam_wipe(z + 32, 0);
        CHECK(z[32] == 0xa5, "beam_wipe of 0 bytes changes nothing");
        beam_wipe(NULL, 16);
        CHECK(1, "beam_wipe(NULL, n) does nothing");
        if (h) {
            memset(h, 'k', 64);
            beam_wipe(h, 64);
            for (i = 0; i < 64; i++)
                if (h[i]) break;
            CHECK(i == 64, "beam_wipe of a heap buffer, then free");
            free(h);
        }
    }
}

/* ---------------------------------------------------------------- chunked AEAD stream */

static void test_chunks(void)
{
    beam_keys k;
    uint8_t master[32], salt[4] = {1, 2, 3, 4}, salt2[4] = {1, 2, 3, 5};
    uint8_t ct[3][300], tag[3][16], work[300], t2[16];
    const size_t len[3] = {300, 300, 17};
    int i;
    for (i = 0; i < 32; i++) master[i] = (uint8_t)(200 - i);
    beam_derive_keys(master, &k);
    CHECK(memcmp(k.auth, k.p2c, 32) && memcmp(k.p2c, k.c2p, 32) && memcmp(k.c2p, k.msg, 32), "four distinct keys");
    for (i = 0; i < 3; i++) {
        memset(ct[i], 'a' + i, len[i]);
        beam_chunk_seal(k.p2c, BEAM_DIR_P2C, salt, 7, (uint32_t)i, i == 2, ct[i], len[i], tag[i]);
    }
#define TRY(ci, dir, s, stream, idx, fin, mutate)                                         \
    (memcpy(work, ct[ci], len[ci]), memcpy(t2, tag[ci], 16), mutate,                       \
     beam_chunk_open(k.p2c, dir, s, stream, idx, fin, work, len[ci], t2))
    for (i = 0; i < 3; i++) CHECK(TRY(i, BEAM_DIR_P2C, salt, 7, (uint32_t)i, i == 2, (void)0) == 0, "each chunk opens");
    CHECK(TRY(1, BEAM_DIR_P2C, salt, 7, 1, 0, work[10] ^= 1) == -1, "1 bit of ciphertext changed");
    CHECK(TRY(1, BEAM_DIR_P2C, salt, 7, 1, 0, t2[15] ^= 0x80) == -1, "1 bit of the tag changed");
    CHECK(TRY(1, BEAM_DIR_C2P, salt, 7, 1, 0, (void)0) == -1, "AAD direction changed (reflection)");
    CHECK(TRY(1, BEAM_DIR_P2C, salt, 8, 1, 0, (void)0) == -1, "AAD stream changed");
    CHECK(TRY(1, BEAM_DIR_P2C, salt, 7, 0, 0, (void)0) == -1, "chunks swapped (1 opened as 0)");
    CHECK(TRY(0, BEAM_DIR_P2C, salt, 7, 1, 0, (void)0) == -1, "chunks swapped (0 opened as 1)");
    CHECK(TRY(1, BEAM_DIR_P2C, salt, 7, 1, 1, (void)0) == -1, "truncation: chunk 1 claimed final");
    CHECK(TRY(2, BEAM_DIR_P2C, salt, 7, 2, 0, (void)0) == -1, "final chunk claimed not final");
    CHECK(TRY(1, BEAM_DIR_P2C, salt2, 7, 1, 0, (void)0) == -1, "salt changed");
    CHECK(TRY(2, BEAM_DIR_P2C, salt, 7, 2, 1, work[16] ^= 0x40) == -1, "last byte of the last chunk changed");
    /* a failed open leaves the buffer untouched (nothing decrypted) */
    memcpy(work, ct[1], 300);
    memcpy(t2, tag[1], 16);
    t2[0] ^= 1;
    beam_chunk_open(k.p2c, BEAM_DIR_P2C, salt, 7, 1, 0, work, 300, t2);
    CHECK(!memcmp(work, ct[1], 300), "failed open does not decrypt");
    /* the same chunk under the other key is refused */
    memcpy(work, ct[0], 300);
    CHECK(beam_chunk_open(k.c2p, BEAM_DIR_P2C, salt, 7, 0, 0, work, 300, tag[0]) == -1, "other key");
#undef TRY
    CHECK(beam_chunk_count(0) == 1 && beam_chunk_count(1) == 1 && beam_chunk_count(BEAM_CHUNK) == 1 &&
              beam_chunk_count(BEAM_CHUNK + 1) == 2 && beam_chunk_count(3670016) == 4,
          "chunk count");
    CHECK(beam_chunk_len(0, 0) == 0 && beam_chunk_len(BEAM_CHUNK + 5, 1) == 5 && beam_chunk_len(BEAM_CHUNK + 5, 0) == BEAM_CHUNK,
          "chunk length");
    CHECK(beam_stream_bytes(0) == 20 && beam_stream_bytes(3670016) == 3670016 + 80, "stream length");
    {
        uint8_t n[12], a[10];
        beam_chunk_nonce(salt, 0x01020304u, 0xa0b0c0d0u, n);
        CHECK(eq_hex(n, 12, "0102030404030201d0c0b0a0"), "nonce layout");
        beam_chunk_aad(2, 0x01020304u, 5, 1, a);
        CHECK(eq_hex(a, 10, "02040302010500000001"), "AAD layout");
    }
    /* message envelopes */
    {
        uint8_t env[64];
        size_t n;
        memset(env, 0x11, 12);
        memcpy(env + 12, "hello", 5);
        n = beam_msg_seal(k.msg, BEAM_DIR_P2C, BEAM_KIND_TEXT, env, 5);
        CHECK(n == 33, "envelope length");
        memcpy(work, env, n);
        CHECK(beam_msg_open(k.msg, BEAM_DIR_P2C, BEAM_KIND_TEXT, work, n) == 5 && !memcmp(work + 12, "hello", 5), "envelope opens");
        memcpy(work, env, n);
        CHECK(beam_msg_open(k.msg, BEAM_DIR_C2P, BEAM_KIND_TEXT, work, n) == -1, "envelope reflected");
        memcpy(work, env, n);
        CHECK(beam_msg_open(k.msg, BEAM_DIR_P2C, BEAM_KIND_STATE, work, n) == -1, "envelope of another kind");
        CHECK(beam_msg_open(k.msg, BEAM_DIR_P2C, BEAM_KIND_TEXT, work, 27) == -1, "envelope too short");
    }
    beam_memzero(&k, sizeof k);
}

/* ---------------------------------------------------------------- file names */

static void name_case(const char *in, size_t len, const char *want)
{
    char out[BEAM_NAME_MAX + 1], msg[300];
    size_t n = beam_sanitize_name(in, len, out);
    snprintf(msg, sizeof msg, "sanitize -> \"%s\", want \"%s\"", out, want);
    CHECK(n == strlen(want) && !strcmp(out, want), msg);
}

static void name_safe(const char *in, size_t len, const char *what)
{
    char out[BEAM_NAME_MAX + 1];
    size_t n = beam_sanitize_name(in, len, out), i;
    int ok = n >= 1 && n <= BEAM_NAME_MAX && out[n] == 0 && beam_utf8_valid((const uint8_t *)out, n);
    for (i = 0; i < n; i++) {
        uint8_t c = (uint8_t)out[i];
        if (c < 0x20 || c == 0x7f || strchr("<>:\"/\\|?*", c)) ok = 0;
    }
    if (out[0] == '.' || out[0] == ' ' || out[n - 1] == '.' || out[n - 1] == ' ') ok = 0;
    CHECK(ok, what);
}

static void test_names(void)
{
    char longname[700], out[BEAM_NAME_MAX + 1];
    size_t i, n;
    name_case("../etc/passwd", 13, "passwd");
    name_case("..\\a\\b", 6, "b");
    name_case("/abs/path/x.txt", 15, "x.txt");
    name_case("E:\\Photos\\file.pdf", 18, "file.pdf");
    name_case("CON.txt", 7, "_CON.txt");
    name_case("con", 3, "_con");
    name_case("NUL ", 4, "_NUL");
    name_case("aux.tar.gz", 10, "_aux.tar.gz");
    name_case("COM1.log", 8, "_COM1.log");
    name_case("lpt9", 4, "_lpt9");
    name_case("COM\xc2\xb9", 5, "_COM\xc2\xb9");
    name_case("conin$", 6, "_conin$");
    name_case("CONSOLE.txt", 11, "CONSOLE.txt");
    name_case("COM10", 5, "COM10");
    name_case("", 0, "unnamed");
    name_case(".", 1, "unnamed");
    name_case("..", 2, "unnamed");
    name_case("...", 3, "unnamed");
    name_case("  ", 2, "unnamed");
    name_case("dir/", 4, "unnamed");
    name_case(".bashrc", 7, "_bashrc");
    name_case(".beam.0011.3.part", 17, "_beam.0011.3.part");
    name_case("a\x01" "b\nc\x7f" "d.txt", 11, "a_b_c_d.txt");
    name_case("a<b>c:d\"e|f?g*h", 15, "a_b_c_d_e_f_g_h");
    name_case("photo.jpg. . ", 13, "photo.jpg");
    name_case("  lead.txt", 10, "lead.txt");
    name_case("\xe7\x85\xa7\xe7\x89\x87 2026.jpg", 15, "\xe7\x85\xa7\xe7\x89\x87 2026.jpg");
    name_case("emoji \xf0\x9f\x98\x80.png", 14, "emoji \xf0\x9f\x98\x80.png");
    name_case("bad\xff\xfe.txt", 9, "bad__.txt");
    name_case("over\xc0\xaflong", 10, "over__long");             /* overlong '/' */
    name_case("sur\xed\xa0\x80.txt", 10, "sur___.txt");            /* UTF-16 surrogate */
    name_case("cut\xe7\x85", 5, "cut__");                          /* truncated sequence */
    name_case("gpj\xe2\x80\xae" "exe.jpg", 13, "gpj_exe.jpg");        /* right-to-left override */
    name_case("c1\xc2\x85x", 5, "c1_x");                           /* C1 control NEL */
    name_case("nul\0byte.txt", 12, "nul_byte.txt");
    /* 300 bytes of a CJK character: cut on a character boundary, at most 200 bytes */
    for (i = 0; i < 100; i++) memcpy(longname + 3 * i, "\xe4\xb8\xad", 3);
    n = beam_sanitize_name(longname, 300, out);
    CHECK(n <= BEAM_NAME_MAX && n % 3 == 0 && n >= 195 && beam_utf8_valid((const uint8_t *)out, n), "long UTF-8 name");
    memcpy(longname + 300, ".mp4", 4);
    n = beam_sanitize_name(longname, 304, out);
    CHECK(n <= BEAM_NAME_MAX && !strcmp(out + n - 4, ".mp4") && beam_utf8_valid((const uint8_t *)out, n),
          "long name keeps its extension");
    memset(longname, 'x', 400);
    longname[199] = ' '; /* the cut at 200 bytes would end in a space */
    n = beam_sanitize_name(longname, 400, out);
    CHECK(n <= BEAM_NAME_MAX && out[n - 1] != '.' && out[n - 1] != ' ', "cut name ends cleanly");
    name_safe("\x01\x02\x03", 3, "only controls");
    name_safe("////", 4, "only slashes");
    name_safe(". .", 3, "dots and spaces");
    name_safe("\xff\xff\xff\xff", 4, "only invalid bytes");
    for (i = 0; i < 256; i++) {
        char one[3] = {'f', (char)i, 0};
        name_safe(one, 2, "every byte value");
    }
    /* automatic renaming, never overwriting: "stem (n).ext" */
    beam_name_variant("photo.jpg", 1, out);
    CHECK(!strcmp(out, "photo (1).jpg"), "variant 1");
    beam_name_variant("photo.jpg", 12, out);
    CHECK(!strcmp(out, "photo (12).jpg"), "variant 12");
    beam_name_variant("README", 3, out);
    CHECK(!strcmp(out, "README (3)"), "variant without extension");
    beam_name_variant("archive.tar.gz", 2, out);
    CHECK(!strcmp(out, "archive.tar (2).gz"), "variant of a double extension");
    for (i = 0; i < 100; i++) memcpy(longname + 3 * i, "\xe4\xb8\xad", 3);
    memcpy(longname + 300, ".mp4", 5);
    beam_sanitize_name(longname, 304, out);
    {
        char v[BEAM_NAME_MAX + 1];
        n = beam_name_variant(out, 9999, v);
        CHECK(n <= BEAM_NAME_MAX && beam_utf8_valid((const uint8_t *)v, n) && strstr(v, " (9999).mp4"), "long variant");
    }
}

/* ---------------------------------------------------------------- QR */

static void qr_hash(const beam_qr *q, uint8_t out[32])
{
    beam_sha256_ctx s;
    int y;
    beam_sha256_init(&s);
    for (y = 0; y < q->size; y++) beam_sha256_update(&s, q->m[y], (size_t)q->size);
    beam_sha256_final(&s, out);
}

static void test_qr(void)
{
    static const char *urls[] = {"http://192.168.1.23:52817/#k=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                                 "http://10.0.0.2:8080/#k=x", "a", "http://127.0.0.1:65535/#k=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&host=AAAAAAAAAAAAAAAAAAAAAA"};
    beam_qr a, b;
    uint8_t h1[32], h2[32];
    char svg[131072], txt[65536];
    size_t i;
    for (i = 0; i < sizeof urls / sizeof urls[0]; i++) {
        int x, y, rects = 0;
        const char *p;
        CHECK(beam_qr_encode((const uint8_t *)urls[i], strlen(urls[i]), &a) == 0, "encode");
        CHECK(beam_qr_encode((const uint8_t *)urls[i], strlen(urls[i]), &b) == 0, "encode again");
        qr_hash(&a, h1);
        qr_hash(&b, h2);
        CHECK(!memcmp(h1, h2, 32) && a.mask == b.mask && a.version == b.version, "deterministic");
        CHECK(a.size == 17 + 4 * a.version && a.ecl == 'M', "size and level");
        /* finder patterns with their light separators */
        for (y = 0; y < 8; y++)
            for (x = 0; x < 8; x++) {
                int w = (x < 7 && y < 7) && (x == 0 || x == 6 || y == 0 || y == 6 || (x >= 2 && x <= 4 && y >= 2 && y <= 4));
                CHECK(a.m[y][x] == w && a.m[y][a.size - 1 - x] == w && a.m[a.size - 1 - y][x] == w, "finder");
            }
        for (x = 8; x < a.size - 8; x++) CHECK(a.m[6][x] == !(x & 1) && a.m[x][6] == !(x & 1), "timing");
        CHECK(a.m[a.size - 8][8] == 1, "dark module");
        /* SVG: one rect per run, every dark module covered once */
        CHECK(beam_qr_svg(&a, 4, svg, sizeof svg) > 0, "svg");
        for (p = strstr(svg, "<rect x="); p; p = strstr(p + 1, "<rect x=")) rects++;
        CHECK(rects > 0 && strstr(svg, "viewBox=\"0 0 ") && strstr(svg, "fill=\"#fff\""), "svg shape");
        CHECK(beam_qr_text(&a, 2, BEAM_QR_HALF, txt, sizeof txt) > 0, "half-block text");
        {   /* the rows are an odd number: the last line holds the last quiet-zone row alone, all
               light, which a colour terminal gets as white upper halves (print_qr in src/cli.c) */
            const char *last = txt + strlen(txt) - 1, *s;
            int lines = 0;
            for (s = txt; *s; s++) lines += *s == '\n';
            while (last > txt && last[-1] != '\n') last--;
            CHECK((a.size + 4) % 2 == 1 && lines == (a.size + 5) / 2 && strspn(last, " ") == (size_t)(a.size + 4) &&
                      last[a.size + 4] == '\n' && !last[a.size + 5],
                  "half-block text: last line light only");
        }
        CHECK(beam_qr_text(&a, 2, BEAM_QR_ASCII, txt, sizeof txt) > 0 && strlen(txt) == (size_t)(a.size + 4) * (2 * (a.size + 4) + 1),
              "ASCII text");
        CHECK(beam_qr_svg(&a, 4, svg, 100) == 0 && beam_qr_text(&a, 2, BEAM_QR_HALF, txt, 100) == 0, "small buffers refused");
    }
    /* pinned: a change of output for the same input is a change of the encoder */
    beam_qr_encode((const uint8_t *)urls[0], strlen(urls[0]), &a);
    qr_hash(&a, h1);
    CHECK(a.version == 5 && a.mask == QR_PIN_MASK && eq_hex(h1, 32, QR_PIN_SHA256), "pinned matrix of a 72-byte URL");
    {
        static uint8_t big[300];
        CHECK(beam_qr_encode(big, 272, &a) == -1, "272 bytes do not fit version 10-L");
        CHECK(beam_qr_encode(big, 271, &a) == 0 && a.version == 10 && a.ecl == 'L', "271 bytes: version 10-L");
        CHECK(beam_qr_encode(big, 213, &a) == 0 && a.version == 10 && a.ecl == 'M', "213 bytes: version 10-M");
        CHECK(beam_qr_encode(big, 214, &a) == 0 && a.ecl == 'L', "214 bytes: level L");
    }
}

/* ---------------------------------------------------------------- --kat and --qr */

static void pattern(uint8_t *p, size_t n, unsigned seed)
{
    size_t i;
    for (i = 0; i < n; i++) p[i] = (uint8_t)((i * 31 + seed * 17 + 7) & 255);
}

static void jhex(const char *key, const uint8_t *p, size_t n, int comma)
{
    char *h = malloc(2 * n + 1);
    beam_hex(p, n, h);
    h[2 * n] = 0;
    printf("%s\"%s\":\"%s\"", comma ? "," : "", key, h);
    free(h);
}

static int kat(void)
{
    uint8_t master[32], buf[1100], tag[16], d[32];
    beam_keys k;
    size_t i, n;
    static const size_t lens[] = {0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 1000};
    unsigned j;
    for (i = 0; i < 32; i++) master[i] = (uint8_t)(i * 7 + 3);
    beam_derive_keys(master, &k);
    printf("{");
    jhex("master", master, 32, 0);
    printf(",\"keys\":{");
    jhex("auth", k.auth, 32, 0);
    jhex("p2c", k.p2c, 32, 1);
    jhex("c2p", k.c2p, 32, 1);
    jhex("msg", k.msg, 32, 1);
    printf("},\"auth\":[");
    {
        static const char *const req[][3] = {{"GET", "/api/state?v=0&m=0", "1000000-0123456789abcdef"},
                                             {"POST", "/api/up", "1234567890123-fedcba9876543210"},
                                             {"POST", "/api/host/stop", "1-0000000000000000"}};
        for (i = 0; i < 3; i++) {
            beam_auth_tag(k.auth, req[i][0], strlen(req[i][0]), req[i][1], strlen(req[i][1]), req[i][2],
                          strlen(req[i][2]), d);
            printf("%s{\"method\":\"%s\",\"target\":\"%s\",\"nonce\":\"%s\"", i ? "," : "", req[i][0], req[i][1], req[i][2]);
            jhex("tag", d, 32, 1);
            printf("}");
        }
    }
    printf("],\"chunks\":[");
    for (i = 0; i < sizeof lens / sizeof lens[0]; i++) {
        static const uint8_t salt[4] = {0xde, 0xad, 0xbe, 0xef};
        uint32_t dir = i % 2 ? BEAM_DIR_C2P : BEAM_DIR_P2C, stream = (uint32_t)(i * 1000 + 1), idx = (uint32_t)(i * 3);
        pattern(buf, lens[i], (unsigned)i);
        beam_chunk_seal(dir == BEAM_DIR_P2C ? k.p2c : k.c2p, dir, salt, stream, idx, (uint32_t)(i % 3 == 0), buf,
                        lens[i], tag);
        printf("%s{\"dir\":%u,\"stream\":%u,\"index\":%u,\"final\":%u,\"len\":%u,\"seed\":%u", i ? "," : "",
               (unsigned)dir, (unsigned)stream, (unsigned)idx, (unsigned)(i % 3 == 0), (unsigned)lens[i], (unsigned)i);
        jhex("ct", buf, lens[i], 1);
        jhex("tag", tag, 16, 1);
        printf("}");
    }
    printf("],\"msgs\":[");
    for (j = 0; j < 4; j++) {
        uint8_t env[200];
        size_t len = j * 37;
        for (i = 0; i < 12; i++) env[i] = (uint8_t)(0xa0 + i + j);
        pattern(env + 12, len, j + 50);
        n = beam_msg_seal(k.msg, 1 + j % 2, 1 + j, env, len);
        printf("%s{\"dir\":%u,\"kind\":%u,\"len\":%u,\"seed\":%u", j ? "," : "", 1 + j % 2, 1 + j, (unsigned)len, j + 50);
        jhex("env", env, n, 1);
        printf("}");
    }
    printf("],\"poly\":[");
    /* Poly1305 carry edge cases: keys and messages of all-ones and near-2^130 values */
    for (j = 0; j < 12; j++) {
        uint8_t key[32];
        size_t len = (size_t)(j * 7) % 49;
        memset(key, j & 1 ? 0xff : 0x00, 32);
        if (j & 2) memset(key + 16, 0xff, 16);
        if (j & 4) key[0] = 0xfb;
        memset(buf, j & 8 ? 0xff : 0xfe, len);
        beam_poly1305(key, buf, len, tag);
        printf("%s{", j ? "," : "");
        jhex("key", key, 32, 0);
        jhex("msg", buf, len, 1);
        jhex("tag", tag, 16, 1);
        printf("}");
    }
    printf("],\"hkdf\":[");
    for (j = 0; j < 4; j++) {
        uint8_t okm[100];
        size_t len = 1 + j * 31;
        beam_hkdf_expand(master, "beam-test", 9 - j, okm, len);
        printf("%s{\"info\":\"%.*s\"", j ? "," : "", (int)(9 - j), "beam-test");
        jhex("okm", okm, len, 1);
        printf("}");
    }
    printf("],\"b64\":[");
    for (j = 0; j < 12; j++) {
        char o[32];
        pattern(buf, j, j);
        n = beam_b64url_encode(buf, j, o);
        o[n] = 0;
        printf("%s{", j ? "," : "");
        jhex("in", buf, j, 0);
        printf(",\"out\":\"%s\"}", o);
    }
    printf("]}\n");
    beam_memzero(&k, sizeof k);
    return 0;
}

static int qr_dump(void)
{
    static char line[4096];
    beam_qr q;
    int x, y;
    while (fgets(line, sizeof line, stdin)) {
        size_t n = strlen(line);
        while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
        if (beam_qr_encode((const uint8_t *)line, n, &q)) {
            printf("ERR\n");
            continue;
        }
        printf("%d %d %c %d\n", q.version, q.size, q.ecl, q.mask);
        for (y = 0; y < q.size; y++) {
            for (x = 0; x < q.size; x++) putchar('0' + q.m[y][x]);
            putchar('\n');
        }
    }
    return 0;
}

/* ---------------------------------------------------------------- inbox primitives (plat) */

static int put_file(const char *path, const char *text)
{
    bfile f = plat_create_excl(path);
    int rc;
    if (f == BFILE_BAD) return -1;
    rc = plat_write_all(f, text, strlen(text));
    plat_close(f);
    return rc;
}

static int same_text(const char *path, const char *text)
{
    char got[64];
    uint64_t size = 0;
    long n;
    bfile f = plat_open_read(path, &size);
    if (f == BFILE_BAD) return 0;
    n = plat_read(f, got, sizeof got);
    plat_close(f);
    return size == strlen(text) && n == (long)size && !memcmp(got, text, size);
}

static void test_plat_files(void)
{
    char base[1024], root[1100], a[1150], deep[1200], slash[1210], file[1150], below[1200], none[1150], none2[1200];
    char hex[17], kept[] = "the user's own file";
    uint8_t rnd[8];
    uint64_t size = 0;
    if (plat_temp_dir(base, sizeof base) || plat_random(rnd, sizeof rnd)) {
        CHECK(0, "temporary folder and randomness for the plat tests");
        return;
    }
    beam_hex(rnd, 8, hex);
    hex[16] = 0;
    snprintf(root, sizeof root, "%s%cbeam-test-%s", base, PLAT_SEP, hex);
    snprintf(a, sizeof a, "%s%ca", root, PLAT_SEP);
    snprintf(deep, sizeof deep, "%s%cb%cc", a, PLAT_SEP, PLAT_SEP);
    snprintf(slash, sizeof slash, "%s%c", deep, PLAT_SEP);
    snprintf(file, sizeof file, "%s%cbeam", root, PLAT_SEP);
    snprintf(below, sizeof below, "%s%cinside", file, PLAT_SEP);
    snprintf(none, sizeof none, "%s%cnothing", root, PLAT_SEP);
    snprintf(none2, sizeof none2, "%s%cnothing%cdeeper", root, PLAT_SEP, PLAT_SEP);

    /* plat_ensure_dir: every missing level at once; again and again; a trailing separator */
    CHECK(!plat_is_dir(root), "the test folder does not exist yet");
    CHECK(plat_ensure_dir(deep) == 0 && plat_is_dir(deep), "plat_ensure_dir creates 4 missing levels");
    CHECK(plat_ensure_dir(deep) == 0 && plat_ensure_dir(root) == 0, "plat_ensure_dir on existing folders: 0, nothing to do");
    CHECK(plat_ensure_dir(slash) == 0, "plat_ensure_dir with a trailing separator");
    CHECK(plat_ensure_dir("") == -1, "plat_ensure_dir of an empty path: -1");
    /* the inbox deleted and a regular file of its name made instead: refused, the file kept */
    CHECK(put_file(file, kept) == 0, "a regular file where a folder is wanted");
    CHECK(plat_ensure_dir(file) == -1, "plat_ensure_dir over a regular file of the same name: -1");
    CHECK(plat_ensure_dir(below) == -1, "plat_ensure_dir of a level below a regular file: -1");
    CHECK(same_text(file, kept), "the regular file is untouched, byte for byte");

    /* plat_file_kind: what reap and the delete call see; links never followed */
    CHECK(plat_file_kind(file, &size) == PLAT_FILE_REG && size == strlen(kept), "plat_file_kind: a regular file and its size");
    CHECK(plat_file_kind(deep, &size) == PLAT_FILE_OTHER, "plat_file_kind: a folder is not a regular file");
    CHECK(plat_file_kind(none, &size) == PLAT_FILE_GONE, "plat_file_kind: nothing there");
    CHECK(plat_file_kind(none2, &size) == PLAT_FILE_GONE, "plat_file_kind: its folder is gone too");
#ifdef _WIN32
    {
        /* the root of a \\?\C:\ path is skipped, never "created" */
        char lp[1320], lp1[1300];
        snprintf(lp1, sizeof lp1, "\\\\?\\%s%cw", root, PLAT_SEP);
        snprintf(lp, sizeof lp, "%s%cx", lp1, PLAT_SEP);
        CHECK(plat_ensure_dir(lp) == 0 && plat_is_dir(lp), "plat_ensure_dir of a \\\\?\\C:\\ path");
        plat_rmdir(lp);
        plat_rmdir(lp1);
    }
#else
    {
        char link[1150], dangling[1150], target[1150];
        snprintf(link, sizeof link, "%s%clink", root, PLAT_SEP);
        snprintf(dangling, sizeof dangling, "%s%cdangling", root, PLAT_SEP);
        snprintf(target, sizeof target, "%s%cnot-made", root, PLAT_SEP);
        if (symlink(file, link) == 0) {
            CHECK(plat_file_kind(link, &size) == PLAT_FILE_OTHER, "plat_file_kind: a symbolic link to a file is not followed");
            CHECK(plat_file_size(link, &size) == 0, "(plat_file_size follows it: the link works)");
            plat_remove(link);
            CHECK(same_text(file, kept), "removing the link leaves its target");
        } else CHECK(0, "symlink() for the plat tests");
        /* a dangling link where the inbox was: never created through */
        if (symlink(target, dangling) == 0) {
            CHECK(plat_ensure_dir(dangling) == -1 && !plat_is_dir(target) && plat_file_kind(target, &size) == PLAT_FILE_GONE,
                  "plat_ensure_dir over a dangling symbolic link: -1, its target not created");
            plat_remove(dangling);
        } else CHECK(0, "symlink() for the plat tests");
    }
#endif
    plat_remove(file);
    plat_rmdir(deep);
    snprintf(slash, sizeof slash, "%s%cb", a, PLAT_SEP);
    plat_rmdir(slash);
    plat_rmdir(a);
    plat_rmdir(root);
    CHECK(!plat_is_dir(root), "the test folder is removed");
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--kat")) return kat();
    if (argc > 1 && !strcmp(argv[1], "--qr")) return qr_dump();
    test_sha256();
    test_hmac_hkdf();
    test_chacha_poly();
    test_chunks();
    test_names();
    test_qr();
    test_plat_files();
    CHECK(beam_selftest() == 0, "beam_selftest()");
    if (failures) {
        fprintf(stderr, "test_core: %d of %d checks FAILED\n", failures, checks);
        return 1;
    }
    printf("test_core: %d checks PASS (FIPS 180-4, RFC 4231, RFC 5869, RFC 8439 vectors; chunk tampering; file names; QR; "
           "beam_wipe; plat_ensure_dir and plat_file_kind)\n",
           checks);
    return 0;
}
