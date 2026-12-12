/*
 * QR code encoder (ISO/IEC 18004): byte mode, versions 1 to 10, error correction
 * level M (L when M does not fit), Reed-Solomon over GF(256), all eight masks with
 * the standard penalty rules. Fixed-size arrays only, no libc.
 * SPDX-License-Identifier: MIT
 */
#include "beam.h"

#define QMAX BEAM_QR_MAX_SIZE

/* Indexed [level][version], level 0 = L, 1 = M. */
static const uint8_t ECC_PER_BLOCK[2][11] = {
    {0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18},
    {0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26}};
static const uint8_t NUM_BLOCKS[2][11] = {
    {0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4},
    {0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5}};

/* Modules left for data and error correction once the function patterns are drawn. */
static int raw_modules(int ver)
{
    int n = (16 * ver + 128) * ver + 64;
    if (ver >= 2) {
        int na = ver / 7 + 2;
        n -= (25 * na - 10) * na - 55;
        if (ver >= 7) n -= 36;
    }
    return n;
}

static int data_codewords(int ver, int lvl)
{
    return raw_modules(ver) / 8 - ECC_PER_BLOCK[lvl][ver] * NUM_BLOCKS[lvl][ver];
}

/* GF(2^8) with the polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d). */
static uint8_t gf_mul(uint8_t a, uint8_t b)
{
    uint32_t r = 0;
    int i;
    for (i = 7; i >= 0; i--) {
        r = (r << 1) ^ ((r >> 7) * 0x11d);
        r ^= ((b >> i) & 1u) * a;
    }
    return (uint8_t)r;
}

/* Generator polynomial of the given degree (roots alpha^0 .. alpha^(d-1)), monic
   coefficient dropped, highest first. */
static void rs_generator(int d, uint8_t *g)
{
    uint8_t root = 1;
    int i, j;
    beam_memset(g, 0, (size_t)d);
    g[d - 1] = 1;
    for (i = 0; i < d; i++) {
        for (j = 0; j < d; j++) {
            g[j] = gf_mul(g[j], root);
            if (j + 1 < d) g[j] ^= g[j + 1];
        }
        root = gf_mul(root, 2);
    }
}

static void rs_remainder(const uint8_t *data, int n, const uint8_t *g, int d, uint8_t *rem)
{
    int i, j;
    beam_memset(rem, 0, (size_t)d);
    for (i = 0; i < n; i++) {
        uint8_t f = data[i] ^ rem[0];
        for (j = 0; j + 1 < d; j++) rem[j] = rem[j + 1];
        rem[d - 1] = 0;
        for (j = 0; j < d; j++) rem[j] ^= gf_mul(g[j], f);
    }
}

typedef struct {
    int size;
    uint8_t m[QMAX][QMAX];
    uint8_t fn[QMAX][QMAX]; /* 1 = function module (not data) */
} grid;

static void set_fn(grid *g, int x, int y, int dark)
{
    g->m[y][x] = (uint8_t)(dark ? 1 : 0);
    g->fn[y][x] = 1;
}

static void finder(grid *g, int cx, int cy)
{
    int dx, dy;
    for (dy = -4; dy <= 4; dy++)
        for (dx = -4; dx <= 4; dx++) {
            int x = cx + dx, y = cy + dy, d = dx < 0 ? -dx : dx, e = dy < 0 ? -dy : dy;
            int dist = d > e ? d : e;
            if (x >= 0 && x < g->size && y >= 0 && y < g->size) set_fn(g, x, y, dist != 2 && dist != 4);
        }
}

static void alignment(grid *g, int cx, int cy)
{
    int dx, dy;
    for (dy = -2; dy <= 2; dy++)
        for (dx = -2; dx <= 2; dx++) {
            int d = dx < 0 ? -dx : dx, e = dy < 0 ? -dy : dy;
            set_fn(g, cx + dx, cy + dy, (d > e ? d : e) != 1);
        }
}

static int align_positions(int ver, int *pos)
{
    int n, step, i, p;
    if (ver == 1) return 0;
    n = ver / 7 + 2;
    step = (ver * 4 + n * 2 + 1) / (n * 2 - 2) * 2;
    pos[0] = 6;
    for (i = n - 1, p = ver * 4 + 10; i >= 1; i--, p -= step) pos[i] = p;
    return n;
}

static void format_bits(grid *g, int lvl, int mask)
{
    /* level bits: L = 01, M = 00 */
    int data = ((lvl == 0 ? 1 : 0) << 3) | mask, rem = data, bits, i, s = g->size;
    for (i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    bits = ((data << 10) | rem) ^ 0x5412;
    for (i = 0; i <= 5; i++) set_fn(g, 8, i, (bits >> i) & 1);
    set_fn(g, 8, 7, (bits >> 6) & 1);
    set_fn(g, 8, 8, (bits >> 7) & 1);
    set_fn(g, 7, 8, (bits >> 8) & 1);
    for (i = 9; i < 15; i++) set_fn(g, 14 - i, 8, (bits >> i) & 1);
    for (i = 0; i < 8; i++) set_fn(g, s - 1 - i, 8, (bits >> i) & 1);
    for (i = 8; i < 15; i++) set_fn(g, 8, s - 15 + i, (bits >> i) & 1);
    set_fn(g, 8, s - 8, 1); /* the dark module */
}

static void function_patterns(grid *g, int ver)
{
    int pos[7], n, i, j, s = g->size;
    beam_memset(g->m, 0, sizeof g->m);
    beam_memset(g->fn, 0, sizeof g->fn);
    for (i = 0; i < s; i++) {
        set_fn(g, 6, i, i % 2 == 0);
        set_fn(g, i, 6, i % 2 == 0);
    }
    finder(g, 3, 3);
    finder(g, s - 4, 3);
    finder(g, 3, s - 4);
    n = align_positions(ver, pos);
    for (i = 0; i < n; i++)
        for (j = 0; j < n; j++)
            if (!((i == 0 && j == 0) || (i == 0 && j == n - 1) || (i == n - 1 && j == 0)))
                alignment(g, pos[i], pos[j]);
    format_bits(g, 0, 0); /* reserves the areas; drawn again once the mask is known */
    if (ver >= 7) {
        int rem = ver, bits;
        for (i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
        bits = (ver << 12) | rem;
        for (i = 0; i < 18; i++) {
            int a = s - 11 + i % 3, b = i / 3, bit = (bits >> i) & 1;
            set_fn(g, a, b, bit);
            set_fn(g, b, a, bit);
        }
    }
}

static void place_data(grid *g, const uint8_t *cw, int n)
{
    int right, vert, j, i = 0, s = g->size;
    for (right = s - 1; right >= 1; right -= 2) {
        if (right == 6) right = 5;
        for (vert = 0; vert < s; vert++)
            for (j = 0; j < 2; j++) {
                int x = right - j, up = ((right + 1) & 2) == 0, y = up ? s - 1 - vert : vert;
                if (!g->fn[y][x] && i < n * 8) {
                    g->m[y][x] = (uint8_t)((cw[i >> 3] >> (7 - (i & 7))) & 1);
                    i++;
                }
            }
    }
}

static int mask_bit(int mask, int x, int y)
{
    switch (mask) {
    case 0: return (x + y) % 2 == 0;
    case 1: return y % 2 == 0;
    case 2: return x % 3 == 0;
    case 3: return (x + y) % 3 == 0;
    case 4: return (x / 3 + y / 2) % 2 == 0;
    case 5: return x * y % 2 + x * y % 3 == 0;
    case 6: return (x * y % 2 + x * y % 3) % 2 == 0;
    default: return ((x + y) % 2 + x * y % 3) % 2 == 0;
    }
}

static void apply_mask(grid *g, int mask)
{
    int x, y;
    for (y = 0; y < g->size; y++)
        for (x = 0; x < g->size; x++)
            if (!g->fn[y][x] && mask_bit(mask, x, y)) g->m[y][x] ^= 1;
}

/* Module along a row (horizontal) or column; outside the symbol counts as light. */
static int at(const grid *g, int horiz, int line, int i)
{
    if (i < 0 || i >= g->size) return 0;
    return horiz ? g->m[line][i] : g->m[i][line];
}

static long penalty(const grid *g)
{
    static const uint8_t pat[11] = {1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0};
    long p = 0;
    int s = g->size, h, line, i, k, dark = 0, x, y;
    for (h = 0; h < 2; h++)
        for (line = 0; line < s; line++) {
            int run = 1;
            for (i = 1; i <= s; i++) {
                if (i < s && at(g, h, line, i) == at(g, h, line, i - 1)) {
                    run++;
                    continue;
                }
                if (run >= 5) p += 3 + (run - 5);
                run = 1;
            }
            /* 1:1:3:1:1 finder-like patterns with four light modules on one side */
            for (i = -10; i < s; i++) {
                int fwd = 1, back = 1;
                for (k = 0; k < 11; k++) {
                    int v = at(g, h, line, i + k);
                    if (v != pat[k]) fwd = 0;
                    if (v != pat[10 - k]) back = 0;
                }
                p += 40 * (fwd + back);
            }
        }
    for (y = 0; y + 1 < s; y++)
        for (x = 0; x + 1 < s; x++) {
            int c = g->m[y][x];
            if (c == g->m[y][x + 1] && c == g->m[y + 1][x] && c == g->m[y + 1][x + 1]) p += 3;
        }
    for (y = 0; y < s; y++)
        for (x = 0; x < s; x++) dark += g->m[y][x];
    {
        long total = (long)s * s, dev = (long)dark * 20 - total * 10;
        if (dev < 0) dev = -dev;
        p += 10 * (dev / total);
    }
    return p;
}

int beam_qr_encode(const uint8_t *data, size_t len, beam_qr *qr)
{
    grid g, best; /* about 13 KB of stack: the native CLI only (gc'ed from the WASM module) */
    uint8_t cw[400], out[400], gen[32], ecc[32];
    int ver = 0, lvl = -1, l, v, cap, bits = 0, total, nb, ec, nshort, shortlen, i, j, o, mask, best_mask = 0;
    long best_p = -1;
    /* the smallest version at level M, otherwise at level L */
    for (l = 1; l >= 0 && lvl < 0; l--)
        for (v = 1; v <= BEAM_QR_MAX_VERSION; v++) {
            int count_bits = v < 10 ? 8 : 16;
            if ((size_t)(data_codewords(v, l) * 8 - 4 - count_bits) / 8 >= len) {
                ver = v;
                lvl = l;
                break;
            }
        }
    if (lvl < 0) return -1;
    cap = data_codewords(ver, lvl);
    beam_memset(cw, 0, sizeof cw);
#define PUT(val, n)                                                                   \
    do {                                                                              \
        int b_;                                                                       \
        for (b_ = (n)-1; b_ >= 0; b_--, bits++)                                       \
            cw[bits >> 3] |= (uint8_t)((((unsigned)(val) >> b_) & 1u) << (7 - (bits & 7))); \
    } while (0)
    PUT(4, 4); /* byte mode 0100 */
    PUT(len, ver < 10 ? 8 : 16);
    for (i = 0; i < (int)len; i++) PUT(data[i], 8);
    for (i = 0; i < 4 && bits < cap * 8; i++) bits++; /* terminator */
    bits = (bits + 7) & ~7;
    for (i = 0; bits < cap * 8; i ^= 1) PUT(i ? 0x11 : 0xec, 8);
#undef PUT
    /* split into blocks, error correction, interleave */
    total = raw_modules(ver) / 8;
    nb = NUM_BLOCKS[lvl][ver];
    ec = ECC_PER_BLOCK[lvl][ver];
    nshort = nb - total % nb;
    shortlen = total / nb;
    rs_generator(ec, gen);
    o = 0;
    for (i = 0; i <= shortlen - ec; i++) {
        int off = 0;
        for (j = 0; j < nb; j++) {
            int dl = shortlen - ec + (j < nshort ? 0 : 1);
            if (i < dl) out[o++] = cw[off + i];
            off += dl;
        }
    }
    {
        int off = 0;
        for (j = 0; j < nb; j++) {
            int dl = shortlen - ec + (j < nshort ? 0 : 1);
            rs_remainder(cw + off, dl, gen, ec, ecc);
            for (i = 0; i < ec; i++) out[o + i * nb + j] = ecc[i];
            off += dl;
        }
    }
    o += ec * nb;
    /* draw, then try each mask */
    g.size = 17 + 4 * ver;
    for (mask = 0; mask < 8; mask++) {
        long p;
        function_patterns(&g, ver);
        place_data(&g, out, o);
        apply_mask(&g, mask);
        format_bits(&g, lvl, mask);
        p = penalty(&g);
        if (best_p < 0 || p < best_p) {
            best_p = p;
            best_mask = mask;
            beam_memcpy(&best, &g, sizeof g);
        }
    }
    qr->version = ver;
    qr->size = g.size;
    qr->ecl = lvl ? 'M' : 'L';
    qr->mask = best_mask;
    beam_memset(qr->m, 0, sizeof qr->m);
    for (i = 0; i < g.size; i++)
        for (j = 0; j < g.size; j++) qr->m[i][j] = best.m[i][j];
    beam_memzero(&g, sizeof g);
    beam_memzero(&best, sizeof best);
    beam_memzero(cw, sizeof cw);
    beam_memzero(out, sizeof out);
    return 0;
}

static int dark(const beam_qr *qr, int x, int y)
{
    if (x < 0 || y < 0 || x >= qr->size || y >= qr->size) return 0;
    return qr->m[y][x];
}

static size_t put(char *out, size_t o, size_t cap, const char *s, size_t n)
{
    if (o == (size_t)-1 || o + n >= cap) return (size_t)-1;
    beam_memcpy(out + o, s, n);
    return o + n;
}

size_t beam_qr_text(const beam_qr *qr, int quiet, int style, char *out, size_t cap)
{
    /* half blocks: upper, lower, full (UTF-8) */
    static const char up[] = "\xe2\x96\x80", lo[] = "\xe2\x96\x84", full[] = "\xe2\x96\x88";
    size_t o = 0;
    int x, y, lo_y = -quiet, hi_y = qr->size + quiet;
    for (y = lo_y; y < hi_y; y += style == BEAM_QR_ASCII ? 1 : 2) {
        for (x = -quiet; x < qr->size + quiet; x++) {
            if (style == BEAM_QR_ASCII) {
                o = put(out, o, cap, dark(qr, x, y) ? "##" : "  ", 2);
            } else {
                int a = dark(qr, x, y), b = y + 1 < hi_y && dark(qr, x, y + 1);
                if (a && b) o = put(out, o, cap, full, 3);
                else if (a) o = put(out, o, cap, up, 3);
                else if (b) o = put(out, o, cap, lo, 3);
                else o = put(out, o, cap, " ", 1);
            }
        }
        o = put(out, o, cap, "\n", 1);
    }
    if (o == (size_t)-1) return 0;
    out[o] = 0;
    return o;
}

static size_t put_uint(char *out, size_t o, size_t cap, unsigned v)
{
    char d[12];
    int n = 0;
    do {
        d[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n && o != (size_t)-1) o = put(out, o, cap, &d[--n], 1);
    return o;
}

size_t beam_qr_svg(const beam_qr *qr, int quiet, char *out, size_t cap)
{
    size_t o = 0;
    unsigned w = (unsigned)(qr->size + 2 * quiet);
    int x, y;
#define PUTS(s) (o = put(out, o, cap, s, sizeof(s) - 1))
    PUTS("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 ");
    o = put_uint(out, o, cap, w);
    PUTS(" ");
    o = put_uint(out, o, cap, w);
    PUTS("\" shape-rendering=\"crispEdges\"><rect width=\"");
    o = put_uint(out, o, cap, w);
    PUTS("\" height=\"");
    o = put_uint(out, o, cap, w);
    PUTS("\" fill=\"#fff\"/><g fill=\"#000\">");
    for (y = 0; y < qr->size; y++)
        for (x = 0; x < qr->size;) {
            int run = 0;
            while (x + run < qr->size && qr->m[y][x + run]) run++;
            if (!run) {
                x++;
                continue;
            }
            PUTS("<rect x=\"");
            o = put_uint(out, o, cap, (unsigned)(x + quiet));
            PUTS("\" y=\"");
            o = put_uint(out, o, cap, (unsigned)(y + quiet));
            PUTS("\" width=\"");
            o = put_uint(out, o, cap, (unsigned)run);
            PUTS("\" height=\"1\"/>");
            x += run;
        }
    PUTS("</g></svg>\n");
#undef PUTS
    if (o == (size_t)-1) return 0;
    out[o] = 0;
    return o;
}
