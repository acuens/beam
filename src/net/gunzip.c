/*
 * gunzip: RFC 1952 member header and trailer, RFC 1951 inflate (stored, fixed and
 * dynamic Huffman blocks), canonical Huffman codes decoded one bit at a time. Small
 * rather than fast: it only serves the embedded web page to clients that do not
 * accept gzip. Every read and write is bounds-checked.
 * SPDX-License-Identifier: MIT
 */
#include "gunzip.h"

#include <string.h>

#define MAXBITS 15
#define MAXLCODES 286
#define MAXDCODES 30
#define FIXLCODES 288

typedef struct {
    const uint8_t *in;
    size_t in_len, in_pos;
    uint8_t *out;
    size_t out_len, out_pos;
    uint32_t bitbuf;
    int bitcnt;
} inflate_state;

typedef struct {
    uint16_t count[MAXBITS + 1]; /* codes of each length */
    uint16_t symbol[FIXLCODES];  /* symbols by code */
} huffman;

/* need (0..16) bits, least significant first; -1 past the end of the input */
static int32_t bits(inflate_state *s, int need)
{
    uint32_t v = s->bitbuf;
    while (s->bitcnt < need) {
        if (s->in_pos >= s->in_len) return -1;
        v |= (uint32_t)s->in[s->in_pos++] << s->bitcnt;
        s->bitcnt += 8;
    }
    s->bitbuf = need < 32 ? v >> need : 0;
    s->bitcnt -= need;
    return (int32_t)(v & ((1u << need) - 1u));
}

/* Builds the decoding tables from code lengths: < 0 over-subscribed, 0 complete,
   > 0 incomplete (the number of missing codes, weighted). */
static int build(huffman *h, const uint8_t *length, int n)
{
    uint16_t offs[MAXBITS + 1];
    int i, len, left;
    memset(h->count, 0, sizeof h->count);
    for (i = 0; i < n; i++) h->count[length[i]]++;
    if (h->count[0] == n) return 0; /* no codes */
    left = 1;
    for (len = 1; len <= MAXBITS; len++) {
        left <<= 1;
        left -= h->count[len];
        if (left < 0) return -1;
    }
    offs[1] = 0;
    for (len = 1; len < MAXBITS; len++) offs[len + 1] = (uint16_t)(offs[len] + h->count[len]);
    for (i = 0; i < n; i++)
        if (length[i]) h->symbol[offs[length[i]]++] = (uint16_t)i;
    return left;
}

static int decode(inflate_state *s, const huffman *h)
{
    int code = 0, first = 0, index = 0, len;
    for (len = 1; len <= MAXBITS; len++) {
        int32_t b = bits(s, 1);
        int count = h->count[len];
        if (b < 0) return -1;
        code |= (int)b;
        if (code - count < first) return h->symbol[index + (code - first)];
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1; /* not a code of this table */
}

static const uint16_t LBASE[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                   31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const uint8_t LEXT[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
static const uint16_t DBASE[30] = {1,   2,   3,   4,   5,   7,    9,    13,   17,   25,   33,   49,   65,    97,    129,
                                   193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
static const uint8_t DEXT[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

/* literals and length/distance pairs up to the end-of-block code */
static int codes(inflate_state *s, const huffman *lencode, const huffman *distcode)
{
    for (;;) {
        int sym = decode(s, lencode);
        if (sym < 0) return -1;
        if (sym < 256) {
            if (s->out_pos >= s->out_len) return -1;
            s->out[s->out_pos++] = (uint8_t)sym;
        } else if (sym == 256) {
            return 0;
        } else {
            int32_t e;
            size_t len, dist;
            sym -= 257;
            if (sym >= 29) return -1;
            if ((e = bits(s, LEXT[sym])) < 0) return -1;
            len = (size_t)LBASE[sym] + (size_t)e;
            sym = decode(s, distcode);
            if (sym < 0 || sym >= 30) return -1;
            if ((e = bits(s, DEXT[sym])) < 0) return -1;
            dist = (size_t)DBASE[sym] + (size_t)e;
            if (dist > s->out_pos || len > s->out_len - s->out_pos) return -1;
            while (len--) { /* byte by byte: the copy may overlap itself */
                s->out[s->out_pos] = s->out[s->out_pos - dist];
                s->out_pos++;
            }
        }
    }
}

static int stored(inflate_state *s)
{
    size_t len;
    s->bitbuf = 0; /* the rest of the current byte is padding */
    s->bitcnt = 0;
    if (s->in_len - s->in_pos < 4) return -1;
    len = (size_t)s->in[s->in_pos] | (size_t)s->in[s->in_pos + 1] << 8;
    if ((size_t)(s->in[s->in_pos + 2] ^ 0xff) != (len & 0xff) || (size_t)(s->in[s->in_pos + 3] ^ 0xff) != len >> 8)
        return -1; /* NLEN is the one's complement of LEN */
    s->in_pos += 4;
    if (len > s->in_len - s->in_pos || len > s->out_len - s->out_pos) return -1;
    if (len) memcpy(s->out + s->out_pos, s->in + s->in_pos, len);
    s->in_pos += len;
    s->out_pos += len;
    return 0;
}

static int fixed(inflate_state *s)
{
    huffman lencode, distcode;
    uint8_t length[FIXLCODES];
    int i;
    for (i = 0; i < 144; i++) length[i] = 8;
    for (; i < 256; i++) length[i] = 9;
    for (; i < 280; i++) length[i] = 7;
    for (; i < FIXLCODES; i++) length[i] = 8;
    build(&lencode, length, FIXLCODES);
    for (i = 0; i < MAXDCODES; i++) length[i] = 5;
    build(&distcode, length, MAXDCODES); /* incomplete: codes 30 and 31 never occur */
    return codes(s, &lencode, &distcode);
}

static int dynamic(inflate_state *s)
{
    static const uint8_t order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    huffman lencode, distcode;
    uint8_t length[MAXLCODES + MAXDCODES];
    int32_t nlen, ndist, ncode, v;
    int idx, err;
    if ((nlen = bits(s, 5)) < 0 || (ndist = bits(s, 5)) < 0 || (ncode = bits(s, 4)) < 0) return -1;
    nlen += 257;
    ndist += 1;
    ncode += 4;
    if (nlen > MAXLCODES || ndist > MAXDCODES) return -1;
    for (idx = 0; idx < 19; idx++) {
        v = idx < ncode ? bits(s, 3) : 0;
        if (v < 0) return -1;
        length[order[idx]] = (uint8_t)v;
    }
    if (build(&lencode, length, 19) != 0) return -1; /* the code length code must be complete */
    idx = 0;
    while (idx < nlen + ndist) {
        int sym = decode(s, &lencode), rep;
        uint8_t len = 0;
        if (sym < 0) return -1;
        if (sym < 16) {
            length[idx++] = (uint8_t)sym;
            continue;
        }
        if (sym == 16) {
            if (idx == 0) return -1; /* nothing to repeat */
            len = length[idx - 1];
            v = bits(s, 2);
            rep = 3;
        } else if (sym == 17) {
            v = bits(s, 3);
            rep = 3;
        } else {
            v = bits(s, 7);
            rep = 11;
        }
        if (v < 0) return -1;
        rep += (int)v;
        if (idx + rep > nlen + ndist) return -1;
        while (rep--) length[idx++] = len;
    }
    if (length[256] == 0) return -1; /* no end-of-block code */
    /* an incomplete code is allowed only as a single code of one bit */
    err = build(&lencode, length, (int)nlen);
    if (err < 0 || (err > 0 && nlen != lencode.count[0] + lencode.count[1])) return -1;
    err = build(&distcode, length + nlen, (int)ndist);
    if (err < 0 || (err > 0 && ndist != distcode.count[0] + distcode.count[1])) return -1;
    return codes(s, &lencode, &distcode);
}

static uint32_t crc32_ieee(const uint8_t *p, size_t n)
{
    uint32_t c = 0xffffffffu;
    int k;
    while (n--) {
        c ^= *p++;
        for (k = 0; k < 8; k++) c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1u)));
    }
    return ~c;
}

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

int beam_gunzip(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len)
{
    inflate_state s;
    size_t pos = 10;
    int last, flg;
    int32_t type;
    if (!in || in_len < 18 || (!out && out_len)) return -1;
    if (in[0] != 0x1f || in[1] != 0x8b || in[2] != 8 || (in[3] & 0xe0)) return -1;
    flg = in[3];
    if (flg & 4) { /* FEXTRA */
        size_t xlen;
        if (in_len - pos < 2) return -1;
        xlen = (size_t)in[pos] | (size_t)in[pos + 1] << 8;
        pos += 2;
        if (xlen > in_len - pos) return -1;
        pos += xlen;
    }
    if (flg & 8) { /* FNAME */
        while (pos < in_len && in[pos]) pos++;
        if (pos++ >= in_len) return -1;
    }
    if (flg & 16) { /* FCOMMENT */
        while (pos < in_len && in[pos]) pos++;
        if (pos++ >= in_len) return -1;
    }
    if (flg & 2) { /* FHCRC: the low 16 bits of the header's CRC-32 */
        if (in_len - pos < 2 || (crc32_ieee(in, pos) & 0xffffu) != ((uint32_t)in[pos] | (uint32_t)in[pos + 1] << 8))
            return -1;
        pos += 2;
    }
    if (in_len - pos < 8) return -1;
    memset(&s, 0, sizeof s);
    s.in = in;
    s.in_len = in_len - 8; /* the trailer is not deflate data */
    s.in_pos = pos;
    s.out = out;
    s.out_len = out_len;
    do {
        int rc;
        if ((last = (int)bits(&s, 1)) < 0 || (type = bits(&s, 2)) < 0) return -1;
        if (type == 0) rc = stored(&s);
        else if (type == 1) rc = fixed(&s);
        else if (type == 2) rc = dynamic(&s);
        else return -1;
        if (rc) return -1;
    } while (!last);
    /* the deflate stream ends inside its last byte: then exactly the trailer, nothing after */
    if (s.in_pos != s.in_len || s.out_pos != out_len) return -1;
    if (le32(in + s.in_len) != crc32_ieee(out, out_len) || le32(in + s.in_len + 4) != (uint32_t)out_len) return -1;
    return 0;
}
