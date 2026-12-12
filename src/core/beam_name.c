/*
 * File names sent by clients, made safe to create in the inbox. No libc.
 * SPDX-License-Identifier: MIT
 */
#include "beam.h"

/* Decodes one code point. Returns its length (1..4), or 0 if the bytes at s are not
   well-formed UTF-8 (overlong, surrogate, above U+10FFFF, truncated). */
static size_t utf8_next(const uint8_t *s, size_t len, uint32_t *cp)
{
    uint32_t c = s[0], min;
    size_t n, i;
    if (c < 0x80) { *cp = c; return 1; }
    if ((c & 0xe0) == 0xc0) { n = 2; c &= 0x1f; min = 0x80; }
    else if ((c & 0xf0) == 0xe0) { n = 3; c &= 0x0f; min = 0x800; }
    else if ((c & 0xf8) == 0xf0) { n = 4; c &= 0x07; min = 0x10000; }
    else return 0;
    if (len < n) return 0;
    for (i = 1; i < n; i++) {
        if ((s[i] & 0xc0) != 0x80) return 0;
        c = (c << 6) | (s[i] & 0x3f);
    }
    if (c < min || c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff)) return 0;
    *cp = c;
    return n;
}

int beam_utf8_valid(const uint8_t *s, size_t len)
{
    uint32_t cp;
    size_t n;
    while (len) {
        n = utf8_next(s, len, &cp);
        if (!n) return 0;
        s += n;
        len -= n;
    }
    return 1;
}

static int bad_cp(uint32_t c)
{
    if (c < 0x20 || c == 0x7f || (c >= 0x80 && c <= 0x9f)) return 1; /* C0, DEL, C1 */
    switch (c) {
    case '<': case '>': case ':': case '"': case '/': case '\\': case '|': case '?': case '*':
        return 1;
    }
    /* Bidirectional marks and overrides: "gpj.exe" shown as "exe.jpg". */
    if (c == 0x200e || c == 0x200f || (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069)) return 1;
    return 0;
}

static int lower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }

static int eq_ci(const char *a, size_t n, const char *b)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (!b[i] || lower((uint8_t)a[i]) != lower((uint8_t)b[i])) return 0;
    return b[n] == 0;
}

/* CON, PRN, AUX, NUL, COM0-9, LPT0-9 (also with superscript 1-3), CONIN$, CONOUT$:
   reserved on Windows whatever the extension, also with trailing spaces. */
static int reserved(const char *s, size_t len)
{
    static const char *const names[] = {"con", "prn", "aux", "nul", "conin$", "conout$"};
    size_t stem = 0, i;
    while (stem < len && s[stem] != '.') stem++;
    while (stem && s[stem - 1] == ' ') stem--;
    for (i = 0; i < sizeof names / sizeof names[0]; i++)
        if (eq_ci(s, stem, names[i])) return 1;
    if (stem >= 4 && (eq_ci(s, 3, "com") || eq_ci(s, 3, "lpt"))) {
        uint8_t c = (uint8_t)s[3];
        if (stem == 4 && c >= '0' && c <= '9') return 1;
        /* U+00B9, U+00B2, U+00B3 in UTF-8 */
        if (stem == 5 && c == 0xc2 && ((uint8_t)s[4] == 0xb9 || (uint8_t)s[4] == 0xb2 || (uint8_t)s[4] == 0xb3))
            return 1;
    }
    return 0;
}

/* Largest n <= max such that s[0..n) ends on a code point boundary. */
static size_t utf8_cut(const char *s, size_t len, size_t max)
{
    size_t n = len < max ? len : max;
    while (n && n < len && ((uint8_t)s[n] & 0xc0) == 0x80) n--;
    return n;
}

/* Position of the extension dot, or len if there is none worth keeping. */
static size_t ext_pos(const char *s, size_t len)
{
    size_t i = len;
    while (i > 1) {
        i--;
        if (s[i] == '.') return len - i <= 24 ? i : len;
    }
    return len;
}

/* Joins stem[0..stem_len) + mid + ext, cutting the stem so the result fits. */
static size_t join(const char *stem, size_t stem_len, const char *mid, size_t mid_len, const char *ext,
                   size_t ext_len, char *out)
{
    size_t keep, o = 0;
    if (ext_len + mid_len >= BEAM_NAME_MAX) ext_len = 0; /* cannot happen with ext <= 24 bytes */
    keep = utf8_cut(stem, stem_len, BEAM_NAME_MAX - mid_len - ext_len);
    beam_memcpy(out, stem, keep);
    o = keep;
    beam_memcpy(out + o, mid, mid_len);
    o += mid_len;
    beam_memcpy(out + o, ext, ext_len);
    o += ext_len;
    out[o] = 0;
    return o;
}

size_t beam_sanitize_name(const char *in, size_t len, char out[BEAM_NAME_MAX + 1])
{
    char w[1024];
    size_t i, n = 0, start = 0, dot, step;
    uint32_t cp;
    /* the last path component, '/' or '\' */
    for (i = 0; i < len; i++)
        if (in[i] == '/' || in[i] == '\\') start = i + 1;
    i = start;
    while (i < len && n + 4 < sizeof w) {
        step = utf8_next((const uint8_t *)in + i, len - i, &cp);
        if (!step) {
            w[n++] = '_';
            i++;
            continue;
        }
        if (bad_cp(cp)) w[n++] = '_';
        else {
            beam_memcpy(w + n, in + i, step);
            n += step;
        }
        i += step;
    }
    /* Windows drops trailing dots and spaces; names never start with a space. */
    while (n && (w[n - 1] == '.' || w[n - 1] == ' ')) n--;
    start = 0;
    while (start < n && w[start] == ' ') start++;
    if (start == n) {
        static const char unnamed[] = "unnamed";
        beam_memcpy(out, unnamed, sizeof unnamed);
        return sizeof unnamed - 1;
    }
    /* No hidden files, and nothing that looks like the inbox's own .beam.*.part files. */
    if (w[start] == '.') w[start] = '_';
    if (reserved(w + start, n - start)) {
        if (start) w[--start] = '_';
        else {
            /* shift right by one: there is room, n + 4 < sizeof w */
            for (i = n; i > 0; i--) w[i] = w[i - 1];
            w[0] = '_';
            n++;
        }
    }
    dot = ext_pos(w + start, n - start);
    n = join(w + start, dot, "", 0, w + start + dot, n - start - dot, out);
    /* a cut stem without extension may end in a dot or space again (never all of it:
       the first character is neither) */
    while (n > 1 && (out[n - 1] == '.' || out[n - 1] == ' ')) out[--n] = 0;
    return n;
}

size_t beam_name_variant(const char *name, uint32_t n, char out[BEAM_NAME_MAX + 1])
{
    char mid[16];
    size_t len = 0, dot, m = 0, d = 0;
    char digits[10];
    while (name[len]) len++;
    do {
        digits[d++] = (char)('0' + n % 10);
        n /= 10;
    } while (n && d < sizeof digits);
    mid[m++] = ' ';
    mid[m++] = '(';
    while (d) mid[m++] = digits[--d];
    mid[m++] = ')';
    dot = ext_pos(name, len);
    return join(name, dot, mid, m, name + dot, len - dot, out);
}
