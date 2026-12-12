/*
 * Runs src/net/gunzip.c over the vectors test/e2e_test.py writes (a file of records):
 *   u32le in_len, in_len bytes, u32le out_len, u8 expect, then out_len bytes unless
 *   expect is 0. expect: 1 must inflate to exactly those bytes, 0 must fail, 2 either
 *   (a header byte nobody checks was changed) but never inflate to other bytes.
 * Input and output each get a buffer of exactly their length, so that a read or write
 * past either end is caught by a memory checker (gcc -fsanitize=address).
 *   gunzip_check FILE  ->  "gunzip: N cases, A inflated, B refused" or a list of failures
 * SPDX-License-Identifier: MIT
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/net/gunzip.h"

static int get32(FILE *f, uint32_t *v)
{
    uint8_t b[4];
    if (fread(b, 1, 4, f) != 4) return -1;
    *v = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
    return 0;
}

int main(int argc, char **argv)
{
    FILE *f;
    unsigned long cases = 0, inflated = 0, refused = 0, bad = 0;
    if (argc != 2 || !(f = fopen(argv[1], "rb"))) {
        fprintf(stderr, "usage: gunzip_check VECTORS\n");
        return 2;
    }
    for (;;) {
        uint32_t in_len, out_len;
        int expect, rc;
        uint8_t *in, *out, *want = NULL;
        if (get32(f, &in_len)) break;
        in = (uint8_t *)malloc(in_len ? in_len : 1);
        if (!in || fread(in, 1, in_len, f) != in_len || get32(f, &out_len) || (expect = fgetc(f)) == EOF) {
            fprintf(stderr, "gunzip_check: truncated vector file\n");
            return 2;
        }
        out = (uint8_t *)malloc(out_len ? out_len : 1);
        if (expect != 0) {
            want = (uint8_t *)malloc(out_len ? out_len : 1);
            if (!want || fread(want, 1, out_len, f) != out_len) {
                fprintf(stderr, "gunzip_check: truncated vector file\n");
                return 2;
            }
        }
        if (!out) return 2;
        rc = beam_gunzip(in_len ? in : NULL, in_len, out_len ? out : NULL, out_len);
        cases++;
        if (rc == 0) inflated++;
        else refused++;
        if ((expect == 1 && (rc != 0 || memcmp(out, want, out_len))) || (expect == 0 && rc == 0) ||
            (expect == 2 && rc == 0 && memcmp(out, want, out_len))) {
            printf("case %lu: in %lu bytes, out %lu bytes, expected %s, got %s\n", cases - 1, (unsigned long)in_len,
                   (unsigned long)out_len, expect == 1 ? "these bytes" : expect == 0 ? "a refusal" : "no other bytes",
                   rc ? "a refusal" : "other bytes");
            bad++;
        }
        free(in);
        free(out);
        free(want);
    }
    fclose(f);
    printf("gunzip: %lu cases, %lu inflated, %lu refused%s\n", cases, inflated, refused, bad ? ": FAIL" : "");
    return bad ? 1 : 0;
}
