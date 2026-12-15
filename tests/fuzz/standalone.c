/*
 * standalone.c -- run a fuzz target without libFuzzer.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 *   fuzz_x FILE...            run each file once (seed corpus, crash repro)
 *   fuzz_x -n N FILE...       then N random mutations of those files
 *
 * Build it with -fsanitize=address,undefined so problems abort loudly.
 * libFuzzer (clang -fsanitize=fuzzer) is far better at finding bugs; this
 * keeps the targets runnable everywhere and in quick CI smoke tests.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#define MAX_IN 65536
#define MAX_SEEDS 256

static unsigned long rng = 0x2545F491UL;
static unsigned long rnd(void)
{
    rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
    return rng & 0xFFFFFFFFUL;
}

static size_t mutate(uint8_t *b, size_t n, size_t cap)
{
    int k, rounds = 1 + (int)(rnd() % 8);
    for (k = 0; k < rounds; k++) {
        size_t i = n ? rnd() % n : 0;
        switch (rnd() % 7) {
        case 0: if (n) b[i] ^= (uint8_t)(1u << (rnd() % 8)); break;
        case 1: if (n) b[i] = (uint8_t)rnd(); break;
        case 2: if (n < cap) { memmove(b + i + 1, b + i, n - i); b[i] = (uint8_t)rnd(); n++; } break;
        case 3: if (n) { memmove(b + i, b + i + 1, n - i - 1); n--; } break;
        case 4: if (n) { static const uint8_t magic[] = { 0, 0xFF, '\r', '\n', ':', ';', '-', '9', ' ', 0x80 };
                         b[i] = magic[rnd() % sizeof(magic)]; } break;
        case 5: if (n > 1) { size_t j = rnd() % n, len = 1 + rnd() % 16;   /* duplicate a run */
                         if (j + len > n) len = n - j;
                         if (n + len <= cap) { memmove(b + i + len, b + i, n - i); memcpy(b + i, b + j, len); n += len; } } break;
        case 6: n = n ? rnd() % n : 0; break;                              /* truncate */
        }
    }
    return n;
}

int main(int argc, char **argv)
{
    static uint8_t seeds[MAX_SEEDS][MAX_IN];
    static size_t seed_len[MAX_SEEDS];
    static uint8_t work[MAX_IN];
    long iters = 0, i;
    int nseeds = 0, a = 1;

    if (argc > 2 && strcmp(argv[1], "-n") == 0) { iters = atol(argv[2]); a = 3; }
    for (; a < argc && nseeds < MAX_SEEDS; a++) {
        FILE *f = fopen(argv[a], "rb");
        if (f == NULL) { perror(argv[a]); return 2; }
        seed_len[nseeds] = fread(seeds[nseeds], 1, MAX_IN, f);
        fclose(f);
        LLVMFuzzerTestOneInput(seeds[nseeds], seed_len[nseeds]);
        nseeds++;
    }
    if (nseeds == 0) { seed_len[0] = 0; nseeds = 1; }
    for (i = 0; i < iters; i++) {
        int s = (int)(rnd() % (unsigned long)nseeds);
        size_t n = seed_len[s];
        memcpy(work, seeds[s], n);
        n = mutate(work, n, MAX_IN);
        LLVMFuzzerTestOneInput(work, n);
    }
    printf("%s: %d seed(s), %ld mutation(s), no crash\n", argv[0], nseeds, iters);
    return 0;
}
