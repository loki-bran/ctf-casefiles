/* s7c56_bias.c - measure single-byte keystream biases in RC4 under random
 * 128-bit keys at chosen positions. Prints a histogram summary you can compare
 * against the uniform expectation of N/256 per value.
 *
 * build: gcc -O2 -o /tmp/s7c56_bias s7c56_bias.c
 * run:   /tmp/s7c56_bias <samples> <seed> <idx> [idx...]
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>

static inline uint64_t splitmix64(uint64_t *s) {
    uint64_t z = (*s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void rc4_ksa(const unsigned char *key, int keylen, unsigned char S[256]) {
    for (int i = 0; i < 256; i++) S[i] = (unsigned char)i;
    int j = 0;
    for (int i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % keylen]) & 0xff;
        unsigned char t = S[i]; S[i] = S[j]; S[j] = t;
    }
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <samples> <seed> <idx> [idx...]\n", argv[0]);
        return 2;
    }
    long long N = atoll(argv[1]);
    uint64_t seed = strtoull(argv[2], NULL, 10);
    int nidx = argc - 3;
    int idx[64];
    int maxidx = 0;
    for (int k = 0; k < nidx; k++) {
        idx[k] = atoi(argv[3 + k]);
        if (idx[k] > maxidx) maxidx = idx[k];
    }
    /* hist[k][v] */
    static long long hist[64][256];
    memset(hist, 0, sizeof(hist));
    unsigned char ks[512];

    for (long long n = 0; n < N; n++) {
        unsigned char key[16];
        for (int w = 0; w < 2; w++) {
            uint64_t r = splitmix64(&seed);
            memcpy(key + w * 8, &r, 8);
        }
        unsigned char S[256];
        rc4_ksa(key, 16, S);
        int i = 0, j = 0;
        for (int p = 0; p <= maxidx; p++) {
            i = (i + 1) & 0xff;
            j = (j + S[i]) & 0xff;
            unsigned char t = S[i]; S[i] = S[j]; S[j] = t;
            ks[p] = S[(S[i] + S[j]) & 0xff];
        }
        for (int k = 0; k < nidx; k++) hist[k][ks[idx[k]]]++;
    }

    double uniform = (double)N / 256.0;
    double sigma = (double)N * (1.0 / 256.0) * (255.0 / 256.0);
    sigma = sigma > 0 ? __builtin_sqrt(sigma) : 0.0;
    printf("samples=%lld  uniform_expect=%.2f  sigma=%.2f\n", N, uniform, sigma);
    for (int k = 0; k < nidx; k++) {
        int best[3] = {-1, -1, -1};
        long long bc[3] = {-1, -1, -1};
        for (int v = 0; v < 256; v++) {
            long long c = hist[k][v];
            for (int b = 0; b < 3; b++) {
                if (c > bc[b]) {
                    for (int m = 2; m > b; m--) { bc[m] = bc[m - 1]; best[m] = best[m - 1]; }
                    bc[b] = c; best[b] = v;
                    break;
                }
            }
        }
        printf("index %3d (z%d):", idx[k], idx[k] + 1);
        for (int b = 0; b < 3; b++) {
            double dev = sigma > 0 ? (bc[b] - uniform) / sigma : 0.0;
            printf("  top%d=0x%02x count=%lld p=%.6f (1/256=%.6f, %+.2f sigma)",
                   b + 1, best[b], bc[b], (double)bc[b] / N, 1.0 / 256.0, dev);
        }
        printf("\n");
    }
    return 0;
}
