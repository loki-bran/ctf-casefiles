/* s7c56.c - RC4 single-byte bias attack.
 *
 * The oracle (from the challenge) is: RC4(request || cookie, random 128-bit key)
 * for a fresh key on every call. We control the request, so we control which
 * keystream index the cookie starts at. Measured biases (s7c56_bias.c):
 *   P(z16 = 0xF0) ~ 1.033/256, P(z32 = 0xE0) ~ 1.022/256
 * so with the cookie byte sitting on one of those indices, the most frequent
 * ciphertext value is (cookie byte XOR that bias value).
 *
 * build: gcc -O2 -o s7c56 s7c56.c -lm
 * run:   ./s7c56 <samples-per-batch> <seed>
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

/* cookie: base64 "QkUgU1VSRSBUTyBEUklOSyBZT1VSIE9WQUxUSU5F" decoded */
static const unsigned char COOKIE[30] = {
    0x42,0x45,0x20,0x53,0x55,0x52,0x45,0x20,0x54,0x4f,
    0x20,0x44,0x52,0x49,0x4e,0x4b,0x20,0x59,0x4f,0x55,
    0x52,0x20,0x4f,0x56,0x41,0x4c,0x54,0x49,0x4e,0x45
};

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s <samples-per-batch> <seed>\n", argv[0]); return 2; }
    long long N = atoll(argv[1]);
    uint64_t seed = strtoull(argv[2], NULL, 10);

    unsigned char got[30];
    memset(got, 0, sizeof(got));

    for (int L = 0; L <= 15; L++) {
        /* which cookie bytes land on a biased index with this request length */
        int bj[4], bp[4], bv[4], nb = 0;
        for (int j = 0; j < 30; j++) {
            int p = L + j;
            if (p == 15 || p == 31) {
                int k = (p + 1) / 16;          /* 1 for p=15, 2 for p=31 */
                bj[nb] = j; bp[nb] = p; bv[nb] = 0x100 - 0x10 * k; nb++;
            }
        }
        if (nb == 0) continue;

        static long long hist[4][256];
        memset(hist, 0, sizeof(hist));
        unsigned char ks[32];

        for (long long n = 0; n < N; n++) {
            unsigned char key[16];
            for (int w = 0; w < 2; w++) {
                uint64_t r = splitmix64(&seed);
                memcpy(key + w * 8, &r, 8);
            }
            unsigned char S[256];
            for (int i = 0; i < 256; i++) S[i] = (unsigned char)i;
            int jj = 0;
            for (int i = 0; i < 256; i++) {
                jj = (jj + S[i] + key[i % 16]) & 0xff;
                unsigned char t = S[i]; S[i] = S[jj]; S[jj] = t;
            }
            int i = 0; jj = 0;
            for (int p = 0; p < 32; p++) {
                i = (i + 1) & 0xff;
                jj = (jj + S[i]) & 0xff;
                unsigned char t = S[i]; S[i] = S[jj]; S[jj] = t;
                ks[p] = S[(S[i] + S[jj]) & 0xff];
            }
            for (int b = 0; b < nb; b++)
                hist[b][COOKIE[bj[b]] ^ ks[bp[b]]]++;
        }

        double u = (double)N / 256.0;
        double sigma = sqrt((double)N * (1.0 / 256.0) * (255.0 / 256.0));
        for (int b = 0; b < nb; b++) {
            int best = 0, second = 0; long long bc = -1, sc = -1;
            for (int v = 0; v < 256; v++) {
                long long c = hist[b][v];
                if (c > bc) { sc = bc; second = best; bc = c; best = v; }
                else if (c > sc) { sc = c; second = v; }
            }
            unsigned char pt = (unsigned char)(best ^ bv[b]);
            got[bj[b]] = pt;
            printf("L=%2d cookie[%2d] at z%-2d bias=0x%02x -> ct_mode=0x%02x count=%lld "
                   "runner_up=0x%02x count=%lld margin=%+.2f sigma\n",
                   L, bj[b], bp[b] + 1, bv[b], best, bc, second, sc, (bc - sc) / sigma);
            (void)u;
        }
    }

    printf("\nrecovered bytes as base64: ");
    for (int j = 0; j < 30; j++) putchar(got[j]);
    printf("\nrecovered bytes as hex   : ");
    for (int j = 0; j < 30; j++) printf("%02x", got[j]);
    printf("\n");
    return 0;
}
