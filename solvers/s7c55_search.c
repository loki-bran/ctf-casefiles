/* S7C55: search for an MD4 collision on one 64-byte block.
 *
 * Dobbertin, "Cryptanalysis of MD4" (J. Cryptology 1998), sections 3 and 4.
 * Written from the paper: (1) admissible inner almost-collision for steps
 * 12..19, (2) differential attack on steps 20..35 with ~2^22 trials.
 *
 * Output: the two 64-byte blocks as 32 hex words each, plus the trial count.
 * Verification is done in Python against pycryptodome's MD4, not here.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define K1 0x5a827999u
#define K2 0x6ed9eba1u
#define D25 0x02000000u /* 1<<25 */
#define D5 0x00000020u  /* 1<<5  */

static inline uint32_t rol(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
static inline uint32_t F(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (~x & z); }
static inline uint32_t G(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (x & z) | (y & z); }
static inline uint32_t H(uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; }
/* the quantity the continuous approximation drives to zero */
static inline uint32_t J(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e, uint32_t f) {
    return F(a, b, 0) - F(c, d, 0xffffffffu) - rol(e, 13) + rol(f, 13);
}

#define GG(a, b, c, d, x, s) { a = rol((a) + (x) + G(b, c, d) + K1, s); }
#define HH(a, b, c, d, x, s) { a = rol((a) + (x) + H(b, c, d) + K2, s); }

static uint64_t rs = 88172645463325252ull;
static inline uint32_t rnd(void) {
    rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17;
    return (uint32_t)rs;
}

struct ac { uint32_t A16, B19, C18, D17, C14, C14_, B15, B15_, D13, D13_; };

/* Dobbertin's twin relations: given the five free base values, the perturbed
 * twins follow from the round-2 step equations. */
static void twins(uint32_t B15, uint32_t A16, uint32_t D17, uint32_t C18, uint32_t B19,
                  uint32_t *B15_, uint32_t *C14_, uint32_t C14, uint32_t *D13, uint32_t *D13_) {
    *B15_ = B15 - G(C18 + D5, D17, A16) + G(C18, D17, A16)
            + rol(B19 - D25, 19) - rol(B19, 19) - 1;
    *C14_ = C14 - G(D17, A16, *B15_) + G(D17, A16, B15)
            + rol(C18 + D5, 23) - rol(C18, 23);
    *D13 = rol(C14, 21) - rol(*C14_, 21);
    *D13_ = *D13 - G(A16, *B15_, *C14_) + G(A16, B15, C14);
}

/* one attempt at an admissible inner almost-collision; returns 0 on failure */
static int almost_collision(struct ac *out) {
    uint32_t C14, B15, A16, D17, C18, B19;
    uint32_t C14_, B15_, D13, D13_, j;
    int timer;

    /* step 1: draw basic values until the round-3 relation holds */
    for (int tries = 0; tries < 20000; tries++) {
        C14 = rnd(); B15 = rnd(); A16 = rnd(); D17 = rnd(); C18 = rnd(); B19 = rnd();
        twins(B15, A16, D17, C18, B19, &B15_, &C14_, C14, &D13, &D13_);
        if (G(B15, C14, D13) - G(B15_, C14_, D13_) == 1) break;
        if (tries == 19999) return 0;
    }

    /* step 2: continuous approximation - flip one bit per base value and keep
     * only flips that lower the Hamming weight of J and keep the relation */
    j = J(C14_, D13_, C14, D13, B15_, B15);
    timer = 0;
    while (__builtin_popcount(j) > 1) {
        uint32_t R14, R15, R16, R17, R18, R19, R14_, R15_, R13, R13_, nj;
        if (timer++ > 3000) return 0;
        R14 = C14 ^ (1u << (rnd() & 31));
        R15 = B15 ^ (1u << (rnd() & 31));
        R16 = A16 ^ (1u << (rnd() & 31));
        R17 = D17 ^ (1u << (rnd() & 31));
        R18 = C18 ^ (1u << (rnd() & 31));
        R19 = B19 ^ (1u << (rnd() & 31));
        twins(R15, R16, R17, R18, R19, &R15_, &R14_, R14, &R13, &R13_);
        nj = J(R14_, R13_, R14, R13, R15_, R15);
        if (__builtin_popcount(nj) < __builtin_popcount(j) &&
            G(R15, R14, R13) - G(R15_, R14_, R13_) == 1) {
            C14 = R14; C14_ = R14_; B15 = R15; B15_ = R15_;
            A16 = R16; D17 = R17; C18 = R18; B19 = R19;
            D13 = R13; D13_ = R13_;
            j = J(C14_, D13_, C14, D13, B15_, B15);
        }
    }

    /* step 3: spend the remaining difference on C14 */
    C14 -= j;
    twins(B15, A16, D17, C18, B19, &B15_, &C14_, C14, &D13, &D13_);
    if (J(C14_, D13_, C14, D13, B15_, B15)) return 0;
    if (G(B15, C14, D13) - G(B15_, C14_, D13_) != 1) return 0;

    /* step 4: admissibility (equation 26) */
    if (G(B19, C18, D17) != G(B19 - D25, C18 + D5, D17)) return 0;

    out->A16 = A16; out->B19 = B19; out->C18 = C18; out->D17 = D17;
    out->C14 = C14; out->C14_ = C14_; out->B15 = B15; out->B15_ = B15_;
    out->D13 = D13; out->D13_ = D13_;
    return 1;
}

/* words X0..X15 for the almost-collision, then the two branches over 20..35 */
static void run(void) {
    struct ac s;
    uint32_t X[16];
    uint32_t B11 = 0, C10, D9, A8, t;
    uint32_t a1, b1, c1, d1, a2, b2, c2, d2;
    unsigned long long trials = 0;
    int got = 0;

    while (!almost_collision(&s)) { }
    fprintf(stderr, "inner almost-collision found\n");

    for (;;) {
        C10 = rol(s.D13_, 25) - rol(s.D13, 25);
        X[13] = 0x74697069u;
        X[14] = rol(s.C14, 21) - C10 - F(s.D13, 0xffffffffu, 0);
        X[15] = rol(s.B15, 13) - B11 - F(s.C14, s.D13, 0xffffffffu);
        X[0] = rol(s.A16, 29) + 1 - G(s.B15, s.C14, s.D13) - K1;
        X[4] = rol(s.D17, 27) - s.D13 - G(s.A16, s.B15, s.C14) - K1;
        X[8] = rol(s.C18, 23) - s.C14 - G(s.D17, s.A16, s.B15) - K1;
        X[12] = rol(s.B19, 19) - s.B15 - G(s.C18, s.D17, s.A16) - K1;
        D9 = rol(s.D13, 25) - F(0xffffffffu, 0, C10) - X[13];
        A8 = rol(0xffffffffu, 29) - F(B11, C10, D9) - X[12];

        X[1] = rnd(); X[2] = rnd(); X[3] = rnd(); X[5] = rnd();

        /* steps 1..7 forward from the standard IV, then back-solve X6..X11 */
        {
            uint32_t A = 0x67452301u, B = 0xefcdab89u, C = 0x98badcfeu, D = 0x10325476u;
            A = rol(A + X[0] + F(B, C, D), 3);
            D = rol(D + X[1] + F(A, B, C), 7);
            C = rol(C + X[2] + F(D, A, B), 11);
            B = rol(B + X[3] + F(C, D, A), 19);
            A = rol(A + X[4] + F(B, C, D), 3);
            D = rol(D + X[5] + F(A, B, C), 7);
            t = rol(A8, 29) - A - X[8];
            X[6] = rol(t, 21) - C - F(D, A, B);
            X[7] = 0xffffffffu - B - F(t, D, A);
            X[9] = rol(D9, 25) - D - F(A8, 0xffffffffu, t);
            X[10] = rol(C10, 21) - t - F(D9, A8, 0xffffffffu);
            X[11] = 1 - F(C10, D9, A8);
        }

        a1 = s.A16; b1 = s.B19; c1 = s.C18; d1 = s.D17;
        a2 = s.A16; b2 = s.B19 - D25; c2 = s.C18 + D5; d2 = s.D17;

        GG(a1, b1, c1, d1, X[1], 3); GG(d1, a1, b1, c1, X[5], 5);
        GG(c1, d1, a1, b1, X[9], 9); GG(b1, c1, d1, a1, X[13], 13);
        GG(a1, b1, c1, d1, X[2], 3); GG(d1, a1, b1, c1, X[6], 5);
        GG(c1, d1, a1, b1, X[10], 9); GG(b1, c1, d1, a1, X[14], 13);
        GG(a1, b1, c1, d1, X[3], 3); GG(d1, a1, b1, c1, X[7], 5);
        GG(c1, d1, a1, b1, X[11], 9); GG(b1, c1, d1, a1, X[15], 13);
        HH(a1, b1, c1, d1, X[0], 3); HH(d1, a1, b1, c1, X[8], 9);
        HH(c1, d1, a1, b1, X[4], 11); HH(b1, c1, d1, a1, X[12], 15);

        GG(a2, b2, c2, d2, X[1], 3); GG(d2, a2, b2, c2, X[5], 5);
        GG(c2, d2, a2, b2, X[9], 9); GG(b2, c2, d2, a2, X[13], 13);
        GG(a2, b2, c2, d2, X[2], 3); GG(d2, a2, b2, c2, X[6], 5);
        GG(c2, d2, a2, b2, X[10], 9); GG(b2, c2, d2, a2, X[14], 13);
        GG(a2, b2, c2, d2, X[3], 3); GG(d2, a2, b2, c2, X[7], 5);
        GG(c2, d2, a2, b2, X[11], 9); GG(b2, c2, d2, a2, X[15], 13);
        HH(a2, b2, c2, d2, X[0], 3); HH(d2, a2, b2, c2, X[8], 9);
        HH(c2, d2, a2, b2, X[4], 11); HH(b2, c2, d2, a2, X[12] + 1, 15);

        trials++;
        if (trials % 1000000ull == 0) fprintf(stderr, "  %llu trials\n", trials);

        if (a1 == a2 && b1 == b2 && c1 == c2 && d1 == d2) {
            printf("trials %llu\n", trials);
            for (int i = 0; i < 16; i++) printf("%08x", X[i]);
            printf("\n");
            for (int i = 0; i < 16; i++) printf("%08x", i == 12 ? X[i] + 1 : X[i]);
            printf("\n");
            got = 1;
        }
        if (got) break;
    }
}

int main(void) {
    run();
    return 0;
}
