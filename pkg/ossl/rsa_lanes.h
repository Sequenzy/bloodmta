/* The RSA-2048 private operation, two primes at a time in NEON lanes.
 *
 * x^d mod n is computed modulo each prime and put together again (CRT). The primes of a
 * two-prime key have equal length, so both exponentiations run the same instructions. A
 * three-prime key takes two passes, with its third prime in both lanes of the second.
 *
 * Numbers are arrays of 29-bit limbs, lowest first, each limb holding one value per lane.
 * Products of limbs are summed per column in 64 bits without carrying. Reduction is
 * Montgomery's with R = 2^(29 n) and whole-number products, so no step waits for the
 * digit before it.
 *
 * Constant time: loop bounds and addresses depend only on the length of the primes. The
 * window lookup reads every table entry. There are no branches on key or message data.
 *
 * Bounds. A limb is "loose" when it is at most 2^29 + 2^7, which lanes_carry establishes for
 * any 64-bit columns. A column sums at most 36 products of loose limbs, below 0.57 * 2^64,
 * and what is added to that stays below 2^39. R is at least 2^11 times each prime N. For
 * a < 1.01 R and b < 2.01 N the product a * b / R + q * N / R is below 2.04 N, and below
 * 1.01 N when a is such a result as well. It is not reduced further before the end. */
#ifndef BLODMTA_RSA_LANES_H
#define BLODMTA_RSA_LANES_H
#if !defined(RSA_NO_LANES) && defined(__aarch64__) && defined(__ORDER_LITTLE_ENDIAN__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__ \
    && defined(__ARM_NEON) && defined(__GNUC__)
#define RSA_LANES 1
#include <arm_neon.h>
#include <stdint.h>
#include <string.h>

#define LANES_INLINE static inline __attribute__((always_inline))
#ifdef __clang__
#define LANES_UNROLL _Pragma("clang loop unroll(full)")
#else
#define LANES_UNROLL _Pragma("GCC unroll 128")
#endif

enum { LIMB = 29, LIMBS_1024 = 36, LIMBS_683 = 24, MAX_LIMBS = 36, WINDOW = 5, ENTRIES = 1 << WINDOW, TOGETHER = 6 };
typedef uint32_t lanes_num[MAX_LIMBS][2];

/* Everything about a pair of primes. Reversed numbers have limb i at n - 1 - i. */
typedef struct {
    lanes_num one;          /* R mod N: 1 in Montgomery form */
    lanes_num square;       /* R^2 mod N */
    lanes_num modulus_rev;  /* N */
    lanes_num inverse_rev;  /* -1/N mod R */
    lanes_num share;        /* the inverse of the other primes' product, mod N */
    uint64_t exponent[2][17];
} lanes_pair;

typedef struct {
    lanes_num table[ENTRIES], x, y;
} lanes_work;

LANES_INLINE int lanes_max(int a, int b) { return a > b ? a : b; }
LANES_INLINE int lanes_min(int a, int b) { return a < b ? a : b; }
LANES_INLINE uint32x4_t lanes_load(const uint32_t p[2]) { return vld1q_u32(p); }

/* Columns k0 .. k0 + TOGETHER - 1 of x * y, given y reversed. Handled together because they
 * share most loads. With `half` set, only the products x[i] * y[j] with i < j. */
LANES_INLINE void lanes_columns(uint64x2_t *restrict out, int k0, int n, const lanes_num x, const lanes_num y_rev, int half) {
    uint64x2_t low[TOGETHER], high[TOGETHER];
    LANES_UNROLL for (int c = 0; c < TOGETHER; ++c) low[c] = high[c] = vdupq_n_u64(0);
    LANES_UNROLL for (int at = 0; at < n; at += 2) {
        if (at + 1 < k0 - n + 1 || at > k0 + TOGETHER - 1) continue;
        uint32x4_t a = lanes_load(x[at]);
        LANES_UNROLL for (int c = 0; c < TOGETHER; ++c) {
            int k = k0 + c, from = lanes_max(0, k - n + 1), to = half ? (k + 1) / 2 : lanes_min(k, n - 1) + 1;
            int first = from <= at && at < to, second = from <= at + 1 && at + 1 < to, j = n - 1 - k + at;
            if (first && second) {
                uint32x4_t b = lanes_load(y_rev[j]);
                low[c] = vmlal_u32(low[c], vget_low_u32(a), vget_low_u32(b));
                high[c] = vmlal_high_u32(high[c], a, b);
            } else if (first) {
                low[c] = vmlal_u32(low[c], vget_low_u32(a), vld1_u32(y_rev[j]));
            } else if (second) {
                high[c] = vmlal_u32(high[c], vget_high_u32(a), vld1_u32(y_rev[j + 1]));
            }
        }
    }
    LANES_UNROLL for (int c = 0; c < TOGETHER; ++c) out[c] = vaddq_u64(low[c], high[c]);
}

typedef struct { uint64x2_t first, second, even; } lanes_carries;

/* Makes one column a loose limb. Carries of up to 35 bits go one limb up, and what is left
 * of them after that addition one limb further. */
LANES_INLINE uint64x2_t lanes_carry(lanes_carries *c, uint64x2_t v) {
    const uint64x2_t mask = vdupq_n_u64((1u << LIMB) - 1);
    uint64x2_t x = vaddq_u64(vandq_u64(v, mask), c->first);
    c->first = vshrq_n_u64(v, LIMB);
    uint64x2_t y = vaddq_u64(vandq_u64(x, mask), c->second);
    c->second = vshrq_n_u64(x, LIMB);
    return y;
}

/* Stores limbs k - 1 and k together once k is odd. Later loads take both at once, and could
 * not be served from two separate stores still in flight. */
LANES_INLINE void lanes_store(lanes_num r, int k, lanes_carries *c, uint64x2_t limb) {
    if (k % 2 == 0) c->even = limb;
    else vst1q_u32(r[k - 1], vuzp1q_u32(vreinterpretq_u32_u64(c->even), vreinterpretq_u32_u64(limb)));
}

/* r = a * b / R mod N, loosely reduced. With `same` set b is ignored and r = a * a / R. */
LANES_INLINE void lanes_product(lanes_num r, const lanes_num a, const lanes_num b, const lanes_pair *p, int n, int same) {
    const uint64x2_t zero = vdupq_n_u64(0);
    lanes_num rev, twice, low, q;
    uint64x2_t high[MAX_LIMBS], t[TOGETHER];
    LANES_UNROLL for (int i = 0; i < n; i += 2) {
        uint32x4_t v = lanes_load(same ? a[i] : b[i]);
        vst1q_u32(rev[n - 2 - i], vextq_u32(v, v, 2));
        if (same) vst1q_u32(twice[i], vshlq_n_u32(v, 1));
    }
    /* t = a * b, as `low` + R * `high` */
    lanes_carries c = { zero, zero, zero };
    LANES_UNROLL for (int k0 = 0; k0 < 2 * n; k0 += TOGETHER) {
        if (same) lanes_columns(t, k0, n, twice, rev, 1); else lanes_columns(t, k0, n, a, rev, 0);
        LANES_UNROLL for (int i = 0; i < TOGETHER; ++i) {
            int k = k0 + i;
            if (k >= 2 * n) break;
            if (same && k % 2 == 0) t[i] = vmlal_u32(t[i], vld1_u32(a[k / 2]), vld1_u32(a[k / 2]));
            uint64x2_t limb = lanes_carry(&c, t[i]);
            if (k < n) lanes_store(low, k, &c, limb); else high[k - n] = limb;
        }
    }
    /* q = low * (-1/N) mod R */
    c.first = c.second = zero;
    LANES_UNROLL for (int k0 = 0; k0 < n; k0 += TOGETHER) {
        lanes_columns(t, k0, n, low, p->inverse_rev, 0);
        LANES_UNROLL for (int i = 0; i < TOGETHER; ++i) if (k0 + i < n) lanes_store(q, k0 + i, &c, lanes_carry(&c, t[i]));
    }
    /* r = (t + q * N) / R. The division is exact, so all that is needed of the lower half is
     * its carry. The columns below n - 2 add less than 2^-22 to that whole number, measured
     * in units of R. Leaving them out and adding 2^-20 instead rounds down to it. */
    uint64x2_t carry = zero;
    c.first = c.second = zero;
    LANES_UNROLL for (int k0 = n - 2; k0 < 2 * n; k0 += TOGETHER) {
        lanes_columns(t, k0, n, q, p->modulus_rev, 0);
        LANES_UNROLL for (int i = 0; i < TOGETHER; ++i) {
            int k = k0 + i;
            if (k >= 2 * n) break;
            if (k < n) {
                uint64x2_t sum = vaddq_u64(vaddw_u32(t[i], vld1_u32(low[k])), k == n - 2 ? vdupq_n_u64(1ull << (2 * LIMB - 20)) : carry);
                carry = vshrq_n_u64(sum, LIMB);
            } else {
                uint64x2_t sum = vaddq_u64(t[i], high[k - n]);
                if (k == n) sum = vaddq_u64(sum, carry);
                lanes_store(r, k - n, &c, lanes_carry(&c, sum));
            }
        }
    }
}

#define LANES_NOINLINE static __attribute__((noinline))
LANES_NOINLINE void lanes_mul_1024(lanes_num r, const lanes_num a, const lanes_num b, const lanes_pair *p) { lanes_product(r, a, b, p, LIMBS_1024, 0); }
LANES_NOINLINE void lanes_sqr_1024(lanes_num r, const lanes_num a, const lanes_pair *p) { lanes_product(r, a, a, p, LIMBS_1024, 1); }
LANES_NOINLINE void lanes_mul_683(lanes_num r, const lanes_num a, const lanes_num b, const lanes_pair *p) { lanes_product(r, a, b, p, LIMBS_683, 0); }
LANES_NOINLINE void lanes_sqr_683(lanes_num r, const lanes_num a, const lanes_pair *p) { lanes_product(r, a, a, p, LIMBS_683, 1); }
/* n is public: it only tells two-prime keys from three-prime ones. */
static void lanes_mul(lanes_num r, const lanes_num a, const lanes_num b, const lanes_pair *p, int n) { if (n == LIMBS_1024) lanes_mul_1024(r, a, b, p); else lanes_mul_683(r, a, b, p); }
static void lanes_sqr(lanes_num r, const lanes_num a, const lanes_pair *p, int n) { if (n == LIMBS_1024) lanes_sqr_1024(r, a, p); else lanes_sqr_683(r, a, p); }

/* One limb of a little-endian number, starting at `bit` */
static uint32_t lanes_limb(const uint64_t *v, int words, int bit) {
    if (bit / 64 >= words) return 0;
    uint64_t low = v[bit / 64] >> (bit % 64), next = bit / 64 + 1 < words ? v[bit / 64 + 1] : 0;
    return (uint32_t)(low | (next << 1) << (63 - bit % 64)) & ((1u << LIMB) - 1);
}

/* For each lane, r = (m mod N)^d * share mod N, below 2.01 N. m has 32 words. */
static void lanes_power(lanes_num r, const uint64_t m[32], const lanes_pair *p, int n, int bits, lanes_work *w) {
    /* m mod N in Montgomery form, by Horner's rule on pieces of the size of R */
    int pieces = (2048 + n * LIMB - 1) / (n * LIMB);
    memset(w->x, 0, sizeof(w->x));
    for (int piece = pieces - 1; piece >= 0; --piece) {
        for (int i = 0; i < n; ++i) for (int l = 0; l < 2; ++l) w->x[i][l] += lanes_limb(m, 32, (piece * n + i) * LIMB);
        lanes_carries c = { vdupq_n_u64(0), vdupq_n_u64(0), vdupq_n_u64(0) };
        for (int i = 0; i < n - 1; ++i) vst1_u32(w->x[i], vmovn_u64(lanes_carry(&c, vmovl_u32(vld1_u32(w->x[i])))));
        vst1_u32(w->x[n - 1], vmovn_u64(vaddq_u64(vaddq_u64(vmovl_u32(vld1_u32(w->x[n - 1])), c.first), c.second)));
        lanes_mul(w->x, w->x, p->square, p, n);
    }
    memcpy(w->table[0], p->one, sizeof(lanes_num));
    memcpy(w->table[1], w->x, sizeof(lanes_num));
    for (int i = 2; i < ENTRIES; ++i) {
        if (i & 1) lanes_mul(w->table[i], w->table[i - 1], w->table[1], p, n);
        else lanes_sqr(w->table[i], w->table[i / 2], p, n);
    }
    memcpy(w->x, p->one, sizeof(lanes_num));
    for (int bit = (bits - 1) / WINDOW * WINDOW; bit >= 0; bit -= WINDOW) {
        if (bit != (bits - 1) / WINDOW * WINDOW) for (int i = 0; i < WINDOW; ++i) lanes_sqr(w->x, w->x, p, n);
        uint32_t digit[2] = { lanes_limb(p->exponent[0], 17, bit) % ENTRIES, lanes_limb(p->exponent[1], 17, bit) % ENTRIES };
        uint32x4_t wanted = vcombine_u32(vld1_u32(digit), vld1_u32(digit)), match[ENTRIES];
        for (uint32_t e = 0; e < ENTRIES; ++e) match[e] = vceqq_u32(wanted, vdupq_n_u32(e));
        for (int i = 0; i < n; i += 2) {
            uint32x4_t a = vdupq_n_u32(0), b = a, c = a, d = a;
            for (int e = 0; e < ENTRIES; e += 4) {
                a = vorrq_u32(a, vandq_u32(match[e], lanes_load(w->table[e][i])));
                b = vorrq_u32(b, vandq_u32(match[e + 1], lanes_load(w->table[e + 1][i])));
                c = vorrq_u32(c, vandq_u32(match[e + 2], lanes_load(w->table[e + 2][i])));
                d = vorrq_u32(d, vandq_u32(match[e + 3], lanes_load(w->table[e + 3][i])));
            }
            vst1q_u32(w->y[i], vorrq_u32(vorrq_u32(a, b), vorrq_u32(c, d)));
        }
        lanes_mul(w->x, w->x, w->y, p, n);
    }
    /* `share` is not in Montgomery form, so this also leaves it */
    lanes_mul(r, w->x, p->share, p, n);
}
#endif
#endif
