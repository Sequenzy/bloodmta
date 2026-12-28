/* The RSA-2048 private operation: two primes at a time in NEON lanes, plus scalar 64-bit
 * Montgomery arithmetic for the third prime of three-prime keys.
 *
 * x^d mod n is computed modulo each prime and put together again (CRT). Two-prime keys run
 * both 1024-bit primes in parallel in NEON lanes. Three-prime keys run primes 1 and 2 in
 * NEON lanes and prime 3 (<= 685 bits = 11 x 64-bit limbs) in scalar 64-bit arithmetic.
 *
 * Constant time: loop bounds and addresses depend only on the length of the primes. Every
 * window lookup reads all 32 table entries unconditionally. No branches on key or message data. */
#ifndef BLODMTA_RSA_LANES_H
#define BLODMTA_RSA_LANES_H
#if !defined(RSA_NO_LANES) && defined(__aarch64__) && defined(__ORDER_LITTLE_ENDIAN__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__ \
    && defined(__ARM_NEON) && defined(__GNUC__)
#define RSA_LANES 1
#include <arm_neon.h>
#include <stdint.h>
#include <string.h>

#define LANES_INLINE static inline __attribute__((always_inline))
#define LANES_NOINLINE static __attribute__((noinline))
#ifdef __clang__
#define LANES_UNROLL _Pragma("clang loop unroll(full)")
#else
#define LANES_UNROLL _Pragma("GCC unroll 128")
#endif

enum { LIMB = 29, LIMBS_1024 = 36, LIMBS_683 = 24, MAX_LIMBS = 36, WINDOW = 5, ENTRIES = 1 << WINDOW, TOGETHER = 8, SCALAR_LIMBS = 11 };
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

/* Everything about the 3rd prime of a 3-prime key in 64-bit limbs (R64 = 2^704 >= 2^19 * N). */
typedef struct {
    uint64_t one[SCALAR_LIMBS];      /* R64 mod N */
    uint64_t square[SCALAR_LIMBS];   /* R64^2 mod N */
    uint64_t modulus[SCALAR_LIMBS];  /* N */
    uint64_t share[SCALAR_LIMBS];    /* (p1 * p2)^-1 mod N */
    uint64_t exponent[SCALAR_LIMBS]; /* d3 */
    uint64_t n0_inv;                 /* -N^-1 mod 2^64 */
} scalar_prime;

typedef struct __attribute__((aligned(16))) {
    uint32_t table[ENTRIES * MAX_LIMBS][2];
    lanes_num x, y;
    uint64_t stable[ENTRIES][12];
    uint64_t sx[12], sy[12];
} lanes_work;

LANES_INLINE int lanes_max(int a, int b) { return a > b ? a : b; }
LANES_INLINE int lanes_min(int a, int b) { return a < b ? a : b; }
LANES_INLINE uint32x4_t lanes_load(const uint32_t p[2]) { return vld1q_u32(p); }

typedef struct { uint64x2_t first, second, even; } lanes_carries;

LANES_INLINE uint64x2_t lanes_carry(lanes_carries *c, uint64x2_t v) {
    const uint64x2_t mask = vdupq_n_u64((1u << LIMB) - 1);
    uint64x2_t x = vaddq_u64(vandq_u64(v, mask), c->first);
    c->first = vshrq_n_u64(v, LIMB);
    uint64x2_t y = vaddq_u64(vandq_u64(x, mask), c->second);
    c->second = vshrq_n_u64(x, LIMB);
    return y;
}

LANES_INLINE void lanes_store(lanes_num r, int k, lanes_carries *c, uint64x2_t limb) {
    if (k % 2 == 0) c->even = limb;
    else vst1q_u32(r[k - 1], vuzp1q_u32(vreinterpretq_u32_u64(c->even), vreinterpretq_u32_u64(limb)));
}

/* Single-accumulator columns with separated umlal / umlal2 passes (zero low+high adds, no RAW stall). */
LANES_INLINE void lanes_columns(uint64x2_t *restrict out, int k0, int n, const lanes_num x, const lanes_num y_rev, int half) {
    uint64x2_t acc[TOGETHER];
    LANES_UNROLL for (int c = 0; c < TOGETHER; ++c) acc[c] = vdupq_n_u64(0);
    LANES_UNROLL for (int at = 0; at < n; at += 2) {
        if (at + 1 < k0 - n + 1 || at > k0 + TOGETHER - 1) continue;
        uint32x4_t a = lanes_load(x[at]);
        uint32x4_t bv[TOGETHER];
        LANES_UNROLL for (int c = 0; c < TOGETHER; ++c) {
            int k = k0 + c, from = lanes_max(0, k - n + 1), to = half ? (k + 1) / 2 : lanes_min(k, n - 1) + 1;
            int first = from <= at && at < to, second = from <= at + 1 && at + 1 < to, j = n - 1 - k + at;
            if (first && second) {
                bv[c] = lanes_load(y_rev[j]);
                acc[c] = vmlal_u32(acc[c], vget_low_u32(a), vget_low_u32(bv[c]));
            } else if (first) {
                acc[c] = vmlal_u32(acc[c], vget_low_u32(a), vld1_u32(y_rev[j]));
            }
        }
        LANES_UNROLL for (int c = 0; c < TOGETHER; ++c) {
            int k = k0 + c, from = lanes_max(0, k - n + 1), to = half ? (k + 1) / 2 : lanes_min(k, n - 1) + 1;
            int first = from <= at && at < to, second = from <= at + 1 && at + 1 < to, j = n - 1 - k + at;
            if (first && second) {
                acc[c] = vmlal_high_u32(acc[c], a, bv[c]);
            } else if (second) {
                acc[c] = vmlal_u32(acc[c], vget_high_u32(a), vld1_u32(y_rev[j + 1]));
            }
        }
    }
    LANES_UNROLL for (int c = 0; c < TOGETHER; ++c) out[c] = acc[c];
}

/* Raw 64-bit half-width squaring kernel (18 limbs -> 9 aligned pairs, frame=0, zero spills). */
LANES_NOINLINE void lanes_raw_sqr_18(uint64x2_t out[35], const uint32_t in[18][2]) {
    uint32x4_t A[9], AS[9];
    LANES_UNROLL for (int i = 0; i < 9; ++i) { A[i] = lanes_load(in[2 * i]); AS[i] = vextq_u32(A[i], A[i], 2); }
    LANES_UNROLL for (int p0 = 0; p0 < 18; p0 += 4) {
        uint64x2_t acc[8];
        LANES_UNROLL for (int c = 0; c < 8; ++c) acc[c] = vdupq_n_u64(0);
        LANES_UNROLL for (int i = 0; i < 9; ++i) {
            LANES_UNROLL for (int g = 0; g < 4; ++g) {
                int p = p0 + g;
                if (p >= 18) break;
                int j = p - i;
                if (j > i && j < 9) {
                    acc[2 * g] = vmlal_u32(acc[2 * g], vget_low_u32(A[i]), vget_low_u32(A[j]));
                    acc[2 * g + 1] = vmlal_u32(acc[2 * g + 1], vget_low_u32(AS[i]), vget_low_u32(A[j]));
                }
            }
            LANES_UNROLL for (int g = 0; g < 4; ++g) {
                int p = p0 + g;
                if (p >= 18) break;
                int j = p - i;
                if (j > i && j < 9) acc[2 * g + 1] = vmlal_high_u32(acc[2 * g + 1], AS[i], A[j]);
                else if (j == i && j < 9) acc[2 * g + 1] = vmlal_high_u32(acc[2 * g + 1], AS[i], A[i]);
                if (j - 1 > i && j - 1 < 9) acc[2 * g] = vmlal_high_u32(acc[2 * g], A[i], A[j - 1]);
            }
        }
        LANES_UNROLL for (int g = 0; g < 4; ++g) {
            int p = p0 + g;
            if (p >= 18) break;
            uint64x2_t e = vaddq_u64(acc[2 * g], acc[2 * g]);
            if (p % 2 == 0) e = vmlal_u32(e, vget_low_u32(A[p / 2]), vget_low_u32(A[p / 2]));
            else e = vmlal_high_u32(e, A[p / 2], A[p / 2]);
            out[2 * p] = e;
            if (2 * p + 1 < 35) out[2 * p + 1] = vaddq_u64(acc[2 * g + 1], acc[2 * g + 1]);
        }
    }
}

/* Raw 64-bit half-width multiply kernels for Karatsuba (frame=0, zero spills). */
#define DEFINE_RAW_MUL(H, HP) \
LANES_NOINLINE void lanes_raw_mul_##H(uint64x2_t out[2 * H - 1], const uint32_t a_in[H][2], const uint32_t b_in[H][2]) { \
    uint32x4_t A[HP], AS[HP]; \
    LANES_UNROLL for (int i = 0; i < HP; ++i) { A[i] = lanes_load(a_in[2 * i]); AS[i] = vextq_u32(A[i], A[i], 2); } \
    LANES_UNROLL for (int p0 = 0; p0 < H; p0 += 4) { \
        uint64x2_t acc[8]; \
        LANES_UNROLL for (int c = 0; c < 8; ++c) acc[c] = vdupq_n_u64(0); \
        LANES_UNROLL for (int j = 0; j < HP; ++j) { \
            int i_lo = p0 - j, i_hi = lanes_min(H - 1, p0 + 3) - j; \
            if (i_hi < 0 || i_lo - 1 >= HP) continue; \
            uint32x4_t bj = lanes_load(b_in[2 * j]); \
            LANES_UNROLL for (int g = 0; g < 4; ++g) { \
                int p = p0 + g; \
                if (p >= H) break; \
                int i = p - j; \
                if (i >= 0 && i < HP) { \
                    acc[2 * g] = vmlal_u32(acc[2 * g], vget_low_u32(A[i]), vget_low_u32(bj)); \
                    acc[2 * g + 1] = vmlal_u32(acc[2 * g + 1], vget_low_u32(AS[i]), vget_low_u32(bj)); \
                } \
            } \
            LANES_UNROLL for (int g = 0; g < 4; ++g) { \
                int p = p0 + g; \
                if (p >= H) break; \
                int i = p - j; \
                if (i >= 0 && i < HP) acc[2 * g + 1] = vmlal_high_u32(acc[2 * g + 1], AS[i], bj); \
                if (i - 1 >= 0 && i - 1 < HP) acc[2 * g] = vmlal_high_u32(acc[2 * g], A[i - 1], bj); \
            } \
        } \
        LANES_UNROLL for (int g = 0; g < 4; ++g) { \
            int p = p0 + g; \
            if (p >= H) break; \
            out[2 * p] = acc[2 * g]; \
            if (2 * p + 1 < 2 * H - 1) out[2 * p + 1] = acc[2 * g + 1]; \
        } \
    } \
}

DEFINE_RAW_MUL(18, 9)
DEFINE_RAW_MUL(12, 6)

LANES_INLINE void lanes_reduce_inline(lanes_num r, const lanes_num low, const uint64x2_t high[MAX_LIMBS], const lanes_pair *p, int n) {
    const uint64x2_t zero = vdupq_n_u64(0);
    lanes_num q;
    uint64x2_t t[TOGETHER];
    lanes_carries c = { zero, zero, zero };
    LANES_UNROLL for (int k0 = 0; k0 < n; k0 += TOGETHER) {
        lanes_columns(t, k0, n, low, p->inverse_rev, 0);
        LANES_UNROLL for (int i = 0; i < TOGETHER; ++i) if (k0 + i < n) lanes_store(q, k0 + i, &c, lanes_carry(&c, t[i]));
    }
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

/* Direct-column Karatsuba for 36 limbs (sqr & mul). Middle columns of p1 can
 * wrap. Recombine modulo 2^64 before extracting carries. Each resulting
 * column fits in 64 bits, with at most 36 products of limbs <= 2^29 + 128. */
#define DEFINE_KPROD(N, H, HP, HAS_SQR) \
LANES_INLINE void lanes_kproduct_##N(lanes_num r, const lanes_num a, const lanes_num b, const lanes_pair *p, int same) { \
    const uint64x2_t zero = vdupq_n_u64(0), mask = vdupq_n_u64((1u << LIMB) - 1); \
    uint32_t sa[H][2], sb[H][2]; \
    uint64x2_t p0[2 * H - 1], p1[2 * H - 1], p2[2 * H - 1], high[MAX_LIMBS]; \
    lanes_num low; \
    LANES_UNROLL for (int i = 0; i < HP; ++i) { \
        vst1q_u32(sa[2 * i], vaddq_u32(lanes_load(a[2 * i]), lanes_load(a[H + 2 * i]))); \
        if (!same) vst1q_u32(sb[2 * i], vaddq_u32(lanes_load(b[2 * i]), lanes_load(b[H + 2 * i]))); \
    } \
    if (HAS_SQR && same) { \
        lanes_raw_sqr_18(p0, a); \
        lanes_raw_sqr_18(p2, a + H); \
        lanes_raw_sqr_18(p1, sa); \
    } else { \
        lanes_raw_mul_##H(p0, a, b); \
        lanes_raw_mul_##H(p2, a + H, b + H); \
        lanes_raw_mul_##H(p1, sa, sb); \
    } \
    lanes_carries c = { zero, zero, zero }; \
    LANES_UNROLL for (int k = 0; k < 2 * N; ++k) { \
        uint64x2_t col; \
        if (k < H) col = p0[k]; \
        else if (k < 2 * H - 1) col = vaddq_u64(p0[k], vsubq_u64(vsubq_u64(p1[k - H], p0[k - H]), p2[k - H])); \
        else if (k == 2 * H - 1) col = vsubq_u64(vsubq_u64(p1[H - 1], p0[H - 1]), p2[H - 1]); \
        else if (k < 3 * H - 1) col = vaddq_u64(p2[k - N], vsubq_u64(vsubq_u64(p1[k - H], p0[k - H]), p2[k - H])); \
        else if (k < 2 * N - 1) col = p2[k - N]; \
        else col = zero; \
        if (k < N) { \
            lanes_store(low, k, &c, lanes_carry(&c, col)); \
        } else { \
            uint64x2_t h = vaddq_u64(vandq_u64(col, mask), c.first); \
            if (k == N) h = vaddq_u64(h, c.second); \
            c.first = vshrq_n_u64(col, LIMB); \
            high[k - N] = h; \
        } \
    } \
    lanes_reduce_inline(r, low, high, p, N); \
}

DEFINE_KPROD(36, 18, 9, 1)

LANES_INLINE void lanes_mul_body_24(lanes_num r, const lanes_num a, const lanes_num b, const lanes_pair *p) {
    const uint64x2_t zero = vdupq_n_u64(0), mask = vdupq_n_u64((1u << LIMB) - 1);
    uint32_t sa[12][2], sb[12][2];
    uint64x2_t p0[23], p1[23], p2[23], high[MAX_LIMBS];
    lanes_num low;
    LANES_UNROLL for (int i = 0; i < 6; ++i) {
        vst1q_u32(sa[2 * i], vaddq_u32(lanes_load(a[2 * i]), lanes_load(a[12 + 2 * i])));
        vst1q_u32(sb[2 * i], vaddq_u32(lanes_load(b[2 * i]), lanes_load(b[12 + 2 * i])));
    }
    lanes_raw_mul_12(p0, a, b);
    lanes_raw_mul_12(p2, a + 12, b + 12);
    lanes_raw_mul_12(p1, sa, sb);
    lanes_carries c = { zero, zero, zero };
    LANES_UNROLL for (int k = 0; k < 48; ++k) {
        uint64x2_t col;
        if (k < 12) col = p0[k];
        else if (k < 23) col = vaddq_u64(p0[k], vsubq_u64(vsubq_u64(p1[k - 12], p0[k - 12]), p2[k - 12]));
        else if (k == 23) col = vsubq_u64(vsubq_u64(p1[11], p0[11]), p2[11]);
        else if (k < 35) col = vaddq_u64(p2[k - 24], vsubq_u64(vsubq_u64(p1[k - 12], p0[k - 12]), p2[k - 12]));
        else if (k < 47) col = p2[k - 24];
        else col = zero;
        if (k < 24) {
            lanes_store(low, k, &c, lanes_carry(&c, col));
        } else {
            uint64x2_t h = vaddq_u64(vandq_u64(col, mask), c.first);
            if (k == 24) h = vaddq_u64(h, c.second);
            c.first = vshrq_n_u64(col, LIMB);
            high[k - 24] = h;
        }
    }
    lanes_reduce_inline(r, low, high, p, 24);
}

/* Direct single-accumulator squaring for 683-bit (24 limbs): fewer NEON ops than 24-limb Karatsuba sqr. */
LANES_INLINE void lanes_sqr_body_24(lanes_num r, const lanes_num a, const lanes_pair *p) {
    const uint64x2_t zero = vdupq_n_u64(0), mask = vdupq_n_u64((1u << LIMB) - 1);
    lanes_num rev, twice, low;
    uint64x2_t high[MAX_LIMBS], t[TOGETHER];
    LANES_UNROLL for (int i = 0; i < LIMBS_683; i += 2) {
        uint32x4_t v = lanes_load(a[i]);
        vst1q_u32(rev[LIMBS_683 - 2 - i], vextq_u32(v, v, 2));
        vst1q_u32(twice[i], vshlq_n_u32(v, 1));
    }
    lanes_carries c = { zero, zero, zero };
    LANES_UNROLL for (int k0 = 0; k0 < 2 * LIMBS_683; k0 += TOGETHER) {
        lanes_columns(t, k0, LIMBS_683, twice, rev, 1);
        LANES_UNROLL for (int i = 0; i < TOGETHER; ++i) {
            int k = k0 + i;
            if (k >= 2 * LIMBS_683) break;
            if (k % 2 == 0) t[i] = vmlal_u32(t[i], vld1_u32(a[k / 2]), vld1_u32(a[k / 2]));
            if (k < LIMBS_683) {
                lanes_store(low, k, &c, lanes_carry(&c, t[i]));
            } else {
                uint64x2_t h = vaddq_u64(vandq_u64(t[i], mask), c.first);
                if (k == LIMBS_683) h = vaddq_u64(h, c.second);
                c.first = vshrq_n_u64(t[i], LIMB);
                high[k - LIMBS_683] = h;
            }
        }
    }
    lanes_reduce_inline(r, low, high, p, LIMBS_683);
}

LANES_NOINLINE void lanes_mul_1024(lanes_num r, const lanes_num a, const lanes_num b, const lanes_pair *p) { lanes_kproduct_36(r, a, b, p, 0); }
LANES_NOINLINE void lanes_sqr_1024(lanes_num r, const lanes_num a, const lanes_pair *p) { lanes_kproduct_36(r, a, a, p, 1); }
LANES_NOINLINE void lanes_mul_683(lanes_num r, const lanes_num a, const lanes_num b, const lanes_pair *p) { lanes_mul_body_24(r, a, b, p); }
LANES_NOINLINE void lanes_sqr_683(lanes_num r, const lanes_num a, const lanes_pair *p) { lanes_sqr_body_24(r, a, p); }
/* n is public: it only tells two-prime keys from three-prime ones. */
static void lanes_mul(lanes_num r, const lanes_num a, const lanes_num b, const lanes_pair *p, int n) { if (n == LIMBS_1024) lanes_mul_1024(r, a, b, p); else lanes_mul_683(r, a, b, p); }
static void lanes_sqr(lanes_num r, const lanes_num a, const lanes_pair *p, int n) { if (n == LIMBS_1024) lanes_sqr_1024(r, a, p); else lanes_sqr_683(r, a, p); }

/* ======================== Scalar 64-bit 11-limb Montgomery (3-prime p3) ======================== */

/* These multi-instruction blocks update the accumulators before the last input
 * use. Keep the early-clobbers even if a caller passes identical input values.
 * GCC counts read/write operands twice, giving 29 operands for MULADD and 30 for REDUCE. */
#define SCALAR_MULADD11(t0,t1,t2,t3,t4,t5,t6,t7,t8,t9,t10,t11, mult, ptr) do { \
    uint64_t _u0, _u1; \
    __asm__( \
        "ldp  %12, %13, [%15, #0]\n\t" \
        "mul  %12, %14, %12\n\t" \
        "mul  %13, %14, %13\n\t" \
        "adds %0,  %0,  %12\n\t" \
        "adcs %1,  %1,  %13\n\t" \
        "ldp  %12, %13, [%15, #16]\n\t" \
        "mul  %12, %14, %12\n\t" \
        "mul  %13, %14, %13\n\t" \
        "adcs %2,  %2,  %12\n\t" \
        "adcs %3,  %3,  %13\n\t" \
        "ldp  %12, %13, [%15, #32]\n\t" \
        "mul  %12, %14, %12\n\t" \
        "mul  %13, %14, %13\n\t" \
        "adcs %4,  %4,  %12\n\t" \
        "adcs %5,  %5,  %13\n\t" \
        "ldp  %12, %13, [%15, #48]\n\t" \
        "mul  %12, %14, %12\n\t" \
        "mul  %13, %14, %13\n\t" \
        "adcs %6,  %6,  %12\n\t" \
        "adcs %7,  %7,  %13\n\t" \
        "ldp  %12, %13, [%15, #64]\n\t" \
        "mul  %12, %14, %12\n\t" \
        "mul  %13, %14, %13\n\t" \
        "adcs %8,  %8,  %12\n\t" \
        "adcs %9,  %9,  %13\n\t" \
        "ldr  %12, [%15, #80]\n\t" \
        "mul  %12, %14, %12\n\t" \
        "adcs %10, %10, %12\n\t" \
        "adc  %11, xzr, xzr\n\t" \
        "ldp  %12, %13, [%15, #0]\n\t" \
        "umulh %12, %14, %12\n\t" \
        "umulh %13, %14, %13\n\t" \
        "adds %1,  %1,  %12\n\t" \
        "adcs %2,  %2,  %13\n\t" \
        "ldp  %12, %13, [%15, #16]\n\t" \
        "umulh %12, %14, %12\n\t" \
        "umulh %13, %14, %13\n\t" \
        "adcs %3,  %3,  %12\n\t" \
        "adcs %4,  %4,  %13\n\t" \
        "ldp  %12, %13, [%15, #32]\n\t" \
        "umulh %12, %14, %12\n\t" \
        "umulh %13, %14, %13\n\t" \
        "adcs %5,  %5,  %12\n\t" \
        "adcs %6,  %6,  %13\n\t" \
        "ldp  %12, %13, [%15, #48]\n\t" \
        "umulh %12, %14, %12\n\t" \
        "umulh %13, %14, %13\n\t" \
        "adcs %7,  %7,  %12\n\t" \
        "adcs %8,  %8,  %13\n\t" \
        "ldp  %12, %13, [%15, #64]\n\t" \
        "umulh %12, %14, %12\n\t" \
        "umulh %13, %14, %13\n\t" \
        "adcs %9,  %9,  %12\n\t" \
        "adcs %10, %10, %13\n\t" \
        "ldr  %12, [%15, #80]\n\t" \
        "umulh %12, %14, %12\n\t" \
        "adc  %11, %11, %12\n\t" \
        : "+&r"(t0), "+&r"(t1), "+&r"(t2), "+&r"(t3), "+&r"(t4), "+&r"(t5), \
          "+&r"(t6), "+&r"(t7), "+&r"(t8), "+&r"(t9), "+&r"(t10), "+&r"(t11), \
          "=&r"(_u0), "=&r"(_u1) \
        : "r"(mult), "r"(ptr), "m"(*(const uint64_t (*)[11])(ptr)) \
        : "cc" \
    ); \
} while (0)

/* Montgomery reduction step: (c_hi, t0..t10) = (t0..t10 + t11*2^704 + q*n[0..10]) >> 64,
 * adding carries out of t10 into c_hi (t11 is read-only). */
#define SCALAR_REDUCE11(t0,t1,t2,t3,t4,t5,t6,t7,t8,t9,t10, c_hi, t11_in, q, nptr) do { \
    uint64_t _u0, _u1; \
    __asm__( \
        "ldp  %12, %13, [%16, #0]\n\t" \
        "mul  %12, %15, %12\n\t" \
        "mul  %13, %15, %13\n\t" \
        "adds xzr, %0,  %12\n\t" \
        "adcs %0,  %1,  %13\n\t" \
        "ldp  %12, %13, [%16, #16]\n\t" \
        "mul  %12, %15, %12\n\t" \
        "mul  %13, %15, %13\n\t" \
        "adcs %1,  %2,  %12\n\t" \
        "adcs %2,  %3,  %13\n\t" \
        "ldp  %12, %13, [%16, #32]\n\t" \
        "mul  %12, %15, %12\n\t" \
        "mul  %13, %15, %13\n\t" \
        "adcs %3,  %4,  %12\n\t" \
        "adcs %4,  %5,  %13\n\t" \
        "ldp  %12, %13, [%16, #48]\n\t" \
        "mul  %12, %15, %12\n\t" \
        "mul  %13, %15, %13\n\t" \
        "adcs %5,  %6,  %12\n\t" \
        "adcs %6,  %7,  %13\n\t" \
        "ldp  %12, %13, [%16, #64]\n\t" \
        "mul  %12, %15, %12\n\t" \
        "mul  %13, %15, %13\n\t" \
        "adcs %7,  %8,  %12\n\t" \
        "adcs %8,  %9,  %13\n\t" \
        "ldr  %12, [%16, #80]\n\t" \
        "mul  %12, %15, %12\n\t" \
        "adcs %9,  %10, %12\n\t" \
        "adcs %10, %14, xzr\n\t" \
        "adc  %11, %11, xzr\n\t" \
        "ldp  %12, %13, [%16, #0]\n\t" \
        "umulh %12, %15, %12\n\t" \
        "umulh %13, %15, %13\n\t" \
        "adds %0,  %0,  %12\n\t" \
        "adcs %1,  %1,  %13\n\t" \
        "ldp  %12, %13, [%16, #16]\n\t" \
        "umulh %12, %15, %12\n\t" \
        "umulh %13, %15, %13\n\t" \
        "adcs %2,  %2,  %12\n\t" \
        "adcs %3,  %3,  %13\n\t" \
        "ldp  %12, %13, [%16, #32]\n\t" \
        "umulh %12, %15, %12\n\t" \
        "umulh %13, %15, %13\n\t" \
        "adcs %4,  %4,  %12\n\t" \
        "adcs %5,  %5,  %13\n\t" \
        "ldp  %12, %13, [%16, #48]\n\t" \
        "umulh %12, %15, %12\n\t" \
        "umulh %13, %15, %13\n\t" \
        "adcs %6,  %6,  %12\n\t" \
        "adcs %7,  %7,  %13\n\t" \
        "ldp  %12, %13, [%16, #64]\n\t" \
        "umulh %12, %15, %12\n\t" \
        "umulh %13, %15, %13\n\t" \
        "adcs %8,  %8,  %12\n\t" \
        "adcs %9,  %9,  %13\n\t" \
        "ldr  %12, [%16, #80]\n\t" \
        "umulh %12, %15, %12\n\t" \
        "adcs %10, %10, %12\n\t" \
        "adc  %11, %11, xzr\n\t" \
        : "+&r"(t0), "+&r"(t1), "+&r"(t2), "+&r"(t3), "+&r"(t4), "+&r"(t5), \
          "+&r"(t6), "+&r"(t7), "+&r"(t8), "+&r"(t9), "+&r"(t10), "+&r"(c_hi), \
          "=&r"(_u0), "=&r"(_u1) \
        : "r"(t11_in), "r"(q), "r"(nptr), "m"(*(const uint64_t (*)[11])(nptr)) \
        : "cc" \
    ); \
} while (0)

/* Constant-time CIOS 11-limb Montgomery multiplication: r = a * b * 2^-704 mod p->modulus. */
LANES_NOINLINE void scalar_mul_683(uint64_t r[SCALAR_LIMBS], const uint64_t a[SCALAR_LIMBS], const uint64_t b[SCALAR_LIMBS], const scalar_prime *p) {
    const uint64_t *n = p->modulus;
    const uint64_t n0_inv = p->n0_inv;
    uint64_t t0=0,t1=0,t2=0,t3=0,t4=0,t5=0,t6=0,t7=0,t8=0,t9=0,t10=0,t11=0;
    LANES_UNROLL for (int i = 0; i < SCALAR_LIMBS; ++i) {
        SCALAR_MULADD11(t0,t1,t2,t3,t4,t5,t6,t7,t8,t9,t10,t11, a[i], b);
        uint64_t q = t0 * n0_inv, c_hi = 0;
        SCALAR_REDUCE11(t0,t1,t2,t3,t4,t5,t6,t7,t8,t9,t10, c_hi, t11, q, n);
    }
    r[0]=t0; r[1]=t1; r[2]=t2; r[3]=t3; r[4]=t4; r[5]=t5; r[6]=t6; r[7]=t7; r[8]=t8; r[9]=t9; r[10]=t10;
}

/* One CIOS iteration for scalar 11-limb multiply: t = (t + sa[si]*sb + q*sn) >> 64. */
#define SCALAR_CIOS_STEP(si) do { \
    SCALAR_MULADD11(t0,t1,t2,t3,t4,t5,t6,t7,t8,t9,t10,t11, sa[si], sb); \
    uint64_t sq = t0 * sn0_inv, c_hi = 0; \
    SCALAR_REDUCE11(t0,t1,t2,t3,t4,t5,t6,t7,t8,t9,t10, c_hi, t11, sq, sn); \
} while (0)

/* One SOS Montgomery reduction step for scalar 11-limb square. */
#define SCALAR_SQR_RED_STEP(si) do { \
    uint64_t wi = sw[SCALAR_LIMBS + (si)]; \
    uint64_t t11 = wi + carry_hi; \
    uint64_t c_next = (uint64_t)(t11 < carry_hi); \
    uint64_t sq = t0 * sn0_inv; \
    SCALAR_REDUCE11(t0,t1,t2,t3,t4,t5,t6,t7,t8,t9,t10, c_next, t11, sq, sn); \
    carry_hi = c_next; \
} while (0)

/* Interleaved NEON 683-bit squaring (p1, p2 on FP/NEON pipes) + scalar 64-bit 11-limb squaring (p3 on INT pipes).
 * Scalar work is distributed proportionally to each NEON column group's umlal weight so both pipes stay busy. */
LANES_NOINLINE void lanes_sqr_683_p3(lanes_num r, const lanes_num a, const lanes_pair *p,
        uint64_t sr[SCALAR_LIMBS], const uint64_t sa[SCALAR_LIMBS], const scalar_prime *sp) {
    const uint64x2_t zero = vdupq_n_u64(0), mask = vdupq_n_u64((1u << LIMB) - 1);
    const uint64_t *sn = sp->modulus;
    const uint64_t sn0_inv = sp->n0_inv;
    lanes_num rev, twice, low, q;
    uint64x2_t high[MAX_LIMBS], t[TOGETHER];
    uint64_t sw[22] = { 0 };
    uint64_t t0=0,t1=0,t2=0,t3=0,t4=0,t5=0,t6=0,t7=0,t8=0,t9=0,t10=0, carry_hi=0;

    LANES_UNROLL for (int i = 0; i < LIMBS_683; i += 2) {
        uint32x4_t v = lanes_load(a[i]);
        vst1q_u32(rev[LIMBS_683 - 2 - i], vextq_u32(v, v, 2));
        vst1q_u32(twice[i], vshlq_n_u32(v, 1));
    }
    /* Step 1: 6 NEON groups (umlal weights: 20, 52, 84, 84, 52, 12) */
    lanes_carries c = { zero, zero, zero };
    LANES_UNROLL for (int g = 0; g < 6; ++g) {
        int k0 = g * TOGETHER;
        lanes_columns(t, k0, LIMBS_683, twice, rev, 1);
        LANES_UNROLL for (int i = 0; i < TOGETHER; ++i) {
            int k = k0 + i;
            if (k % 2 == 0) t[i] = vmlal_u32(t[i], vld1_u32(a[k / 2]), vld1_u32(a[k / 2]));
            if (k < LIMBS_683) {
                lanes_store(low, k, &c, lanes_carry(&c, t[i]));
            } else {
                uint64x2_t h = vaddq_u64(vandq_u64(t[i], mask), c.first);
                if (k == LIMBS_683) h = vaddq_u64(h, c.second);
                c.first = vshrq_n_u64(t[i], LIMB);
                high[k - LIMBS_683] = h;
            }
        }
        if (g == 0) {
            LANES_UNROLL for (int i = 0; i < 2; ++i) {
                uint64_t ai = sa[i], scarry = 0;
                LANES_UNROLL for (int j = i + 1; j < SCALAR_LIMBS; ++j) {
                    unsigned __int128 prod = (unsigned __int128)ai * sa[j] + sw[i + j] + scarry;
                    sw[i + j] = (uint64_t)prod; scarry = (uint64_t)(prod >> 64);
                }
                sw[i + SCALAR_LIMBS] = scarry;
            }
            __asm__ volatile("" : "+w"(c.first), "+r"(sw[1]));
        } else if (g == 1) {
            LANES_UNROLL for (int i = 2; i < 5; ++i) {
                uint64_t ai = sa[i], scarry = 0;
                LANES_UNROLL for (int j = i + 1; j < SCALAR_LIMBS; ++j) {
                    unsigned __int128 prod = (unsigned __int128)ai * sa[j] + sw[i + j] + scarry;
                    sw[i + j] = (uint64_t)prod; scarry = (uint64_t)(prod >> 64);
                }
                sw[i + SCALAR_LIMBS] = scarry;
            }
            __asm__ volatile("" : "+w"(c.first), "+r"(sw[5]));
        } else if (g == 2) {
            LANES_UNROLL for (int i = 5; i < 10; ++i) {
                uint64_t ai = sa[i], scarry = 0;
                LANES_UNROLL for (int j = i + 1; j < SCALAR_LIMBS; ++j) {
                    unsigned __int128 prod = (unsigned __int128)ai * sa[j] + sw[i + j] + scarry;
                    sw[i + j] = (uint64_t)prod; scarry = (uint64_t)(prod >> 64);
                }
                sw[i + SCALAR_LIMBS] = scarry;
            }
            uint64_t dcarry = 0;
            LANES_UNROLL for (int k = 0; k < 22; ++k) { uint64_t wk = sw[k]; sw[k] = (wk << 1) | dcarry; dcarry = wk >> 63; }
            uint64_t acarry = 0;
            LANES_UNROLL for (int i = 0; i < SCALAR_LIMBS; ++i) {
                unsigned __int128 sq = (unsigned __int128)sa[i] * sa[i];
                unsigned __int128 s0 = (unsigned __int128)sw[2 * i] + (uint64_t)sq + acarry;
                sw[2 * i] = (uint64_t)s0;
                unsigned __int128 s1 = (unsigned __int128)sw[2 * i + 1] + (uint64_t)(sq >> 64) + (uint64_t)(s0 >> 64);
                sw[2 * i + 1] = (uint64_t)s1; acarry = (uint64_t)(s1 >> 64);
            }
            t0=sw[0]; t1=sw[1]; t2=sw[2]; t3=sw[3]; t4=sw[4]; t5=sw[5]; t6=sw[6]; t7=sw[7]; t8=sw[8]; t9=sw[9]; t10=sw[10];
            __asm__ volatile("" : "+w"(c.first), "+r"(t0));
        } else if (g == 3) {
            SCALAR_SQR_RED_STEP(0);
            __asm__ volatile("" : "+w"(c.first), "+r"(t0));
        } else if (g == 4) {
            SCALAR_SQR_RED_STEP(1);
            __asm__ volatile("" : "+w"(c.first), "+r"(t0));
        }
    }
    /* Step 2: 3 NEON groups (umlal weights: 36, 100, 164) interleaved with scalar red steps 2..6 */
    c.first = c.second = zero;
    LANES_UNROLL for (int g = 0; g < 3; ++g) {
        int k0 = g * TOGETHER;
        lanes_columns(t, k0, LIMBS_683, low, p->inverse_rev, 0);
        LANES_UNROLL for (int i = 0; i < TOGETHER; ++i) lanes_store(q, k0 + i, &c, lanes_carry(&c, t[i]));
        if (g == 0) {
            SCALAR_SQR_RED_STEP(2);
        } else if (g == 1) {
            SCALAR_SQR_RED_STEP(3);
            SCALAR_SQR_RED_STEP(4);
        } else {
            SCALAR_SQR_RED_STEP(5);
            SCALAR_SQR_RED_STEP(6);
        }
        __asm__ volatile("" : "+w"(c.first), "+r"(t0));
    }
    /* Step 3: 4 NEON groups (umlal weights: 176, 116, 52, 2) interleaved with scalar red steps 7..10 */
    uint64x2_t carry = zero;
    c.first = c.second = zero;
    LANES_UNROLL for (int g = 0; g < 4; ++g) {
        int k0 = (LIMBS_683 - 2) + g * TOGETHER;
        lanes_columns(t, k0, LIMBS_683, q, p->modulus_rev, 0);
        LANES_UNROLL for (int i = 0; i < TOGETHER; ++i) {
            int k = k0 + i;
            if (k >= 2 * LIMBS_683) break;
            if (k < LIMBS_683) {
                uint64x2_t sum = vaddq_u64(vaddw_u32(t[i], vld1_u32(low[k])), k == LIMBS_683 - 2 ? vdupq_n_u64(1ull << (2 * LIMB - 20)) : carry);
                carry = vshrq_n_u64(sum, LIMB);
            } else {
                uint64x2_t sum = vaddq_u64(t[i], high[k - LIMBS_683]);
                if (k == LIMBS_683) sum = vaddq_u64(sum, carry);
                lanes_store(r, k - LIMBS_683, &c, lanes_carry(&c, sum));
            }
        }
        if (g == 0) {
            SCALAR_SQR_RED_STEP(7);
            SCALAR_SQR_RED_STEP(8);
            __asm__ volatile("" : "+w"(c.first), "+r"(t0));
        } else if (g == 1) {
            SCALAR_SQR_RED_STEP(9);
            SCALAR_SQR_RED_STEP(10);
            __asm__ volatile("" : "+w"(c.first), "+r"(t0));
        }
    }
    sr[0]=t0; sr[1]=t1; sr[2]=t2; sr[3]=t3; sr[4]=t4; sr[5]=t5; sr[6]=t6; sr[7]=t7; sr[8]=t8; sr[9]=t9; sr[10]=t10;
}

/* Interleaved NEON 683-bit multiply (p1, p2) + scalar 64-bit 11-limb CIOS multiply (p3), weight-balanced.
 * `b_rev` is already limb-reversed (limb i at LIMBS_683 - 1 - i). */
LANES_NOINLINE void lanes_mul_683_p3_rev(lanes_num r, const lanes_num a, const lanes_num b_rev, const lanes_pair *p,
        uint64_t sr[SCALAR_LIMBS], const uint64_t sa[SCALAR_LIMBS], const uint64_t sb[SCALAR_LIMBS], const scalar_prime *sp) {
    const uint64x2_t zero = vdupq_n_u64(0), mask = vdupq_n_u64((1u << LIMB) - 1);
    const uint64_t *sn = sp->modulus;
    const uint64_t sn0_inv = sp->n0_inv;
    lanes_num low, q;
    uint64x2_t high[MAX_LIMBS], t[TOGETHER];
    uint64_t t0=0,t1=0,t2=0,t3=0,t4=0,t5=0,t6=0,t7=0,t8=0,t9=0,t10=0,t11=0;

    /* Step 1: 6 NEON groups (umlal weights: 36, 100, 164, 164, 100, 36) interleaved with CIOS steps 0..5 */
    lanes_carries c = { zero, zero, zero };
    LANES_UNROLL for (int g = 0; g < 6; ++g) {
        int k0 = g * TOGETHER;
        lanes_columns(t, k0, LIMBS_683, a, b_rev, 0);
        LANES_UNROLL for (int i = 0; i < TOGETHER; ++i) {
            int k = k0 + i;
            if (k < LIMBS_683) {
                lanes_store(low, k, &c, lanes_carry(&c, t[i]));
            } else {
                uint64x2_t h = vaddq_u64(vandq_u64(t[i], mask), c.first);
                if (k == LIMBS_683) h = vaddq_u64(h, c.second);
                c.first = vshrq_n_u64(t[i], LIMB);
                high[k - LIMBS_683] = h;
            }
        }
        if (g == 1) { SCALAR_CIOS_STEP(0); __asm__ volatile("" : "+w"(c.first), "+r"(t0)); }
        else if (g == 2) { SCALAR_CIOS_STEP(1); SCALAR_CIOS_STEP(2); __asm__ volatile("" : "+w"(c.first), "+r"(t0)); }
        else if (g == 3) { SCALAR_CIOS_STEP(3); SCALAR_CIOS_STEP(4); __asm__ volatile("" : "+w"(c.first), "+r"(t0)); }
        else if (g == 4) { SCALAR_CIOS_STEP(5); __asm__ volatile("" : "+w"(c.first), "+r"(t0)); }
    }
    /* Step 2: 3 NEON groups (weights: 36, 100, 164) interleaved with CIOS steps 6..7 */
    c.first = c.second = zero;
    LANES_UNROLL for (int g = 0; g < 3; ++g) {
        int k0 = g * TOGETHER;
        lanes_columns(t, k0, LIMBS_683, low, p->inverse_rev, 0);
        LANES_UNROLL for (int i = 0; i < TOGETHER; ++i) lanes_store(q, k0 + i, &c, lanes_carry(&c, t[i]));
        if (g == 1) { SCALAR_CIOS_STEP(6); __asm__ volatile("" : "+w"(c.first), "+r"(t0)); }
        else if (g == 2) { SCALAR_CIOS_STEP(7); __asm__ volatile("" : "+w"(c.first), "+r"(t0)); }
    }
    /* Step 3: 4 NEON groups (weights: 176, 116, 52, 2) interleaved with CIOS steps 8..10 */
    uint64x2_t carry = zero;
    c.first = c.second = zero;
    LANES_UNROLL for (int g = 0; g < 4; ++g) {
        int k0 = (LIMBS_683 - 2) + g * TOGETHER;
        lanes_columns(t, k0, LIMBS_683, q, p->modulus_rev, 0);
        LANES_UNROLL for (int i = 0; i < TOGETHER; ++i) {
            int k = k0 + i;
            if (k >= 2 * LIMBS_683) break;
            if (k < LIMBS_683) {
                uint64x2_t sum = vaddq_u64(vaddw_u32(t[i], vld1_u32(low[k])), k == LIMBS_683 - 2 ? vdupq_n_u64(1ull << (2 * LIMB - 20)) : carry);
                carry = vshrq_n_u64(sum, LIMB);
            } else {
                uint64x2_t sum = vaddq_u64(t[i], high[k - LIMBS_683]);
                if (k == LIMBS_683) sum = vaddq_u64(sum, carry);
                lanes_store(r, k - LIMBS_683, &c, lanes_carry(&c, sum));
            }
        }
        if (g == 0) { SCALAR_CIOS_STEP(8); SCALAR_CIOS_STEP(9); __asm__ volatile("" : "+w"(c.first), "+r"(t0)); }
        else if (g == 1) { SCALAR_CIOS_STEP(10); __asm__ volatile("" : "+w"(c.first), "+r"(t0)); }
    }
    sr[0]=t0; sr[1]=t1; sr[2]=t2; sr[3]=t3; sr[4]=t4; sr[5]=t5; sr[6]=t6; sr[7]=t7; sr[8]=t8; sr[9]=t9; sr[10]=t10;
}

LANES_INLINE void lanes_reverse(lanes_num dst, const lanes_num src, int n) {
    for (int i = 0; i < n; i += 2) {
        uint32x4_t v = lanes_load(src[i]);
        vst1q_u32(dst[n - 2 - i], vextq_u32(v, v, 2));
    }
}

LANES_INLINE void lanes_reverse_inplace(uint32_t (*row)[2], int n) {
    for (int i = 0; i < n / 2; i += 2) {
        uint32x4_t a = lanes_load(row[i]);
        uint32x4_t b = lanes_load(row[n - 2 - i]);
        vst1q_u32(row[n - 2 - i], vextq_u32(a, a, 2));
        vst1q_u32(row[i], vextq_u32(b, b, 2));
    }
}

/* Constant-time table lookup. Keeps all output vectors in NEON registers while scanning
 * contiguous packed table entries once with vbsl (`bit`), starting from entry 0. */
LANES_NOINLINE void lanes_lookup_1024(lanes_num dst, const uint32_t (*table)[2], uint32_t d0, uint32_t d1) {
    uint32_t dd[2] = { d0, d1 };
    uint32x4_t wanted = vcombine_u32(vld1_u32(dd), vld1_u32(dd));
    uint32x4_t idx = vdupq_n_u32(1), one = vdupq_n_u32(1);
    uint32x4_t y0  = lanes_load(table[ 0]), y1  = lanes_load(table[ 2]);
    uint32x4_t y2  = lanes_load(table[ 4]), y3  = lanes_load(table[ 6]);
    uint32x4_t y4  = lanes_load(table[ 8]), y5  = lanes_load(table[10]);
    uint32x4_t y6  = lanes_load(table[12]), y7  = lanes_load(table[14]);
    uint32x4_t y8  = lanes_load(table[16]), y9  = lanes_load(table[18]);
    uint32x4_t y10 = lanes_load(table[20]), y11 = lanes_load(table[22]);
    uint32x4_t y12 = lanes_load(table[24]), y13 = lanes_load(table[26]);
    uint32x4_t y14 = lanes_load(table[28]), y15 = lanes_load(table[30]);
    uint32x4_t y16 = lanes_load(table[32]), y17 = lanes_load(table[34]);
    const uint32_t (*row)[2] = table + LIMBS_1024;
    for (uint32_t e = 1; e < ENTRIES; ++e, row += LIMBS_1024) {
        uint32x4_t m = vceqq_u32(wanted, idx);
        idx = vaddq_u32(idx, one);
        y0  = vbslq_u32(m, lanes_load(row[ 0]), y0);  y1  = vbslq_u32(m, lanes_load(row[ 2]), y1);
        y2  = vbslq_u32(m, lanes_load(row[ 4]), y2);  y3  = vbslq_u32(m, lanes_load(row[ 6]), y3);
        y4  = vbslq_u32(m, lanes_load(row[ 8]), y4);  y5  = vbslq_u32(m, lanes_load(row[10]), y5);
        y6  = vbslq_u32(m, lanes_load(row[12]), y6);  y7  = vbslq_u32(m, lanes_load(row[14]), y7);
        y8  = vbslq_u32(m, lanes_load(row[16]), y8);  y9  = vbslq_u32(m, lanes_load(row[18]), y9);
        y10 = vbslq_u32(m, lanes_load(row[20]), y10); y11 = vbslq_u32(m, lanes_load(row[22]), y11);
        y12 = vbslq_u32(m, lanes_load(row[24]), y12); y13 = vbslq_u32(m, lanes_load(row[26]), y13);
        y14 = vbslq_u32(m, lanes_load(row[28]), y14); y15 = vbslq_u32(m, lanes_load(row[30]), y15);
        y16 = vbslq_u32(m, lanes_load(row[32]), y16); y17 = vbslq_u32(m, lanes_load(row[34]), y17);
    }
    vst1q_u32(dst[ 0], y0);  vst1q_u32(dst[ 2], y1);  vst1q_u32(dst[ 4], y2);  vst1q_u32(dst[ 6], y3);
    vst1q_u32(dst[ 8], y4);  vst1q_u32(dst[10], y5);  vst1q_u32(dst[12], y6);  vst1q_u32(dst[14], y7);
    vst1q_u32(dst[16], y8);  vst1q_u32(dst[18], y9);  vst1q_u32(dst[20], y10); vst1q_u32(dst[22], y11);
    vst1q_u32(dst[24], y12); vst1q_u32(dst[26], y13); vst1q_u32(dst[28], y14); vst1q_u32(dst[30], y15);
    vst1q_u32(dst[32], y16); vst1q_u32(dst[34], y17);
}

LANES_NOINLINE void lanes_lookup_683(lanes_num dst, const uint32_t (*table)[2], uint32_t d0, uint32_t d1) {
    uint32_t dd[2] = { d0, d1 };
    uint32x4_t wanted = vcombine_u32(vld1_u32(dd), vld1_u32(dd));
    uint32x4_t idx = vdupq_n_u32(1), one = vdupq_n_u32(1);
    uint32x4_t y0  = lanes_load(table[ 0]), y1  = lanes_load(table[ 2]);
    uint32x4_t y2  = lanes_load(table[ 4]), y3  = lanes_load(table[ 6]);
    uint32x4_t y4  = lanes_load(table[ 8]), y5  = lanes_load(table[10]);
    uint32x4_t y6  = lanes_load(table[12]), y7  = lanes_load(table[14]);
    uint32x4_t y8  = lanes_load(table[16]), y9  = lanes_load(table[18]);
    uint32x4_t y10 = lanes_load(table[20]), y11 = lanes_load(table[22]);
    const uint32_t (*row)[2] = table + LIMBS_683;
    for (uint32_t e = 1; e < ENTRIES; ++e, row += LIMBS_683) {
        uint32x4_t m = vceqq_u32(wanted, idx);
        idx = vaddq_u32(idx, one);
        y0  = vbslq_u32(m, lanes_load(row[ 0]), y0);  y1  = vbslq_u32(m, lanes_load(row[ 2]), y1);
        y2  = vbslq_u32(m, lanes_load(row[ 4]), y2);  y3  = vbslq_u32(m, lanes_load(row[ 6]), y3);
        y4  = vbslq_u32(m, lanes_load(row[ 8]), y4);  y5  = vbslq_u32(m, lanes_load(row[10]), y5);
        y6  = vbslq_u32(m, lanes_load(row[12]), y6);  y7  = vbslq_u32(m, lanes_load(row[14]), y7);
        y8  = vbslq_u32(m, lanes_load(row[16]), y8);  y9  = vbslq_u32(m, lanes_load(row[18]), y9);
        y10 = vbslq_u32(m, lanes_load(row[20]), y10); y11 = vbslq_u32(m, lanes_load(row[22]), y11);
    }
    vst1q_u32(dst[ 0], y0);  vst1q_u32(dst[ 2], y1);  vst1q_u32(dst[ 4], y2);  vst1q_u32(dst[ 6], y3);
    vst1q_u32(dst[ 8], y4);  vst1q_u32(dst[10], y5);  vst1q_u32(dst[12], y6);  vst1q_u32(dst[14], y7);
    vst1q_u32(dst[16], y8);  vst1q_u32(dst[18], y9);  vst1q_u32(dst[20], y10); vst1q_u32(dst[22], y11);
}

/* Constant-time simultaneous lookup for packed 683-bit NEON table (12 Q-regs) and scalar p3 table (6 Q-regs). */
LANES_NOINLINE void lanes_lookup_683_p3(lanes_num dst, uint64_t sdst[12],
        const uint32_t (*table)[2], const uint64_t (*stable)[12],
        uint32_t d0, uint32_t d1, uint64_t sd) {
    uint32_t dd[2] = { d0, d1 };
    uint32x4_t wanted = vcombine_u32(vld1_u32(dd), vld1_u32(dd));
    uint32x4_t idx = vdupq_n_u32(1), one = vdupq_n_u32(1);
    uint64x2_t swanted = vdupq_n_u64(sd);
    uint64x2_t sidx = vdupq_n_u64(1), sone = vdupq_n_u64(1);
    uint32x4_t y0  = lanes_load(table[ 0]), y1  = lanes_load(table[ 2]);
    uint32x4_t y2  = lanes_load(table[ 4]), y3  = lanes_load(table[ 6]);
    uint32x4_t y4  = lanes_load(table[ 8]), y5  = lanes_load(table[10]);
    uint32x4_t y6  = lanes_load(table[12]), y7  = lanes_load(table[14]);
    uint32x4_t y8  = lanes_load(table[16]), y9  = lanes_load(table[18]);
    uint32x4_t y10 = lanes_load(table[20]), y11 = lanes_load(table[22]);
    uint64x2_t s0  = vld1q_u64(&stable[0][ 0]), s1  = vld1q_u64(&stable[0][ 2]);
    uint64x2_t s2  = vld1q_u64(&stable[0][ 4]), s3  = vld1q_u64(&stable[0][ 6]);
    uint64x2_t s4  = vld1q_u64(&stable[0][ 8]), s5  = vld1q_u64(&stable[0][10]);
    const uint32_t (*row)[2] = table + LIMBS_683;
    const uint64_t (*srow)[12] = stable + 1;
    for (uint32_t e = 1; e < ENTRIES; ++e, row += LIMBS_683, ++srow) {
        uint32x4_t m = vceqq_u32(wanted, idx);
        idx = vaddq_u32(idx, one);
        y0  = vbslq_u32(m, lanes_load(row[ 0]), y0);  y1  = vbslq_u32(m, lanes_load(row[ 2]), y1);
        y2  = vbslq_u32(m, lanes_load(row[ 4]), y2);  y3  = vbslq_u32(m, lanes_load(row[ 6]), y3);
        y4  = vbslq_u32(m, lanes_load(row[ 8]), y4);  y5  = vbslq_u32(m, lanes_load(row[10]), y5);
        y6  = vbslq_u32(m, lanes_load(row[12]), y6);  y7  = vbslq_u32(m, lanes_load(row[14]), y7);
        y8  = vbslq_u32(m, lanes_load(row[16]), y8);  y9  = vbslq_u32(m, lanes_load(row[18]), y9);
        y10 = vbslq_u32(m, lanes_load(row[20]), y10); y11 = vbslq_u32(m, lanes_load(row[22]), y11);
        uint64x2_t sm = vceqq_u64(swanted, sidx);
        sidx = vaddq_u64(sidx, sone);
        s0  = vbslq_u64(sm, vld1q_u64(&(*srow)[ 0]), s0); s1  = vbslq_u64(sm, vld1q_u64(&(*srow)[ 2]), s1);
        s2  = vbslq_u64(sm, vld1q_u64(&(*srow)[ 4]), s2); s3  = vbslq_u64(sm, vld1q_u64(&(*srow)[ 6]), s3);
        s4  = vbslq_u64(sm, vld1q_u64(&(*srow)[ 8]), s4); s5  = vbslq_u64(sm, vld1q_u64(&(*srow)[10]), s5);
    }
    vst1q_u32(dst[ 0], y0);  vst1q_u32(dst[ 2], y1);  vst1q_u32(dst[ 4], y2);  vst1q_u32(dst[ 6], y3);
    vst1q_u32(dst[ 8], y4);  vst1q_u32(dst[10], y5);  vst1q_u32(dst[12], y6);  vst1q_u32(dst[14], y7);
    vst1q_u32(dst[16], y8);  vst1q_u32(dst[18], y9);  vst1q_u32(dst[20], y10); vst1q_u32(dst[22], y11);
    vst1q_u64(&sdst[ 0], s0); vst1q_u64(&sdst[ 2], s1); vst1q_u64(&sdst[ 4], s2);
    vst1q_u64(&sdst[ 6], s3); vst1q_u64(&sdst[ 8], s4); vst1q_u64(&sdst[10], s5);
}

static void lanes_lookup(lanes_num dst, const uint32_t (*table)[2], uint32_t d0, uint32_t d1, int n) {
    if (n == LIMBS_1024) lanes_lookup_1024(dst, table, d0, d1); else lanes_lookup_683(dst, table, d0, d1);
}

/* One limb of a little-endian number, starting at `bit` */
static uint32_t lanes_limb(const uint64_t *v, int words, int bit) {
    if (bit / 64 >= words) return 0;
    uint64_t low = v[bit / 64] >> (bit % 64), next = bit / 64 + 1 < words ? v[bit / 64 + 1] : 0;
    return (uint32_t)(low | (next << 1) << (63 - bit % 64)) & ((1u << LIMB) - 1);
}

/* Simultaneous 3-prime exponentiation: NEON (p1, p2) interleaved with scalar 64-bit (p3). */
static void lanes_power_3prime(lanes_num r0, lanes_num r1, const uint64_t m[32], const lanes_pair *p, const scalar_prime *sp, int bits, lanes_work *w) {
    /* Horner reduction for NEON (p1, p2) */
    int pieces = (2048 + LIMBS_683 * LIMB - 1) / (LIMBS_683 * LIMB);
    memset(w->x, 0, sizeof(w->x));
    for (int piece = pieces - 1; piece >= 0; --piece) {
        for (int i = 0; i < LIMBS_683; ++i) for (int l = 0; l < 2; ++l) w->x[i][l] += lanes_limb(m, 32, (piece * LIMBS_683 + i) * LIMB);
        lanes_carries c = { vdupq_n_u64(0), vdupq_n_u64(0), vdupq_n_u64(0) };
        for (int i = 0; i < LIMBS_683 - 1; ++i) vst1_u32(w->x[i], vmovn_u64(lanes_carry(&c, vmovl_u32(vld1_u32(w->x[i])))));
        vst1_u32(w->x[LIMBS_683 - 1], vmovn_u64(vaddq_u64(vaddq_u64(vmovl_u32(vld1_u32(w->x[LIMBS_683 - 1])), c.first), c.second)));
        lanes_mul_683(w->x, w->x, p->square, p);
    }
    /* Horner reduction for scalar p3 */
    memset(w->sx, 0, sizeof(w->sx));
    memcpy(w->sx, m + 22, 10 * sizeof(uint64_t));
    scalar_mul_683(w->sx, w->sx, sp->square, sp);
    for (int piece = 1; piece >= 0; --piece) {
        const uint64_t *chunk = m + piece * SCALAR_LIMBS;
        uint64_t carry = 0;
        for (int i = 0; i < SCALAR_LIMBS; ++i) {
            unsigned __int128 s = (unsigned __int128)w->sx[i] + chunk[i] + carry;
            w->sx[i] = (uint64_t)s; carry = (uint64_t)(s >> 64);
        }
        uint64_t msk = 0 - carry;
        carry = 0;
        for (int i = 0; i < SCALAR_LIMBS; ++i) {
            unsigned __int128 s = (unsigned __int128)w->sx[i] + (sp->one[i] & msk) + carry;
            w->sx[i] = (uint64_t)s; carry = (uint64_t)(s >> 64);
        }
        scalar_mul_683(w->sx, w->sx, sp->square, sp);
    }
    /* Precompute both 32-entry tables simultaneously, packed at stride LIMBS_683 (no dead limbs). */
    size_t row_bytes = (size_t)LIMBS_683 * 2 * sizeof(uint32_t);
    lanes_reverse(w->y, w->x, LIMBS_683);
    memcpy(w->table, p->one, row_bytes);
    memcpy(w->table + LIMBS_683, w->x, row_bytes);
    memset(w->stable, 0, sizeof(w->stable));
    memcpy(w->stable[0], sp->one, SCALAR_LIMBS * sizeof(uint64_t));
    memcpy(w->stable[1], w->sx, SCALAR_LIMBS * sizeof(uint64_t));
    for (int i = 2; i < ENTRIES; ++i) {
        if (i & 1) lanes_mul_683_p3_rev(w->table + i * LIMBS_683, w->table + (i - 1) * LIMBS_683, w->y, p, w->stable[i], w->stable[i - 1], w->stable[1], sp);
        else lanes_sqr_683_p3(w->table + i * LIMBS_683, w->table + (i / 2) * LIMBS_683, p, w->stable[i], w->stable[i / 2], sp);
    }
    for (int e = 0; e < ENTRIES; ++e) lanes_reverse_inplace(w->table + e * LIMBS_683, LIMBS_683);
    /* Simultaneous 5-bit fixed-window exponentiation */
    int top = (bits - 1) / WINDOW * WINDOW;
    lanes_lookup_683_p3(w->y, w->sx, w->table, w->stable,
        lanes_limb(p->exponent[0], 17, top) % ENTRIES,
        lanes_limb(p->exponent[1], 17, top) % ENTRIES,
        lanes_limb(sp->exponent, SCALAR_LIMBS, top) % ENTRIES);
    lanes_reverse(w->x, w->y, LIMBS_683);
    for (int bit = top - WINDOW; bit >= 0; bit -= WINDOW) {
        for (int i = 0; i < WINDOW; ++i) lanes_sqr_683_p3(w->x, w->x, p, w->sx, w->sx, sp);
        lanes_lookup_683_p3(w->y, w->sy, w->table, w->stable,
            lanes_limb(p->exponent[0], 17, bit) % ENTRIES,
            lanes_limb(p->exponent[1], 17, bit) % ENTRIES,
            lanes_limb(sp->exponent, SCALAR_LIMBS, bit) % ENTRIES);
        lanes_mul_683_p3_rev(w->x, w->x, w->y, p, w->sx, w->sx, w->sy, sp);
    }
    lanes_reverse(w->y, p->share, LIMBS_683);
    lanes_mul_683_p3_rev(r0, w->x, w->y, p, w->sy, w->sx, sp->share, sp);
    memset(r1, 0, sizeof(lanes_num));
    for (int l = 0; l < LIMBS_683; ++l) r1[l][0] = lanes_limb(w->sy, SCALAR_LIMBS, l * LIMB);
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
    size_t row_bytes = (size_t)n * 2 * sizeof(uint32_t);
    memcpy(w->table, p->one, row_bytes);
    memcpy(w->table + n, w->x, row_bytes);
    for (int i = 2; i < ENTRIES; ++i) {
        if (i & 1) lanes_mul(w->table + i * n, w->table + (i - 1) * n, w->table + n, p, n);
        else lanes_sqr(w->table + i * n, w->table + (i / 2) * n, p, n);
    }
    int top = (bits - 1) / WINDOW * WINDOW;
    lanes_lookup(w->x, w->table,
        lanes_limb(p->exponent[0], 17, top) % ENTRIES,
        lanes_limb(p->exponent[1], 17, top) % ENTRIES, n);
    for (int bit = top - WINDOW; bit >= 0; bit -= WINDOW) {
        for (int i = 0; i < WINDOW; ++i) lanes_sqr(w->x, w->x, p, n);
        lanes_lookup(w->y, w->table,
            lanes_limb(p->exponent[0], 17, bit) % ENTRIES,
            lanes_limb(p->exponent[1], 17, bit) % ENTRIES, n);
        lanes_mul(w->x, w->x, w->y, p, n);
    }
    /* `share` is not in Montgomery form, so this also leaves it */
    lanes_mul(r, w->x, p->share, p, n);
}
#endif
#endif
