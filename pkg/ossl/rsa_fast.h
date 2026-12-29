/* Faster PKCS#1 v1.5 signatures for RSA-2048 keys.
 *
 * Uses NEON/scalar-64 arithmetic from rsa_lanes.h on AArch64, and OpenSSL's direct constant-time
 * Montgomery exponentiation (BN_mod_exp_mont_consttime_x2 / BN_mod_exp_mont_consttime) elsewhere.
 * OpenSSL reads and holds the keys, supplies random blinding seeds and provides Montgomery
 * multiplication for blinding and public-key checks. Every signature is checked against the
 * public key before release. A caller that gets 0 signs with OpenSSL instead. */
#ifndef BLODMTA_RSA_FAST_H
#define BLODMTA_RSA_FAST_H
#include "rsa_lanes.h"
#if defined(__ORDER_LITTLE_ENDIAN__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__ && defined(__SIZEOF_INT128__)
#define RSA_FAST 1
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

enum { FAST_BLIND_LIMIT = 256 };

/* The values of one key. Never changes once made, so signers can share it. */
typedef struct {
    int primes, bits;
    uint64_t pub_e;
#ifdef RSA_LANES
    int limbs;
    lanes_pair pair;
    scalar_prime scalar3;
#else
    BIGNUM *p[3];          /* prime factors, BN_FLG_CONSTTIME */
    BIGNUM *d[3];          /* CRT exponents d mod (p_i - 1), BN_FLG_CONSTTIME */
    BIGNUM *share_mont[3]; /* ((n / p_i)^-1 mod p_i) * R_{p_i} mod p_i, BN_FLG_CONSTTIME */
    BN_MONT_CTX *pmont[3]; /* Montgomery contexts for each prime */
#endif
    uint64_t n[33];
    uint64_t others[3][32];  /* n divided by each prime */
    BIGNUM *modulus, *modulus_ct, *exponent;
    BN_MONT_CTX *mont;
} fast_key;

/* What one signature at a time needs. */
typedef struct {
    BN_CTX *ctx;
    BIGNUM *blind_a, *blind_ai;
    BIGNUM *m_orig, *m, *s, *check;
    unsigned blind_uses;
    pid_t blind_pid;
#ifdef RSA_LANES
    lanes_work work;
    lanes_num part[2];
#else
    BIGNUM *a[3], *r[3];
    uint64_t part_w[3][17];
#endif
    uint64_t in[32], sum[34], term[34];
} fast_state;

#ifndef RSA_FAST_FAULT
#define RSA_FAST_FAULT(state) ((void)0)
#endif

#ifndef RSA_FAST_VERIFY_FAULT
#define RSA_FAST_VERIFY_FAULT(sig) ((void)(sig))
#endif

static void fast_key_free(fast_key *k) {
    if (!k) return;
#ifndef RSA_LANES
    for (int i = 0; i < 3; ++i) {
        BN_clear_free(k->p[i]);
        BN_clear_free(k->d[i]);
        BN_clear_free(k->share_mont[i]);
        BN_MONT_CTX_free(k->pmont[i]);
    }
#endif
    BN_free(k->modulus); BN_free(k->modulus_ct); BN_free(k->exponent); BN_MONT_CTX_free(k->mont);
    OPENSSL_clear_free(k, sizeof(*k));
}

static void fast_state_free(fast_state *s) {
    if (!s) return;
#ifndef RSA_LANES
    for (int i = 0; i < 3; ++i) {
        BN_clear_free(s->a[i]);
        BN_clear_free(s->r[i]);
    }
#endif
    BN_clear_free(s->blind_a); BN_clear_free(s->blind_ai);
    BN_clear_free(s->m_orig); BN_clear_free(s->m); BN_clear_free(s->s); BN_clear_free(s->check);
    BN_CTX_free(s->ctx);
    OPENSSL_clear_free(s, sizeof(*s));
}

#ifdef RSA_LANES
static int fast_put(lanes_num out, int lane, int limbs, const BIGNUM *v, int reversed) {
    uint64_t words[17] = { 0 };
    int ok = BN_bn2lebinpad(v, (unsigned char *)words, sizeof(words)) >= 0;
    if (ok) {
        for (int i = 0; i < limbs; ++i) out[reversed ? limbs - 1 - i : i][lane] = lanes_limb(words, 17, i * LIMB);
    }
    OPENSSL_cleanse(words, sizeof(words));
    return ok;
}

/* Fills in one lane. `other` is n divided by the prime. */
static int fast_lane(lanes_pair *out, int lane, int limbs, const BIGNUM *prime, const BIGNUM *exponent, const BIGNUM *other, BN_CTX *ctx) {
    BN_CTX_start(ctx);
    BIGNUM *r = BN_CTX_get(ctx), *t = BN_CTX_get(ctx), *u = BN_CTX_get(ctx), *p = BN_CTX_get(ctx);
    int ok = p != NULL && BN_copy(p, prime) != NULL;
    if (ok) { BN_set_flags(p, BN_FLG_CONSTTIME); BN_set_flags(t, BN_FLG_CONSTTIME); BN_set_flags(u, BN_FLG_CONSTTIME); }
    ok = ok && BN_set_bit(r, limbs * LIMB)
        && BN_nnmod(t, r, p, ctx) && fast_put(out->one, lane, limbs, t, 0)
        && BN_mod_mul(u, t, t, p, ctx) && fast_put(out->square, lane, limbs, u, 0)
        && fast_put(out->modulus_rev, lane, limbs, p, 1)
        && BN_mod_inverse(t, p, r, ctx) && BN_sub(t, r, t) && fast_put(out->inverse_rev, lane, limbs, t, 1)
        && BN_nnmod(t, other, p, ctx) && BN_mod_inverse(u, t, p, ctx) && fast_put(out->share, lane, limbs, u, 0)
        && BN_bn2lebinpad(exponent, (unsigned char *)out->exponent[lane], sizeof(out->exponent[lane])) >= 0;
    if (r) BN_clear(r);
    if (t) BN_clear(t);
    if (u) BN_clear(u);
    if (p) BN_clear(p);
    BN_CTX_end(ctx);
    return ok;
}

/* Fills in the 64-bit scalar representation for the 3rd prime of a 3-prime key. */
static int fast_scalar(scalar_prime *out, const BIGNUM *prime, const BIGNUM *exponent, const BIGNUM *other, BN_CTX *ctx) {
    BN_CTX_start(ctx);
    BIGNUM *r = BN_CTX_get(ctx), *t = BN_CTX_get(ctx), *u = BN_CTX_get(ctx), *p = BN_CTX_get(ctx);
    int ok = p != NULL && BN_copy(p, prime) != NULL;
    if (ok) { BN_set_flags(p, BN_FLG_CONSTTIME); BN_set_flags(t, BN_FLG_CONSTTIME); BN_set_flags(u, BN_FLG_CONSTTIME); }
    ok = ok && BN_set_bit(r, SCALAR_LIMBS * 64)
        && BN_nnmod(t, r, p, ctx) && BN_bn2lebinpad(t, (unsigned char *)out->one, sizeof(out->one)) >= 0
        && BN_mod_mul(u, t, t, p, ctx) && BN_bn2lebinpad(u, (unsigned char *)out->square, sizeof(out->square)) >= 0
        && BN_bn2lebinpad(p, (unsigned char *)out->modulus, sizeof(out->modulus)) >= 0
        && BN_nnmod(t, other, p, ctx) && BN_mod_inverse(u, t, p, ctx) && BN_bn2lebinpad(u, (unsigned char *)out->share, sizeof(out->share)) >= 0
        && BN_bn2lebinpad(exponent, (unsigned char *)out->exponent, sizeof(out->exponent)) >= 0;
    if (ok) {
        uint64_t inv = 1, n0 = out->modulus[0];
        for (int i = 0; i < 6; ++i) inv *= 2 - n0 * inv;
        out->n0_inv = 0 - inv;
    }
    if (r) BN_clear(r);
    if (t) BN_clear(t);
    if (u) BN_clear(u);
    if (p) BN_clear(p);
    BN_CTX_end(ctx);
    return ok;
}
#else
/* Fills in the OpenSSL BN representation for one prime of the portable fast path. */
static int fast_portable_prime(fast_key *k, int i, const BIGNUM *prime, const BIGNUM *exponent, const BIGNUM *other, BN_CTX *ctx) {
    BN_CTX_start(ctx);
    BIGNUM *t = BN_CTX_get(ctx), *u = BN_CTX_get(ctx);
    int ok = u != NULL
        && (k->p[i] = BN_dup(prime)) != NULL
        && (k->d[i] = BN_dup(exponent)) != NULL
        && (k->share_mont[i] = BN_new()) != NULL
        && (k->pmont[i] = BN_MONT_CTX_new()) != NULL;
    if (ok) {
        BN_set_flags(k->p[i], BN_FLG_CONSTTIME);
        BN_set_flags(k->d[i], BN_FLG_CONSTTIME);
        BN_set_flags(k->share_mont[i], BN_FLG_CONSTTIME);
        BN_set_flags(t, BN_FLG_CONSTTIME);
        BN_set_flags(u, BN_FLG_CONSTTIME);
        ok = BN_MONT_CTX_set(k->pmont[i], k->p[i], ctx)
            && BN_nnmod(t, other, k->p[i], ctx)
            && BN_mod_inverse(u, t, k->p[i], ctx) != NULL
            && BN_to_montgomery(k->share_mont[i], u, k->pmont[i], ctx);
    }
    if (t) BN_clear(t);
    if (u) BN_clear(u);
    BN_CTX_end(ctx);
    return ok;
}
#endif

/* out = base^e mod n, specializing e=65537 and e=3 and falling back to OpenSSL otherwise.
 * `out` must not alias `base`, and `0 <= base < n`. */
static int fast_pub_exp(const fast_key *k, fast_state *s, BIGNUM *out, const BIGNUM *base) {
    if (k->pub_e == 65537u) {
        if (!BN_to_montgomery(out, base, k->mont, s->ctx)) return 0;
        for (int i = 0; i < 16; ++i) {
            if (!BN_mod_mul_montgomery(out, out, out, k->mont, s->ctx)) return 0;
        }
        /* Multiplying Montgomery-form `out` by normal-form `base` exits Montgomery form directly. */
        return BN_mod_mul_montgomery(out, out, base, k->mont, s->ctx);
    }
    if (k->pub_e == 3u) {
        return BN_to_montgomery(out, base, k->mont, s->ctx)
            && BN_mod_mul_montgomery(out, out, out, k->mont, s->ctx)
            && BN_mod_mul_montgomery(out, out, base, k->mont, s->ctx);
    }
    return BN_mod_exp_mont(out, base, k->exponent, k->modulus, s->ctx, k->mont);
}

/* Generates a fresh blinding pair (A = r^e * R mod n, Ai = r^-1 * R mod n). */
static int fast_blind_refresh(const fast_key *k, fast_state *s) {
    int ok = 0;
    BN_CTX_start(s->ctx);
    BIGNUM *r = BN_CTX_get(s->ctx);
    if (r) {
        BN_set_flags(r, BN_FLG_CONSTTIME);
        for (int tries = 0; tries < 32; ++tries) {
            if (!BN_priv_rand_range(r, k->modulus)) break;
            if (BN_is_zero(r) || BN_is_one(r)) continue;
            ERR_set_mark();
            if (!BN_mod_inverse(s->blind_ai, r, k->modulus_ct, s->ctx)) {
                ERR_pop_to_mark();
                continue;
            }
            ERR_clear_last_mark();
            if (fast_pub_exp(k, s, s->blind_a, r)
                    && BN_to_montgomery(s->blind_a, s->blind_a, k->mont, s->ctx)
                    && BN_to_montgomery(s->blind_ai, s->blind_ai, k->mont, s->ctx)) {
                s->blind_uses = 0;
                s->blind_pid = getpid();
                ok = 1;
            }
            break;
        }
        BN_clear(r);
    }
    BN_CTX_end(s->ctx);
    if (!ok) {
        BN_clear(s->blind_a);
        BN_clear(s->blind_ai);
        s->blind_uses = FAST_BLIND_LIMIT;
    }
    return ok;
}

/* Advances the Montgomery blinding factors by squaring, refreshing every FAST_BLIND_LIMIT uses or on PID change. */
static int fast_blind_next(const fast_key *k, fast_state *s) {
    pid_t pid = getpid();
    if (s->blind_uses >= FAST_BLIND_LIMIT || s->blind_pid != pid) {
        if (!fast_blind_refresh(k, s)) return 0;
    } else if (s->blind_uses > 0) {
        if (!BN_mod_mul_montgomery(s->blind_a, s->blind_a, s->blind_a, k->mont, s->ctx)
                || !BN_mod_mul_montgomery(s->blind_ai, s->blind_ai, s->blind_ai, k->mont, s->ctx)) {
            BN_clear(s->blind_a);
            BN_clear(s->blind_ai);
            s->blind_uses = FAST_BLIND_LIMIT;
            return 0;
        }
    }
    ++s->blind_uses;
    return 1;
}

/* NULL for any key this code does not cover. */
static fast_key *fast_key_new(EVP_PKEY *pkey) {
    static const char *const FACTOR[] = { OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2, OSSL_PKEY_PARAM_RSA_FACTOR3, OSSL_PKEY_PARAM_RSA_FACTOR4 };
    static const char *const EXPONENT[] = { OSSL_PKEY_PARAM_RSA_EXPONENT1, OSSL_PKEY_PARAM_RSA_EXPONENT2, OSSL_PKEY_PARAM_RSA_EXPONENT3 };
    BIGNUM *prime[4] = { NULL }, *exponent[3] = { NULL };
    BN_CTX *ctx = BN_CTX_secure_new();
    fast_key *k = OPENSSL_zalloc(sizeof(*k));
    BIGNUM *t = BN_new(), *pm1 = BN_new(), *chk = BN_new();
    int ok = pkey && ctx && k && t && pm1 && chk && EVP_PKEY_get_bits(pkey) == 2048
        && EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &k->modulus)
        && EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &k->exponent)
        && !BN_is_negative(k->modulus) && !BN_is_negative(k->exponent)
        && BN_num_bits(k->modulus) == 2048 && BN_is_odd(k->modulus) && BN_is_odd(k->exponent)
        && BN_num_bits(k->exponent) >= 2 && BN_num_bits(k->exponent) <= 32
        && (k->modulus_ct = BN_dup(k->modulus)) != NULL;
    if (ok) {
        BN_set_flags(k->modulus_ct, BN_FLG_CONSTTIME);
        BN_set_flags(pm1, BN_FLG_CONSTTIME);
        BN_set_flags(chk, BN_FLG_CONSTTIME);
        k->pub_e = BN_get_word(k->exponent);
        while (k->primes < 4) {
            ERR_set_mark();
            if (!EVP_PKEY_get_bn_param(pkey, FACTOR[k->primes], &prime[k->primes])) {
                ERR_pop_to_mark();
                break;
            }
            ERR_clear_last_mark();
            ++k->primes;
        }
        ok = k->primes == 2 || k->primes == 3;
    }
    if (ok) {
#ifdef RSA_LANES
        k->limbs = k->primes == 2 ? LIMBS_1024 : LIMBS_683;
#endif
        k->bits = k->primes == 2 ? 1024 : 685;
        ok = BN_one(t);
    }
    for (int i = 0; ok && i < k->primes; ++i) {
        ok = !BN_is_negative(prime[i]) && BN_num_bits(prime[i]) <= k->bits && BN_num_bits(prime[i]) >= 600 && BN_is_odd(prime[i])
            && EVP_PKEY_get_bn_param(pkey, EXPONENT[i], &exponent[i])
            && !BN_is_negative(exponent[i]) && !BN_is_zero(exponent[i]) && BN_num_bits(exponent[i]) <= k->bits;
        if (ok) {
            BN_set_flags(prime[i], BN_FLG_CONSTTIME);
            BN_set_flags(exponent[i], BN_FLG_CONSTTIME);
            ok = BN_sub(pm1, prime[i], BN_value_one())
                && BN_cmp(exponent[i], pm1) < 0
                && BN_mod_mul(chk, k->exponent, exponent[i], pm1, ctx)
                && BN_is_one(chk)
                && BN_mul(t, t, prime[i], ctx);
        }
    }
    ok = ok && BN_cmp(t, k->modulus) == 0
        && BN_bn2lebinpad(k->modulus, (unsigned char *)k->n, sizeof(k->n)) >= 0
        && (k->mont = BN_MONT_CTX_new()) != NULL && BN_MONT_CTX_set(k->mont, k->modulus, ctx);
    for (int i = 0; ok && i < k->primes; ++i) {
        ok = BN_one(t);
        for (int j = 0; ok && j < k->primes; ++j) if (j != i) ok = BN_mul(t, t, prime[j], ctx);
        ok = ok && BN_bn2lebinpad(t, (unsigned char *)k->others[i], sizeof(k->others[i])) >= 0;
#ifdef RSA_LANES
        ok = ok && (i < 2 ? fast_lane(&k->pair, i, k->limbs, prime[i], exponent[i], t, ctx)
                          : fast_scalar(&k->scalar3, prime[i], exponent[i], t, ctx));
#else
        ok = ok && fast_portable_prime(k, i, prime[i], exponent[i], t, ctx);
#endif
    }
    for (int i = 0; i < 4; ++i) BN_clear_free(prime[i]);
    for (int i = 0; i < 3; ++i) BN_clear_free(exponent[i]);
    BN_clear_free(t); BN_clear_free(pm1); BN_clear_free(chk); BN_CTX_free(ctx);
    if (!ok) { fast_key_free(k); return NULL; }
    return k;
}

static fast_state *fast_state_new(const fast_key *k) {
    fast_state *s = OPENSSL_zalloc(sizeof(*s));
    int ok = s && (s->ctx = BN_CTX_secure_new())
        && (s->blind_a = BN_new()) && (s->blind_ai = BN_new())
        && (s->m_orig = BN_new()) && (s->m = BN_new()) && (s->s = BN_new()) && (s->check = BN_new());
#ifndef RSA_LANES
    for (int i = 0; ok && i < k->primes; ++i) {
        ok = (s->a[i] = BN_new()) != NULL && (s->r[i] = BN_new()) != NULL;
        if (ok) {
            BN_set_flags(s->a[i], BN_FLG_CONSTTIME);
            BN_set_flags(s->r[i], BN_FLG_CONSTTIME);
        }
    }
#endif
    if (ok) {
        BN_set_flags(s->blind_a, BN_FLG_CONSTTIME);
        BN_set_flags(s->blind_ai, BN_FLG_CONSTTIME);
        BN_set_flags(s->m, BN_FLG_CONSTTIME);
        s->blind_uses = FAST_BLIND_LIMIT;
        if (fast_blind_refresh(k, s)) return s;
    }
    fast_state_free(s);
    return NULL;
}

/* Prevent compilers from folding a 0/1 borrow bit into a secret-dependent branch. */
static inline uint64_t fast_ct_mask(uint64_t bit) {
    volatile uint64_t v = bit;
    return 0 - v;
}

/* Recombines CRT parts into out[32] < n in constant time, given part_w[i][0..pwords-1]. */
static inline void fast_recombine_words(const fast_key *k, fast_state *s, const uint64_t part_w[3][17], int pwords, int owords, int rounds, uint64_t out[32]) {
    memset(s->sum, 0, sizeof(s->sum));
    for (int i = 0; i < k->primes; ++i) {
        memset(s->term, 0, sizeof(s->term));
        for (int a = 0; a < pwords; ++a) {
            uint64_t carry = 0;
            for (int b = 0; b < owords && a + b < 34; ++b) {
                unsigned __int128 v = (unsigned __int128)part_w[i][a] * k->others[i][b] + s->term[a + b] + carry;
                s->term[a + b] = (uint64_t)v; carry = (uint64_t)(v >> 64);
            }
            if (a + owords < 34) s->term[a + owords] = carry;
        }
        uint64_t carry = 0;
        for (int w = 0; w < 34; ++w) {
            unsigned __int128 v = (unsigned __int128)s->sum[w] + s->term[w] + carry;
            s->sum[w] = (uint64_t)v; carry = (uint64_t)(v >> 64);
        }
    }
    for (int round = 0; round < rounds; ++round) {
        uint64_t borrow = 0;
        for (int w = 0; w < 33; ++w) {
            unsigned __int128 v = (unsigned __int128)s->sum[w] - k->n[w] - borrow;
            s->term[w] = (uint64_t)v; borrow = (uint64_t)(v >> 64) & 1;
        }
        uint64_t keep = fast_ct_mask(borrow);
        for (int w = 0; w < 33; ++w) s->sum[w] = (s->sum[w] & keep) | (s->term[w] & ~keep);
    }
    memcpy(out, s->sum, 32 * sizeof(uint64_t));
    OPENSSL_cleanse(s->sum, sizeof(s->sum));
    OPENSSL_cleanse(s->term, sizeof(s->term));
}

#ifdef RSA_LANES
/* Scrub the stack region used by the NEON/scalar Montgomery kernels (max ~4.1 KiB)
 * once per private operation instead of cleansing inside every inner limb call. */
static __attribute__((noinline)) void fast_scrub_stack(void) {
    uint8_t burn[4608];
    OPENSSL_cleanse(burn, sizeof(burn));
}

/* out = in^d mod n, in constant time. Each prime's part comes back multiplied by its share, so
 * the result is the sum of part * (n / prime), less n as often as it fits. */
static inline int fast_private(const fast_key *k, fast_state *s, uint64_t out[32]) {
    if (k->primes == 3) lanes_power_3prime(s->part[0], s->part[1], s->in, &k->pair, &k->scalar3, k->bits, &s->work);
    else lanes_power(s->part[0], s->in, &k->pair, k->limbs, k->bits, &s->work);
    RSA_FAST_FAULT(s);
    const int pwords = k->primes == 2 ? 17 : 12;
    const int owords = k->primes == 2 ? 17 : 22;
    uint64_t part_w[3][17];
    memset(part_w, 0, sizeof(part_w));
    for (int i = 0; i < k->primes; ++i) {
        unsigned __int128 acc = 0;
        int held = 0, at = 0;
        for (int l = 0; l < k->limbs; ++l) {
            acc += (unsigned __int128)s->part[i / 2][l][i % 2] << held;
            held += LIMB;
            if (held >= 64) { part_w[i][at++] = (uint64_t)acc; acc >>= 64; held -= 64; }
        }
        if (at < pwords) part_w[i][at] = (uint64_t)acc;
    }
    /* each term is below 2.01 n (1.01 n for scalar p3), and there are at most three */
    fast_recombine_words(k, s, part_w, pwords, owords, 6, out);
    OPENSSL_cleanse(part_w, sizeof(part_w));
    OPENSSL_cleanse(&s->work, k->primes == 3 ? sizeof(s->work) : offsetof(lanes_work, stable));
    OPENSSL_cleanse(s->part, sizeof(s->part));
    fast_scrub_stack();
    return 1;
}
#else
/* Portable constant-time RSA-CRT private op using OpenSSL's direct Montgomery exponentiation. */
static int fast_private_bn(const fast_key *k, fast_state *s, const BIGNUM *in_bn, uint64_t out[32]) {
    const int pwords = k->primes == 2 ? 16 : 11;
    const int owords = k->primes == 2 ? 16 : 22;
    int ok = 1;
    for (int i = 0; ok && i < k->primes; ++i) {
        ok = BN_nnmod(s->a[i], in_bn, k->p[i], s->ctx);
    }
    if (ok) {
        if (k->primes == 2) {
            ok = BN_mod_exp_mont_consttime_x2(
                s->r[0], s->a[0], k->d[0], k->p[0], k->pmont[0],
                s->r[1], s->a[1], k->d[1], k->p[1], k->pmont[1], s->ctx);
        } else {
            for (int i = 0; ok && i < 3; ++i) {
                ok = BN_mod_exp_mont_consttime(s->r[i], s->a[i], k->d[i], k->p[i], s->ctx, k->pmont[i]);
            }
        }
    }
    memset(s->part_w, 0, sizeof(s->part_w));
    for (int i = 0; ok && i < k->primes; ++i) {
        ok = BN_mod_mul_montgomery(s->r[i], s->r[i], k->share_mont[i], k->pmont[i], s->ctx)
            && BN_bn2lebinpad(s->r[i], (unsigned char *)s->part_w[i], (int)(pwords * sizeof(uint64_t))) >= 0;
    }
    if (ok) {
        RSA_FAST_FAULT(s);
        /* each r[i] < p[i], so each term < n and sum < primes * n */
        fast_recombine_words(k, s, s->part_w, pwords, owords, k->primes, out);
    }
    for (int i = 0; i < k->primes; ++i) {
        BN_clear(s->a[i]);
        BN_clear(s->r[i]);
    }
    OPENSSL_cleanse(s->part_w, sizeof(s->part_w));
    return ok;
}

static inline int fast_private(const fast_key *k, fast_state *s, uint64_t out[32]) {
    int ok = BN_lebin2bn((const unsigned char *)s->in, sizeof(s->in), s->m) != NULL
        && fast_private_bn(k, s, s->m, out);
    BN_clear(s->m);
    return ok;
}
#endif

static void fast_pkcs1_block(uint8_t block[256], const uint8_t digest[32]) {
    static const uint8_t PREFIX[] = { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 };
    memset(block, 0xff, 256);
    block[0] = 0; block[1] = 1;
    block[256 - 32 - sizeof(PREFIX) - 1] = 0;
    memcpy(block + 256 - 32 - sizeof(PREFIX), PREFIX, sizeof(PREFIX));
    memcpy(block + 256 - 32, digest, 32);
}

/* Signs a SHA-256 digest. Returns 1 only for a signature the public key accepts. */
static int fast_sign(const fast_key *k, fast_state *s, const uint8_t digest[32], uint8_t out[256]) {
    uint8_t block[256];
    uint64_t result[32];
    fast_pkcs1_block(block, digest);
    int ok = BN_bin2bn(block, sizeof(block), s->m_orig) != NULL
        && fast_blind_next(k, s)
        && BN_mod_mul_montgomery(s->m, s->m_orig, s->blind_a, k->mont, s->ctx);
#ifdef RSA_LANES
    ok = ok && BN_bn2lebinpad(s->m, (unsigned char *)s->in, sizeof(s->in)) >= 0
        && fast_private(k, s, result);
#else
    ok = ok && fast_private_bn(k, s, s->m, result);
#endif
    if (ok) {
        ok = BN_lebin2bn((const unsigned char *)result, sizeof(result), s->s) != NULL
            && BN_mod_mul_montgomery(s->s, s->s, s->blind_ai, k->mont, s->ctx);
        if (ok) {
            RSA_FAST_VERIFY_FAULT(s->s);
            ok = !BN_is_negative(s->s) && BN_ucmp(s->s, k->modulus) < 0
                && fast_pub_exp(k, s, s->check, s->s)
                && BN_cmp(s->check, s->m_orig) == 0
                && BN_bn2binpad(s->s, out, 256) == 256;
        }
    }
    OPENSSL_cleanse(block, sizeof(block));
    OPENSSL_cleanse(result, sizeof(result));
    OPENSSL_cleanse(s->in, sizeof(s->in));
    BN_clear(s->m_orig);
    BN_clear(s->m);
    BN_clear(s->s);
    BN_clear(s->check);
    return ok;
}
#endif
#endif
