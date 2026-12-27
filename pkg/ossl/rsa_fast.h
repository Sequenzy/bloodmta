/* Faster PKCS#1 v1.5 signatures for RSA-2048 keys, around the arithmetic in rsa_lanes.h.
 *
 * OpenSSL reads and holds the keys, supplies the blinding and checks every signature against
 * the public key before it is released. A caller that gets 0 signs with OpenSSL instead. */
#ifndef BLODMTA_RSA_FAST_H
#define BLODMTA_RSA_FAST_H
#include "rsa_lanes.h"
#ifdef RSA_LANES
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

/* The values of one key. Never changes once made, so signers can share it. */
typedef struct {
    int primes, limbs, bits;
    lanes_pair pair[2];
    uint64_t n[33];
    uint64_t others[3][32];  /* n divided by each prime */
    BIGNUM *modulus, *exponent;
    BN_MONT_CTX *mont;
} fast_key;

/* What one signature at a time needs. */
typedef struct {
    BN_CTX *ctx;
    BN_BLINDING *blinding;
    BIGNUM *m, *s, *check;
    lanes_work work;
    lanes_num part[2];
    uint64_t in[32], sum[34], term[34];
} fast_state;

#ifndef RSA_FAST_FAULT
#define RSA_FAST_FAULT(state) ((void)0)
#endif

static void fast_key_free(fast_key *k) {
    if (!k) return;
    BN_free(k->modulus); BN_free(k->exponent); BN_MONT_CTX_free(k->mont);
    OPENSSL_clear_free(k, sizeof(*k));
}

static void fast_state_free(fast_state *s) {
    if (!s) return;
    BN_BLINDING_free(s->blinding);
    BN_clear_free(s->m); BN_clear_free(s->s); BN_free(s->check);
    BN_CTX_free(s->ctx);
    OPENSSL_clear_free(s, sizeof(*s));
}

static int fast_put(lanes_num out, int lane, int limbs, const BIGNUM *v, int reversed) {
    uint64_t words[17] = { 0 };
    if (BN_bn2lebinpad(v, (unsigned char *)words, sizeof(words)) < 0) return 0;
    for (int i = 0; i < limbs; ++i) out[reversed ? limbs - 1 - i : i][lane] = lanes_limb(words, 17, i * LIMB);
    OPENSSL_cleanse(words, sizeof(words));
    return 1;
}

/* Fills in one lane. `other` is n divided by the prime. */
static int fast_lane(lanes_pair *out, int lane, int limbs, const BIGNUM *prime, const BIGNUM *exponent, const BIGNUM *other, BN_CTX *ctx) {
    BN_CTX_start(ctx);
    BIGNUM *r = BN_CTX_get(ctx), *t = BN_CTX_get(ctx), *u = BN_CTX_get(ctx), *p = BN_CTX_get(ctx);
    int ok = p != NULL && BN_copy(p, prime) != NULL;
    if (ok) { BN_set_flags(p, BN_FLG_CONSTTIME); BN_set_flags(t, BN_FLG_CONSTTIME); }
    ok = ok && BN_set_bit(r, limbs * LIMB)
        && BN_nnmod(t, r, p, ctx) && fast_put(out->one, lane, limbs, t, 0)
        && BN_mod_mul(u, t, t, p, ctx) && fast_put(out->square, lane, limbs, u, 0)
        && fast_put(out->modulus_rev, lane, limbs, p, 1)
        && BN_mod_inverse(t, p, r, ctx) && BN_sub(t, r, t) && fast_put(out->inverse_rev, lane, limbs, t, 1)
        && BN_nnmod(t, other, p, ctx) && BN_mod_inverse(u, t, p, ctx) && fast_put(out->share, lane, limbs, u, 0)
        && BN_bn2lebinpad(exponent, (unsigned char *)out->exponent[lane], sizeof(out->exponent[lane])) >= 0;
    if (p) { BN_clear(r); BN_clear(t); BN_clear(u); BN_clear(p); }
    BN_CTX_end(ctx);
    return ok;
}

/* NULL for any key this code does not cover. */
static fast_key *fast_key_new(EVP_PKEY *pkey) {
    static const char *const FACTOR[] = { OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2, OSSL_PKEY_PARAM_RSA_FACTOR3, OSSL_PKEY_PARAM_RSA_FACTOR4 };
    static const char *const EXPONENT[] = { OSSL_PKEY_PARAM_RSA_EXPONENT1, OSSL_PKEY_PARAM_RSA_EXPONENT2, OSSL_PKEY_PARAM_RSA_EXPONENT3 };
    BIGNUM *prime[4] = { NULL }, *exponent[3] = { NULL };
    BN_CTX *ctx = BN_CTX_secure_new();
    fast_key *k = OPENSSL_zalloc(sizeof(*k));
    BIGNUM *t = BN_new(), *u = BN_new();
    int ok = ctx && k && t && u && EVP_PKEY_get_bits(pkey) == 2048
        && EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &k->modulus)
        && EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &k->exponent)
        && BN_num_bits(k->modulus) == 2048 && BN_is_odd(k->modulus) && BN_is_odd(k->exponent)
        && BN_num_bits(k->exponent) >= 2 && BN_num_bits(k->exponent) <= 32;
    if (ok) {
        while (k->primes < 4 && EVP_PKEY_get_bn_param(pkey, FACTOR[k->primes], &prime[k->primes])) ++k->primes;
        ok = k->primes == 2 || k->primes == 3;
    }
    if (ok) {
        k->limbs = k->primes == 2 ? LIMBS_1024 : LIMBS_683;
        k->bits = k->primes == 2 ? 1024 : 685;
        ok = BN_one(t);
    }
    for (int i = 0; ok && i < k->primes; ++i) {
        ok = BN_num_bits(prime[i]) <= k->bits && BN_num_bits(prime[i]) >= 600 && BN_is_odd(prime[i])
            && EVP_PKEY_get_bn_param(pkey, EXPONENT[i], &exponent[i]) && BN_num_bits(exponent[i]) <= k->bits
            && BN_mul(t, t, prime[i], ctx);
    }
    ok = ok && BN_cmp(t, k->modulus) == 0
        && BN_bn2lebinpad(k->modulus, (unsigned char *)k->n, sizeof(k->n)) >= 0
        && (k->mont = BN_MONT_CTX_new()) != NULL && BN_MONT_CTX_set(k->mont, k->modulus, ctx);
    for (int i = 0; ok && i < k->primes; ++i) {
        ok = BN_one(t);
        for (int j = 0; ok && j < k->primes; ++j) if (j != i) ok = BN_mul(t, t, prime[j], ctx);
        ok = ok && BN_bn2lebinpad(t, (unsigned char *)k->others[i], sizeof(k->others[i])) >= 0
            && fast_lane(&k->pair[i / 2], i % 2, k->limbs, prime[i], exponent[i], t, ctx)
            && (i != 2 || fast_lane(&k->pair[1], 1, k->limbs, prime[i], exponent[i], t, ctx));
    }
    for (int i = 0; i < 4; ++i) BN_clear_free(prime[i]);
    for (int i = 0; i < 3; ++i) BN_clear_free(exponent[i]);
    BN_clear_free(t); BN_clear_free(u); BN_CTX_free(ctx);
    if (!ok) { fast_key_free(k); return NULL; }
    return k;
}

static fast_state *fast_state_new(const fast_key *k) {
    fast_state *s = OPENSSL_zalloc(sizeof(*s));
    if (s && (s->ctx = BN_CTX_secure_new()) && (s->m = BN_new()) && (s->s = BN_new()) && (s->check = BN_new())
            && (s->blinding = BN_BLINDING_create_param(NULL, k->exponent, k->modulus, s->ctx, BN_mod_exp_mont, k->mont))) return s;
    fast_state_free(s);
    return NULL;
}

/* out = in^d mod n, in constant time. Each prime's part comes back multiplied by its share, so
 * the result is the sum of part * (n / prime), less n as often as it fits. */
static void fast_private(const fast_key *k, fast_state *s, uint64_t out[32]) {
    lanes_power(s->part[0], s->in, &k->pair[0], k->limbs, k->bits, &s->work);
    if (k->primes == 3) lanes_power(s->part[1], s->in, &k->pair[1], k->limbs, k->bits, &s->work);
    RSA_FAST_FAULT(s);
    memset(s->sum, 0, sizeof(s->sum));
    for (int i = 0; i < k->primes; ++i) {
        /* the part as 17 words; its limbs can be loose */
        uint64_t part[17] = { 0 };
        unsigned __int128 acc = 0;
        int held = 0, at = 0;
        for (int l = 0; l < k->limbs; ++l) {
            acc += (unsigned __int128)s->part[i / 2][l][i % 2] << held;
            held += LIMB;
            if (held >= 64) { part[at++] = (uint64_t)acc; acc >>= 64; held -= 64; }
        }
        if (at < 17) part[at] = (uint64_t)acc;
        memset(s->term, 0, sizeof(s->term));
        for (int a = 0; a < 17; ++a) {
            uint64_t carry = 0;
            for (int b = 0; b < 32 && a + b < 34; ++b) {
                unsigned __int128 v = (unsigned __int128)part[a] * k->others[i][b] + s->term[a + b] + carry;
                s->term[a + b] = (uint64_t)v; carry = (uint64_t)(v >> 64);
            }
            if (a + 32 < 34) s->term[a + 32] = carry;
        }
        uint64_t carry = 0;
        for (int w = 0; w < 34; ++w) { unsigned __int128 v = (unsigned __int128)s->sum[w] + s->term[w] + carry; s->sum[w] = (uint64_t)v; carry = (uint64_t)(v >> 64); }
        OPENSSL_cleanse(part, sizeof(part));
    }
    /* each term is below 1.01 n, and there are at most three */
    for (int round = 0; round < 6; ++round) {
        uint64_t borrow = 0;
        for (int w = 0; w < 33; ++w) { unsigned __int128 v = (unsigned __int128)s->sum[w] - k->n[w] - borrow; s->term[w] = (uint64_t)v; borrow = (uint64_t)(v >> 64) & 1; }
        uint64_t keep = 0 - borrow;
        for (int w = 0; w < 33; ++w) s->sum[w] = (s->sum[w] & keep) | (s->term[w] & ~keep);
    }
    memcpy(out, s->sum, 32 * sizeof(uint64_t));
    OPENSSL_cleanse(&s->work, sizeof(s->work));
    OPENSSL_cleanse(s->part, sizeof(s->part));
    OPENSSL_cleanse(s->sum, sizeof(s->sum));
    OPENSSL_cleanse(s->term, sizeof(s->term));
}

/* Signs a SHA-256 digest. Returns 1 only for a signature the public key accepts. */
static int fast_sign(const fast_key *k, fast_state *s, const uint8_t digest[32], uint8_t out[256]) {
    static const uint8_t PREFIX[] = { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 };
    uint8_t block[256], made[256];
    uint64_t result[32];
    memset(block, 0xff, sizeof(block));
    block[0] = 0; block[1] = 1;
    block[256 - 32 - sizeof(PREFIX) - 1] = 0;
    memcpy(block + 256 - 32 - sizeof(PREFIX), PREFIX, sizeof(PREFIX));
    memcpy(block + 256 - 32, digest, 32);
    /* The blinding factor squares itself on every use and is made afresh every 32. */
    int ok = BN_bin2bn(block, sizeof(block), s->m) != NULL
        && BN_BLINDING_convert_ex(s->m, NULL, s->blinding, s->ctx)
        && BN_bn2lebinpad(s->m, (unsigned char *)s->in, sizeof(s->in)) >= 0;
    if (ok) {
        fast_private(k, s, result);
        ok = BN_lebin2bn((const unsigned char *)result, sizeof(result), s->s) != NULL
            && BN_BLINDING_invert_ex(s->s, NULL, s->blinding, s->ctx)
            && BN_mod_exp_mont(s->check, s->s, k->exponent, k->modulus, s->ctx, k->mont)
            && BN_bn2binpad(s->check, made, sizeof(made)) == (int)sizeof(made)
            && CRYPTO_memcmp(made, block, sizeof(block)) == 0
            && BN_bn2binpad(s->s, out, 256) == 256;
    }
    OPENSSL_cleanse(result, sizeof(result));
    OPENSSL_cleanse(s->in, sizeof(s->in));
    BN_clear(s->m);
    return ok;
}
#endif
#endif
