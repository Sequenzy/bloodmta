/* Compares the fast RSA-2048 signer with OpenSSL, bit for bit. Run by tests/test_rsa.py. */
#include <pthread.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

/* Fault injection hooks for private CRT shares and public-key verification. */
static __thread int fault __attribute__((unused));
static __thread int verify_fault __attribute__((unused));

#include "../pkg/ossl/rsa_lanes.h"
#ifdef RSA_LANES
#define RSA_FAST_FAULT(state) do { \
    if (fault) (state)->part[fault > 100][fault % LIMBS_683][fault > 100 ? 0 : fault % 2] ^= 1u << (fault % LIMB); \
} while (0)
#else
#define RSA_FAST_FAULT(state) do { \
    if (fault) (state)->part_w[fault > 100 ? 2 : fault % 2][fault % 11] ^= 1ull << (fault % 64); \
} while (0)
#endif

#define RSA_FAST_VERIFY_FAULT(sig) do { \
    if (verify_fault) { \
        int _bit = (verify_fault - 1) % 2040; \
        if (BN_is_bit_set((sig), _bit)) BN_clear_bit((sig), _bit); \
        else BN_set_bit((sig), _bit); \
    } \
} while (0)

#include "../pkg/ossl/ossl_shim.c"

extern int64_t blodmta_rsa_verify_der(const uint8_t *der, size_t der_len,
                                      const uint8_t *digest, size_t digest_len,
                                      const uint8_t *sig, size_t sig_len);

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

static EVP_PKEY *generate(unsigned bits, unsigned primes, unsigned long e) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *key = NULL;
    BIGNUM *x = BN_new();
    CHECK(BN_set_word(x, e) && EVP_PKEY_keygen_init(c) == 1 && EVP_PKEY_CTX_set_rsa_keygen_bits(c, (int)bits) == 1
        && EVP_PKEY_CTX_set_rsa_keygen_primes(c, (int)primes) == 1 && EVP_PKEY_CTX_set1_rsa_keygen_pubexp(c, x) == 1);
    CHECK(EVP_PKEY_keygen(c, &key) == 1);
    BN_free(x); EVP_PKEY_CTX_free(c);
    return key;
}

static uint64_t load(EVP_PKEY *key, int64_t bits) {
    BIO *b = BIO_new(BIO_s_mem()); char *pem; uint64_t raw = 0;
    CHECK(PEM_write_bio_PrivateKey(b, key, NULL, NULL, 0, NULL, NULL) == 1);
    long len = BIO_get_mem_data(b, &pem);
    CHECK(blodmta_rsa_load((uint8_t *)pem, (size_t)len, 1, &raw) == bits && raw);
    BIO_free(b);
    return raw;
}

static int64_t try_load_pem(EVP_PKEY *key, uint32_t is_private, uint64_t *raw_out) {
    BIO *b = BIO_new(BIO_s_mem()); char *pem;
    if (is_private) CHECK(PEM_write_bio_PrivateKey(b, key, NULL, NULL, 0, NULL, NULL) == 1);
    else CHECK(PEM_write_bio_PUBKEY(b, key) == 1);
    long len = BIO_get_mem_data(b, &pem);
    int64_t rc = blodmta_rsa_load((uint8_t *)pem, (size_t)len, is_private, raw_out);
    BIO_free(b);
    return rc;
}

static void plain(EVP_PKEY *key, const uint8_t digest[32], uint8_t *out, size_t size) {
    EVP_PKEY_CTX *c = context(key, 1); size_t len = size;
    CHECK(c && EVP_PKEY_sign(c, out, &len, digest, 32) == 1 && len == size);
    EVP_PKEY_CTX_free(c);
}

#ifdef RSA_FAST
static void check_raw_input(const fast_key *k, fast_state *s, const BIGNUM *d, const BIGNUM *m_in,
                            BIGNUM *m, BIGNUM *want, BIGNUM *got, BN_CTX *ctx) {
    uint64_t out[32];
    CHECK(BN_nnmod(m, m_in, k->modulus, ctx));
    CHECK(BN_bn2lebinpad(m, (unsigned char *)s->in, 256) == 256);
    CHECK(fast_private(k, s, out));
    CHECK(BN_lebin2bn((unsigned char *)out, 256, got) && BN_mod_exp(want, m, d, k->modulus, ctx));
    CHECK(BN_cmp(got, k->modulus) < 0 && BN_cmp(got, want) == 0);
}

/* The bare private operation against BN_mod_exp, including boundary-limb, carry-boundary,
 * all-0/all-1, CRT-factor-boundary, and randomized inputs no padded block can have. */
static void raw_operation(EVP_PKEY *key, const fast_key *k, fast_state *s, int random) {
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *d = NULL, *m = BN_new(), *cand = BN_new(), *want = BN_new(), *got = BN_new();
    BIGNUM *p1 = NULL, *p2 = NULL, *p3 = NULL, *prod = BN_new();
    CHECK(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_D, &d));
    CHECK(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_FACTOR1, &p1));
    CHECK(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_FACTOR2, &p2));
    if (k->primes == 3) CHECK(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_FACTOR3, &p3));

    /* Small values and top of modulus */
    for (unsigned long v = 0; v < 3; ++v) {
        CHECK(BN_set_word(cand, v));
        check_raw_input(k, s, d, cand, m, want, got, ctx);
        CHECK(BN_copy(cand, k->modulus) && BN_sub_word(cand, v + 1));
        check_raw_input(k, s, d, cand, m, want, got, ctx);
    }

    /* Prime-factor boundaries: p_i - 1, p_i, p_i + 1 (and p1*p2 +/- 1 for 3-prime) */
    const BIGNUM *factors[4] = { p1, p2, p3, NULL };
    int nf = k->primes;
    if (k->primes == 3) { CHECK(BN_mul(prod, p1, p2, ctx)); factors[3] = prod; nf = 4; }
    for (int f = 0; f < nf; ++f) {
        for (int delta = -1; delta <= 1; ++delta) {
            CHECK(BN_copy(cand, factors[f]));
            if (delta < 0) CHECK(BN_sub_word(cand, 1));
            else if (delta > 0) CHECK(BN_add_word(cand, 1));
            check_raw_input(k, s, d, cand, m, want, got, ctx);
        }
    }

    /* Limb & Horner chunk carry boundaries (29-bit NEON limbs, 64-bit scalar limbs, R=2^696/2^704/2^1044) */
    static const int BOUNDARY_BITS[] = { 29, 58, 64, 128, 640, 683, 685, 696, 704, 1024, 1044, 1392, 1408, 2040, 2047 };
    for (size_t i = 0; i < sizeof(BOUNDARY_BITS) / sizeof(BOUNDARY_BITS[0]); ++i) {
        int b = BOUNDARY_BITS[i];
        BN_zero(cand);
        CHECK(BN_set_bit(cand, b));
        check_raw_input(k, s, d, cand, m, want, got, ctx);         /* 2^b */
        CHECK(BN_sub_word(cand, 1));
        check_raw_input(k, s, d, cand, m, want, got, ctx);         /* 2^b - 1 (all-1s prefix) */
        CHECK(BN_add_word(cand, 2));
        check_raw_input(k, s, d, cand, m, want, got, ctx);         /* 2^b + 1 */
    }

    /* Alternating all-1 / all-0 64-bit words and 29-bit limbs (forces max carry chains in Horner & CRT) */
    uint64_t pat[32];
    for (int phase = 0; phase < 4; ++phase) {
        memset(pat, 0, sizeof(pat));
        if (phase < 2) {
            for (int w = 0; w < 32; ++w) pat[w] = ((w & 1) == phase) ? ~0ull : 0ull;
        } else {
            /* Alternating 29-bit limbs = 0x1fffffff / 0 */
            for (int bit = 0; bit < 2047; ++bit) {
                if (((bit / 29) & 1) == (phase - 2)) pat[bit / 64] |= 1ull << (bit % 64);
            }
        }
        pat[31] &= (1ull << 63) - 1; /* ensure < 2^2047 < n */
        CHECK(BN_lebin2bn((unsigned char *)pat, 256, cand) != NULL);
        check_raw_input(k, s, d, cand, m, want, got, ctx);
    }

    /* Sparse limbs and uniformly random full-width inputs */
    for (int i = 0; i < 3; ++i) {
        CHECK(BN_one(cand) && BN_lshift(cand, cand, 700 * (i + 1) - 60));
        check_raw_input(k, s, d, cand, m, want, got, ctx);
    }
    for (int i = 0; i < random; ++i) {
        CHECK(BN_rand_range(cand, k->modulus));
        check_raw_input(k, s, d, cand, m, want, got, ctx);
    }

    BN_free(d); BN_free(m); BN_free(cand); BN_free(want); BN_free(got);
    BN_free(p1); BN_free(p2); BN_free(p3); BN_free(prod); BN_CTX_free(ctx);
}

/* Verify that blinding refreshes on PID change (both simulated and real fork()). */
static void test_fork_blinding(EVP_PKEY *key, const fast_key *k, fast_state *s) {
    uint8_t digest[32], a[256], b[256];
    CHECK(RAND_bytes(digest, 32) == 1);
    plain(key, digest, b, 256);

    /* Simulated PID mismatch triggers immediate refresh and resets blind_uses to 1. */
    BIGNUM *before_a = BN_dup(s->blind_a);
    CHECK(before_a);
    s->blind_pid ^= 1;
    CHECK(fast_sign(k, s, digest, a) && memcmp(a, b, 256) == 0);
    CHECK(s->blind_pid == getpid() && s->blind_uses == 1);
    CHECK(BN_cmp(before_a, s->blind_a) != 0);
    BN_free(before_a);

#if !defined(__SANITIZE_THREAD__)
    /* Real fork() test before pthreads are spawned. */
    BIGNUM *parent_a = BN_dup(s->blind_a);
    CHECK(parent_a);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        if (!fast_sign(k, s, digest, a)) _exit(2);
        if (memcmp(a, b, 256) != 0) _exit(3);
        if (s->blind_pid != getpid() || s->blind_uses != 1) _exit(4);
        if (BN_cmp(parent_a, s->blind_a) == 0) _exit(5);
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    BN_free(parent_a);
#endif
}

static EVP_PKEY *build_rsa_2p(const BIGNUM *n, const BIGNUM *e, const BIGNUM *d,
                              const BIGNUM *p, const BIGNUM *q,
                              const BIGNUM *dp, const BIGNUM *dq, const BIGNUM *qi) {
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    CHECK(bld
        && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n)
        && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e)
        && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_D, d)
        && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_FACTOR1, p)
        && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_FACTOR2, q)
        && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_EXPONENT1, dp)
        && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_EXPONENT2, dq)
        && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, qi));
    OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    EVP_PKEY *pkey = NULL;
    CHECK(params && ctx && EVP_PKEY_fromdata_init(ctx) == 1
        && EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) == 1 && pkey);
    EVP_PKEY_CTX_free(ctx); OSSL_PARAM_free(params); OSSL_PARAM_BLD_free(bld);
    return pkey;
}

static void assert_rejected_key(EVP_PKEY *bad) {
    uint64_t raw = 0;
    CHECK(fast_key_new(bad) == NULL);
    CHECK(try_load_pem(bad, 1, &raw) == BAD_KEY && raw == 0);
    EVP_PKEY_free(bad);
}

/* Verify malformed private/public keys, unsupported prime counts/exponents, and API guardrails. */
static void test_malformed_keys(void) {
    EVP_PKEY *k2 = generate(2048, 2, 65537);
    BIGNUM *n=0, *e=0, *d=0, *p=0, *q=0, *dp=0, *dq=0, *qi=0;
    CHECK(EVP_PKEY_get_bn_param(k2, OSSL_PKEY_PARAM_RSA_N, &n)
        && EVP_PKEY_get_bn_param(k2, OSSL_PKEY_PARAM_RSA_E, &e)
        && EVP_PKEY_get_bn_param(k2, OSSL_PKEY_PARAM_RSA_D, &d)
        && EVP_PKEY_get_bn_param(k2, OSSL_PKEY_PARAM_RSA_FACTOR1, &p)
        && EVP_PKEY_get_bn_param(k2, OSSL_PKEY_PARAM_RSA_FACTOR2, &q)
        && EVP_PKEY_get_bn_param(k2, OSSL_PKEY_PARAM_RSA_EXPONENT1, &dp)
        && EVP_PKEY_get_bn_param(k2, OSSL_PKEY_PARAM_RSA_EXPONENT2, &dq)
        && EVP_PKEY_get_bn_param(k2, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, &qi));

    /* 1. Corrupted CRT exponent: dP + 1, dP = 0, dP = p - 1 */
    BIGNUM *tmp = BN_dup(dp); CHECK(BN_add_word(tmp, 1));
    assert_rejected_key(build_rsa_2p(n, e, d, p, q, tmp, dq, qi));
    BN_zero(tmp);
    assert_rejected_key(build_rsa_2p(n, e, d, p, q, tmp, dq, qi));
    CHECK(BN_copy(tmp, p) && BN_sub_word(tmp, 1));
    assert_rejected_key(build_rsa_2p(n, e, d, p, q, tmp, dq, qi));

    /* 2. Corrupted modulus: n + 2 (odd, != p*q) and n + 1 (even) */
    CHECK(BN_copy(tmp, n) && BN_add_word(tmp, 2));
    assert_rejected_key(build_rsa_2p(tmp, e, d, p, q, dp, dq, qi));
    CHECK(BN_copy(tmp, n) && BN_add_word(tmp, 1));
    assert_rejected_key(build_rsa_2p(tmp, e, d, p, q, dp, dq, qi));

    /* 3. Even public exponent (e = 65536) and e = 1 */
    CHECK(BN_set_word(tmp, 65536));
    assert_rejected_key(build_rsa_2p(n, tmp, d, p, q, dp, dq, qi));
    CHECK(BN_set_word(tmp, 1));
    assert_rejected_key(build_rsa_2p(n, tmp, d, p, q, dp, dq, qi));

    /* 4. Duplicate prime factor (p == q, n = p^2): non-coprime CRT share */
    BN_CTX *ctx = BN_CTX_new();
    CHECK(BN_mul(tmp, p, p, ctx));
    assert_rejected_key(build_rsa_2p(tmp, e, d, p, p, dp, dp, qi));

    /* 5. Corrupted 3-prime CRT exponent (d3 + 1) */
    EVP_PKEY *k3 = generate(2048, 3, 65537);
    BIGNUM *n3=0,*e3=0,*d3=0,*f1=0,*f2=0,*f3=0,*x1=0,*x2=0,*x3=0,*c1=0,*c2=0;
    CHECK(EVP_PKEY_get_bn_param(k3, OSSL_PKEY_PARAM_RSA_N, &n3)
        && EVP_PKEY_get_bn_param(k3, OSSL_PKEY_PARAM_RSA_E, &e3)
        && EVP_PKEY_get_bn_param(k3, OSSL_PKEY_PARAM_RSA_D, &d3)
        && EVP_PKEY_get_bn_param(k3, OSSL_PKEY_PARAM_RSA_FACTOR1, &f1)
        && EVP_PKEY_get_bn_param(k3, OSSL_PKEY_PARAM_RSA_FACTOR2, &f2)
        && EVP_PKEY_get_bn_param(k3, OSSL_PKEY_PARAM_RSA_FACTOR3, &f3)
        && EVP_PKEY_get_bn_param(k3, OSSL_PKEY_PARAM_RSA_EXPONENT1, &x1)
        && EVP_PKEY_get_bn_param(k3, OSSL_PKEY_PARAM_RSA_EXPONENT2, &x2)
        && EVP_PKEY_get_bn_param(k3, OSSL_PKEY_PARAM_RSA_EXPONENT3, &x3)
        && EVP_PKEY_get_bn_param(k3, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, &c1)
        && EVP_PKEY_get_bn_param(k3, OSSL_PKEY_PARAM_RSA_COEFFICIENT2, &c2));
    CHECK(BN_add_word(x3, 1));
    OSSL_PARAM_BLD *bld3 = OSSL_PARAM_BLD_new();
    CHECK(bld3
        && OSSL_PARAM_BLD_push_BN(bld3, OSSL_PKEY_PARAM_RSA_N, n3)
        && OSSL_PARAM_BLD_push_BN(bld3, OSSL_PKEY_PARAM_RSA_E, e3)
        && OSSL_PARAM_BLD_push_BN(bld3, OSSL_PKEY_PARAM_RSA_D, d3)
        && OSSL_PARAM_BLD_push_BN(bld3, OSSL_PKEY_PARAM_RSA_FACTOR1, f1)
        && OSSL_PARAM_BLD_push_BN(bld3, OSSL_PKEY_PARAM_RSA_FACTOR2, f2)
        && OSSL_PARAM_BLD_push_BN(bld3, OSSL_PKEY_PARAM_RSA_FACTOR3, f3)
        && OSSL_PARAM_BLD_push_BN(bld3, OSSL_PKEY_PARAM_RSA_EXPONENT1, x1)
        && OSSL_PARAM_BLD_push_BN(bld3, OSSL_PKEY_PARAM_RSA_EXPONENT2, x2)
        && OSSL_PARAM_BLD_push_BN(bld3, OSSL_PKEY_PARAM_RSA_EXPONENT3, x3)
        && OSSL_PARAM_BLD_push_BN(bld3, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, c1)
        && OSSL_PARAM_BLD_push_BN(bld3, OSSL_PKEY_PARAM_RSA_COEFFICIENT2, c2));
    OSSL_PARAM *p3p = OSSL_PARAM_BLD_to_param(bld3);
    EVP_PKEY_CTX *c3 = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    EVP_PKEY *bad3 = NULL;
    CHECK(p3p && c3 && EVP_PKEY_fromdata_init(c3) == 1
        && EVP_PKEY_fromdata(c3, &bad3, EVP_PKEY_KEYPAIR, p3p) == 1 && bad3);
    EVP_PKEY_CTX_free(c3); OSSL_PARAM_free(p3p); OSSL_PARAM_BLD_free(bld3);
    assert_rejected_key(bad3);
    EVP_PKEY_free(k3);
    BN_free(n3); BN_free(e3); BN_free(d3); BN_free(f1); BN_free(f2); BN_free(f3);
    BN_free(x1); BN_free(x2); BN_free(x3); BN_free(c1); BN_free(c2);

    /* 6. Valid 4-prime RSA-4096 key: fast_key_new returns NULL, blodmta_rsa_load falls back to OpenSSL */
    {
        EVP_PKEY *k4 = generate(4096, 4, 65537);
        CHECK(fast_key_new(k4) == NULL);
        uint64_t raw4 = load(k4, 4096);
        CHECK(((rsa_key *)(uintptr_t)raw4)->fast == NULL);
        uint8_t dig[32], s1[512], s2[512];
        CHECK(RAND_bytes(dig, 32) == 1);
        CHECK(blodmta_rsa_sign(raw4, dig, 32, s1, 512) == 512);
        plain(k4, dig, s2, 512);
        CHECK(memcmp(s1, s2, 512) == 0);
        blodmta_rsa_free(raw4);
        EVP_PKEY_free(k4);
    }

    /* 7. Valid RSA-2048 key with 33-bit public exponent (>32 bits): fast_key_new returns NULL, OpenSSL fallback signs */
    {
        EVP_PKEY *kbig = generate(2048, 2, 4294967311ul);
        CHECK(fast_key_new(kbig) == NULL);
        uint64_t rawb = load(kbig, 2048);
        CHECK(((rsa_key *)(uintptr_t)rawb)->fast == NULL);
        uint8_t dig[32], s1[256], s2[256];
        CHECK(RAND_bytes(dig, 32) == 1);
        CHECK(blodmta_rsa_sign(rawb, dig, 32, s1, 256) == 256);
        plain(kbig, dig, s2, 256);
        CHECK(memcmp(s1, s2, 256) == 0);
        blodmta_rsa_free(rawb);
        EVP_PKEY_free(kbig);
    }

    /* 8. Public key PEM checks, NULL/empty guards, and even-modulus DER SPKI rejection */
    {
        uint64_t raw_pub = 0;
        CHECK(blodmta_rsa_load(NULL, 10, 1, &raw_pub) == BAD_KEY && raw_pub == 0);
        CHECK(blodmta_rsa_load((const uint8_t *)"x", 1, 1, NULL) == BAD_KEY);
        CHECK(try_load_pem(k2, 0, &raw_pub) == 2048 && raw_pub != 0);
        uint8_t dig[32] = { 7 }, sig[256];
        plain(k2, dig, sig, 256);
        CHECK(blodmta_rsa_sign(raw_pub, dig, 32, sig, 256) == FAILED);
        CHECK(blodmta_rsa_verify(raw_pub, dig, 32, sig, 256) == 1);
        CHECK(blodmta_rsa_verify(raw_pub, dig, 32, NULL, 0) == 0);
        CHECK(blodmta_rsa_verify(raw_pub, NULL, 32, sig, 256) == FAILED);
        CHECK(blodmta_rsa_verify(raw_pub, dig, 31, sig, 256) == FAILED);
        sig[0] ^= 1;
        CHECK(blodmta_rsa_verify(raw_pub, dig, 32, sig, 256) == 0);
        blodmta_rsa_free(raw_pub);

        /* Even modulus in DER SPKI must be rejected as BAD_KEY by blodmta_rsa_verify_der. */
        BIGNUM *even_n = BN_dup(n);
        CHECK(BN_clear_bit(even_n, 0));
        OSSL_PARAM_BLD *pub_bld = OSSL_PARAM_BLD_new();
        CHECK(pub_bld && OSSL_PARAM_BLD_push_BN(pub_bld, OSSL_PKEY_PARAM_RSA_N, even_n)
            && OSSL_PARAM_BLD_push_BN(pub_bld, OSSL_PKEY_PARAM_RSA_E, e));
        OSSL_PARAM *pub_p = OSSL_PARAM_BLD_to_param(pub_bld);
        EVP_PKEY_CTX *pub_c = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
        EVP_PKEY *even_pub = NULL;
        CHECK(pub_p && pub_c && EVP_PKEY_fromdata_init(pub_c) == 1
            && EVP_PKEY_fromdata(pub_c, &even_pub, EVP_PKEY_PUBLIC_KEY, pub_p) == 1 && even_pub);
        unsigned char *der = NULL;
        int der_len = i2d_PUBKEY(even_pub, &der);
        CHECK(der_len > 0 && der != NULL);
        CHECK(blodmta_rsa_verify_der(der, (size_t)der_len, dig, 32, sig, 256) == BAD_KEY);
        OPENSSL_free(der);
        EVP_PKEY_free(even_pub); EVP_PKEY_CTX_free(pub_c); OSSL_PARAM_free(pub_p); OSSL_PARAM_BLD_free(pub_bld);
        BN_free(even_n);
    }

    CHECK(fast_key_new(NULL) == NULL);
    EVP_PKEY_free(k2);
    BN_free(n); BN_free(e); BN_free(d); BN_free(p); BN_free(q); BN_free(dp); BN_free(dq); BN_free(qi);
    BN_free(tmp); BN_CTX_free(ctx);
}
#endif

#ifdef RSA_LANES
static void check_lanes_case(const fast_key *k, const lanes_num a, const lanes_num b, int check_sqr) {
    const uint32_t top = (1u << LIMB) + (1u << 7);
    lanes_num r, q;
    lanes_mul(r, a, b, &k->pair, k->limbs);
    if (check_sqr) lanes_sqr(q, a, &k->pair, k->limbs);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *A = BN_new(), *B = BN_new(), *N = BN_new(), *R = BN_new(), *x = BN_new(), *y = BN_new();
    for (int l = 0; l < 2; ++l) {
        BN_zero(A); BN_zero(B); BN_zero(N); BN_zero(R); BN_zero(x);
        for (int i = k->limbs - 1; i >= 0; --i) {
            CHECK(BN_lshift(A, A, LIMB) && BN_add_word(A, a[i][l]));
            CHECK(BN_lshift(B, B, LIMB) && BN_add_word(B, b[i][l]));
            CHECK(BN_lshift(N, N, LIMB) && BN_add_word(N, k->pair.modulus_rev[k->limbs - 1 - i][l]));
            CHECK(BN_lshift(x, x, LIMB) && BN_add_word(x, r[i][l]));
            CHECK(r[i][l] <= top);
            if (check_sqr) CHECK(r[i][l] == q[i][l]);
        }
        CHECK(BN_set_bit(R, k->limbs * LIMB) && BN_mod_mul(x, x, R, N, ctx)
            && BN_mod_mul(y, A, B, N, ctx) && BN_cmp(x, y) == 0);
    }
    BN_free(A); BN_free(B); BN_free(N); BN_free(R); BN_free(x); BN_free(y); BN_CTX_free(ctx);
}

/* Boundary-limb tests for NEON lanes (all-0, all-max, loose top, alternating) and scalar 64-bit p3. */
static void loose_limbs(const fast_key *k) {
    lanes_num a, b;
    const uint32_t max29 = (1u << LIMB) - 1;
    const uint32_t top = (1u << LIMB) + (1u << 7);

    /* Case 1: all-0 */
    memset(a, 0, sizeof a); memset(b, 0, sizeof b);
    check_lanes_case(k, a, b, 1);

    /* Case 2: all limbs at loosest bound (2^29 + 128) */
    for (int i = 0; i < k->limbs - 1; ++i) for (int l = 0; l < 2; ++l) a[i][l] = b[i][l] = top;
    check_lanes_case(k, a, b, 1);

    /* Case 3: all limbs = 2^29 - 1 */
    for (int i = 0; i < k->limbs - 1; ++i) for (int l = 0; l < 2; ++l) a[i][l] = b[i][l] = max29;
    check_lanes_case(k, a, b, 1);

    /* Case 4: alternating 0 / top between limbs and across lanes */
    for (int i = 0; i < k->limbs - 1; ++i) {
        a[i][0] = (i & 1) ? top : 0;
        a[i][1] = (i & 1) ? 0 : top;
        b[i][0] = (i & 1) ? max29 : 1;
        b[i][1] = (i & 1) ? 1 : max29;
    }
    check_lanes_case(k, a, b, 0);
    check_lanes_case(k, a, a, 1);

    /* Case 5: scalar 64-bit 11-limb Montgomery boundary checks for 3-prime p3 */
    if (k->primes == 3) {
        const scalar_prime *sp = &k->scalar3;
        BN_CTX *ctx = BN_CTX_new();
        BIGNUM *A = BN_new(), *B = BN_new(), *N = BN_new(), *R = BN_new(), *x = BN_new(), *y = BN_new();
        CHECK(BN_lebin2bn((const unsigned char *)sp->modulus, sizeof(sp->modulus), N) != NULL);
        CHECK(BN_set_bit(R, SCALAR_LIMBS * 64));

        uint64_t sa[SCALAR_LIMBS], sb[SCALAR_LIMBS], sr[SCALAR_LIMBS];
        for (int pat = 0; pat < 5; ++pat) {
            memset(sa, 0, sizeof(sa));
            memcpy(sb, sp->square, sizeof(sb));
            if (pat == 0) {
                /* all-0 * square */
            } else if (pat == 1) {
                /* all-1s 704-bit input * square (max Horner input) */
                memset(sa, 0xff, sizeof(sa));
            } else if (pat == 2) {
                /* alternating 64-bit limbs * modulus-1 */
                for (int i = 0; i < SCALAR_LIMBS; ++i) sa[i] = (i & 1) ? ~0ull : 0ull;
                memcpy(sb, sp->modulus, sizeof(sb));
                sb[0] -= 1;
            } else if (pat == 3) {
                /* (modulus - 1) * (modulus - 1) */
                memcpy(sa, sp->modulus, sizeof(sa)); sa[0] -= 1;
                memcpy(sb, sp->modulus, sizeof(sb)); sb[0] -= 1;
            } else {
                /* sp->one * sp->one */
                memcpy(sa, sp->one, sizeof(sa));
                memcpy(sb, sp->one, sizeof(sb));
            }
            scalar_mul_683(sr, sa, sb, sp);
            CHECK(BN_lebin2bn((const unsigned char *)sa, sizeof(sa), A) != NULL);
            CHECK(BN_lebin2bn((const unsigned char *)sb, sizeof(sb), B) != NULL);
            CHECK(BN_lebin2bn((const unsigned char *)sr, sizeof(sr), x) != NULL);
            CHECK(BN_mod_mul(x, x, R, N, ctx) && BN_mod_mul(y, A, B, N, ctx) && BN_cmp(x, y) == 0);

            /* Also cross-check interleaved NEON+scalar kernels on in-range scalar operands (< 2*p3) */
            if (pat >= 3) {
                lanes_num lr, la, lb, lb_rev;
                uint64_t sr2[SCALAR_LIMBS];
                memset(la, 0, sizeof(la)); memset(lb, 0, sizeof(lb));
                for (int i = 0; i < LIMBS_683 - 1; ++i) for (int l = 0; l < 2; ++l) la[i][l] = lb[i][l] = max29;
                lanes_reverse(lb_rev, lb, LIMBS_683);
                lanes_mul_683_p3_rev(lr, la, lb_rev, &k->pair, sr2, sa, sb, sp);
                CHECK(memcmp(sr, sr2, sizeof(sr)) == 0);
                lanes_sqr_683_p3(lr, la, &k->pair, sr2, sa, sp);
                scalar_mul_683(sr, sa, sa, sp);
                CHECK(memcmp(sr, sr2, sizeof(sr)) == 0);
            }
        }
        BN_free(A); BN_free(B); BN_free(N); BN_free(R); BN_free(x); BN_free(y); BN_CTX_free(ctx);
    }
}
#endif

typedef struct { uint64_t raw; EVP_PKEY *key; unsigned seed; unsigned iters; int inject_fault; } job;
static __attribute__((unused)) void *parallel(void *arg) {
    job *j = arg; uint8_t digest[32], a[256], b[256];
    for (unsigned i = 0; i < j->iters; ++i) {
        for (int n = 0; n < 32; ++n) digest[n] = (uint8_t)(j->seed * 31 + i * 7 + (unsigned)n);
        if (j->inject_fault && (i % 5 == 0)) fault = (int)((j->seed + i) % 150) + 1;
        CHECK(blodmta_rsa_sign(j->raw, digest, 32, a, 256) == 256);
        fault = 0;
        plain(j->key, digest, b, 256);
        CHECK(memcmp(a, b, 256) == 0);
    }
    return NULL;
}

int main(int argc, char **argv) {
    int keys = argc > 1 ? atoi(argv[1]) : 6, signatures = 0, faults = 0;
    uint8_t digest[32], a[512], b[512];
#ifdef RSA_FAST
    test_malformed_keys();
    static const unsigned long EXPS[] = { 65537, 65537, 3, 17 }; /* exercises e=65537, e=3, and OpenSSL fallback e=17 */
    for (int n = 0; n < keys; ++n) {
        unsigned primes = (n % 2) ? 3u : 2u;
        unsigned long e = EXPS[n % 4];
        EVP_PKEY *key = generate(2048, primes, e);
        fast_key *k = fast_key_new(key); CHECK(k && k->primes == (int)primes && k->pub_e == e);
        fast_state *s = fast_state_new(k); CHECK(s);
        if (n == 0) test_fork_blinding(key, k, s);
        raw_operation(key, k, s, 64);
#ifdef RSA_LANES
        loose_limbs(k);
#endif
        /* First 2 keys (one 2-prime, one 3-prime) cross two full 256-call blinding renewals (550 sigs). */
        int sig_iters = (n < 2) ? 550 : 80;
        for (int i = 0; i < sig_iters; ++i, ++signatures) {
            if (i < 2) memset(digest, i ? 0xff : 0, 32); else CHECK(RAND_bytes(digest, 32) == 1);
            CHECK(fast_sign(k, s, digest, a)); plain(key, digest, b, 256); CHECK(memcmp(a, b, 256) == 0);
        }
        /* Fault injection on private CRT shares */
        for (fault = 1; fault < (k->primes == 3 ? 200 : 100); ++fault, ++faults) CHECK(!fast_sign(k, s, digest, a));
        fault = 0; CHECK(fast_sign(k, s, digest, a) && memcmp(a, b, 256) == 0);
        /* Fault injection on fast public-key verify path (e=65537, e=3, e=17) */
        for (int bit = 1; bit <= 16; ++bit, ++faults) {
            verify_fault = bit * 127;
            CHECK(!fast_sign(k, s, digest, a));
        }
        verify_fault = 0;
        CHECK(fast_sign(k, s, digest, a) && memcmp(a, b, 256) == 0);
        /* Through the front door a private OR verify fault turns into OpenSSL's signature */
        uint64_t raw = load(key, 2048); rsa_key *held = (rsa_key *)(uintptr_t)raw;
        if (!held->fast) held->fast = fast_key_new(key);
        CHECK(held->fast);
        fault = 7; CHECK(blodmta_rsa_sign(raw, digest, 32, a, 256) == 256 && memcmp(a, b, 256) == 0); fault = 0;
        verify_fault = 42; CHECK(blodmta_rsa_sign(raw, digest, 32, a, 256) == 256 && memcmp(a, b, 256) == 0); verify_fault = 0;
        pthread_t t[12]; job j[12];
#if defined(__SANITIZE_THREAD__)
        unsigned par_iters = 20;
#else
        unsigned par_iters = 60;
#endif
        for (unsigned i = 0; i < 12; ++i) { j[i] = (job){ raw, key, i, par_iters, (int)(i == 0) }; CHECK(!pthread_create(&t[i], NULL, parallel, &j[i])); }
        for (unsigned i = 0; i < 12; ++i) CHECK(!pthread_join(t[i], NULL));
        if (n < 2) {
            /* Exceed SIGNERS (32) concurrently on both 2-prime and 3-prime keys to exercise overflow fallback. */
            pthread_t ov[36]; job oj[36];
            for (unsigned i = 0; i < 36; ++i) { oj[i] = (job){ raw, key, i + 100, 4, 0 }; CHECK(!pthread_create(&ov[i], NULL, parallel, &oj[i])); }
            for (unsigned i = 0; i < 36; ++i) CHECK(!pthread_join(ov[i], NULL));
        }
        blodmta_rsa_free(raw); fast_state_free(s); fast_key_free(k); EVP_PKEY_free(key);
    }
#endif
    static const unsigned OTHER[] = { 1024, 2040, 3072 };
    for (unsigned i = 0; i < 3; ++i) { /* these stay with OpenSSL */
        EVP_PKEY *key = generate(OTHER[i], 2, 65537); uint64_t raw = load(key, OTHER[i]); size_t size = OTHER[i] / 8;
#ifdef RSA_FAST
        CHECK(!((rsa_key *)(uintptr_t)raw)->fast);
#endif
        memset(digest, 5, 32); CHECK(blodmta_rsa_sign(raw, digest, 32, a, sizeof a) == (int64_t)size); plain(key, digest, b, size); CHECK(memcmp(a, b, size) == 0);
        blodmta_rsa_free(raw); EVP_PKEY_free(key);
    }
    printf("ok %d keys, %d signatures equal to OpenSSL's, %d faults caught\n", keys, signatures, faults);
    return 0;
}
