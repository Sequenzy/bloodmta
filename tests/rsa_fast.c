/* Compares the fast RSA-2048 signer with OpenSSL, bit for bit. Run by tests/test_rsa.py. */
#include <pthread.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
#include <openssl/rand.h>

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

static void plain(EVP_PKEY *key, const uint8_t digest[32], uint8_t *out, size_t size) {
    EVP_PKEY_CTX *c = context(key, 1); size_t len = size;
    CHECK(c && EVP_PKEY_sign(c, out, &len, digest, 32) == 1 && len == size);
    EVP_PKEY_CTX_free(c);
}

#ifdef RSA_FAST
/* The bare private operation against BN_mod_exp, including inputs no padded block can have. */
static void raw_operation(EVP_PKEY *key, const fast_key *k, fast_state *s, int random) {
    BN_CTX *ctx = BN_CTX_new(); BIGNUM *d = NULL, *m = BN_new(), *want = BN_new(), *got = BN_new(), *p = NULL; uint64_t out[32];
    CHECK(EVP_PKEY_get_bn_param(key, "d", &d) && EVP_PKEY_get_bn_param(key, "rsa-factor1", &p));
    for (int i = 0; i < 12 + random; ++i) {
        if (i < 3) CHECK(BN_set_word(m, (unsigned long)i));
        else if (i < 6) CHECK(BN_copy(m, k->modulus) && BN_sub_word(m, (unsigned long)i - 2));
        else if (i < 9) CHECK(BN_copy(m, p) && BN_add_word(m, 1) && BN_sub_word(m, (unsigned long)i - 6)); /* p+1, p, p-1 */
        else if (i < 12) CHECK(BN_one(m) && BN_lshift(m, m, 700 * (i - 8) - 60)); /* sparse limbs */
        else CHECK(BN_rand_range(m, k->modulus));
        CHECK(BN_bn2lebinpad(m, (unsigned char *)s->in, 256) == 256);
        CHECK(fast_private(k, s, out));
        CHECK(BN_lebin2bn((unsigned char *)out, 256, got) && BN_mod_exp(want, m, d, k->modulus, ctx));
        CHECK(BN_cmp(got, k->modulus) < 0 && BN_cmp(got, want) == 0);
    }
    BN_free(d); BN_free(m); BN_free(want); BN_free(got); BN_free(p); BN_CTX_free(ctx);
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
#endif

#ifdef RSA_LANES
/* Every limb at its loosest, so sums that could overflow would. */
static void loose_limbs(const fast_key *k) {
    lanes_num a, b, r; const uint32_t top = (1u << LIMB) + (1u << 7);
    memset(a, 0, sizeof a); memset(b, 0, sizeof b);
    for (int i = 0; i < k->limbs - 1; ++i) for (int l = 0; l < 2; ++l) a[i][l] = b[i][l] = top;
    lanes_mul(r, a, b, &k->pair, k->limbs); lanes_num q; lanes_sqr(q, a, &k->pair, k->limbs);
    BN_CTX *ctx = BN_CTX_new(); BIGNUM *A = BN_new(), *N = BN_new(), *R = BN_new(), *x = BN_new(), *y = BN_new();
    for (int l = 0; l < 2; ++l) {
        BN_zero(A); BN_zero(N); BN_zero(R); BN_zero(x);
        for (int i = k->limbs - 1; i >= 0; --i) {
            CHECK(BN_lshift(A, A, LIMB) && BN_add_word(A, a[i][l]) && BN_lshift(N, N, LIMB) && BN_add_word(N, k->pair.modulus_rev[k->limbs - 1 - i][l]));
            CHECK(BN_lshift(x, x, LIMB) && BN_add_word(x, r[i][l])); CHECK(r[i][l] == q[i][l] && r[i][l] <= top);
        }
        CHECK(BN_set_bit(R, k->limbs * LIMB) && BN_mod_mul(x, x, R, N, ctx) && BN_mod_mul(y, A, A, N, ctx) && BN_cmp(x, y) == 0);
    }
    BN_free(A); BN_free(N); BN_free(R); BN_free(x); BN_free(y); BN_CTX_free(ctx);
}
#endif

typedef struct { uint64_t raw; EVP_PKEY *key; unsigned seed; unsigned iters; } job;
static __attribute__((unused)) void *parallel(void *arg) {
    job *j = arg; uint8_t digest[32], a[256], b[256];
    for (unsigned i = 0; i < j->iters; ++i) {
        for (int n = 0; n < 32; ++n) digest[n] = (uint8_t)(j->seed * 31 + i * 7 + (unsigned)n);
        CHECK(blodmta_rsa_sign(j->raw, digest, 32, a, 256) == 256); plain(j->key, digest, b, 256); CHECK(memcmp(a, b, 256) == 0);
    }
    return NULL;
}

int main(int argc, char **argv) {
    int keys = argc > 1 ? atoi(argv[1]) : 6, signatures = 0, faults = 0;
    uint8_t digest[32], a[512], b[512];
#ifdef RSA_FAST
    static const unsigned long EXPS[] = { 65537, 65537, 3, 17 }; /* exercises e=65537, e=3, and OpenSSL fallback e=17 */
    for (int n = 0; n < keys; ++n) {
        unsigned primes = (n % 2) ? 3u : 2u;
        unsigned long e = EXPS[n % 4];
        EVP_PKEY *key = generate(2048, primes, e);
        fast_key *k = fast_key_new(key); CHECK(k && k->primes == (int)primes && k->pub_e == e);
        fast_state *s = fast_state_new(k); CHECK(s);
        if (n == 0) test_fork_blinding(key, k, s);
        raw_operation(key, k, s, 40);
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
        for (unsigned i = 0; i < 12; ++i) { j[i] = (job){ raw, key, i, 60 }; CHECK(!pthread_create(&t[i], NULL, parallel, &j[i])); }
        for (unsigned i = 0; i < 12; ++i) CHECK(!pthread_join(t[i], NULL));
        if (n == 0) {
            /* Exceed SIGNERS (32) concurrently to exercise the overflow fallback path. */
            pthread_t ov[36]; job oj[36];
            for (unsigned i = 0; i < 36; ++i) { oj[i] = (job){ raw, key, i + 100, 4 }; CHECK(!pthread_create(&ov[i], NULL, parallel, &oj[i])); }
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
