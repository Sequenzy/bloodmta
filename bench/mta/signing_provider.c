/* Linux / OpenSSL 3. See signing_provider.md for build and usage.
 * The server shim always signs the baseline and verifies both sets of results.
 * Compare either a provider in its own library context or a second linked shim. */
#define _POSIX_C_SOURCE 200809L
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/rsa.h>
#include <pthread.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int64_t blodmta_rsa_load(const uint8_t *, size_t, uint32_t, uint64_t *);
void blodmta_rsa_free(uint64_t);
int64_t blodmta_rsa_sign(uint64_t, const uint8_t *, size_t, uint8_t *, size_t);
int64_t blodmta_rsa_verify(uint64_t, const uint8_t *, size_t, const uint8_t *, size_t);

#ifdef SIGNING_CANDIDATE
int64_t candidate_load(const uint8_t *, size_t, uint32_t, uint64_t *);
void candidate_free(uint64_t);
int64_t candidate_sign(uint64_t, const uint8_t *, size_t, uint8_t *, size_t);
#endif

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "failure at %d: %s\n", __LINE__, #expr); exit(1); } } while (0)
enum { MAX_THREADS = 64, MAX_PAIRS = 262144, KEYS = 2 };
typedef struct {
    uint8_t digest[KEYS][32], signature[KEYS][256];
} pair;

static unsigned widths[MAX_THREADS] = {1, 4, 8, 16, 24, 32};
static unsigned nwidths = 6, rounds = 4, pairs = 2048;
static uint64_t production[KEYS], verifier[KEYS];
#ifdef SIGNING_CANDIDATE
static uint64_t other[KEYS];
static const char comparison[] = "candidate";
#else
static const char *provider_name;
static OSSL_LIB_CTX *libctx;
static OSSL_PROVIDER *support, *provider;
static char properties[144], comparison[144];
static EVP_PKEY_CTX *candidate[MAX_THREADS][KEYS];
#endif

static void usage(int status) {
    static const char help[] =
#ifdef SIGNING_CANDIDATE
        "Compare two linked shims. This build rejects --provider.\n"
        "Usage: signing_provider [--threads 1,4,8,16,24,32]\n"
#else
        "Omit --provider for production only. Use default for a software control.\n"
        "Usage: signing_provider [--provider NAME] [--threads 1,4,8,16,24,32]\n"
#endif
        "                        [--pairs 2048] [--rounds 4]\n"
        "Threads 1..64, pairs >= max threads and <= %u, rounds 1..1000.\n";
    fprintf(status ? stderr : stdout, help, MAX_PAIRS);
    exit(status);
}

static unsigned number(const char *s, unsigned limit, char **end) {
    if (*s < '0' || *s > '9') usage(2);
    char *tail;
    unsigned long n = strtoul(s, &tail, 10);
    if (!n || n > limit || (!end && *tail)) usage(2);
    if (end) *end = tail;
    return (unsigned)n;
}

static unsigned options(int argc, char **argv) {
    for (int i = 1; i < argc; i += 2) {
        const char *flag = argv[i];
        if (!strcmp(flag, "--help")) usage(0);
        if (i + 1 == argc) usage(2);
        for (int j = 1; j < i; j += 2)
            if (!strcmp(flag, argv[j])) usage(2);
        const char *arg = argv[i + 1];
        if (!strcmp(flag, "--provider")) {
#ifdef SIGNING_CANDIDATE
            usage(2);
#else
            const char *valid = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-";
            if (!*arg || strlen(arg) > 128 || strspn(arg, valid) != strlen(arg) ||
                strchr("_.-", *arg)) usage(2);
            provider_name = arg;
#endif
        } else if (!strcmp(flag, "--pairs")) {
            pairs = number(arg, MAX_PAIRS, NULL);
        } else if (!strcmp(flag, "--rounds")) {
            rounds = number(arg, 1000, NULL);
        } else if (!strcmp(flag, "--threads")) {
            int seen[MAX_THREADS + 1] = {0};
            nwidths = 0;
            for (;;) {
                char *end;
                unsigned n = number(arg, MAX_THREADS, &end);
                if (seen[n]++) usage(2);
                widths[nwidths++] = n;
                if (!*end) break;
                if (*end != ',') usage(2);
                arg = end + 1;
            }
        } else usage(2);
    }
    unsigned max = 0;
    for (unsigned i = 0; i < nwidths; i++)
        if (widths[i] > max) max = widths[i];
    if (pairs < max) usage(2);
    return max;
}

#ifndef SIGNING_CANDIDATE
static void load_provider(void) {
    libctx = OSSL_LIB_CTX_new();
    CHECK(libctx);
    /* Retain the default provider for supporting algorithms such as SHA-256. */
    support = OSSL_PROVIDER_load(libctx, "default");
    CHECK(support);
    provider = OSSL_PROVIDER_load(libctx, provider_name);
    if (!provider || strcmp(OSSL_PROVIDER_get0_name(provider), provider_name)) {
        fprintf(stderr, "Cannot load requested provider %s\n", provider_name);
        exit(1);
    }
    /* An RSA-only provider may need the default provider for SHA-256.
     * Enforce the selected signing implementation on the operation itself. */
    snprintf(comparison, sizeof comparison, "provider/%s", provider_name);
    snprintf(properties, sizeof properties, "?provider='%s'", provider_name);
}

static EVP_PKEY_CTX *new_candidate(EVP_PKEY *key) {
    EVP_PKEY *copy = EVP_PKEY_dup(key);
    CHECK(copy);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, copy, properties);
    EVP_PKEY_free(copy);
    /* The key's originating provider can differ from the signing implementation.
     * Inspect the actual operation after initialization to catch EVP fallback. */
    if (!ctx || EVP_PKEY_sign_init(ctx) != 1 || EVP_PKEY_CTX_get0_provider(ctx) != provider ||
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) != 1 ||
        EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) != 1) {
        fprintf(stderr, "Requested provider %s did not initialize RSA-SHA256 signing\n", provider_name);
        exit(1);
    }
    return ctx;
}
#endif

typedef int64_t (*load_fn)(const uint8_t *, size_t, uint32_t, uint64_t *);

static uint64_t load_shim(EVP_PKEY *key, int private, load_fn load) {
    BIO *pem = BIO_new(BIO_s_mem());
    CHECK(pem);
    if (private) CHECK(PEM_write_bio_PrivateKey(pem, key, NULL, NULL, 0, NULL, NULL) == 1);
    else CHECK(PEM_write_bio_PUBKEY(pem, key) == 1);
    char *data = NULL;
    long len = BIO_get_mem_data(pem, &data);
    uint64_t handle = 0;
    CHECK(len > 0 && load((uint8_t *)data, len, private, &handle) == 2048 && handle != 0);
    OPENSSL_cleanse(data, len);
    BIO_free(pem);
    return handle;
}

static void load_keys(unsigned threads) {
#ifdef SIGNING_CANDIDATE
    (void)threads;
#endif
    for (unsigned k = 0; k < KEYS; k++) {
        EVP_PKEY *key = EVP_RSA_gen(2048);
        CHECK(key);
        production[k] = load_shim(key, 1, blodmta_rsa_load);
        verifier[k] = load_shim(key, 0, blodmta_rsa_load);
#ifdef SIGNING_CANDIDATE
        other[k] = load_shim(key, 1, candidate_load);
#else
        if (provider)
            for (unsigned i = 0; i < threads; i++) candidate[i][k] = new_candidate(key);
#endif
        EVP_PKEY_free(key);
    }
}

static pair *jobs;
static int use_alternate;
static atomic_uint next;
static pthread_barrier_t ready, start, finish;

static void sign_pair(unsigned lane, pair *job) {
    for (unsigned k = 0; k < KEYS; k++) {
        if (use_alternate) {
#ifdef SIGNING_CANDIDATE
            (void)lane;
            CHECK(candidate_sign(other[k], job->digest[k], 32, job->signature[k], 256) == 256);
#else
            size_t len = 256;
            CHECK(EVP_PKEY_sign(candidate[lane][k], job->signature[k], &len,
                                job->digest[k], 32) == 1 && len == 256);
#endif
        } else {
            CHECK(blodmta_rsa_sign(production[k], job->digest[k], 32, job->signature[k], 256) == 256);
        }
    }
}

static void *worker(void *arg) {
    unsigned lane = *(unsigned *)arg;
    pair warmup = {0};
    for (unsigned i = 0; i < 12; i++) sign_pair(lane, &warmup);
    pthread_barrier_wait(&ready);
    pthread_barrier_wait(&start);
    /* Give each worker one job before sharing the rest of the queue. */
    for (unsigned j = lane; j < pairs; j = atomic_fetch_add_explicit(&next, 1, memory_order_relaxed))
        sign_pair(lane, &jobs[j]);
    pthread_barrier_wait(&finish);
    pthread_barrier_wait(&ready); /* Keep thread teardown outside the timed interval. */
    return NULL;
}

static double seconds(clockid_t clock) {
    struct timespec t;
    CHECK(clock_gettime(clock, &t) == 0);
    return t.tv_sec + 1e-9 * t.tv_nsec;
}

static void make_digest(unsigned round, unsigned threads, unsigned j, unsigned k, uint8_t out[32]) {
    unsigned id[] = {round, threads, j, k};
    CHECK(EVP_Digest(id, sizeof id, out, NULL, EVP_sha256(), NULL) == 1);
}

static void trial(unsigned round, unsigned threads, int alternate) {
    pthread_t workers[MAX_THREADS];
    unsigned lanes[MAX_THREADS];
    use_alternate = alternate;
    atomic_store(&next, threads);
    /* A fresh output buffer prevents a previous valid signature masking a skipped job. */
    memset(jobs, 0, pairs * sizeof *jobs);
    for (unsigned j = 0; j < pairs; j++)
        for (unsigned k = 0; k < KEYS; k++)
            make_digest(round, threads, j, k, jobs[j].digest[k]);
    CHECK(pthread_barrier_init(&ready, NULL, threads + 1) == 0);
    CHECK(pthread_barrier_init(&start, NULL, threads + 1) == 0);
    CHECK(pthread_barrier_init(&finish, NULL, threads + 1) == 0);
    for (unsigned i = 0; i < threads; i++) {
        lanes[i] = i;
        CHECK(pthread_create(&workers[i], NULL, worker, &lanes[i]) == 0);
    }
    pthread_barrier_wait(&ready);
    double cpu = seconds(CLOCK_PROCESS_CPUTIME_ID), wall = seconds(CLOCK_MONOTONIC);
    pthread_barrier_wait(&start);
    pthread_barrier_wait(&finish);
    wall = seconds(CLOCK_MONOTONIC) - wall;
    cpu = seconds(CLOCK_PROCESS_CPUTIME_ID) - cpu;
    pthread_barrier_wait(&ready);
    for (unsigned i = 0; i < threads; i++) CHECK(pthread_join(workers[i], NULL) == 0);
    CHECK(pthread_barrier_destroy(&ready) == 0);
    CHECK(pthread_barrier_destroy(&start) == 0);
    CHECK(pthread_barrier_destroy(&finish) == 0);
    for (unsigned j = 0; j < pairs; j++)
        for (unsigned k = 0; k < KEYS; k++) {
            /* The implementation under test had access to the input buffer. */
            uint8_t expected[32];
            make_digest(round, threads, j, k, expected);
            CHECK(blodmta_rsa_verify(verifier[k], expected, 32, jobs[j].signature[k], 256) == 1);
            CHECK(memcmp(jobs[j].digest[k], expected, sizeof expected) == 0);
        }
    CHECK(wall > 0);
    CHECK(printf("%u,%u,%s,%u,%.9f,%.9f,%.2f,%.2f,%u\n", round, threads,
                 alternate ? comparison : "production",
                 pairs, wall, cpu, pairs * KEYS / wall, 1e6 * cpu / pairs, pairs * KEYS) > 0);
    CHECK(fflush(stdout) == 0);
}

int main(int argc, char **argv) {
    unsigned threads = options(argc, argv);
#ifdef SIGNING_CANDIDATE
    int paired = 1;
#else
    int paired = provider_name != NULL;
    if (provider_name) load_provider();
#endif
    load_keys(threads);
    jobs = malloc(pairs * sizeof *jobs);
    CHECK(jobs);
    CHECK(puts("round,threads,library,pairs,wall_s,cpu_s,signatures_per_s,cpu_us_per_pair,verified_signatures") >= 0);
    for (unsigned r = 0; r < rounds; r++) {
        for (unsigned i = 0; i < nwidths; i++) {
            unsigned n = widths[(i + r) % nwidths];
            trial(r + 1, n, paired && r % 2);
            if (paired) trial(r + 1, n, !(r % 2));
        }
    }
    free(jobs);
    for (unsigned k = 0; k < KEYS; k++) {
#ifdef SIGNING_CANDIDATE
        candidate_free(other[k]);
#else
        if (provider)
            for (unsigned i = 0; i < threads; i++) EVP_PKEY_CTX_free(candidate[i][k]);
#endif
        blodmta_rsa_free(verifier[k]);
        blodmta_rsa_free(production[k]);
    }
#ifndef SIGNING_CANDIDATE
    if (provider) {
        OSSL_PROVIDER_unload(provider);
        OSSL_PROVIDER_unload(support);
        OSSL_LIB_CTX_free(libctx);
    }
#endif
    return 0;
}
