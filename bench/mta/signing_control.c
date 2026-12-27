/* Linux signing-only benchmark. Link the same OpenSSL shim as the server.
 * Timings exclude creation of two fresh keys, the warmup and verification.
 * Each job signs two distinct precomputed digests, in order, as in the MTA.
 * This only compares established library APIs. Neither path handles mail. */
#define _POSIX_C_SOURCE 200809L
#ifdef WITH_AWSLC
#define ALTERNATE "aws-lc"
void *control_load(const unsigned char *, unsigned);
int control_sign(void *, unsigned char *, unsigned char *);
void control_free(void *);
#else
#define ALTERNATE "gnutls"
#include <gnutls/abstract.h>
#endif
#include <openssl/evp.h>
#include <openssl/pem.h>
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

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "failure at %d: %s\n", __LINE__, #expr); exit(1); } } while (0)
enum { MAX_THREADS = 8, JOBS = 2048, KEYS = 2 };
static uint64_t production[KEYS];
#ifdef WITH_AWSLC
static void *alternative[MAX_THREADS][KEYS];
#else
static gnutls_privkey_t alternative[MAX_THREADS][KEYS];
#endif
static uint8_t digests[JOBS][KEYS][32], signatures[JOBS][KEYS][256];
static atomic_uint next;
static unsigned jobs, use_alt;
static pthread_barrier_t ready, start, finish;

static double seconds(clockid_t which) {
    struct timespec t;
    CHECK(clock_gettime(which, &t) == 0);
    return t.tv_sec + 1e-9 * t.tv_nsec;
}

static void load_keys(void) {
    for (unsigned k = 0; k < KEYS; k++) {
        EVP_PKEY *key = EVP_RSA_gen(2048);
        BIO *pem = BIO_new(BIO_s_mem());
        CHECK(key && pem && PEM_write_bio_PrivateKey(pem, key, NULL, NULL, 0, NULL, NULL) == 1);
        char *data = NULL;
        long len = BIO_get_mem_data(pem, &data);
        CHECK(len > 0 && len <= UINT32_MAX);
        CHECK(blodmta_rsa_load((uint8_t *)data, len, 1, &production[k]) == 2048);
#ifdef WITH_AWSLC
        for (unsigned i = 0; i < MAX_THREADS; i++) {
            alternative[i][k] = control_load((uint8_t *)data, (unsigned)len);
            CHECK(alternative[i][k]);
        }
#else
        gnutls_datum_t src = {(uint8_t *)data, (unsigned)len};
        for (unsigned i = 0; i < MAX_THREADS; i++) {
            CHECK(gnutls_privkey_init(&alternative[i][k]) == 0);
            CHECK(gnutls_privkey_import_x509_raw(alternative[i][k], &src, GNUTLS_X509_FMT_PEM, NULL, 0) == 0);
        }
#endif
        OPENSSL_cleanse(data, len);
        BIO_free(pem);
        EVP_PKEY_free(key);
    }
}

static void sign_pair(unsigned worker, unsigned j) {
    for (unsigned k = 0; k < KEYS; k++) {
        uint8_t *digest = digests[j][k], *out = signatures[j][k];
        if (use_alt) {
#ifdef WITH_AWSLC
            CHECK(control_sign(alternative[worker][k], digest, out));
#else
            gnutls_datum_t hash = {digest, 32}, sig = {0};
            CHECK(gnutls_privkey_sign_hash2(alternative[worker][k], GNUTLS_SIGN_RSA_SHA256, 0, &hash, &sig) == 0);
            CHECK(sig.size == 256);
            memcpy(out, sig.data, sig.size);
            gnutls_free(sig.data);
#endif
        } else {
            CHECK(blodmta_rsa_sign(production[k], digest, 32, out, 256) == 256);
        }
    }
}

static void *worker(void *arg) {
    unsigned lane = *(unsigned *)arg;
    for (unsigned i = 0; i < 12; i++) sign_pair(lane, lane);
    pthread_barrier_wait(&ready);
    pthread_barrier_wait(&start);
    for (;;) {
        unsigned j = atomic_fetch_add_explicit(&next, 1, memory_order_relaxed);
        if (j >= jobs) break;
        sign_pair(lane, j);
    }
    pthread_barrier_wait(&finish);
    return NULL;
}

static void trial(unsigned round, unsigned threads, unsigned alt) {
    pthread_t workers[MAX_THREADS];
    unsigned lanes[MAX_THREADS];
    use_alt = alt;
    jobs = threads == 1 ? 512 : JOBS;
    atomic_store(&next, 0);
    for (unsigned j = 0; j < jobs; j++) {
        for (unsigned k = 0; k < KEYS; k++) {
            unsigned id[] = {round, threads, j, k};
            CHECK(EVP_Digest(id, sizeof id, digests[j][k], NULL, EVP_sha256(), NULL) == 1);
        }
    }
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
    for (unsigned i = 0; i < threads; i++) CHECK(pthread_join(workers[i], NULL) == 0);
    CHECK(pthread_barrier_destroy(&ready) == 0);
    CHECK(pthread_barrier_destroy(&start) == 0);
    CHECK(pthread_barrier_destroy(&finish) == 0);
    for (unsigned j = 0; j < jobs; j++)
        for (unsigned k = 0; k < KEYS; k++)
            CHECK(blodmta_rsa_verify(production[k], digests[j][k], 32, signatures[j][k], 256) == 1);
    printf("%u,%u,%s,%u,%.6f,%.6f,%.2f,%.2f\n", round, threads, alt ? ALTERNATE : "openssl",
           jobs, wall, cpu, jobs * KEYS / wall, 1e6 * cpu / jobs);
    fflush(stdout);
}

int main(void) {
#ifndef WITH_AWSLC
    CHECK(gnutls_global_init() == 0);
#endif
    load_keys();
    puts("round,threads,library,pairs,wall_s,cpu_s,signatures_per_s,cpu_us_per_pair");
    const unsigned widths[] = {1, 6, 7, 8};
    for (unsigned r = 0; r < 4; r++) {
        for (unsigned i = 0; i < 4; i++) {
            unsigned n = widths[(i + r) % 4];
            trial(r + 1, n, r % 2);
            trial(r + 1, n, 1 - r % 2);
        }
    }
    for (unsigned k = 0; k < KEYS; k++) {
        for (unsigned i = 0; i < MAX_THREADS; i++) {
#ifdef WITH_AWSLC
            control_free(alternative[i][k]);
#else
            gnutls_privkey_deinit(alternative[i][k]);
#endif
        }
        blodmta_rsa_free(production[k]);
    }
#ifndef WITH_AWSLC
    gnutls_global_deinit();
#endif
    return 0;
}
