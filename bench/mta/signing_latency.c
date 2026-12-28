/* Linux / OpenSSL 3. One outstanding pair, with the production signer on both paths. */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int64_t blodmta_rsa_load(const uint8_t *, size_t, uint32_t, uint64_t *);
void blodmta_rsa_free(uint64_t);
int64_t blodmta_rsa_sign(uint64_t, const uint8_t *, size_t, uint8_t *, size_t);
int64_t blodmta_rsa_verify(uint64_t, const uint8_t *, size_t, const uint8_t *, size_t);

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "failure at %d: %s\n", __LINE__, #expr); exit(1); } } while (0)
enum { ROUNDS = 6, WARM = 32, N = 512 };
static uint64_t key[2], verifier[2];
static uint8_t digest[N + WARM][2][32], result[N + WARM][2][256];
static pthread_barrier_t barrier;
static int primary, helper, mask_bits = CPU_SETSIZE;

static void usage(void) {
    fprintf(stderr, "Usage: signing_latency PRIMARY_CPU HELPER_CPU\n"
                    "Choose two distinct decimal CPU IDs from the inherited affinity mask.\n");
    exit(2);
}

static int cpu_id(const char *arg, const cpu_set_t *allowed) {
    if (*arg < '0' || *arg > '9') usage();
    char *end;
    unsigned long id = strtoul(arg, &end, 10);
    if (*end || id >= (unsigned long)mask_bits || !CPU_ISSET_S(id, CPU_ALLOC_SIZE(mask_bits), allowed)) usage();
    return (int)id;
}

static void select_cpus(int argc, char **argv) {
    if (argc != 3) usage();
    for (;;) {
        cpu_set_t *allowed = CPU_ALLOC(mask_bits);
        CHECK(allowed);
        int err = pthread_getaffinity_np(pthread_self(), CPU_ALLOC_SIZE(mask_bits), allowed);
        if (!err) {
            primary = cpu_id(argv[1], allowed);
            helper = cpu_id(argv[2], allowed);
            CPU_FREE(allowed);
            if (primary == helper) usage();
            return;
        }
        CPU_FREE(allowed);
        CHECK(err == EINVAL && mask_bits <= INT_MAX / 2);
        mask_bits *= 2;
    }
}

static void pin(int cpu) {
    size_t bytes = CPU_ALLOC_SIZE(mask_bits);
    cpu_set_t *mask = CPU_ALLOC(mask_bits);
    CHECK(mask);
    CPU_ZERO_S(bytes, mask);
    CPU_SET_S(cpu, bytes, mask);
    CHECK(pthread_setaffinity_np(pthread_self(), bytes, mask) == 0);
    CHECK(pthread_getaffinity_np(pthread_self(), bytes, mask) == 0);
    CHECK(CPU_COUNT_S(bytes, mask) == 1 && CPU_ISSET_S(cpu, bytes, mask));
    CPU_FREE(mask);
}

static uint64_t load(EVP_PKEY *k, int private) {
    BIO *pem = BIO_new(BIO_s_mem());
    CHECK(pem);
    if (private) CHECK(PEM_write_bio_PrivateKey(pem, k, NULL, NULL, 0, NULL, NULL) == 1);
    else CHECK(PEM_write_bio_PUBKEY(pem, k) == 1);
    char *data = NULL;
    long len = BIO_get_mem_data(pem, &data);
    uint64_t handle;
    CHECK(len > 0 && blodmta_rsa_load((uint8_t *)data, len, private, &handle) == 2048);
    OPENSSL_cleanse(data, len);
    BIO_free(pem);
    return handle;
}

static void meet(void) {
    int status = pthread_barrier_wait(&barrier);
    CHECK(status == 0 || status == PTHREAD_BARRIER_SERIAL_THREAD);
}

static void sign_one(int i, int k) {
    CHECK(blodmta_rsa_sign(key[k], digest[i][k], 32, result[i][k], 256) == 256);
}

static void *second_key(void *unused) {
    (void)unused;
    pin(helper);
    /* Exactly one parallel trial per round. Sleep at the barrier during serial trials. */
    for (int r = 0; r < ROUNDS; r++) {
        for (int i = 0; i < WARM + N; i++) {
            meet();
            sign_one(i, 1);
            meet();
        }
    }
    return NULL;
}

static uint64_t now_ns(void) {
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static int compare(const void *p, const void *q) {
    double a = *(const double *)p, b = *(const double *)q;
    return (a > b) - (a < b);
}

static void measure(int round, int parallel) {
    double latency[N], sum = 0;
    memset(result, 0, sizeof result);
    for (int i = 0; i < WARM + N; i++) {
        uint64_t start = now_ns();
        if (parallel) meet();
        sign_one(i, 0);
        if (parallel) meet();
        else sign_one(i, 1);
        uint64_t end = now_ns();
        CHECK(end > start);
        if (i >= WARM) {
            latency[i - WARM] = (end - start) / 1000.0;
            sum += latency[i - WARM];
        }
    }
    for (int i = 0; i < WARM + N; i++)
        for (int k = 0; k < 2; k++)
            CHECK(blodmta_rsa_verify(verifier[k], digest[i][k], 32, result[i][k], 256) == 1);
    qsort(latency, N, sizeof(double), compare);
    CHECK(printf("%d,%s,%d,2,%d,%.3f,%.3f,%.3f,%d\n", round, parallel ? "dual-parallel" : "dual-serial",
                 primary, N, sum / N, (latency[N / 2 - 1] + latency[N / 2]) / 2,
                 latency[(99 * N - 1) / 100], helper) > 0);
    CHECK(fflush(stdout) == 0);
}

int main(int argc, char **argv) {
    select_cpus(argc, argv);
    pin(primary);
    for (int k = 0; k < 2; k++) {
        EVP_PKEY *rsa = EVP_RSA_gen(2048);
        CHECK(rsa);
        key[k] = load(rsa, 1);
        verifier[k] = load(rsa, 0);
        EVP_PKEY_free(rsa);
    }
    CHECK(pthread_barrier_init(&barrier, NULL, 2) == 0);
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, second_key, NULL) == 0);
    CHECK(puts("round,mode,caller_cpu,keys,count,mean_us,p50_us,p99_us,helper_cpu") >= 0);
    for (int r = 1; r <= ROUNDS; r++) {
        for (int i = 0; i < WARM + N; i++) {
            for (int k = 0; k < 2; k++) {
                int tag[] = {r, i, k};
                CHECK(EVP_Digest(tag, sizeof tag, digest[i][k], NULL, EVP_sha256(), NULL) == 1);
            }
        }
        measure(r, r % 2 == 0);
        measure(r, r % 2 != 0);
    }
    CHECK(pthread_join(thread, NULL) == 0);
    CHECK(pthread_barrier_destroy(&barrier) == 0);
    for (int k = 0; k < 2; k++) {
        blodmta_rsa_free(verifier[k]);
        blodmta_rsa_free(key[k]);
    }
    return 0;
}
