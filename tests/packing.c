/* Run with python3 tests/test_packing.py from the repository root. */
#define _GNU_SOURCE
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern int64_t blodmta_pack(const uint8_t *, size_t, uint8_t *, size_t);
extern int64_t blodmta_unpack(const uint8_t *, size_t, uint8_t *, size_t);

static size_t length, checks;
#define CHECK(expr) do { \
    ++checks; \
    if (!(expr)) { \
        fprintf(stderr, "length %zu, line %d: %s\n", length, __LINE__, #expr); \
        exit(1); \
    } \
} while (0)

/* OpenSSL supplies the base64 alphabet and padding. Wrap every 57 octets
 * in a 76-character MIME line. The codec maps empty input to one CRLF. */
static size_t encode(const uint8_t *src, size_t n, uint8_t *wire) {
    size_t pos = 0;
    do {
        int take = n > 57 ? 57 : (int)n;
        int wrote = EVP_EncodeBlock(wire + pos, src, take);
        CHECK(wrote >= 0);
        pos += wrote;
        wire[pos++] = '\r';
        wire[pos++] = '\n';
        src += take;
        n -= take;
    } while (n);
    return pos;
}

/* A permissive decode is safe only when re-encoding reproduces every
 * original byte, including the line breaks and unused bits in the last quad. */
static void compare(const uint8_t *wire, size_t n) {
    uint8_t flat[256], expected[256], canonical[512], got[256];
    CHECK(n <= sizeof(flat));
    size_t m = 0;
    for (size_t i = 0; i < n; ++i)
        if (wire[i] != '\r' && wire[i] != '\n') flat[m++] = wire[i];
    int bytes = m ? EVP_DecodeBlock(expected, flat, (int)m) : 0;
    if (bytes > 0 && m >= 2 && flat[m - 1] == '=') bytes -= 1 + (flat[m - 2] == '=');
    if (bytes < 0 || encode(expected, (size_t)bytes, canonical) != n || memcmp(wire, canonical, n))
        bytes = -1;
    CHECK(blodmta_pack(wire, n, got, sizeof(got)) == bytes);
    if (bytes >= 0) CHECK(!memcmp(got, expected, (size_t)bytes));
}

static void substitutions(void) {
    uint8_t src[117], wire[256];
    for (size_t i = 0; i < sizeof(src); ++i) src[i] = (uint8_t)rand();
    /* Two complete lines and an optional partial line, with all padding
     * lengths. Change every byte, including CRLF and overlapping SIMD loads. */
    for (length = 112; length <= sizeof(src); ++length) {
        size_t m = encode(src, length, wire);
        for (size_t i = 0; i < m; ++i) {
            uint8_t saved = wire[i];
            for (unsigned c = 0; c < 256; ++c) {
                wire[i] = (uint8_t)c;
                compare(wire, m);
            }
            wire[i] = saved;
            compare(wire, i);  /* every possible truncation */
        }
    }
}

/* A vector decoder can collect errors across the entire run. An invalid
 * byte must still reject the run after hundreds of subsequent valid lines. */
static void long_run(void) {
    uint8_t src[37500], wire[(sizeof(src) + 56) / 57 * 78], out[sizeof(src)];
    length = sizeof(src);
    for (size_t i = 0; i < length; ++i) src[i] = (uint8_t)rand();
    size_t m = encode(src, length, wire);
    CHECK(m <= sizeof(wire));
    const size_t lines = (m - 1) / 78;
    for (size_t line = 0; line < lines; ++line) {
        size_t pos = line * 78 + line % 78;
        uint8_t saved = wire[pos];
        wire[pos] |= 0x80;
        CHECK(blodmta_pack(wire, m, out, length) == -1);
        wire[pos] = saved;
    }
    CHECK(blodmta_pack(wire, m, out, length) == (int64_t)length);
    CHECK(!memcmp(src, out, length));
}

/* End each buffer at an inaccessible page, even for one-byte-short output.
 * Vary the starting alignment across small inputs and real attachment sizes. */
static void boundaries(void) {
    enum { MAX = 37800 };
    uint8_t reference[2 * MAX + 8];
    long page = sysconf(_SC_PAGESIZE);
    CHECK(page > 0);
    size_t stride = ((sizeof(reference) + page - 1) / page + 1) * page;
    uint8_t *base = mmap(NULL, 3 * stride, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(base != MAP_FAILED);
    uint8_t *end = base + stride - page;
    for (size_t i = 0; i < 3; ++i) CHECK(!mprotect(end + i * stride, page, PROT_NONE));
    for (size_t n = 0; n <= MAX; ++n) {
        if (n >= 768 && n < 37200) continue;
        length = n;
        uint8_t *src = end - n, *out = end + stride - n;
        for (size_t j = 0; j < n; ++j) src[j] = (uint8_t)rand();
        size_t m = encode(src, n, reference);
        uint8_t *wire = end + 2 * stride - m;
        CHECK(blodmta_unpack(src, n, wire + 1, m - 1) == -1);
        CHECK(blodmta_unpack(src, n, wire, m) == (int64_t)m);
        CHECK(!memcmp(wire, reference, m));
        if (n) CHECK(blodmta_pack(wire, m, out + 1, n - 1) == -1);
        CHECK(blodmta_pack(wire, m, out, n) == (int64_t)n);
        CHECK(!memcmp(src, out, n));
    }
    CHECK(!munmap(base, 3 * stride));
}

int main(void) {
    uint8_t wire[8], out[8];
    CHECK(blodmta_pack(NULL, 0, NULL, 0) == -1);
    CHECK(blodmta_unpack(NULL, 0, wire, 2) == 2);
    CHECK(blodmta_pack(wire, 2, NULL, 0) == 0);
    CHECK(blodmta_unpack(NULL, 1, wire, sizeof(wire)) == -1);
    CHECK(blodmta_unpack(out, 1, NULL, sizeof(wire)) == -1);
    CHECK(blodmta_pack((const uint8_t *)"YQ==\r\n", 6, NULL, 1) == -1);
    CHECK(blodmta_pack((const uint8_t *)"YT==\r\n", 6, out, sizeof(out)) == -1);
    CHECK(blodmta_pack((const uint8_t *)"YWJ=\r\n", 6, out, sizeof(out)) == -1);
    CHECK(blodmta_pack((const uint8_t *)"YQ==\r\nZQ==\r\n", 12, out, sizeof(out)) == -1);
    CHECK(blodmta_unpack(wire, SIZE_MAX, out, SIZE_MAX) == -1);
#if SIZE_MAX > INT64_MAX
    CHECK(blodmta_unpack(wire, INT64_MAX, out, SIZE_MAX) == -1);
    CHECK(blodmta_pack(wire, SIZE_MAX, out, 0) == -1);
#endif
    srand(7349);
    substitutions();
    boundaries();
    long_run();
#ifdef BLODMTA_PACK_TEST
    extern int blodmta_simd_decoded, blodmta_simd_encoded;
    const char *simd = NULL;
#if defined(__x86_64__) && !defined(BLODMTA_PACK_SCALAR)
    if (__builtin_cpu_supports("avx2")) simd = "AVX2";
#elif defined(__aarch64__) && defined(__ARM_NEON) && !defined(BLODMTA_PACK_SCALAR)
    simd = "NEON";
#endif
    CHECK(blodmta_simd_decoded == (simd != NULL));
    CHECK(blodmta_simd_encoded == (simd != NULL));
    printf("ok   packing %s (%zu checks)\n", simd ? simd : "scalar", checks);
#else
    printf("ok   packing (%zu checks)\n", checks);
#endif
    return 0;
}
