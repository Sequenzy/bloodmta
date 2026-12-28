/* Differential fuzz harness for pkg/spool/packing.c (SIMD vs scalar) and pkg/spool/crc32c.c.
 *
 * Build with libFuzzer + ASan/UBSan:
 *   clang -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
 *     pkg/spool/crc32c.c fuzz/c/fuzz_packing.c -o fuzz_packing
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Include packing.c once with native SIMD and once forced scalar under renamed symbols
 * so every mutated input is differentially checked between both implementations. */
#define blodmta_pack blodmta_pack_native
#define blodmta_unpack blodmta_unpack_native
#include "../../pkg/spool/packing.c"
#undef blodmta_pack
#undef blodmta_unpack

#define BLODMTA_PACK_SCALAR 1
#define alphabet alphabet_scalar
#define sextet_plus_one sextet_plus_one_scalar
#define digit digit_scalar
#define decode_quad decode_quad_scalar
#define encode_triple encode_triple_scalar
#define blodmta_pack blodmta_pack_scalar
#define blodmta_unpack blodmta_unpack_scalar
#undef PACK_NEON
#undef PACK_AVX2
#include "../../pkg/spool/packing.c"
#undef blodmta_pack
#undef blodmta_unpack

extern int64_t blodmta_crc32c(const uint8_t *data, size_t n);

static uint32_t crc32c_ref(const uint8_t *data, size_t n) {
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < n; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc >> 1) ^ ((crc & 1u) ? UINT32_C(0x82f63b78) : 0u);
        }
    }
    return ~crc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 65536) size = 65536;

    /* 1. CRC32C hardware vs portable reference check. */
    int64_t hw = blodmta_crc32c(data, size);
    if (hw >= 0) {
        uint32_t ref = crc32c_ref(data, size);
        if ((uint32_t)hw != ref) abort();
    }

    /* 2. Differential pack (untrusted MIME Base64 bytes): native SIMD vs scalar. */
    size_t cap = size + 64;
    uint8_t *out_nat = malloc(cap);
    uint8_t *out_sca = malloc(cap);
    if (!out_nat || !out_sca) { free(out_nat); free(out_sca); return 0; }
    memset(out_nat, 0xCC, cap);
    memset(out_sca, 0xDD, cap);

    int64_t r_nat = blodmta_pack_native(data, size, out_nat, cap);
    int64_t r_sca = blodmta_pack_scalar(data, size, out_sca, cap);
    if (r_nat != r_sca) abort();
    if (r_nat > 0 && memcmp(out_nat, out_sca, (size_t)r_nat) != 0) abort();

    /* If pack accepted, re-verify with exact-sized allocation (zero ASan slop) and
     * undersized capacity checks, then confirm unpack reproduces exact original bytes. */
    if (r_nat >= 0) {
        if (r_nat > 0) {
            uint8_t *exact = malloc((size_t)r_nat);
            if (exact) {
                int64_t ex = blodmta_pack_native(data, size, exact, (size_t)r_nat);
                if (ex != r_nat || memcmp(exact, out_sca, (size_t)r_nat) != 0) abort();
                if (blodmta_pack_native(data, size, exact, (size_t)r_nat - 1) != -1) abort();
                if (blodmta_pack_native(data, size, exact, 0) != -1) abort();
                free(exact);
            }
        }
        uint8_t *wire_nat = malloc(size > 0 ? size : 1);
        uint8_t *wire_sca = malloc(size > 0 ? size : 1);
        if (wire_nat && wire_sca) {
            int64_t wn = blodmta_unpack_native(out_nat, (size_t)r_nat, wire_nat, size);
            int64_t ws = blodmta_unpack_scalar(out_sca, (size_t)r_sca, wire_sca, size);
            if (wn != (int64_t)size || ws != (int64_t)size) abort();
            if (size > 0 && (memcmp(wire_nat, data, size) != 0 || memcmp(wire_sca, data, size) != 0)) abort();
            if (size > 0 && blodmta_unpack_native(out_nat, (size_t)r_nat, wire_nat, size - 1) != -1) abort();
        }
        free(wire_nat);
        free(wire_sca);
    }
    free(out_nat);
    free(out_sca);

    /* 3. Round-trip arbitrary binary bytes through unpack -> pack (native vs scalar). */
    size_t lines = size / 57;
    size_t tail = size % 57;
    size_t need = lines * 78 + (tail ? ((tail + 2) / 3) * 4 + 2 : (size ? 0 : 2));
    uint8_t *enc_nat = malloc(need + 1);
    uint8_t *enc_sca = malloc(need + 1);
    uint8_t *dec = malloc(size + 1);
    if (enc_nat && enc_sca && dec) {
        int64_t en = blodmta_unpack_native(data, size, enc_nat, need);
        int64_t es = blodmta_unpack_scalar(data, size, enc_sca, need);
        if (en != (int64_t)need || es != (int64_t)need) abort();
        if (memcmp(enc_nat, enc_sca, need) != 0) abort();
        int64_t dn = blodmta_pack_native(enc_nat, need, dec, size);
        if (dn != (int64_t)size) abort();
        if (size > 0 && memcmp(dec, data, size) != 0) abort();

        /* Also mutate one byte of the valid encoded output and verify native == scalar. */
        if (need > 0 && size > 0) {
            size_t idx = data[0] % need;
            enc_nat[idx] ^= (uint8_t)(data[size - 1] | 1u);
            uint8_t *d1 = malloc(size + 64);
            uint8_t *d2 = malloc(size + 64);
            if (d1 && d2) {
                int64_t p1 = blodmta_pack_native(enc_nat, need, d1, size + 64);
                int64_t p2 = blodmta_pack_scalar(enc_nat, need, d2, size + 64);
                if (p1 != p2) abort();
                if (p1 > 0 && memcmp(d1, d2, (size_t)p1) != 0) abort();
            }
            free(d1);
            free(d2);
        }
    }
    free(enc_nat);
    free(enc_sca);
    free(dec);
    return 0;
}

#ifdef BLODMTA_FUZZ_STANDALONE
int main(int argc, char **argv) {
    for (int i = 1; i < argc; ++i) {
        FILE *f = fopen(argv[i], "rb");
        if (!f) continue;
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        if (sz < 0 || sz > 1024 * 1024) { fclose(f); continue; }
        fseek(f, 0, SEEK_SET);
        uint8_t *buf = malloc((size_t)sz + 1);
        if (!buf) { fclose(f); continue; }
        size_t n = fread(buf, 1, (size_t)sz, f);
        fclose(f);
        LLVMFuzzerTestOneInput(buf, n);
        free(buf);
    }
    return 0;
}
#endif
