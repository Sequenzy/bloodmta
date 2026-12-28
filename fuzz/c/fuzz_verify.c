/* Fuzz harness for pkg/ossl/verify_shim.c and pkg/ossl/ossl_shim.c
 * (untrusted DNS DKIM DER public keys, Ed25519 keys, signatures, and PEM keys).
 *
 * Build with libFuzzer + ASan/UBSan:
 *   clang -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
 *     pkg/ossl/verify_shim.c pkg/ossl/ossl_shim.c fuzz/c/fuzz_verify.c -lcrypto -lpthread -o fuzz_verify
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int64_t blodmta_rsa_verify_der(const uint8_t *der, size_t der_len,
                                      const uint8_t *digest, size_t digest_len,
                                      const uint8_t *sig, size_t sig_len);
extern int64_t blodmta_ed25519_verify_raw(const uint8_t *pub, size_t pub_len,
                                          const uint8_t *digest, size_t digest_len,
                                          const uint8_t *sig, size_t sig_len);
extern int64_t blodmta_rsa_load(const uint8_t *pem, size_t len, uint32_t is_private, uint64_t *out);
extern void blodmta_rsa_free(uint64_t key);
extern int64_t blodmta_rsa_verify(uint64_t key, const uint8_t *digest, size_t digest_len,
                                  const uint8_t *sig, size_t sig_len);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;
    uint8_t mode = data[0] % 3u;
    const uint8_t *p = data + 1;
    size_t len = size - 1;
    uint8_t digest[32];
    memset(digest, 0xA5, sizeof(digest));
    if (len >= 32) {
        memcpy(digest, p, 32);
        p += 32;
        len -= 32;
    }

    if (mode == 0) {
        /* DER SPKI key + signature into RSA verifier (exercises d2i_PUBKEY,
         * bit-length checks, exponent validation, and thread-local key cache).
         * Use a 2-byte big-endian length prefix so mutations to the signature
         * never shift the DER key boundary. */
        if (len < 2) return 0;
        size_t der_len = ((size_t)p[0] << 8) | (size_t)p[1];
        p += 2;
        len -= 2;
        if (der_len > len) der_len = len;
        const uint8_t *der = p;
        const uint8_t *sig = p + der_len;
        size_t sig_len = len - der_len;
        (void)blodmta_rsa_verify_der(der, der_len, digest, sizeof(digest), sig, sig_len);
        /* Repeat once to hit the thread-local verification cache path on valid DER keys. */
        (void)blodmta_rsa_verify_der(der, der_len, digest, sizeof(digest), sig, sig_len);
    } else if (mode == 1) {
        /* Raw Ed25519 public key + signature (including malformed lengths). */
        size_t pub_len = (len >= 32) ? 32 : len;
        const uint8_t *sig = (len > pub_len) ? (p + pub_len) : p;
        size_t sig_len = (len > pub_len) ? (len - pub_len) : 0;
        (void)blodmta_ed25519_verify_raw(p, pub_len, digest, sizeof(digest), sig, sig_len);
        (void)blodmta_ed25519_verify_raw(p, pub_len, digest, sizeof(digest), sig, sig_len);
    } else {
        /* PEM key loader (public and private). */
        uint64_t key = 0;
        uint32_t is_priv = (data[0] & 1u);
        int64_t bits = blodmta_rsa_load(p, len, is_priv, &key);
        if (bits > 0 && key) {
            (void)blodmta_rsa_verify(key, digest, sizeof(digest), p, len > 512 ? 512 : len);
            blodmta_rsa_free(key);
        }
    }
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
