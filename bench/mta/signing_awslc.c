/* Standalone benchmark adapter. Link AWS-LC statically inside its own
 * shared object with hidden library symbols to isolate it from OpenSSL. */
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#ifndef OPENSSL_IS_AWSLC
#error Compile against the isolated AWS-LC headers
#endif

void *control_load(const unsigned char *data, unsigned len) {
    BIO *bio = BIO_new_mem_buf(data, (int)len);
    EVP_PKEY *key = bio ? PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL) : NULL;
    BIO_free(bio);
    if (!key) return NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
    EVP_PKEY_free(key);
    if (ctx && EVP_PKEY_sign_init(ctx) == 1 &&
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) == 1 &&
        EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) == 1) return ctx;
    EVP_PKEY_CTX_free(ctx);
    return NULL;
}

int control_sign(void *ctx, unsigned char *digest, unsigned char *out) {
    size_t size = 256;
    return EVP_PKEY_sign(ctx, out, &size, digest, 32) == 1 && size == 256;
}

void control_free(void *ctx) {
    EVP_PKEY_CTX_free(ctx);
}
