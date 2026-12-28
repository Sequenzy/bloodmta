/* DKIM public-key verification (RSA-SHA256 DER SPKI and Ed25519 raw) through OpenSSL 3.
 * Results below zero are errors matching ossl.blood. OpenSSL's error queue is always emptied. */
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum { BAD_KEY = -1, NOT_RSA = -2, TOO_SHORT = -3, FAILED = -4, TOO_LONG = -5 };

/* Bounded per-thread cache of parsed DKIM public keys so OpenSSL 3's
 * d2i_PUBKEY provider lock is not contended on every verified message. */
enum { VERIFY_CACHE_SLOTS = 16, VERIFY_MAX_DER = 1024 };

typedef struct {
    size_t len;
    uint8_t der[VERIFY_MAX_DER];
    EVP_PKEY *pkey;
} rsa_verify_slot;

typedef struct {
    int used;
    uint8_t pub[32];
    EVP_PKEY *pkey;
} ed_verify_slot;

typedef struct {
    unsigned rsa_next;
    unsigned ed_next;
    rsa_verify_slot rsa[VERIFY_CACHE_SLOTS];
    ed_verify_slot ed[VERIFY_CACHE_SLOTS];
} verify_cache;

static pthread_once_t verify_cache_once = PTHREAD_ONCE_INIT;
static pthread_key_t verify_cache_key;
static int verify_cache_ready = 0;

static void verify_cache_destroy(void *ptr) {
    verify_cache *c = (verify_cache *)ptr;
    if (!c) return;
    for (unsigned i = 0; i < VERIFY_CACHE_SLOTS; ++i) {
        EVP_PKEY_free(c->rsa[i].pkey);
        EVP_PKEY_free(c->ed[i].pkey);
    }
    free(c);
}

static void verify_cache_init(void) {
    if (pthread_key_create(&verify_cache_key, verify_cache_destroy) == 0)
        verify_cache_ready = 1;
}

static verify_cache *thread_verify_cache(void) {
    pthread_once(&verify_cache_once, verify_cache_init);
    if (!verify_cache_ready) return NULL;
    verify_cache *c = (verify_cache *)pthread_getspecific(verify_cache_key);
    if (c) return c;
    c = (verify_cache *)calloc(1, sizeof(*c));
    if (c && pthread_setspecific(verify_cache_key, c) != 0) {
        free(c);
        return NULL;
    }
    return c;
}

static EVP_PKEY_CTX *verify_context(EVP_PKEY *key) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
    if (ctx && EVP_PKEY_verify_init(ctx) == 1
            && EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) == 1
            && EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) == 1) return ctx;
    EVP_PKEY_CTX_free(ctx);
    return NULL;
}

/* Verifies an RSA-SHA256 PKCS#1 v1.5 signature using a DER SubjectPublicKeyInfo key.
 * Rejects keys below 1024 bits (RFC 8301), above 4096 bits, or with abnormal/oversized
 * public exponents (> 64 bits, even, negative, 0, or 1). */
int64_t blodmta_rsa_verify_der(const uint8_t *der, size_t der_len, const uint8_t *digest, size_t digest_len,
                               const uint8_t *sig, size_t sig_len) {
    if (!der || der_len == 0 || der_len > 16384) { ERR_clear_error(); return BAD_KEY; }
    if (!digest || digest_len != 32) { ERR_clear_error(); return FAILED; }

    verify_cache *cache = der_len <= VERIFY_MAX_DER ? thread_verify_cache() : NULL;
    EVP_PKEY *pkey = NULL;
    int cached = 0;
    if (cache) {
        for (unsigned i = 0; i < VERIFY_CACHE_SLOTS; ++i) {
            rsa_verify_slot *s = &cache->rsa[i];
            if (s->pkey && s->len == der_len && memcmp(s->der, der, der_len) == 0) {
                pkey = s->pkey;
                cached = 1;
                break;
            }
        }
    }

    if (!pkey) {
        const unsigned char *p = der;
        pkey = d2i_PUBKEY(NULL, &p, (long)der_len);
        if (!pkey || p != der + der_len) {
            EVP_PKEY_free(pkey);
            ERR_clear_error();
            return BAD_KEY;
        }
        if (!EVP_PKEY_is_a(pkey, "RSA")) {
            EVP_PKEY_free(pkey);
            ERR_clear_error();
            return NOT_RSA;
        }
        int bits = EVP_PKEY_get_bits(pkey);
        if (bits < 1024) {
            EVP_PKEY_free(pkey);
            ERR_clear_error();
            return TOO_SHORT;
        }
        if (bits > 4096) {
            EVP_PKEY_free(pkey);
            ERR_clear_error();
            return TOO_LONG;
        }
        BIGNUM *e = NULL, *n = NULL;
        int got_e = EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e);
        int got_n = EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &n);
        int bad_e = !got_e || !e || BN_is_negative(e) || BN_num_bits(e) > 64 || !BN_is_odd(e) || BN_is_one(e) || BN_is_zero(e);
        int bad_n = !got_n || !n || BN_is_negative(n) || !BN_is_odd(n) || BN_num_bits(n) != bits;
        BN_free(e);
        BN_free(n);
        if (bad_e || bad_n) {
            EVP_PKEY_free(pkey);
            ERR_clear_error();
            return BAD_KEY;
        }
        if (cache) {
            rsa_verify_slot *slot = &cache->rsa[cache->rsa_next];
            cache->rsa_next = (cache->rsa_next + 1) % VERIFY_CACHE_SLOTS;
            EVP_PKEY_free(slot->pkey);
            slot->len = der_len;
            memcpy(slot->der, der, der_len);
            slot->pkey = pkey;
            cached = 1;
        }
    }

    int64_t result = 0;
    if (sig && sig_len > 0) {
        EVP_PKEY_CTX *ctx = verify_context(pkey);
        if (!ctx) {
            if (!cached) EVP_PKEY_free(pkey);
            ERR_clear_error();
            return FAILED;
        }
        int ok = EVP_PKEY_verify(ctx, sig, sig_len, digest, digest_len);
        result = ok == 1 ? 1 : 0;
        EVP_PKEY_CTX_free(ctx);
    }
    if (!cached) EVP_PKEY_free(pkey);
    ERR_clear_error();
    return result;
}

/* Verifies an Ed25519 signature over a 32-byte SHA-256 digest (RFC 8463) using a raw 32-byte public key. */
int64_t blodmta_ed25519_verify_raw(const uint8_t *pub, size_t pub_len, const uint8_t *digest, size_t digest_len,
                                   const uint8_t *sig, size_t sig_len) {
    if (!pub || pub_len != 32) { ERR_clear_error(); return BAD_KEY; }
    if (!digest || digest_len != 32) { ERR_clear_error(); return FAILED; }
    if (!sig || sig_len != 64) { ERR_clear_error(); return 0; }

    verify_cache *cache = thread_verify_cache();
    EVP_PKEY *pkey = NULL;
    int cached = 0;
    if (cache) {
        for (unsigned i = 0; i < VERIFY_CACHE_SLOTS; ++i) {
            if (cache->ed[i].used && memcmp(cache->ed[i].pub, pub, 32) == 0) {
                pkey = cache->ed[i].pkey;
                cached = 1;
                break;
            }
        }
    }
    if (!pkey) {
        pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, pub_len);
        if (!pkey) { ERR_clear_error(); return BAD_KEY; }
        if (cache) {
            ed_verify_slot *slot = &cache->ed[cache->ed_next];
            cache->ed_next = (cache->ed_next + 1) % VERIFY_CACHE_SLOTS;
            EVP_PKEY_free(slot->pkey);
            slot->used = 1;
            memcpy(slot->pub, pub, 32);
            slot->pkey = pkey;
            cached = 1;
        }
    }
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!mctx || EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) != 1) {
        EVP_MD_CTX_free(mctx);
        if (!cached) EVP_PKEY_free(pkey);
        ERR_clear_error();
        return FAILED;
    }
    int ok = EVP_DigestVerify(mctx, sig, sig_len, digest, digest_len);
    int64_t result = ok == 1 ? 1 : 0;
    EVP_MD_CTX_free(mctx);
    if (!cached) EVP_PKEY_free(pkey);
    ERR_clear_error();
    return result;
}
