/* RSA signing with OpenSSL 3's EVP interface. Results below zero are errors; the reasons are
 * listed in ossl.blood. OpenSSL's error queue is always emptied, so an old error never shows up
 * in a later call on the same thread. */
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <limits.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "rsa_fast.h"

/* Retain a small, bounded set of exclusively claimed signing contexts per key.
 * Allocate expensive provider state only on demand. No state survives key
 * teardown, and pooled contexts can never be shared by simultaneous calls. */
enum { SIGNERS = 32 };
typedef struct {
    atomic_bool busy;
    EVP_PKEY_CTX *ctx;
#ifdef RSA_FAST
    fast_state *fast;
#endif
} signer;

typedef struct {
    EVP_PKEY *pkey;
#ifdef RSA_FAST
    fast_key *fast; /* NULL when OpenSSL does the signing */
#endif
    signer slots[SIGNERS];
} rsa_key;

enum { BAD_KEY = -1, NOT_RSA = -2, TOO_SHORT = -3, FAILED = -4, TOO_LONG = -5 };

/* Without this, OpenSSL would ask for an encrypted key's password on the terminal. */
static int no_password(char *buf, int size, int writing, void *arg) {
    (void)buf; (void)size; (void)writing; (void)arg;
    return -1;
}

static int64_t keep_rsa(EVP_PKEY *key, uint64_t *out) {
    if (!key) return BAD_KEY;
    int bits = EVP_PKEY_get_bits(key);
    int64_t result = !EVP_PKEY_is_a(key, "RSA") ? NOT_RSA : bits < 1024 ? TOO_SHORT : bits;
    if (result < 0) {
        EVP_PKEY_free(key);
        return result;
    }
    rsa_key *held = calloc(1, sizeof(*held));
    if (!held) { EVP_PKEY_free(key); return FAILED; }
    held->pkey = key;
    for (unsigned i = 0; i < SIGNERS; ++i) atomic_init(&held->slots[i].busy, 0);
    *out = (uint64_t)(uintptr_t)held;
    return result;
}

/* A context for PKCS#1 v1.5 with SHA-256. */
static EVP_PKEY_CTX *context(EVP_PKEY *key, int signing) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
    if (ctx && (signing ? EVP_PKEY_sign_init(ctx) : EVP_PKEY_verify_init(ctx)) == 1
            && EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) == 1
            && EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) == 1) return ctx;
    EVP_PKEY_CTX_free(ctx);
    return NULL;
}

#ifdef RSA_FAST
static uint64_t now_ns(void) {
    struct timespec t;
#ifdef CLOCK_THREAD_CPUTIME_ID
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t) == 0)
        return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
#endif
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

/* Which code is faster depends on the processor, so time both, a few milliseconds in all.
 * Skipping the cold first turn, alternating order, and counting paired per-turn wins with
 * thread CPU time ignores frequency steps and OS scheduling noise. */
static void choose_signer(rsa_key *held) {
    enum { TURNS = 6 };
    uint8_t digest[32] = { 0 }, a[256], b[256];
    int wins = 0;
    held->fast = fast_key_new(held->pkey);
    if (!held->fast) return;
    EVP_PKEY_CTX *ctx = context(held->pkey, 1);
    fast_state *state = fast_state_new(held->fast);
    int ok = ctx && state;
    for (int i = 0; ok && i < TURNS; ++i) {
        size_t len = sizeof(b);
        uint64_t t0, t1, dt_ours, dt_theirs;
        digest[0] = (uint8_t)i;
        if ((i & 1) == 0) {
            t0 = now_ns();
            ok = fast_sign(held->fast, state, digest, a);
            t1 = now_ns();
            dt_ours = t1 - t0;
            ok = ok && EVP_PKEY_sign(ctx, b, &len, digest, sizeof(digest)) == 1 && len == sizeof(b);
            dt_theirs = now_ns() - t1;
        } else {
            t0 = now_ns();
            ok = EVP_PKEY_sign(ctx, b, &len, digest, sizeof(digest)) == 1 && len == sizeof(b);
            t1 = now_ns();
            dt_theirs = t1 - t0;
            ok = ok && fast_sign(held->fast, state, digest, a);
            dt_ours = now_ns() - t1;
        }
        ok = ok && memcmp(a, b, sizeof(b)) == 0;
        if (i > 0 && dt_ours < dt_theirs) ++wins;
    }
    EVP_PKEY_CTX_free(ctx);
    if (ok && wins > (TURNS - 1) / 2) { held->slots[0].fast = state; return; }
    fast_state_free(state);
    fast_key_free(held->fast);
    held->fast = NULL;
}
#endif

/* Reads a PEM key, private or public. Returns its size in bits. */
int64_t blodmta_rsa_load(const uint8_t *pem, size_t len, uint32_t is_private, uint64_t *out) {
    *out = 0;
    if (len == 0 || len > INT_MAX) return BAD_KEY;
    BIO *bio = BIO_new_mem_buf(pem, (int)len);
    if (!bio) { ERR_clear_error(); return FAILED; }
    EVP_PKEY *key = is_private ? PEM_read_bio_PrivateKey(bio, NULL, no_password, NULL)
                               : PEM_read_bio_PUBKEY(bio, NULL, no_password, NULL);
    BIO_free(bio);
    int64_t result = keep_rsa(key, out);
#ifdef RSA_FAST
    if (result > 0 && is_private) choose_signer((rsa_key *)(uintptr_t)*out);
#endif
    ERR_clear_error();
    return result;
}

void blodmta_rsa_free(uint64_t key) {
    rsa_key *held = (rsa_key *)(uintptr_t)key;
    if (!held) return;
    for (unsigned i = 0; i < SIGNERS; ++i) {
        EVP_PKEY_CTX_free(held->slots[i].ctx);
#ifdef RSA_FAST
        fast_state_free(held->slots[i].fast);
#endif
    }
#ifdef RSA_FAST
    fast_key_free(held->fast);
#endif
    EVP_PKEY_free(held->pkey);
    free(held);
}

/* Keep the first context on the original key. Concurrent signers can use
 * independent provider key objects. Providers that cannot duplicate a key
 * still work with the original handle. The context owns its key reference. */
static EVP_PKEY_CTX *new_signer(EVP_PKEY *key, unsigned slot) {
    if (slot == 0) return context(key, 1);
    EVP_PKEY *copy = EVP_PKEY_dup(key);
    if (!copy) { ERR_clear_error(); return context(key, 1); }
    EVP_PKEY_CTX *ctx = context(copy, 1);
    EVP_PKEY_free(copy);
    return ctx;
}

/* Signs a 32-byte SHA-256 digest. Returns the signature's length. */
int64_t blodmta_rsa_sign(uint64_t key, const uint8_t *digest, size_t digest_len, uint8_t *out, size_t cap) {
    size_t len = cap;
    int64_t result = FAILED;
    /* With no buffer, OpenSSL would report the size it needs and call that success. */
    rsa_key *held = (rsa_key *)(uintptr_t)key;
    if (!held || !out || !digest || digest_len != 32) { ERR_clear_error(); return FAILED; }
    signer *slot = NULL;
    for (unsigned i = 0; i < SIGNERS; ++i) {
        signer *s = &held->slots[i];
        if (atomic_load_explicit(&s->busy, memory_order_relaxed) ||
                atomic_exchange_explicit(&s->busy, 1, memory_order_acquire)) continue;
        slot = s;
        break;
    }
#ifdef RSA_FAST
    if (slot && held->fast && cap >= 256) {
        if (!slot->fast) slot->fast = fast_state_new(held->fast);
        if (slot->fast && fast_sign(held->fast, slot->fast, digest, out)) {
            atomic_store_explicit(&slot->busy, 0, memory_order_release);
            ERR_clear_error();
            return 256;
        }
        /* Never trust this state again, and let OpenSSL sign. */
        fast_state_free(slot->fast);
        slot->fast = NULL;
        ERR_clear_error();
    }
#endif
    if (slot && !slot->ctx) slot->ctx = new_signer(held->pkey, (unsigned)(slot - held->slots));
    /* Above the cache bound, retain the original one-context-per-call path. */
    EVP_PKEY_CTX *ctx = slot ? slot->ctx : context(held->pkey, 1);
    if (ctx && EVP_PKEY_sign(ctx, out, &len, digest, digest_len) == 1) result = (int64_t)len;
    if (!slot || result < 0) {
        EVP_PKEY_CTX_free(ctx);
        if (slot) slot->ctx = NULL;
    }
    if (slot) atomic_store_explicit(&slot->busy, 0, memory_order_release);
    ERR_clear_error();
    return result;
}

/* Returns 1 for a good signature, 0 for a bad one. */
int64_t blodmta_rsa_verify(uint64_t key, const uint8_t *digest, size_t digest_len, const uint8_t *sig, size_t sig_len) {
    rsa_key *held = (rsa_key *)(uintptr_t)key;
    EVP_PKEY_CTX *ctx = held && digest_len == 32 ? context(held->pkey, 0) : NULL;
    int ok = ctx ? EVP_PKEY_verify(ctx, sig, sig_len, digest, digest_len) : -1;
    int64_t result = ctx ? (ok == 1) : FAILED;
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
    return result;
}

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

/* Verifies an RSA-SHA256 PKCS#1 v1.5 signature using a DER SubjectPublicKeyInfo key.
 * Rejects keys below 1024 bits (RFC 8301), above 4096 bits, or with abnormal/oversized
 * public exponents (> 64 bits, even, 0, or 1). */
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
        BIGNUM *e = NULL;
        int got_e = EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e);
        int bad_e = !got_e || !e || BN_is_negative(e) || BN_num_bits(e) > 64 || !BN_is_odd(e) || BN_is_one(e) || BN_is_zero(e);
        BN_free(e);
        if (bad_e) {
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
        EVP_PKEY_CTX *ctx = context(pkey, 0);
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
