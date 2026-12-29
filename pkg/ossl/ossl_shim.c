/* RSA signing with OpenSSL 3's EVP interface. Results below zero are errors; the reasons are
 * listed in ossl.blood. OpenSSL's error queue is always emptied, so an old error never shows up
 * in a later call on the same thread. */
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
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
    atomic_uint_fast64_t refs;
    EVP_PKEY *pkey;
    int is_ed25519;
#ifdef RSA_FAST
    fast_key *fast; /* NULL when OpenSSL does the signing */
#endif
    signer slots[SIGNERS];
} rsa_key;

enum { BAD_KEY = -1, NOT_RSA = -2, TOO_SHORT = -3, FAILED = -4, TOO_LARGE = -5 };

/* Without this, OpenSSL would ask for an encrypted key's password on the terminal. */
static int no_password(char *buf, int size, int writing, void *arg) {
    (void)buf; (void)size; (void)writing; (void)arg;
    return -1;
}

static int64_t keep_rsa(EVP_PKEY *key, uint32_t is_private, uint64_t *out) {
    if (!key) return BAD_KEY;
    int bits = EVP_PKEY_get_bits(key);
    int64_t result = !EVP_PKEY_is_a(key, "RSA") ? NOT_RSA
                   : bits < 1024 ? TOO_SHORT
                   : bits > 8192 ? TOO_LARGE
                   : bits;
    if (result < 0) {
        EVP_PKEY_free(key);
        return result;
    }
    EVP_PKEY_CTX *check = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    int valid = check && (is_private ? EVP_PKEY_check(check) : EVP_PKEY_public_check_quick(check)) == 1;
    EVP_PKEY_CTX_free(check);
    if (!valid) {
        EVP_PKEY_free(key);
        return BAD_KEY;
    }
    rsa_key *held = calloc(1, sizeof(*held));
    if (!held) { EVP_PKEY_free(key); return FAILED; }
    atomic_init(&held->refs, 1);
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
    OPENSSL_cleanse(digest, sizeof(digest));
    OPENSSL_cleanse(a, sizeof(a));
    OPENSSL_cleanse(b, sizeof(b));
    if (ok && wins > (TURNS - 1) / 2) { held->slots[0].fast = state; return; }
    fast_state_free(state);
    fast_key_free(held->fast);
    held->fast = NULL;
}
#endif

/* Reads a PEM key, private or public. Returns its size in bits. */
int64_t blodmta_rsa_load(const uint8_t *pem, size_t len, uint32_t is_private, uint64_t *out) {
    if (!out) { ERR_clear_error(); return BAD_KEY; }
    *out = 0;
    if (!pem || len == 0 || len > INT_MAX) { ERR_clear_error(); return BAD_KEY; }
    BIO *bio = BIO_new_mem_buf(pem, (int)len);
    if (!bio) { ERR_clear_error(); return FAILED; }
    EVP_PKEY *key = is_private ? PEM_read_bio_PrivateKey(bio, NULL, no_password, NULL)
                               : PEM_read_bio_PUBKEY(bio, NULL, no_password, NULL);
    BIO_free(bio);
    if (key && is_private && EVP_PKEY_is_a(key, "RSA")) {
        EVP_PKEY_CTX *sctx = context(key, 1);
        if (!sctx) {
            EVP_PKEY_free(key);
            ERR_clear_error();
            return BAD_KEY;
        }
        EVP_PKEY_CTX_free(sctx);
    }
    int64_t result = keep_rsa(key, is_private, out);
#ifdef RSA_FAST
    if (result > 0 && is_private) choose_signer((rsa_key *)(uintptr_t)*out);
#endif
    ERR_clear_error();
    return result;
}

#ifndef blodmta_rsa_load
void blodmta_rsa_retain(uint64_t key) {
    rsa_key *held = (rsa_key *)(uintptr_t)key;
    if (!held) return;
    atomic_fetch_add_explicit(&held->refs, 1, memory_order_relaxed);
}
#endif

void blodmta_rsa_free(uint64_t key) {
    rsa_key *held = (rsa_key *)(uintptr_t)key;
    if (!held) return;
    if (atomic_fetch_sub_explicit(&held->refs, 1, memory_order_acq_rel) != 1) return;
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
    if (!held || !digest || digest_len != 32) { ERR_clear_error(); return FAILED; }
    if (!sig || sig_len == 0) { ERR_clear_error(); return 0; }
    EVP_PKEY_CTX *ctx = context(held->pkey, 0);
    int ok = ctx ? EVP_PKEY_verify(ctx, sig, sig_len, digest, digest_len) : -1;
    int64_t result = ctx ? (ok == 1) : FAILED;
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
    return result;
}

/* Loads an Ed25519 private key in PEM (PKCS#8) form inside a ref-counted `rsa_key` handle
 * so it shares `blodmta_rsa_retain`, `blodmta_rsa_free`, and `KeyRing` tables uniformly.
 * Returns 256 on success, < 0 on error. */
int64_t blodmta_ed25519_load(const uint8_t *pem, size_t len, uint64_t *out) {
    if (!out) { ERR_clear_error(); return BAD_KEY; }
    *out = 0;
    if (!pem || len == 0 || len > INT_MAX) { ERR_clear_error(); return BAD_KEY; }
    BIO *bio = BIO_new_mem_buf(pem, (int)len);
    if (!bio) { ERR_clear_error(); return FAILED; }
    EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, NULL, no_password, NULL);
    BIO_free(bio);
    if (!key) { ERR_clear_error(); return BAD_KEY; }
    if (!EVP_PKEY_is_a(key, "ED25519")) {
        EVP_PKEY_free(key);
        ERR_clear_error();
        return NOT_RSA;
    }
    EVP_PKEY_CTX *check = EVP_PKEY_CTX_new(key, NULL);
    int ok = check ? EVP_PKEY_check(check) : 0;
    EVP_PKEY_CTX_free(check);
    if (ok != 1) {
        EVP_PKEY_free(key);
        ERR_clear_error();
        return BAD_KEY;
    }
    rsa_key *held = calloc(1, sizeof(*held));
    if (!held) { EVP_PKEY_free(key); ERR_clear_error(); return FAILED; }
    atomic_init(&held->refs, 1);
    held->pkey = key;
    held->is_ed25519 = 1;
    *out = (uint64_t)(uintptr_t)held;
    ERR_clear_error();
    return 256;
}

void blodmta_ed25519_free(uint64_t key) {
    blodmta_rsa_free(key);
}

/* Signs a 32-byte SHA-256 digest with Ed25519 (RFC 8463). Returns 64 on success. */
int64_t blodmta_ed25519_sign(uint64_t key, const uint8_t *digest, size_t digest_len, uint8_t *out, size_t cap) {
    rsa_key *held = (rsa_key *)(uintptr_t)key;
    if (!held || !held->pkey || !held->is_ed25519 || !digest || digest_len != 32 || !out || cap < 64) {
        ERR_clear_error();
        return FAILED;
    }
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    size_t sig_len = cap;
    int64_t result = FAILED;
    if (mctx && EVP_DigestSignInit(mctx, NULL, NULL, NULL, held->pkey) == 1
            && EVP_DigestSign(mctx, out, &sig_len, digest, digest_len) == 1
            && sig_len == 64) {
        result = 64;
    }
    EVP_MD_CTX_free(mctx);
    ERR_clear_error();
    return result;
}

#ifndef blodmta_rsa_load
/* Lock-free reader-side key generation store. Each committed reload installs a
 * pre-allocated immutable reference-counted table via an infallible pointer swap
 * and retains at least RING_HISTORY recent generations PLUS any older generation
 * still referenced by a worker thread's TLS cache. Worker threads cache their
 * retained generation table in pthread TLS with automatic thread-exit cleanup
 * (and safe uncached fallback if TLS init/setspecific fails), eliminating mutex
 * contention on the signing hot path. */
enum { RING_HISTORY = 64, RING_MISSING = -10, TLS_SLOTS = 4 };

typedef struct {
    char *name;
    size_t name_len;
    uint64_t hash;
    rsa_key *key;
    uint32_t bits;
} rsa_entry;

typedef struct rsa_table {
    atomic_uint_fast64_t refs;
    uint64_t epoch;
    size_t count;
    rsa_entry *entries;
    struct rsa_table *next_retired;
} rsa_table;

typedef struct {
    uint64_t ring_id;
    pthread_mutex_t mu;
    atomic_uint_fast64_t current_epoch;
    rsa_table *current;
    rsa_table *retired;
} rsa_ring;

typedef struct {
    uint64_t ring_id;
    rsa_table *table;
} tls_slot;

typedef struct {
    tls_slot slots[TLS_SLOTS];
    unsigned next;
} tls_cache;

static atomic_uint_fast64_t g_next_ring_id = 1;
static pthread_once_t g_tls_once = PTHREAD_ONCE_INIT;
static pthread_key_t g_tls_key;
static int g_tls_ready = 0;

static uint64_t fnv1a_bytes(const uint8_t *p, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; ++i) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void table_retain(rsa_table *t) {
    if (!t) return;
    atomic_fetch_add_explicit(&t->refs, 1, memory_order_relaxed);
}

static void table_release(rsa_table *t) {
    if (!t) return;
    if (atomic_fetch_sub_explicit(&t->refs, 1, memory_order_acq_rel) != 1) return;
    for (size_t i = 0; i < t->count; ++i) {
        free(t->entries[i].name);
        blodmta_rsa_free((uint64_t)(uintptr_t)t->entries[i].key);
    }
    free(t->entries);
    free(t);
}

static void tls_cache_destroy(void *raw) {
    tls_cache *c = (tls_cache *)raw;
    if (!c) return;
    for (unsigned i = 0; i < TLS_SLOTS; ++i) {
        table_release(c->slots[i].table);
    }
    free(c);
}

static void tls_init(void) {
    if (pthread_key_create(&g_tls_key, tls_cache_destroy) == 0) {
        g_tls_ready = 1;
    }
}

static rsa_table *ring_lookup_locked(rsa_ring *ring, uint64_t want_epoch) {
    if (want_epoch == 0) {
        return ring->current;
    }
    if (ring->current && ring->current->epoch == want_epoch) {
        return ring->current;
    }
    for (rsa_table *t = ring->retired; t != NULL; t = t->next_retired) {
        if (t->epoch == want_epoch) {
            return t;
        }
    }
    return NULL;
}

uint64_t blodmta_ring_new(void) {
    pthread_once(&g_tls_once, tls_init);
    rsa_ring *ring = calloc(1, sizeof(*ring));
    if (!ring) return 0;
    if (pthread_mutex_init(&ring->mu, NULL) != 0) {
        free(ring);
        return 0;
    }
    ring->ring_id = atomic_fetch_add_explicit(&g_next_ring_id, 1, memory_order_relaxed);
    atomic_init(&ring->current_epoch, 0);
    return (uint64_t)(uintptr_t)ring;
}

void blodmta_ring_free(uint64_t ring_handle) {
    rsa_ring *ring = (rsa_ring *)(uintptr_t)ring_handle;
    if (!ring) return;
    pthread_once(&g_tls_once, tls_init);
    if (g_tls_ready) {
        tls_cache *c = (tls_cache *)pthread_getspecific(g_tls_key);
        if (c) {
            for (unsigned i = 0; i < TLS_SLOTS; ++i) {
                if (c->slots[i].ring_id == ring->ring_id) {
                    table_release(c->slots[i].table);
                    c->slots[i].table = NULL;
                    c->slots[i].ring_id = 0;
                }
            }
        }
    }
    table_release(ring->current);
    rsa_table *t = ring->retired;
    while (t) {
        rsa_table *next = t->next_retired;
        t->next_retired = NULL;
        table_release(t);
        t = next;
    }
    pthread_mutex_destroy(&ring->mu);
    free(ring);
}

/* Phase 1: pre-allocates and populates an immutable rsa_table outside any ring lock.
 * Returns 0 on failure so KeyRing.prepare rolls back cleanly before commit. */
uint64_t blodmta_table_build(
    const uint8_t *names_packed,
    size_t names_len,
    const uint64_t *raws,
    size_t raws_len,
    const uint32_t *bits,
    size_t bits_len
) {
    if (raws_len != bits_len) return 0;
    rsa_table *fresh = calloc(1, sizeof(*fresh));
    if (!fresh) return 0;
    atomic_init(&fresh->refs, 1);
    fresh->epoch = 0;
    fresh->count = raws_len;
    if (raws_len > 0) {
        fresh->entries = calloc(raws_len, sizeof(rsa_entry));
        if (!fresh->entries) {
            free(fresh);
            return 0;
        }
        size_t pos = 0;
        for (size_t i = 0; i < raws_len; ++i) {
            size_t start = pos;
            while (pos < names_len && names_packed[pos] != 0) ++pos;
            if (pos >= names_len) {
                fresh->count = i;
                table_release(fresh);
                return 0;
            }
            size_t nlen = pos - start;
            char *copy = malloc(nlen + 1);
            if (!copy) {
                fresh->count = i;
                table_release(fresh);
                return 0;
            }
            if (nlen > 0) memcpy(copy, names_packed + start, nlen);
            copy[nlen] = '\0';
            blodmta_rsa_retain(raws[i]);
            fresh->entries[i].name = copy;
            fresh->entries[i].name_len = nlen;
            fresh->entries[i].hash = fnv1a_bytes((const uint8_t *)copy, nlen);
            fresh->entries[i].key = (rsa_key *)(uintptr_t)raws[i];
            fresh->entries[i].bits = bits[i];
            ++pos;
        }
    }
    return (uint64_t)(uintptr_t)fresh;
}

void blodmta_table_free(uint64_t table_handle) {
    table_release((rsa_table *)(uintptr_t)table_handle);
}

/* Phase 2: infallible pointer swap installing a pre-built rsa_table at `epoch`.
 * Retains the last RING_HISTORY generations, any table with active TLS refs, AND
 * any table with epoch >= min_pinned_epoch (explicitly pinned by in-flight signing
 * workers or split-signature helpers); reaps unreferenced old tables outside the lock. */
void blodmta_ring_install(uint64_t ring_handle, uint64_t epoch, uint64_t table_handle, uint64_t min_pinned_epoch) {
    rsa_ring *ring = (rsa_ring *)(uintptr_t)ring_handle;
    rsa_table *fresh = (rsa_table *)(uintptr_t)table_handle;
    if (!ring || !fresh || epoch == 0) {
        table_release(fresh);
        return;
    }
    fresh->epoch = epoch;
    fresh->next_retired = NULL;

    rsa_table *to_free = NULL;
    pthread_mutex_lock(&ring->mu);
    if (ring->current) {
        ring->current->next_retired = ring->retired;
        ring->retired = ring->current;
    }
    ring->current = fresh;
    atomic_store_explicit(&ring->current_epoch, epoch, memory_order_release);

    size_t kept = 0;
    rsa_table **prev = &ring->retired;
    while (*prev) {
        rsa_table *cur = *prev;
        int pinned = (min_pinned_epoch > 0 && cur->epoch >= min_pinned_epoch);
        if (kept < RING_HISTORY || pinned || atomic_load_explicit(&cur->refs, memory_order_acquire) > 1) {
            kept += 1;
            prev = &cur->next_retired;
        } else {
            *prev = cur->next_retired;
            cur->next_retired = to_free;
            to_free = cur;
        }
    }
    pthread_mutex_unlock(&ring->mu);

    while (to_free) {
        rsa_table *next = to_free->next_retired;
        to_free->next_retired = NULL;
        table_release(to_free);
        to_free = next;
    }
}

static void parse_key_epoch(const uint8_t *key_name, size_t key_len, size_t *base_len_out, uint64_t *epoch_out) {
    size_t base_len = key_len;
    uint64_t want_epoch = 0;
    for (size_t i = key_len; i > 0; --i) {
        if (key_name[i - 1] == 0x1f) {
            uint64_t parsed = 0;
            int valid = (i < key_len);
            for (size_t j = i; j < key_len; ++j) {
                if (key_name[j] < '0' || key_name[j] > '9') { valid = 0; break; }
                parsed = parsed * 10 + (uint64_t)(key_name[j] - '0');
            }
            if (valid && parsed > 0) {
                base_len = i - 1;
                want_epoch = parsed;
            }
            break;
        }
    }
    *base_len_out = base_len;
    *epoch_out = want_epoch;
}

static rsa_table *ring_acquire_table(rsa_ring *ring, uint64_t want_epoch, int *owned_out) {
    *owned_out = 0;
    pthread_once(&g_tls_once, tls_init);
    tls_cache *c = g_tls_ready ? (tls_cache *)pthread_getspecific(g_tls_key) : NULL;
    int slot_idx = -1;
    if (c) {
        for (int i = 0; i < TLS_SLOTS; ++i) {
            if (c->slots[i].ring_id == ring->ring_id) {
                slot_idx = i;
                if (c->slots[i].table && c->slots[i].table->epoch == want_epoch) {
                    return c->slots[i].table;
                }
                break;
            }
        }
    }
    pthread_mutex_lock(&ring->mu);
    rsa_table *t = ring_lookup_locked(ring, want_epoch);
    table_retain(t);
    pthread_mutex_unlock(&ring->mu);
    if (!t) return NULL;

    if (g_tls_ready) {
        if (!c) {
            c = calloc(1, sizeof(*c));
            if (c && pthread_setspecific(g_tls_key, c) != 0) {
                free(c);
                c = NULL;
            }
        }
        if (c) {
            int dst = slot_idx >= 0 ? slot_idx : (int)(c->next++ % TLS_SLOTS);
            rsa_table *old_cached = c->slots[dst].table;
            c->slots[dst].ring_id = ring->ring_id;
            c->slots[dst].table = t;
            table_release(old_cached);
            return t;
        }
    }
    *owned_out = 1;
    return t;
}

/* Pre-warms the calling thread's TLS cache for `key_name`'s pinned generation so
 * active signing jobs (including split-signature primaries) keep the generation alive. */
void blodmta_ring_warm(uint64_t ring_handle, const uint8_t *key_name, size_t key_len) {
    rsa_ring *ring = (rsa_ring *)(uintptr_t)ring_handle;
    if (!ring || !key_name || key_len == 0) return;
    size_t base_len = 0;
    uint64_t want_epoch = 0;
    parse_key_epoch(key_name, key_len, &base_len, &want_epoch);
    if (want_epoch == 0) {
        want_epoch = atomic_load_explicit(&ring->current_epoch, memory_order_acquire);
    }
    if (want_epoch == 0) return;
    int owned = 0;
    rsa_table *t = ring_acquire_table(ring, want_epoch, &owned);
    if (owned) table_release(t);
}

/* Pre-warms the calling thread's TLS cache and returns 0 for RSA, 1 for Ed25519, or RING_MISSING (-10). */
int64_t blodmta_ring_algorithm(uint64_t ring_handle, const uint8_t *key_name, size_t key_len) {
    rsa_ring *ring = (rsa_ring *)(uintptr_t)ring_handle;
    if (!ring || !key_name || key_len == 0) return RING_MISSING;
    size_t base_len = 0;
    uint64_t want_epoch = 0;
    parse_key_epoch(key_name, key_len, &base_len, &want_epoch);
    if (want_epoch == 0) {
        want_epoch = atomic_load_explicit(&ring->current_epoch, memory_order_acquire);
    }
    if (want_epoch == 0) return RING_MISSING;
    int owned = 0;
    rsa_table *t = ring_acquire_table(ring, want_epoch, &owned);
    if (!t) return RING_MISSING;
    uint64_t h = fnv1a_bytes(key_name, base_len);
    int64_t res = RING_MISSING;
    for (size_t i = 0; i < t->count; ++i) {
        if (t->entries[i].hash == h && t->entries[i].name_len == base_len &&
                memcmp(t->entries[i].name, key_name, base_len) == 0) {
            res = t->entries[i].key->is_ed25519 ? 1 : 0;
            break;
        }
    }
    if (owned) table_release(t);
    return res;
}

int64_t blodmta_ring_sign(
    uint64_t ring_handle,
    const uint8_t *key_name,
    size_t key_len,
    const uint8_t *digest,
    size_t digest_len,
    uint8_t *out,
    size_t cap
) {
    rsa_ring *ring = (rsa_ring *)(uintptr_t)ring_handle;
    if (!ring || !key_name || key_len == 0 || !digest || digest_len != 32 || !out) return FAILED;
    size_t base_len = 0;
    uint64_t want_epoch = 0;
    parse_key_epoch(key_name, key_len, &base_len, &want_epoch);
    if (want_epoch == 0) {
        want_epoch = atomic_load_explicit(&ring->current_epoch, memory_order_acquire);
    }
    if (want_epoch == 0) return RING_MISSING;

    int owned = 0;
    rsa_table *t = ring_acquire_table(ring, want_epoch, &owned);
    if (!t) return RING_MISSING;

    uint64_t h = fnv1a_bytes(key_name, base_len);
    int64_t res = RING_MISSING;
    for (size_t i = 0; i < t->count; ++i) {
        if (t->entries[i].hash == h && t->entries[i].name_len == base_len &&
                memcmp(t->entries[i].name, key_name, base_len) == 0) {
            if (t->entries[i].key->is_ed25519) {
                if (cap < 64) { res = FAILED; break; }
                res = blodmta_ed25519_sign((uint64_t)(uintptr_t)t->entries[i].key, digest, digest_len, out, 64);
            } else {
                size_t need = ((size_t)t->entries[i].bits + 7) / 8;
                if (cap < need) { res = FAILED; break; }
                res = blodmta_rsa_sign((uint64_t)(uintptr_t)t->entries[i].key, digest, digest_len, out, need);
            }
            break;
        }
    }
    if (owned) table_release(t);
    return res;
}
#endif
