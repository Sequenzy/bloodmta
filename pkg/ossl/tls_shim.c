/* TLS over memory with OpenSSL 3. Nothing here touches a socket. Results below zero are errors,
 * explained by blodmta_tls_why. A session is used by one thread at a time; a context only read. */
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum { FAILED = -1, ENDED = -2 };

static _Thread_local char why[256];

/* Keeps the first error in the queue, which is the cause, and empties the queue. */
static int64_t failed(const char *fallback) {
    unsigned long code = ERR_get_error();
    const char *reason = code ? ERR_reason_error_string(code) : NULL;
    snprintf(why, sizeof why, "%s", reason ? reason : fallback);
    ERR_clear_error();
    return FAILED;
}

int64_t blodmta_tls_why(uint8_t *out, size_t cap) {
    size_t n = strlen(why);
    if (n > cap) n = cap;
    if (n > 0) memcpy(out, why, n);
    return (int64_t)n;
}

static int no_password(char *buf, int size, int writing, void *arg) {
    (void)buf; (void)size; (void)writing; (void)arg;
    return -1;
}

static SSL_CTX *new_context(const SSL_METHOD *method) {
    SSL_CTX *ctx = SSL_CTX_new(method);
    if (!ctx) return NULL;
    if (method == TLS_client_method() && SSL_CTX_dane_enable(ctx) <= 0) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    return ctx;
}

/* A context for connecting. The machine's own list of authorities is used when verifying. */
int64_t blodmta_tls_client(uint64_t *out) {
    *out = 0;
    ERR_clear_error();
    SSL_CTX *ctx = new_context(TLS_client_method());
    if (!ctx) return failed("no memory");
    /* Without a list, verified connections fail and others work. */
    if (SSL_CTX_set_default_verify_paths(ctx) != 1) ERR_clear_error();
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    *out = (uint64_t)(uintptr_t)ctx;
    return 0;
}

/* A client context trusting the PEM certificates in `ca` instead of the default store. */
int64_t blodmta_tls_client_ca(const uint8_t *ca, size_t ca_len, uint64_t *out) {
    *out = 0;
    ERR_clear_error();
    if (ca_len == 0 || ca_len > INT_MAX) return failed("empty CA bundle");
    SSL_CTX *ctx = new_context(TLS_client_method());
    BIO *bio = BIO_new_mem_buf(ca, (int)ca_len);
    X509_STORE *store = ctx ? SSL_CTX_get_cert_store(ctx) : NULL;
    int ok = ctx && bio && store;
    int count = 0;
    while (ok) {
        X509 *cert = PEM_read_bio_X509(bio, NULL, no_password, NULL);
        if (!cert) {
            unsigned long last = ERR_peek_last_error();
            if (ERR_GET_LIB(last) == ERR_LIB_PEM && ERR_GET_REASON(last) == PEM_R_NO_START_LINE && count > 0) {
                ERR_clear_error();
            } else {
                ok = 0;
            }
            break;
        }
        if (X509_STORE_add_cert(store, cert) != 1) {
            unsigned long last = ERR_peek_last_error();
            if (ERR_GET_LIB(last) == ERR_LIB_X509 && ERR_GET_REASON(last) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
                ERR_clear_error();
            } else {
                ok = 0;
            }
        }
        X509_free(cert);
        count++;
    }
    int64_t result = ok ? 0 : failed("the CA bundle cannot be used");
    BIO_free(bio);
    if (ok) {
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
        *out = (uint64_t)(uintptr_t)ctx;
    } else {
        SSL_CTX_free(ctx);
    }
    return result;
}

/* A context for accepting. `chain` holds our certificate first, then the ones that lead to an
 * authority. */
int64_t blodmta_tls_server(const uint8_t *chain, size_t chain_len, const uint8_t *key, size_t key_len, uint64_t *out) {
    *out = 0;
    ERR_clear_error();
    if (chain_len == 0 || chain_len > INT_MAX || key_len == 0 || key_len > INT_MAX) return failed("empty certificate or key file");
    SSL_CTX *ctx = new_context(TLS_server_method());
    BIO *certs = BIO_new_mem_buf(chain, (int)chain_len), *secret = BIO_new_mem_buf(key, (int)key_len);
    X509 *own = certs ? PEM_read_bio_X509_AUX(certs, NULL, no_password, NULL) : NULL;
    EVP_PKEY *pkey = secret ? PEM_read_bio_PrivateKey(secret, NULL, no_password, NULL) : NULL;
    int ok = ctx && own && pkey && SSL_CTX_use_certificate(ctx, own) == 1 && SSL_CTX_use_PrivateKey(ctx, pkey) == 1
        && SSL_CTX_check_private_key(ctx) == 1;
    while (ok) {
        X509 *next = PEM_read_bio_X509(certs, NULL, no_password, NULL);
        if (!next) {
            /* The end of the file is reported as an error too. */
            unsigned long last = ERR_peek_last_error();
            if (ERR_GET_LIB(last) != ERR_LIB_PEM || ERR_GET_REASON(last) != PEM_R_NO_START_LINE) ok = 0; else ERR_clear_error();
            break;
        }
        if (SSL_CTX_add0_chain_cert(ctx, next) != 1) { X509_free(next); ok = 0; }
    }
    int64_t result = ok ? 0 : failed("the certificate or key cannot be used");
    X509_free(own);
    EVP_PKEY_free(pkey);
    BIO_free(certs);
    BIO_free(secret);
    if (ok) *out = (uint64_t)(uintptr_t)ctx; else SSL_CTX_free(ctx);
    return result;
}

void blodmta_tls_context_free(uint64_t ctx) { SSL_CTX_free((SSL_CTX *)(uintptr_t)ctx); }

/* Starts a session. For a client, `host` is the server's name without a final NUL. */
int64_t blodmta_tls_new(uint64_t ctx, uint32_t is_client, const uint8_t *host, size_t host_len, uint32_t verify, uint64_t *out) {
    char name[256];
    *out = 0;
    ERR_clear_error();
    if (host_len >= sizeof name || (host_len && memchr(host, 0, host_len))) return failed("bad host name");
    if (host_len) memcpy(name, host, host_len);
    name[host_len] = 0;
    SSL *ssl = SSL_new((SSL_CTX *)(uintptr_t)ctx);
    BIO *in = BIO_new(BIO_s_mem()), *sent = BIO_new(BIO_s_mem());
    if (!ssl || !in || !sent) { SSL_free(ssl); BIO_free(in); BIO_free(sent); return failed("no memory"); }
    BIO_set_mem_eof_return(in, -1);
    BIO_set_mem_eof_return(sent, -1);
    SSL_set_bio(ssl, in, sent); /* now owned by ssl */
    int ok = 1;
    if (is_client) {
        SSL_set_connect_state(ssl);
        /* RFC 6066 allows only names here. A certificate can still be checked for an address. */
        ASN1_OCTET_STRING *address = a2i_IPADDRESS(name);
        ERR_clear_error();
        if (host_len && !address) ok = SSL_set_tlsext_host_name(ssl, name) == 1;
        if (verify) {
            SSL_set_verify(ssl, SSL_VERIFY_PEER, NULL);
            /* Without a name there is nothing to verify against, so it must fail. */
            if (!host_len) {
                ok = 0;
            } else if (address) {
                ok = ok && X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), name) == 1;
            } else {
                ok = ok && SSL_set1_host(ssl, name) == 1;
            }
        } else {
            SSL_set_verify(ssl, SSL_VERIFY_NONE, NULL);
        }
        ASN1_OCTET_STRING_free(address);
    } else {
        SSL_set_accept_state(ssl);
    }
    if (!ok) { SSL_free(ssl); return failed("bad host name"); }
    *out = (uint64_t)(uintptr_t)ssl;
    return 0;
}

/* SMTP DANE-EE authenticates the binding itself. DANE-TA still requires a
 * verified certification path and a matching reference identifier. */
int64_t blodmta_tls_policy(uint64_t id, const uint8_t *host, size_t len, uint32_t dane) {
    SSL *ssl = (SSL *)(uintptr_t)id;
    char name[256];
    if (!len || len >= sizeof name || memchr(host, 0, len)) return failed("invalid reference name");
    memcpy(name, host, len);
    name[len] = 0;
    ERR_clear_error();
    SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | (dane ? 0 : X509_CHECK_FLAG_NEVER_CHECK_SUBJECT));
    if (!dane) return SSL_set1_host(ssl, name) == 1 ? 1 : failed("invalid MX name");
    if (SSL_dane_enable(ssl, name) <= 0) return failed("cannot enable DANE");
    SSL_dane_set_flags(ssl, DANE_FLAG_NO_DANE_EE_NAMECHECKS);
    SSL_set_verify(ssl, SSL_VERIFY_PEER, NULL);
    return 1;
}

int64_t blodmta_tls_reference(uint64_t id, const uint8_t *host, size_t len) {
    if (!len || len > 253 || memchr(host, 0, len)) return failed("invalid reference name");
    if (X509_VERIFY_PARAM_add1_host(SSL_get0_param((SSL *)(uintptr_t)id), (const char *)host, len) != 1)
        return failed("cannot configure DANE reference name");
    return 1;
}

int64_t blodmta_tls_add_tlsa(uint64_t id, const uint8_t *rr, size_t len) {
    if (len <= 3 || (rr[0] != 2 && rr[0] != 3) || rr[1] > 1 || rr[2] > 2) return 0;
    int r = SSL_dane_tlsa_add((SSL *)(uintptr_t)id, rr[0], rr[1], rr[2], rr + 3, len - 3);
    if (r < 0) return failed("cannot load TLSA");
    ERR_clear_error();
    return r;
}

int64_t blodmta_tls_verdict(uint64_t id) {
    SSL *ssl = (SSL *)(uintptr_t)id;
    if (!SSL_get0_peer_certificate(ssl)) return failed("missing certificate");
    long verdict = SSL_get_verify_result(ssl);
    if (verdict == X509_V_OK) return 1;
    snprintf(why, sizeof why, "certificate: %s", X509_verify_cert_error_string(verdict));
    return FAILED;
}

void blodmta_tls_free(uint64_t id) { SSL_free((SSL *)(uintptr_t)id); }

/* Hands over bytes from the network. */
int64_t blodmta_tls_feed(uint64_t id, const uint8_t *data, size_t len) {
    if (len == 0) return 0;
    if (len > INT_MAX || BIO_write(SSL_get_rbio((SSL *)(uintptr_t)id), data, (int)len) != (int)len) return failed("no memory");
    return 0;
}

/* Takes bytes for the network. Returns how many, 0 for none. */
int64_t blodmta_tls_drain(uint64_t id, uint8_t *out, size_t cap) {
    int n = BIO_read(SSL_get_wbio((SSL *)(uintptr_t)id), out, cap > INT_MAX ? INT_MAX : (int)cap);
    return n > 0 ? n : 0;
}

/* 1 when the handshake is over, 0 when it needs more bytes. */
int64_t blodmta_tls_handshake(uint64_t id) {
    SSL *ssl = (SSL *)(uintptr_t)id;
    ERR_clear_error();
    int r = SSL_do_handshake(ssl);
    if (r == 1) return 1;
    if (SSL_get_error(ssl, r) == SSL_ERROR_WANT_READ) return 0;
    long verdict = SSL_get_verify_result(ssl);
    if (verdict != X509_V_OK && (SSL_get_verify_mode(ssl) & SSL_VERIFY_PEER)) {
        snprintf(why, sizeof why, "certificate: %s", X509_verify_cert_error_string(verdict));
        ERR_clear_error();
        return FAILED;
    }
    return failed("the handshake failed");
}

/* Decrypted bytes: how many, 0 when more input is needed, ENDED after the other side's goodbye. */
int64_t blodmta_tls_read(uint64_t id, uint8_t *out, size_t cap) {
    SSL *ssl = (SSL *)(uintptr_t)id;
    ERR_clear_error();
    int r = SSL_read(ssl, out, cap > INT_MAX ? INT_MAX : (int)cap);
    if (r > 0) return r;
    switch (SSL_get_error(ssl, r)) {
        case SSL_ERROR_WANT_READ: return 0;
        case SSL_ERROR_ZERO_RETURN: return ENDED;
        default: return failed("bad data");
    }
}

/* Encrypts bytes. Returns how many were taken. */
int64_t blodmta_tls_write(uint64_t id, const uint8_t *data, size_t len) {
    SSL *ssl = (SSL *)(uintptr_t)id;
    if (len == 0) return 0;
    ERR_clear_error();
    int r = SSL_write(ssl, data, len > INT_MAX ? INT_MAX : (int)len);
    return r > 0 ? r : failed("cannot write");
}

/* Queues the goodbye. */
void blodmta_tls_finish(uint64_t id) {
    SSL *ssl = (SSL *)(uintptr_t)id;
    ERR_clear_error();
    if (SSL_is_init_finished(ssl)) SSL_shutdown(ssl);
    ERR_clear_error();
}

int64_t blodmta_tls_describe(uint64_t id, uint8_t *out, size_t cap) {
    SSL *ssl = (SSL *)(uintptr_t)id;
    if (cap == 0) return 0;
    int n = snprintf((char *)out, cap, "%s %s", SSL_get_version(ssl), SSL_get_cipher_name(ssl));
    return n < 0 ? 0 : (size_t)n >= cap ? (int64_t)cap - 1 : n;
}
