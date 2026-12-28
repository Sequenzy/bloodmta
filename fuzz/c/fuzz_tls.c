/* Fuzz harness for pkg/ossl/tls_shim.c (network TLS bytes, partial/corrupted
 * records, abrupt close without close_notify, and PEM/CA loaders).
 *
 * Build with libFuzzer + ASan/UBSan:
 *   clang -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
 *     pkg/ossl/tls_shim.c fuzz/c/fuzz_tls.c -lssl -lcrypto -o fuzz_tls
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int64_t blodmta_tls_why(uint8_t *out, size_t cap);
extern int64_t blodmta_tls_client(uint64_t *out);
extern int64_t blodmta_tls_client_ca(const uint8_t *ca, size_t ca_len, uint64_t *out);
extern int64_t blodmta_tls_server(const uint8_t *chain, size_t chain_len,
                                  const uint8_t *key, size_t key_len, uint64_t *out);
extern void blodmta_tls_context_free(uint64_t ctx);
extern int64_t blodmta_tls_new(uint64_t ctx, uint32_t is_client, const uint8_t *host,
                               size_t host_len, uint32_t verify, uint64_t *out);
extern void blodmta_tls_free(uint64_t id);
extern int64_t blodmta_tls_feed(uint64_t id, const uint8_t *data, size_t len);
extern int64_t blodmta_tls_drain(uint64_t id, uint8_t *out, size_t cap);
extern int64_t blodmta_tls_handshake(uint64_t id);
extern int64_t blodmta_tls_read(uint64_t id, uint8_t *out, size_t cap);
extern int64_t blodmta_tls_write(uint64_t id, const uint8_t *data, size_t len);
extern void blodmta_tls_finish(uint64_t id);
extern int64_t blodmta_tls_describe(uint64_t id, uint8_t *out, size_t cap);

/* Synthetic test certificate for mx.example.org (same key material as tls_tests.blood). */
static const char TEST_CERT[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBojCCAUmgAwIBAgIUDy6hCWtBw9VKPzuN1h0ClCy0FqowCgYIKoZIzj0EAwIw\n"
    "HDEaMBgGA1UEAwwRYmxvZG10YSB0ZXN0IG9ubHkwIBcNMjYxMjI2MDIyMzM3WhgP\n"
    "MjEyNjEyMDIwMjIzMzdaMBwxGjAYBgNVBAMMEWJsb2RtdGEgdGVzdCBvbmx5MFkw\n"
    "EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVsCBmBLfgtZ+td5/7p8DCWGIvzcAr4nd\n"
    "MqyZkerUVQHCxxXspBnadPkvoxMfZAuZ+R0u2iXk7IEk6KhMwhTcUqNnMGUwHQYD\n"
    "VR0OBBYEFM35QXVkKyPUY7wfDrvCg+odNj0dMB8GA1UdIwQYMBaAFM35QXVkKyPU\n"
    "Y7wfDrvCg+odNj0dMA8GA1UdEwEB/wQFMAMBAf8wEgYDVR0RBAswCYIHbXgudGVz\n"
    "dDAKBggqhkjOPQQDAgNHADBEAiBYiFyPsMgcCoEH8+K54KbOnE9tT02xYE0u4ez1\n"
    "6bEDWAIgaGRxprt0cYUMIBOt/IN7XNDuwscIcMWWlxTXvuZzS6Y=\n"
    "-----END CERTIFICATE-----\n";

static const char TEST_KEY[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgBO6f2omIQ2UehF7z\n"
    "cFRUhauXTMWu/ZBmvE0fT0w7/O+hRANCAARWwIGYEt+C1n613n/unwMJYYi/NwCv\n"
    "id0yrJmR6tRVAcLHFeykGdp0+S+jEx9kC5n5HS7aJeTsgSToqEzCFNxS\n"
    "-----END PRIVATE KEY-----\n";

static uint64_t g_server_ctx = 0;
static uint64_t g_client_ctx = 0;
static int g_atexit_registered = 0;

static void cleanup_contexts(void) {
    if (g_server_ctx) {
        blodmta_tls_context_free(g_server_ctx);
        g_server_ctx = 0;
    }
    if (g_client_ctx) {
        blodmta_tls_context_free(g_client_ctx);
        g_client_ctx = 0;
    }
}

static void ensure_contexts(void) {
    if (!g_server_ctx) {
        if (blodmta_tls_server((const uint8_t *)TEST_CERT, sizeof(TEST_CERT) - 1,
                               (const uint8_t *)TEST_KEY, sizeof(TEST_KEY) - 1,
                               &g_server_ctx) != 0) {
            abort();
        }
    }
    if (!g_client_ctx) {
        if (blodmta_tls_client(&g_client_ctx) != 0) {
            abort();
        }
    }
    /* Register after OpenSSL initialization so LIFO atexit frees contexts before OPENSSL_cleanup(). */
    if (!g_atexit_registered) {
        atexit(cleanup_contexts);
        g_atexit_registered = 1;
    }
}

static void drain_all(uint64_t id) {
    uint8_t sink[1024];
    for (int i = 0; i < 16; ++i) {
        if (blodmta_tls_drain(id, sink, sizeof(sink)) <= 0) break;
    }
}

/* Complete an in-memory TLS handshake, then feed mutated/truncated ciphertext
 * to exercise record framing, bad MACs, and partial records without close_notify. */
static void fuzz_post_handshake(const uint8_t *data, size_t size) {
    uint64_t c = 0, s = 0;
    const uint8_t host[] = "mx.test";
    if (blodmta_tls_new(g_client_ctx, 1, host, sizeof(host) - 1, 0, &c) != 0) return;
    if (blodmta_tls_new(g_server_ctx, 0, NULL, 0, 0, &s) != 0) {
        blodmta_tls_free(c);
        return;
    }
    uint8_t buf[4096];
    int c_done = 0, s_done = 0;
    for (int round = 0; round < 32 && !(c_done && s_done); ++round) {
        if (!c_done) {
            int64_t r = blodmta_tls_handshake(c);
            if (r < 0) goto cleanup;
            c_done = (r == 1);
        }
        int64_t n = blodmta_tls_drain(c, buf, sizeof(buf));
        if (n > 0 && blodmta_tls_feed(s, buf, (size_t)n) < 0) goto cleanup;
        if (!s_done) {
            int64_t r = blodmta_tls_handshake(s);
            if (r < 0) goto cleanup;
            s_done = (r == 1);
        }
        n = blodmta_tls_drain(s, buf, sizeof(buf));
        if (n > 0 && blodmta_tls_feed(c, buf, (size_t)n) < 0) goto cleanup;
    }
    if (!c_done || !s_done) goto cleanup;

    /* Seal a real record, then optionally mutate or truncate using fuzz bytes. */
    const uint8_t msg[] = "EHLO mx.example.org\r\nMAIL FROM:<a@example.org>\r\n";
    if (blodmta_tls_write(c, msg, sizeof(msg) - 1) > 0) {
        int64_t wlen = blodmta_tls_drain(c, buf, sizeof(buf));
        if (wlen > 0 && size >= 2) {
            size_t cut = ((size_t)data[0] % ((size_t)wlen)) + 1;
            if (data[1] & 1) {
                size_t idx = (size_t)data[1] % cut;
                buf[idx] ^= (uint8_t)(data[0] | 1u);
            }
            /* Feed piece by piece (1..17 byte chunks) to test partial records. */
            size_t step = (data[0] & 0x0F) + 1;
            for (size_t off = 0; off < cut; off += step) {
                size_t take = (cut - off < step) ? (cut - off) : step;
                if (blodmta_tls_feed(s, buf + off, take) < 0) break;
                uint8_t plain[256];
                int64_t rd = blodmta_tls_read(s, plain, sizeof(plain));
                if (rd < 0) break;
            }
        }
    }
    /* Also feed raw fuzz bytes directly as encrypted records. */
    if (size > 2) {
        size_t feed_len = size - 2;
        if (feed_len > 2048) feed_len = 2048;
        (void)blodmta_tls_feed(s, data + 2, feed_len);
        uint8_t plain[256];
        (void)blodmta_tls_read(s, plain, sizeof(plain));
    }
    blodmta_tls_finish(c);
    drain_all(c);
    drain_all(s);

cleanup:
    blodmta_tls_free(c);
    blodmta_tls_free(s);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_contexts();
    if (size == 0) return 0;

    uint8_t mode = data[0] & 3u;
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;
    uint8_t why[256];
    uint8_t desc[128];

    if (mode == 0 || mode == 1) {
        /* Mode 0: server handshake/read on hostile network bytes.
         * Mode 1: client handshake/read on hostile network bytes. */
        uint64_t id = 0;
        const uint8_t host[] = "mx.example.org";
        uint64_t ctx = (mode == 0) ? g_server_ctx : g_client_ctx;
        uint32_t verify = (plen > 0 && (payload[0] & 1u)) ? 1u : 0u;
        if (blodmta_tls_new(ctx, mode, host, sizeof(host) - 1, verify, &id) != 0) return 0;
        if (mode == 1) {
            (void)blodmta_tls_handshake(id);
            drain_all(id);
        }
        /* Split input into small chunks to exercise fragmented TLS records. */
        size_t step = (plen > 0) ? ((payload[0] & 31u) + 1u) : 1u;
        int done = 0;
        for (size_t off = 0; off < plen && off < 16384; off += step) {
            size_t take = (plen - off < step) ? (plen - off) : step;
            if (blodmta_tls_feed(id, payload + off, take) < 0) break;
            if (!done) {
                int64_t hs = blodmta_tls_handshake(id);
                drain_all(id);
                if (hs < 0) {
                    (void)blodmta_tls_why(why, sizeof(why));
                    break;
                }
                if (hs == 1) {
                    done = 1;
                    (void)blodmta_tls_describe(id, desc, sizeof(desc));
                }
            }
            if (done) {
                uint8_t out[512];
                int64_t rd = blodmta_tls_read(id, out, sizeof(out));
                drain_all(id);
                if (rd < 0) {
                    (void)blodmta_tls_why(why, sizeof(why));
                    break;
                }
            }
        }
        blodmta_tls_finish(id);
        drain_all(id);
        blodmta_tls_free(id);
    } else if (mode == 2) {
        fuzz_post_handshake(payload, plen);
    } else {
        /* Mode 3: PEM / CA / host parsing paths. */
        if (plen > 8192) plen = 8192;
        uint64_t ca_ctx = 0;
        if (blodmta_tls_client_ca(payload, plen, &ca_ctx) == 0 && ca_ctx) {
            blodmta_tls_context_free(ca_ctx);
        } else {
            (void)blodmta_tls_why(why, sizeof(why));
        }
        size_t split = plen / 2;
        uint64_t srv_ctx = 0;
        if (blodmta_tls_server(payload, split, payload + split, plen - split, &srv_ctx) == 0 && srv_ctx) {
            blodmta_tls_context_free(srv_ctx);
        } else {
            (void)blodmta_tls_why(why, sizeof(why));
        }
        /* Fuzz host validation with arbitrary bytes (including NUL, IPv4, IPv6, >255). */
        uint64_t s = 0;
        size_t hlen = plen > 300 ? 300 : plen;
        if (blodmta_tls_new(g_client_ctx, 1, payload, hlen, 1, &s) == 0 && s) {
            blodmta_tls_free(s);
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
