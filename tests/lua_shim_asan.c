/* Standalone ASan/UBSan/LSan torture harness for `pkg/lua/lua_shim.c`.
 * Exercises repeated VM create/reload/destroy cycles, all hook kinds, kumo.reject,
 * instruction limits (including pcall-wrapped loops), wall-clock timeouts, memory
 * bombs, JSON edge cases, and invalid inputs. */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int64_t blodmta_lua_new(
    const uint8_t *script, size_t script_len,
    const uint8_t *name, size_t name_len,
    uint64_t max_instructions,
    uint64_t max_memory_bytes,
    uint64_t timeout_ms,
    uint32_t allow_unsafe_stdlib,
    uint64_t *out_vm,
    uint8_t *err_buf, size_t err_cap,
    uint64_t *out_err_len);
extern void blodmta_lua_free(uint64_t vm_handle);
extern uint64_t blodmta_lua_hooks(uint64_t vm_handle);
extern uint32_t blodmta_lua_is_poisoned(uint64_t vm_handle);
extern uint64_t blodmta_lua_mem_used(uint64_t vm_handle);
extern int64_t blodmta_lua_call(
    uint64_t vm_handle,
    uint32_t hook_kind,
    const uint8_t *payload, size_t payload_len,
    const uint8_t *raw_body, size_t raw_body_len,
    uint64_t *out_len,
    uint64_t *out_log_len);
extern int64_t blodmta_lua_read_out(uint64_t vm_handle, uint8_t *dst, size_t dst_cap);
extern int64_t blodmta_lua_read_logs(uint64_t vm_handle, uint8_t *dst, size_t dst_cap);

static void test_lifecycle_and_hooks(void) {
    static const char script[] =
        "local kumo = require 'kumo'\n"
        "kumo.on('smtp_server_rcpt_to', function(rcpt, conn_meta)\n"
        "  if rcpt == 'rej@example.net' then kumo.reject(550, '5.7.1 Nope') end\n"
        "  if rcpt == 'spin@example.net' then while true do end end\n"
        "  if rcpt == 'pcallspin@example.net' then\n"
        "    while true do pcall(function() while true do end end) end\n"
        "  end\n"
        "  if rcpt == 'oom@example.net' then\n"
        "    local t = {}; for i = 1, 50000 do t[i] = string.rep('X', 2048) end\n"
        "  end\n"
        "  kumo.log_info('accepted', rcpt)\n"
        "  conn_meta:set_meta('k', 'v')\n"
        "end)\n"
        "kumo.on('smtp_server_message_received', function(msg)\n"
        "  local s = kumo.json_encode({ u = 'A', arr = {1, 2, 3}, d = msg:get_data() })\n"
        "  local d = kumo.json_decode(s)\n"
        "  assert(d.arr[3] == 3)\n"
        "  msg:prepend_header('X-Test', '1')\n"
        "  msg:set_meta('t', tostring(kumo.time.now_ms()))\n"
        "end)\n";

    uint8_t err[512];
    uint64_t err_len = 0;
    uint64_t vm = 0;

    /* 1. Repeated create/call/destroy cycles (checks zero leaks across reloads) */
    for (int i = 0; i < 150; ++i) {
        int64_t rc = blodmta_lua_new(
            (const uint8_t *)script, sizeof(script) - 1,
            (const uint8_t *)"cycle.lua", 9,
            50000, 1024 * 1024, 250, 0,
            &vm, err, sizeof(err), &err_len);
        if (rc != 0 || vm == 0) {
            fprintf(stderr, "blodmta_lua_new failed rc=%lld err=%.*s\n", (long long)rc, (int)err_len, (const char *)err);
        }
        assert(rc == 0 && vm != 0);
        assert((blodmta_lua_hooks(vm) & 3ULL) == 3ULL);
        assert(blodmta_lua_mem_used(vm) > 0);

        static const char rcpt_ok[] = "{\"recipient\":\"ok@example.net\",\"sender\":\"a@example.org\"}";
        uint64_t olen = 0, llen = 0;
        rc = blodmta_lua_call(vm, 1, (const uint8_t *)rcpt_ok, sizeof(rcpt_ok) - 1, NULL, 0, &olen, &llen);
        assert(rc == 0 && olen > 0 && llen > 0);

        uint8_t obuf[1024], lbuf[512];
        assert(blodmta_lua_read_out(vm, obuf, sizeof(obuf)) == (int64_t)olen);
        assert(blodmta_lua_read_logs(vm, lbuf, sizeof(lbuf)) == (int64_t)llen);

        static const char msg_ok[] = "{\"channel\":\"smtp\",\"sender\":\"a@example.org\",\"recipients\":[\"ok@example.net\"]}";
        static const char raw_body[] = "From: a@example.org\r\n\r\nhello";
        rc = blodmta_lua_call(vm, 2, (const uint8_t *)msg_ok, sizeof(msg_ok) - 1,
                              (const uint8_t *)raw_body, sizeof(raw_body) - 1, &olen, &llen);
        assert(rc == 0 && olen > 0);

        blodmta_lua_free(vm);
        vm = 0;
    }

    /* 2. kumo.reject, instruction limit, pcall-wrapped loop, OOM poison */
    int64_t rc = blodmta_lua_new(
        (const uint8_t *)script, sizeof(script) - 1,
        (const uint8_t *)"sandbox.lua", 11,
        10000, 512 * 1024, 500, 0,
        &vm, err, sizeof(err), &err_len);
    assert(rc == 0 && vm != 0);

    uint64_t olen = 0, llen = 0;
    static const char rej[] = "{\"recipient\":\"rej@example.net\"}";
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)rej, sizeof(rej) - 1, NULL, 0, &olen, &llen);
    assert(rc == 2 && olen > 0 && blodmta_lua_is_poisoned(vm) == 0);

    static const char spin[] = "{\"recipient\":\"spin@example.net\"}";
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)spin, sizeof(spin) - 1, NULL, 0, &olen, &llen);
    assert(rc == -3 && blodmta_lua_is_poisoned(vm) == 0);

    static const char pspin[] = "{\"recipient\":\"pcallspin@example.net\"}";
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)pspin, sizeof(pspin) - 1, NULL, 0, &olen, &llen);
    assert(rc == -3 && blodmta_lua_is_poisoned(vm) == 0);

    static const char oom[] = "{\"recipient\":\"oom@example.net\"}";
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)oom, sizeof(oom) - 1, NULL, 0, &olen, &llen);
    assert(rc == -5 && blodmta_lua_is_poisoned(vm) == 1);

    blodmta_lua_free(vm);
}

static void test_error_paths_no_leaks(void) {
    uint8_t err[256];
    uint64_t err_len = 0, vm = 0;

    /* Syntax error */
    static const char syn[] = "function broken(";
    assert(blodmta_lua_new((const uint8_t *)syn, sizeof(syn) - 1, (const uint8_t *)"s.lua", 5,
                           10000, 1024 * 1024, 100, 0, &vm, err, sizeof(err), &err_len) == -1);
    assert(vm == 0 && err_len > 0);

    /* Top-level infinite loop */
    static const char inf[] = "while true do end";
    assert(blodmta_lua_new((const uint8_t *)inf, sizeof(inf) - 1, (const uint8_t *)"i.lua", 5,
                           5000, 1024 * 1024, 500, 0, &vm, err, sizeof(err), &err_len) == -3);
    assert(vm == 0);

    /* Top-level OOM */
    static const char oom[] = "local t = {} for i=1,50000 do t[i] = string.rep('z', 2048) end";
    assert(blodmta_lua_new((const uint8_t *)oom, sizeof(oom) - 1, (const uint8_t *)"o.lua", 5,
                           1000000, 300 * 1024, 500, 0, &vm, err, sizeof(err), &err_len) == -5);
    assert(vm == 0);

    /* Tiny memory limit failing during bootstrap */
    assert(blodmta_lua_new((const uint8_t *)"", 0, (const uint8_t *)"e.lua", 5,
                           10000, 4096, 100, 0, &vm, err, sizeof(err), &err_len) == -5);
    assert(vm == 0);

    /* Bytecode injection rejected ("t" mode) */
    static const uint8_t bc[] = { 0x1b, 'L', 'u', 'a', 0x54, 0x00 };
    assert(blodmta_lua_new(bc, sizeof(bc), (const uint8_t *)"bc.lua", 6,
                           10000, 1024 * 1024, 100, 0, &vm, err, sizeof(err), &err_len) == -1);
    assert(vm == 0);

    /* JSON deep nesting & surrogate pair edge cases */
    static const char jtest[] =
        "local s = kumo.json_decode([[ \"\\uD83D\\uDE00\" ]])\n"
        "assert(#s == 4)\n"
        "local deep = string.rep('[', 80) .. string.rep(']', 80)\n"
        "local ok = pcall(kumo.json_decode, deep)\n"
        "assert(not ok)\n"
        "local cyc = {}; cyc.self = cyc\n"
        "local ok2 = pcall(kumo.json_encode, cyc)\n"
        "assert(not ok2)\n";
    assert(blodmta_lua_new((const uint8_t *)jtest, sizeof(jtest) - 1, (const uint8_t *)"j.lua", 5,
                           100000, 1024 * 1024, 500, 0, &vm, err, sizeof(err), &err_len) == 0);
    assert(vm != 0);
    blodmta_lua_free(vm);
    blodmta_lua_free(0);
}

int main(void) {
    test_lifecycle_and_hooks();
    test_error_paths_no_leaks();
    printf("lua_shim_asan: ALL PASSED\n");
    return 0;
}
