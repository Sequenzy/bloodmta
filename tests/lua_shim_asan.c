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

static void test_security_regressions(void) {
    uint8_t err[256];
    uint64_t err_len = 0, vm = 0;
    uint64_t olen = 0, llen = 0;

    /* 1. pcall(kumo.reject) + hostile __index metamethod (infinite loop / error) must NOT execute outside pcall */
    static const char s_reject_mt[] =
        "kumo.on('smtp_server_rcpt_to', function(rcpt)\n"
        "  local ok, e = pcall(function() kumo.reject(550, '5.7.1 Safe') end)\n"
        "  assert(not ok and type(e) == 'table')\n"
        "  e.code = nil; e.message = nil\n"
        "  setmetatable(e, { __index = function() while true do end end })\n"
        "  error(e)\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_reject_mt, sizeof(s_reject_mt) - 1,
                           (const uint8_t *)"rmt.lua", 7, 50000, 1024 * 1024, 250, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    int64_t rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == 2 && olen > 0 && blodmta_lua_is_poisoned(vm) == 0);
    uint8_t obuf[512];
    int64_t got = blodmta_lua_read_out(vm, obuf, sizeof(obuf) - 1);
    assert(got > 0);
    obuf[got] = '\0';
    assert(strstr((const char *)obuf, "550") != NULL && strstr((const char *)obuf, "Safe") != NULL);
    blodmta_lua_free(vm);

    /* 2. Non-string error object (error(12345)) near memory limit must NOT panic/abort */
    static const char s_num_err[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  error(12345)\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_num_err, sizeof(s_num_err) - 1,
                           (const uint8_t *)"ne.lua", 6, 50000, 512 * 1024, 250, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -2 && olen > 0);
    blodmta_lua_free(vm);

    /* 3. __gc finalizer rejected by setmetatable, and post-hoc mt.__gc never runs during GC/close */
    static const char s_gc_sandbox[] =
        "setmetatable({}, { __gc = function() while true do end end })\n";
    assert(blodmta_lua_new((const uint8_t *)s_gc_sandbox, sizeof(s_gc_sandbox) - 1,
                           (const uint8_t *)"gc1.lua", 7, 50000, 1024 * 1024, 250, 0,
                           &vm, err, sizeof(err), &err_len) == -2);
    assert(vm == 0);

    static const char s_gc_posthoc[] =
        "local mt = {}\n"
        "local t = setmetatable({}, mt)\n"
        "mt.__gc = function() while true do end end\n"
        "t = nil\n";
    assert(blodmta_lua_new((const uint8_t *)s_gc_posthoc, sizeof(s_gc_posthoc) - 1,
                           (const uint8_t *)"gc2.lua", 7, 5000, 1024 * 1024, 250, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    assert(vm != 0);
    blodmta_lua_free(vm);

    /* 4. coroutine.resume and coroutine.wrap MUST NOT swallow instruction-limit aborts */
    static const char s_coro[] =
        "kumo.on('smtp_server_rcpt_to', function(rcpt)\n"
        "  if rcpt == 'resume@example.net' then\n"
        "    local co = coroutine.create(function() while true do end end)\n"
        "    local ok, _ = coroutine.resume(co)\n"
        "    return { accept = true, swallowed = not ok }\n"
        "  else\n"
        "    local w = coroutine.wrap(function() while true do end end)\n"
        "    pcall(w)\n"
        "    return { accept = true }\n"
        "  end\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_coro, sizeof(s_coro) - 1,
                           (const uint8_t *)"co.lua", 6, 10000, 1024 * 1024, 250, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    static const char c1[] = "{\"recipient\":\"resume@example.net\"}";
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)c1, sizeof(c1) - 1, NULL, 0, &olen, &llen);
    assert(rc == -3);
    static const char c2[] = "{\"recipient\":\"wrap@example.net\"}";
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)c2, sizeof(c2) - 1, NULL, 0, &olen, &llen);
    assert(rc == -3);
    blodmta_lua_free(vm);

    /* 5. kumo.json_encode hitting Lua OOM during lua_pushlstring must NOT leak host heap */
    static const char s_joom[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local hold = {}\n"
        "  for i = 1, 50 do hold[i] = string.rep(tostring(i % 10), 3000) end\n"
        "  local t = {}\n"
        "  local chunk = string.rep('A', 4096)\n"
        "  for i = 1, 60 do t[i] = chunk end\n"
        "  return { s = kumo.json_encode(t), n = #hold }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_joom, sizeof(s_joom) - 1,
                           (const uint8_t *)"joom.lua", 8, 500000, 400 * 1024, 500, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -5 && blodmta_lua_is_poisoned(vm) == 1);
    blodmta_lua_free(vm);

    /* 6. Emergency-GC recovery: allocating transient garbage near mem_limit must NOT false-positive OOM */
    static const char s_egc[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  for i = 1, 400 do\n"
        "    local tmp = string.rep('B', 4096)\n"
        "    assert(#tmp == 4096)\n"
        "  end\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_egc, sizeof(s_egc) - 1,
                           (const uint8_t *)"egc.lua", 7, 500000, 384 * 1024, 500, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == 0 && blodmta_lua_is_poisoned(vm) == 0);
    blodmta_lua_free(vm);

    /* 7. Non-UTF-8 bytes in Lua hook return table are sanitized to \uFFFD in JSON */
    static const char s_badutf8[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  return { reject = true, code = 550, text = 'bad\\xffbyte' }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_badutf8, sizeof(s_badutf8) - 1,
                           (const uint8_t *)"u8.lua", 6, 50000, 1024 * 1024, 250, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == 0 && olen > 0);
    got = blodmta_lua_read_out(vm, obuf, sizeof(obuf) - 1);
    assert(got > 0);
    obuf[got] = '\0';
    assert(strstr((const char *)obuf, "\\uFFFD") != NULL);
    blodmta_lua_free(vm);

    /* 8. Coroutine hook-count reset bypasses (nested create/wrap + single reused yielding coroutine) */
    static const char s_coro_nested[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  for i = 1, 200 do\n"
        "    local co = coroutine.create(function()\n"
        "      local s = 0\n"
        "      for j = 1, 500 do s = s + j end\n"
        "      return s\n"
        "    end)\n"
        "    coroutine.resume(co)\n"
        "  end\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_coro_nested, sizeof(s_coro_nested) - 1,
                           (const uint8_t *)"cn.lua", 6, 5000, 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4);
    blodmta_lua_free(vm);

    static const char s_coro_wrap_nested[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  for i = 1, 200 do\n"
        "    local w = coroutine.wrap(function()\n"
        "      local s = 0\n"
        "      for j = 1, 500 do s = s + j end\n"
        "      return s\n"
        "    end)\n"
        "    w()\n"
        "  end\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_coro_wrap_nested, sizeof(s_coro_wrap_nested) - 1,
                           (const uint8_t *)"cwn.lua", 7, 5000, 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4);
    blodmta_lua_free(vm);

    static const char s_coro_reused[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local co = coroutine.create(function()\n"
        "    local s = 0\n"
        "    while true do\n"
        "      for j = 1, 300 do s = s + j end\n"
        "      coroutine.yield(s)\n"
        "    end\n"
        "  end)\n"
        "  for i = 1, 200 do\n"
        "    local ok = coroutine.resume(co)\n"
        "    if not ok then break end\n"
        "  end\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_coro_reused, sizeof(s_coro_reused) - 1,
                           (const uint8_t *)"cr.lua", 6, 5000, 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4);
    blodmta_lua_free(vm);

    /* 9. OOM inside pcall (shrinkstack), pcall+<close>, xpcall, and coroutine.close MUST NOT be swallowed */
    static const char s_pcall_oom_shrink[] =
        "local function deep(n)\n"
        "  if n > 0 then return deep(n - 1) end\n"
        "  local t = {}\n"
        "  for i = 1, 10000 do t[i] = string.rep('Z', 1024) end\n"
        "  return t\n"
        "end\n"
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local ok, e = pcall(deep, 60)\n"
        "  return { accept = true, meta = { ok = tostring(ok), err = tostring(e) } }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_pcall_oom_shrink, sizeof(s_pcall_oom_shrink) - 1,
                           (const uint8_t *)"po1.lua", 7, 500000, 512 * 1024, 500, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -5 && blodmta_lua_is_poisoned(vm) == 1);
    blodmta_lua_free(vm);

    static const char s_pcall_oom_tbc[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local ok, e = pcall(function()\n"
        "    local guard <close> = setmetatable({}, { __close = function()\n"
        "      local small = { 1, 2, 3 }\n"
        "      return #small\n"
        "    end })\n"
        "    local t = {}\n"
        "    for i = 1, 10000 do t[i] = string.rep('Q', 1024) end\n"
        "    return guard, t\n"
        "  end)\n"
        "  return { accept = true, meta = { ok = tostring(ok), err = tostring(e) } }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_pcall_oom_tbc, sizeof(s_pcall_oom_tbc) - 1,
                           (const uint8_t *)"po2.lua", 7, 500000, 512 * 1024, 500, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -5 && blodmta_lua_is_poisoned(vm) == 1);
    blodmta_lua_free(vm);

    static const char s_coclose_oom[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local co = coroutine.create(function()\n"
        "    local outer <close> = setmetatable({}, { __close = function() local x = {1}; return #x end })\n"
        "    local inner <close> = setmetatable({}, { __close = function()\n"
        "      local t = {}\n"
        "      for i = 1, 10000 do t[i] = string.rep('W', 1024) end\n"
        "    end })\n"
        "    coroutine.yield(outer, inner)\n"
        "  end)\n"
        "  coroutine.resume(co)\n"
        "  local ok, e = coroutine.close(co)\n"
        "  return { accept = true, meta = { ok = tostring(ok), err = tostring(e) } }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_coclose_oom, sizeof(s_coclose_oom) - 1,
                           (const uint8_t *)"po3.lua", 7, 500000, 512 * 1024, 500, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -5 && blodmta_lua_is_poisoned(vm) == 1);
    blodmta_lua_free(vm);

    /* 10. json_encode DAG of cleared sparse tables MUST obey instruction AND pure wall-clock timeout limits */
    static const char s_json_dag[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local empty = {}\n"
        "  for i = 1, 8000 do empty[i] = 1 end\n"
        "  for i = 1, 8000 do empty[i] = nil end\n"
        "  local cur = empty\n"
        "  for lvl = 1, 18 do cur = { cur, cur } end\n"
        "  local s = kumo.json_encode(cur)\n"
        "  return { accept = true, meta = { n = tostring(#s) } }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_json_dag, sizeof(s_json_dag) - 1,
                           (const uint8_t *)"jdag.lua", 8, 2000000, 4 * 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4);
    blodmta_lua_free(vm);

    /* Pure wall-clock timeout (max_instructions = 0) on JSON DAG */
    assert(blodmta_lua_new((const uint8_t *)s_json_dag, sizeof(s_json_dag) - 1,
                           (const uint8_t *)"jdag2.lua", 9, 0, 4 * 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -4);
    blodmta_lua_free(vm);

    /* 11. kumo.reject table exposes zero internal lightuserdata keys to pairs() */
    static const char s_reject_opaque[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local ok, e = pcall(function() kumo.reject(550, '5.7.1 Opaque') end)\n"
        "  assert(not ok and type(e) == 'table')\n"
        "  for k, _ in pairs(e) do\n"
        "    assert(type(k) == 'string', 'unexpected key type: ' .. type(k))\n"
        "  end\n"
        "  e.code = 250; e.message = 'tampered'\n"
        "  error(e)\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_reject_opaque, sizeof(s_reject_opaque) - 1,
                           (const uint8_t *)"rop.lua", 7, 50000, 1024 * 1024, 250, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == 2 && olen > 0);
    got = blodmta_lua_read_out(vm, obuf, sizeof(obuf) - 1);
    assert(got > 0);
    obuf[got] = '\0';
    assert(strstr((const char *)obuf, "550") != NULL && strstr((const char *)obuf, "Opaque") != NULL);
    blodmta_lua_free(vm);

    /* 12. luaD_reallocstack OOM (gcstopem == 1) inside pcall+<close> and coroutine.close+<close> MUST NOT be swallowed */
    static const char s_stack_oom_pcall[] =
        "local function grow(n, hold)\n"
        "  local a, b, c, d, e, f, g, h = 1, 2, 3, 4, 5, 6, 7, 8\n"
        "  if n > 0 then return a + grow(n - 1, hold) end\n"
        "  return #hold + b + c + d + e + f + g + h\n"
        "end\n"
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local hold = {}\n"
        "  for i = 1, 380 do hold[i] = string.rep(tostring(i % 10), 1024) end\n"
        "  local ok, e = pcall(function()\n"
        "    local g <close> = setmetatable({}, { __close = function(_, err)\n"
        "      hold = nil\n"
        "      error('swallowed:' .. tostring(err))\n"
        "    end })\n"
        "    return grow(5000, hold), g\n"
        "  end)\n"
        "  return { accept = true, meta = { ok = tostring(ok), err = tostring(e) } }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_stack_oom_pcall, sizeof(s_stack_oom_pcall) - 1,
                           (const uint8_t *)"so1.lua", 7, 2000000, 512 * 1024, 500, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -5 && blodmta_lua_is_poisoned(vm) == 1);
    blodmta_lua_free(vm);

    static const char s_stack_oom_coclose[] =
        "local function grow(n, hold)\n"
        "  local a, b, c, d, e, f, g, h = 1, 2, 3, 4, 5, 6, 7, 8\n"
        "  if n > 0 then return a + grow(n - 1, hold) end\n"
        "  return #hold + b + c + d + e + f + g + h\n"
        "end\n"
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local hold = {}\n"
        "  for i = 1, 380 do hold[i] = string.rep(tostring(i % 10), 1024) end\n"
        "  local co = coroutine.create(function()\n"
        "    local outer <close> = setmetatable({}, { __close = function(_, err)\n"
        "      hold = nil\n"
        "      error('coclose_swallowed:' .. tostring(err))\n"
        "    end })\n"
        "    local inner <close> = setmetatable({}, { __close = function()\n"
        "      return grow(5000, hold)\n"
        "    end })\n"
        "    coroutine.yield(outer, inner)\n"
        "  end)\n"
        "  coroutine.resume(co)\n"
        "  local ok, e = coroutine.close(co)\n"
        "  return { accept = true, meta = { ok = tostring(ok), err = tostring(e) } }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_stack_oom_coclose, sizeof(s_stack_oom_coclose) - 1,
                           (const uint8_t *)"so2.lua", 7, 2000000, 512 * 1024, 500, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -5 && blodmta_lua_is_poisoned(vm) == 1);
    blodmta_lua_free(vm);

    /* 13. kumo.json_decode MUST obey instruction limits and wall-clock deadlines */
    static const char s_jdec_dos[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local s = '{' .. string.rep('\"a\":1,', 50000) .. '\"b\":1}'\n"
        "  for i = 1, 50 do\n"
        "    kumo.json_decode(s)\n"
        "  end\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_jdec_dos, sizeof(s_jdec_dos) - 1,
                           (const uint8_t *)"jdec.lua", 8, 100000, 16 * 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4);
    blodmta_lua_free(vm);

    /* 14. kumo.json_encode large string loop MUST obey instruction limits and wall-clock deadlines */
    static const char s_jenc_str[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local big = string.rep('\\0', 200000)\n"
        "  for i = 1, 200 do\n"
        "    kumo.json_encode(big)\n"
        "  end\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_jenc_str, sizeof(s_jenc_str) - 1,
                           (const uint8_t *)"jstr.lua", 8, 100000, 16 * 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4);
    blodmta_lua_free(vm);

    /* 15. collectgarbage('stop') is rejected and collectgarbage('collect') spam is bounded */
    static const char s_gc_stop[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  collectgarbage('stop')\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_gc_stop, sizeof(s_gc_stop) - 1,
                           (const uint8_t *)"gcs.lua", 7, 50000, 1024 * 1024, 250, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -2);
    blodmta_lua_free(vm);

    static const char s_gc_spam[] =
        "local keep = {}\n"
        "for i = 1, 20000 do keep[i] = { i } end\n"
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  assert(type(collectgarbage('count')) == 'number')\n"
        "  assert(collectgarbage('isrunning') == true)\n"
        "  for i = 1, 500 do collectgarbage('collect') end\n"
        "  return { accept = true, n = #keep }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_gc_spam, sizeof(s_gc_spam) - 1,
                           (const uint8_t *)"gcsp.lua", 8, 1000000, 16 * 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4);
    blodmta_lua_free(vm);

    /* 16. Bounded stdlib C-loop DoS defenses: string.rep, table.move, table.insert/remove fake __len, table.sort */
    static const char s_str_rep_zero[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  assert(string.rep('', math.maxinteger) == '')\n"
        "  assert(string.rep('ab', 3, '-') == 'ab-ab-ab')\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_str_rep_zero, sizeof(s_str_rep_zero) - 1,
                           (const uint8_t *)"sr0.lua", 7, 10000, 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == 0);
    blodmta_lua_free(vm);

    static const char s_tmove_dos[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  table.move({}, 1, math.maxinteger, 1)\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_tmove_dos, sizeof(s_tmove_dos) - 1,
                           (const uint8_t *)"tm.lua", 6, 10000, 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4);
    blodmta_lua_free(vm);

    static const char s_tinsert_dos[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local t = setmetatable({}, { __len = function() return 1000000000000 end })\n"
        "  table.insert(t, 1, 'x')\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_tinsert_dos, sizeof(s_tinsert_dos) - 1,
                           (const uint8_t *)"ti.lua", 6, 10000, 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4);
    blodmta_lua_free(vm);

    static const char s_tremove_dos[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local t = setmetatable({}, { __len = function() return 1000000000000 end })\n"
        "  table.remove(t, 1)\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_tremove_dos, sizeof(s_tremove_dos) - 1,
                           (const uint8_t *)"tr.lua", 6, 10000, 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4);
    blodmta_lua_free(vm);

    static const char s_tsort_dos[] =
        "local arr = {}\n"
        "for i = 1, 20000 do arr[i] = 20001 - i end\n"
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  for i = 1, 200 do table.sort(arr) end\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_tsort_dos, sizeof(s_tsort_dos) - 1,
                           (const uint8_t *)"ts.lua", 6, 100000, 16 * 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4);
    blodmta_lua_free(vm);

    /* 17. Bounded pattern matching: ReDoS in find/match/gsub/gmatch + quadratic plain lmemfind */
    static const char s_redos_find[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  string.find(string.rep('a', 400), '.*.*.*.*.*b')\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_redos_find, sizeof(s_redos_find) - 1,
                           (const uint8_t *)"rf.lua", 6, 10000, 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4);
    blodmta_lua_free(vm);

    static const char s_redos_gsub[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  string.gsub(string.rep('a', 400), '.*.*.*.*.*b', 'x')\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_redos_gsub, sizeof(s_redos_gsub) - 1,
                           (const uint8_t *)"rg.lua", 6, 10000, 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4);
    blodmta_lua_free(vm);

    static const char s_redos_gmatch[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  for m in string.gmatch(string.rep('a', 400), '.*.*.*.*.*b') do end\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_redos_gmatch, sizeof(s_redos_gmatch) - 1,
                           (const uint8_t *)"rgm.lua", 7, 10000, 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4);
    blodmta_lua_free(vm);

    static const char s_plain_lmemfind[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local h = string.rep('a', 1000000)\n"
        "  local n = string.rep('a', 200000) .. 'b'\n"
        "  string.find(h, n, 1, true)\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_plain_lmemfind, sizeof(s_plain_lmemfind) - 1,
                           (const uint8_t *)"lm.lua", 6, 100000, 8 * 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4);
    blodmta_lua_free(vm);

    /* 18. Emergency-GC thrashing inside tight allocation loop obeys budget/timeout */
    static const char s_egc_thrash[] =
        "local hold = {}\n"
        "for i = 1, 25000 do hold[i] = { i, i + 1 } end\n"
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  for i = 1, 2000 do\n"
        "    local tmp = string.rep('x', 400000)\n"
        "  end\n"
        "  return { accept = true, n = #hold }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_egc_thrash, sizeof(s_egc_thrash) - 1,
                           (const uint8_t *)"egt.lua", 7, 1000000, 5 * 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4 || rc == -5);
    blodmta_lua_free(vm);

    /* 19. string.gmatch matchdepth reset after pcall error (no C stack overflow) & position capture ()%1 */
    static const char s_gmatch_depth[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  assert(string.find('hello', '()%1') == nil)\n"
        "  local it = string.gmatch(string.rep('a', 10000), string.rep('a?', 10000))\n"
        "  local ok1 = pcall(it)\n"
        "  local ok2 = pcall(it)\n"
        "  assert(not ok1 and not ok2)\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_gmatch_depth, sizeof(s_gmatch_depth) - 1,
                           (const uint8_t *)"gmd.lua", 7, 500000, 4 * 1024 * 1024, 250, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == 0);
    blodmta_lua_free(vm);

    /* 20. Remaining stdlib C-loop DoS vectors: format, packsize, utf8.codes, table.unpack, os.date, tonumber */
    static const char *const stdlib_dos_cases[] = {
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local big = string.rep('a', 1000000)\n"
        "  local t = {}; for i = 1, 2000 do t[i] = big end\n"
        "  string.format(string.rep('%.0s', 2000), table.unpack(t))\n"
        "  return { accept = true }\n"
        "end)\n",
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local sp = string.rep(' ', 1000000)\n"
        "  for i = 1, 200 do string.packsize(sp) end\n"
        "  return { accept = true }\n"
        "end)\n",
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local iter = utf8.codes('a')\n"
        "  local bad = 'a' .. string.rep('\\x80', 1000000)\n"
        "  for i = 1, 200 do iter(bad, 1) end\n"
        "  return { accept = true }\n"
        "end)\n",
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  for i = 1, 200 do local _ = table.unpack({}, 1, 100000) end\n"
        "  return { accept = true }\n"
        "end)\n",
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  os.date(string.rep('%Y', 100000), 0)\n"
        "  return { accept = true }\n"
        "end)\n",
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local s = string.rep(' ', 1000000) .. '1'\n"
        "  for i = 1, 200 do tonumber(s, 10) end\n"
        "  return { accept = true }\n"
        "end)\n",
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local p = '[' .. string.rep('a', 1000000) .. ']b'\n"
        "  for i = 1, 20 do string.find('aaaaaaaaaaaaaaaaaaaa', p) end\n"
        "  return { accept = true }\n"
        "end)\n",
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local p = string.rep('a', 1000000)\n"
        "  for i = 1, 200 do string.find('', p) end\n"
        "  return { accept = true }\n"
        "end)\n",
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local s = string.rep('a', 2000000)\n"
        "  for i = 1, 200 do string.find(s, 'b', 1, true) end\n"
        "  return { accept = true }\n"
        "end)\n",
    };
    for (size_t idx = 0; idx < sizeof(stdlib_dos_cases) / sizeof(stdlib_dos_cases[0]); ++idx) {
        assert(blodmta_lua_new((const uint8_t *)stdlib_dos_cases[idx], strlen(stdlib_dos_cases[idx]),
                               (const uint8_t *)"dos.lua", 7, 200000, 16 * 1024 * 1024, 50, 0,
                               &vm, err, sizeof(err), &err_len) == 0);
        rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
        assert(rc == -2 || rc == -3 || rc == -4);
        blodmta_lua_free(vm);
    }

    /* 21. Coroutine emergency-GC thrashing obeys active_L abort hook and timeout */
    static const char s_coro_egc[] =
        "local hold = {}\n"
        "for i = 1, 25000 do hold[i] = { i, i + 1 } end\n"
        "local big = string.rep('A', 400000)\n"
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local co = coroutine.create(function()\n"
        "    for i = 1, 800 do local s = big .. 'a'; assert(#s > 0) end\n"
        "  end)\n"
        "  coroutine.resume(co)\n"
        "  return { accept = true, n = #hold }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_coro_egc, sizeof(s_coro_egc) - 1,
                           (const uint8_t *)"cegc.lua", 8, 500000, 6 * 1024 * 1024, 50, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3 || rc == -4 || rc == -5);
    blodmta_lua_free(vm);

    /* 22. Bounded luaO_str2num (math.tointeger, -s, numeric for) + benign string.byte(big, i) */
    static const char s_str2num_and_byte[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  assert(tonumber('   42  ') == 42)\n"
        "  assert(math.tointeger('  -17 ') == -17)\n"
        "  assert(-'12.5' == -12.5)\n"
        "  local pad = string.rep(' ', 2000000) .. '.'\n"
        "  for i = 1, 200 do assert(math.tointeger(pad) == nil) end\n"
        "  local ok_neg = pcall(function() return -(string.rep(' ', 2000000) .. '1') end)\n"
        "  assert(not ok_neg)\n"
        "  local big = string.rep('A', 1000000)\n"
        "  local sum = 0\n"
        "  for i = 1, 50 do sum = sum + string.byte(big, i) end\n"
        "  assert(sum == 50 * 65)\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_str2num_and_byte, sizeof(s_str2num_and_byte) - 1,
                           (const uint8_t *)"s2n.lua", 7, 200000, 16 * 1024 * 1024, 250, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == 0);
    blodmta_lua_free(vm);

    /* 23. math.min strcoll DoS, string.format __tostring DoS, and string.pack c<N> padding DoS */
    static const char *const r6_dos_cases[] = {
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local a = string.rep('a', 2000000) .. '1'\n"
        "  local b = string.rep('a', 2000000) .. '2'\n"
        "  local t = {}; for i = 1, 500 do t[i] = (i % 2 == 0) and a or b end\n"
        "  math.min(table.unpack(t))\n"
        "  return { accept = true }\n"
        "end)\n",
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local big = string.rep('x', 2000000)\n"
        "  local obj = setmetatable({}, { __tostring = function() return big end })\n"
        "  local t = {}; for i = 1, 200 do t[i] = obj end\n"
        "  string.format(string.rep('%.0s', 200), table.unpack(t))\n"
        "  return { accept = true }\n"
        "end)\n",
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  for i = 1, 500 do string.pack('c500000', '') end\n"
        "  return { accept = true }\n"
        "end)\n",
    };
    for (size_t idx = 0; idx < sizeof(r6_dos_cases) / sizeof(r6_dos_cases[0]); ++idx) {
        assert(blodmta_lua_new((const uint8_t *)r6_dos_cases[idx], strlen(r6_dos_cases[idx]),
                               (const uint8_t *)"r6.lua", 6, 200000, 16 * 1024 * 1024, 50, 0,
                               &vm, err, sizeof(err), &err_len) == 0);
        rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
        assert(rc == -3 || rc == -4 || rc == -5);
        blodmta_lua_free(vm);
    }

    /* 24. R7/R8 edge cases: string.byte float/string/nil indices, malformed %..s format, pcall-safe pack & sub */
    static const char s_pack_valid_and_pcall[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  assert(string.pack('\\0c99999999') == '')\n"
        "  local cases = {\n"
        "    { 'Xc99999999' }, { '%c99999999', '' }, { 'c99999999' },\n"
        "    { 'c99999999', '' }, { 'c9999999999999999999999', '' },\n"
        "    { 'X c99999999', '' }, { 'X<c99999999', '' },\n"
        "    { 'i99c99999999', 1, '' }, { '!99c99999999', '' },\n"
        "    { 'c99999999', {} }, { 'c99999999%', '' }, { 'c99999999z', '' },\n"
        "  }\n"
        "  for _, c in ipairs(cases) do\n"
        "    local ok = pcall(string.pack, table.unpack(c))\n"
        "    assert(not ok)\n"
        "  end\n"
        "  local big = string.rep('A', 100000)\n"
        "  assert(string.sub(big, 1.0, 5.0) == 'AAAAA')\n"
        "  assert(string.sub(big, '1', '5') == 'AAAAA')\n"
        "  assert(not pcall(string.sub, big, 'bad'))\n"
        "  local called = 0\n"
        "  local obj = setmetatable({}, { __tostring = function() called = called + 1; return 'x' end })\n"
        "  assert(not pcall(string.format, '%' .. string.rep('0', 21) .. 's', obj))\n"
        "  assert(not pcall(string.format, '%z %s', 1, obj))\n"
        "  assert(called == 0)\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_pack_valid_and_pcall, sizeof(s_pack_valid_and_pcall) - 1,
                           (const uint8_t *)"r7a.lua", 7, 200000, 16 * 1024 * 1024, 250, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == 0 && blodmta_lua_is_poisoned(vm) == 0);
    blodmta_lua_free(vm);

    static const char s_r7_byte_float[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local big = string.rep('A', 120000)\n"
        "  for i = 1, 20 do string.byte(big, 1, 100000.0) end\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_r7_byte_float, sizeof(s_r7_byte_float) - 1,
                           (const uint8_t *)"r7b.lua", 7, 200000, 16 * 1024 * 1024, 0, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3);
    blodmta_lua_free(vm);

    static const char s_r7_fmt_malformed[] =
        "kumo.on('smtp_server_rcpt_to', function()\n"
        "  local big = string.rep('x', 2000000)\n"
        "  local obj = setmetatable({}, { __tostring = function() return big end })\n"
        "  for i = 1, 20 do pcall(string.format, '%..s', obj) end\n"
        "  return { accept = true }\n"
        "end)\n";
    assert(blodmta_lua_new((const uint8_t *)s_r7_fmt_malformed, sizeof(s_r7_fmt_malformed) - 1,
                           (const uint8_t *)"r7c.lua", 7, 200000, 16 * 1024 * 1024, 0, 0,
                           &vm, err, sizeof(err), &err_len) == 0);
    rc = blodmta_lua_call(vm, 1, (const uint8_t *)"{}", 2, NULL, 0, &olen, &llen);
    assert(rc == -3);
    blodmta_lua_free(vm);
}

int main(void) {
    test_lifecycle_and_hooks();
    test_error_paths_no_leaks();
    test_security_regressions();
    printf("lua_shim_asan: ALL PASSED\n");
    return 0;
}
