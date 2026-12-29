/* Sandboxed Lua 5.4 C shim for BloodMTA (`pkg/lua`).
 *
 * Security & resource invariants:
 * - Bounded custom allocator (`lua_newstate`) enforces `max_memory_bytes` per VM.
 * - Per-call instruction count hook (`LUA_MASKCOUNT`) + `CLOCK_MONOTONIC` wall-clock
 *   deadline abort runaway scripts cleanly; wrapped `pcall`/`xpcall` prevent scripts
 *   from swallowing instruction/timeout/OOM aborts.
 * - Text-only script loading (`"t"`) prevents raw Lua bytecode injection.
 * - Safe default stdlib disables `os.execute`, `os.exit`, `os.getenv`, `os.remove`,
 *   `os.rename`, `io`, `debug`, `package`, `dofile`, `loadfile`, and `load` unless
 *   explicitly opted in via `allow_unsafe_stdlib`.
 * - `print` is redirected to `kumo.log_info` so scripts never corrupt BloodMTA's
 *   JSON-lines event stream on stdout.
 * - `kumo.reject(code, message)` propagates via a private registry-keyed sentinel
 *   table without poisoning or leaking VM state.
 */

#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"

/* Defined in lua_vendor.c: returns 1 iff Lua's tryagain() will run emergency GC and retry alloc. */
extern int blodmta_lua_can_retry_gc(lua_State *L);

enum {
    BLUA_OK               =  0,
    BLUA_NO_HANDLER       =  1,
    BLUA_REJECT           =  2,
    BLUA_ERR_SYNTAX       = -1,
    BLUA_ERR_RUNTIME      = -2,
    BLUA_ERR_INSTRUCTIONS = -3,
    BLUA_ERR_TIMEOUT      = -4,
    BLUA_ERR_MEMORY       = -5,
    BLUA_ERR_INTERNAL     = -6
};

enum {
    BLUA_HOOK_RCPT    = (1ULL << 0),
    BLUA_HOOK_MESSAGE = (1ULL << 1),
    BLUA_HOOK_QUEUE   = (1ULL << 2),
    BLUA_HOOK_SOURCE  = (1ULL << 3),
    BLUA_HOOK_SITE    = (1ULL << 4),
    BLUA_HOOK_DKIM    = (1ULL << 5),
    BLUA_HOOK_LOG     = (1ULL << 6),
    BLUA_HOOK_RELOAD  = (1ULL << 7)
};

enum {
    BLUA_JSON_MAX_DEPTH = 64,
    BLUA_LOG_CAP        = 16384,
    BLUA_OUT_MAX        = 16 * 1024 * 1024,
    BLUA_HOOK_SLICE     = 4096
};

/* Private lightuserdata registry keys (unique addresses, unforgeable from Lua). */
static char g_key_vm;
static char g_key_reject_map;
static char g_key_handlers;
static char g_key_kumo;
static char g_key_dispatch;
static char g_key_orig_require;
static char g_key_orig_setmetatable;

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    size_t max_cap;
    int overflow;
} blua_buf;

typedef struct {
    lua_State *L;
    size_t mem_used;
    size_t mem_limit;
    uint64_t max_instructions;
    uint64_t timeout_ms;
    uint64_t hooks_mask;
    uint32_t allow_unsafe;

    /* Per-call execution state */
    lua_State *active_L;
    uint64_t instructions_used;
    uint64_t hook_step;
    uint64_t deadline_ns;
    int limit_hit;
    int timeout_hit;
    int oom_pending;
    int oom_hit;
    int poisoned;
    int enforcing_mem;

    /* Reusable output, log, and json_encode buffers (owned outside Lua allocator) */
    blua_buf out_buf;
    blua_buf log_buf;
    blua_buf json_buf;
} blua_vm;

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void buf_reset(blua_buf *b) {
    b->len = 0;
    b->overflow = 0;
}

static void buf_free(blua_buf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->overflow = 0;
}

static int buf_reserve(blua_buf *b, size_t extra) {
    if (extra > b->max_cap || b->len > b->max_cap - extra) {
        b->overflow = 1;
        return 0;
    }
    size_t need = b->len + extra;
    if (need <= b->cap) return 1;
    size_t next = b->cap ? b->cap : 512;
    while (next < need) {
        if (next > b->max_cap / 2) {
            next = b->max_cap;
            break;
        }
        next *= 2;
    }
    char *p = (char *)realloc(b->data, next);
    if (!p) {
        b->overflow = 1;
        return 0;
    }
    b->data = p;
    b->cap = next;
    return 1;
}

static int buf_push_bytes(blua_buf *b, const char *s, size_t n) {
    if (n == 0) return 1;
    if (!buf_reserve(b, n)) return 0;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    return 1;
}

static int buf_push_char(blua_buf *b, char c) {
    if (!buf_reserve(b, 1)) return 0;
    b->data[b->len++] = c;
    return 1;
}

static int buf_push_cstr(blua_buf *b, const char *s) {
    return buf_push_bytes(b, s, strlen(s));
}

/* ---------------- Bounded custom allocator ---------------- */

static void blua_step_hook(lua_State *L, lua_Debug *ar);

static void blua_arm_abort_hooks(blua_vm *vm, lua_State *L) {
    if (L) lua_sethook(L, blua_step_hook, LUA_MASKCOUNT, 1);
    if (vm) {
        if (vm->L && vm->L != L) lua_sethook(vm->L, blua_step_hook, LUA_MASKCOUNT, 1);
        if (vm->active_L && vm->active_L != L && vm->active_L != vm->L) {
            lua_sethook(vm->active_L, blua_step_hook, LUA_MASKCOUNT, 1);
        }
    }
}

static void blua_charge_egc_recovery(blua_vm *vm) {
    /* Charge completed emergency GC proportional to live heap so tight alloc loops cannot thrash. */
    vm->instructions_used += (uint64_t)(vm->mem_used / 128);
    if (vm->deadline_ns > 0 && monotonic_ns() >= vm->deadline_ns) {
        vm->timeout_hit = 1;
        blua_arm_abort_hooks(vm, vm->active_L);
    } else if (vm->max_instructions > 0 && vm->instructions_used >= vm->max_instructions) {
        vm->limit_hit = 1;
        blua_arm_abort_hooks(vm, vm->active_L);
    }
}

static void *blua_alloc(void *ud, void *ptr, size_t osize, size_t nsize) {
    blua_vm *vm = (blua_vm *)ud;
    if (nsize == 0) {
        if (ptr != NULL) {
            if (vm->mem_used >= osize) vm->mem_used -= osize;
            else vm->mem_used = 0;
            free(ptr);
        }
        return NULL;
    }
    if (ptr == NULL) {
        /* Note: when ptr == NULL, Lua passes object type tag in osize, NOT old size. */
        if (vm->enforcing_mem && (vm->limit_hit || vm->timeout_hit) && nsize > 256) {
            vm->oom_pending = 0;
            return NULL;
        }
        if (vm->enforcing_mem && (nsize > vm->mem_limit || vm->mem_used > vm->mem_limit - nsize)) {
            if (vm->limit_hit || vm->timeout_hit) {
                vm->oom_pending = 0;
                return NULL;
            }
            if (vm->oom_pending || !blodmta_lua_can_retry_gc(vm->L)) {
                vm->oom_hit = 1;
                vm->poisoned = 1;
                vm->oom_pending = 0;
                blua_arm_abort_hooks(vm, vm->active_L);
            } else if (vm->deadline_ns > 0 && monotonic_ns() >= vm->deadline_ns) {
                vm->timeout_hit = 1;
                vm->oom_pending = 0;
                blua_arm_abort_hooks(vm, vm->active_L);
            } else {
                vm->oom_pending = 1;
            }
            return NULL;
        }
        void *p = malloc(nsize);
        if (!p) {
            vm->oom_hit = 1;
            vm->poisoned = 1;
            vm->oom_pending = 0;
            blua_arm_abort_hooks(vm, vm->active_L);
            return NULL;
        }
        vm->mem_used += nsize;
        /* Post-emergency-GC retry succeeded; charge GC work and never clear sticky oom_hit. */
        if (vm->oom_pending) {
            vm->oom_pending = 0;
            blua_charge_egc_recovery(vm);
        }
        return p;
    }
    /* Reallocation */
    if (nsize > osize) {
        size_t delta = nsize - osize;
        if (vm->enforcing_mem && (vm->limit_hit || vm->timeout_hit) && delta > 256) {
            vm->oom_pending = 0;
            return NULL;
        }
        if (vm->enforcing_mem && (delta > vm->mem_limit || vm->mem_used > vm->mem_limit - delta)) {
            if (vm->limit_hit || vm->timeout_hit) {
                vm->oom_pending = 0;
                return NULL;
            }
            if (vm->oom_pending || !blodmta_lua_can_retry_gc(vm->L)) {
                vm->oom_hit = 1;
                vm->poisoned = 1;
                vm->oom_pending = 0;
                blua_arm_abort_hooks(vm, vm->active_L);
            } else if (vm->deadline_ns > 0 && monotonic_ns() >= vm->deadline_ns) {
                vm->timeout_hit = 1;
                vm->oom_pending = 0;
                blua_arm_abort_hooks(vm, vm->active_L);
            } else {
                vm->oom_pending = 1;
            }
            return NULL;
        }
        void *p = realloc(ptr, nsize);
        if (!p) {
            vm->oom_hit = 1;
            vm->poisoned = 1;
            vm->oom_pending = 0;
            blua_arm_abort_hooks(vm, vm->active_L);
            return NULL;
        }
        vm->mem_used += delta;
        if (vm->oom_pending) {
            vm->oom_pending = 0;
            blua_charge_egc_recovery(vm);
        }
        return p;
    }
    /* Shrinking or same-size realloc (e.g. luaD_shrinkstack): NEVER clear oom_pending or oom_hit. */
    void *p = realloc(ptr, nsize);
    if (!p) {
        vm->oom_hit = 1;
        vm->poisoned = 1;
        vm->oom_pending = 0;
        blua_arm_abort_hooks(vm, vm->active_L);
        return NULL;
    }
    size_t shrink = osize - nsize;
    if (vm->mem_used >= shrink) vm->mem_used -= shrink;
    else vm->mem_used = 0;
    return p;
}

static blua_vm *get_vm(lua_State *L) {
    lua_rawgetp(L, LUA_REGISTRYINDEX, &g_key_vm);
    blua_vm *vm = (blua_vm *)lua_touserdata(L, -1);
    lua_pop(L, 1);
    return vm;
}

/* ---------------- Instruction & timeout hook ---------------- */

static uint64_t compute_hook_step(uint64_t max_instructions) {
    uint64_t step = BLUA_HOOK_SLICE;
    if (max_instructions > 0) {
        uint64_t quarter = max_instructions / 4;
        if (quarter < step) step = quarter;
    }
    if (step == 0) step = 1;
    return step;
}

static void blua_step_hook(lua_State *L, lua_Debug *ar) {
    (void)ar;
    blua_vm *vm = get_vm(L);
    if (!vm) return;
    if (vm->limit_hit || vm->timeout_hit || vm->oom_hit) {
        lua_sethook(L, blua_step_hook, LUA_MASKCOUNT, 1);
        if (vm->L && vm->L != L) lua_sethook(vm->L, blua_step_hook, LUA_MASKCOUNT, 1);
        if (vm->oom_hit) {
            vm->poisoned = 1;
            luaL_error(L, "lua memory limit exceeded");
        }
        if (vm->timeout_hit) luaL_error(L, "lua execution timeout exceeded");
        luaL_error(L, "lua instruction limit exceeded");
        return;
    }
    vm->instructions_used += vm->hook_step;
    if (vm->max_instructions > 0 && vm->instructions_used >= vm->max_instructions) {
        vm->limit_hit = 1;
        lua_sethook(L, blua_step_hook, LUA_MASKCOUNT, 1);
        if (vm->L && vm->L != L) lua_sethook(vm->L, blua_step_hook, LUA_MASKCOUNT, 1);
        luaL_error(L, "lua instruction limit exceeded");
        return;
    }
    if (vm->deadline_ns > 0 && monotonic_ns() >= vm->deadline_ns) {
        vm->timeout_hit = 1;
        lua_sethook(L, blua_step_hook, LUA_MASKCOUNT, 1);
        if (vm->L && vm->L != L) lua_sethook(vm->L, blua_step_hook, LUA_MASKCOUNT, 1);
        luaL_error(L, "lua execution timeout exceeded");
        return;
    }
}

static void arm_sandbox(blua_vm *vm) {
    vm->active_L = vm->L;
    vm->instructions_used = 0;
    vm->limit_hit = 0;
    vm->timeout_hit = 0;
    vm->oom_pending = 0;
    vm->oom_hit = 0;
    vm->enforcing_mem = 1;
    if (vm->timeout_ms > 0) {
        vm->deadline_ns = monotonic_ns() + vm->timeout_ms * 1000000ULL;
    } else {
        vm->deadline_ns = 0;
    }
    vm->hook_step = compute_hook_step(vm->max_instructions);
    lua_sethook(vm->L, blua_step_hook, LUA_MASKCOUNT, (int)vm->hook_step);
}

static void disarm_sandbox(blua_vm *vm) {
    lua_sethook(vm->L, NULL, 0, 0);
    vm->deadline_ns = 0;
}

static void close_lua_bounded(blua_vm *vm) {
    if (!vm || !vm->L) return;
    /* Bound any __gc finalizers during lua_close so a hostile script can never hang or OOM teardown. */
    vm->active_L = vm->L;
    vm->instructions_used = 0;
    vm->limit_hit = 0;
    vm->timeout_hit = 0;
    vm->oom_pending = 0;
    vm->enforcing_mem = 1;
    uint64_t close_timeout = vm->timeout_ms > 0 ? vm->timeout_ms : 250;
    vm->deadline_ns = monotonic_ns() + close_timeout * 1000000ULL;
    vm->hook_step = compute_hook_step(vm->max_instructions);
    lua_sethook(vm->L, blua_step_hook, LUA_MASKCOUNT, (int)vm->hook_step);
    lua_close(vm->L);
    vm->L = NULL;
}

static void rethrow_if_aborted(lua_State *L) {
    blua_vm *vm = get_vm(L);
    if (!vm) return;
    if (vm->oom_hit || vm->timeout_hit || vm->limit_hit) {
        lua_sethook(L, blua_step_hook, LUA_MASKCOUNT, 1);
        if (vm->L && vm->L != L) lua_sethook(vm->L, blua_step_hook, LUA_MASKCOUNT, 1);
    }
    if (vm->oom_hit) {
        vm->poisoned = 1;
        luaL_error(L, "lua memory limit exceeded");
    }
    if (vm->timeout_hit) {
        luaL_error(L, "lua execution timeout exceeded");
    }
    if (vm->limit_hit) {
        luaL_error(L, "lua instruction limit exceeded");
    }
}

static void charge_and_check_budget(lua_State *L, uint64_t cost) {
    blua_vm *vm = get_vm(L);
    if (!vm) return;
    rethrow_if_aborted(L);
    vm->instructions_used += cost;
    if (vm->max_instructions > 0 && vm->instructions_used >= vm->max_instructions) {
        vm->limit_hit = 1;
        lua_sethook(L, blua_step_hook, LUA_MASKCOUNT, 1);
        if (vm->L && vm->L != L) lua_sethook(vm->L, blua_step_hook, LUA_MASKCOUNT, 1);
        luaL_error(L, "lua instruction limit exceeded");
    }
    if (vm->deadline_ns > 0 && monotonic_ns() >= vm->deadline_ns) {
        vm->timeout_hit = 1;
        lua_sethook(L, blua_step_hook, LUA_MASKCOUNT, 1);
        if (vm->L && vm->L != L) lua_sethook(vm->L, blua_step_hook, LUA_MASKCOUNT, 1);
        luaL_error(L, "lua execution timeout exceeded");
    }
}

/* Safe pcall/xpcall implemented directly on lua_pcallk so LUA_ERRMEM and sandbox aborts can never be swallowed. */
static int blua_finishpcall(lua_State *L, int status, lua_KContext extra) {
    blua_vm *vm = get_vm(L);
    if (status == LUA_ERRMEM && vm) {
        vm->oom_hit = 1;
        vm->poisoned = 1;
    }
    rethrow_if_aborted(L);
    if (status != LUA_OK && status != LUA_YIELD) {
        lua_pushboolean(L, 0);
        lua_pushvalue(L, -2);
        return 2;
    }
    return lua_gettop(L) - (int)extra;
}

static int blua_safe_pcall(lua_State *L) {
    luaL_checkany(L, 1);
    lua_pushboolean(L, 1);
    lua_insert(L, 1);
    int status = lua_pcallk(L, lua_gettop(L) - 2, LUA_MULTRET, 0, 0, blua_finishpcall);
    return blua_finishpcall(L, status, 0);
}

static int blua_safe_xpcall(lua_State *L) {
    int n = lua_gettop(L);
    luaL_checktype(L, 2, LUA_TFUNCTION);
    lua_pushboolean(L, 1);
    lua_pushvalue(L, 1);
    lua_rotate(L, 3, 2);
    int status = lua_pcallk(L, n - 2, LUA_MULTRET, 2, 2, blua_finishpcall);
    return blua_finishpcall(L, status, 2);
}

/* Ensure coroutine `co` has our step hook WITHOUT resetting its remaining hookcount across yields. */
static void blua_ensure_co_hook(lua_State *L, lua_State *co) {
    blua_vm *vm = get_vm(L);
    if (!vm || !co) return;
    if (lua_gethook(co) != blua_step_hook ||
        (lua_gethookmask(co) & LUA_MASKCOUNT) == 0 ||
        lua_gethookcount(co) != (int)vm->hook_step) {
        charge_and_check_budget(L, vm->hook_step);
        lua_sethook(co, blua_step_hook, LUA_MASKCOUNT, (int)vm->hook_step);
    }
}

static int blua_safe_cocreate(lua_State *L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    blua_vm *vm = get_vm(L);
    /* Charge a full hook slice up front so nested coroutine spawning cannot bypass max_instructions. */
    uint64_t step = vm ? vm->hook_step : BLUA_HOOK_SLICE;
    charge_and_check_budget(L, step);
    lua_State *NL = lua_newthread(L);
    if (vm) {
        lua_sethook(NL, blua_step_hook, LUA_MASKCOUNT, (int)vm->hook_step);
    }
    lua_pushvalue(L, 1);
    lua_xmove(L, NL, 1);
    return 1;
}

static int blua_safe_auxresume(lua_State *L, lua_State *co, int narg) {
    blua_vm *vm = get_vm(L);
    charge_and_check_budget(L, 64);
    blua_ensure_co_hook(L, co);
    if (!lua_checkstack(co, narg)) {
        lua_pushliteral(L, "too many arguments to resume");
        return -1;
    }
    lua_xmove(L, co, narg);
    int nres = 0;
    lua_State *prev_L = vm ? vm->active_L : NULL;
    if (vm) vm->active_L = co;
    int status = lua_resume(co, L, narg, &nres);
    if (vm) vm->active_L = prev_L;
    if (status == LUA_ERRMEM && vm) {
        vm->oom_hit = 1;
        vm->poisoned = 1;
    }
    charge_and_check_budget(L, 0);
    if (status == LUA_OK || status == LUA_YIELD) {
        if (!lua_checkstack(L, nres + 1)) {
            lua_pop(co, nres);
            lua_pushliteral(L, "too many results to resume");
            return -1;
        }
        lua_xmove(co, L, nres);
        return nres;
    }
    lua_xmove(co, L, 1);
    return -1;
}

static int blua_safe_coresume(lua_State *L) {
    lua_State *co = lua_tothread(L, 1);
    luaL_argexpected(L, co, 1, "thread");
    int r = blua_safe_auxresume(L, co, lua_gettop(L) - 1);
    if (r < 0) {
        lua_pushboolean(L, 0);
        lua_insert(L, -2);
        return 2;
    }
    lua_pushboolean(L, 1);
    lua_insert(L, -(r + 1));
    return r + 1;
}

static int blua_safe_auxwrap(lua_State *L) {
    blua_vm *vm = get_vm(L);
    lua_State *co = lua_tothread(L, lua_upvalueindex(1));
    int r = blua_safe_auxresume(L, co, lua_gettop(L));
    if (r < 0) {
        int stat = lua_status(co);
        if (stat != LUA_OK && stat != LUA_YIELD) {
            blua_ensure_co_hook(L, co);
            lua_State *prev_L = vm ? vm->active_L : NULL;
            if (vm) vm->active_L = co;
            stat = lua_closethread(co, L);
            if (vm) vm->active_L = prev_L;
            if (stat == LUA_ERRMEM && vm) {
                vm->oom_hit = 1;
                vm->poisoned = 1;
            }
            charge_and_check_budget(L, 0);
            lua_xmove(co, L, 1);
        }
        if (stat != LUA_ERRMEM && lua_type(L, -1) == LUA_TSTRING) {
            luaL_where(L, 1);
            lua_insert(L, -2);
            lua_concat(L, 2);
        }
        return lua_error(L);
    }
    return r;
}

static int blua_safe_cowrap(lua_State *L) {
    blua_safe_cocreate(L);
    lua_pushcclosure(L, blua_safe_auxwrap, 1);
    return 1;
}

static int blua_safe_coclose(lua_State *L) {
    lua_State *co = lua_tothread(L, 1);
    luaL_argexpected(L, co, 1, "thread");
    blua_vm *vm = get_vm(L);
    charge_and_check_budget(L, 64);

    int can_close = 0;
    const char *bad_state = "running";
    if (L == co) {
        bad_state = "running";
    } else {
        int st = lua_status(co);
        if (st == LUA_YIELD) {
            can_close = 1;
        } else if (st == LUA_OK) {
            lua_Debug ar;
            if (lua_getstack(co, 0, &ar)) {
                bad_state = "normal";
            } else {
                can_close = 1;
            }
        } else {
            can_close = 1;
        }
    }
    if (!can_close) {
        return luaL_error(L, "cannot close a %s coroutine", bad_state);
    }
    blua_ensure_co_hook(L, co);
    lua_State *prev_L = vm ? vm->active_L : NULL;
    if (vm) vm->active_L = co;
    int st = lua_closethread(co, L);
    if (vm) vm->active_L = prev_L;
    if (st == LUA_ERRMEM && vm) {
        vm->oom_hit = 1;
        vm->poisoned = 1;
    }
    charge_and_check_budget(L, 0);
    if (st == LUA_OK) {
        lua_pushboolean(L, 1);
        return 1;
    }
    lua_pushboolean(L, 0);
    lua_xmove(co, L, 1);
    return 2;
}

/* In sandbox mode, disallow disabling/tuning GC and bound full collectgarbage('collect') calls. */
static int blua_safe_collectgarbage(lua_State *L) {
    const char *opt = luaL_optstring(L, 1, "collect");
    blua_vm *vm = get_vm(L);
    if (strcmp(opt, "count") == 0) {
        charge_and_check_budget(L, 16);
        int k = lua_gc(L, LUA_GCCOUNT, 0);
        int b = lua_gc(L, LUA_GCCOUNTB, 0);
        lua_pushnumber(L, (lua_Number)k + ((lua_Number)b / 1024.0));
        return 1;
    }
    if (strcmp(opt, "isrunning") == 0) {
        charge_and_check_budget(L, 16);
        lua_pushboolean(L, lua_gc(L, LUA_GCISRUNNING, 0));
        return 1;
    }
    if (strcmp(opt, "collect") == 0) {
        uint64_t cost = 4096;
        if (vm) {
            if (vm->hook_step > cost) cost = vm->hook_step;
            cost += (uint64_t)(vm->mem_used / 64);
        }
        charge_and_check_budget(L, cost);
        lua_gc(L, LUA_GCCOLLECT, 0);
        charge_and_check_budget(L, 0);
        lua_pushinteger(L, 0);
        return 1;
    }
    return luaL_error(L, "collectgarbage('%s') is disabled in sandboxed Lua policy mode", opt);
}

/* ---------------- Bounded stdlib overrides (table.*, string.*, utf8.*, os.date, tonumber) ---------------- */

/* Generic wrapper charging all arguments and their string lengths before invoking a C stdlib function. */
static int blua_bounded_str_op(lua_State *L) {
    int nargs = lua_gettop(L);
    uint64_t cost = 32;
    for (int i = 1; i <= nargs; ++i) {
        cost += 1;
        if (lua_type(L, i) == LUA_TSTRING) {
            size_t len = 0;
            (void)lua_tolstring(L, i, &len);
            cost += (uint64_t)(len / 64);
        }
        if (cost >= 256) {
            charge_and_check_budget(L, cost);
            cost = 0;
        }
    }
    charge_and_check_budget(L, cost);
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, nargs, LUA_MULTRET);
    uint64_t out_cost = 0;
    if (lua_gettop(L) >= 1 && lua_type(L, 1) == LUA_TSTRING) {
        size_t out_len = 0;
        (void)lua_tolstring(L, 1, &out_len);
        out_cost = (uint64_t)(out_len / 64);
    }
    charge_and_check_budget(L, out_cost);
    return lua_gettop(L);
}

/* Slice-aware wrapper for string.sub (default j = len) and string.byte (default i = 1, j = i). */
static int blua_bounded_str_slice_aux(lua_State *L, int is_byte) {
    int nargs = lua_gettop(L);
    size_t len = 0;
    if (nargs >= 1 && lua_type(L, 1) == LUA_TSTRING) (void)lua_tolstring(L, 1, &len);
    uint64_t arg_cost = 16;
    for (int i = 2; i <= nargs && i <= 3; ++i) {
        if (lua_type(L, i) == LUA_TSTRING) {
            size_t alen = 0;
            (void)lua_tolstring(L, i, &alen);
            arg_cost += (uint64_t)(alen / 64);
        }
    }
    size_t slice = 0;
    int have_i = 0;
    lua_Integer pi = 1;
    if (nargs >= 2 && !lua_isnoneornil(L, 2)) {
        pi = lua_tointegerx(L, 2, &have_i);
    } else if (is_byte) {
        have_i = 1;
    }
    if (have_i) {
        int have_j = 1;
        lua_Integer pj;
        if (nargs >= 3 && !lua_isnoneornil(L, 3)) {
            pj = lua_tointegerx(L, 3, &have_j);
        } else {
            pj = is_byte ? pi : (lua_Integer)len;
        }
        if (have_j) {
            if (pi < 0) pi = (lua_Integer)len + pi + 1;
            if (pi < 1) pi = 1;
            if (pj < 0) pj = (lua_Integer)len + pj + 1;
            if (pj > (lua_Integer)len) pj = (lua_Integer)len;
            slice = (pj >= pi) ? (size_t)(pj - pi + 1) : 0;
        }
    }
    charge_and_check_budget(L, arg_cost + (is_byte ? (uint64_t)slice : (uint64_t)(slice / 64)));
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, nargs, LUA_MULTRET);
    int nret = lua_gettop(L);
    uint64_t extra = (is_byte && (size_t)nret > slice) ? (uint64_t)((size_t)nret - slice) : 0ULL;
    charge_and_check_budget(L, extra);
    return nret;
}

static int blua_bounded_str_sub(lua_State *L)  { return blua_bounded_str_slice_aux(L, 0); }
static int blua_bounded_str_byte(lua_State *L) { return blua_bounded_str_slice_aux(L, 1); }

/* Bounded string.format wrapper: pre-converts %s table/userdata args via __tostring so their
 * returned string lengths are charged BEFORE str_format runs strlen/formatting in C. */
static int blua_safe_str_format(lua_State *L) {
    int nargs = lua_gettop(L);
    size_t flen = 0;
    const char *fmt = luaL_checklstring(L, 1, &flen);
    charge_and_check_budget(L, 32ULL + (uint64_t)(flen / 64));

    int arg = 1;
    uint64_t cost = 0;
    for (size_t i = 0; i < flen; ) {
        if (fmt[i] != '%') {
            i++;
            continue;
        }
        i++;
        if (i < flen && fmt[i] == '%') {
            i++;
            continue;
        }
        /* Match Lua 5.4 getformat()'s exact character class "-+#0 123456789." and len < 22 bound. */
        size_t mod_start = i;
        while (i < flen && (fmt[i] == '-' || fmt[i] == '+' || fmt[i] == ' ' || fmt[i] == '#' ||
                            fmt[i] == '.' || isdigit((unsigned char)fmt[i]))) i++;
        if (i - mod_start >= 21 || i >= flen) {
            /* Exceeds MAX_FORMAT - 10 (including spec byte); Lua's getformat will error immediately. */
            break;
        }
        char spec = fmt[i++];
        if (strchr("cdiouxXaAfeEgGpqs", (unsigned char)spec) == NULL) {
            break;
        }
        arg++;
        if (arg <= nargs) {
            int t = lua_type(L, arg);
            if (spec == 's' && t != LUA_TSTRING && t != LUA_TNUMBER) {
                size_t slen = 0;
                (void)luaL_tolstring(L, arg, &slen);
                lua_replace(L, arg);
                cost += 16ULL + (uint64_t)(slen / 64);
            } else if (t == LUA_TSTRING) {
                size_t slen = 0;
                (void)lua_tolstring(L, arg, &slen);
                cost += 8ULL + (uint64_t)(slen / 64);
            } else {
                cost += 4ULL;
            }
            if (cost >= 256) {
                charge_and_check_budget(L, cost);
                cost = 0;
            }
        }
    }
    /* Account for any extra unreferenced string arguments too. */
    for (int j = arg + 1; j <= nargs; ++j) {
        cost += 1;
        if (lua_type(L, j) == LUA_TSTRING) {
            size_t slen = 0;
            (void)lua_tolstring(L, j, &slen);
            cost += (uint64_t)(slen / 64);
        }
        if (cost >= 256) {
            charge_and_check_budget(L, cost);
            cost = 0;
        }
    }
    charge_and_check_budget(L, cost);
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, nargs, 1);
    size_t out_len = 0;
    if (lua_type(L, 1) == LUA_TSTRING) (void)lua_tolstring(L, 1, &out_len);
    charge_and_check_budget(L, (uint64_t)(out_len / 64));
    return 1;
}

/* Parse optional Lua 5.4 pack integer limit [1, 16] (MAXINTSIZE). Returns 1 if valid (or omitted), 0 if invalid. */
static int pack_parse_limit(const char *fmt, size_t flen, size_t *pi) {
    size_t i = *pi;
    if (i >= flen || !isdigit((unsigned char)fmt[i])) return 1;
    size_t val = 0;
    while (i < flen && isdigit((unsigned char)fmt[i])) {
        size_t d = (size_t)(fmt[i++] - '0');
        if (val <= 16) val = val * 10 + d;
    }
    *pi = i;
    return (val >= 1 && val <= 16) ? 1 : 0;
}

/* Bounded string.pack wrapper: accounts for c<N> / x fixed-width padding before str_pack writes bytes,
 * matching str_pack's NUL-terminated format parsing without poisoning VMs on syntax/arg errors. */
static int blua_safe_str_pack(lua_State *L) {
    int nargs = lua_gettop(L);
    size_t flen = 0;
    const char *fmt = luaL_checklstring(L, 1, &flen);
    charge_and_check_budget(L, 32ULL + (uint64_t)(flen / 64));

    size_t est_out = 0;
    int req_args = 0;
    blua_vm *vm = get_vm(L);
    for (size_t i = 0; i < flen && fmt[i] != '\0'; ) {
        char c = fmt[i++];
        int ok = 1;
        switch (c) {
            case ' ': case '<': case '>': case '=':
                break;
            case '!':
                ok = pack_parse_limit(fmt, flen, &i);
                break;
            case 'X':
                if (i >= flen || fmt[i] == '\0') {
                    ok = 0;
                } else {
                    char opt = fmt[i++];
                    if (opt == 'i' || opt == 'I' || opt == 's') {
                        ok = pack_parse_limit(fmt, flen, &i);
                    } else if (strchr("bBhHlLjJTfdnx", (unsigned char)opt) == NULL) {
                        ok = 0;
                    }
                }
                break;
            case 'x':
                if (est_out < SIZE_MAX) est_out++;
                break;
            case 'c': {
                size_t n = 0;
                int has_digits = 0;
                while (i < flen && isdigit((unsigned char)fmt[i])) {
                    has_digits = 1;
                    size_t d = (size_t)(fmt[i++] - '0');
                    if (n > (SIZE_MAX - d) / 10) n = SIZE_MAX;
                    else n = n * 10 + d;
                }
                req_args++;
                int at = (req_args <= nargs - 1) ? lua_type(L, req_args + 1) : LUA_TNONE;
                if (!has_digits || (at != LUA_TSTRING && at != LUA_TNUMBER)) {
                    ok = 0;
                } else if (n > SIZE_MAX - est_out) {
                    est_out = SIZE_MAX;
                } else {
                    est_out += n;
                }
                break;
            }
            case 'i': case 'I': case 's':
                ok = pack_parse_limit(fmt, flen, &i);
                req_args++;
                if (req_args > nargs - 1) ok = 0;
                break;
            case 'b': case 'B': case 'h': case 'H': case 'l': case 'L':
            case 'j': case 'J': case 'T': case 'f': case 'd': case 'n': case 'z':
                req_args++;
                if (req_args > nargs - 1) ok = 0;
                break;
            default:
                ok = 0;
                break;
        }
        if (!ok) break;
    }
    uint64_t cost = 0;
    for (int i = 2; i <= nargs; ++i) {
        cost += 1;
        if (lua_type(L, i) == LUA_TSTRING) {
            size_t slen = 0;
            (void)lua_tolstring(L, i, &slen);
            cost += (uint64_t)(slen / 64);
        }
        if (cost >= 256) {
            charge_and_check_budget(L, cost);
            cost = 0;
        }
    }
    charge_and_check_budget(L, cost);
    if (vm && vm->enforcing_mem && est_out > vm->mem_limit) {
        return luaL_error(L, "pack output exceeds lua memory limit");
    }
    charge_and_check_budget(L, (uint64_t)(est_out / 64));
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, nargs, 1);
    size_t out_len = 0;
    if (lua_type(L, 1) == LUA_TSTRING) (void)lua_tolstring(L, 1, &out_len);
    charge_and_check_budget(L, (uint64_t)(out_len / 64));
    return 1;
}

/* Bounded os.date wrapper: charges per format specifier/byte and caps format length to prevent strftime DoS. */
static int blua_safe_os_date(lua_State *L) {
    int nargs = lua_gettop(L);
    size_t flen = 0;
    if (nargs >= 1 && lua_type(L, 1) == LUA_TSTRING) {
        (void)lua_tolstring(L, 1, &flen);
        blua_vm *vm = get_vm(L);
        if (vm && !vm->allow_unsafe && flen > 16384) {
            return luaL_error(L, "os.date format string too long in sandbox mode");
        }
    }
    charge_and_check_budget(L, 32ULL + (uint64_t)flen * 8ULL);
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, nargs, LUA_MULTRET);
    charge_and_check_budget(L, 0);
    return lua_gettop(L);
}

/* Bounded utf8.codes iterator wrapper: bounds continuation-byte scans between codepoints. */
static int blua_safe_utf8_codes_iter(lua_State *L) {
    size_t len = 0;
    const char *s = luaL_checklstring(L, 1, &len);
    lua_Unsigned n = (lua_Unsigned)lua_tointeger(L, 2);
    charge_and_check_budget(L, 16);
    if (n < len) {
        uint64_t cont = 0;
        while (n < len && (((unsigned char)s[n]) & 0xC0u) == 0x80u) {
            n++;
            if ((++cont & 255ULL) == 0) charge_and_check_budget(L, 256);
        }
    }
    if (n >= len) return 0;
    int base = lua_gettop(L);
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_pushvalue(L, 1);
    lua_pushinteger(L, (lua_Integer)n);
    lua_call(L, 2, LUA_MULTRET);
    return lua_gettop(L) - base;
}

static int blua_safe_utf8_codes(lua_State *L) {
    int nargs = lua_gettop(L);
    charge_and_check_budget(L, 32);
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, nargs, 3); /* returns (iter, s, init) */
    lua_pushvalue(L, 1);   /* copy orig iter as upvalue */
    lua_pushcclosure(L, blua_safe_utf8_codes_iter, 1);
    lua_replace(L, 1);
    return 3;
}

/* Bounded string.rep: short-circuits empty (s, sep) in O(1) and enforces memory, instruction, and timeout limits. */
static int blua_safe_str_rep(lua_State *L) {
    size_t l = 0, lsep = 0;
    const char *s = luaL_checklstring(L, 1, &l);
    lua_Integer n = luaL_checkinteger(L, 2);
    const char *sep = luaL_optlstring(L, 3, "", &lsep);
    charge_and_check_budget(L, 8);
    if (n <= 0 || (l == 0 && lsep == 0)) {
        lua_pushliteral(L, "");
        return 1;
    }
    size_t unit = l + lsep;
    size_t maxsz = (size_t)INT_MAX;
    if (unit < l || (size_t)n > maxsz / unit) {
        return luaL_error(L, "resulting string too large");
    }
    size_t totallen = (size_t)n * l + (size_t)(n - 1) * lsep;
    blua_vm *vm = get_vm(L);
    if (vm && vm->enforcing_mem && totallen > vm->mem_limit) {
        vm->oom_hit = 1;
        vm->poisoned = 1;
        blua_arm_abort_hooks(vm, vm->active_L);
        return luaL_error(L, "lua memory limit exceeded");
    }
    charge_and_check_budget(L, (uint64_t)(totallen / 256));
    luaL_Buffer b;
    char *p = luaL_buffinitsize(L, &b, totallen);
    uint64_t copies = 0;
    while (n-- > 1) {
        if ((++copies & 4095ULL) == 0) charge_and_check_budget(L, 16);
        if (l > 0) { memcpy(p, s, l); p += l; }
        if (lsep > 0) { memcpy(p, sep, lsep); p += lsep; }
    }
    if (l > 0) memcpy(p, s, l);
    luaL_pushresultsize(&b, totallen);
    charge_and_check_budget(L, 0);
    return 1;
}

/* Bounded Lua 5.4 pattern matching (string.find, string.match, string.gmatch, string.gsub). */
#define BLUA_PM_CAP_UNFINISHED (-1)
#define BLUA_PM_CAP_POSITION   (-2)
#define BLUA_PM_MAXCCALLS      200
#define BLUA_PM_MAXCAPTURES    32
#define BLUA_PM_ESC            '%'
#define BLUA_PM_SPECIALS       "^$*+?.([%-"

typedef struct {
    const char *src_init;
    const char *src_end;
    const char *p_end;
    lua_State *L;
    int matchdepth;
    unsigned char level;
    uint64_t steps;
    struct {
        const char *init;
        ptrdiff_t len;
    } capture[BLUA_PM_MAXCAPTURES];
} BluaMatchState;

static void pm_tick(BluaMatchState *ms, uint64_t cost) {
    ms->steps += cost;
    if (ms->steps >= 256) {
        uint64_t c = ms->steps;
        ms->steps = 0;
        charge_and_check_budget(ms->L, c);
    }
}

static size_t pm_posrelatI(lua_Integer pos, size_t len) {
    if (pos > 0) return (size_t)pos;
    else if (pos == 0) return 1;
    else if (pos < -(lua_Integer)len) return 1;
    else return len + (size_t)pos + 1;
}

static const char *pm_match(BluaMatchState *ms, const char *s, const char *p);

static int pm_check_capture(BluaMatchState *ms, int l) {
    l -= '1';
    if (l < 0 || l >= ms->level || ms->capture[l].len == BLUA_PM_CAP_UNFINISHED) {
        return luaL_error(ms->L, "invalid capture index %%%d", l + 1);
    }
    return l;
}

static int pm_capture_to_close(BluaMatchState *ms) {
    int level = ms->level;
    for (level--; level >= 0; level--) {
        if (ms->capture[level].len == BLUA_PM_CAP_UNFINISHED) return level;
    }
    return luaL_error(ms->L, "invalid pattern capture");
}

static const char *pm_classend(BluaMatchState *ms, const char *p) {
    switch (*p++) {
        case BLUA_PM_ESC:
            if (p == ms->p_end) luaL_error(ms->L, "malformed pattern (ends with '%%')");
            return p + 1;
        case '[':
            if (*p == '^') p++;
            do {
                pm_tick(ms, 1);
                if (p == ms->p_end) luaL_error(ms->L, "malformed pattern (missing ']')");
                if (*(p++) == BLUA_PM_ESC && p < ms->p_end) p++;
            } while (*p != ']');
            return p + 1;
        default:
            return p;
    }
}

static int pm_match_class(int c, int cl) {
    int res;
    switch (tolower(cl)) {
        case 'a': res = isalpha(c); break;
        case 'c': res = iscntrl(c); break;
        case 'd': res = isdigit(c); break;
        case 'g': res = isgraph(c); break;
        case 'l': res = islower(c); break;
        case 'p': res = ispunct(c); break;
        case 's': res = isspace(c); break;
        case 'u': res = isupper(c); break;
        case 'w': res = isalnum(c); break;
        case 'x': res = isxdigit(c); break;
        case 'z': res = (c == 0); break;
        default:  return (cl == c);
    }
    return (islower(cl) ? res : !res);
}

static int pm_matchbracketclass(BluaMatchState *ms, int c, const char *p, const char *ec) {
    int sig = 1;
    if (*(p + 1) == '^') {
        sig = 0;
        p++;
    }
    while (++p < ec) {
        pm_tick(ms, 1);
        if (*p == BLUA_PM_ESC) {
            p++;
            if (pm_match_class(c, (unsigned char)(*p))) return sig;
        } else if ((*(p + 1) == '-') && (p + 2 < ec)) {
            p += 2;
            if ((unsigned char)(*(p - 2)) <= c && c <= (unsigned char)(*p)) return sig;
        } else if ((unsigned char)(*p) == c) {
            return sig;
        }
    }
    return !sig;
}

static int pm_singlematch(BluaMatchState *ms, const char *s, const char *p, const char *ep) {
    if (s >= ms->src_end) return 0;
    int c = (unsigned char)(*s);
    switch (*p) {
        case '.': return 1;
        case BLUA_PM_ESC: return pm_match_class(c, (unsigned char)(*(p + 1)));
        case '[': return pm_matchbracketclass(ms, c, p, ep - 1);
        default:  return ((unsigned char)(*p) == c);
    }
}

static const char *pm_matchbalance(BluaMatchState *ms, const char *s, const char *p) {
    if (p >= ms->p_end - 1) luaL_error(ms->L, "malformed pattern (missing arguments to '%%b')");
    if (*s != *p) return NULL;
    int b = *p;
    int e = *(p + 1);
    int cont = 1;
    while (++s < ms->src_end) {
        pm_tick(ms, 2);
        if (*s == e) {
            if (--cont == 0) return s + 1;
        } else if (*s == b) {
            cont++;
        }
    }
    return NULL;
}

static const char *pm_max_expand(BluaMatchState *ms, const char *s, const char *p, const char *ep) {
    ptrdiff_t i = 0;
    while (pm_singlematch(ms, s + i, p, ep)) {
        i++;
        pm_tick(ms, 2);
    }
    while (i >= 0) {
        pm_tick(ms, 4);
        const char *res = pm_match(ms, s + i, ep + 1);
        if (res) return res;
        i--;
    }
    return NULL;
}

static const char *pm_min_expand(BluaMatchState *ms, const char *s, const char *p, const char *ep) {
    for (;;) {
        pm_tick(ms, 4);
        const char *res = pm_match(ms, s, ep + 1);
        if (res != NULL) return res;
        else if (pm_singlematch(ms, s, p, ep)) s++;
        else return NULL;
    }
}

static const char *pm_start_capture(BluaMatchState *ms, const char *s, const char *p, int what) {
    int level = ms->level;
    if (level >= BLUA_PM_MAXCAPTURES) luaL_error(ms->L, "too many captures");
    ms->capture[level].init = s;
    ms->capture[level].len = what;
    ms->level = (unsigned char)(level + 1);
    const char *res = pm_match(ms, s, p);
    if (res == NULL) ms->level--;
    return res;
}

static const char *pm_end_capture(BluaMatchState *ms, const char *s, const char *p) {
    int l = pm_capture_to_close(ms);
    ms->capture[l].len = s - ms->capture[l].init;
    const char *res = pm_match(ms, s, p);
    if (res == NULL) ms->capture[l].len = BLUA_PM_CAP_UNFINISHED;
    return res;
}

static const char *pm_match_capture(BluaMatchState *ms, const char *s, int l) {
    l = pm_check_capture(ms, l);
    ptrdiff_t raw_len = ms->capture[l].len;
    if (raw_len < 0) return NULL; /* position captures cannot be matched as backreferences */
    size_t len = (size_t)raw_len;
    if ((size_t)(ms->src_end - s) < len) return NULL;
    pm_tick(ms, 4ULL + (uint64_t)(len / 64));
    if (memcmp(ms->capture[l].init, s, len) == 0) {
        return s + len;
    }
    return NULL;
}

static const char *pm_match(BluaMatchState *ms, const char *s, const char *p) {
    if (ms->matchdepth <= 0) luaL_error(ms->L, "pattern too complex");
    ms->matchdepth--;
    init:
    pm_tick(ms, 4);
    if (p != ms->p_end) {
        switch (*p) {
            case '(':
                if (*(p + 1) == ')') s = pm_start_capture(ms, s, p + 2, BLUA_PM_CAP_POSITION);
                else s = pm_start_capture(ms, s, p + 1, BLUA_PM_CAP_UNFINISHED);
                break;
            case ')':
                s = pm_end_capture(ms, s, p + 1);
                break;
            case '$':
                if ((p + 1) != ms->p_end) goto dflt;
                s = (s == ms->src_end) ? s : NULL;
                break;
            case BLUA_PM_ESC:
                switch (*(p + 1)) {
                    case 'b':
                        s = pm_matchbalance(ms, s, p + 2);
                        if (s != NULL) { p += 4; goto init; }
                        break;
                    case 'f': {
                        p += 2;
                        if (*p != '[') luaL_error(ms->L, "missing '[' after '%%f' in pattern");
                        const char *ep = pm_classend(ms, p);
                        char previous = (s == ms->src_init) ? '\0' : *(s - 1);
                        if (!pm_matchbracketclass(ms, (unsigned char)previous, p, ep - 1) &&
                            pm_matchbracketclass(ms, (unsigned char)(*s), p, ep - 1)) {
                            p = ep;
                            goto init;
                        }
                        s = NULL;
                        break;
                    }
                    case '0': case '1': case '2': case '3':
                    case '4': case '5': case '6': case '7':
                    case '8': case '9':
                        s = pm_match_capture(ms, s, (unsigned char)(*(p + 1)));
                        if (s != NULL) { p += 2; goto init; }
                        break;
                    default:
                        goto dflt;
                }
                break;
            default: dflt: {
                const char *ep = pm_classend(ms, p);
                if (!pm_singlematch(ms, s, p, ep)) {
                    if (*ep == '*' || *ep == '?' || *ep == '-') {
                        p = ep + 1;
                        goto init;
                    }
                    s = NULL;
                } else {
                    switch (*ep) {
                        case '?': {
                            const char *res = pm_match(ms, s + 1, ep + 1);
                            if (res != NULL) s = res;
                            else { p = ep + 1; goto init; }
                            break;
                        }
                        case '+':
                            s++;
                            /* fallthrough */
                        case '*':
                            s = pm_max_expand(ms, s, p, ep);
                            break;
                        case '-':
                            s = pm_min_expand(ms, s, p, ep);
                            break;
                        default:
                            s++;
                            p = ep;
                            goto init;
                    }
                }
                break;
            }
        }
    }
    ms->matchdepth++;
    return s;
}

static const char *pm_lmemfind(lua_State *L, const char *s1, size_t l1, const char *s2, size_t l2) {
    if (l2 == 0) return s1;
    if (l2 > l1) return NULL;
    const char *init;
    l2--;
    l1 = l1 - l2;
    uint64_t probes = 0;
    size_t scan_bytes = 0;
    while (l1 > 0) {
        init = (const char *)memchr(s1, *s2, l1);
        if (init == NULL) {
            scan_bytes += l1;
            if (scan_bytes >= 64) charge_and_check_budget(L, (uint64_t)(scan_bytes / 64));
            return NULL;
        }
        init++;
        scan_bytes += (size_t)(init - s1);
        probes++;
        if (scan_bytes >= 4096) {
            charge_and_check_budget(L, (uint64_t)(scan_bytes / 64));
            scan_bytes = 0;
        } else if ((probes & 63ULL) == 0) {
            charge_and_check_budget(L, 64);
        }
        int matched = 1;
        size_t off = 0;
        while (off < l2) {
            size_t chunk = (l2 - off > 4096) ? 4096 : (l2 - off);
            int cmp = memcmp(init + off, s2 + 1 + off, chunk);
            charge_and_check_budget(L, (uint64_t)(chunk / 64) + 1ULL);
            if (cmp != 0) {
                matched = 0;
                break;
            }
            off += chunk;
        }
        if (matched) return init - 1;
        l1 -= (size_t)(init - s1);
        s1 = init;
    }
    return NULL;
}

static ptrdiff_t pm_get_onecapture(BluaMatchState *ms, int i, const char *s, const char *e, const char **cap) {
    if (i >= ms->level) {
        if (i != 0) luaL_error(ms->L, "invalid capture index %%%d", i + 1);
        *cap = s;
        return e - s;
    }
    ptrdiff_t capl = ms->capture[i].len;
    *cap = ms->capture[i].init;
    if (capl == BLUA_PM_CAP_UNFINISHED) luaL_error(ms->L, "unfinished capture");
    else if (capl == BLUA_PM_CAP_POSITION) {
        lua_pushinteger(ms->L, (ms->capture[i].init - ms->src_init) + 1);
    }
    return capl;
}

static void pm_push_onecapture(BluaMatchState *ms, int i, const char *s, const char *e) {
    const char *cap = NULL;
    ptrdiff_t l = pm_get_onecapture(ms, i, s, e, &cap);
    if (l != BLUA_PM_CAP_POSITION) lua_pushlstring(ms->L, cap, (size_t)l);
}

static int pm_push_captures(BluaMatchState *ms, const char *s, const char *e) {
    int nlevels = (ms->level == 0 && s) ? 1 : ms->level;
    luaL_checkstack(ms->L, nlevels, "too many captures");
    for (int i = 0; i < nlevels; i++) pm_push_onecapture(ms, i, s, e);
    return nlevels;
}

static int pm_nospecials(lua_State *L, const char *p, size_t l) {
    size_t i = 0;
    while (i < l) {
        size_t chunk = (l - i > 4096) ? 4096 : (l - i);
        for (size_t j = 0; j < chunk; ++j) {
            unsigned char c = (unsigned char)p[i + j];
            if (c != '\0' && strchr(BLUA_PM_SPECIALS, (int)c) != NULL) return 0;
        }
        i += chunk;
        if (i < l || l >= 4096) {
            charge_and_check_budget(L, (uint64_t)(chunk / 64) + 1ULL);
        }
    }
    return 1;
}

static void pm_prepstate(BluaMatchState *ms, lua_State *L, const char *s, size_t ls, const char *p, size_t lp) {
    ms->L = L;
    ms->matchdepth = BLUA_PM_MAXCCALLS;
    ms->src_init = s;
    ms->src_end = s + ls;
    ms->p_end = p + lp;
    ms->level = 0;
    ms->steps = 0;
}

static int blua_str_find_aux(lua_State *L, int find) {
    size_t ls = 0, lp = 0;
    const char *s = luaL_checklstring(L, 1, &ls);
    const char *p = luaL_checklstring(L, 2, &lp);
    charge_and_check_budget(L, 32);
    size_t init = pm_posrelatI(luaL_optinteger(L, 3, 1), ls) - 1;
    if (init > ls) {
        luaL_pushfail(L);
        return 1;
    }
    int plain = find && lua_toboolean(L, 4);
    if (plain && lp > ls - init) {
        luaL_pushfail(L);
        return 1;
    }
    if (plain || (find && pm_nospecials(L, p, lp))) {
        const char *s2 = pm_lmemfind(L, s + init, ls - init, p, lp);
        if (s2) {
            lua_pushinteger(L, (lua_Integer)((s2 - s) + 1));
            lua_pushinteger(L, (lua_Integer)((s2 - s) + (ptrdiff_t)lp));
            return 2;
        }
    } else {
        BluaMatchState ms;
        const char *s1 = s + init;
        int anchor = (lp > 0 && *p == '^');
        if (anchor) { p++; lp--; }
        pm_prepstate(&ms, L, s, ls, p, lp);
        do {
            ms.level = 0;
            ms.matchdepth = BLUA_PM_MAXCCALLS;
            pm_tick(&ms, 2);
            const char *res = pm_match(&ms, s1, p);
            if (res != NULL) {
                if (find) {
                    lua_pushinteger(L, (lua_Integer)((s1 - s) + 1));
                    lua_pushinteger(L, (lua_Integer)(res - s));
                    return pm_push_captures(&ms, NULL, 0) + 2;
                }
                return pm_push_captures(&ms, s1, res);
            }
        } while (s1++ < ms.src_end && !anchor);
    }
    luaL_pushfail(L);
    return 1;
}

static int blua_safe_str_find(lua_State *L)  { return blua_str_find_aux(L, 1); }
static int blua_safe_str_match(lua_State *L) { return blua_str_find_aux(L, 0); }

typedef struct {
    const char *src;
    const char *p;
    const char *lastmatch;
    BluaMatchState ms;
} BluaGMatchState;

static int blua_gmatch_aux(lua_State *L) {
    BluaGMatchState *gm = (BluaGMatchState *)lua_touserdata(L, lua_upvalueindex(3));
    charge_and_check_budget(L, 16);
    gm->ms.L = L;
    for (const char *src = gm->src; src <= gm->ms.src_end; src++) {
        gm->ms.level = 0;
        gm->ms.matchdepth = BLUA_PM_MAXCCALLS;
        pm_tick(&gm->ms, 2);
        const char *e = pm_match(&gm->ms, src, gm->p);
        if (e != NULL && e != gm->lastmatch) {
            gm->src = gm->lastmatch = e;
            return pm_push_captures(&gm->ms, src, e);
        }
    }
    return 0;
}

static int blua_safe_str_gmatch(lua_State *L) {
    size_t ls = 0, lp = 0;
    const char *s = luaL_checklstring(L, 1, &ls);
    const char *p = luaL_checklstring(L, 2, &lp);
    charge_and_check_budget(L, 32);
    size_t init = pm_posrelatI(luaL_optinteger(L, 3, 1), ls) - 1;
    lua_settop(L, 2);
    BluaGMatchState *gm = (BluaGMatchState *)lua_newuserdatauv(L, sizeof(BluaGMatchState), 0);
    if (init > ls) init = ls + 1;
    pm_prepstate(&gm->ms, L, s, ls, p, lp);
    gm->src = s + init;
    gm->p = p;
    gm->lastmatch = NULL;
    lua_pushcclosure(L, blua_gmatch_aux, 3);
    return 1;
}

static void pm_add_s(BluaMatchState *ms, luaL_Buffer *b, const char *s, const char *e) {
    size_t l = 0;
    lua_State *L = ms->L;
    const char *news = lua_tolstring(L, 3, &l);
    const char *p;
    while ((p = (const char *)memchr(news, BLUA_PM_ESC, l)) != NULL) {
        pm_tick(ms, 4ULL + (uint64_t)((size_t)(p - news) / 64));
        luaL_addlstring(b, news, (size_t)(p - news));
        p++;
        if ((size_t)(p - news) >= l) luaL_error(L, "invalid use of '%c' in replacement string", BLUA_PM_ESC);
        if (*p == BLUA_PM_ESC) luaL_addchar(b, *p);
        else if (*p == '0') luaL_addlstring(b, s, (size_t)(e - s));
        else if (isdigit((unsigned char)(*p))) {
            const char *cap = NULL;
            ptrdiff_t resl = pm_get_onecapture(ms, *p - '1', s, e, &cap);
            if (resl == BLUA_PM_CAP_POSITION) luaL_addvalue(b);
            else luaL_addlstring(b, cap, (size_t)resl);
        } else {
            luaL_error(L, "invalid use of '%c' in replacement string", BLUA_PM_ESC);
        }
        l -= (size_t)(p + 1 - news);
        news = p + 1;
    }
    pm_tick(ms, 2ULL + (uint64_t)(l / 64));
    luaL_addlstring(b, news, l);
}

static int pm_add_value(BluaMatchState *ms, luaL_Buffer *b, const char *s, const char *e, int tr) {
    lua_State *L = ms->L;
    switch (tr) {
        case LUA_TFUNCTION: {
            lua_pushvalue(L, 3);
            int n = pm_push_captures(ms, s, e);
            lua_call(L, n, 1);
            break;
        }
        case LUA_TTABLE:
            pm_push_onecapture(ms, 0, s, e);
            lua_gettable(L, 3);
            break;
        default:
            pm_add_s(ms, b, s, e);
            return 1;
    }
    if (!lua_toboolean(L, -1)) {
        lua_pop(L, 1);
        luaL_addlstring(b, s, (size_t)(e - s));
        return 0;
    }
    if (!lua_isstring(L, -1)) {
        return luaL_error(L, "invalid replacement value (a %s)", luaL_typename(L, -1));
    }
    luaL_addvalue(b);
    return 1;
}

static int blua_safe_str_gsub(lua_State *L) {
    size_t srcl = 0, lp = 0;
    const char *src = luaL_checklstring(L, 1, &srcl);
    const char *p = luaL_checklstring(L, 2, &lp);
    charge_and_check_budget(L, 32);
    const char *lastmatch = NULL;
    int tr = lua_type(L, 3);
    lua_Integer max_s = luaL_optinteger(L, 4, (lua_Integer)srcl + 1);
    int anchor = (lp > 0 && *p == '^');
    lua_Integer n = 0;
    int changed = 0;
    BluaMatchState ms;
    luaL_Buffer b;
    luaL_argexpected(L, tr == LUA_TNUMBER || tr == LUA_TSTRING || tr == LUA_TFUNCTION || tr == LUA_TTABLE,
                     3, "string/function/table");
    luaL_buffinit(L, &b);
    if (anchor) { p++; lp--; }
    pm_prepstate(&ms, L, src, srcl, p, lp);
    while (n < max_s) {
        ms.level = 0;
        ms.matchdepth = BLUA_PM_MAXCCALLS;
        pm_tick(&ms, 4);
        const char *e = pm_match(&ms, src, p);
        if (e != NULL && e != lastmatch) {
            n++;
            changed = pm_add_value(&ms, &b, src, e, tr) | changed;
            src = lastmatch = e;
        } else if (src < ms.src_end) {
            luaL_addchar(&b, *src++);
        } else {
            break;
        }
        if (anchor) break;
    }
    if (!changed) {
        lua_pushvalue(L, 1);
    } else {
        luaL_addlstring(&b, src, (size_t)(ms.src_end - src));
        luaL_pushresult(&b);
    }
    lua_pushinteger(L, n);
    return 2;
}

/* Bounded table.* overrides: table.insert, table.remove, table.move, table.concat, table.sort. */
#define BLUA_TAB_R  1
#define BLUA_TAB_W  2
#define BLUA_TAB_L  4
#define BLUA_TAB_RW (BLUA_TAB_R | BLUA_TAB_W | BLUA_TAB_L)

static int blua_tab_checkfield(lua_State *L, const char *key, int n) {
    lua_pushstring(L, key);
    return (lua_rawget(L, -n) != LUA_TNIL);
}

static void blua_tab_checktab(lua_State *L, int arg, int what) {
    if (lua_type(L, arg) != LUA_TTABLE) {
        int n = 1;
        if (lua_getmetatable(L, arg) &&
            (!(what & BLUA_TAB_R) || blua_tab_checkfield(L, "__index", ++n)) &&
            (!(what & BLUA_TAB_W) || blua_tab_checkfield(L, "__newindex", ++n)) &&
            (!(what & BLUA_TAB_L) || blua_tab_checkfield(L, "__len", ++n))) {
            lua_pop(L, n);
        } else {
            luaL_checktype(L, arg, LUA_TTABLE);
        }
    }
}

static lua_Integer blua_tab_aux_getn(lua_State *L, int n, int w) {
    blua_tab_checktab(L, n, w | BLUA_TAB_L);
    return luaL_len(L, n);
}

static int blua_safe_tinsert(lua_State *L) {
    charge_and_check_budget(L, 32);
    lua_Integer pos;
    lua_Integer e = blua_tab_aux_getn(L, 1, BLUA_TAB_RW);
    e = (lua_Integer)((lua_Unsigned)e + 1u);
    switch (lua_gettop(L)) {
        case 2:
            pos = e;
            break;
        case 3: {
            pos = luaL_checkinteger(L, 2);
            luaL_argcheck(L, (lua_Unsigned)pos - 1u < (lua_Unsigned)e, 2, "position out of bounds");
            uint64_t moved = 0;
            for (lua_Integer i = e; i > pos; i--) {
                if ((++moved & 255ULL) == 0) charge_and_check_budget(L, 256);
                lua_geti(L, 1, i - 1);
                lua_seti(L, 1, i);
            }
            break;
        }
        default:
            return luaL_error(L, "wrong number of arguments to 'insert'");
    }
    lua_seti(L, 1, pos);
    return 0;
}

static int blua_safe_tremove(lua_State *L) {
    charge_and_check_budget(L, 32);
    lua_Integer size = blua_tab_aux_getn(L, 1, BLUA_TAB_RW);
    lua_Integer pos = luaL_optinteger(L, 2, size);
    if (pos != size) {
        luaL_argcheck(L, (lua_Unsigned)pos - 1u <= (lua_Unsigned)size, 2, "position out of bounds");
    }
    lua_geti(L, 1, pos);
    uint64_t moved = 0;
    for (; pos < size; pos++) {
        if ((++moved & 255ULL) == 0) charge_and_check_budget(L, 256);
        lua_geti(L, 1, pos + 1);
        lua_seti(L, 1, pos);
    }
    lua_pushnil(L);
    lua_seti(L, 1, pos);
    return 1;
}

static int blua_safe_tmove(lua_State *L) {
    charge_and_check_budget(L, 32);
    lua_Integer f = luaL_checkinteger(L, 2);
    lua_Integer e = luaL_checkinteger(L, 3);
    lua_Integer t = luaL_checkinteger(L, 4);
    int tt = !lua_isnoneornil(L, 5) ? 5 : 1;
    blua_tab_checktab(L, 1, BLUA_TAB_R);
    blua_tab_checktab(L, tt, BLUA_TAB_W);
    if (e >= f) {
        luaL_argcheck(L, f > 0 || e < LUA_MAXINTEGER + f, 3, "too many elements to move");
        lua_Integer n = e - f + 1;
        luaL_argcheck(L, t <= LUA_MAXINTEGER - n + 1, 4, "destination wrap around");
        uint64_t moved = 0;
        if (t > e || t <= f || (tt != 1 && !lua_compare(L, 1, tt, LUA_OPEQ))) {
            for (lua_Integer i = 0; i < n; i++) {
                if ((++moved & 255ULL) == 0) charge_and_check_budget(L, 256);
                lua_geti(L, 1, f + i);
                lua_seti(L, tt, t + i);
            }
        } else {
            for (lua_Integer i = n - 1; i >= 0; i--) {
                if ((++moved & 255ULL) == 0) charge_and_check_budget(L, 256);
                lua_geti(L, 1, f + i);
                lua_seti(L, tt, t + i);
            }
        }
    }
    lua_pushvalue(L, tt);
    return 1;
}

static void blua_tconcat_addfield(lua_State *L, luaL_Buffer *b, lua_Integer i, uint64_t *steps) {
    lua_geti(L, 1, i);
    if (!lua_isstring(L, -1)) {
        luaL_error(L, "invalid value (%s) at index %lld in table for 'concat'",
                   luaL_typename(L, -1), (long long)i);
    }
    size_t slen = 0;
    (void)lua_tolstring(L, -1, &slen);
    *steps += 2ULL + (uint64_t)(slen / 64);
    if (*steps >= 256) {
        uint64_t c = *steps;
        *steps = 0;
        charge_and_check_budget(L, c);
    }
    luaL_addvalue(b);
}

static int blua_safe_tconcat(lua_State *L) {
    charge_and_check_budget(L, 32);
    luaL_Buffer b;
    lua_Integer last = blua_tab_aux_getn(L, 1, BLUA_TAB_R);
    size_t lsep = 0;
    const char *sep = luaL_optlstring(L, 2, "", &lsep);
    lua_Integer i = luaL_optinteger(L, 3, 1);
    last = luaL_optinteger(L, 4, last);
    luaL_buffinit(L, &b);
    uint64_t steps = 0;
    for (; i < last; i++) {
        blua_tconcat_addfield(L, &b, i, &steps);
        if (lsep > 0) {
            steps += (uint64_t)(lsep / 64);
            if (steps >= 256) {
                uint64_t c = steps;
                steps = 0;
                charge_and_check_budget(L, c);
            }
            luaL_addlstring(&b, sep, lsep);
        }
    }
    if (i == last) blua_tconcat_addfield(L, &b, i, &steps);
    luaL_pushresult(&b);
    charge_and_check_budget(L, 0);
    return 1;
}

/* Bounded table.sort (quicksort using public Lua C API with periodic budget/deadline checks). */
static void blua_sort_set2(lua_State *L, unsigned int i, unsigned int j) {
    lua_seti(L, 1, (lua_Integer)i);
    lua_seti(L, 1, (lua_Integer)j);
}

static int blua_sort_comp(lua_State *L, int a, int b, uint64_t *steps) {
    (*steps)++;
    if ((*steps & 127ULL) == 0) charge_and_check_budget(L, 128);
    if (lua_isnil(L, 2)) {
        return lua_compare(L, a, b, LUA_OPLT);
    }
    lua_pushvalue(L, 2);
    lua_pushvalue(L, a - 1);
    lua_pushvalue(L, b - 2);
    lua_call(L, 2, 1);
    int res = lua_toboolean(L, -1);
    lua_pop(L, 1);
    return res;
}

static unsigned int blua_sort_partition(lua_State *L, unsigned int lo, unsigned int up, uint64_t *steps) {
    unsigned int i = lo;
    unsigned int j = up - 1;
    for (;;) {
        while ((void)lua_geti(L, 1, (lua_Integer)(++i)), blua_sort_comp(L, -1, -2, steps)) {
            if (i == up - 1) luaL_error(L, "invalid order function for sorting");
            lua_pop(L, 1);
        }
        while ((void)lua_geti(L, 1, (lua_Integer)(--j)), blua_sort_comp(L, -3, -1, steps)) {
            if (j < i) luaL_error(L, "invalid order function for sorting");
            lua_pop(L, 1);
        }
        if (j < i) {
            lua_pop(L, 1);
            blua_sort_set2(L, up - 1, i);
            return i;
        }
        blua_sort_set2(L, i, j);
    }
}

static void blua_auxsort(lua_State *L, unsigned int lo, unsigned int up, unsigned int rnd, uint64_t *steps) {
    while (lo < up) {
        unsigned int p, n;
        lua_geti(L, 1, (lua_Integer)lo);
        lua_geti(L, 1, (lua_Integer)up);
        if (blua_sort_comp(L, -1, -2, steps)) blua_sort_set2(L, lo, up);
        else lua_pop(L, 2);
        if (up - lo == 1) return;
        if (up - lo < 100u || rnd == 0) {
            p = lo + (up - lo) / 2u;
        } else {
            unsigned int r4 = (up - lo) / 4u;
            p = (rnd % (r4 * 2u)) + (lo + r4);
        }
        lua_geti(L, 1, (lua_Integer)p);
        lua_geti(L, 1, (lua_Integer)lo);
        if (blua_sort_comp(L, -2, -1, steps)) {
            blua_sort_set2(L, p, lo);
        } else {
            lua_pop(L, 1);
            lua_geti(L, 1, (lua_Integer)up);
            if (blua_sort_comp(L, -1, -2, steps)) blua_sort_set2(L, p, up);
            else lua_pop(L, 2);
        }
        if (up - lo == 2) return;
        lua_geti(L, 1, (lua_Integer)p);
        lua_pushvalue(L, -1);
        lua_geti(L, 1, (lua_Integer)(up - 1));
        blua_sort_set2(L, p, up - 1);
        p = blua_sort_partition(L, lo, up, steps);
        if (p - lo < up - p) {
            blua_auxsort(L, lo, p - 1, rnd, steps);
            n = p - lo;
            lo = p + 1;
        } else {
            blua_auxsort(L, p + 1, up, rnd, steps);
            n = up - p;
            up = p - 1;
        }
        if ((up - lo) / 128u > n) {
            rnd = (unsigned int)(monotonic_ns() ^ (uintptr_t)L ^ (uintptr_t)(*steps)) | 1u;
        }
    }
}

static int blua_safe_tunpack(lua_State *L) {
    charge_and_check_budget(L, 32);
    lua_Integer i = luaL_optinteger(L, 2, 1);
    lua_Integer e = luaL_opt(L, luaL_checkinteger, 3, luaL_len(L, 1));
    if (i > e) return 0;
    lua_Unsigned n = (lua_Unsigned)e - (lua_Unsigned)i;
    if (n >= (unsigned int)INT_MAX - 4u || !lua_checkstack(L, (int)(++n) + 4)) {
        return luaL_error(L, "too many results to unpack");
    }
    uint64_t pushed = 0;
    for (; i < e; i++) {
        if ((++pushed & 255ULL) == 0) charge_and_check_budget(L, 256);
        lua_geti(L, 1, i);
    }
    lua_geti(L, 1, e);
    return (int)n;
}

static int blua_safe_tsort(lua_State *L) {
    charge_and_check_budget(L, 64);
    lua_Integer n = blua_tab_aux_getn(L, 1, BLUA_TAB_RW);
    if (n > 1) {
        luaL_argcheck(L, n < INT_MAX, 1, "array too big");
        if (!lua_isnoneornil(L, 2)) luaL_checktype(L, 2, LUA_TFUNCTION);
        lua_settop(L, 2);
        uint64_t steps = 0;
        blua_auxsort(L, 1u, (unsigned int)n, 0u, &steps);
        charge_and_check_budget(L, 0);
    }
    return 0;
}

/* In sandbox mode, forbid registering __gc finalizers on tables so scripts cannot run code during GC/close. */
static int blua_safe_setmetatable(lua_State *L) {
    if (lua_istable(L, 2)) {
        lua_pushliteral(L, "__gc");
        lua_rawget(L, 2);
        int has_gc = !lua_isnil(L, -1);
        lua_pop(L, 1);
        if (has_gc) {
            return luaL_error(L, "__gc finalizers are disabled in sandboxed Lua policy mode");
        }
    }
    int nargs = lua_gettop(L);
    lua_rawgetp(L, LUA_REGISTRYINDEX, &g_key_orig_setmetatable);
    lua_insert(L, 1);
    lua_call(L, nargs, LUA_MULTRET);
    return lua_gettop(L);
}

/* ---------------- Strict JSON encoder & decoder ---------------- */

typedef struct {
    blua_vm *vm;
    lua_State *L;
    blua_buf *buf;
    const char *err;
    uint64_t ops;
    uint64_t table_visits;
} json_enc_ctx;

static int json_enc_check_budget(json_enc_ctx *ctx, uint64_t cost, int force_clock) {
    if (!ctx || !ctx->vm) return 1;
    blua_vm *vm = ctx->vm;
    vm->instructions_used += cost;
    if (vm->max_instructions > 0 && vm->instructions_used >= vm->max_instructions) {
        vm->limit_hit = 1;
        if (ctx->L) lua_sethook(ctx->L, blua_step_hook, LUA_MASKCOUNT, 1);
        if (vm->L && vm->L != ctx->L) lua_sethook(vm->L, blua_step_hook, LUA_MASKCOUNT, 1);
        ctx->err = "lua instruction limit exceeded";
        return 0;
    }
    if (force_clock && vm->deadline_ns > 0 && monotonic_ns() >= vm->deadline_ns) {
        vm->timeout_hit = 1;
        if (ctx->L) lua_sethook(ctx->L, blua_step_hook, LUA_MASKCOUNT, 1);
        if (vm->L && vm->L != ctx->L) lua_sethook(vm->L, blua_step_hook, LUA_MASKCOUNT, 1);
        ctx->err = "lua execution timeout exceeded";
        return 0;
    }
    return 1;
}

static int json_enc_tick(json_enc_ctx *ctx) {
    if (!ctx) return 1;
    ctx->ops++;
    if ((ctx->ops & 63ULL) != 0) return 1;
    return json_enc_check_budget(ctx, 64, 1);
}

/* Validates UTF-8 sequences and replaces invalid bytes with \uFFFD so emitted JSON is always valid UTF-8.
 * When ctx is non-NULL, charges budget and checks wall-clock deadline every 256 bytes scanned. */
static int json_push_escaped(blua_buf *b, const char *s, size_t n, json_enc_ctx *ctx) {
    static const char hex[] = "0123456789abcdef";
    if (!buf_push_char(b, '"')) return 0;
    size_t i = 0;
    size_t next_check = 256;
    while (i < n) {
        if (ctx && i >= next_check) {
            size_t delta = i - (next_check - 256);
            if (!json_enc_check_budget(ctx, (uint64_t)delta, 1)) return 0;
            next_check = i + 256;
        }
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':  if (!buf_push_bytes(b, "\\\"", 2)) return 0; i++; break;
            case '\\': if (!buf_push_bytes(b, "\\\\", 2)) return 0; i++; break;
            case '\b': if (!buf_push_bytes(b, "\\b", 2)) return 0; i++; break;
            case '\f': if (!buf_push_bytes(b, "\\f", 2)) return 0; i++; break;
            case '\n': if (!buf_push_bytes(b, "\\n", 2)) return 0; i++; break;
            case '\r': if (!buf_push_bytes(b, "\\r", 2)) return 0; i++; break;
            case '\t': if (!buf_push_bytes(b, "\\t", 2)) return 0; i++; break;
            default:
                if (c < 0x20) {
                    char esc[6] = { '\\', 'u', '0', '0', hex[(c >> 4) & 0xF], hex[c & 0xF] };
                    if (!buf_push_bytes(b, esc, 6)) return 0;
                    i++;
                } else if (c < 0x80) {
                    if (!buf_push_char(b, (char)c)) return 0;
                    i++;
                } else if ((c & 0xE0) == 0xC0 && i + 1 < n) {
                    unsigned char c1 = (unsigned char)s[i + 1];
                    if (c >= 0xC2 && (c1 & 0xC0) == 0x80) {
                        if (!buf_push_bytes(b, s + i, 2)) return 0;
                        i += 2;
                    } else {
                        if (!buf_push_bytes(b, "\\uFFFD", 6)) return 0;
                        i++;
                    }
                } else if ((c & 0xF0) == 0xE0 && i + 2 < n) {
                    unsigned char c1 = (unsigned char)s[i + 1];
                    unsigned char c2 = (unsigned char)s[i + 2];
                    int valid = (c1 & 0xC0) == 0x80 && (c2 & 0xC0) == 0x80 &&
                                !(c == 0xE0 && c1 < 0xA0) &&
                                !(c == 0xED && c1 >= 0xA0);
                    if (valid) {
                        if (!buf_push_bytes(b, s + i, 3)) return 0;
                        i += 3;
                    } else {
                        if (!buf_push_bytes(b, "\\uFFFD", 6)) return 0;
                        i++;
                    }
                } else if ((c & 0xF8) == 0xF0 && i + 3 < n) {
                    unsigned char c1 = (unsigned char)s[i + 1];
                    unsigned char c2 = (unsigned char)s[i + 2];
                    unsigned char c3 = (unsigned char)s[i + 3];
                    int valid = c <= 0xF4 && (c1 & 0xC0) == 0x80 && (c2 & 0xC0) == 0x80 && (c3 & 0xC0) == 0x80 &&
                                !(c == 0xF0 && c1 < 0x90) &&
                                !(c == 0xF4 && c1 >= 0x90);
                    if (valid) {
                        if (!buf_push_bytes(b, s + i, 4)) return 0;
                        i += 4;
                    } else {
                        if (!buf_push_bytes(b, "\\uFFFD", 6)) return 0;
                        i++;
                    }
                } else {
                    if (!buf_push_bytes(b, "\\uFFFD", 6)) return 0;
                    i++;
                }
                break;
        }
    }
    return buf_push_char(b, '"');
}

/* Inspects table at stack index `idx`: returns 1 if dense 1..N array (with count in *out_len),
 * 0 if object (including empty table -> {}), or -1 on timeout/budget abort. */
static int json_is_array(lua_State *L, int idx, lua_Integer *out_len, json_enc_ctx *ctx) {
    lua_Integer max_k = 0;
    lua_Integer count = 0;
    int abs_idx = lua_absindex(L, idx);
    lua_pushnil(L);
    while (lua_next(L, abs_idx) != 0) {
        lua_pop(L, 1); /* pop value, keep key */
        if (!json_enc_tick(ctx)) {
            lua_pop(L, 1);
            return -1;
        }
        if (lua_type(L, -1) != LUA_TNUMBER || !lua_isinteger(L, -1)) {
            lua_pop(L, 1);
            return 0;
        }
        lua_Integer k = lua_tointeger(L, -1);
        if (k <= 0) {
            lua_pop(L, 1);
            return 0;
        }
        if (k > max_k) max_k = k;
        count++;
    }
    if (count > 0 && count == max_k) {
        *out_len = max_k;
        return 1;
    }
    return 0;
}

static int json_encode_value(lua_State *L, int idx, json_enc_ctx *ctx, int depth) {
    blua_buf *b = ctx->buf;
    if (!json_enc_tick(ctx)) return 0;
    if (depth > BLUA_JSON_MAX_DEPTH) {
        ctx->err = "json nesting depth exceeded";
        return 0;
    }
    int abs_idx = lua_absindex(L, idx);
    int t = lua_type(L, abs_idx);
    switch (t) {
        case LUA_TNIL:
            return buf_push_bytes(b, "null", 4);
        case LUA_TBOOLEAN:
            return lua_toboolean(L, abs_idx) ? buf_push_bytes(b, "true", 4) : buf_push_bytes(b, "false", 5);
        case LUA_TNUMBER: {
            char tmp[64];
            if (lua_isinteger(L, abs_idx)) {
                int n = snprintf(tmp, sizeof(tmp), "%lld", (long long)lua_tointeger(L, abs_idx));
                if (n <= 0 || (size_t)n >= sizeof(tmp)) { ctx->err = "number format error"; return 0; }
                return buf_push_bytes(b, tmp, (size_t)n);
            } else {
                double d = (double)lua_tonumber(L, abs_idx);
                if (!isfinite(d)) { ctx->err = "cannot json_encode non-finite number"; return 0; }
                int n = snprintf(tmp, sizeof(tmp), "%.17g", d);
                if (n <= 0 || (size_t)n >= sizeof(tmp)) { ctx->err = "number format error"; return 0; }
                return buf_push_bytes(b, tmp, (size_t)n);
            }
        }
        case LUA_TSTRING: {
            size_t len = 0;
            const char *s = lua_tolstring(L, abs_idx, &len);
            return json_push_escaped(b, s, len, ctx);
        }
        case LUA_TTABLE: {
            ctx->table_visits++;
            if (!json_enc_check_budget(ctx, 16, (ctx->table_visits & 7ULL) == 0)) return 0;
            if (!lua_checkstack(L, 6)) {
                ctx->err = "lua stack overflow during json_encode";
                return 0;
            }
            lua_Integer arr_len = 0;
            int is_arr = json_is_array(L, abs_idx, &arr_len, ctx);
            if (is_arr < 0) return 0;
            if (is_arr) {
                if (!buf_push_char(b, '[')) return 0;
                for (lua_Integer i = 1; i <= arr_len; ++i) {
                    if (i > 1 && !buf_push_char(b, ',')) return 0;
                    lua_rawgeti(L, abs_idx, i);
                    int ok = json_encode_value(L, -1, ctx, depth + 1);
                    lua_pop(L, 1);
                    if (!ok) return 0;
                }
                return buf_push_char(b, ']');
            } else {
                if (!buf_push_char(b, '{')) return 0;
                int first = 1;
                lua_pushnil(L);
                while (lua_next(L, abs_idx) != 0) {
                    if (!json_enc_tick(ctx)) { lua_pop(L, 2); return 0; }
                    /* key at -2, value at -1 */
                    int kt = lua_type(L, -2);
                    if (kt != LUA_TSTRING && kt != LUA_TNUMBER) {
                        lua_pop(L, 2);
                        ctx->err = "json object keys must be strings or numbers";
                        return 0;
                    }
                    if (!first && !buf_push_char(b, ',')) { lua_pop(L, 2); return 0; }
                    first = 0;
                    if (kt == LUA_TSTRING) {
                        size_t klen = 0;
                        const char *ks = lua_tolstring(L, -2, &klen);
                        if (!json_push_escaped(b, ks, klen, ctx)) { lua_pop(L, 2); return 0; }
                    } else {
                        char kbuf[64];
                        int kn = lua_isinteger(L, -2)
                            ? snprintf(kbuf, sizeof(kbuf), "%lld", (long long)lua_tointeger(L, -2))
                            : snprintf(kbuf, sizeof(kbuf), "%.17g", (double)lua_tonumber(L, -2));
                        if (kn <= 0 || (size_t)kn >= sizeof(kbuf) || !json_push_escaped(b, kbuf, (size_t)kn, ctx)) {
                            lua_pop(L, 2);
                            return 0;
                        }
                    }
                    if (!buf_push_char(b, ':')) { lua_pop(L, 2); return 0; }
                    if (!json_encode_value(L, -1, ctx, depth + 1)) {
                        lua_pop(L, 2);
                        return 0;
                    }
                    lua_pop(L, 1); /* pop value */
                }
                return buf_push_char(b, '}');
            }
        }
        default:
            ctx->err = "unsupported lua value type for json_encode";
            return 0;
    }
}

typedef struct {
    const char *s;
    size_t len;
    size_t pos;
    const char *err;
    blua_vm *vm;
    lua_State *L;
    uint64_t ops;
    size_t last_charged_pos;
} json_parser;

static int jp_check_budget(json_parser *p, uint64_t cost, int force_clock) {
    if (!p->vm) return 1;
    blua_vm *vm = p->vm;
    vm->instructions_used += cost;
    if (vm->max_instructions > 0 && vm->instructions_used >= vm->max_instructions) {
        vm->limit_hit = 1;
        if (p->L) lua_sethook(p->L, blua_step_hook, LUA_MASKCOUNT, 1);
        if (vm->L && vm->L != p->L) lua_sethook(vm->L, blua_step_hook, LUA_MASKCOUNT, 1);
        p->err = "lua instruction limit exceeded";
        return 0;
    }
    if (force_clock && vm->deadline_ns > 0 && monotonic_ns() >= vm->deadline_ns) {
        vm->timeout_hit = 1;
        if (p->L) lua_sethook(p->L, blua_step_hook, LUA_MASKCOUNT, 1);
        if (vm->L && vm->L != p->L) lua_sethook(vm->L, blua_step_hook, LUA_MASKCOUNT, 1);
        p->err = "lua execution timeout exceeded";
        return 0;
    }
    return 1;
}

static int jp_tick(json_parser *p) {
    if (!p->vm) return 1;
    p->ops++;
    size_t byte_delta = p->pos - p->last_charged_pos;
    if (byte_delta >= 256) {
        p->last_charged_pos = p->pos;
        return jp_check_budget(p, (uint64_t)byte_delta, 1);
    }
    if ((p->ops & 63ULL) == 0) {
        return jp_check_budget(p, 64, 1);
    }
    return 1;
}

static int jp_skip_ws(json_parser *p) {
    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            p->pos++;
            if (p->vm && (p->pos - p->last_charged_pos) >= 256) {
                size_t delta = p->pos - p->last_charged_pos;
                p->last_charged_pos = p->pos;
                if (!jp_check_budget(p, (uint64_t)delta, 1)) return 0;
            }
        } else {
            break;
        }
    }
    return 1;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int jp_parse_hex4(json_parser *p, uint32_t *out) {
    if (p->pos + 4 > p->len) { p->err = "truncated unicode escape"; return 0; }
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
        int h = hex_val(p->s[p->pos + (size_t)i]);
        if (h < 0) { p->err = "invalid unicode escape"; return 0; }
        v = (v << 4) | (uint32_t)h;
    }
    p->pos += 4;
    *out = v;
    return 1;
}

static void push_utf8_cp(luaL_Buffer *lb, uint32_t cp) {
    if (cp <= 0x7F) {
        luaL_addchar(lb, (char)cp);
    } else if (cp <= 0x7FF) {
        luaL_addchar(lb, (char)(0xC0 | (cp >> 6)));
        luaL_addchar(lb, (char)(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        luaL_addchar(lb, (char)(0xE0 | (cp >> 12)));
        luaL_addchar(lb, (char)(0x80 | ((cp >> 6) & 0x3F)));
        luaL_addchar(lb, (char)(0x80 | (cp & 0x3F)));
    } else if (cp <= 0x10FFFF) {
        luaL_addchar(lb, (char)(0xF0 | (cp >> 18)));
        luaL_addchar(lb, (char)(0x80 | ((cp >> 12) & 0x3F)));
        luaL_addchar(lb, (char)(0x80 | ((cp >> 6) & 0x3F)));
        luaL_addchar(lb, (char)(0x80 | (cp & 0x3F)));
    }
}

static int jp_parse_string(lua_State *L, json_parser *p) {
    if (p->pos >= p->len || p->s[p->pos] != '"') { p->err = "expected '\"'"; return 0; }
    p->pos++;
    int saved_top = lua_gettop(L);
    luaL_Buffer lb;
    luaL_buffinit(L, &lb);
    while (p->pos < p->len) {
        if (p->vm && (p->pos - p->last_charged_pos) >= 256) {
            size_t delta = p->pos - p->last_charged_pos;
            p->last_charged_pos = p->pos;
            if (!jp_check_budget(p, (uint64_t)delta, 1)) {
                lua_settop(L, saved_top);
                return 0;
            }
        }
        unsigned char c = (unsigned char)p->s[p->pos++];
        if (c == '"') {
            luaL_pushresult(&lb);
            return 1;
        }
        if (c < 0x20) {
            lua_settop(L, saved_top);
            p->err = "unescaped control character in string";
            return 0;
        }
        if (c != '\\') {
            luaL_addchar(&lb, (char)c);
            continue;
        }
        if (p->pos >= p->len) { lua_settop(L, saved_top); p->err = "unterminated escape"; return 0; }
        char e = p->s[p->pos++];
        switch (e) {
            case '"':  luaL_addchar(&lb, '"'); break;
            case '\\': luaL_addchar(&lb, '\\'); break;
            case '/':  luaL_addchar(&lb, '/'); break;
            case 'b':  luaL_addchar(&lb, '\b'); break;
            case 'f':  luaL_addchar(&lb, '\f'); break;
            case 'n':  luaL_addchar(&lb, '\n'); break;
            case 'r':  luaL_addchar(&lb, '\r'); break;
            case 't':  luaL_addchar(&lb, '\t'); break;
            case 'u': {
                uint32_t u1 = 0;
                if (!jp_parse_hex4(p, &u1)) { lua_settop(L, saved_top); return 0; }
                if (u1 >= 0xD800 && u1 <= 0xDBFF) {
                    if (p->pos + 2 <= p->len && p->s[p->pos] == '\\' && p->s[p->pos + 1] == 'u') {
                        p->pos += 2;
                        uint32_t u2 = 0;
                        if (!jp_parse_hex4(p, &u2)) { lua_settop(L, saved_top); return 0; }
                        if (u2 >= 0xDC00 && u2 <= 0xDFFF) {
                            uint32_t cp = 0x10000 + (((u1 - 0xD800) << 10) | (u2 - 0xDC00));
                            push_utf8_cp(&lb, cp);
                        } else {
                            lua_settop(L, saved_top);
                            p->err = "invalid low surrogate";
                            return 0;
                        }
                    } else {
                        lua_settop(L, saved_top);
                        p->err = "unpaired high surrogate";
                        return 0;
                    }
                } else if (u1 >= 0xDC00 && u1 <= 0xDFFF) {
                    lua_settop(L, saved_top);
                    p->err = "unpaired low surrogate";
                    return 0;
                } else {
                    push_utf8_cp(&lb, u1);
                }
                break;
            }
            default:
                lua_settop(L, saved_top);
                p->err = "invalid escape sequence";
                return 0;
        }
    }
    lua_settop(L, saved_top);
    p->err = "unterminated string";
    return 0;
}

static int jp_parse_value(lua_State *L, json_parser *p, int depth);

static int jp_parse_array(lua_State *L, json_parser *p, int depth) {
    p->pos++; /* '[' */
    lua_newtable(L);
    if (!jp_skip_ws(p)) { lua_pop(L, 1); return 0; }
    if (p->pos < p->len && p->s[p->pos] == ']') {
        p->pos++;
        return 1;
    }
    lua_Integer idx = 1;
    for (;;) {
        if (!jp_parse_value(L, p, depth + 1)) { lua_pop(L, 1); return 0; }
        lua_rawseti(L, -2, idx++);
        if (!jp_skip_ws(p)) { lua_pop(L, 1); return 0; }
        if (p->pos >= p->len) { lua_pop(L, 1); p->err = "unterminated array"; return 0; }
        if (p->s[p->pos] == ']') { p->pos++; return 1; }
        if (p->s[p->pos] != ',') { lua_pop(L, 1); p->err = "expected ',' or ']'"; return 0; }
        p->pos++;
    }
}

static int jp_parse_object(lua_State *L, json_parser *p, int depth) {
    p->pos++; /* '{' */
    lua_newtable(L);
    if (!jp_skip_ws(p)) { lua_pop(L, 1); return 0; }
    if (p->pos < p->len && p->s[p->pos] == '}') {
        p->pos++;
        return 1;
    }
    for (;;) {
        if (!jp_skip_ws(p)) { lua_pop(L, 1); return 0; }
        if (!jp_parse_string(L, p)) { lua_pop(L, 1); return 0; }
        if (!jp_skip_ws(p)) { lua_pop(L, 2); return 0; }
        if (p->pos >= p->len || p->s[p->pos] != ':') {
            lua_pop(L, 2);
            p->err = "expected ':'";
            return 0;
        }
        p->pos++;
        if (!jp_parse_value(L, p, depth + 1)) { lua_pop(L, 2); return 0; }
        lua_rawset(L, -3);
        if (!jp_skip_ws(p)) { lua_pop(L, 1); return 0; }
        if (p->pos >= p->len) { lua_pop(L, 1); p->err = "unterminated object"; return 0; }
        if (p->s[p->pos] == '}') { p->pos++; return 1; }
        if (p->s[p->pos] != ',') { lua_pop(L, 1); p->err = "expected ',' or '}'"; return 0; }
        p->pos++;
    }
}

static int jp_parse_number(lua_State *L, json_parser *p) {
    size_t start = p->pos;
    int is_float = 0;
    if (p->pos < p->len && p->s[p->pos] == '-') p->pos++;
    if (p->pos >= p->len || !isdigit((unsigned char)p->s[p->pos])) {
        p->err = "invalid number";
        return 0;
    }
    if (p->s[p->pos] == '0') {
        p->pos++;
    } else {
        while (p->pos < p->len && isdigit((unsigned char)p->s[p->pos])) {
            p->pos++;
            if (p->pos - start >= 128) { p->err = "number too long"; return 0; }
        }
    }
    if (p->pos < p->len && p->s[p->pos] == '.') {
        is_float = 1;
        p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->s[p->pos])) {
            p->err = "invalid fractional number";
            return 0;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->s[p->pos])) {
            p->pos++;
            if (p->pos - start >= 128) { p->err = "number too long"; return 0; }
        }
    }
    if (p->pos < p->len && (p->s[p->pos] == 'e' || p->s[p->pos] == 'E')) {
        is_float = 1;
        p->pos++;
        if (p->pos < p->len && (p->s[p->pos] == '+' || p->s[p->pos] == '-')) p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->s[p->pos])) {
            p->err = "invalid exponent";
            return 0;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->s[p->pos])) {
            p->pos++;
            if (p->pos - start >= 128) { p->err = "number too long"; return 0; }
        }
    }
    size_t nlen = p->pos - start;
    if (nlen >= 128) { p->err = "number too long"; return 0; }
    char tmp[128];
    memcpy(tmp, p->s + start, nlen);
    tmp[nlen] = '\0';
    if (!is_float) {
        errno = 0;
        char *end = NULL;
        long long iv = strtoll(tmp, &end, 10);
        if (errno == 0 && end == tmp + nlen) {
            lua_pushinteger(L, (lua_Integer)iv);
            return 1;
        }
    }
    errno = 0;
    char *end = NULL;
    double dv = strtod(tmp, &end);
    if (errno == ERANGE || end != tmp + nlen || !isfinite(dv)) {
        p->err = "number out of range";
        return 0;
    }
    lua_pushnumber(L, (lua_Number)dv);
    return 1;
}

static int jp_parse_value(lua_State *L, json_parser *p, int depth) {
    if (!jp_tick(p)) return 0;
    if (depth > BLUA_JSON_MAX_DEPTH) { p->err = "json nesting depth exceeded"; return 0; }
    if (!lua_checkstack(L, 6)) { p->err = "lua stack overflow"; return 0; }
    if (!jp_skip_ws(p)) return 0;
    if (p->pos >= p->len) { p->err = "unexpected end of json"; return 0; }
    char c = p->s[p->pos];
    if (c == '"') return jp_parse_string(L, p);
    if (c == '[') return jp_parse_array(L, p, depth);
    if (c == '{') return jp_parse_object(L, p, depth);
    if (c == '-' || isdigit((unsigned char)c)) return jp_parse_number(L, p);
    if (p->pos + 4 <= p->len && memcmp(p->s + p->pos, "true", 4) == 0) {
        p->pos += 4;
        lua_pushboolean(L, 1);
        return 1;
    }
    if (p->pos + 5 <= p->len && memcmp(p->s + p->pos, "false", 5) == 0) {
        p->pos += 5;
        lua_pushboolean(L, 0);
        return 1;
    }
    if (p->pos + 4 <= p->len && memcmp(p->s + p->pos, "null", 4) == 0) {
        p->pos += 4;
        lua_pushnil(L);
        return 1;
    }
    p->err = "unexpected token in json";
    return 0;
}

static int json_decode_into_lua(lua_State *L, const char *s, size_t len, blua_vm *vm, const char **err) {
    json_parser p = { s, len, 0, NULL, vm, L, 0, 0 };
    if (!jp_parse_value(L, &p, 0)) {
        *err = p.err ? p.err : "invalid json";
        return 0;
    }
    if (!jp_skip_ws(&p)) {
        lua_pop(L, 1);
        *err = p.err ? p.err : "lua execution timeout exceeded";
        return 0;
    }
    if (p.pos != p.len) {
        lua_pop(L, 1);
        *err = "trailing characters after json value";
        return 0;
    }
    return 1;
}

/* ---------------- kumo.* C functions ---------------- */

static uint64_t hook_bit_for_event(const char *ev) {
    if (strcmp(ev, "smtp_server_rcpt_to") == 0 ||
        strcmp(ev, "smtp_server_get_dynamic_parameters") == 0) {
        return BLUA_HOOK_RCPT;
    }
    if (strcmp(ev, "smtp_server_message_received") == 0 ||
        strcmp(ev, "http_message_generated") == 0 ||
        strcmp(ev, "on_message") == 0) {
        return BLUA_HOOK_MESSAGE;
    }
    if (strcmp(ev, "get_queue_config") == 0) return BLUA_HOOK_QUEUE;
    if (strcmp(ev, "get_egress_source") == 0) return BLUA_HOOK_SOURCE;
    if (strcmp(ev, "get_egress_path_config") == 0) return BLUA_HOOK_SITE;
    if (strcmp(ev, "dkim_sign") == 0) return BLUA_HOOK_DKIM;
    if (strcmp(ev, "should_enqueue_log_record") == 0) return BLUA_HOOK_LOG;
    if (strcmp(ev, "on_reload") == 0) return BLUA_HOOK_RELOAD;
    return 0;
}

static int kumo_on(lua_State *L) {
    const char *event_name = luaL_checkstring(L, 1);
    luaL_checktype(L, 2, LUA_TFUNCTION);
    blua_vm *vm = get_vm(L);
    if (!vm) return luaL_error(L, "internal vm error");

    lua_rawgetp(L, LUA_REGISTRYINDEX, &g_key_handlers); /* [handlers] */
    lua_getfield(L, -1, event_name);                    /* [handlers, list|nil] */
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        lua_newtable(L);                                /* [handlers, list] */
        lua_pushvalue(L, -1);                           /* [handlers, list, list] */
        lua_setfield(L, -3, event_name);                /* handlers[event_name] = list */
    }
    lua_Integer n = (lua_Integer)lua_rawlen(L, -1);
    lua_pushvalue(L, 2);
    lua_rawseti(L, -2, n + 1);
    lua_pop(L, 2);

    vm->hooks_mask |= hook_bit_for_event(event_name);
    return 0;
}

static int kumo_reject(lua_State *L) {
    lua_Integer code = luaL_checkinteger(L, 1);
    size_t mlen = 0;
    const char *msg = luaL_optlstring(L, 2, "Rejected by policy", &mlen);

    /* Public error table for scripts catching via pcall (zero internal keys exposed to pairs()). */
    lua_newtable(L);                                    /* [err_tbl] */
    lua_pushinteger(L, code);
    lua_setfield(L, -2, "code");
    lua_pushlstring(L, msg, mlen);
    lua_setfield(L, -2, "message");

    /* Store immutable reject payload in private weak-keyed registry map: reject_map[err_tbl] = { code, msg }. */
    lua_rawgetp(L, LUA_REGISTRYINDEX, &g_key_reject_map); /* [err_tbl, reject_map] */
    lua_pushvalue(L, -2);                                 /* [err_tbl, reject_map, err_tbl] */
    lua_createtable(L, 2, 0);                             /* [err_tbl, reject_map, err_tbl, rec] */
    lua_pushinteger(L, code);
    lua_rawseti(L, -2, 1);
    lua_pushlstring(L, msg, mlen);
    lua_rawseti(L, -2, 2);
    lua_rawset(L, -3);                                    /* reject_map[err_tbl] = rec */
    lua_pop(L, 1);                                        /* [err_tbl] */

    return lua_error(L);
}

static void append_lua_log(lua_State *L, const char *level, int first_arg) {
    blua_vm *vm = get_vm(L);
    if (!vm || vm->log_buf.overflow) return;
    int top = lua_gettop(L);
    buf_push_char(&vm->log_buf, '[');
    buf_push_cstr(&vm->log_buf, level);
    buf_push_bytes(&vm->log_buf, "] ", 2);
    for (int i = first_arg; i <= top; ++i) {
        if (vm->log_buf.overflow) break;
        if (i > first_arg) buf_push_char(&vm->log_buf, ' ');
        size_t slen = 0;
        const char *s = luaL_tolstring(L, i, &slen);
        if (s && slen > 0) {
            if (slen > 1024) slen = 1024;
            buf_push_bytes(&vm->log_buf, s, slen);
        }
        lua_pop(L, 1);
    }
    buf_push_char(&vm->log_buf, '\n');
}

static int kumo_log_info(lua_State *L)  { append_lua_log(L, "INFO", 1);  return 0; }
static int kumo_log_warn(lua_State *L)  { append_lua_log(L, "WARN", 1);  return 0; }
static int kumo_log_error(lua_State *L) { append_lua_log(L, "ERROR", 1); return 0; }

static int kumo_json_encode(lua_State *L) {
    luaL_checkany(L, 1);
    blua_vm *vm = get_vm(L);
    if (!vm) return luaL_error(L, "internal vm error");
    charge_and_check_budget(L, 64);
    /* Use VM-owned json_buf so a Lua OOM longjmp inside lua_pushlstring never leaks host heap. */
    buf_reset(&vm->json_buf);
    json_enc_ctx jctx = { vm, L, &vm->json_buf, NULL, 0, 0 };
    int ok = json_encode_value(L, 1, &jctx, 0);
    if (!ok) {
        int ovf = vm->json_buf.overflow;
        buf_reset(&vm->json_buf);
        return luaL_error(L, "json_encode: %s", jctx.err ? jctx.err : (ovf ? "output size limit exceeded" : "failed"));
    }
    lua_pushlstring(L, vm->json_buf.data ? vm->json_buf.data : "", vm->json_buf.len);
    buf_reset(&vm->json_buf);
    return 1;
}

static int kumo_json_decode(lua_State *L) {
    size_t len = 0;
    const char *s = luaL_checklstring(L, 1, &len);
    blua_vm *vm = get_vm(L);
    charge_and_check_budget(L, 64);
    const char *err = NULL;
    if (!json_decode_into_lua(L, s, len, vm, &err)) {
        return luaL_error(L, "json_decode: %s", err ? err : "invalid json");
    }
    return 1;
}

static int kumo_time_now(lua_State *L) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        lua_pushnumber(L, 0.0);
        return 1;
    }
    double sec = (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
    lua_pushnumber(L, (lua_Number)sec);
    return 1;
}

static int kumo_time_now_ms(lua_State *L) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        lua_pushinteger(L, 0);
        return 1;
    }
    int64_t ms = (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
    lua_pushinteger(L, (lua_Integer)ms);
    return 1;
}

static int kumo_time_utc_now(lua_State *L) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        lua_pushstring(L, "1970-01-01T00:00:00Z");
        return 1;
    }
    struct tm tm_utc;
    if (!gmtime_r(&ts.tv_sec, &tm_utc)) {
        lua_pushstring(L, "1970-01-01T00:00:00Z");
        return 1;
    }
    char out[32];
    int n = snprintf(out, sizeof(out), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                     tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                     tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
    lua_pushlstring(L, out, n > 0 ? (size_t)n : 0);
    return 1;
}

static int kumo_identity_table(lua_State *L) {
    luaL_checktype(L, 1, LUA_TTABLE);
    lua_pushvalue(L, 1);
    return 1;
}

static int blua_safe_require(lua_State *L) {
    const char *mod = luaL_checkstring(L, 1);
    if (strcmp(mod, "kumo") == 0) {
        lua_rawgetp(L, LUA_REGISTRYINDEX, &g_key_kumo);
        return 1;
    }
    blua_vm *vm = get_vm(L);
    if (vm && vm->allow_unsafe) {
        lua_rawgetp(L, LUA_REGISTRYINDEX, &g_key_orig_require);
        if (lua_isfunction(L, -1)) {
            lua_pushvalue(L, 1);
            lua_call(L, 1, 1);
            return 1;
        }
        lua_pop(L, 1);
    }
    return luaL_error(L, "module '%s' is not available in sandboxed Lua policy mode", mod);
}

/* ---------------- Internal Lua hook dispatcher ----------------
 * Runs in registry with local upvalues captured before user script loads.
 * Takes (handlers_table, hook_kind, payload_table, raw_body_str) -> (handled_bool, result_table)
 */
static const char BLUA_DISPATCH_LUA[] =
"local pairs, ipairs, pcall, tostring, tonumber, type, next, setmetatable = pairs, ipairs, pcall, tostring, tonumber, type, next, setmetatable\n"
"local string_lower, string_sub, string_find = string.lower, string.sub, string.find\n"
"local table_insert = table.insert\n"
"local kumo_json_decode = kumo.json_decode\n"
"local addr_mt = { __metatable = false, __tostring = function(self) return self.email end }\n"
"local function make_addr(email)\n"
"  email = tostring(email or '')\n"
"  local at = string_find(email, '@', 1, true)\n"
"  local user, dom = '', ''\n"
"  if at then\n"
"    user = string_sub(email, 1, at - 1)\n"
"    dom = string_lower(string_sub(email, at + 1))\n"
"  else\n"
"    user = email\n"
"  end\n"
"  return setmetatable({ email = email, user = user, domain = dom }, addr_mt)\n"
"end\n"
"\n"
"local function make_conn_meta(ctx)\n"
"  local meta_edits = {}\n"
"  local store = {\n"
"    sender = ctx.sender or '',\n"
"    recipient = ctx.recipient or '',\n"
"    helo = ctx.helo or '',\n"
"    ehlo = ctx.helo or '',\n"
"    client_ip = ctx.client_ip or '',\n"
"    received_from = ctx.client_ip or '',\n"
"    client_port = ctx.client_port or 0,\n"
"    proxy_ip = ctx.proxy_ip or '',\n"
"    protocol = ctx.protocol or '',\n"
"    authenticated = ctx.authenticated and true or false,\n"
"    auth_user = ctx.auth_user or '',\n"
"    authz_id = ctx.auth_user or '',\n"
"    tls = ctx.tls and true or false,\n"
"    recipient_count = ctx.recipient_count or 0,\n"
"  }\n"
"  local obj = {}\n"
"  for k, v in pairs(store) do obj[k] = v end\n"
"  function obj:get_meta(key)\n"
"    key = tostring(key)\n"
"    if meta_edits[key] ~= nil then return meta_edits[key] end\n"
"    return store[key]\n"
"  end\n"
"  function obj:set_meta(key, val)\n"
"    key = tostring(key)\n"
"    if val == nil then\n"
"      meta_edits[key] = nil\n"
"    else\n"
"      meta_edits[key] = tostring(val)\n"
"    end\n"
"  end\n"
"  return obj, meta_edits\n"
"end\n"
"\n"
"local function make_msg(ctx, raw_body)\n"
"  local header_ops = {}\n"
"  local meta_out = {}\n"
"  local meta_view = {}\n"
"  if type(ctx.meta) == 'table' then\n"
"    for k, v in pairs(ctx.meta) do meta_view[tostring(k)] = tostring(v) end\n"
"  end\n"
"  local overrides = {}\n"
"  if ctx.carried_pool and ctx.carried_pool ~= '' then\n"
"    overrides.pool = tostring(ctx.carried_pool)\n"
"    meta_view['pool'] = overrides.pool\n"
"    meta_view['egress_pool'] = overrides.pool\n"
"  end\n"
"  if ctx.carried_route and ctx.carried_route ~= '' then\n"
"    overrides.routing_domain = tostring(ctx.carried_route)\n"
"    meta_view['routing_domain'] = overrides.routing_domain\n"
"  end\n"
"  local headers = type(ctx.headers) == 'table' and ctx.headers or {}\n"
"  local sender_addr = make_addr(ctx.sender or '')\n"
"  local rcpt_list = {}\n"
"  if type(ctx.recipients) == 'table' then\n"
"    for _, r in ipairs(ctx.recipients) do table_insert(rcpt_list, make_addr(r)) end\n"
"  elseif ctx.recipient and ctx.recipient ~= '' then\n"
"    table_insert(rcpt_list, make_addr(ctx.recipient))\n"
"  end\n"
"  local msg = {}\n"
"  function msg:sender() return sender_addr end\n"
"  function msg:sender_email() return sender_addr.email end\n"
"  function msg:recipient() return rcpt_list[1] end\n"
"  function msg:recipient_list() return rcpt_list end\n"
"  function msg:size() return ctx.size or 0 end\n"
"  function msg:get_data() return raw_body or '' end\n"
"  function msg:channel() return ctx.channel or 'smtp' end\n"
"  function msg:id() return tostring(ctx.id or '') end\n"
"  function msg:auth_results() return ctx.auth end\n"
"  function msg:log_record() return ctx.log_record end\n"
"  function msg:headers() return headers end\n"
"  function msg:get_first_named_header_value(name)\n"
"    local target = string_lower(tostring(name))\n"
"    for _, h in ipairs(headers) do\n"
"      if string_lower(h.name or '') == target then return h.value end\n"
"    end\n"
"    return nil\n"
"  end\n"
"  msg.get_header = msg.get_first_named_header_value\n"
"  function msg:get_all_named_header_values(name)\n"
"    local target = string_lower(tostring(name))\n"
"    local out = {}\n"
"    for _, h in ipairs(headers) do\n"
"      if string_lower(h.name or '') == target then table_insert(out, h.value) end\n"
"    end\n"
"    return out\n"
"  end\n"
"  msg.get_headers = msg.get_all_named_header_values\n"
"  function msg:from_header() return msg:get_first_named_header_value('From') end\n"
"  function msg:prepend_header(name, value)\n"
"    name, value = tostring(name), tostring(value)\n"
"    table_insert(header_ops, { op = 'add', name = name, value = value })\n"
"    table_insert(headers, 1, { name = name, value = value })\n"
"  end\n"
"  msg.append_header = msg.prepend_header\n"
"  function msg:set_header(name, value)\n"
"    name, value = tostring(name), tostring(value)\n"
"    table_insert(header_ops, { op = 'replace', name = name, value = value })\n"
"    local target = string_lower(name)\n"
"    local kept = { { name = name, value = value } }\n"
"    for _, h in ipairs(headers) do\n"
"      if string_lower(h.name or '') ~= target then table_insert(kept, h) end\n"
"    end\n"
"    headers = kept\n"
"  end\n"
"  msg.replace_header = msg.set_header\n"
"  function msg:remove_all_named_headers(name)\n"
"    name = tostring(name)\n"
"    table_insert(header_ops, { op = 'remove', name = name })\n"
"    local target = string_lower(name)\n"
"    local kept = {}\n"
"    for _, h in ipairs(headers) do\n"
"      if string_lower(h.name or '') ~= target then table_insert(kept, h) end\n"
"    end\n"
"    headers = kept\n"
"  end\n"
"  msg.remove_header = msg.remove_all_named_headers\n"
"  function msg:get_meta(key)\n"
"    key = tostring(key)\n"
"    if meta_view[key] ~= nil then return meta_view[key] end\n"
"    if key == 'tenant' then return overrides.tenant or ctx.tenant end\n"
"    if key == 'campaign' then return overrides.campaign or ctx.campaign end\n"
"    if key == 'routing_domain' then return overrides.routing_domain end\n"
"    if key == 'egress_pool' or key == 'pool' then return overrides.pool end\n"
"    if key == 'received_from' or key == 'client_ip' then return ctx.client_ip end\n"
"    if key == 'authz_id' or key == 'auth_user' then return ctx.auth_user end\n"
"    if key == 'helo' or key == 'ehlo' then return ctx.helo end\n"
"    if key == 'protocol' then return ctx.protocol end\n"
"    if key == 'channel' then return ctx.channel end\n"
"    if key == 'source' then return ctx.source end\n"
"    if key == 'site' then return ctx.site end\n"
"    if key == 'domain' then return ctx.domain end\n"
"    if key == 'provider' then return ctx.provider end\n"
"    return nil\n"
"  end\n"
"  function msg:set_meta(key, value)\n"
"    key = tostring(key)\n"
"    if value == nil then return end\n"
"    local sval = tostring(value)\n"
"    meta_view[key] = sval\n"
"    if key == 'routing_domain' then\n"
"      overrides.routing_domain = sval\n"
"    elseif key == 'tenant' then\n"
"      overrides.tenant = sval\n"
"    elseif key == 'campaign' then\n"
"      overrides.campaign = sval\n"
"    elseif key == 'egress_pool' or key == 'pool' then\n"
"      overrides.pool = sval\n"
"      meta_view['pool'] = sval\n"
"      meta_view['egress_pool'] = sval\n"
"    else\n"
"      meta_out[key] = sval\n"
"    end\n"
"  end\n"
"  function msg:set_routing_domain(d) msg:set_meta('routing_domain', d) end\n"
"  function msg:set_pool(p) msg:set_meta('pool', p) end\n"
"  function msg:set_tenant(t) msg:set_meta('tenant', t) end\n"
"  function msg:set_campaign(c) msg:set_meta('campaign', c) end\n"
"  function msg:set_scheduling_header(name, value)\n"
"    name = tostring(name or 'X-Scheduling')\n"
"    local raw = value\n"
"    if raw ~= nil then\n"
"      raw = tostring(raw)\n"
"      msg:set_header(name, raw)\n"
"    else\n"
"      raw = msg:get_first_named_header_value(name)\n"
"    end\n"
"    if raw and raw ~= '' then\n"
"      meta_out['scheduling_header'] = raw\n"
"      meta_view['scheduling_header'] = raw\n"
"      if string_sub(raw, 1, 1) == '{' then\n"
"        local ok, decoded = pcall(kumo_json_decode, raw)\n"
"        if ok and type(decoded) == 'table' then\n"
"          if decoded.routing_domain then\n"
"            overrides.routing_domain = tostring(decoded.routing_domain)\n"
"            meta_view['routing_domain'] = overrides.routing_domain\n"
"          end\n"
"          if decoded.tenant then\n"
"            overrides.tenant = tostring(decoded.tenant)\n"
"            meta_view['tenant'] = overrides.tenant\n"
"          end\n"
"          if decoded.campaign then\n"
"            overrides.campaign = tostring(decoded.campaign)\n"
"            meta_view['campaign'] = overrides.campaign\n"
"          end\n"
"          if decoded.pool then\n"
"            overrides.pool = tostring(decoded.pool)\n"
"            meta_view['pool'] = overrides.pool; meta_view['egress_pool'] = overrides.pool\n"
"          end\n"
"          if decoded.egress_pool then\n"
"            overrides.pool = tostring(decoded.egress_pool)\n"
"            meta_view['pool'] = overrides.pool; meta_view['egress_pool'] = overrides.pool\n"
"          end\n"
"        end\n"
"      end\n"
"    end\n"
"  end\n"
"  return msg, header_ops, meta_out, overrides\n"
"end\n"
"\n"
"local function apply_msg_return(res, header_ops, meta_out, overrides)\n"
"  if type(res) ~= 'table' then return end\n"
"  if res.routing_domain then overrides.routing_domain = tostring(res.routing_domain) end\n"
"  if res.tenant then overrides.tenant = tostring(res.tenant) end\n"
"  if res.campaign then overrides.campaign = tostring(res.campaign) end\n"
"  if res.pool then overrides.pool = tostring(res.pool) end\n"
"  if res.egress_pool then overrides.pool = tostring(res.egress_pool) end\n"
"  if type(res.meta) == 'table' then\n"
"    for k, v in pairs(res.meta) do meta_out[tostring(k)] = tostring(v) end\n"
"  end\n"
"  if type(res.headers) == 'table' then\n"
"    for _, h in ipairs(res.headers) do\n"
"      if type(h) == 'table' and h.name then\n"
"        table_insert(header_ops, { op = tostring(h.op or 'add'), name = tostring(h.name), value = tostring(h.value or '') })\n"
"      end\n"
"    end\n"
"  end\n"
"end\n"
"\n"
"return function(handlers, kind, ctx, raw_body)\n"
"  if kind == 1 then\n"
"    local h_dyn = handlers['smtp_server_get_dynamic_parameters']\n"
"    local h_rcpt = handlers['smtp_server_rcpt_to']\n"
"    if not h_dyn and not h_rcpt then return false, nil end\n"
"    local conn_meta, meta_edits = make_conn_meta(ctx)\n"
"    local out = { accept = true, meta = meta_edits }\n"
"    local function apply_rcpt_ret(r)\n"
"      if r == false then\n"
"        out.accept = false; out.code = 550; out.text = 'Rejected by policy'; return true\n"
"      elseif type(r) == 'table' then\n"
"        if r.reject then\n"
"          out.accept = false\n"
"          out.code = tonumber(r.code) or 550\n"
"          out.text = tostring(r.text or r.message or 'Rejected by policy')\n"
"          return true\n"
"        end\n"
"        if r.pool then out.pool = tostring(r.pool) end\n"
"        if r.egress_pool then out.pool = tostring(r.egress_pool) end\n"
"        if r.routing_domain then out.routing_domain = tostring(r.routing_domain) end\n"
"        if type(r.meta) == 'table' then\n"
"          for k, v in pairs(r.meta) do meta_edits[tostring(k)] = tostring(v) end\n"
"        end\n"
"      end\n"
"      return false\n"
"    end\n"
"    if h_dyn then\n"
"      for _, fn in ipairs(h_dyn) do\n"
"        if apply_rcpt_ret(fn(conn_meta)) then return true, out end\n"
"      end\n"
"    end\n"
"    if h_rcpt then\n"
"      for _, fn in ipairs(h_rcpt) do\n"
"        if apply_rcpt_ret(fn(ctx.recipient or '', conn_meta)) then return true, out end\n"
"      end\n"
"    end\n"
"    if meta_edits['pool'] and not out.pool then out.pool = meta_edits['pool']; meta_edits['pool'] = nil end\n"
"    if meta_edits['egress_pool'] and not out.pool then out.pool = meta_edits['egress_pool']; meta_edits['egress_pool'] = nil end\n"
"    if meta_edits['routing_domain'] and not out.routing_domain then out.routing_domain = meta_edits['routing_domain']; meta_edits['routing_domain'] = nil end\n"
"    return true, out\n"
"  elseif kind == 2 then\n"
"    local ev = (ctx.channel == 'http') and 'http_message_generated' or 'smtp_server_message_received'\n"
"    local h1 = handlers[ev]\n"
"    local h2 = handlers['on_message']\n"
"    if not h1 and not h2 then return false, nil end\n"
"    local msg, header_ops, meta_out, overrides = make_msg(ctx, raw_body)\n"
"    local conn_meta = make_conn_meta(ctx)\n"
"    if h1 then\n"
"      for _, fn in ipairs(h1) do\n"
"        local r = fn(msg, conn_meta)\n"
"        if r == false then return true, { accept = false, code = 554, text = 'Rejected by policy' } end\n"
"        apply_msg_return(r, header_ops, meta_out, overrides)\n"
"      end\n"
"    end\n"
"    if h2 then\n"
"      for _, fn in ipairs(h2) do\n"
"        local r = fn(msg, conn_meta)\n"
"        if r == false then return true, { accept = false, code = 554, text = 'Rejected by policy' } end\n"
"        apply_msg_return(r, header_ops, meta_out, overrides)\n"
"      end\n"
"    end\n"
"    return true, {\n"
"      accept = true,\n"
"      headers = header_ops,\n"
"      meta = meta_out,\n"
"      routing_domain = overrides.routing_domain,\n"
"      tenant = overrides.tenant,\n"
"      campaign = overrides.campaign,\n"
"      pool = overrides.pool,\n"
"    }\n"
"  elseif kind == 3 then\n"
"    local hs = handlers['get_queue_config']\n"
"    if not hs then return false, nil end\n"
"    local tenant = (ctx.tenant and ctx.tenant ~= '') and ctx.tenant or nil\n"
"    local campaign = (ctx.campaign and ctx.campaign ~= '') and ctx.campaign or nil\n"
"    local rdom = (ctx.routing_domain and ctx.routing_domain ~= '') and ctx.routing_domain or ctx.domain\n"
"    local out = nil\n"
"    for _, fn in ipairs(hs) do\n"
"      local r = fn(ctx.domain or '', tenant, campaign, rdom, ctx)\n"
"      if type(r) == 'table' then out = r end\n"
"    end\n"
"    return true, out or {}\n"
"  elseif kind == 4 then\n"
"    local hs = handlers['get_egress_source']\n"
"    if not hs then return false, nil end\n"
"    local chosen = nil\n"
"    for _, fn in ipairs(hs) do\n"
"      local r = fn(ctx.pool or '', ctx)\n"
"      if type(r) == 'string' then chosen = r\n"
"      elseif type(r) == 'table' then chosen = r.name or r.source end\n"
"    end\n"
"    return true, { source = chosen }\n"
"  elseif kind == 5 then\n"
"    local hs = handlers['get_egress_path_config']\n"
"    if not hs then return false, nil end\n"
"    local out = nil\n"
"    for _, fn in ipairs(hs) do\n"
"      local r = fn(ctx.domain or '', ctx.source or '', ctx.site or '', ctx)\n"
"      if type(r) == 'table' then out = r end\n"
"    end\n"
"    return true, out or {}\n"
"  elseif kind == 6 then\n"
"    local hs = handlers['dkim_sign']\n"
"    if not hs then return false, nil end\n"
"    local msg = make_msg(ctx, '')\n"
"    local chosen = nil\n"
"    local has_choice = false\n"
"    for _, fn in ipairs(hs) do\n"
"      local r = fn(msg, ctx.available or {}, ctx.defaults or {})\n"
"      if r == false then\n"
"        has_choice = true; chosen = {}\n"
"      elseif type(r) == 'table' then\n"
"        has_choice = true\n"
"        if r.domain or r.selector or r.key then chosen = { r }\n"
"        else chosen = r end\n"
"      end\n"
"    end\n"
"    if not has_choice then return true, { use_default = true } end\n"
"    return true, { use_default = false, setups = chosen }\n"
"  elseif kind == 7 then\n"
"    local hs = handlers['should_enqueue_log_record']\n"
"    if not hs then return false, nil end\n"
"    local msg, _, meta_out = make_msg(ctx, '')\n"
"    local keep = true\n"
"    for _, fn in ipairs(hs) do\n"
"      local r = fn(msg, 'journal')\n"
"      if r == false then keep = false; break end\n"
"    end\n"
"    return true, { keep = keep, meta = meta_out }\n"
"  elseif kind == 8 then\n"
"    local hs = handlers['on_reload']\n"
"    if not hs then return false, nil end\n"
"    for _, fn in ipairs(hs) do\n"
"      local r = fn(ctx)\n"
"      if r == false then return true, { accept = false, why = 'reload rejected by lua policy' } end\n"
"      if type(r) == 'table' and r.accept == false then\n"
"        return true, { accept = false, why = tostring(r.why or 'reload rejected by lua policy') }\n"
"      end\n"
"    end\n"
"    return true, { accept = true }\n"
"  end\n"
"  return false, nil\n"
"end\n";

/* ---------------- Standard library setup ---------------- */

static void open_sandboxed_libs(lua_State *L, uint32_t allow_unsafe) {
    /* Base library */
    luaL_requiref(L, LUA_GNAME, luaopen_base, 1);
    lua_pop(L, 1);

    /* Always redirect print & warn to bounded log buffer so stdout JSONL / stderr are never flooded. */
    lua_pushcfunction(L, kumo_log_info);
    lua_setglobal(L, "print");
    lua_pushcfunction(L, kumo_log_warn);
    lua_setglobal(L, "warn");

    /* Bound tonumber string scanning across huge whitespace-padded inputs. */
    if (lua_getglobal(L, "tonumber") == LUA_TFUNCTION) {
        lua_pushcclosure(L, blua_bounded_str_op, 1);
        lua_setglobal(L, "tonumber");
    } else {
        lua_pop(L, 1);
    }

    /* Replace pcall & xpcall with lua_pcallk wrappers so OOM/timeout/instruction aborts cannot be swallowed. */
    lua_pushcfunction(L, blua_safe_pcall);
    lua_setglobal(L, "pcall");

    lua_pushcfunction(L, blua_safe_xpcall);
    lua_setglobal(L, "xpcall");

    /* Always block Lua table __gc finalizers (Lua 5.4 disables debug hooks inside GCTM). */
    lua_getglobal(L, "setmetatable");
    lua_rawsetp(L, LUA_REGISTRYINDEX, &g_key_orig_setmetatable);
    lua_pushcfunction(L, blua_safe_setmetatable);
    lua_setglobal(L, "setmetatable");

    if (!allow_unsafe) {
        lua_pushnil(L); lua_setglobal(L, "dofile");
        lua_pushnil(L); lua_setglobal(L, "loadfile");
        lua_pushnil(L); lua_setglobal(L, "load");
        lua_pushcfunction(L, blua_safe_collectgarbage);
        lua_setglobal(L, "collectgarbage");
    }

    /* Always-safe libraries with bounded C-loop overrides */
    luaL_requiref(L, LUA_TABLIBNAME, luaopen_table, 1);
    lua_pushcfunction(L, blua_safe_tinsert); lua_setfield(L, -2, "insert");
    lua_pushcfunction(L, blua_safe_tremove); lua_setfield(L, -2, "remove");
    lua_pushcfunction(L, blua_safe_tmove);   lua_setfield(L, -2, "move");
    lua_pushcfunction(L, blua_safe_tconcat); lua_setfield(L, -2, "concat");
    lua_pushcfunction(L, blua_safe_tsort);   lua_setfield(L, -2, "sort");
    lua_pushcfunction(L, blua_safe_tunpack); lua_setfield(L, -2, "unpack");
    if (lua_getfield(L, -1, "pack") == LUA_TFUNCTION) {
        lua_pushcclosure(L, blua_bounded_str_op, 1);
        lua_setfield(L, -2, "pack");
    } else {
        lua_pop(L, 1);
    }
    lua_pop(L, 1);

    luaL_requiref(L, LUA_STRLIBNAME, luaopen_string, 1);
    lua_pushcfunction(L, blua_safe_str_rep);    lua_setfield(L, -2, "rep");
    lua_pushcfunction(L, blua_safe_str_find);   lua_setfield(L, -2, "find");
    lua_pushcfunction(L, blua_safe_str_match);  lua_setfield(L, -2, "match");
    lua_pushcfunction(L, blua_safe_str_gmatch); lua_setfield(L, -2, "gmatch");
    lua_pushcfunction(L, blua_safe_str_gsub);   lua_setfield(L, -2, "gsub");
    {
        static const char *const bounded_str_fns[] = {
            "lower", "upper", "reverse", "char", "unpack", "packsize", "dump"
        };
        for (size_t i = 0; i < sizeof(bounded_str_fns) / sizeof(bounded_str_fns[0]); ++i) {
            if (lua_getfield(L, -1, bounded_str_fns[i]) == LUA_TFUNCTION) {
                lua_pushcclosure(L, blua_bounded_str_op, 1);
                lua_setfield(L, -2, bounded_str_fns[i]);
            } else {
                lua_pop(L, 1);
            }
        }
        if (lua_getfield(L, -1, "format") == LUA_TFUNCTION) {
            lua_pushcclosure(L, blua_safe_str_format, 1);
            lua_setfield(L, -2, "format");
        } else {
            lua_pop(L, 1);
        }
        if (lua_getfield(L, -1, "pack") == LUA_TFUNCTION) {
            lua_pushcclosure(L, blua_safe_str_pack, 1);
            lua_setfield(L, -2, "pack");
        } else {
            lua_pop(L, 1);
        }
        if (lua_getfield(L, -1, "sub") == LUA_TFUNCTION) {
            lua_pushcclosure(L, blua_bounded_str_sub, 1);
            lua_setfield(L, -2, "sub");
        } else {
            lua_pop(L, 1);
        }
        if (lua_getfield(L, -1, "byte") == LUA_TFUNCTION) {
            lua_pushcclosure(L, blua_bounded_str_byte, 1);
            lua_setfield(L, -2, "byte");
        } else {
            lua_pop(L, 1);
        }
    }
    lua_pop(L, 1);

    luaL_requiref(L, LUA_UTF8LIBNAME, luaopen_utf8, 1);
    {
        static const char *const bounded_utf8_fns[] = { "len", "codepoint", "offset", "char" };
        for (size_t i = 0; i < sizeof(bounded_utf8_fns) / sizeof(bounded_utf8_fns[0]); ++i) {
            if (lua_getfield(L, -1, bounded_utf8_fns[i]) == LUA_TFUNCTION) {
                lua_pushcclosure(L, blua_bounded_str_op, 1);
                lua_setfield(L, -2, bounded_utf8_fns[i]);
            } else {
                lua_pop(L, 1);
            }
        }
        if (lua_getfield(L, -1, "codes") == LUA_TFUNCTION) {
            lua_pushcclosure(L, blua_safe_utf8_codes, 1);
            lua_setfield(L, -2, "codes");
        } else {
            lua_pop(L, 1);
        }
    }
    lua_pop(L, 1);

    luaL_requiref(L, LUA_MATHLIBNAME, luaopen_math, 1);
    {
        static const char *const bounded_math_fns[] = { "min", "max" };
        for (size_t i = 0; i < sizeof(bounded_math_fns) / sizeof(bounded_math_fns[0]); ++i) {
            if (lua_getfield(L, -1, bounded_math_fns[i]) == LUA_TFUNCTION) {
                lua_pushcclosure(L, blua_bounded_str_op, 1);
                lua_setfield(L, -2, bounded_math_fns[i]);
            } else {
                lua_pop(L, 1);
            }
        }
    }
    lua_pop(L, 1);
    luaL_requiref(L, LUA_COLIBNAME, luaopen_coroutine, 1);
    /* Wrap coroutine.create/resume/wrap/close so coroutines cannot bypass limits or swallow OOM/aborts. */
    lua_pushcfunction(L, blua_safe_cocreate);
    lua_setfield(L, -2, "create");
    lua_pushcfunction(L, blua_safe_coresume);
    lua_setfield(L, -2, "resume");
    lua_pushcfunction(L, blua_safe_cowrap);
    lua_setfield(L, -2, "wrap");
    lua_pushcfunction(L, blua_safe_coclose);
    lua_setfield(L, -2, "close");
    lua_pop(L, 1);

    if (allow_unsafe) {
        luaL_requiref(L, LUA_OSLIBNAME, luaopen_os, 1);
        if (lua_getfield(L, -1, "date") == LUA_TFUNCTION) {
            lua_pushcclosure(L, blua_safe_os_date, 1);
            lua_setfield(L, -2, "date");
        } else {
            lua_pop(L, 1);
        }
        lua_pop(L, 1);
        luaL_requiref(L, LUA_IOLIBNAME, luaopen_io, 1); lua_pop(L, 1);
        luaL_requiref(L, LUA_DBLIBNAME, luaopen_debug, 1); lua_pop(L, 1);
        luaL_requiref(L, LUA_LOADLIBNAME, luaopen_package, 1); lua_pop(L, 1);
        lua_getglobal(L, "require");
        lua_rawsetp(L, LUA_REGISTRYINDEX, &g_key_orig_require);
    } else {
        /* Expose ONLY safe read-only time functions from os: clock, date (bounded), difftime, time. */
        lua_pushcfunction(L, luaopen_os);
        lua_pushstring(L, LUA_OSLIBNAME);
        lua_call(L, 1, 1); /* [full_os] */
        lua_newtable(L);   /* [full_os, safe_os] */
        static const char *const safe_os_keys[] = { "clock", "date", "difftime", "time" };
        for (size_t i = 0; i < sizeof(safe_os_keys) / sizeof(safe_os_keys[0]); ++i) {
            lua_getfield(L, -2, safe_os_keys[i]);
            if (strcmp(safe_os_keys[i], "date") == 0 && lua_isfunction(L, -1)) {
                lua_pushcclosure(L, blua_safe_os_date, 1);
            }
            lua_setfield(L, -2, safe_os_keys[i]);
        }
        lua_setglobal(L, "os");
        lua_pop(L, 1);
    }

    /* Safe require('kumo') (or delegating wrapper when allow_unsafe) */
    lua_pushcfunction(L, blua_safe_require);
    lua_setglobal(L, "require");
}

static void register_kumo_module(lua_State *L) {
    lua_newtable(L); /* [kumo] */

    lua_pushcfunction(L, kumo_on);             lua_setfield(L, -2, "on");
    lua_pushcfunction(L, kumo_reject);         lua_setfield(L, -2, "reject");
    lua_pushcfunction(L, kumo_log_info);       lua_setfield(L, -2, "log_info");
    lua_pushcfunction(L, kumo_log_warn);       lua_setfield(L, -2, "log_warn");
    lua_pushcfunction(L, kumo_log_error);      lua_setfield(L, -2, "log_error");
    lua_pushcfunction(L, kumo_json_encode);    lua_setfield(L, -2, "json_encode");
    lua_pushcfunction(L, kumo_json_decode);    lua_setfield(L, -2, "json_decode");
    lua_pushcfunction(L, kumo_identity_table); lua_setfield(L, -2, "make_queue_config");
    lua_pushcfunction(L, kumo_identity_table); lua_setfield(L, -2, "make_egress_path");
    lua_pushcfunction(L, kumo_identity_table); lua_setfield(L, -2, "make_egress_source");

    /* kumo.time: callable table + .now(), .now_ms(), .utc_now() */
    lua_newtable(L);
    lua_pushcfunction(L, kumo_time_now);     lua_setfield(L, -2, "now");
    lua_pushcfunction(L, kumo_time_now_ms);  lua_setfield(L, -2, "now_ms");
    lua_pushcfunction(L, kumo_time_utc_now); lua_setfield(L, -2, "utc_now");
    lua_newtable(L);
    lua_pushcfunction(L, kumo_time_now);     lua_setfield(L, -2, "__call");
    lua_setmetatable(L, -2);
    lua_setfield(L, -2, "time");

    /* Save in registry and global _G.kumo */
    lua_pushvalue(L, -1);
    lua_rawsetp(L, LUA_REGISTRYINDEX, &g_key_kumo);
    lua_setglobal(L, "kumo");
}

static void copy_err_out(const char *msg, uint8_t *err_buf, size_t err_cap, uint64_t *out_err_len) {
    if (!msg) msg = "lua error";
    size_t n = strlen(msg);
    if (err_buf && err_cap > 0) {
        size_t copy = n < err_cap ? n : err_cap;
        memcpy(err_buf, msg, copy);
        if (out_err_len) *out_err_len = (uint64_t)copy;
    } else if (out_err_len) {
        *out_err_len = 0;
    }
}

/* Extract private reject record without invoking metamethods or allocating.
 * On return == 1, caller must lua_pop(L, 2) after consuming *out_msg (keeps message string pinned on stack). */
static int extract_reject(lua_State *L, int idx, lua_Integer *out_code, const char **out_msg, size_t *out_len) {
    if (!lua_istable(L, idx)) return 0;
    int abs_idx = lua_absindex(L, idx);
    lua_rawgetp(L, LUA_REGISTRYINDEX, &g_key_reject_map); /* [reject_map] */
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        return 0;
    }
    lua_pushvalue(L, abs_idx);                            /* [reject_map, err_tbl] */
    lua_rawget(L, -2);                                    /* [reject_map, rec] */
    lua_remove(L, -2);                                    /* [rec] */
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        return 0;
    }
    lua_rawgeti(L, -1, 1);                                /* [rec, code] */
    *out_code = lua_isinteger(L, -1) ? lua_tointeger(L, -1) : 550;
    lua_pop(L, 1);                                        /* [rec] */
    lua_rawgeti(L, -1, 2);                                /* [rec, msg] */
    if (lua_type(L, -1) == LUA_TSTRING) {
        *out_msg = lua_tolstring(L, -1, out_len);
    } else {
        *out_msg = NULL;
        *out_len = 0;
    }
    return 1;
}

/* Protected bootstrap so OOM during initial VM construction returns cleanly instead of aborting. */
typedef struct {
    blua_vm *vm;
    uint32_t allow_unsafe;
    int dispatch_ok;
} bootstrap_ctx;

static int protected_bootstrap(lua_State *L) {
    bootstrap_ctx *bc = (bootstrap_ctx *)lua_touserdata(L, 1);
    lua_pushlightuserdata(L, bc->vm);
    lua_rawsetp(L, LUA_REGISTRYINDEX, &g_key_vm);

    lua_newtable(L);
    lua_rawsetp(L, LUA_REGISTRYINDEX, &g_key_handlers);

    /* Weak-keyed private map for kumo.reject payloads so error tables expose zero internal keys. */
    lua_newtable(L);
    lua_newtable(L);
    lua_pushliteral(L, "k");
    lua_setfield(L, -2, "__mode");
    lua_setmetatable(L, -2);
    lua_rawsetp(L, LUA_REGISTRYINDEX, &g_key_reject_map);

    open_sandboxed_libs(L, bc->allow_unsafe);
    register_kumo_module(L);

    int lr = luaL_loadbufferx(L, BLUA_DISPATCH_LUA, sizeof(BLUA_DISPATCH_LUA) - 1, "=@blodmta_dispatch", "t");
    if (lr != LUA_OK) return lua_error(L);
    lua_call(L, 0, 1);
    lua_rawsetp(L, LUA_REGISTRYINDEX, &g_key_dispatch);
    bc->dispatch_ok = 1;
    return 0;
}

/* ---------------- Public FFI Entry Points ---------------- */

int64_t blodmta_lua_new(
    const uint8_t *script, size_t script_len,
    const uint8_t *name, size_t name_len,
    uint64_t max_instructions,
    uint64_t max_memory_bytes,
    uint64_t timeout_ms,
    uint32_t allow_unsafe_stdlib,
    uint64_t *out_vm,
    uint8_t *err_buf, size_t err_cap,
    uint64_t *out_err_len
) {
    if (out_vm) *out_vm = 0;
    if (out_err_len) *out_err_len = 0;
    if (!out_vm || (!script && script_len > 0)) {
        copy_err_out("invalid arguments", err_buf, err_cap, out_err_len);
        return BLUA_ERR_INTERNAL;
    }

    blua_vm *vm = (blua_vm *)calloc(1, sizeof(*vm));
    if (!vm) {
        copy_err_out("out of host memory", err_buf, err_cap, out_err_len);
        return BLUA_ERR_INTERNAL;
    }
    vm->mem_limit = max_memory_bytes > 0 ? (size_t)max_memory_bytes : (16 * 1024 * 1024);
    vm->max_instructions = max_instructions;
    vm->timeout_ms = timeout_ms;
    vm->allow_unsafe = allow_unsafe_stdlib ? 1U : 0U;
    vm->enforcing_mem = 1;
    vm->out_buf.max_cap = BLUA_OUT_MAX;
    vm->log_buf.max_cap = BLUA_LOG_CAP;
    vm->json_buf.max_cap = vm->mem_limit < (4 * 1024 * 1024) ? vm->mem_limit : (4 * 1024 * 1024);

    lua_State *L = lua_newstate(blua_alloc, vm);
    if (!L) {
        free(vm);
        copy_err_out("lua memory limit exceeded during vm init", err_buf, err_cap, out_err_len);
        return BLUA_ERR_MEMORY;
    }
    vm->L = L;

    bootstrap_ctx bc = { vm, vm->allow_unsafe, 0 };
    lua_pushcfunction(L, protected_bootstrap);
    lua_pushlightuserdata(L, &bc);
    int brc = lua_pcall(L, 1, 0, 0);
    if (brc != LUA_OK || !bc.dispatch_ok) {
        const char *msg = (lua_type(L, -1) == LUA_TSTRING) ? lua_tostring(L, -1) : NULL;
        int64_t code = (brc == LUA_ERRMEM || vm->oom_hit) ? BLUA_ERR_MEMORY : BLUA_ERR_INTERNAL;
        copy_err_out(msg ? msg : "lua bootstrap failed", err_buf, err_cap, out_err_len);
        close_lua_bounded(vm);
        buf_free(&vm->out_buf);
        buf_free(&vm->log_buf);
        buf_free(&vm->json_buf);
        free(vm);
        return code;
    }

    /* Build chunk name "@<name>" safely on stack */
    char chunk_name[260];
    chunk_name[0] = '@';
    size_t copy_n = name && name_len > 0 ? (name_len < 256 ? name_len : 256) : 0;
    if (copy_n > 0) {
        memcpy(chunk_name + 1, name, copy_n);
        chunk_name[1 + copy_n] = '\0';
    } else {
        memcpy(chunk_name + 1, "policy.lua", 11);
    }

    arm_sandbox(vm);
    int lrc = luaL_loadbufferx(L, (const char *)(script ? script : (const uint8_t *)""), script_len, chunk_name, "t");
    if (lrc != LUA_OK) {
        disarm_sandbox(vm);
        const char *msg = (lua_type(L, -1) == LUA_TSTRING) ? lua_tostring(L, -1) : NULL;
        int64_t code = (lrc == LUA_ERRMEM || vm->oom_hit) ? BLUA_ERR_MEMORY : BLUA_ERR_SYNTAX;
        copy_err_out(msg ? msg : "lua syntax error", err_buf, err_cap, out_err_len);
        close_lua_bounded(vm);
        buf_free(&vm->out_buf);
        buf_free(&vm->log_buf);
        buf_free(&vm->json_buf);
        free(vm);
        return code;
    }

    int prc = lua_pcall(L, 0, 0, 0);
    disarm_sandbox(vm);
    if (vm->timeout_hit || vm->limit_hit || vm->oom_hit || prc != LUA_OK) {
        const char *msg = NULL;
        int64_t code = BLUA_ERR_RUNTIME;
        if (vm->timeout_hit) {
            code = BLUA_ERR_TIMEOUT;
            msg = "lua execution timeout exceeded";
        } else if (vm->limit_hit) {
            code = BLUA_ERR_INSTRUCTIONS;
            msg = "lua instruction limit exceeded";
        } else if (prc == LUA_ERRMEM || vm->oom_hit) {
            code = BLUA_ERR_MEMORY;
            msg = "lua memory limit exceeded";
        } else {
            lua_Integer rcode = 550;
            const char *rmsg = NULL;
            size_t rlen = 0;
            if (extract_reject(L, -1, &rcode, &rmsg, &rlen)) {
                (void)rcode; (void)rlen;
                msg = rmsg ? rmsg : "kumo.reject called at top level";
                copy_err_out(msg, err_buf, err_cap, out_err_len);
                lua_pop(L, 2);
                close_lua_bounded(vm);
                buf_free(&vm->out_buf);
                buf_free(&vm->log_buf);
                buf_free(&vm->json_buf);
                free(vm);
                return code;
            }
            msg = (lua_type(L, -1) == LUA_TSTRING) ? lua_tostring(L, -1) : NULL;
            if (!msg) msg = "lua runtime error";
        }
        copy_err_out(msg, err_buf, err_cap, out_err_len);
        close_lua_bounded(vm);
        buf_free(&vm->out_buf);
        buf_free(&vm->log_buf);
        buf_free(&vm->json_buf);
        free(vm);
        return code;
    }

    lua_settop(L, 0);
    *out_vm = (uint64_t)(uintptr_t)vm;
    return BLUA_OK;
}

void blodmta_lua_free(uint64_t vm_handle) {
    blua_vm *vm = (blua_vm *)(uintptr_t)vm_handle;
    if (!vm) return;
    close_lua_bounded(vm);
    buf_free(&vm->out_buf);
    buf_free(&vm->log_buf);
    buf_free(&vm->json_buf);
    free(vm);
}

uint64_t blodmta_lua_hooks(uint64_t vm_handle) {
    blua_vm *vm = (blua_vm *)(uintptr_t)vm_handle;
    return vm ? vm->hooks_mask : 0;
}

uint32_t blodmta_lua_is_poisoned(uint64_t vm_handle) {
    blua_vm *vm = (blua_vm *)(uintptr_t)vm_handle;
    return (vm && vm->poisoned) ? 1U : 0U;
}

uint64_t blodmta_lua_mem_used(uint64_t vm_handle) {
    blua_vm *vm = (blua_vm *)(uintptr_t)vm_handle;
    return vm ? (uint64_t)vm->mem_used : 0;
}

static void write_error_json(blua_vm *vm, const char *err_msg) {
    buf_reset(&vm->out_buf);
    buf_push_cstr(&vm->out_buf, "{\"error\":");
    json_push_escaped(&vm->out_buf, err_msg ? err_msg : "lua error", err_msg ? strlen(err_msg) : 9, NULL);
    buf_push_char(&vm->out_buf, '}');
}

static void write_reject_json(blua_vm *vm, lua_Integer code, const char *msg, size_t msg_len) {
    buf_reset(&vm->out_buf);
    char hdr[64];
    int n = snprintf(hdr, sizeof(hdr), "{\"code\":%lld,\"message\":", (long long)code);
    if (n > 0 && (size_t)n < sizeof(hdr)) buf_push_bytes(&vm->out_buf, hdr, (size_t)n);
    if (msg_len > 4096) msg_len = 4096;
    json_push_escaped(&vm->out_buf, msg ? msg : "Rejected by policy", msg ? msg_len : 18, NULL);
    buf_push_char(&vm->out_buf, '}');
}

typedef struct {
    const uint8_t *payload;
    size_t payload_len;
    const uint8_t *raw_body;
    size_t raw_body_len;
    uint32_t hook_kind;
    blua_vm *vm;
    int handled;
    const char *decode_err;
} call_ctx;

/* Protected wrapper so JSON decode + Lua dispatch + JSON encode all run under lua_pcall. */
static int protected_dispatch(lua_State *L) {
    call_ctx *cc = (call_ctx *)lua_touserdata(L, 1);
    lua_rawgetp(L, LUA_REGISTRYINDEX, &g_key_dispatch); /* [fn] */
    lua_rawgetp(L, LUA_REGISTRYINDEX, &g_key_handlers); /* [fn, handlers] */
    lua_pushinteger(L, (lua_Integer)cc->hook_kind);     /* [fn, handlers, kind] */

    const char *jerr = NULL;
    if (cc->payload && cc->payload_len > 0) {
        if (!json_decode_into_lua(L, (const char *)cc->payload, cc->payload_len, NULL, &jerr)) {
            cc->decode_err = jerr ? jerr : "payload json decode failed";
            return luaL_error(L, "%s", cc->decode_err);
        }
    } else {
        lua_newtable(L);
    }

    if (cc->raw_body && cc->raw_body_len > 0) {
        lua_pushlstring(L, (const char *)cc->raw_body, cc->raw_body_len);
    } else {
        lua_pushliteral(L, "");
    }

    /* Call dispatcher(handlers, kind, ctx, raw_body) -> (handled, result) */
    lua_call(L, 4, 2);

    cc->handled = lua_toboolean(L, -2);
    if (cc->handled) {
        buf_reset(&cc->vm->out_buf);
        json_enc_ctx jctx = { cc->vm, L, &cc->vm->out_buf, NULL, 0, 0 };
        if (!json_encode_value(L, -1, &jctx, 0)) {
            return luaL_error(L, "result json_encode: %s", jctx.err ? jctx.err : "buffer limit exceeded");
        }
    }
    return 0;
}

int64_t blodmta_lua_call(
    uint64_t vm_handle,
    uint32_t hook_kind,
    const uint8_t *payload, size_t payload_len,
    const uint8_t *raw_body, size_t raw_body_len,
    uint64_t *out_len,
    uint64_t *out_log_len
) {
    if (out_len) *out_len = 0;
    if (out_log_len) *out_log_len = 0;
    blua_vm *vm = (blua_vm *)(uintptr_t)vm_handle;
    if (!vm || !vm->L || vm->poisoned) return BLUA_ERR_INTERNAL;

    lua_State *L = vm->L;
    lua_settop(L, 0);
    buf_reset(&vm->out_buf);
    buf_reset(&vm->log_buf);

    call_ctx cc;
    cc.payload = payload;
    cc.payload_len = payload_len;
    cc.raw_body = raw_body;
    cc.raw_body_len = raw_body_len;
    cc.hook_kind = hook_kind;
    cc.vm = vm;
    cc.handled = 0;
    cc.decode_err = NULL;

    arm_sandbox(vm);
    lua_pushcfunction(L, protected_dispatch);
    lua_pushlightuserdata(L, &cc);
    int rc = lua_pcall(L, 1, 0, 0);
    disarm_sandbox(vm);

    int64_t status = BLUA_OK;
    if (vm->timeout_hit) {
        status = BLUA_ERR_TIMEOUT;
        write_error_json(vm, "lua execution timeout exceeded");
    } else if (vm->limit_hit) {
        status = BLUA_ERR_INSTRUCTIONS;
        write_error_json(vm, "lua instruction limit exceeded");
    } else if (rc == LUA_ERRMEM || vm->oom_hit) {
        status = BLUA_ERR_MEMORY;
        vm->poisoned = 1;
        write_error_json(vm, "lua memory limit exceeded");
    } else if (rc == LUA_OK) {
        status = cc.handled ? BLUA_OK : BLUA_NO_HANDLER;
    } else {
        lua_Integer rcode = 550;
        const char *rmsg = NULL;
        size_t mlen = 0;
        if (extract_reject(L, -1, &rcode, &rmsg, &mlen)) {
            status = BLUA_REJECT;
            write_reject_json(vm, rcode, rmsg, mlen);
            lua_pop(L, 2);
        } else {
            status = BLUA_ERR_RUNTIME;
            const char *emsg = (lua_type(L, -1) == LUA_TSTRING) ? lua_tostring(L, -1) : NULL;
            write_error_json(vm, emsg ? emsg : "lua runtime error");
        }
    }

    lua_settop(L, 0);
    if (!vm->poisoned && vm->mem_used > (vm->mem_limit / 4) * 3) {
        arm_sandbox(vm);
        lua_gc(L, LUA_GCCOLLECT, 0);
        disarm_sandbox(vm);
        if (vm->oom_hit || vm->limit_hit || vm->timeout_hit) {
            vm->poisoned = 1;
        }
    }

    if (out_len) *out_len = (uint64_t)vm->out_buf.len;
    if (out_log_len) *out_log_len = (uint64_t)vm->log_buf.len;
    return status;
}

int64_t blodmta_lua_read_out(uint64_t vm_handle, uint8_t *dst, size_t dst_cap) {
    blua_vm *vm = (blua_vm *)(uintptr_t)vm_handle;
    if (!vm || !dst) return BLUA_ERR_INTERNAL;
    size_t n = vm->out_buf.len < dst_cap ? vm->out_buf.len : dst_cap;
    if (n > 0 && vm->out_buf.data) memcpy(dst, vm->out_buf.data, n);
    return (int64_t)n;
}

int64_t blodmta_lua_read_logs(uint64_t vm_handle, uint8_t *dst, size_t dst_cap) {
    blua_vm *vm = (blua_vm *)(uintptr_t)vm_handle;
    if (!vm || !dst) return BLUA_ERR_INTERNAL;
    size_t n = vm->log_buf.len < dst_cap ? vm->log_buf.len : dst_cap;
    if (n > 0 && vm->log_buf.data) memcpy(dst, vm->log_buf.data, n);
    return (int64_t)n;
}
