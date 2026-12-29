/* Amalgamated Lua 5.4.7 core and standard libraries (MIT license; see vendor/lua/LICENSE). */
#define LUA_CORE
#define LUA_LIB
#if defined(__linux__) || defined(__APPLE__) || defined(__unix__)
#define LUA_USE_POSIX
#endif

/* Suppress upstream-only pedantic warnings if compiled under -Wall -Wextra. */
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-parameter"
#pragma clang diagnostic ignored "-Wsign-compare"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wimplicit-fallthrough"
#endif

#include "vendor/lua/lprefix.h"
#include "vendor/lua/lua.h"
#include "vendor/lua/lobject.h"

/* Bound luaO_str2num scan length (normal numeric strings + padding are well under 328 bytes;
 * Lua's own L_MAXLENNUM is 200) so multi-megabyte whitespace-padded strings cannot cause
 * O(N) C-level scans in math.*, string arithmetic metamethods, or numeric for loops. */
LUAI_FUNC size_t blodmta_raw_str2num(const char *s, TValue *o);
size_t luaO_str2num(const char *s, TValue *o) {
    size_t len = 0;
    while (len < 328 && s[len] != '\0') len++;
    if (len >= 328) return 0;
    return blodmta_raw_str2num(s, o);
}

/* Core */
#include "vendor/lua/lapi.c"
#include "vendor/lua/lcode.c"
#include "vendor/lua/lctype.c"
#include "vendor/lua/ldebug.c"
#include "vendor/lua/ldo.c"
#include "vendor/lua/ldump.c"
#include "vendor/lua/lfunc.c"
#include "vendor/lua/lgc.c"
#include "vendor/lua/llex.c"
#include "vendor/lua/lmem.c"
#define luaO_str2num blodmta_raw_str2num
#include "vendor/lua/lobject.c"
#undef luaO_str2num
#include "vendor/lua/lopcodes.c"
#include "vendor/lua/lparser.c"
#include "vendor/lua/lstate.c"
#include "vendor/lua/lstring.c"
#include "vendor/lua/ltable.c"
#include "vendor/lua/ltm.c"
#include "vendor/lua/lundump.c"
#include "vendor/lua/lvm.c"
#include "vendor/lua/lzio.c"

/* Auxiliary & standard libraries */
#include "vendor/lua/lauxlib.c"
#include "vendor/lua/lbaselib.c"
#include "vendor/lua/lcorolib.c"
#include "vendor/lua/ldblib.c"
#include "vendor/lua/liolib.c"
#include "vendor/lua/lmathlib.c"
#include "vendor/lua/loadlib.c"
#include "vendor/lua/loslib.c"
#include "vendor/lua/lstrlib.c"
#include "vendor/lua/ltablib.c"
#include "vendor/lua/lutf8lib.c"
#include "vendor/lua/linit.c"

/* Expose Lua 5.4's exact emergency-GC retry predicate for the bounded allocator in lua_shim.c. */
int blodmta_lua_can_retry_gc(lua_State *L);
int blodmta_lua_can_retry_gc(lua_State *L) {
    if (!L) return 0;
    global_State *g = G(L);
    return (g != NULL && completestate(g) && !g->gcstopem) ? 1 : 0;
}

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
