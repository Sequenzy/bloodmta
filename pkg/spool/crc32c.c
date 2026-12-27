/* Read-only fast path for CRC-32C. Never read past the supplied slice.
 * A negative result selects Blood's portable implementation. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__aarch64__) && defined(__AARCH64EL__) && defined(__linux__)
#include <sys/auxv.h>
#include <asm/hwcap.h>
#include <arm_acle.h>
#include <stdatomic.h>
static int have_crc32(void) {
    static atomic_int cached;
    int state = atomic_load_explicit(&cached, memory_order_relaxed);
    if (!state) {
        state = (getauxval(AT_HWCAP) & HWCAP_CRC32) ? 1 : -1;
        atomic_store_explicit(&cached, state, memory_order_relaxed);
    }
    return state == 1;
}
#define AVAILABLE have_crc32()
#define TARGET "+crc"
#define STEP64 __crc32cd
#define STEP8 __crc32cb
#elif defined(__x86_64__)
#include <nmmintrin.h>
#define AVAILABLE __builtin_cpu_supports("sse4.2")
#define TARGET "sse4.2"
#define STEP64 _mm_crc32_u64
#define STEP8 _mm_crc32_u8
#endif

#ifdef TARGET
/* Three independent instruction chains hide the latency of a single CRC.
 * To combine A followed by B, advance the accumulator for A through one
 * zero block and XOR the accumulator for B (which started at zero).
 * The four tables encode this fixed shift for each byte of the accumulator.
 * Computing them before main avoids any lock in the checksum hot path. */
enum { BLOCK = 1024 };
static uint32_t shift[4][256];

__attribute__((constructor))
static void initialize_shift(void) {
    for (unsigned byte = 0; byte < 4; ++byte) {
        for (unsigned bit = 1; bit < 256; bit *= 2) {
            uint32_t c = (uint32_t)bit << (byte * 8);
            for (unsigned j = 0; j < BLOCK * 8; ++j)
                c = (c >> 1) ^ ((c & 1) ? UINT32_C(0x82f63b78) : 0);
            for (unsigned j = 0; j < bit; ++j) shift[byte][bit + j] = shift[byte][j] ^ c;
        }
    }
}

static inline uint32_t advance_block(uint32_t c) {
    return shift[0][c & 255] ^ shift[1][(c >> 8) & 255] ^
           shift[2][(c >> 16) & 255] ^ shift[3][c >> 24];
}

static inline uint64_t word_at(const uint8_t *p) {
    uint64_t word;
    memcpy(&word, p, sizeof(word));
    return word;
}

__attribute__((target(TARGET)))
static uint32_t checksum(const uint8_t *data, size_t n) {
    uint32_t crc = UINT32_MAX;
    while (n >= 3 * BLOCK) {
        uint32_t second = 0, third = 0;
        for (size_t j = 0; j < BLOCK; j += 8) {
            crc = (uint32_t)STEP64(crc, word_at(data + j));
            second = (uint32_t)STEP64(second, word_at(data + BLOCK + j));
            third = (uint32_t)STEP64(third, word_at(data + 2 * BLOCK + j));
        }
        crc = advance_block(advance_block(crc) ^ second) ^ third;
        data += 3 * BLOCK;
        n -= 3 * BLOCK;
    }
    while (n >= 8) {
        crc = (uint32_t)STEP64(crc, word_at(data));
        data += 8;
        n -= 8;
    }
    while (n > 0) {
        crc = STEP8(crc, *data++);
        --n;
    }
    return ~crc;
}
#endif

int64_t blodmta_crc32c(const uint8_t *data, size_t n) {
#ifdef TARGET
    if (!data && n) return -1;
    if (AVAILABLE) return checksum(data, n);
#else
    (void)data;
    (void)n;
#endif
    return -1;
}
