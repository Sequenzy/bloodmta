/* Reversible storage of canonical MIME Base64 bodies. The source and
 * destination are disjoint. Only a nonnegative return publishes output.
 * Every line ends in CRLF, including the last. Empty data maps to CRLF. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__aarch64__) && defined(__ARM_NEON) && !defined(BLODMTA_PACK_SCALAR)
#include <arm_neon.h>
#define PACK_NEON 1
#elif defined(__x86_64__) && !defined(BLODMTA_PACK_SCALAR)
#include <immintrin.h>
#define PACK_AVX2 1
#endif

/* Let the differential test verify actual dispatch in both directions. */
#ifdef BLODMTA_PACK_TEST
int blodmta_simd_decoded, blodmta_simd_encoded;
#define MARK_SIMD(flag) ((flag) = 1)
#else
#define MARK_SIMD(flag) ((void)0)
#endif

static const uint8_t alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* ASCII '+' through 'z'. Zero marks a hole. Subtracting one also maps
 * out-of-range NEON table lookups (zero) to the invalid value 255. */
static const uint8_t sextet_plus_one[80] = {
    63, 0, 0, 0, 64, 53,54,55,56,57,58,59,60,61,62, 0,
    0,0,0,0,0,0, 1,2,3,4,5,6,7,8,9,10,
    11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,
    0,0,0,0,0,0, 27,28,29,30,31,32,33,34,35,36,
    37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52
};

static inline unsigned digit(uint8_t c) {
    unsigned i = (unsigned)c - '+';
    return i < sizeof(sextet_plus_one) ? (unsigned)sextet_plus_one[i] - 1 : 255;
}

static inline int decode_quad(const uint8_t *p, uint8_t *out, unsigned pad) {
    unsigned a = digit(p[0]), b = digit(p[1]);
    unsigned c = pad == 2 ? 0 : digit(p[2]), d = pad ? 0 : digit(p[3]);
    if ((a | b | c | d) > 63) return -1;
    if ((pad == 2 && (b & 15)) || (pad == 1 && (c & 3))) return -1;
    out[0] = (uint8_t)((a << 2) | (b >> 4));
    if (pad < 2) out[1] = (uint8_t)((b << 4) | (c >> 2));
    if (!pad) out[2] = (uint8_t)((c << 6) | d);
    return 0;
}

static inline void encode_triple(const uint8_t *p, uint8_t *out, size_t count) {
    unsigned a = p[0], b = count > 1 ? p[1] : 0, c = count > 2 ? p[2] : 0;
    out[0] = alphabet[a >> 2];
    out[1] = alphabet[((a & 3) << 4) | (b >> 4)];
    out[2] = count > 1 ? alphabet[((b & 15) << 2) | (c >> 6)] : '=';
    out[3] = count > 2 ? alphabet[c & 63] : '=';
}

#ifdef PACK_AVX2
/* The two 128-bit lanes each decode four quads. Each valid character
 * belongs to one high-nibble class. The low nibble selects the classes
 * it can occur in. A high bit in the input zeros the low-nibble lookup. */
__attribute__((target("avx2")))
static inline __m256i decode32(const uint8_t *p, uint8_t *out) {
    MARK_SIMD(blodmta_simd_decoded);
    enum { SYMBOL = 1, NUMBER = 2, A_O = 4, P_Z = 8, LETTER = A_O | P_Z };
    const __m256i classes = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        0, 0, SYMBOL, NUMBER, A_O, P_Z, A_O, P_Z, 0, 0, 0, 0, 0, 0, 0, 0));
    const __m256i allowed = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        NUMBER | P_Z, NUMBER | LETTER, NUMBER | LETTER, NUMBER | LETTER,
        NUMBER | LETTER, NUMBER | LETTER, NUMBER | LETTER, NUMBER | LETTER,
        NUMBER | LETTER, NUMBER | LETTER, LETTER, SYMBOL | A_O,
        A_O, A_O, A_O, SYMBOL | A_O));
    const __m256i c = _mm256_loadu_si256((const __m256i *)p);
    const __m256i hi = _mm256_and_si256(_mm256_srli_epi16(c, 4), _mm256_set1_epi8(15));
    const __m256i valid = _mm256_and_si256(_mm256_shuffle_epi8(classes, hi),
                                           _mm256_shuffle_epi8(allowed, c));

    /* Map '/' to its own offset, leaving '+' in class 2. Multiply-add
     * first joins two sextets, then two pairs into a 24-bit word. */
    const __m256i offsets = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        0, 16, 19, 4, -65, -65, -71, -71, 0, 0, 0, 0, 0, 0, 0, 0));
    const __m256i index = _mm256_add_epi8(hi, _mm256_cmpeq_epi8(c, _mm256_set1_epi8('/')));
    const __m256i digits = _mm256_add_epi8(c, _mm256_shuffle_epi8(offsets, index));
    const __m256i pairs = _mm256_maddubs_epi16(digits, _mm256_set1_epi16(0x0140));
    const __m256i words = _mm256_madd_epi16(pairs, _mm256_set1_epi32(0x00011000));
    /* Repeat the lane's last four output bytes at positions 12..15.
     * Joining these to the next lane gives an exact 8 + 16 byte store
     * without spilling a partial vector to the stack. */
    const __m256i keep = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        2,1,0, 6,5,4, 10,9,8, 14,13,12, 8,14,13,12));
    const __m256i bytes = _mm256_shuffle_epi8(words, keep);
    const __m128i first = _mm256_castsi256_si128(bytes);
    const __m128i last = _mm256_extracti128_si256(bytes, 1);
    _mm_storel_epi64((__m128i *)out, first);
    _mm_storeu_si128((__m128i *)(out + 8), _mm_alignr_epi8(last, first, 12));
    return _mm256_cmpeq_epi8(valid, _mm256_setzero_si256());
}

/* The last load overlaps five quads, ending exactly at the CRLF. Each
 * store stays within this line's 57 decoded bytes, even on rejection. */
__attribute__((target("avx2")))
static int decode_lines(const uint8_t *src, size_t lines, uint8_t *out) {
    __m256i bad = _mm256_setzero_si256();
    unsigned endings = 0;
    for (size_t i = 0; i < lines; ++i, src += 78, out += 57) {
        endings |= (src[76] ^ '\r') | (src[77] ^ '\n');
        bad = _mm256_or_si256(bad, decode32(src, out));
        bad = _mm256_or_si256(bad, decode32(src + 32, out + 24));
        bad = _mm256_or_si256(bad, decode32(src + 44, out + 33));
    }
    return endings || _mm256_movemask_epi8(bad);
}

/* Each 128-bit lane encodes four 3-byte triples into four Base64 quads.
 * `shuf` arranges each triple (a,b,c) as [b,a,c,b] so two 16-bit multiplies
 * extract all four 6-bit indices, then a 16-byte lookup adds ASCII offsets. */
__attribute__((target("avx2")))
static inline void encode24(__m256i in, __m256i shuf, uint8_t *out) {
    MARK_SIMD(blodmta_simd_encoded);
    const __m256i v = _mm256_shuffle_epi8(in, shuf);
    const __m256i t0 = _mm256_and_si256(v, _mm256_set1_epi32(0x0FC0FC00));
    const __m256i t1 = _mm256_mulhi_epu16(t0, _mm256_set1_epi32(0x04000040));
    const __m256i t2 = _mm256_and_si256(v, _mm256_set1_epi32(0x003F03F0));
    const __m256i t3 = _mm256_mullo_epi16(t2, _mm256_set1_epi32(0x01000010));
    const __m256i idx = _mm256_or_si256(t1, t3);
    const __m256i less = _mm256_cmpgt_epi8(_mm256_set1_epi8(26), idx);
    const __m256i key = _mm256_or_si256(
        _mm256_subs_epu8(idx, _mm256_set1_epi8(51)),
        _mm256_and_si256(less, _mm256_set1_epi8(13)));
    const __m256i lut = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        71, -4, -4, -4, -4, -4, -4, -4, -4, -4, -4, -19, -16, 65, 0, 0));
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_add_epi8(idx, _mm256_shuffle_epi8(lut, key)));
}

/* Three 24-byte blocks cover each 57-byte line without reading past src+57
 * or writing past out+76. The third block overlaps bytes 33..47 identically. */
__attribute__((target("avx2")))
static void encode_lines(const uint8_t *src, size_t lines, uint8_t *out) {
    const __m256i shuf0 = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10));
    const __m256i shuf4 = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        5, 4, 6, 5, 8, 7, 9, 8, 11, 10, 12, 11, 14, 13, 15, 14));
    for (size_t i = 0; i < lines; ++i, src += 57, out += 78) {
        const __m256i a = _mm256_set_m128i(
            _mm_loadu_si128((const __m128i *)(src + 12)),
            _mm_loadu_si128((const __m128i *)src));
        const __m256i b = _mm256_set_m128i(
            _mm_loadu_si128((const __m128i *)(src + 36)),
            _mm_loadu_si128((const __m128i *)(src + 24)));
        const __m256i c = _mm256_set_m128i(
            _mm_loadu_si128((const __m128i *)(src + 41)),
            _mm_loadu_si128((const __m128i *)(src + 29)));
        encode24(a, shuf0, out);
        encode24(b, shuf0, out + 32);
        encode24(c, shuf4, out + 44);
        out[76] = '\r';
        out[77] = '\n';
    }
}
#endif

#ifdef PACK_NEON
/* Each full line has 19 quads. Decode the first 16 in parallel and
 * the last four with one more 16-byte load. The overlapping quad
 * produces identical bytes, all within the 57-byte payload. */
static inline uint8x16_t lookup16(uint8x16_t c, uint8x16x4_t lo, uint8x16_t hi) {
    uint8x16_t extra = vqtbl1q_u8(hi, vsubq_u8(c, vdupq_n_u8('+' + 64)));
    return vsubq_u8(vqtbx4q_u8(extra, lo, vsubq_u8(c, vdupq_n_u8('+'))), vdupq_n_u8(1));
}

static inline uint8x16_t decode16(const uint8_t *p, uint8_t *out, uint8x16x4_t lo, uint8x16_t hi) {
    MARK_SIMD(blodmta_simd_decoded);
    uint8x16x4_t t = vld4q_u8(p);
    uint8x16_t a = lookup16(t.val[0], lo, hi), b = lookup16(t.val[1], lo, hi);
    uint8x16_t c = lookup16(t.val[2], lo, hi), d = lookup16(t.val[3], lo, hi);
    uint8x16x3_t r = {{ vsliq_n_u8(vshrq_n_u8(b, 4), a, 2),
                       vsliq_n_u8(vshrq_n_u8(c, 2), b, 4),
                       vsliq_n_u8(d, c, 6) }};
    vst3q_u8(out, r);
    return vorrq_u8(vorrq_u8(a, b), vorrq_u8(c, d));
}

/* Within each quad, combine adjacent sextets with shifts (2,-4),
 * (4,-2), (6,0). Discard every fourth lane before the exact-sized store. */
static inline uint8x16_t decode_tail(const uint8_t *p, uint8_t *out, uint8x16x4_t lo, uint8x16_t hi) {
    const int8x16_t shifts = {2,4,6,0, 2,4,6,0, 2,4,6,0, 2,4,6,0};
    const uint8x16_t keep = {0,1,2, 4,5,6, 8,9,10, 12,13,14, 255,255,255,255};
    uint8x16_t digits = lookup16(vld1q_u8(p), lo, hi);
    uint8x16_t a = vshlq_u8(digits, shifts);
    uint8x16_t b = vshlq_u8(vextq_u8(digits, digits, 1), vsubq_s8(shifts, vdupq_n_s8(6)));
    uint8x16_t bytes = vqtbl1q_u8(vorrq_u8(a, b), keep);
    memcpy(out, &bytes, 12);
    return digits;
}

static inline void encode16(const uint8_t *p, uint8_t *out, uint8x16x4_t table) {
    MARK_SIMD(blodmta_simd_encoded);
    uint8x16x3_t t = vld3q_u8(p);
    uint8x16_t a = t.val[0], b = t.val[1], c = t.val[2], mask = vdupq_n_u8(63);
    uint8x16x4_t r = {{ vqtbl4q_u8(table, vshrq_n_u8(a, 2)),
                       vqtbl4q_u8(table, vandq_u8(mask, vsliq_n_u8(vshrq_n_u8(b, 4), a, 4))),
                       vqtbl4q_u8(table, vandq_u8(mask, vsliq_n_u8(vshrq_n_u8(c, 6), b, 2))),
                       vqtbl4q_u8(table, vandq_u8(mask, c)) }};
    vst4q_u8(out, r);
}

static inline void encode8(const uint8_t *p, uint8_t *out, uint8x16x4_t table) {
    uint8x8x3_t t = vld3_u8(p);
    uint8x8_t a = t.val[0], b = t.val[1], c = t.val[2], mask = vdup_n_u8(63);
    uint8x8x4_t r = {{ vqtbl4_u8(table, vshr_n_u8(a, 2)),
                      vqtbl4_u8(table, vand_u8(mask, vsli_n_u8(vshr_n_u8(b, 4), a, 4))),
                      vqtbl4_u8(table, vand_u8(mask, vsli_n_u8(vshr_n_u8(c, 6), b, 2))),
                      vqtbl4_u8(table, vand_u8(mask, c)) }};
    vst4_u8(out, r);
}
#endif

int64_t blodmta_pack(const uint8_t *src, size_t n, uint8_t *out, size_t cap) {
    if (!src || n < 2) return -1;
#if SIZE_MAX > INT64_MAX
    if (n > INT64_MAX) return -1;
#endif
    if (n == 2) return src[0] == '\r' && src[1] == '\n' ? 0 : -1;
    size_t lines = (n - 1) / 78;
    size_t tail = n - lines * 78;
    if (tail < 6 || (tail - 2) % 4) return -1;
    size_t bytes = lines * 57 + (tail - 2) / 4 * 3;
    if (!out || cap < bytes - 2) return -1;
    /* Reject ordinary text before scanning the entire input. */
    if (lines && (src[76] != '\r' || src[77] != '\n')) return -1;
    if (src[n - 2] != '\r' || src[n - 1] != '\n') return -1;
    unsigned pad = src[n - 3] == '=' ? 1u + (src[n - 4] == '=') : 0;
    bytes -= pad;
    if (cap < bytes) return -1;
#ifdef PACK_NEON
    uint8x16x4_t lo = vld1q_u8_x4(sextet_plus_one);
    uint8x16_t hi = vld1q_u8(sextet_plus_one + 64);
    uint8x16_t flags = vdupq_n_u8(0);
    uint8x16_t more = vdupq_n_u8(0);
    unsigned endings = 0;
    for (size_t i = 0; i < lines; ++i, src += 78, out += 57) {
        endings |= (src[76] ^ '\r') | (src[77] ^ '\n');
        flags = vorrq_u8(flags, decode16(src, out, lo, hi));
        more = vorrq_u8(more, decode_tail(src + 60, out + 45, lo, hi));
    }
    if (endings || vmaxvq_u8(flags) > 63 || vmaxvq_u8(more) > 63) return -1;
#else
#ifdef PACK_AVX2
    if (lines && __builtin_cpu_supports("avx2")) {
        if (decode_lines(src, lines, out)) return -1;
        src += lines * 78;
        out += lines * 57;
        lines = 0;
    }
#endif
    for (size_t i = 0; i < lines; ++i, src += 78, out += 57) {
        if (src[76] != '\r' || src[77] != '\n') return -1;
        for (size_t j = 0; j < 19; ++j)
            if (decode_quad(src + 4*j, out + 3*j, 0)) return -1;
    }
#endif
    for (size_t i = 0; i < tail - 6; i += 4, out += 3)
        if (decode_quad(src + i, out, 0)) return -1;
    if (decode_quad(src + tail - 6, out, pad)) return -1;
    return (int64_t)bytes;
}

int64_t blodmta_unpack(const uint8_t *src, size_t n, uint8_t *out, size_t cap) {
    if ((!src && n) || !out) return -1;
#if SIZE_MAX > INT64_MAX
    if (n > INT64_MAX) return -1;
#endif
    size_t lines = n / 57, tail = n % 57;
    uint64_t wire = (uint64_t)lines * 78 + (tail ? ((tail + 2) / 3) * 4 + 2 : n ? 0 : 2);
    if (wire > INT64_MAX || wire > cap) return -1;
#ifdef PACK_NEON
    uint8x16x4_t table = vld1q_u8_x4(alphabet);
#elif defined(PACK_AVX2)
    if (lines && __builtin_cpu_supports("avx2")) {
        encode_lines(src, lines, out);
        src += lines * 57;
        out += lines * 78;
        lines = 0;
    }
#endif
    for (size_t i = 0; i < lines; ++i, src += 57, out += 78) {
#ifdef PACK_NEON
        encode16(src, out, table);
        encode8(src + 33, out + 44, table);
#else
        for (size_t j = 0; j < 19; ++j) encode_triple(src + 3*j, out + 4*j, 3);
#endif
        out[76] = '\r';
        out[77] = '\n';
    }
    if (tail || !n) {
        for (size_t i = 0; i < tail; i += 3, out += 4)
            encode_triple(src + i, out, tail - i);
        out[0] = '\r';
        out[1] = '\n';
    }
    return (int64_t)wire;
}
