#include "gf256.hpp"

#if defined(__AVX2__)
#include <immintrin.h>
#endif

namespace nrpc {
namespace detail {

GF256::GF256() : exp(512), log(256) {
    int x = 1;
    for (int i = 0; i < 255; i++) {
        exp[i]          = (uint8_t)x;
        exp[i + 255]    = (uint8_t)x;
        log[(uint8_t)x] = (uint8_t)i;
        x <<= 1;
        if (x & 0x100)
            x ^= 0x11D; // Primitive polynomial x^8 + x^4 + x^3 + x + 1
    }
    log[0] = 0; // sentinel; callers must check a == 0 before using log[a]
}

const GF256& gf() {
    static const GF256 instance;
    return instance;
}

void gf256_madd_scalar(uint8_t*       dest,
                       const uint8_t* src,
                       size_t         n,
                       const uint8_t  lo_tab[16],
                       const uint8_t  hi_tab[16])
{
    for (size_t i = 0; i < n; ++i) {
        uint8_t x  = src[i];
        uint8_t lo = lo_tab[x & 0x0F];
        uint8_t hi = hi_tab[(x >> 4) & 0x0F];
        dest[i] ^= (uint8_t)(lo ^ hi);
    }
}

#if defined(__AVX2__)
void gf256_madd_avx2(uint8_t*       dest,
                     const uint8_t* src,
                     size_t         n,
                     const uint8_t  lo_tab[16],
                     const uint8_t  hi_tab[16])
{
    const __m256i lo_lut = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(lo_tab)));
    const __m256i hi_lut = _mm256_broadcastsi128_si256(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(hi_tab)));
    const __m256i mask_lo = _mm256_set1_epi8(0x0F);

    size_t i = 0;
    for (; i + 32 <= n; i += 32) {
        __m256i in_v   = _mm256_loadu_si256(
            reinterpret_cast<const __m256i*>(src + i));
        __m256i lo_nib = _mm256_and_si256(in_v, mask_lo);
        __m256i hi_nib = _mm256_and_si256(_mm256_srli_epi16(in_v, 4),
                                          mask_lo);
        __m256i lo_prod = _mm256_shuffle_epi8(lo_lut, lo_nib);
        __m256i hi_prod = _mm256_shuffle_epi8(hi_lut, hi_nib);
        __m256i prod    = _mm256_xor_si256(lo_prod, hi_prod);
        __m256i acc     = _mm256_loadu_si256(
            reinterpret_cast<const __m256i*>(dest + i));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dest + i),
                            _mm256_xor_si256(acc, prod));
    }
    for (; i < n; ++i) {
        uint8_t x  = src[i];
        uint8_t lo = lo_tab[x & 0x0F];
        uint8_t hi = hi_tab[(x >> 4) & 0x0F];
        dest[i] ^= (uint8_t)(lo ^ hi);
    }
}
#endif

} // namespace detail
} // namespace nrpc
