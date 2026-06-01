#ifndef NRPC_INTERNAL_GF256_HPP
#define NRPC_INTERNAL_GF256_HPP

#include <cstddef>
#include <cstdint>
#include <vector>

namespace nrpc {
namespace detail {

// GF(2^8) arithmetic over the primitive polynomial x^8 + x^4 + x^3 + x + 1.
// Tables built once via the Meyers singleton `gf()`.
struct GF256 {
    std::vector<uint8_t> exp;  // size 512: exp[0..254] is the multiplicative
                               // group; exp[255..509] mirrors it so that
                               // mul_slow can index without modular reduction.
    std::vector<uint8_t> log;  // size 256: log[0] is a sentinel (undefined);
                               // callers must check a == 0 before using.

    GF256();

    inline uint8_t add(uint8_t a, uint8_t b) const { return (uint8_t)(a ^ b); }

    inline uint8_t mul_slow(uint8_t a, uint8_t b) const {
        if (a == 0 || b == 0) return 0;
        int idx = (int)log[a] + (int)log[b];
        return exp[idx];
    }

    inline uint8_t inv(uint8_t a) const {
        if (a == 0) return 0;
        return exp[255 - log[a]];
    }
};

// Function-local static (Meyers singleton): avoids the static
// destruction-order fiasco that a file-scope shared_ptr would have.
const GF256& gf();

// Split-nibble GF(2^8) multiply-accumulate:
//   dest[i] ^= c · src[i]   for i in [0, n)
// where the two 16-byte LUTs `lo_tab` and `hi_tab` encode c·i and c·(i<<4)
// for i in {0,…,15}. AVX2 PSHUFB inner loop; scalar fallback for non-AVX2
// builds. The dispatch is at compile time via `gf256_madd()`.
//
// Reference: J. S. Plank, "Erasure Codes for Storage Systems: A Brief
// Primer" (2013).
void gf256_madd_scalar(uint8_t*       dest,
                       const uint8_t* src,
                       size_t         n,
                       const uint8_t  lo_tab[16],
                       const uint8_t  hi_tab[16]);

#if defined(__AVX2__)
void gf256_madd_avx2(uint8_t*       dest,
                     const uint8_t* src,
                     size_t         n,
                     const uint8_t  lo_tab[16],
                     const uint8_t  hi_tab[16]);
#endif

inline void gf256_madd(uint8_t*       dest,
                       const uint8_t* src,
                       size_t         n,
                       const uint8_t  lo_tab[16],
                       const uint8_t  hi_tab[16])
{
#if defined(__AVX2__)
    gf256_madd_avx2(dest, src, n, lo_tab, hi_tab);
#else
    gf256_madd_scalar(dest, src, n, lo_tab, hi_tab);
#endif
}

} // namespace detail
} // namespace nrpc

#endif // NRPC_INTERNAL_GF256_HPP
