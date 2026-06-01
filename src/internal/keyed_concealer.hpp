#ifndef NRPC_INTERNAL_KEYED_CONCEALER_HPP
#define NRPC_INTERNAL_KEYED_CONCEALER_HPP

#include <cstddef>
#include <cstdint>
#include <vector>

namespace nrpc {
namespace detail {

// ============================================================================
// KeyedConcealer
//
// The cryptographic bridge between a known linear code (polar, RS, RM, ...)
// and the network-visible share. Conceals the algebraic structure of the
// codeword from any observer without the session key, by composing:
//
//   conceal(x) := pi_K[i] ( x XOR z_K[i] )   for share i at block b
//
// where z_K[i] (the syndrome mask, label=0) and pi_K[i] (the keyed
// interleaver, label=1) are derived from ChaCha20 with the per-payload
// session key K and per-(share, block) nonce.
//
// Security reduction (paper Lemmas 2/3/5): adversary's distinguishing
// advantage over arbitrary linear-code structure attacks reduces to the
// PRF advantage of GenNoise(K,·) and PRP advantage of Permute(K,·).
//
// This class is the smallest standalone object that owns that reduction:
// no polar-specific knowledge, no MDS-specific knowledge. Future variants
// (RS substitute, RM, AG-ramp) plug in by passing their own bits into
// conceal_bits / reveal_bits.
//
// Threat model assumption: callers MUST pass a 32-byte session key; the
// share_idx fits in one byte (n_shares ≤ 255, enforced upstream by the
// Cauchy/GF(2^8) bound); the block_idx is < 2^48.
// ============================================================================
class KeyedConcealer {
public:
    explicit KeyedConcealer(int block_length_bits);

    KeyedConcealer(const KeyedConcealer&)            = delete;
    KeyedConcealer& operator=(const KeyedConcealer&) = delete;

    int N() const { return N_; }

    // Conceal a clean codeword (N bits, each 0 or 1) into a concealed
    // share (N bits). Output is bitwise:
    //     concealed[i] = (codeword XOR mask)[ perm[i] ]
    // Pseudo-random under (key, share_idx, block_idx) without the key.
    void conceal_bits(const int*                  codeword_bits,
                      int*                        concealed_bits_out,
                      const std::vector<uint8_t>& key,
                      uint32_t                    share_idx,
                      size_t                      block_idx) const;

    // Reveal a (possibly bit-error-corrupted) concealed share back into
    // the canonical-position bit vector the decoder consumes.
    void reveal_bits(const int*                  concealed_bits,
                     int*                        canonical_bits_out,
                     const std::vector<uint8_t>& key,
                     uint32_t                    share_idx,
                     size_t                      block_idx) const;

    // Expose the mask and permutation generators for testing and future
    // variants that want to apply the keystream differently (e.g., over
    // larger alphabets than bits).
    void mask_bits(const std::vector<uint8_t>& key,
                   uint32_t                    share_idx,
                   size_t                      block_idx,
                   std::vector<int>&           mask_out) const;

    void permutation(const std::vector<uint8_t>& key,
                     uint32_t                    share_idx,
                     size_t                      block_idx,
                     std::vector<size_t>&        perm_out) const;

private:
    int N_;
};

} // namespace detail
} // namespace nrpc

#endif // NRPC_INTERNAL_KEYED_CONCEALER_HPP
