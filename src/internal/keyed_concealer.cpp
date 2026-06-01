#include "keyed_concealer.hpp"
#include "constants.hpp"

#include <sodium.h>

#include <cstring>
#include <numeric>
#include <stdexcept>

namespace nrpc {
namespace detail {

// ============================================================================
// Internal ChaCha20 nonce / key helpers
//
// PRF/PRP via ChaCha20 (paper §3.2 / Lemmas 2/3/5).
//
// We derive both the syndrome mask z_i and the interleaver pi_{K,i} from
// crypto_stream_chacha20, keyed by the 32-byte session key, with a nonce
// that includes the share index, block index, and a stream label.
//
// Independence of mask vs permutation: the label byte separates them
// into disjoint nonce streams (ChaCha20 is a PRF over its nonce space).
//
// Cross-platform reproducibility: Fisher-Yates with rejection sampling
// over the same byte stream gives bit-identical permutations on any
// libstdc++ / libc++ / MSVC build, unlike std::shuffle which depends on
// the standard-library uniform_int_distribution implementation.
// ============================================================================

namespace {

void make_chacha_nonce(uint32_t      share_idx,
                       size_t        block_idx,
                       uint8_t       label,
                       unsigned char out[crypto_stream_chacha20_NONCEBYTES])
{
    // 8-byte ChaCha20 nonce layout (little-endian):
    //   byte 0:     label (0 = syndrome mask, 1 = interleaver)
    //   byte 1:     share index (n_shares <= 255, see Cauchy precond.)
    //   bytes 2..7: block index (6 bytes ~ 2^48, far above any payload)
    std::memset(out, 0, crypto_stream_chacha20_NONCEBYTES);
    out[0] = label;
    out[1] = (uint8_t)(share_idx & 0xFF);
    for (int i = 0; i < 6; ++i)
        out[2 + i] = (uint8_t)((block_idx >> (i * 8)) & 0xFF);
}

void prepare_chacha_key(const std::vector<uint8_t>& key,
                        unsigned char out[crypto_stream_chacha20_KEYBYTES])
{
    if (key.size() != NRPC_SESSION_KEY_BYTES)
        throw std::invalid_argument(
            "KeyedConcealer: session key must be 32 bytes");
    std::memcpy(out, key.data(), NRPC_SESSION_KEY_BYTES);
}

} // anonymous namespace

KeyedConcealer::KeyedConcealer(int block_length_bits) : N_(block_length_bits) {
    if (N_ <= 0)
        throw std::invalid_argument("KeyedConcealer: N must be > 0");
}

void KeyedConcealer::mask_bits(const std::vector<uint8_t>& key,
                               uint32_t                    share_idx,
                               size_t                      block_idx,
                               std::vector<int>&           mask_out) const
{
    const size_t n_bytes = (size_t)((N_ + 7) / 8);
    std::vector<uint8_t> ks(n_bytes);

    unsigned char chacha_key[crypto_stream_chacha20_KEYBYTES];
    prepare_chacha_key(key, chacha_key);
    unsigned char nonce[crypto_stream_chacha20_NONCEBYTES];
    make_chacha_nonce(share_idx, block_idx, /*label=*/0, nonce);

    crypto_stream_chacha20(ks.data(), ks.size(), nonce, chacha_key);

    mask_out.assign((size_t)N_, 0);
    for (int i = 0; i < N_; ++i)
        mask_out[i] = (ks[(size_t)(i / 8)] >> (i % 8)) & 1;
}

void KeyedConcealer::permutation(const std::vector<uint8_t>& key,
                                 uint32_t                    share_idx,
                                 size_t                      block_idx,
                                 std::vector<size_t>&        perm_out) const
{
    // 4 bytes per FY step with a tiny rejection rate (m <= N <= ~65k,
    // rejection prob = (2^32 mod m)/2^32 < m/2^32 < 2^-17). 5*N bytes
    // is overwhelmingly sufficient.
    const size_t buf_size = 5 * (size_t)N_ + 64;
    std::vector<uint8_t> ks(buf_size);

    unsigned char chacha_key[crypto_stream_chacha20_KEYBYTES];
    prepare_chacha_key(key, chacha_key);
    unsigned char nonce[crypto_stream_chacha20_NONCEBYTES];
    make_chacha_nonce(share_idx, block_idx, /*label=*/1, nonce);

    crypto_stream_chacha20(ks.data(), ks.size(), nonce, chacha_key);

    perm_out.resize((size_t)N_);
    std::iota(perm_out.begin(), perm_out.end(), (size_t)0);

    size_t ks_pos = 0;
    for (size_t i = (size_t)N_ - 1; i >= 1; --i) {
        const uint32_t m    = (uint32_t)(i + 1);
        const uint64_t span = (uint64_t)1 << 32;
        // 64-bit threshold so that when m divides 2^32 (e.g. m=2048),
        // threshold == 2^32 and every uint32_t draw is accepted —
        // avoiding the integer-truncation trap of `(uint32_t)2^32 == 0`.
        const uint64_t threshold = span - (span % m);
        uint32_t v;
        while (true) {
            if (ks_pos + 4 > ks.size())
                throw std::runtime_error(
                    "KeyedConcealer::permutation: ChaCha20 buffer exhausted "
                    "(internal invariant violated)");
            v = (uint32_t)ks[ks_pos]
              | ((uint32_t)ks[ks_pos + 1] << 8)
              | ((uint32_t)ks[ks_pos + 2] << 16)
              | ((uint32_t)ks[ks_pos + 3] << 24);
            ks_pos += 4;
            if ((uint64_t)v < threshold)
                break;
        }
        const size_t j = (size_t)(v % m);
        std::swap(perm_out[i], perm_out[j]);
    }
}

void KeyedConcealer::conceal_bits(const int*                  codeword_bits,
                                  int*                        concealed_bits_out,
                                  const std::vector<uint8_t>& key,
                                  uint32_t                    share_idx,
                                  size_t                      block_idx) const
{
    std::vector<int>    mask;
    std::vector<size_t> perm;
    mask_bits  (key, share_idx, block_idx, mask);
    permutation(key, share_idx, block_idx, perm);

    // masked := codeword XOR mask
    // concealed[i] = masked[perm[i]]
    for (int i = 0; i < N_; ++i) {
        const size_t src = perm[(size_t)i];
        if (src >= (size_t)N_)
            throw std::runtime_error("KeyedConcealer::conceal_bits: perm idx OOB");
        concealed_bits_out[i] = codeword_bits[src] ^ mask[src];
    }
}

void KeyedConcealer::reveal_bits(const int*                  concealed_bits,
                                 int*                        canonical_bits_out,
                                 const std::vector<uint8_t>& key,
                                 uint32_t                    share_idx,
                                 size_t                      block_idx) const
{
    std::vector<int>    mask;
    std::vector<size_t> perm;
    mask_bits  (key, share_idx, block_idx, mask);
    permutation(key, share_idx, block_idx, perm);

    // inverse permutation: canonical[perm[i]] = concealed[i]
    // then unmask: canonical ^= mask
    std::vector<int> canonical((size_t)N_, 0);
    for (int i = 0; i < N_; ++i) {
        const size_t dst = perm[(size_t)i];
        if (dst >= (size_t)N_)
            throw std::runtime_error("KeyedConcealer::reveal_bits: perm idx OOB");
        canonical[dst] = concealed_bits[i];
    }
    for (int i = 0; i < N_; ++i)
        canonical_bits_out[i] = canonical[i] ^ mask[i];
}

} // namespace detail
} // namespace nrpc
