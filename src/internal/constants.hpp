#ifndef NRPC_INTERNAL_CONSTANTS_HPP
#define NRPC_INTERNAL_CONSTANTS_HPP

#include <cstddef>

namespace nrpc {
namespace detail {

// ===== File-scope constants =====
// NRPC_NONCE_BYTES is the PUBLIC per-payload nonce input to the
// BLAKE2b session-key KDF (paper §3.2). The INTERNAL ChaCha20 nonce
// is 8 bytes and is constructed per-stream from (label, share_idx,
// block_idx) — see KeyedConcealer::make_chacha_nonce.
constexpr size_t NRPC_NONCE_BYTES            = 16;
constexpr size_t NRPC_SESSION_KEY_BYTES      = 32;
constexpr size_t NRPC_HEADER_BYTES           = 16;
constexpr size_t NRPC_HEADER_USED_BYTES      = 11;
constexpr size_t NRPC_HEADER_PROTECTED_BYTES = NRPC_HEADER_BYTES * 3;
constexpr int    NRPC_INTERNAL_CRC_BITS      = 32;

} // namespace detail
} // namespace nrpc

#endif // NRPC_INTERNAL_CONSTANTS_HPP
