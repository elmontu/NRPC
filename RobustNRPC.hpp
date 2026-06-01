#ifndef ROBUST_NRPC_HPP
#define ROBUST_NRPC_HPP

#include <vector>
#include <cstdint>
#include <memory>
#include <utility>

// Implementation-detail classes defined in src/internal/.
// Forward-declared so the public header doesn't need their definitions.
namespace nrpc { namespace detail {
class PolarWorker;
class NRPCThreadPool;
} } // namespace nrpc::detail

class RobustNRPC {
private:
    int n_shares;
    int k_recon;   // reconstruction threshold (paper: k)
    int t1;        // privacy threshold (paper: t_1)
    int polar_n;
    int polar_k;
    int list_size;

    // Long-term master secret (paper §3.2). Held by the codec; never written
    // to a share. Per-payload session keys are derived via
    //     K = BLAKE2b(nonce, key = master_key_)
    // and only those are passed to encode_buffer/xor_encrypt.
    std::vector<uint8_t> master_key_;
    // Polar-code construction design SNR (Eb/N0 in dB).
    double eb_n0_db_;

    std::vector<bool> frozen_bits;
    std::vector<std::vector<uint8_t>> G;

    // RAII pool — one PolarWorker per share.
    std::vector<std::unique_ptr<nrpc::detail::PolarWorker>> worker_pool;

    // Internal thread pool used by encode/decode fan-out. Declared
    // AFTER worker_pool so it is destroyed FIRST — pool threads can
    // safely reference workers during their lifetime.
    std::unique_ptr<nrpc::detail::NRPCThreadPool> pool_;

    // GF(2^8) arithmetic + AVX2 MAC lives in src/internal/gf256.hpp; the
    // public RobustNRPC class no longer needs to expose it.

    uint16_t compute_crc16(const std::vector<uint8_t>& data);
    std::vector<uint8_t> protect_header(const std::vector<uint8_t>& header);
    std::vector<uint8_t> recover_header(const std::vector<uint8_t>& protected_header);
    // Header masking via ChaCha20. `share_idx` is folded into the nonce so
    // every share gets an independent keystream; without this, XORing two
    // encrypted headers cancels the keystream and leaks id_i ⊕ id_j.
    std::vector<uint8_t> prg_mask(const std::vector<uint8_t>& data,
                                  const std::vector<uint8_t>& key,
                                  uint32_t                    share_idx);
    std::vector<uint8_t> derive_session_key(const std::vector<uint8_t>& nonce);

public:
    // If master_key is empty (the default), a fresh random one is generated
    // at construction time and kept inside the codec — convenient for tests.
    // Production callers should pass an externally-managed master.
    // Parameters (paper notation):
    //   n         = number of shares produced by encode()
    //   t1        = privacy threshold (information-theoretic up to t1 shares)
    //   k_recon   = reconstruction threshold (any k_recon shares recover the
    //               secret); k_recon must be > t1
    //   polar_n   = polar block length N
    //   polar_k   = polar info+CRC bit count K_phy
    //   list_size = CA-SCL list size L_dec (power of two, default 8)
    //   master_key = long-term master secret; if empty, a fresh random one
    //               is generated at construction (test mode).
    RobustNRPC(int n, int t1, int k_recon, int polar_n, int polar_k,
               int list_size = 8,
               const std::vector<uint8_t>& master_key = {},
               double eb_n0_db = 2.5);
    ~RobustNRPC();

    // Non-copyable: worker_pool and pool_ hold unique resources.
    RobustNRPC(const RobustNRPC&)            = delete;
    RobustNRPC& operator=(const RobustNRPC&) = delete;

    // Movable: all members are move-friendly. After a move, the source's
    // master_key_ is empty so its dtor skips the sodium_memzero.
    RobustNRPC(RobustNRPC&&)            = default;
    RobustNRPC& operator=(RobustNRPC&&) = default;

    // Returns (shares, nonce). The nonce is public and must be stored
    // alongside the shares — `decode` re-derives the session key from it.
    std::pair<std::vector<std::vector<uint8_t>>, std::vector<uint8_t>>
    encode(const std::vector<uint8_t>& secret);

    // Explicit-nonce form (caller supplies a unique nonce per payload).
    std::vector<std::vector<uint8_t>>
    encode(const std::vector<uint8_t>& secret,
           const std::vector<uint8_t>& nonce);

    std::vector<uint8_t> decode(const std::vector<std::vector<uint8_t>>& shares,
                                const std::vector<uint8_t>& nonce);
};

#endif