#ifndef NRPC_INTERNAL_POLAR_WORKER_HPP
#define NRPC_INTERNAL_POLAR_WORKER_HPP

#include <cstddef>
#include <cstdint>
#include <vector>

// Forward-declare AFF3CT pointer types to avoid leaking <aff3ct.hpp>
// into every translation unit that includes this header. The pointers
// themselves are opaque to callers; only polar_worker.cpp touches them.
namespace aff3ct {
namespace module {
template<typename B> class CRC;
template<typename B> class Encoder_polar;
template<typename B, typename F> class Decoder_SIHO;
} // namespace module
} // namespace aff3ct

namespace nrpc {
namespace detail {

// PolarWorker — one per share. Owns the AFF3CT CRC + Encoder_polar +
// Decoder_SIHO factory instances and a set of pre-allocated scratch
// buffers. encode_buffer / decode_buffer apply the polar code and
// delegate the cryptographic concealment (keyed mask + interleaver)
// to a KeyedConcealer constructed locally.
class PolarWorker {
public:
    PolarWorker(int n, int k, int list_size,
                const std::vector<bool>& frozen_bits);
    ~PolarWorker();

    PolarWorker(const PolarWorker&)            = delete;
    PolarWorker& operator=(const PolarWorker&) = delete;

    void encode_buffer(const uint8_t*              input,
                       size_t                      n_blocks,
                       uint8_t*                    output,
                       const std::vector<uint8_t>& key,
                       uint32_t                    share_idx);

    void decode_buffer(const uint8_t*              input,
                       size_t                      n_blocks,
                       uint8_t*                    output,
                       const std::vector<uint8_t>& key,
                       uint32_t                    share_idx);

    int N()      const { return N_; }
    int K_phy()  const { return K_phy_; }
    int K_info() const { return K_info_; }

private:
    int N_      = 0;
    int K_phy_  = 0; // physical bits (with CRC)
    int K_info_ = 0; // information bits (without CRC)

    aff3ct::module::CRC<int>*                 crc_     = nullptr;
    aff3ct::module::Encoder_polar<int>*       encoder_ = nullptr;
    aff3ct::module::Decoder_SIHO<int, float>* decoder_ = nullptr;

    std::vector<int>   u_k_info_, u_k_phy_, x_n_, v_k_phy_;
    std::vector<float> y_n_;
};

} // namespace detail
} // namespace nrpc

#endif // NRPC_INTERNAL_POLAR_WORKER_HPP
