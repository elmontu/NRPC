#include "polar_worker.hpp"
#include "keyed_concealer.hpp"

#include <aff3ct.hpp>

#include <stdexcept>

namespace nrpc {
namespace detail {

PolarWorker::PolarWorker(int n, int k, int list_size,
                         const std::vector<bool>& frozen_bits)
    : N_(n), K_phy_(k)
{
    using namespace aff3ct;

    if (list_size <= 0 || (list_size & (list_size - 1)) != 0)
        throw std::invalid_argument(
            "PolarWorker: list_size must be a positive power of two");

    const int crc_bits = 32;
    K_info_ = K_phy_ - crc_bits;
    if (K_info_ <= 0)
        throw std::runtime_error("PolarWorker: invalid K_info");

    // CRC factory
    factory::CRC p_crc;
    p_crc.type = "32-GZIP";
    p_crc.K    = K_info_;
    crc_       = p_crc.build<int>();

    // Encoder factory
    factory::Encoder_polar p_enc;
    p_enc.K          = K_phy_;
    p_enc.N_cw       = N_;
    p_enc.type       = "POLAR";
    p_enc.systematic = true;
    encoder_         = p_enc.build(frozen_bits);

    // Decoder factory (CA-SCL)
    factory::Decoder_polar p_dec;
    p_dec.K          = K_phy_;
    p_dec.N_cw       = N_;
    p_dec.type       = "SCL";
    p_dec.implem     = "FAST";
    p_dec.L          = list_size;
    p_dec.systematic = true;
    decoder_         = p_dec.build(frozen_bits, crc_);

    u_k_info_.resize(K_info_);
    u_k_phy_.resize(K_phy_);
    x_n_.resize(N_);
    v_k_phy_.resize(K_phy_);
    y_n_.resize(N_);
}

PolarWorker::~PolarWorker() {
    // Partial cleanup. We can safely `delete crc_` (factory builds it as
    // `new module::CRC_polynomial<B>(...)`, virtual dtor, clean release).
    //
    // We CANNOT delete `encoder_` or `decoder_` against AFF3CT 4.1.0 +
    // streampu: both crash at exit with `free(): invalid size`. Bisected
    // (delete crc alone: OK; +encoder: crash; +decoder: crash). The
    // diagnosis is most likely a heap-corruption interaction between the
    // streampu Stateful base destructor and the static-aff3ct.a build
    // we link against — not a virtual-dispatch issue.
    //
    // The remaining leak is bounded by `n_shares × #codecs constructed`.
    // Documented in README under "Known limitations".
    delete crc_;
}

void PolarWorker::encode_buffer(const uint8_t*              input,
                                size_t                      n_blocks,
                                uint8_t*                    output,
                                const std::vector<uint8_t>& key,
                                uint32_t                    share_idx)
{
    const int bytes_in  = K_info_ / 8;
    const int bytes_out = N_ / 8;

    if (bytes_in <= 0 || bytes_out <= 0)
        throw std::runtime_error("encode_buffer: invalid bytes_in/out");
    if ((int)u_k_info_.size() != K_info_ || (int)u_k_phy_.size() != K_phy_ ||
        (int)x_n_.size() != N_)
        throw std::runtime_error("encode_buffer: buffer size mismatch");

    KeyedConcealer concealer(N_);
    std::vector<int> concealed(N_);

    for (size_t b = 0; b < n_blocks; ++b) {
        const uint8_t* chunk = input + b * (size_t)bytes_in;

        // 1. Load info bits
        std::fill(u_k_info_.begin(), u_k_info_.end(), 0);
        for (int i = 0; i < bytes_in; ++i) {
            uint8_t c = chunk[i];
            for (int j = 0; j < 8; ++j) {
                int bit_idx = i * 8 + j;
                if (bit_idx < K_info_)
                    u_k_info_[bit_idx] = (c >> (7 - j)) & 1;
            }
        }

        // 2. CRC + Polar encode
        crc_->build(u_k_info_, u_k_phy_);
        if ((int)u_k_phy_.size() != K_phy_)
            throw std::runtime_error("encode_buffer: u_k_phy size mismatch");

        encoder_->encode(u_k_phy_, x_n_);
        if ((int)x_n_.size() != N_)
            throw std::runtime_error("encode_buffer: x_n size mismatch");

        // 3. Conceal: keyed mask + keyed interleaver.
        concealer.conceal_bits(x_n_.data(), concealed.data(),
                               key, share_idx, b);

        // 4. Pack bits -> bytes
        uint8_t* out_ptr = output + b * (size_t)bytes_out;
        for (int i = 0; i < bytes_out; ++i) {
            uint8_t byte = 0;
            for (int j = 0; j < 8; ++j) {
                int bit_idx = i * 8 + j;
                if (bit_idx < N_ && concealed[bit_idx])
                    byte |= (uint8_t)(1u << (7 - j));
            }
            out_ptr[i] = byte;
        }
    }
}

void PolarWorker::decode_buffer(const uint8_t*              input,
                                size_t                      n_blocks,
                                uint8_t*                    output,
                                const std::vector<uint8_t>& key,
                                uint32_t                    share_idx)
{
    const int bytes_in  = N_ / 8;
    const int bytes_out = K_info_ / 8;

    if (bytes_in <= 0 || bytes_out <= 0)
        throw std::runtime_error("decode_buffer: invalid bytes_in/out");
    if ((int)y_n_.size() != N_ || (int)v_k_phy_.size() != K_phy_)
        throw std::runtime_error("decode_buffer: buffer size mismatch");

    KeyedConcealer concealer(N_);
    std::vector<int> received(N_);
    std::vector<int> canonical(N_);

    for (size_t b = 0; b < n_blocks; ++b) {
        const uint8_t* chunk = input + b * (size_t)bytes_in;

        // 1. Unpack bytes -> concealed bits
        for (int i = 0; i < bytes_in; ++i) {
            uint8_t c = chunk[i];
            for (int j = 0; j < 8; ++j) {
                int bit_idx = i * 8 + j;
                if (bit_idx < N_)
                    received[bit_idx] = (c >> (7 - j)) & 1;
            }
        }

        // 2. Reveal: inverse permutation + unmask.
        //    The share index passed here must be the one DECLARED in
        //    the share's header (paper Alg.3 line 7); the decoder
        //    upstream in RobustNRPC::decode is responsible for
        //    threading the correct id through.
        concealer.reveal_bits(received.data(), canonical.data(),
                              key, share_idx, b);

        // 3. Produce LLRs from canonical (hard-decision ±4).
        for (int i = 0; i < N_; ++i)
            y_n_[i] = (canonical[i] == 0) ? 4.0f : -4.0f;

        // 4. Polar SCL decode.
        decoder_->decode_siho(y_n_, v_k_phy_);

        // 5. Pack info bits -> bytes
        uint8_t* out_ptr = output + b * (size_t)bytes_out;
        for (int i = 0; i < bytes_out; ++i) {
            uint8_t byte = 0;
            for (int j = 0; j < 8; ++j) {
                int bit_idx = i * 8 + j;
                if (bit_idx < K_info_ && v_k_phy_[bit_idx] != 0)
                    byte |= (uint8_t)(1u << (7 - j));
            }
            out_ptr[i] = byte;
        }
    }
}

} // namespace detail
} // namespace nrpc
