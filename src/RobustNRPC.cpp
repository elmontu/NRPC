// ============================================================================
// RobustNRPC — public class implementation.
//
// The library has been split into focused internal modules under
// src/internal/. This file owns only the RobustNRPC class itself:
// constructor, destructor, encode/decode, and the header / KDF helpers.
// Internal helpers live in:
//   internal/constants.hpp        — file-scope sizes
//   internal/gf256.{hpp,cpp}      — GF(2^8) tables + AVX2/scalar MAC
//   internal/keyed_concealer.{hpp,cpp}
//                                 — keyed mask + keyed interleaver bridge
//   internal/thread_pool.{hpp,cpp} — fan-out for encode/decode
//   internal/polar_worker.{hpp,cpp} — AFF3CT-facing per-share polar codec
// ============================================================================

#include "RobustNRPC.hpp"

#include "internal/constants.hpp"
#include "internal/gf256.hpp"
#include "internal/polar_worker.hpp"
#include "internal/thread_pool.hpp"

#include <aff3ct.hpp>
#include <sodium.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <future>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

// Bring the detail namespace into scope; this file is the only place the
// public class meets internal helpers, so the using-directive is local to
// this translation unit.
using nrpc::detail::NRPC_NONCE_BYTES;
using nrpc::detail::NRPC_SESSION_KEY_BYTES;
using nrpc::detail::NRPC_HEADER_BYTES;
using nrpc::detail::NRPC_HEADER_USED_BYTES;
using nrpc::detail::NRPC_HEADER_PROTECTED_BYTES;
using nrpc::detail::NRPC_INTERNAL_CRC_BITS;
using nrpc::detail::gf;
using nrpc::detail::gf256_madd;
using nrpc::detail::PolarWorker;
using nrpc::detail::NRPCThreadPool;

RobustNRPC::RobustNRPC(int n, int t1_in, int k_recon_in,
                       int polar_n_, int polar_k_,
                       int list_size_,
                       const std::vector<uint8_t>& master_key,
                       double eb_n0_db)
    : n_shares(n)
    , k_recon(k_recon_in)
    , t1(t1_in)
    , polar_n(polar_n_)
    , polar_k(polar_k_)
    , list_size(list_size_)
    , master_key_(master_key)
    , eb_n0_db_(eb_n0_db)
{
    // Ramp soundness (paper §4): k_recon must exceed t1 by at least 1 for
    // privacy + reconstruction to coexist, and ≥ 2t1 is required for the
    // standard "k random + (k - t_1) info" ramp construction.
    if (k_recon < 2 * t1)
        throw std::invalid_argument(
            "RobustNRPC: k_recon must be >= 2 * t1 (ramp soundness)");
    if (n < 1)
        throw std::invalid_argument("RobustNRPC: n must be >= 1");
    if (k_recon < 1)
        throw std::invalid_argument("RobustNRPC: k_recon must be >= 1");
    if (k_recon > n)
        throw std::invalid_argument(
            "RobustNRPC: k_recon must be <= n (reconstruction would need more shares than exist)");
    // Cauchy generator over GF(2^8): we use x_i = i and y_j = n + j as the
    // distinct evaluation points. Both sequences must be < 256 to lie in
    // GF(2^8); otherwise the (uint8_t) cast wraps mod 256 and the matrix
    // is no longer Cauchy (silent collision into singular submatrices).
    if (n + k_recon > 256)
        throw std::runtime_error(
            "RobustNRPC: n + k_recon must be <= 256 (Cauchy/GF(2^8) bound)");

    if (polar_n <= 0 || (polar_n & (polar_n - 1)) != 0)
        throw std::invalid_argument("RobustNRPC: polar_n must be a positive power of two");
    if (!(NRPC_INTERNAL_CRC_BITS < polar_k && polar_k < polar_n))
        throw std::invalid_argument("RobustNRPC: NRPC_INTERNAL_CRC_BITS < polar_k < polar_n violated");
    if (t1 < 0)
        throw std::invalid_argument("RobustNRPC: t1 must be non-negative");

    // master_key, if supplied, must be 32 bytes (the BLAKE2b key length used
    // by derive_session_key). Empty means "auto-generate".
    if (!master_key_.empty() && master_key_.size() != crypto_generichash_KEYBYTES)
        throw std::invalid_argument(
            "RobustNRPC: master_key, if supplied, must be 32 bytes");

    if (sodium_init() < 0)
        throw std::runtime_error("RobustNRPC: libsodium init failed");

    // If no master was supplied, generate one with libsodium's CSPRNG.
    // std::random_device is unreliable on some MinGW configurations (was
    // historically deterministic) — for a key on which all confidentiality
    // ultimately rests, randombytes_buf is the only acceptable source.
    if (master_key_.empty()) {
        master_key_.resize(crypto_generichash_KEYBYTES); // 32 bytes
        randombytes_buf(master_key_.data(), master_key_.size());
    }

    // Polar construction
    float R     = (float)polar_k / (float)polar_n;
    float eb_n0 = std::pow(10.0f, (float)eb_n0_db_ / 10.0f);
    float sigma = 1.0f / std::sqrt(2.0f * R * eb_n0);

    aff3ct::tools::Sigma<float>                   noise(sigma);
    aff3ct::tools::Frozenbits_generator_GA_Arikan fb_gen(polar_k, polar_n);
    fb_gen.set_noise(noise);

    frozen_bits.resize(polar_n);
    fb_gen.generate(frozen_bits);

    // MDS (Cauchy) generator G[n_shares][k_recon]
    G.resize(n_shares, std::vector<uint8_t>(k_recon));
    for (int i = 0; i < n_shares; ++i) {
        for (int j = 0; j < k_recon; ++j) {
            uint8_t val = gf().add((uint8_t)i, (uint8_t)(n_shares + j));
            G[i][j]     = gf().inv(val);
        }
    }

    // Polar worker pool (one per share). unique_ptr provides RAII so a
    // partial construction (e.g. AFF3CT factory failure on worker N-1)
    // automatically frees prior workers via vector destruction.
    worker_pool.reserve(n_shares);
    for (int i = 0; i < n_shares; ++i) {
        worker_pool.emplace_back(
            new PolarWorker(polar_n, polar_k, list_size, frozen_bits));
    }

    const unsigned hw     = std::thread::hardware_concurrency();
    const size_t   n_pool = std::min((size_t)n_shares,
                                     hw > 0 ? (size_t)hw : (size_t)1);
    pool_.reset(new NRPCThreadPool(n_pool));
}

RobustNRPC::~RobustNRPC()
{
    // worker_pool unique_ptrs destruct their PolarWorker objects automatically.

    // Zero the master key before its storage is freed. sodium_memzero is
    // guaranteed not to be optimised away (unlike a plain memset).
    if (!master_key_.empty())
        sodium_memzero(master_key_.data(), master_key_.size());
}

// CRC16 over share payload (for validity)
uint16_t RobustNRPC::compute_crc16(const std::vector<uint8_t>& data)
{
    uint16_t crc = 0xFFFF;
    for (uint8_t byte : data) {
        crc ^= (uint16_t(byte) << 8);
        for (int i = 0; i < 8; ++i) {
            if (crc & 0x8000)
                crc = (uint16_t)((crc << 1) ^ 0x1021);
            else
                crc <<= 1;
        }
    }
    return crc;
}

// Per-payload session-key derivation. K = BLAKE2b(nonce, key=K_master).
// Implements paper §3.2: K_master never leaves the codec, K is derived
// per payload from a (public) nonce.
std::vector<uint8_t>
RobustNRPC::derive_session_key(const std::vector<uint8_t>& nonce)
{
    if (master_key_.empty())
        throw std::runtime_error("derive_session_key: master key not initialised");

    std::vector<uint8_t> out(NRPC_SESSION_KEY_BYTES);
    crypto_generichash(out.data(), out.size(),
                       nonce.data(), nonce.size(),
                       master_key_.data(), master_key_.size());
    return out;
}

// Mask `data` with PRG(K, |data|), matching paper Algorithm 2 line 8 /
// Algorithm 3 line 2. ChaCha20 keyed by the 32-byte session key; share_idx
// is folded into the 8-byte nonce so each share gets an independent
// keystream. The label byte (=2) keeps this domain-separated from the
// syndrome-mask and permutation streams used inside KeyedConcealer
// (labels 0 and 1).
std::vector<uint8_t>
RobustNRPC::prg_mask(const std::vector<uint8_t>& data,
                    const std::vector<uint8_t>& key,
                    uint32_t                    share_idx)
{
    if (key.size() != NRPC_SESSION_KEY_BYTES)
        throw std::runtime_error("prg_mask: key must be 32 bytes");

    unsigned char chacha_key[crypto_stream_chacha20_KEYBYTES] = {0};
    std::memcpy(chacha_key, key.data(), NRPC_SESSION_KEY_BYTES);

    unsigned char nonce[crypto_stream_chacha20_NONCEBYTES] = {0};
    nonce[0] = 2;                                       // header label
    nonce[1] = (uint8_t)(share_idx & 0xFF);             // share index
    // bytes 2..7 stay zero — there's only one header per share.

    std::vector<uint8_t> out(data.size());
    if (!data.empty()) {
        crypto_stream_chacha20_xor(out.data(),
                                   data.data(),
                                   data.size(),
                                   nonce,
                                   chacha_key);
    }
    return out;
}

std::vector<uint8_t> RobustNRPC::protect_header(const std::vector<uint8_t>& header)
{
    std::vector<uint8_t> protected_h;
    protected_h.reserve(header.size() * 3);
    for (auto b : header) {
        protected_h.push_back(b);
        protected_h.push_back(b);
        protected_h.push_back(b);
    }
    return protected_h;
}

// Returns the majority-decoded header, or an empty vector if the protected
// header is too far from any valid Rep_3 codeword. Implements the
// fast-path rejection of Algorithm 3 line 3.
std::vector<uint8_t> RobustNRPC::recover_header(const std::vector<uint8_t>& protected_h)
{
    std::vector<uint8_t> header;
    header.reserve(protected_h.size() / 3);

    size_t no_majority = 0;
    size_t total_trips = 0;

    for (size_t i = 0; i + 2 < protected_h.size(); i += 3) {
        uint8_t a = protected_h[i];
        uint8_t b = protected_h[i + 1];
        uint8_t c = protected_h[i + 2];
        ++total_trips;
        if (a == b || a == c)
            header.push_back(a);
        else if (b == c)
            header.push_back(b);
        else {
            ++no_majority;
            header.push_back(a); // arbitrary; will be overruled by the gate below
        }
    }

    // Reject if the protected header is too far from any Rep_3 codeword.
    // Threshold: "more than 25% of triplets failed the majority test"
    // (no_majority * 4 >= total_trips). Tighter than the original 50%
    // bound — false-accept rate for random forgeries is still
    // 2^{-Theta(triplets)} while staying well within realistic channel-
    // noise tolerance.
    if (no_majority * 4 >= total_trips)
        return {};

    // Reject if any unused header bytes are non-zero (malicious tampering indicator)
    for (size_t i = NRPC_HEADER_USED_BYTES; i < NRPC_HEADER_BYTES && i < header.size(); ++i) {
        if (header[i] != 0)
            return {};
    }

    return header;
}

// -------------------------
// ENCODE
// -------------------------
// Convenience form: caller doesn't manage nonces. We pick a fresh 16-byte
// random nonce, encode under K = KDF(master, nonce), and return the nonce
// alongside the shares so the caller can re-derive K at decode time.
std::pair<std::vector<std::vector<uint8_t>>, std::vector<uint8_t>>
RobustNRPC::encode(const std::vector<uint8_t>& secret)
{
    std::vector<uint8_t> nonce(NRPC_NONCE_BYTES);
    randombytes_buf(nonce.data(), nonce.size());
    auto shares = encode(secret, nonce);
    return {std::move(shares), std::move(nonce)};
}

// Explicit-nonce form. Caller is responsible for nonce uniqueness per
// (master_key_, payload) pair.
std::vector<std::vector<uint8_t>>
RobustNRPC::encode(const std::vector<uint8_t>& secret,
                   const std::vector<uint8_t>& nonce)
{
    const uint32_t secret_len = (uint32_t)secret.size();

    if (nonce.size() != NRPC_NONCE_BYTES)
        throw std::runtime_error("encode: nonce must be 16 bytes");

    // Per-payload session key K = KDF(master_key_, nonce). Paper §3.2.
    std::vector<uint8_t> key = derive_session_key(nonce);

    // -------------------------------------------------------------------
    // Ramp layout (paper Lemma 1, fixed).
    //
    // The MDS reshape is k_recon rows × chunk_size columns; each *column*
    // is the F^k argument to G. For information-theoretic privacy against
    // any coalition of size ≤ t_1, every column must contain t_1 uniform
    // random symbols. We satisfy this by filling the last t_1 rows of the
    // reshape entirely with fresh random bytes — so every column has its
    // own t_1 independent random entries.
    // -------------------------------------------------------------------
    const int k_info_bits = polar_k - NRPC_INTERNAL_CRC_BITS;
    if (k_info_bits <= 0)
        throw std::runtime_error("encode: invalid k_info_bits");
    const int bytes_per_block = k_info_bits / 8;

    const int rows_for_data = k_recon - t1;
    if (rows_for_data <= 0)
        throw std::runtime_error(
            "encode: k_recon must be greater than t1");

    // chunk_size = bytes per row, large enough to hold ⌈|s| / rows_for_data⌉
    // and a multiple of bytes_per_block so the polar pipeline aligns.
    int chunk_size = rows_for_data > 0
        ? (int)((secret.size() + (size_t)rows_for_data - 1) /
                (size_t)rows_for_data)
        : 0;
    if (chunk_size <= 0)
        chunk_size = bytes_per_block;
    if (chunk_size % bytes_per_block != 0)
        chunk_size += bytes_per_block - (chunk_size % bytes_per_block);

    const size_t padded_size = (size_t)chunk_size * (size_t)k_recon;
    std::vector<uint8_t> padded_data(padded_size, 0);

    // First rows_for_data rows hold the secret (zero-padded if it doesn't
    // fill them exactly).
    if (!secret.empty())
        std::memcpy(padded_data.data(), secret.data(), secret.size());

    // Last t1 rows are filled with fresh randomness — one random
    // entry per column per such row gives t_1 random entries per column.
    if (t1 > 0) {
        const size_t pad_offset = (size_t)rows_for_data * (size_t)chunk_size;
        const size_t pad_bytes  = (size_t)t1 * (size_t)chunk_size;
        randombytes_buf(padded_data.data() + pad_offset, pad_bytes);
    }

    // 3. MDS encoding (mds_shares[i] = sum_j G[i][j] · padded_data[j])
    //    AVX2 PSHUFB inner loop via gf256_madd; falls back to scalar when
    //    __AVX2__ is not defined at compile time (e.g., portable builds).
    std::vector<std::vector<uint8_t>> mds_shares(
        n_shares, std::vector<uint8_t>((size_t)chunk_size, 0));

    for (int i = 0; i < n_shares; ++i) {
        std::vector<uint8_t> lo_tabs(16 * (size_t)k_recon);
        std::vector<uint8_t> hi_tabs(16 * (size_t)k_recon);
        for (int j = 0; j < k_recon; ++j) {
            uint8_t        coeff = G[i][j];
            uint8_t* const lo    = lo_tabs.data() + (size_t)j * 16;
            uint8_t* const hi    = hi_tabs.data() + (size_t)j * 16;
            for (int b = 0; b < 16; ++b) {
                lo[b] = gf().mul_slow(coeff, (uint8_t)b);
                hi[b] = gf().mul_slow(coeff, (uint8_t)(b << 4));
            }
        }

        uint8_t*       out_ptr = mds_shares[i].data();
        const uint8_t* in_ptr  = padded_data.data();

        for (int j = 0; j < k_recon; ++j) {
            gf256_madd(out_ptr,
                       in_ptr + (size_t)j * (size_t)chunk_size,
                       (size_t)chunk_size,
                       lo_tabs.data() + (size_t)j * 16,
                       hi_tabs.data() + (size_t)j * 16);
        }
    }

    // 4. Polar encoding per share (parallel via the thread pool)
    std::vector<std::vector<uint8_t>> final_shares(n_shares);
    std::vector<std::future<void>>    tasks;

    const uint32_t chunk_size_u32 = (uint32_t)chunk_size;
    const int      cw_bytes       = polar_n / 8;
    const int      num_blocks     = chunk_size / bytes_per_block;

    for (int i = 0; i < n_shares; ++i) {
        tasks.push_back(pool_->submit(
            [this, i, &mds_shares, &final_shares, &key,
             chunk_size_u32, bytes_per_block, secret_len,
             cw_bytes, num_blocks]() {
                uint16_t crc = compute_crc16(mds_shares[i]);

                PolarWorker* worker = worker_pool[i].get();

                std::vector<uint8_t> codeword(
                    (size_t)num_blocks * (size_t)cw_bytes);

                worker->encode_buffer(mds_shares[i].data(),
                                      (size_t)num_blocks,
                                      codeword.data(),
                                      key,
                                      (uint32_t)i);

                // Header: [len, chunk_size, crc, id, ...]
                std::vector<uint8_t> header(NRPC_HEADER_BYTES, 0);
                header[0] = (secret_len >> 24) & 0xFF;
                header[1] = (secret_len >> 16) & 0xFF;
                header[2] = (secret_len >> 8) & 0xFF;
                header[3] = (uint8_t)secret_len;
                header[4] = (chunk_size_u32 >> 24) & 0xFF;
                header[5] = (chunk_size_u32 >> 16) & 0xFF;
                header[6] = (chunk_size_u32 >> 8) & 0xFF;
                header[7] = (uint8_t)chunk_size_u32;
                header[8] = (crc >> 8) & 0xFF;
                header[9] = (uint8_t)crc;
                header[10] = (uint8_t)i;

                auto protected_h = protect_header(header);
                auto encrypted_h = prg_mask(protected_h, key, (uint32_t)i);

                final_shares[i] = std::move(encrypted_h);
                final_shares[i].insert(final_shares[i].end(),
                                       codeword.begin(),
                                       codeword.end());
            }));
    }

    // get() rethrows any exception that escaped a worker — otherwise an
    // OOM or AFF3CT failure would silently produce a broken share.
    for (auto& t : tasks)
        t.get();

    return final_shares;
}

// -------------------------
// DECODE
// -------------------------
// Re-derives the session key from the master and caller-supplied nonce.
std::vector<uint8_t>
RobustNRPC::decode(const std::vector<std::vector<uint8_t>>& shares,
                   const std::vector<uint8_t>&              nonce)
{
    if (nonce.size() != NRPC_NONCE_BYTES)
        throw std::runtime_error("decode: nonce must be 16 bytes");
    const std::vector<uint8_t> key = derive_session_key(nonce);

    if (shares.size() < (size_t)k_recon)
        throw std::runtime_error("decode: not enough shares");

    constexpr int header_raw_size = (int)NRPC_HEADER_BYTES;
    constexpr int protected_size  = (int)NRPC_HEADER_PROTECTED_BYTES;

    // Global-metadata recovery. With per-share keystream nonces we cannot
    // assume shares[0] is share-id 0; scan input shares in order, trying
    // each candidate id, and take the first whose Rep_3 gate passes AND
    // whose recovered header[10] matches the tried id (consistency check).
    uint32_t secret_len = 0;
    uint32_t chunk_size = 0;
    bool     found_meta = false;
    for (size_t i = 0; i < shares.size() && !found_meta; ++i) {
        if (shares[i].size() < (size_t)protected_size)
            continue;
        std::vector<uint8_t> enc_h(shares[i].begin(),
                                   shares[i].begin() + protected_size);
        for (int trial = 0; trial < n_shares; ++trial) {
            auto dec = prg_mask(enc_h, key, (uint32_t)trial);
            auto hdr = recover_header(dec);
            if (hdr.size() < (size_t)header_raw_size) continue;
            if ((int)hdr[10] != trial) continue;
            secret_len = ((uint32_t)hdr[0] << 24) |
                         ((uint32_t)hdr[1] << 16) |
                         ((uint32_t)hdr[2] <<  8) |
                          (uint32_t)hdr[3];
            chunk_size = ((uint32_t)hdr[4] << 24) |
                         ((uint32_t)hdr[5] << 16) |
                         ((uint32_t)hdr[6] <<  8) |
                          (uint32_t)hdr[7];
            found_meta = true;
            break;
        }
    }
    if (!found_meta)
        throw std::runtime_error(
            "decode: no share passed the Rep_3 header gate");

    const int k_info_bits     = polar_k - NRPC_INTERNAL_CRC_BITS;
    const int bytes_per_block = k_info_bits / 8;
    const int cw_bytes        = polar_n / 8;

    if (bytes_per_block <= 0)
        throw std::runtime_error("decode: invalid bytes_per_block");

    // Sanity bounds — protects against a corrupt header forcing huge
    // allocations or zero-length math downstream.
    if (chunk_size == 0 || chunk_size % (uint32_t)bytes_per_block != 0)
        throw std::runtime_error("decode: invalid chunk_size in header");
    const int rows_for_data = k_recon - t1;
    if (rows_for_data <= 0 ||
        (uint64_t)chunk_size * (uint64_t)rows_for_data < (uint64_t)secret_len)
        throw std::runtime_error("decode: chunk_size too small for secret_len");
    if (shares[0].size() <
        (size_t)protected_size + (size_t)(chunk_size / bytes_per_block) * (size_t)cw_bytes)
        throw std::runtime_error("decode: share[0] payload too small for header");

    const int num_blocks = (int)chunk_size / bytes_per_block;

    struct ValidShare {
        int                  id;
        std::vector<uint8_t> data;
    };

    std::vector<ValidShare>        valid_shares;
    std::mutex                     result_mutex;
    std::vector<std::future<void>> tasks;

    for (size_t i = 0; i < shares.size(); ++i) {
        tasks.push_back(pool_->submit(
            [this, i, &shares, &key, num_blocks, protected_size,
             &result_mutex, &valid_shares, k_info_bits, cw_bytes]() {
                try {
                    if (shares[i].size() < (size_t)protected_size)
                        return;

                    std::vector<uint8_t> s_enc_h(shares[i].begin(),
                                                 shares[i].begin() +
                                                     protected_size);

                    // Per-share keystreams: we don't know the share's true
                    // id from outside the encryption, so try each candidate
                    // 0..n_shares-1 and accept the trial whose Rep_3 gate
                    // passes AND whose recovered id matches the trial.
                    int      id           = -1;
                    uint16_t expected_crc = 0;
                    for (int trial = 0; trial < n_shares; ++trial) {
                        auto dec = prg_mask(s_enc_h, key, (uint32_t)trial);
                        auto hdr = recover_header(dec);
                        if (hdr.size() < 11) continue;
                        if ((int)hdr[10] != trial) continue;
                        id = trial;
                        expected_crc = ((uint16_t)hdr[8] << 8) |
                                       (uint16_t)hdr[9];
                        break;
                    }
                    if (id < 0)
                        return; // share's header failed every candidate

                    const uint8_t* payload_ptr =
                        shares[i].data() + protected_size;
                    const size_t payload_size =
                        shares[i].size() - (size_t)protected_size;

                    const size_t expected_payload =
                        (size_t)num_blocks * (size_t)cw_bytes;
                    if (payload_size < expected_payload)
                        return; // corrupt share

                    std::vector<uint8_t> buffer(
                        (size_t)num_blocks * (size_t)(k_info_bits / 8));

                    if (i >= worker_pool.size())
                        return;

                    auto* worker = worker_pool[i].get();

                    worker->decode_buffer(payload_ptr,
                                          (size_t)num_blocks,
                                          buffer.data(),
                                          key,
                                          (uint32_t)id);

                    uint16_t actual_crc = compute_crc16(buffer);
                    if (actual_crc == expected_crc) {
                        std::lock_guard<std::mutex> lock(result_mutex);
                        valid_shares.push_back(
                            {(int)id, std::move(buffer)});
                    }
                } catch (...) {
                    // Ignore corrupted shares
                }
            }));
    }

    for (auto& t : tasks)
        t.wait();

    if (valid_shares.size() < (size_t)k_recon)
        throw std::runtime_error("Decoding Failed: Not enough valid shares");

    // 3. Sort by ID, keep first k_recon
    std::sort(valid_shares.begin(),
              valid_shares.end(),
              [](const ValidShare& a, const ValidShare& b) {
                  return a.id < b.id;
              });

    std::vector<std::vector<uint8_t>> mds_shares_final;
    std::vector<int>                  ids_final;

    for (int i = 0; i < k_recon; ++i) {
        mds_shares_final.push_back(valid_shares[i].data);
        ids_final.push_back(valid_shares[i].id);
    }

    const int n = k_recon;

    // 4. Invert submatrix of G (Gauss-Jordan over GF(256))
    std::vector<std::vector<uint8_t>> aug(
        n, std::vector<uint8_t>(2 * (size_t)n, 0));

    for (int i = 0; i < n; ++i) {
        int orig_row = ids_final[i];
        for (int j = 0; j < n; ++j)
            aug[i][j] = G[orig_row][j];
        aug[i][n + i] = 1;
    }

    for (int i = 0; i < n; ++i) {
        int pivot = i;
        while (pivot < n && aug[pivot][i] == 0)
            ++pivot;
        if (pivot == n)
            throw std::runtime_error("decode: singular matrix");
        if (pivot != i)
            std::swap(aug[i], aug[pivot]);

        uint8_t inv = gf().inv(aug[i][i]);
        for (int j = i; j < 2 * n; ++j)
            aug[i][j] = gf().mul_slow(aug[i][j], inv);

        for (int k = 0; k < n; ++k) {
            if (k == i)
                continue;
            uint8_t factor = aug[k][i];
            if (factor == 0)
                continue;
            for (int j = i; j < 2 * n; ++j) {
                uint8_t add_term =
                    gf().mul_slow(factor, aug[i][j]);
                aug[k][j] = gf().add(aug[k][j], add_term);
            }
        }
    }

    std::vector<std::vector<uint8_t>> G_inv(
        n, std::vector<uint8_t>(n, 0));
    for (int i = 0; i < n; ++i)
        for (int j = 0; j < n; ++j)
            G_inv[i][j] = aug[i][n + j];

    // 5. Apply G_inv to recover augmented secret (parallel in rows)
    std::vector<uint8_t>           recovered_augmented(
        (size_t)chunk_size * (size_t)k_recon, 0);
    std::vector<std::future<void>> mds_tasks;

    for (int i = 0; i < k_recon; ++i) {
        mds_tasks.push_back(pool_->submit(
            [this, i, n, chunk_size, &G_inv, &mds_shares_final,
             &recovered_augmented]() {
                std::vector<uint8_t> lo_tabs(16 * (size_t)n);
                std::vector<uint8_t> hi_tabs(16 * (size_t)n);
                for (int j = 0; j < n; ++j) {
                    uint8_t        coeff = G_inv[i][j];
                    uint8_t* const lo    = lo_tabs.data() + (size_t)j * 16;
                    uint8_t* const hi    = hi_tabs.data() + (size_t)j * 16;
                    for (int b = 0; b < 16; ++b) {
                        lo[b] = gf().mul_slow(coeff, (uint8_t)b);
                        hi[b] = gf().mul_slow(coeff, (uint8_t)(b << 4));
                    }
                }

                uint8_t* out_ptr =
                    recovered_augmented.data() +
                    (size_t)i * (size_t)chunk_size;

                for (int j = 0; j < n; ++j) {
                    gf256_madd(out_ptr,
                               mds_shares_final[j].data(),
                               (size_t)chunk_size,
                               lo_tabs.data() + (size_t)j * 16,
                               hi_tabs.data() + (size_t)j * 16);
                }
            }));
    }

    // get() so exceptions inside any MDS task propagate to the caller.
    for (auto& t : mds_tasks)
        t.get();

    if (recovered_augmented.size() < (size_t)secret_len)
        throw std::runtime_error("decode: recovered size too small");

    std::vector<uint8_t> secret(recovered_augmented.begin(),
                                recovered_augmented.begin() +
                                    (size_t)secret_len);
    return secret;
}
