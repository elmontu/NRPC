#include "RobustNRPC.hpp"

#include <aff3ct.hpp>
#include <sodium.h>

#if defined(__AVX2__)
#include <immintrin.h>
#endif

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <atomic>
#include <condition_variable>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <numeric>
#include <queue>
#include <stdexcept>
#include <thread>
#include <vector>

// ===== File-scope constants =====
// NRPC_NONCE_BYTES is the PUBLIC per-payload nonce input to the
// BLAKE2b session-key KDF (paper §3.2). The INTERNAL ChaCha20 nonce
// is 8 bytes and is constructed per-stream from (label, share_idx,
// block_idx) — see PolarWorker::make_chacha_nonce.
namespace {
constexpr size_t NRPC_NONCE_BYTES            = 16;
constexpr size_t NRPC_SESSION_KEY_BYTES      = 32;
constexpr size_t NRPC_HEADER_BYTES           = 16;
constexpr size_t NRPC_HEADER_USED_BYTES      = 11;
constexpr size_t NRPC_HEADER_PROTECTED_BYTES = NRPC_HEADER_BYTES * 3;
constexpr int    NRPC_INTERNAL_CRC_BITS      = 32;
}

// ======================================================================================
// 0b. HELPER: NRPCThreadPool — fixed-size pool with per-task futures.
//
// Replaces per-call std::async fan-out in encode/decode. submit() returns
// a std::future<void> whose get() rethrows any exception raised by the
// task. The pool is constructed with min(n_shares, hardware_concurrency)
// threads and destroyed in RobustNRPC's dtor.
// ======================================================================================
class NRPCThreadPool {
public:
    // n_threads == 0 is treated as 1 (defensive fallback — a zero-thread
    // pool would deadlock on the first submit). Callers should not pass 0.
    explicit NRPCThreadPool(size_t n_threads)
    {
        if (n_threads == 0) n_threads = 1;
        workers_.reserve(n_threads);
        for (size_t i = 0; i < n_threads; ++i) {
            workers_.emplace_back([this]() { run_loop(); });
        }
    }

    ~NRPCThreadPool()
    {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& t : workers_) if (t.joinable()) t.join();
    }

    NRPCThreadPool(const NRPCThreadPool&)            = delete;
    NRPCThreadPool& operator=(const NRPCThreadPool&) = delete;

    std::future<void> submit(std::function<void()> task)
    {
        auto pkg = std::make_shared<std::packaged_task<void()>>(
            std::move(task));
        std::future<void> fut = pkg->get_future();
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (stop_)
                throw std::runtime_error("NRPCThreadPool: submit after stop");
            queue_.emplace([pkg]() { (*pkg)(); });
        }
        cv_.notify_one();
        return fut;
    }

private:
    void run_loop()
    {
        for (;;) {
            std::function<void()> job;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait(lk, [this]() { return stop_ || !queue_.empty(); });
                if (stop_ && queue_.empty()) return;
                job = std::move(queue_.front());
                queue_.pop();
            }
            job();
        }
    }

    std::vector<std::thread>          workers_;
    std::queue<std::function<void()>> queue_;
    std::mutex                        mu_;
    std::condition_variable           cv_;
    bool                              stop_ = false;
};

// ======================================================================================
// 1. HELPER: GF256 (Galois Field Arithmetic)
// ======================================================================================
struct RobustNRPC::GF256 {
    std::vector<uint8_t> exp, log;

    GF256() : exp(512), log(256)
    {
        int x = 1;
        for (int i = 0; i < 255; i++) {
            exp[i]       = (uint8_t)x;
            exp[i + 255] = (uint8_t)x;
            log[(uint8_t)x] = (uint8_t)i;
            x <<= 1;
            if (x & 0x100)
                x ^= 0x11D; // Primitive polynomial x^8 + x^4 + x^3 + x + 1
        }
        log[0] = 0;
    }

    inline uint8_t add(uint8_t a, uint8_t b) const
    {
        return (uint8_t)(a ^ b);
    }

    inline uint8_t mul_slow(uint8_t a, uint8_t b) const
    {
        if (a == 0 || b == 0)
            return 0;
        int idx = (int)log[a] + (int)log[b];
        return exp[idx];
    }

    inline uint8_t inv(uint8_t a) const
    {
        if (a == 0)
            return 0;
        return exp[255 - log[a]];
    }
};

// Meyers singleton — constructed on first use, destroyed at static
// teardown but only after all dependent statics in this TU.
const RobustNRPC::GF256& RobustNRPC::gf()
{
    static const GF256 instance;
    return instance;
}

// ======================================================================================
// 1b. HELPER: AVX2 PSHUFB-based GF(256) multiply-accumulate
//
// Standard split-nibble trick (see Plank, "Erasure Codes for Storage Systems"):
//   b = (b_hi << 4) | b_lo  with b_hi, b_lo ∈ {0,…,15}
//   c · b = c · (b_hi << 4) ⊕ c · b_lo
// For a coefficient c we precompute two 16-byte LUTs (lo_tab[i] = c·i,
// hi_tab[i] = c·(i<<4)), then PSHUFB indexes them by the nibbles of each
// input byte — 32 bytes per AVX2 iteration. Matches paper §7's claim of
// AVX2-accelerated MDS.
// ======================================================================================
namespace {
#if defined(__AVX2__)
inline void gf256_madd_avx2(uint8_t*       dest,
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
        __m256i prod   = _mm256_xor_si256(lo_prod, hi_prod);
        __m256i acc    = _mm256_loadu_si256(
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

inline void gf256_madd_scalar(uint8_t*       dest,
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
} // namespace

// ======================================================================================
// 2. HELPER: POLAR WORKER (Sanitization Layer)
// Includes: Polar Code + Keyed Syndrome Masking + Keyed Interleaver
// ======================================================================================
class PolarWorker {
public:
    int N      = 0;
    int K_phy  = 0; // physical bits (with CRC)
    int K_info = 0; // information bits (without CRC)

    aff3ct::module::CRC<int>*                 crc     = nullptr;
    aff3ct::module::Encoder_polar<int>*       encoder = nullptr;
    aff3ct::module::Decoder_SIHO<int, float>* decoder = nullptr;

    std::vector<int>   u_k_info, u_k_phy, x_n, v_k_phy;
    std::vector<float> y_n;

    PolarWorker(int n, int k, int list_size, const std::vector<bool>& frozen_bits)
        : N(n)
        , K_phy(k)
    {
        using namespace aff3ct;

        if ((list_size & (list_size - 1)) != 0)
            throw std::invalid_argument("PolarWorker: list_size must be a power of 2");

        const int crc_bits = 32;
        K_info             = K_phy - crc_bits;
        if (K_info <= 0)
            throw std::runtime_error("PolarWorker: invalid K_info");

        // CRC factory
        factory::CRC p_crc;
        p_crc.type = "32-GZIP";
        p_crc.K    = K_info;
        crc        = p_crc.build<int>();

        // Encoder factory
        factory::Encoder_polar p_enc;
        p_enc.K          = K_phy;
        p_enc.N_cw       = N;
        p_enc.type       = "POLAR";
        p_enc.systematic = true;
        encoder          = p_enc.build(frozen_bits);

        // Decoder factory (CA-SCL)
        factory::Decoder_polar p_dec;
        p_dec.K          = K_phy;
        p_dec.N_cw       = N;
        p_dec.type       = "SCL";
        p_dec.implem     = "FAST";
        p_dec.L          = list_size;
        p_dec.systematic = true;
        decoder          = p_dec.build(frozen_bits, crc);

        // Allocate buffers
        u_k_info.resize(K_info);
        u_k_phy.resize(K_phy);
        x_n.resize(N);
        v_k_phy.resize(K_phy);
        y_n.resize(N);
    }

    ~PolarWorker()
    {
        // Partial cleanup. We can safely `delete crc` (factory builds it as
        // `new module::CRC_polynomial<B>(...)`, virtual dtor, clean release).
        //
        // We CANNOT delete `encoder` or `decoder` against AFF3CT 4.1.0 +
        // streampu: both crash at exit with `free(): invalid size`. Bisected
        // (delete crc alone: OK; +encoder: crash; +decoder: crash). The
        // diagnosis is most likely a heap-corruption interaction between the
        // streampu Stateful base destructor and the static-aff3ct.a build
        // we link against — not a virtual-dispatch issue (verified that
        // Encoder<B>, Encoder_polar<B>, Encoder_polar_sys<B> all declare
        // `virtual ~T() = default`).
        //
        // The remaining leak is `sizeof(Encoder_polar_sys<int>) +
        // sizeof(Decoder_polar_SCL_*) ≈ a few KB per worker per codec,
        // bounded by `n_shares × #codecs constructed`. Document loudly in
        // the README so ASAN/Valgrind users aren't surprised.
        delete crc;
    }

    PolarWorker(const PolarWorker&)            = delete;
    PolarWorker& operator=(const PolarWorker&) = delete;

    // -----------------------
    // RNG + Interleaver Helpers
    // -----------------------

    // -------------------------------------------------------------------
    // PRF/PRP via ChaCha20.
    // -------------------------------------------------------------------
    // The previous std::mt19937-based RNG was *not* a PRF: it folded the
    // 32-byte session key into a 64-bit seed (entropy capped at 2^64) and
    // used a non-cryptographic stream. The paper's Lemmas 2/3/5 reduce the
    // adversary's advantage to "PRF/PRP advantage of GenNoise/Permute", so
    // we now derive both the syndrome mask z_i and the interleaver pi_{K,i}
    // from crypto_stream_chacha20, keyed by the 32-byte session key, with a
    // nonce that includes the share index, block index, and a stream label.
    //
    // Independence of mask vs permutation: the label byte separates them
    // into disjoint nonce streams (ChaCha20 is a PRF over its nonce space).
    //
    // Cross-platform reproducibility: Fisher-Yates with rejection sampling
    // over the same byte stream gives bit-identical permutations on any
    // libstdc++ / libc++ / MSVC build, unlike std::shuffle which depends on
    // the libc++/libstdc++ uniform_int_distribution implementation.
    // -------------------------------------------------------------------

    static void make_chacha_nonce(uint32_t      share_idx,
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

    static void prepare_chacha_key(const std::vector<uint8_t>& key,
                                   unsigned char out[crypto_stream_chacha20_KEYBYTES])
    {
        if (key.size() != NRPC_SESSION_KEY_BYTES)
            throw std::invalid_argument("PolarWorker: session key must be 32 bytes");
        std::memcpy(out, key.data(), NRPC_SESSION_KEY_BYTES);
    }

    // Fills `noise` with N bits (one per polar position) drawn from the
    // ChaCha20 keystream (label=0).
    void get_syndrome_noise(const std::vector<uint8_t>& key,
                            uint32_t                    share_idx,
                            size_t                      block_idx,
                            std::vector<int>&           noise) const
    {
        const size_t n_bytes = (size_t)((N + 7) / 8);
        std::vector<uint8_t> ks(n_bytes);

        unsigned char chacha_key[crypto_stream_chacha20_KEYBYTES];
        prepare_chacha_key(key, chacha_key);
        unsigned char nonce[crypto_stream_chacha20_NONCEBYTES];
        make_chacha_nonce(share_idx, block_idx, /*label=*/0, nonce);

        crypto_stream_chacha20(ks.data(), ks.size(), nonce, chacha_key);

        noise.assign((size_t)N, 0);
        for (int i = 0; i < N; ++i)
            noise[i] = (ks[(size_t)(i / 8)] >> (i % 8)) & 1;
    }

    // Returns a permutation of [0..N) generated by Fisher-Yates with
    // rejection sampling over the ChaCha20 keystream (label=1). Bit-
    // identical across compilers / standard libraries.
    void get_permutation(const std::vector<uint8_t>& key,
                         uint32_t                    share_idx,
                         size_t                      block_idx,
                         std::vector<size_t>&        perm) const
    {
        // 4 bytes per FY step with a tiny rejection rate (m <= N <= ~65k,
        // rejection prob = (2^32 mod m)/2^32 < m/2^32 < 2^-17). 5*N bytes
        // is overwhelmingly sufficient.
        const size_t buf_size = 5 * (size_t)N + 64;
        std::vector<uint8_t> ks(buf_size);

        unsigned char chacha_key[crypto_stream_chacha20_KEYBYTES];
        prepare_chacha_key(key, chacha_key);
        unsigned char nonce[crypto_stream_chacha20_NONCEBYTES];
        make_chacha_nonce(share_idx, block_idx, /*label=*/1, nonce);

        crypto_stream_chacha20(ks.data(), ks.size(), nonce, chacha_key);

        perm.resize((size_t)N);
        std::iota(perm.begin(), perm.end(), (size_t)0);

        size_t ks_pos = 0;
        for (size_t i = (size_t)N - 1; i >= 1; --i) {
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
                        "get_permutation: ChaCha20 buffer exhausted "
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
            std::swap(perm[i], perm[j]);
        }
    }

    // -----------------------
    // Encode / Decode Buffers
    // -----------------------

    void encode_buffer(const uint8_t*              input,
                       size_t                      n_blocks,
                       uint8_t*                    output,
                       const std::vector<uint8_t>& key,
                       uint32_t                    share_idx)
    {
        const int bytes_in  = K_info / 8;
        const int bytes_out = N / 8;

        if (bytes_in <= 0 || bytes_out <= 0)
            throw std::runtime_error("encode_buffer: invalid bytes_in/out");
        if ((int)u_k_info.size() != K_info || (int)u_k_phy.size() != K_phy ||
            (int)x_n.size() != N)
            throw std::runtime_error("encode_buffer: buffer size mismatch");

        for (size_t b = 0; b < n_blocks; ++b) {
            const uint8_t* chunk = input + b * (size_t)bytes_in;

            // 1. Load info bits
            std::fill(u_k_info.begin(), u_k_info.end(), 0);
            for (int i = 0; i < bytes_in; ++i) {
                uint8_t c = chunk[i];
                for (int j = 0; j < 8; ++j) {
                    int bit_idx = i * 8 + j;
                    if (bit_idx < K_info)
                        u_k_info[bit_idx] = (c >> (7 - j)) & 1;
                }
            }

            // 2. CRC + Polar encode
            crc->build(u_k_info, u_k_phy);

            if ((int)u_k_phy.size() != K_phy)
                throw std::runtime_error("encode_buffer: u_k_phy size mismatch");

            encoder->encode(u_k_phy, x_n);

            if ((int)x_n.size() != N)
                throw std::runtime_error("encode_buffer: x_n size mismatch");

            // 3. Syndrome mask + interleaver, derived from ChaCha20(K).
            //    Independent label-streams per (share, block).
            std::vector<int>    noise;
            std::vector<size_t> perm;
            get_syndrome_noise(key, share_idx, b, noise);
            get_permutation(key, share_idx, b, perm);

            if ((int)noise.size() != N || (int)perm.size() != N)
                throw std::runtime_error("encode_buffer: noise/perm size mismatch");

            // Apply masking
            for (int i = 0; i < N; ++i)
                x_n[i] ^= noise[i];

            // Apply permutation
            std::vector<int> permuted_x_n(N);
            for (int i = 0; i < N; ++i) {
                size_t idx = perm[i];
                if (idx >= (size_t)N)
                    throw std::runtime_error("encode_buffer: perm idx OOB");
                permuted_x_n[i] = x_n[(int)idx];
            }

            // 4. Pack bits -> bytes
            uint8_t* out_ptr = output + b * (size_t)bytes_out;
            for (int i = 0; i < bytes_out; ++i) {
                uint8_t byte = 0;
                for (int j = 0; j < 8; ++j) {
                    int bit_idx = i * 8 + j;
                    if (bit_idx < N && permuted_x_n[bit_idx])
                        byte |= (uint8_t)(1u << (7 - j));
                }
                out_ptr[i] = byte;
            }
        }
    }

    void decode_buffer(const uint8_t*              input,
                       size_t                      n_blocks,
                       uint8_t*                    output,
                       const std::vector<uint8_t>& key,
                       uint32_t                    share_idx)
    {
        const int bytes_in  = N / 8;
        const int bytes_out = K_info / 8;

        if (bytes_in <= 0 || bytes_out <= 0)
            throw std::runtime_error("decode_buffer: invalid bytes_in/out");
        if ((int)y_n.size() != N || (int)v_k_phy.size() != K_phy)
            throw std::runtime_error("decode_buffer: buffer size mismatch");

        for (size_t b = 0; b < n_blocks; ++b) {
            const uint8_t* chunk = input + b * (size_t)bytes_in;

            // Mask & permutation must be derived from the declared share
            // index (header[10] in decode()), matching the encoder. Paper
            // Alg.3 line 7: "z_i = GenNoise(K, idx); index swap breaks unmask".
            std::vector<int>    noise;
            std::vector<size_t> perm;
            get_syndrome_noise(key, share_idx, b, noise);
            get_permutation(key, share_idx, b, perm);

            if ((int)noise.size() != N || (int)perm.size() != N)
                throw std::runtime_error("decode_buffer: noise/perm size mismatch");

            // 1. Unpack bytes -> permuted bits
            std::vector<int> received_permuted_bits(N, 0);
            for (int i = 0; i < bytes_in; ++i) {
                uint8_t c = chunk[i];
                for (int j = 0; j < 8; ++j) {
                    int bit_idx = i * 8 + j;
                    if (bit_idx < N)
                        received_permuted_bits[bit_idx] = (c >> (7 - j)) & 1;
                }
            }

            // 2. Inverse permutation
            std::vector<int> canonical_bits(N, 0);
            for (int i = 0; i < N; ++i) {
                size_t idx = perm[i];
                if (idx >= (size_t)N)
                    throw std::runtime_error("decode_buffer: perm idx OOB");
                canonical_bits[(int)idx] = received_permuted_bits[i];
            }

            // 3. Unmask + produce LLRs
            for (int i = 0; i < N; ++i) {
                int clean_bit = canonical_bits[i] ^ noise[i];
                y_n[i]        = (clean_bit == 0) ? 4.0f : -4.0f;
            }

            // 4. Decode
            decoder->decode_siho(y_n, v_k_phy);

            // 5. Pack info bits -> bytes
            uint8_t* out_ptr = output + b * (size_t)bytes_out;
            for (int i = 0; i < bytes_out; ++i) {
                uint8_t byte = 0;
                for (int j = 0; j < 8; ++j) {
                    int bit_idx = i * 8 + j;
                    if (bit_idx < K_info && v_k_phy[bit_idx] != 0)
                        byte |= (uint8_t)(1u << (7 - j));
                }
                out_ptr[i] = byte;
            }
        }
    }
};

// ======================================================================================
// 3. RobustNRPC Implementation
// ======================================================================================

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

    const unsigned hw       = std::thread::hardware_concurrency();
    const size_t   n_pool   = std::min((size_t)n_shares,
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

    constexpr size_t SESSION_LEN = 32; // ChaCha20 key length
    std::vector<uint8_t> out(SESSION_LEN);
    crypto_generichash(out.data(), out.size(),
                       nonce.data(), nonce.size(),
                       master_key_.data(), master_key_.size());
    return out;
}

// Mask `data` with PRG(K, |data|), matching paper Algorithm 2 line 8 /
// Algorithm 3 line 2. The PRG is ChaCha20 keyed by a 32-byte expansion of
// the session key (zero-padded if shorter); share_idx is folded into the
// 8-byte nonce so each share gets an independent keystream. The label byte
// (=2) keeps this domain-separated from the syndrome-mask and permutation
// streams used inside PolarWorker (labels 0 and 1).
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
// header is too far from any valid Rep_3 codeword to be plausible. This
// implements the fast-path rejection of Algorithm 3 line 3: an adversary
// who does not know K produces an unmasked header in which (under the
// uniform distribution) each triplet has 3 pairwise-distinct bytes with
// probability ~98.83%, so a randomly forged share fails this gate with
// overwhelming probability. Legitimate shares — even under channel noise —
// keep nearly all triplets in a 2-of-3 majority, so the threshold below
// (more than half triplets with no majority) cleanly separates the two.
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
    //
    // The previous implementation concatenated a single ℓ_pad-byte run of
    // randomness into the flat layout, leaving columns near the head of
    // the secret with zero random entries (Lemma 1 was not realised).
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
        const size_t pad_offset =
            (size_t)rows_for_data * (size_t)chunk_size;
        const size_t pad_bytes  =
            (size_t)t1 * (size_t)chunk_size;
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

    // 4. Polar encoding per share (parallel)
    std::vector<std::vector<uint8_t>> final_shares(n_shares);
    std::vector<std::future<void>>    tasks;

    const uint32_t chunk_size_u32 = (uint32_t)chunk_size;
    const int      cw_bytes       = polar_n / 8;
    const int      num_blocks     = chunk_size / bytes_per_block;

    for (int i = 0; i < n_shares; ++i) {
        tasks.push_back(pool_->submit(
                                   [this,
                                    i,
                                    &mds_shares,
                                    &final_shares,
                                    &key,
                                    chunk_size_u32,
                                    bytes_per_block,
                                    secret_len,
                                    cw_bytes,
                                    num_blocks]() {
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
                                       std::vector<uint8_t> header(16, 0);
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
                                       auto encrypted_h = prg_mask(protected_h,
                                                                   key,
                                                                   (uint32_t)i);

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
    // Secret fits within the first (k - t_1) rows of the reshape.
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

    std::vector<ValidShare>       valid_shares;
    std::mutex                    result_mutex;
    std::vector<std::future<void>> tasks;

    for (size_t i = 0; i < shares.size(); ++i) {
        tasks.push_back(pool_->submit(
            [this,
             i,
             &shares,
             &key,
             num_blocks,
             protected_size,
             &result_mutex,
             &valid_shares,
             k_info_bits,
             cw_bytes]() {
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
                    int     id           = -1;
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
    std::vector<uint8_t>              recovered_augmented(
        (size_t)chunk_size * (size_t)k_recon, 0);
    std::vector<std::future<void>>    mds_tasks;

    for (int i = 0; i < k_recon; ++i) {
        mds_tasks.push_back(pool_->submit(
            [this,
             i,
             n,
             chunk_size,
             &G_inv,
             &mds_shares_final,
             &recovered_augmented]() {
                // AVX2 PSHUFB MAC (same helper as encode), with scalar fallback.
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
                // out_ptr was zero-initialised by recovered_augmented's
                // ctor; gf256_madd XOR-accumulates into it.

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
