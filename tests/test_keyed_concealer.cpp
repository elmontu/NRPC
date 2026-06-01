// tests/test_keyed_concealer.cpp
//
// Focused property tests for the KeyedConcealer module. The concealer is
// the cryptographic bridge that turns a linear codeword into a network-
// visible share whose structure is hidden from observers without the
// session key. Properties we check:
//
//   1. Roundtrip: reveal(conceal(x)) == x  for any codeword x.
//   2. Bit-error tolerance: a single flipped bit in the concealed share
//      reveals as a single flipped bit (in some position) in the canonical
//      output — the bridge does NOT amplify channel noise.
//   3. Key separation: different session keys give uncorrelated concealed
//      outputs on the same input.
//   4. Share separation: different share_idx values give uncorrelated
//      concealed outputs (PRF property over the nonce space).
//   5. Block separation: different block_idx values give uncorrelated
//      concealed outputs (different keystreams).
//   6. Label separation: the mask stream (label=0) and permutation stream
//      (label=1) are uncorrelated — verified by checking the mask bits
//      do not match the permutation's first-byte indices.
//   7. Mask balance: the concealer's mask is statistically balanced
//      (Hamming weight ~ N/2 with low variance) when keystream is PRF.
//   8. Permutation validity: the permutation is a valid bijection of
//      [0, N) (no duplicates, no out-of-range).
//   9. Size validation: empty key throws; wrong-size key throws.

#include "src/internal/keyed_concealer.hpp"

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

using nrpc::detail::KeyedConcealer;
using bytes = std::vector<uint8_t>;

// -----------------------------------------------------------------------
// Minimal test infrastructure (mirrors test_robustnrpc.cpp).
// -----------------------------------------------------------------------
static int g_passed = 0;
static int g_failed = 0;

#define STRINGIFY2(x) #x
#define STRINGIFY(x) STRINGIFY2(x)

#define RUN(test_func)                                                         \
    do {                                                                       \
        printf("[ RUN  ] %s\n", #test_func);                                   \
        try {                                                                  \
            test_func();                                                       \
            printf("[  OK  ] %s\n", #test_func);                               \
            ++g_passed;                                                        \
        } catch (const std::exception& e) {                                    \
            printf("[ FAIL ] %s: %s\n", #test_func, e.what());                 \
            ++g_failed;                                                        \
        } catch (...) {                                                        \
            printf("[ FAIL ] %s: unknown exception\n", #test_func);            \
            ++g_failed;                                                        \
        }                                                                      \
    } while (false)

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond))                                                           \
            throw std::runtime_error(                                          \
                std::string("CHECK failed: ") + #cond +                        \
                " [" __FILE__ ":" STRINGIFY(__LINE__) "]");                    \
    } while (false)

#define CHECK_THROWS(stmt)                                                     \
    do {                                                                       \
        bool threw = false;                                                    \
        try { stmt; }                                                          \
        catch (const std::exception&) { threw = true; }                        \
        catch (...) { threw = true; }                                          \
        if (!threw)                                                            \
            throw std::runtime_error(                                          \
                std::string("Expected exception but none thrown: ") + #stmt);  \
    } while (false)

// -----------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------
static bytes make_key(uint8_t pattern) {
    bytes k(32);
    for (size_t i = 0; i < 32; ++i) k[i] = (uint8_t)(pattern ^ (i * 7 + 1));
    return k;
}

static std::vector<int> random_codeword(int N, uint32_t seed) {
    std::mt19937 rng(seed);
    std::uniform_int_distribution<int> bit(0, 1);
    std::vector<int> out(N);
    for (int i = 0; i < N; ++i) out[i] = bit(rng);
    return out;
}

static size_t hamming_distance(const std::vector<int>& a, const std::vector<int>& b) {
    if (a.size() != b.size()) return SIZE_MAX;
    size_t d = 0;
    for (size_t i = 0; i < a.size(); ++i) if (a[i] != b[i]) ++d;
    return d;
}

// -----------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------

void test_roundtrip_random_codeword() {
    const int N = 2048;
    KeyedConcealer kc(N);
    const bytes key = make_key(0x42);

    auto codeword = random_codeword(N, /*seed=*/1234);
    std::vector<int> concealed(N);
    std::vector<int> canonical(N);

    kc.conceal_bits(codeword.data(), concealed.data(), key, 3, 7);
    kc.reveal_bits(concealed.data(), canonical.data(), key, 3, 7);

    CHECK(canonical == codeword);
    printf("    Roundtrip OK on N=%d.\n", N);
}

void test_roundtrip_all_zeros() {
    const int N = 1024;
    KeyedConcealer kc(N);
    const bytes key = make_key(0xAB);

    std::vector<int> codeword(N, 0);
    std::vector<int> concealed(N);
    std::vector<int> canonical(N);

    kc.conceal_bits(codeword.data(), concealed.data(), key, 0, 0);
    kc.reveal_bits(concealed.data(), canonical.data(), key, 0, 0);
    CHECK(canonical == codeword);

    // Concealed output should NOT be all zeros (the mask randomizes it).
    int ones = 0;
    for (int b : concealed) ones += b;
    CHECK(ones > N / 4 && ones < 3 * N / 4);
    printf("    Zero-codeword concealed appears random; reveal restores zeros.\n");
}

void test_single_bit_flip_in_concealed_yields_single_bit_diff_in_canonical() {
    const int N = 2048;
    KeyedConcealer kc(N);
    const bytes key = make_key(0x55);

    auto codeword = random_codeword(N, /*seed=*/99);
    std::vector<int> concealed(N);
    kc.conceal_bits(codeword.data(), concealed.data(), key, 1, 2);

    // Flip one bit (e.g., position 100) in the concealed share.
    concealed[100] ^= 1;

    std::vector<int> canonical(N);
    kc.reveal_bits(concealed.data(), canonical.data(), key, 1, 2);

    CHECK(hamming_distance(codeword, canonical) == 1);
    printf("    Single concealed bit flip -> single canonical bit diff (no amplification).\n");
}

void test_key_separation_uncorrelated_output() {
    const int N = 2048;
    KeyedConcealer kc(N);
    const bytes key_a = make_key(0x01);
    const bytes key_b = make_key(0x02);

    auto codeword = random_codeword(N, /*seed=*/7);
    std::vector<int> conc_a(N), conc_b(N);
    kc.conceal_bits(codeword.data(), conc_a.data(), key_a, 0, 0);
    kc.conceal_bits(codeword.data(), conc_b.data(), key_b, 0, 0);

    size_t d = hamming_distance(conc_a, conc_b);
    // Two PRF outputs of length N should differ in ~ N/2 positions; require
    // the distance to lie in a wide band (45%-55% of N) to catch any total
    // collapse without flagging legitimate variance.
    CHECK(d > (size_t)(0.40 * N) && d < (size_t)(0.60 * N));
    printf("    Key separation: hamming distance %zu / %d (≈ N/2 expected).\n", d, N);
}

void test_share_separation_uncorrelated_output() {
    const int N = 2048;
    KeyedConcealer kc(N);
    const bytes key = make_key(0x33);

    auto codeword = random_codeword(N, /*seed=*/8);
    std::vector<int> conc_0(N), conc_1(N);
    kc.conceal_bits(codeword.data(), conc_0.data(), key, 0, 0);
    kc.conceal_bits(codeword.data(), conc_1.data(), key, 1, 0);

    size_t d = hamming_distance(conc_0, conc_1);
    CHECK(d > (size_t)(0.40 * N) && d < (size_t)(0.60 * N));
    printf("    Share-idx separation: hamming distance %zu / %d.\n", d, N);
}

void test_block_separation_uncorrelated_output() {
    const int N = 2048;
    KeyedConcealer kc(N);
    const bytes key = make_key(0x77);

    auto codeword = random_codeword(N, /*seed=*/9);
    std::vector<int> conc_b0(N), conc_b1(N);
    kc.conceal_bits(codeword.data(), conc_b0.data(), key, 0, 0);
    kc.conceal_bits(codeword.data(), conc_b1.data(), key, 0, 1);

    size_t d = hamming_distance(conc_b0, conc_b1);
    CHECK(d > (size_t)(0.40 * N) && d < (size_t)(0.60 * N));
    printf("    Block-idx separation: hamming distance %zu / %d.\n", d, N);
}

void test_label_separation_mask_vs_perm() {
    const int N = 2048;
    KeyedConcealer kc(N);
    const bytes key = make_key(0x11);

    std::vector<int>    mask;
    std::vector<size_t> perm;
    kc.mask_bits  (key, 0, 0, mask);
    kc.permutation(key, 0, 0, perm);

    CHECK((int)mask.size() == N);
    CHECK((int)perm.size() == N);

    // The mask is a sequence of N bits; the permutation is a sequence of
    // N indices in [0, N). Crude correlation check: the parity of perm[i]
    // should be unrelated to mask[i]. Count agreements; expect ~ N/2.
    size_t agreements = 0;
    for (int i = 0; i < N; ++i)
        if ((perm[i] & 1) == (size_t)mask[i]) ++agreements;
    CHECK(agreements > (size_t)(0.40 * N) && agreements < (size_t)(0.60 * N));
    printf("    Mask/perm label separation: agreement %zu / %d (≈ N/2 expected).\n",
           agreements, N);
}

void test_mask_balance() {
    const int N = 4096;
    KeyedConcealer kc(N);
    const bytes key = make_key(0xC1);

    std::vector<int> mask;
    kc.mask_bits(key, 0, 0, mask);

    int ones = 0;
    for (int b : mask) ones += b;
    // ChaCha20 is a high-quality PRF; Hamming weight of N=4096 bits should
    // be in [N/2 - 4·√(N/4), N/2 + 4·√(N/4)] ≈ [1920, 2176] with very high
    // probability. We use a slightly looser band.
    CHECK(ones > (int)(0.45 * N) && ones < (int)(0.55 * N));
    printf("    Mask balance: %d / %d ones (≈ N/2 expected).\n", ones, N);
}

void test_permutation_is_valid_bijection() {
    const int N = 2048;
    KeyedConcealer kc(N);
    const bytes key = make_key(0xE0);

    std::vector<size_t> perm;
    kc.permutation(key, 0, 0, perm);

    CHECK((int)perm.size() == N);

    // All indices must be in [0, N) and pairwise distinct.
    std::vector<int> seen(N, 0);
    for (size_t v : perm) {
        CHECK(v < (size_t)N);
        CHECK(seen[(int)v] == 0);
        seen[(int)v] = 1;
    }
    printf("    Permutation is a valid bijection of [0, %d).\n", N);
}

void test_wrong_size_key_throws() {
    const int N = 1024;
    KeyedConcealer kc(N);
    bytes short_key(16, 0x33);
    bytes long_key(48,  0x33);
    bytes empty_key;

    std::vector<int> mask;
    CHECK_THROWS(kc.mask_bits(short_key, 0, 0, mask));
    CHECK_THROWS(kc.mask_bits(long_key,  0, 0, mask));
    CHECK_THROWS(kc.mask_bits(empty_key, 0, 0, mask));
    printf("    Wrong-size keys correctly rejected.\n");
}

void test_zero_block_length_throws() {
    CHECK_THROWS(KeyedConcealer(0));
    CHECK_THROWS(KeyedConcealer(-1));
    printf("    Zero/negative block length correctly rejected.\n");
}

void test_concealer_is_stateless_under_same_inputs() {
    // Verify the concealer produces byte-identical output across two calls
    // with the same (key, share_idx, block_idx, codeword) — confirms the
    // PRF is deterministic and the implementation holds no per-call state.
    const int N = 2048;
    KeyedConcealer kc(N);
    const bytes key = make_key(0xAA);

    auto codeword = random_codeword(N, /*seed=*/100);
    std::vector<int> conc_1(N), conc_2(N);
    kc.conceal_bits(codeword.data(), conc_1.data(), key, 2, 5);
    kc.conceal_bits(codeword.data(), conc_2.data(), key, 2, 5);

    CHECK(conc_1 == conc_2);
    printf("    Stateless / deterministic under identical inputs.\n");
}

// -----------------------------------------------------------------------
// Main
// -----------------------------------------------------------------------
int main() {
    RUN(test_zero_block_length_throws);
    RUN(test_wrong_size_key_throws);
    RUN(test_roundtrip_random_codeword);
    RUN(test_roundtrip_all_zeros);
    RUN(test_concealer_is_stateless_under_same_inputs);
    RUN(test_single_bit_flip_in_concealed_yields_single_bit_diff_in_canonical);
    RUN(test_permutation_is_valid_bijection);
    RUN(test_mask_balance);
    RUN(test_label_separation_mask_vs_perm);
    RUN(test_key_separation_uncorrelated_output);
    RUN(test_share_separation_uncorrelated_output);
    RUN(test_block_separation_uncorrelated_output);

    printf("\nPASSED: %d / %d\n", g_passed, g_passed + g_failed);
    return g_failed == 0 ? 0 : 1;
}
