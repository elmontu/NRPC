// tests/test_robustnrpc.cpp

#include "RobustNRPC.hpp"
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <vector>
#include <stdexcept>
#include <string>
#include <random>
#include <exception>

// -----------------------------------------------------------------------
// Minimal test infrastructure
// -----------------------------------------------------------------------
static int g_passed = 0;
static int g_failed = 0;

#define STRINGIFY2(x) #x
#define STRINGIFY(x) STRINGIFY2(x)

#define RUN(test_func)                                                         \
    do {                                                                       \
        printf("[ RUN  ] %s\n", #test_func);                                    \
        try {                                                                  \
            test_func();                                                       \
            printf("[  OK  ] %s\n", #test_func);                                \
            ++g_passed;                                                        \
        } catch (const std::exception& e) {                                    \
            printf("[ FAIL ] %s: %s\n", #test_func, e.what());                  \
            ++g_failed;                                                        \
        } catch (...) {                                                        \
            printf("[ FAIL ] %s: unknown exception\n", #test_func);             \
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
        try {                                                                  \
            stmt;                                                              \
        } catch (const std::exception&) {                                      \
            threw = true;                                                      \
        } catch (...) {                                                        \
            threw = true;                                                      \
        }                                                                      \
        if (!threw)                                                            \
            throw std::runtime_error(                                          \
                std::string("Expected exception but none thrown: ") + #stmt);  \
    } while (false)

// -----------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------
using bytes = std::vector<uint8_t>;

// Generate deterministic pseudo-random bytes using mt19937 seeded with 42.
static bytes random_bytes(std::seed_seq::result_type seed, size_t len) {
    std::mt19937 rng(seed);
    bytes data(len);
    std::uniform_int_distribution<unsigned int> dist(0, 255);
    for (size_t i = 0; i < len; ++i)
        data[i] = static_cast<uint8_t>(dist(rng));
    return data;
}

// Fixed 32-byte master key pattern (01 02 ... 20)
static bytes make_master_key() {
    bytes key(32);
    for (int i = 0; i < 32; ++i) key[i] = static_cast<uint8_t>(i + 1);
    return key;
}

// Fixed 16-byte nonce pattern (0A 0B ... 19) for deterministic tests
static bytes make_deterministic_nonce() {
    bytes n(16);
    for (int i = 0; i < 16; ++i) n[i] = static_cast<uint8_t>(0x0A + i);
    return n;
}

// Default-parameter codec (5,1,4,2048,1024) – used in most tests
static RobustNRPC make_default_codec() {
    return RobustNRPC(5, 1, 4, 2048, 1024);
}

// -----------------------------------------------------------------------
// Test functions
// -----------------------------------------------------------------------

void test_roundtrip_small() {
    auto codec = make_default_codec();
    bytes secret(16);
    for (int i = 0; i < 16; ++i) secret[i] = static_cast<uint8_t>(i);

    auto [shares, nonce] = codec.encode(secret);
    bytes recovered = codec.decode(shares, nonce);

    CHECK(recovered == secret);
    printf("    Small roundtrip OK.\n");
}

void test_roundtrip_medium() {
    auto codec = make_default_codec();
    bytes secret = random_bytes(42, 4096);  // 4 KB pseudo-random

    auto [shares, nonce] = codec.encode(secret);
    bytes recovered = codec.decode(shares, nonce);

    CHECK(recovered == secret);
    printf("    Medium roundtrip (4 KB) OK.\n");
}

void test_roundtrip_empty() {
    auto codec = make_default_codec();
    bytes secret; // empty

    auto [shares, nonce] = codec.encode(secret);
    bytes recovered = codec.decode(shares, nonce);

    CHECK(recovered.empty());
    printf("    Empty roundtrip OK.\n");
}

void test_determinism() {
    // The codec is INTENTIONALLY randomized inside encode (the t1-row
    // ramp padding draws fresh CSPRNG bytes — paper Lemma 1 requirement),
    // so encode(s, k, n) on identical inputs produces DIFFERENT shares
    // each call. The decode-side invariant we can assert is:
    //   for the same master_key+nonce, two independent encode calls each
    //   round-trip to the original secret. (And as a sanity check, the
    //   two share sets are NOT byte-identical — confirming the ramp pad
    //   really is randomized.)
    bytes key = make_master_key();
    RobustNRPC codec(5, 1, 4, 2048, 1024, 8, key);
    bytes secret = random_bytes(99, 256);

    bytes nonce = make_deterministic_nonce();

    auto shares1 = codec.encode(secret, nonce);
    auto shares2 = codec.encode(secret, nonce);

    CHECK(shares1.size() == shares2.size());

    bool any_diff = false;
    for (size_t i = 0; i < shares1.size(); ++i)
        if (shares1[i] != shares2[i]) { any_diff = true; break; }
    CHECK(any_diff); // ramp padding must be randomized per encode

    bytes recovered1 = codec.decode(shares1, nonce);
    bytes recovered2 = codec.decode(shares2, nonce);
    CHECK(recovered1 == secret);
    CHECK(recovered2 == secret);
    printf("    Decode-determinism OK (shares differ but both round-trip).\n");
}

void test_dropped_share() {
    auto codec = make_default_codec();
    bytes secret = random_bytes(123, 128);

    auto [shares, nonce] = codec.encode(secret);
    CHECK(shares.size() == 5);

    // Drop share at index 2
    shares.erase(shares.begin() + 2);
    CHECK(shares.size() == 4);

    bytes recovered = codec.decode(shares, nonce);
    CHECK(recovered == secret);
    printf("    Dropped share recovery OK.\n");
}

void test_corrupt_share() {
    auto codec = make_default_codec();
    bytes secret = random_bytes(456, 64);

    auto [shares, nonce] = codec.encode(secret);

    // Corrupt shares[1] by XOR with 0xFF
    for (auto& b : shares[1])
        b ^= 0xFF;

    bytes recovered = codec.decode(shares, nonce);
    CHECK(recovered == secret);
    printf("    Corrupted share recovery OK.\n");
}

void test_bad_nonce_size_encode() {
    auto codec = make_default_codec();
    bytes secret(16, 0x42);
    bytes bad_nonce(15, 0xAA); // only 15 bytes

    CHECK_THROWS(codec.encode(secret, bad_nonce));
    printf("    Bad nonce (encode) correctly throws.\n");
}

void test_bad_nonce_size_decode() {
    auto codec = make_default_codec();
    bytes secret(16, 0x42);
    auto [shares, good_nonce] = codec.encode(secret);

    bytes bad_nonce(15, 0xBB);
    CHECK_THROWS(codec.decode(shares, bad_nonce));
    printf("    Bad nonce (decode) correctly throws.\n");
}

void test_ctor_bad_t1() {
    CHECK_THROWS(RobustNRPC(5, -1, 4, 2048, 1024));
    printf("    Ctor bad t1 correctly throws.\n");
}

void test_ctor_bad_k_vs_t1() {
    CHECK_THROWS(RobustNRPC(5, 2, 3, 2048, 1024));
    printf("    Ctor bad k vs t1 correctly throws.\n");
}

void test_ctor_bad_polar_n() {
    CHECK_THROWS(RobustNRPC(5, 1, 4, 2000, 1024));
    printf("    Ctor bad polar_n correctly throws.\n");
}

void test_ctor_bad_polar_k() {
    CHECK_THROWS(RobustNRPC(5, 1, 4, 2048, 32));
    printf("    Ctor bad polar_k correctly throws.\n");
}

void test_ctor_bad_list_size() {
    CHECK_THROWS(RobustNRPC(5, 1, 4, 2048, 1024, 3));
    printf("    Ctor bad list_size correctly throws.\n");
}

void test_random_shares_rejected() {
    auto codec = make_default_codec();
    bytes secret(16, 0x00);
    auto [good_shares, nonce] = codec.encode(secret);
    size_t share_size = good_shares[0].size();

    std::mt19937 rng(12345);
    std::uniform_int_distribution<unsigned int> dist(0, 255);
    std::vector<bytes> random_shares;
    for (int i = 0; i < 4; ++i) {
        bytes s(share_size);
        for (auto& b : s) b = static_cast<uint8_t>(dist(rng));
        random_shares.push_back(std::move(s));
    }

    CHECK_THROWS(codec.decode(random_shares, nonce));
    printf("    Random shares rejected as expected.\n");
}

// --- New tests as per audit feedback ---

void test_decode_insufficient_shares() {
    auto codec = make_default_codec();
    bytes secret = random_bytes(42, 16);
    auto [shares, nonce] = codec.encode(secret);
    // Only 3 shares, less than k_recon=4
    std::vector<bytes> few_shares(shares.begin(), shares.begin() + 3);
    CHECK_THROWS(codec.decode(few_shares, nonce));
    printf("    Insufficient shares decode correctly throws.\n");
}

void test_decode_wrong_nonce_content() {
    auto codec = make_default_codec();
    bytes secret = random_bytes(123, 32);
    auto [shares, nonce] = codec.encode(secret);
    // A nonce of the correct size but all zeros will differ from the random nonce used
    bytes wrong_nonce(16, 0x00);
    CHECK_THROWS(codec.decode(shares, wrong_nonce));
    printf("    Wrong nonce content decode correctly throws.\n");
}

void test_decode_inconsistent_share_sizes() {
    auto codec = make_default_codec();
    bytes secret = random_bytes(77, 128);
    auto [shares, nonce] = codec.encode(secret);
    // Truncate the third share to half its length
    size_t orig_size = shares[2].size();
    shares[2].resize(orig_size / 2);

    bool threw = false;
    bytes recovered;
    try {
        recovered = codec.decode(shares, nonce);
    } catch (const std::exception&) {
        threw = true;
    } catch (...) {
        threw = true;
    }

    if (threw) {
        printf("    Inconsistent share sizes caused exception.\n");
    } else {
        printf("    Inconsistent share sizes decoded successfully (discarded bad share).\n");
        CHECK(recovered == secret);
    }
}

void test_ctor_n_zero() {
    CHECK_THROWS(RobustNRPC(0, 1, 4, 2048, 1024));
    printf("    Ctor n=0 correctly throws.\n");
}

void test_ctor_k_greater_than_n() {
    CHECK_THROWS(RobustNRPC(3, 1, 5, 2048, 1024));  // k_recon=5 > n=3
    printf("    Ctor k > n correctly throws.\n");
}

void test_ctor_k_zero() {
    CHECK_THROWS(RobustNRPC(5, 1, 0, 2048, 1024));
    printf("    Ctor k=0 correctly throws.\n");
}

void test_ctor_master_key_short() {
    bytes short_key(16, 0xAA);  // 16-byte key instead of expected 32 bytes
    CHECK_THROWS(RobustNRPC(5, 1, 4, 2048, 1024, 8, short_key));
    printf("    Ctor short master_key correctly throws.\n");
}

// -----------------------------------------------------------------------
// New tests added as per the task specification
// -----------------------------------------------------------------------

void test_two_corrupt_shares_fail() {
    auto codec = make_default_codec();
    bytes secret = random_bytes(123, 64);
    auto [shares, nonce] = codec.encode(secret);

    // Corrupt shares[0] and shares[3]
    for (auto& b : shares[0]) b ^= 0xFF;
    for (auto& b : shares[3]) b ^= 0xFF;

    CHECK_THROWS(codec.decode(shares, nonce));
    printf("    Two corrupt shares correctly throws.\n");
}

void test_decode_empty_shares() {
    auto codec = make_default_codec();
    bytes secret(32, 0x42); // arbitrary 32 bytes
    auto [shares, nonce] = codec.encode(secret);

    CHECK_THROWS(codec.decode(std::vector<bytes>{}, nonce));
    printf("    Decode with empty shares correctly throws.\n");
}

void test_generated_nonce_size() {
    auto codec = make_default_codec();
    bytes secret(16, 0x77);
    auto [shares, nonce] = codec.encode(secret); // no explicit nonce

    CHECK(nonce.size() == 16);
    bool all_zero = true;
    for (auto b : nonce) {
        if (b != 0) {
            all_zero = false;
            break;
        }
    }
    CHECK(!all_zero);
    printf("    Generated nonce is 16 bytes and not all zeros.\n");
}

// -----------------------------------------------------------------------
// Main
// -----------------------------------------------------------------------
int main() {
    // --- Constructor validation (logically first) ---
    RUN(test_ctor_n_zero);
    RUN(test_ctor_k_greater_than_n);
    RUN(test_ctor_k_zero);
    RUN(test_ctor_master_key_short);
    RUN(test_ctor_bad_t1);
    RUN(test_ctor_bad_k_vs_t1);
    RUN(test_ctor_bad_polar_n);
    RUN(test_ctor_bad_polar_k);
    RUN(test_ctor_bad_list_size);

    // --- API behaviour / edge cases ---
    RUN(test_bad_nonce_size_encode);
    RUN(test_bad_nonce_size_decode);
    RUN(test_decode_insufficient_shares);
    RUN(test_decode_empty_shares);
    RUN(test_decode_wrong_nonce_content);
    RUN(test_decode_inconsistent_share_sizes);

    // --- Roundtrip correctness ---
    RUN(test_roundtrip_small);
    RUN(test_roundtrip_medium);
    RUN(test_roundtrip_empty);
    RUN(test_determinism);

    // --- Fault tolerance ---
    RUN(test_dropped_share);
    RUN(test_corrupt_share);
    RUN(test_two_corrupt_shares_fail);
    RUN(test_random_shares_rejected);
    RUN(test_generated_nonce_size);

    printf("\nPASSED: %d / %d\n", g_passed, g_passed + g_failed);
    return g_failed == 0 ? 0 : 1;
}


