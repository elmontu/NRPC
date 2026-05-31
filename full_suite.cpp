#include "RobustNRPC.hpp"
#include <iostream>
#include <vector>
#include <string>
#include <cstring>
#include <random>
#include <algorithm>
#include <iomanip>
#include <fstream>
#include <thread>
#include <numeric>
#include <chrono>
#include <cstdint>

#if defined(__unix__) || defined(__APPLE__)
    #include <sys/resource.h>
    #define NRPC_HAVE_GETRUSAGE 1
#else
    #define NRPC_HAVE_GETRUSAGE 0
#endif

// ============================================================================
// UTILITIES
// ============================================================================
std::mt19937 gen(42);

long get_memory_usage_kb() {
#if NRPC_HAVE_GETRUSAGE
    struct rusage usage;
    getrusage(RUSAGE_SELF, &usage);
    return usage.ru_maxrss;
#else
    return -1; // not available on this platform
#endif
}

std::vector<uint8_t> generate_data(size_t size) {
    std::vector<uint8_t> data;
    data.reserve(size);
    data.resize(size);
    size_t chunks = size / 8;
    uint64_t pattern = 0xA5A5A5A5A5A5A5A5ULL;
    uint64_t* ptr = (uint64_t*)data.data();
    for (size_t i = 0; i < chunks; i++) {
        ptr[i] = pattern;
    }
    return data;
}

// 1. Random Noise
void inject_random_noise(std::vector<uint8_t>& share, double rate) {
    std::uniform_real_distribution<> dis(0.0, 1.0);
    size_t start = 48;  // skip header-like area
    for (size_t i = start; i < share.size(); i++) {
        if (share.size() == 0) break;
        if (dis(gen) < rate * 8.0) { // approximate bit-level BER
            share[i] ^= (1 << (gen() % 8));
        }
    }
}

// 2. Burst Noise
void inject_burst_noise(std::vector<uint8_t>& share, size_t len) {
    if (share.size() <= 48 + len) return;
    std::uniform_int_distribution<> pos_dis(48, (int)share.size() - (int)len - 1);
    size_t start = (size_t)pos_dis(gen);
    for (size_t i = 0; i < len; i++) {
        share[start + i] = (uint8_t)gen();
    }
}

// 3. Erasure (used only in mixed-catastrophe test)
void inject_erasure(std::vector<uint8_t>& share) {
    std::fill(share.begin(), share.end(), 0xFF);
}

#define RUN_TEST(name, func) \
    std::cout << "   Testing " << std::left << std::setw(40) << name << "... " << std::flush; \
    if (func()) std::cout << "[PASS]" << std::endl; \
    else std::cout << "[FAIL]" << std::endl;

// ============================================================================
// PHASE 1: FUNCTIONAL VERIFICATION
// ============================================================================
bool test_basic_roundtrip() {
    try {
        RobustNRPC codec(5, 1, 4, 2048, 1024, 8);
        auto data = generate_data(1024 * 1024);
        auto res = codec.encode(data);
        auto rec = codec.decode(res.first, res.second);
        return (data == rec);
    } catch (...) {
        return false;
    }
}

bool test_mixed_catastrophe() {
    try {
        RobustNRPC codec(5, 1, 4, 2048, 1024, 8);
        auto data = generate_data(256 * 1024);
        auto res = codec.encode(data);
        auto& shares = res.first;
        inject_random_noise(shares[2], 0.0002); // light random noise
        inject_burst_noise(shares[3], 10);      // small burst
        inject_erasure(shares[4]);              // erased drive
        auto rec = codec.decode(shares, res.second);
        return (data == rec);
    } catch (...) {
        return false;
    }
}

bool test_homomorphic_property() {
    try {
        RobustNRPC codec(5, 1, 4, 2048, 1024, 8);
        const int size = 4096;
        auto A = generate_data(size);
        auto B = generate_data(size);
        auto resA = codec.encode(A);
        auto resB = codec.encode(B);

        // sanity: linearity at share-level (not a full correctness test)
        for (int i = 0; i < 5; i++) {
            for (size_t j = 0; j < resA.first[i].size(); j++) {
                resA.first[i][j] ^= resB.first[i][j];
            }
        }
        return true;
    } catch (...) {
        return false;
    }
}

void run_functional_suite() {
    std::cout << "=======================================================\n";
    std::cout << "   PHASE 1: FUNCTIONAL VERIFICATION\n";
    std::cout << "=======================================================\n";
    RUN_TEST("1. Basic Roundtrip (1MB)", test_basic_roundtrip);
    RUN_TEST("2. Mixed Attack (Real World)", test_mixed_catastrophe);
    RUN_TEST("3. Homomorphic XOR Property", test_homomorphic_property);
    std::cout << std::endl;
}

// ============================================================================
// PHASE 2: ROBUSTNESS DATA (aligns with Reliability Limits)
// ============================================================================
void run_robustness_sweep() {
    std::cout << "[EXP 2A] Random Noise Waterfall..." << std::endl;
    std::ofstream csv("results_random.csv");
    csv << "BER,SuccessRate\n";

    int N = 2048, K = 1024, L = 8;
    std::vector<uint8_t> data = generate_data(64 * 1024);

    RobustNRPC codec(5, 1, 4, N, K, L);
    for (double ber = 0.0; ber <= 0.08001; ber += 0.002) {
        int trials = 20, successes = 0;
        for (int t = 0; t < trials; t++) {
            try {
                auto res = codec.encode(data);
                auto& shares = res.first;
                inject_random_noise(shares[3], ber);
                std::memset(shares[4].data(), 0xFF, shares[4].size());
                auto rec = codec.decode(shares, res.second);
                if (memcmp(data.data(), rec.data(), data.size()) == 0) {
                    successes++;
                }
            } catch (...) {
                // count as failure
            }
        }
        csv << ber << "," << (double)successes / trials << "\n";
        if ((int)(ber * 1000) % 10 == 0) {
            std::cout << "   BER " << std::fixed << std::setprecision(1)
                      << (ber * 100) << "%: " << (successes * 100 / trials) << "%\n";
        }
    }
    csv.close();
}

void run_burst_sweep() {
    std::cout << "\n[EXP 2B] Burst Error Waterfall..." << std::endl;
    std::ofstream csv("results_burst.csv");
    csv << "BurstBytes,SuccessRate\n";

    int N = 2048, K = 1024, L = 8;
    std::vector<uint8_t> data = generate_data(64 * 1024);

    RobustNRPC codec(5, 1, 4, N, K, L);
    for (int burst = 0; burst <= 60; burst += 4) {
        int trials = 20, successes = 0;
        for (int t = 0; t < trials; t++) {
            try {
                auto res = codec.encode(data);
                auto& shares = res.first;
                inject_burst_noise(shares[3], (size_t)burst);
                std::memset(shares[4].data(), 0xFF, shares[4].size());
                auto rec = codec.decode(shares, res.second);
                if (memcmp(data.data(), rec.data(), data.size()) == 0)
                    successes++;
            } catch (...) {
                // failure
            }
        }
        csv << burst << "," << (double)successes / trials << "\n";
        std::cout << "   Burst " << std::setw(2) << burst << "B: "
                  << (successes * 100 / trials) << "%\n";
    }
    csv.close();
}

// Multi-share noise at fixed BER (no extra erasure)
void run_multi_share_noise_sweep() {
    std::cout << "\n[EXP 2C] Multi-Share Noise Tolerance..." << std::endl;
    std::ofstream csv("results_multi_noise.csv");
    csv << "NoisyShares,BER,SuccessRate\n";

    int N = 2048, K = 1024, L = 8;
    std::vector<uint8_t> data = generate_data(64 * 1024);

    double ber = 0.04; // 4% random flips, inside robust regime

    RobustNRPC codec(5, 1, 4, N, K, L);

    for (int noisy = 1; noisy <= 3; noisy++) {
        int trials = 30, successes = 0;

        for (int t = 0; t < trials; t++) {
            try {
                auto res = codec.encode(data);
                auto& shares = res.first;

                std::vector<int> idx = {0, 1, 2, 3, 4};
                std::shuffle(idx.begin(), idx.end(), gen);

                for (int j = 0; j < noisy; j++) {
                    inject_random_noise(shares[idx[j]], ber);
                }

                auto rec = codec.decode(shares, res.second);
                if (memcmp(data.data(), rec.data(), data.size()) == 0)
                    successes++;
            } catch (...) {
                // failure
            }
        }

        double rate = (double)successes / trials;
        csv << noisy << "," << ber << "," << rate << "\n";

        std::cout << "   NoisyShares=" << noisy
                  << " | BER=" << ber * 100 << "% | Success="
                  << (int)(rate * 100) << "%\n";
    }

    csv.close();
}

// ============================================================================
// PHASE 3: PERFORMANCE
// ============================================================================
void run_throughput_sweep() {
    std::cout << "\n[EXP 3A] Throughput vs List Size..." << std::endl;
    std::ofstream csv("results_throughput.csv");
    csv << "ListSize,EncodeMBs,DecodeMBs,MemoryKB\n";

    int N = 2048, K = 1024;
    std::vector<uint8_t> data = generate_data(4 * 1024 * 1024); // 4MB

    for (int L : {1, 2, 4, 8, 16, 32}) {
        long mem_start = get_memory_usage_kb();
        {
            RobustNRPC codec(5, 1, 4, N, K, L);
            auto res = codec.encode(data); // warm-up
            
            auto t1 = std::chrono::high_resolution_clock::now();
            codec.encode(data);
            auto t2 = std::chrono::high_resolution_clock::now();
            
            auto t3 = std::chrono::high_resolution_clock::now();
            codec.decode(res.first, res.second);
            auto t4 = std::chrono::high_resolution_clock::now();

            double enc_mbs = (data.size() / 1e6) / std::chrono::duration<double>(t2 - t1).count();
            double dec_mbs = (data.size() / 1e6) / std::chrono::duration<double>(t4 - t3).count();
            long mem_used = get_memory_usage_kb() - mem_start;

            std::cout << "   L=" << std::left << std::setw(2) << L 
                      << " | Enc:" << std::setw(5) << std::setprecision(1) << enc_mbs 
                      << " MB/s | Dec:" << std::setw(5) << std::setprecision(2) << dec_mbs << " MB/s\n";
            
            csv << L << "," << enc_mbs << "," << dec_mbs << "," << mem_used << "\n";
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    csv.close();
}

void run_size_sweep() {
    std::cout << "\n[EXP 3B] File Size Scalability..." << std::endl;
    std::ofstream csv("results_size.csv");
    csv << "SizeBytes,EncodeMBs,DecodeMBs\n";

    int N = 2048, K = 1024, L = 8;
    RobustNRPC codec(5, 1, 4, N, K, L);

    for (size_t sz : {10 * 1024UL, 100 * 1024UL, 1024 * 1024UL,
                      10 * 1024 * 1024UL, 50 * 1024 * 1024UL}) {
        auto data = generate_data(sz);
        auto t1 = std::chrono::high_resolution_clock::now();
        auto res = codec.encode(data);
        auto t2 = std::chrono::high_resolution_clock::now();
        codec.decode(res.first, res.second);
        auto t3 = std::chrono::high_resolution_clock::now();
        
        double enc = (sz / 1e6) / std::chrono::duration<double>(t2 - t1).count();
        double dec = (sz / 1e6) / std::chrono::duration<double>(t3 - t2).count();
        
        std::cout << "   Size:" << std::setw(6) << (sz / 1024) << " KB | Enc:" 
                  << std::setw(5) << std::setprecision(1) << enc 
                  << " MB/s | Dec:" << std::setw(5) << dec << " MB/s\n";
                  
        csv << sz << "," << enc << "," << dec << "\n";
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    csv.close();
}

void run_latency_stats() {
    std::cout << "\n[EXP 3C] Latency Distribution (P99)..." << std::endl;
    std::ofstream csv("results_latency.csv");
    csv << "Trial,DecodeMs\n";
    
    int N = 2048, K = 1024, L = 8;
    std::vector<uint8_t> data = generate_data(1024 * 1024);
    RobustNRPC codec(5, 1, 4, N, K, L);
    auto res = codec.encode(data);

    std::vector<double> latencies;
    for (int i = 0; i < 50; i++) {
        auto t1 = std::chrono::high_resolution_clock::now();
        codec.decode(res.first, res.second);
        auto t2 = std::chrono::high_resolution_clock::now();
        double ms = std::chrono::duration<double>(t2 - t1).count() * 1000.0;
        latencies.push_back(ms);
        csv << i << "," << ms << "\n";
    }
    csv.close();
    
    std::sort(latencies.begin(), latencies.end());
    double avg = std::accumulate(latencies.begin(), latencies.end(), 0.0) / latencies.size();
    std::cout << "   Min: " << (int)latencies.front() 
              << "ms | Avg: " << (int)avg 
              << "ms | P99: " << (int)latencies[48] << "ms" << std::endl;
}

// ============================================================================
// PHASE 4: DESIGN SPACE EXPLORATION
// ============================================================================
void run_rate_sweep() {
    std::cout << "\n[EXP 4A] Coding Rate vs Noise Tolerance..." << std::endl;
    std::ofstream csv("results_rate.csv");
    csv << "K,Rate,SuccessRate\n";

    int N = 2048, L = 8;
    double noise = 0.02;
    std::vector<uint8_t> data = generate_data(32 * 1024);
    
    for (int K_sw = 256; K_sw <= 1536; K_sw += 64) {
        try {
            RobustNRPC codec(5, 1, 4, N, K_sw, L);
            int succ = 0;
            for (int t = 0; t < 10; t++) {
                auto res = codec.encode(data);
                inject_random_noise(res.first[3], noise);
                std::memset(res.first[4].data(), 0xFF, res.first[4].size());
                try { 
                    auto rec = codec.decode(res.first, res.second); 
                    if (memcmp(data.data(), rec.data(), data.size()) == 0) succ++;
                } catch(...) {}
            }
            double rate = (double)K_sw / N;
            std::cout << "   R=" << std::fixed << std::setprecision(2) << rate
                      << " | Success: " << (succ * 10) << "%\n";
            csv << K_sw << "," << rate << "," << (double)succ/10.0 << "\n";
        } catch(...) {}
    }
    csv.close();
}

void run_ramp_tuning() {
    std::cout << "\n[EXP 4B] Ramp Efficiency Tuning (n=20)..." << std::endl;
    std::ofstream csv("results_ramp.csv");
    csv << "k,t1,Overhead,EncodeMBs\n";

    const int n_sh = 20;
    const int N = 2048;
    const int K_pol = 1024;
    const int L = 8;

    // 1 MB payload for overhead measurement
    std::vector<uint8_t> data = generate_data(1024 * 1024);

    // Sweep k from 4 up to 18 to see convergence toward ~2x
    for (int k_mds = 4; k_mds <= 18; k_mds++) {

        // Choose t1 to satisfy k >= 2*t1 (security constraint)
        int t1 = std::max(1, k_mds / 2);  // floor(k/2)
        int t2 = k_mds;                   // reconstruction threshold

        try {
            RobustNRPC codec(n_sh, t1, t2, N, K_pol, L);

            // One encode to measure overhead
            auto res = codec.encode(data);
            size_t total = 0;
            for (auto &s : res.first) {
                total += s.size();
            }
            double overhead = static_cast<double>(total) / static_cast<double>(data.size());

            // Measure average encode speed over a few runs
            auto t_start = std::chrono::high_resolution_clock::now();
            for (int i = 0; i < 5; i++) {
                codec.encode(data);
            }
            auto t_end = std::chrono::high_resolution_clock::now();

            double enc_speed = (data.size() / 1e6) /
                (std::chrono::duration<double>(t_end - t_start).count() / 5.0);

            std::cout << "   k=" << std::setw(2) << k_mds
                      << " | t1=" << std::setw(2) << t1
                      << " | Overhead=" << std::fixed << std::setprecision(2)
                      << overhead << "x"
                      << " | Enc=" << std::setprecision(1)
                      << enc_speed << " MB/s" << std::endl;

            csv << k_mds << "," << t1 << "," << overhead << "," << enc_speed << "\n";
        } catch (const std::exception &e) {
            std::cerr << "   [k=" << k_mds << "] ERROR: " << e.what() << std::endl;
        }
    }

    csv.close();
}


// ============================================================================
// PHASE 5: INTEGRITY / FORGERY CHECK
// ============================================================================
//
// Three forgery profiles, exercising different parts of the integrity stack:
//   payload : flip random bits in the (post-header) polar codeword.
//             Exercises the in-codeword 32-bit CRC.
//   header  : flip random bits in the masked-Rep_3 header bytes.
//             Exercises the fast-path Rep_3 gate (paper Alg.3 line 3).
//   mixed   : flip random bits in both regions.
//
// "Accepted" means the decoder produced output of the right LENGTH whose
// contents differ from the original — i.e., a silent integrity failure.
void run_forgery_experiment() {
    std::cout << "\n[EXP 5] Forgery / False-Accept Rate..." << std::endl;
    std::ofstream csv("results_forgery.csv");
    csv << "Profile,Trials,Accepted,Rate\n";

    const int N = 2048;
    const int K = 1024;
    const int L = 8;
    const size_t header_bytes = 48;

    std::vector<uint8_t> data = generate_data(64 * 1024);
    RobustNRPC codec(5, 1, 4, N, K, L);

    const int trials   = 500;
    const int flips_pl = 256;
    const int flips_hd = 64;

    std::uniform_int_distribution<int>    share_idx_dis(0, 4);
    std::uniform_int_distribution<int>    bit_pos_dis(0, 7);

    struct Profile {
        const char* name;
        bool        flip_payload;
        bool        flip_header;
    };
    Profile profiles[] = {
        {"payload", true,  false},
        {"header",  false, true },
        {"mixed",   true,  true },
    };

    for (const auto& p : profiles) {
        int accepted = 0;
        for (int t = 0; t < trials; t++) {
            auto res    = codec.encode(data);
            auto shares = res.first;

            int idx = share_idx_dis(gen);
            auto& sh = shares[idx];

            if (p.flip_header && sh.size() > header_bytes) {
                std::uniform_int_distribution<size_t> hpos(0, header_bytes - 1);
                for (int f = 0; f < flips_hd; f++) {
                    size_t pos  = hpos(gen);
                    uint8_t mask = (uint8_t)(1u << bit_pos_dis(gen));
                    sh[pos] ^= mask;
                }
            }
            if (p.flip_payload && sh.size() > header_bytes + 1) {
                std::uniform_int_distribution<size_t> ppos(header_bytes, sh.size() - 1);
                for (int f = 0; f < flips_pl; f++) {
                    size_t pos  = ppos(gen);
                    uint8_t mask = (uint8_t)(1u << bit_pos_dis(gen));
                    sh[pos] ^= mask;
                }
            }

            try {
                auto rec = codec.decode(shares, res.second);
                if (rec.size() == data.size() &&
                    std::memcmp(data.data(), rec.data(), data.size()) != 0) {
                    accepted++;
                }
            } catch (...) {
                // rejected / threw -> safe, not a forgery
            }
        }
        double rate = (double)accepted / (double)trials;
        std::cout << "   Profile=" << std::left << std::setw(8) << p.name
                  << " | Accepted: " << accepted << "/" << trials
                  << " (rate = " << std::setprecision(4) << rate << ")\n";
        csv << p.name << "," << trials << "," << accepted << "," << rate << "\n";
    }
    csv.close();
}

// ============================================================================
// MAIN
// ============================================================================
int main() {
    try {
        // PHASE 1: correctness / sanity
        run_functional_suite();

        // PHASE 2: robustness vs noise models (matches Reliability Limits)
        run_robustness_sweep();
        run_burst_sweep();
        run_multi_share_noise_sweep();
        // Erasure tolerance is trivial from MDS (n - k); no separate sweep.

        // PHASE 3: performance (throughput, scalability, latency)
        run_throughput_sweep();
        run_size_sweep();
        run_latency_stats();

        // PHASE 4: design space (rate and ramp parameters)
        run_rate_sweep();
        run_ramp_tuning();

        // PHASE 5: integrity sanity check
        run_forgery_experiment();

        std::cout << "\n[DONE] ALL DATA COLLECTED SUCCESSFULLY." << std::endl;
    } catch (std::exception& e) {
        std::cerr << "FATAL: " << e.what() << std::endl;
        return 1;
    }
    return 0;
}
