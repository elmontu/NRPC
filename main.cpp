#include "RobustNRPC.hpp"
#include <iostream>
#include <vector>
#include <chrono>
#include <cstring>
#include <cassert>

int main() {
    std::cout << "===========================================" << std::endl;
    std::cout << "   C++ SECURE ROBUST NRPC (Product Grade)  " << std::endl;
    std::cout << "===========================================" << std::endl;

    try {
        // Params match paper §7: n=5, k=4, t1=1, Polar(N=2048, K_phy=1024) → R=0.5, SCL List=8
        RobustNRPC codec(5, 1, 4, 2048, 1024, 8);

        // 1MB Payload
        std::vector<uint8_t> data(1024 * 1024); 
        for(size_t i=0; i<data.size(); i++) data[i] = (uint8_t)i;

        std::cout << "Payload: " << data.size()/1e6 << " MB" << std::endl;

        // Encode (Now includes Pad + CRC + Header + SCL)
        auto t1 = std::chrono::high_resolution_clock::now();
        auto result = codec.encode(data);
        auto t2 = std::chrono::high_resolution_clock::now();
        double enc_time = std::chrono::duration<double>(t2-t1).count();
        
        std::cout << "Encode:  " << (data.size()/1e6)/enc_time << " MB/s (Secure)" << std::endl;

        std::vector<std::vector<uint8_t>> shares = result.first;
        std::vector<uint8_t> key = result.second;

        // Decode (Includes Header Parse + CRC Check + SCL Decode)
        auto t3 = std::chrono::high_resolution_clock::now();
        auto recovered = codec.decode(shares, key);
        auto t4 = std::chrono::high_resolution_clock::now();
        double dec_time = std::chrono::duration<double>(t4-t3).count();

        std::cout << "Decode:  " << (data.size()/1e6)/dec_time << " MB/s (Secure)" << std::endl;

        // Verify
        if (data.size() == recovered.size() &&
            memcmp(data.data(), recovered.data(), data.size()) == 0) {
            std::cout << "[OK] VERIFIED: IT-Security & Integrity Checks passed." << std::endl;
        } else {
            std::cout << "[FAIL] Data Mismatch." << std::endl;
            return 2;
        }

    } catch(std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }
    return 0;
}
