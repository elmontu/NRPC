#ifndef NRPC_INTERNAL_THREAD_POOL_HPP
#define NRPC_INTERNAL_THREAD_POOL_HPP

#include <condition_variable>
#include <cstddef>
#include <functional>
#include <future>
#include <mutex>
#include <queue>
#include <thread>
#include <vector>

namespace nrpc {
namespace detail {

// ============================================================================
// NRPCThreadPool — fixed-size pool with per-task futures.
//
// Replaces per-call std::async fan-out in encode/decode. submit() returns
// a std::future<void> whose get() rethrows any exception raised by the
// task. The pool is constructed with min(n_shares, hardware_concurrency)
// threads and destroyed in RobustNRPC's dtor.
// ============================================================================
class NRPCThreadPool {
public:
    // n_threads == 0 is treated as 1 (defensive fallback — a zero-thread
    // pool would deadlock on the first submit). Callers should not pass 0.
    explicit NRPCThreadPool(size_t n_threads);
    ~NRPCThreadPool();

    NRPCThreadPool(const NRPCThreadPool&)            = delete;
    NRPCThreadPool& operator=(const NRPCThreadPool&) = delete;

    std::future<void> submit(std::function<void()> task);

private:
    void run_loop();

    std::vector<std::thread>          workers_;
    std::queue<std::function<void()>> queue_;
    std::mutex                        mu_;
    std::condition_variable           cv_;
    bool                              stop_ = false;
};

} // namespace detail
} // namespace nrpc

#endif // NRPC_INTERNAL_THREAD_POOL_HPP
