#include "thread_pool.hpp"

#include <memory>
#include <stdexcept>
#include <utility>

namespace nrpc {
namespace detail {

NRPCThreadPool::NRPCThreadPool(size_t n_threads) {
    if (n_threads == 0) n_threads = 1;
    workers_.reserve(n_threads);
    for (size_t i = 0; i < n_threads; ++i) {
        workers_.emplace_back([this]() { run_loop(); });
    }
}

NRPCThreadPool::~NRPCThreadPool() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        stop_ = true;
    }
    cv_.notify_all();
    for (auto& t : workers_) if (t.joinable()) t.join();
}

std::future<void> NRPCThreadPool::submit(std::function<void()> task) {
    auto pkg = std::make_shared<std::packaged_task<void()>>(std::move(task));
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

void NRPCThreadPool::run_loop() {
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

} // namespace detail
} // namespace nrpc
