#pragma once
// Internal opt-in bounded worker pool and batch pipeline used by the parallel
// chunk scheduler in age.cpp and native/payload.cpp. Not part of the public API
// or the stable C ABI.
//
// Design constraints:
//  - A single caller thread performs all stream input/output; worker threads
//    only transform self-contained 64 KiB chunk slots. Streams are never
//    touched concurrently.
//  - Two batches of at most `capacity` chunks are alive at once (double
//    buffering), so memory is bounded by 2 * capacity * (plaintext chunk +
//    ciphertext chunk). No unbounded queue exists.
//  - Chunks are emitted strictly in stream order by the caller thread after
//    authentication/format checks; worker results are never published directly.
//  - If a task throws, no further tasks of that batch are started, in-flight
//    tasks finish, the lowest-index failure is rethrown by wait(), and the pool
//    destructor joins every thread. The pipeline drains a running batch before
//    propagating a reader/emitter failure so slots always outlive workers.
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <exception>
#include <mutex>
#include <system_error>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace bloom::seal::detail {

inline constexpr unsigned max_worker_threads = 64;

#ifdef BLOOM_SEAL_TESTING
// Test-only fault injection: when set to a value N, BatchExecutor creation
// throws after N worker threads have been started (used to verify rollback
// without relying on resource exhaustion). ~0u disables injection.
inline unsigned test_thread_start_fail_after = ~0u;
#endif

class BatchExecutor {
public:
    explicit BatchExecutor(unsigned workers) : workers_(workers) {
        threads_.reserve(workers_);
        try {
            for (unsigned i = 0; i < workers_; ++i) {
#ifdef BLOOM_SEAL_TESTING
                if (i == test_thread_start_fail_after)
                    throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again),
                                            "test-injected thread creation failure");
#endif
                threads_.emplace_back([this] { worker_loop(); });
            }
        } catch (...) {
            // Signal already-started workers to stop and join them before
            // unwinding; destroying joinable std::thread objects would call
            // std::terminate().
            {
                std::lock_guard<std::mutex> lock(mutex_);
                stop_ = true;
                ++generation_;
            }
            wake_.notify_all();
            for (std::thread& t : threads_) {
                if (t.joinable()) t.join();
            }
            throw;
        }
    }

    ~BatchExecutor() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stop_ = true;
            ++generation_;
        }
        wake_.notify_all();
        for (std::thread& t : threads_) t.join();
    }

    BatchExecutor(const BatchExecutor&) = delete;
    BatchExecutor& operator=(const BatchExecutor&) = delete;

    // Starts a batch; `fn` must stay alive until wait()/wait_silent() returns.
    template <class Fn>
    void submit(std::size_t count, Fn& fn) {
        if (active_ != 0 || count == 0) return;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            job_ = static_cast<void*>(&fn);
            invoke_ = [](void* job, std::size_t index) { (*static_cast<Fn*>(job))(index); };
            job_count_ = count;
            next_.store(0, std::memory_order_relaxed);
            cancel_.store(false, std::memory_order_relaxed);
            error_index_ = count;
            error_ = nullptr;
            active_ = workers_;
            ++generation_;
        }
        wake_.notify_all();
    }

    // Blocks until the submitted batch finished, then rethrows the lowest-index
    // task exception, if any (the error is cleared afterwards).
    void wait() {
        std::exception_ptr error;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            done_.wait(lock, [this] { return active_ == 0; });
            error = error_;
            error_ = nullptr;
            job_ = nullptr;
            invoke_ = nullptr;
            job_count_ = 0;
        }
        if (error) std::rethrow_exception(error);
    }

    // Blocks until the submitted batch finished and discards any task error
    // (cleanup path only).
    void wait_silent() noexcept {
        std::unique_lock<std::mutex> lock(mutex_);
        done_.wait(lock, [this] { return active_ == 0; });
        error_ = nullptr;
        job_ = nullptr;
        invoke_ = nullptr;
        job_count_ = 0;
    }

    template <class Fn>
    void run(std::size_t count, Fn& fn) {
        if (count == 0) return;
        submit(count, fn);
        wait();
    }

    std::size_t worker_count() const noexcept { return workers_; }

private:
    void worker_loop() {
        unsigned long long seen = 0;
        for (;;) {
            void* job = nullptr;
            void (*invoke)(void*, std::size_t) = nullptr;
            std::size_t count = 0;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                wake_.wait(lock, [&] { return stop_ || generation_ != seen; });
                if (stop_) return;
                seen = generation_;
                job = job_;
                invoke = invoke_;
                count = job_count_;
            }
            for (;;) {
                if (cancel_.load(std::memory_order_relaxed)) break;
                const std::size_t index = next_.fetch_add(1, std::memory_order_relaxed);
                if (index >= count) break;
                try {
                    invoke(job, index);
                } catch (...) {
                    std::lock_guard<std::mutex> lock(mutex_);
                    if (index < error_index_) {
                        error_index_ = index;
                        error_ = std::current_exception();
                    }
                    cancel_.store(true, std::memory_order_relaxed);
                    break;
                }
            }
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (--active_ == 0) done_.notify_one();
            }
        }
    }

    unsigned workers_;
    std::vector<std::thread> threads_;
    std::mutex mutex_;
    std::condition_variable wake_;
    std::condition_variable done_;
    unsigned long long generation_ = 0;
    bool stop_ = false;
    unsigned active_ = 0;
    void* job_ = nullptr;
    void (*invoke_)(void*, std::size_t) = nullptr;
    std::size_t job_count_ = 0;
    std::atomic<std::size_t> next_{0};
    std::atomic<bool> cancel_{false};
    std::size_t error_index_ = 0;
    std::exception_ptr error_;
};

// Double-buffered batch pipeline. All callbacks run on the caller thread except
// `work(batch, index)`, which may run concurrently on worker threads for
// distinct indices of one batch. Requirements:
//   Batch: default-constructible, with `prepare(capacity)` (sizes slots),
//          and members `count` (number of valid slots filled) and `done`
//          (fill reached end of input).
//   fill(batch): fills batch.count slots (and sets done); may throw.
//   work(batch, i): transforms slot i; exceptions propagate via the executor.
//   emit(batch, more_after): runs on the caller thread in stream order after
//          all slots of the batch are ready; `more_after` is true when at least
//          one byte of a further batch was already read from the input.
// If everything fits into the first batch the work runs inline on the caller
// thread and no worker threads are spawned (small-payload fast path).
template <class Batch, class Fill, class Work, class Emit>
void run_batch_pipeline(unsigned workers, std::size_t capacity, Fill&& fill, Work&& work, Emit&& emit) {
    Batch a;
    Batch b;
    a.prepare(capacity);
    b.prepare(capacity);
    fill(a);
    if (a.done) {
        for (std::size_t i = 0; i < a.count; ++i) work(a, i);
        emit(a, false);
        return;
    }
    using WorkT = std::remove_reference_t<Work>;
    struct Job {
        Batch* batch = nullptr;
        WorkT* work = nullptr;
        void operator()(std::size_t i) const { (*work)(*batch, i); }
    } job;
    job.work = &work;
    // Declared after `job` so the pool (which may own in-flight worker calls
    // referencing job) is destroyed before the job object on any unwind path.
    BatchExecutor pool(workers);
    Batch* cur = &a;
    Batch* nxt = &b;
    job.batch = cur;
    pool.submit(cur->count, job);
    for (;;) {
        bool have_next = false;
        if (!cur->done) {
            try {
                fill(*nxt);
            } catch (...) {
                pool.wait_silent();
                throw;
            }
            have_next = nxt->count > 0;
        }
        pool.wait();
        if (have_next) {
            job.batch = nxt;
            pool.submit(nxt->count, job);
        }
        try {
            emit(*cur, have_next);
        } catch (...) {
            pool.wait_silent();
            throw;
        }
        if (!have_next) break;
        std::swap(cur, nxt);
    }
}

} // namespace bloom::seal::detail
