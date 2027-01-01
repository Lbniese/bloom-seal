#pragma once
#include <bloom/seal/seal.hpp>
#include <openssl/crypto.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace bloom::seal::detail {
using Byte = unsigned char;
using Bytes = std::vector<Byte>;
using View = std::span<const Byte>;
using Nonce = std::array<Byte, 12>;

// Owned byte buffer whose storage is cleansed on destruction. Non-copyable;
// moves transfer ownership and leave the source empty. Used for all key
// material, shared secrets and derived key schedules. Cleansing is best-effort
// (compiler-resistant via OPENSSL_cleanse) and does not cover OS swap/coredumps.
class Secret {
public:
    // Generous upper bound (1 GiB) for a single secret buffer; oversized
    // requests fail deterministically before attempting an allocation.
    static constexpr std::size_t max_size = std::size_t{1} << 30;
    explicit Secret(std::size_t n = 0) : data_(n ? checked_alloc(n) : nullptr), size_(n), capacity_(n) {}
    // Copies the supplied bytes into owned storage and cleanses the source
    // buffer before returning, so moved-in temporaries leave no residue.
    explicit Secret(Bytes b) {
        if (!b.empty()) {
            try {
                if (b.size() > max_size) throw std::length_error("secret buffer exceeds size limit");
                std::unique_ptr<Byte[]> owned(new Byte[b.size()]()); // may throw before touching b
                std::copy(b.begin(), b.end(), owned.get());
                capacity_ = size_ = b.size();
                data_ = std::move(owned);
            } catch (...) {
                OPENSSL_cleanse(b.data(), b.size());
                throw;
            }
            OPENSSL_cleanse(b.data(), b.size());
        }
    }
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
    Secret(Secret&& other) noexcept
        : data_(std::move(other.data_)), size_(other.size_), capacity_(other.capacity_) {
        other.size_ = other.capacity_ = 0;
    }
    Secret& operator=(Secret&& other) noexcept {
        if (this != &other) {
            cleanse();
            data_.reset();
            size_ = capacity_ = 0;
            data_ = std::move(other.data_);
            size_ = other.size_;
            capacity_ = other.capacity_;
            other.size_ = other.capacity_ = 0;
        }
        return *this;
    }
    ~Secret() { cleanse(); }

    Byte* data() noexcept { return data_.get(); }
    const Byte* data() const noexcept { return data_.get(); }
    std::size_t size() const noexcept { return size_; }
    std::size_t capacity() const noexcept { return capacity_; }
    bool empty() const noexcept { return size_ == 0; }
    Byte& operator[](std::size_t i) noexcept { return data_[i]; }
    const Byte& operator[](std::size_t i) const noexcept { return data_[i]; }
    // Preallocates secret storage without changing size(). Reallocation copies
    // existing bytes into zeroed fresh storage and cleanses the complete old
    // allocation before releasing it; a failed allocation leaves *this
    // unchanged. Used before writing key encodings to avoid repeated
    // reallocations leaving secret material in freed memory.
    void reserve(std::size_t n) {
        if (n <= capacity_) return;
        if (n > max_size) throw std::length_error("secret buffer exceeds size limit");
        std::unique_ptr<Byte[]> grown(new Byte[n]()); // may throw; *this untouched
        if (size_ != 0) std::copy(data_.get(), data_.get() + size_, grown.get());
        if (data_) OPENSSL_cleanse(data_.get(), capacity_);
        data_ = std::move(grown);
        capacity_ = n;
    }
    // Secure resize: shrinking cleanses the removed tail before hiding it;
    // growing inside existing capacity zeroes the new tail; growing beyond
    // capacity allocates fresh zeroed storage, copies, and cleanses the entire
    // old allocation before freeing it. A failed allocation leaves *this
    // unchanged (strong exception guarantee) and no secret bytes are freed
    // un-cleansed.
    void resize(std::size_t n) {
        if (n == size_) return;
        if (n < size_) {
            OPENSSL_cleanse(data_.get() + n, size_ - n);
            size_ = n;
            return;
        }
        if (n <= capacity_) {
            // Newly exposed bytes are zeroed (OPENSSL_cleanse also keeps this
            // explicit and compiler-resistant without vector reallocation).
            OPENSSL_cleanse(data_.get() + size_, n - size_);
            size_ = n;
            return;
        }
        reserve(n);
        size_ = n;
    }
    void push_back(Byte b) {
        resize(size_ + 1);
        data_[size_ - 1] = b;
    }
    // Swaps storage with another Secret without copying or exposing bytes.
    void swap(Secret& other) noexcept {
        using std::swap;
        swap(data_, other.data_);
        swap(size_, other.size_);
        swap(capacity_, other.capacity_);
    }
    View view() const noexcept { return {data_.get(), size_}; }
    operator View() const noexcept { return view(); }
#ifdef BLOOM_SEAL_TESTING
    // Test-only view of allocated backing storage (used to verify that removed
    // secret bytes are zeroed rather than merely hidden beyond size()).
    View test_capacity_view() const noexcept { return {data_.get(), capacity_}; }
#endif

private:
    static Byte* checked_alloc(std::size_t n) {
        if (n > max_size) throw std::length_error("secret buffer exceeds size limit");
        return new Byte[n]();
    }
    void cleanse() noexcept {
        if (data_ && capacity_ != 0) OPENSSL_cleanse(data_.get(), capacity_);
    }
    std::unique_ptr<Byte[]> data_;
    std::size_t size_ = 0;
    std::size_t capacity_ = 0;
};

inline View bytes(std::string_view s) noexcept {
    return {reinterpret_cast<const Byte*>(s.data()), s.size()};
}
inline View bytes(const Secret& s) noexcept { return s.view(); }

inline Bytes concat(std::initializer_list<View> parts) {
    std::size_t n = 0;
    for (auto p : parts) n += p.size();
    Bytes r;
    r.reserve(n);
    for (auto p : parts) r.insert(r.end(), p.begin(), p.end());
    return r;
}

template<class T, void(*Free)(T*)> using Ptr = std::unique_ptr<T, decltype(Free)>;

void check(bool ok, std::string_view what);

inline bool constant_time_equal(View a, View b) noexcept {
    if (a.size() != b.size()) return false;
    return a.empty() || CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}
}
