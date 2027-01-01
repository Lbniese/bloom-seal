#pragma once
// Stream buffers used to avoid leaving plaintext/secret copies in std::string
// or std::stringstream internal storage. Internal to the library and CLI.
//
//  - ConstInputBuf is a non-owning, seekable input stream over caller-owned
//    memory: reading copies nothing into the library heap.
//  - WipingOutputBuf accumulates output in a manually grown buffer whose old
//    allocation and final storage are cleansed with OPENSSL_cleanse.
//  - DiscardBuf accepts and discards every byte (verify-only sinks).
//
// As with all best-effort wiping, standard stream state and OS-level copies
// (swap, core dumps, filesystem journaling) are outside this guarantee.
#include <openssl/crypto.h>
#include <cstddef>
#include <cstring>
#include <ios>
#include <istream>
#include <limits>
#include <memory>
#include <ostream>
#include <streambuf>
#include <string_view>

namespace bloom::seal::detail {

class ConstInputBuf : public std::streambuf {
public:
    ConstInputBuf(const void* data, std::size_t len) {
        char* p = const_cast<char*>(static_cast<const char*>(data));
        if (p == nullptr || len == 0) {
            begin_ = end_ = &dummy_;
            setg(&dummy_, &dummy_, &dummy_);
        } else {
            begin_ = p;
            end_ = p + len;
            setg(begin_, begin_, end_);
        }
    }
    explicit ConstInputBuf(std::string_view s) : ConstInputBuf(s.data(), s.size()) {}
    ConstInputBuf(const ConstInputBuf&) = delete;
    ConstInputBuf& operator=(const ConstInputBuf&) = delete;

protected:
    pos_type seekoff(off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which) override {
        if ((which & std::ios_base::in) == 0) return pos_type(off_type(-1));
        off_type base = 0;
        switch (dir) {
        case std::ios_base::beg: base = 0; break;
        case std::ios_base::cur: base = static_cast<off_type>(gptr() - begin_); break;
        case std::ios_base::end: base = static_cast<off_type>(end_ - begin_); break;
        default: return pos_type(off_type(-1));
        }
        if (off > 0 && base > std::numeric_limits<off_type>::max() - off) return pos_type(off_type(-1));
        const off_type pos = base + off;
        if (pos < 0 || pos > static_cast<off_type>(end_ - begin_)) return pos_type(off_type(-1));
        setg(begin_, begin_ + pos, end_);
        return pos_type(pos);
    }
    pos_type seekpos(pos_type sp, std::ios_base::openmode which) override {
        return seekoff(off_type(sp), std::ios_base::beg, which);
    }

private:
    char dummy_ = 0;
    char* begin_ = &dummy_;
    char* end_ = &dummy_;
};

class WipingOutputBuf : public std::streambuf {
public:
    // max_bytes == 0 means no explicit limit (only addressable-size limits).
    explicit WipingOutputBuf(std::size_t max_bytes = 0) : max_(max_bytes) {}
    ~WipingOutputBuf() override { cleanse(); }
    WipingOutputBuf(const WipingOutputBuf&) = delete;
    WipingOutputBuf& operator=(const WipingOutputBuf&) = delete;

    std::string_view view() const noexcept { return {data_.get(), size_}; }
    bool out_of_memory() const noexcept { return oom_; }
    bool too_large() const noexcept { return too_large_; }
    std::size_t limit() const noexcept { return max_; }

protected:
    int_type overflow(int_type c) override {
        if (traits_type::eq_int_type(c, traits_type::eof())) return traits_type::not_eof(c);
        const char ch = traits_type::to_char_type(c);
        return xsputn(&ch, 1) == 1 ? c : traits_type::eof();
    }
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        if (n <= 0) return 0;
        const std::size_t un = static_cast<std::size_t>(n);
        if (max_ != 0 && un > max_ - size_) {
            too_large_ = true;
            return 0;
        }
        if (!append(s, un)) return 0;
        return n;
    }

private:
    bool append(const char* s, std::size_t n) {
        if (n > std::numeric_limits<std::size_t>::max() - size_) {
            oom_ = true;
            return false;
        }
        const std::size_t need = size_ + n;
        if (need > cap_) {
            std::size_t newcap = cap_ != 0 ? cap_ : 4096;
            while (newcap < need) {
                if (newcap > std::numeric_limits<std::size_t>::max() / 2) {
                    newcap = need;
                    break;
                }
                newcap *= 2;
            }
            std::unique_ptr<char[]> fresh;
            try {
                fresh.reset(new char[newcap]);
            } catch (...) {
                oom_ = true;
                return false;
            }
            if (size_ != 0) std::memcpy(fresh.get(), data_.get(), size_);
            if (data_ && cap_ != 0) OPENSSL_cleanse(data_.get(), cap_);
            data_ = std::move(fresh);
            cap_ = newcap;
        }
        if (n != 0) std::memcpy(data_.get() + size_, s, n);
        size_ = need;
        return true;
    }
    void cleanse() noexcept {
        if (data_ && cap_ != 0) OPENSSL_cleanse(data_.get(), cap_);
        data_.reset();
        size_ = cap_ = 0;
    }

    std::unique_ptr<char[]> data_;
    std::size_t size_ = 0;
    std::size_t cap_ = 0;
    std::size_t max_ = 0;
    bool oom_ = false;
    bool too_large_ = false;
};

class DiscardBuf : public std::streambuf {
protected:
    std::streamsize xsputn(const char*, std::streamsize n) override { return n; }
    int_type overflow(int_type c) override { return traits_type::not_eof(c); }
};

} // namespace bloom::seal::detail
