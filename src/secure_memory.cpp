// RAII secret-memory helpers (public C++ additions, see seal.hpp).
#include <bloom/seal/seal.hpp>
#include <openssl/crypto.h>
#include <cstring>
#include <utility>

namespace bloom::seal {

void secure_wipe(void* data, std::size_t size) noexcept {
    if (data != nullptr && size != 0) OPENSSL_cleanse(data, size);
}

SecretBytes::SecretBytes(std::size_t size) : data_(size, 0) {}

SecretBytes::SecretBytes(const std::uint8_t* data, std::size_t size) : data_(size) {
    if (size != 0 && data != nullptr) std::memcpy(data_.data(), data, size);
}

SecretBytes::~SecretBytes() {
    if (!data_.empty()) secure_wipe(data_.data(), data_.size());
}

SecretBytes::SecretBytes(SecretBytes&& other) noexcept : data_(std::move(other.data_)) {
    // std::vector move transfers the buffer; clear any residual source state.
    if (!other.data_.empty()) {
        secure_wipe(other.data_.data(), other.data_.size());
        other.data_.clear();
    }
}

SecretBytes& SecretBytes::operator=(SecretBytes&& other) noexcept {
    if (this != &other) {
        if (!data_.empty()) secure_wipe(data_.data(), data_.size());
        data_ = std::move(other.data_);
        if (!other.data_.empty()) {
            secure_wipe(other.data_.data(), other.data_.size());
            other.data_.clear();
        }
    }
    return *this;
}

SecretString::SecretString(std::string_view text) : value_(text) {}
SecretString::SecretString(std::string&& text) : value_(std::move(text)) {}

SecretString::~SecretString() {
    if (!value_.empty()) secure_wipe(value_.data(), value_.size());
}

SecretString::SecretString(SecretString&& other) noexcept : value_(std::move(other.value_)) {
    // Small-string-optimized moves may copy the characters into this object
    // and leave the source bytes in place, so wipe and clear the source.
    if (!other.value_.empty()) {
        secure_wipe(other.value_.data(), other.value_.size());
        other.value_.clear();
    }
}

SecretString& SecretString::operator=(SecretString&& other) noexcept {
    if (this != &other) {
        if (!value_.empty()) secure_wipe(value_.data(), value_.size());
        value_ = std::move(other.value_);
        if (!other.value_.empty()) {
            secure_wipe(other.value_.data(), other.value_.size());
            other.value_.clear();
        }
    }
    return *this;
}

} // namespace bloom::seal
