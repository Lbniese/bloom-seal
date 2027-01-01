// Stable C ABI: experimental native format v1 (bloom-seal/format/v1) key
// generation, encryption, transactional decryption, verification and inspect.
#include "capi_internal.hpp"
#include <istream>
#include <ostream>

using namespace bloom::seal;
using namespace bloom::seal::capi;

namespace {

bool to_native_suite(bloom_seal_native_suite suite, NativeSuite* out) noexcept {
    switch (suite) {
    case BLOOM_SEAL_NATIVE_SUITE_XWING: *out = NativeSuite::xwing_chacha20poly1305; return true;
    case BLOOM_SEAL_NATIVE_SUITE_MLKEM768_P256: *out = NativeSuite::mlkem768_p256_chacha20poly1305; return true;
    }
    return false;
}

} // namespace

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_native_generate_identity(
    bloom_seal_native_suite suite, bloom_seal_buf* out_recipient, bloom_seal_buf* out_secret_identity) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (out_recipient == nullptr || out_secret_identity == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "output buffer is NULL");
        NativeSuite core_suite;
        if (!to_native_suite(suite, &core_suite))
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "unknown native suite");
        const NativeKeyPair pair = generate_native_identity(core_suite);
        const bloom_seal_allocator alloc = default_allocator();
        bloom_seal_buf recipient{}, secret{};
        if (!make_buf(alloc, pair.recipient, &recipient))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate recipient buffer");
        if (!make_buf(alloc, pair.identity, &secret)) {
            bloom_seal_buf_free(&recipient);
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate identity buffer");
        }
        *out_recipient = recipient;
        *out_secret_identity = secret;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_native_generate_identity_file(
    bloom_seal_native_suite suite, const char* identity_path, bloom_seal_buf* out_recipient) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (identity_path == nullptr || out_recipient == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "identity path or output buffer is NULL");
        NativeSuite core_suite;
        if (!to_native_suite(suite, &core_suite))
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "unknown native suite");
        const NativeKeyPair pair = generate_native_identity(core_suite);
        const bloom_seal_allocator alloc = default_allocator();
        bloom_seal_buf recipient{};
        if (!make_buf(alloc, pair.recipient, &recipient))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate recipient buffer");
        WipingString content;
        content.value = "# public key: " + pair.recipient + "\n# fingerprint: " + pair.fingerprint + "\n" +
                        pair.identity + "\n";
        const bloom_seal_status st = write_secret_file_exclusive(identity_path, content.value);
        if (st != BLOOM_SEAL_OK) {
            bloom_seal_buf_free(&recipient);
            return st;
        }
        *out_recipient = recipient;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_native_derive_recipient(
    const char* identity, size_t identity_len, bloom_seal_buf* out_recipient) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (identity == nullptr || out_recipient == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "identity or output buffer is NULL");
        WipingString owned(std::string(identity, identity_len));
        const std::string recipient = derive_native_recipient(owned.value);
        bloom_seal_buf result{};
        if (!make_buf(default_allocator(), recipient, &result))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate recipient buffer");
        *out_recipient = result;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_native_describe_recipient(
    const char* recipient, size_t recipient_len, bloom_seal_native_key_info* out_info) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (recipient == nullptr || out_info == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "recipient or output descriptor is NULL");
        if (!valid_struct_size(out_info->struct_size, sizeof(bloom_seal_native_key_info)))
            return fail(BLOOM_SEAL_ERR_ABI_MISMATCH, "native key info struct_size mismatch");
        const std::string_view text(recipient, recipient_len);
        const NativeKeyInfo info = describe_native_recipient(text);
        const native::SuiteDesc* desc = native::suite_by_enum(info.suite);
        const std::string suite_name = desc != nullptr ? std::string(desc->name) : std::string();
        const bloom_seal_allocator alloc = default_allocator();
        bloom_seal_buf name{}, fingerprint{};
        if (!make_buf(alloc, suite_name, &name))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate native key info");
        if (!make_buf(alloc, info.fingerprint, &fingerprint)) {
            bloom_seal_buf_free(&name);
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate native key info");
        }
        *out_info = bloom_seal_native_key_info{};
        out_info->struct_size = sizeof(bloom_seal_native_key_info);
        out_info->suite_id = static_cast<uint16_t>(info.suite);
        out_info->public_key_bytes = info.public_key_bytes;
        out_info->suite_name = name;
        out_info->fingerprint = fingerprint;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API void bloom_seal_native_key_info_free(bloom_seal_native_key_info* info) {
    if (info == nullptr) return;
    try {
        bloom_seal_buf_free(&info->suite_name);
        bloom_seal_buf_free(&info->fingerprint);
        const size_t size = sizeof(bloom_seal_native_key_info);
        *info = bloom_seal_native_key_info{};
        info->struct_size = size;
    } catch (...) {
    }
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_native_is_recipient(
    const char* text, size_t text_len, int* out_is) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (text == nullptr || out_is == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "text or output flag is NULL");
        *out_is = is_native_recipient(std::string_view(text, text_len)) ? 1 : 0;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_native_is_identity(
    const char* text, size_t text_len, int* out_is) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (text == nullptr || out_is == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "text or output flag is NULL");
        *out_is = is_native_identity(std::string_view(text, text_len)) ? 1 : 0;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_native_encrypt(
    const bloom_seal_context* context, const char* const* recipients, size_t recipient_count,
    const uint8_t* plaintext, size_t plaintext_len, bloom_seal_buf* out_ciphertext) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (out_ciphertext == nullptr) return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "output buffer is NULL");
        if (plaintext == nullptr && plaintext_len != 0)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "plaintext is NULL with non-zero length");
        if (recipient_count == 0) return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "no recipients supplied");
        WipingStringList list;
        copy_string_list(recipients, recipient_count, list);
        detail::ConstInputBuf in_buf(plaintext != nullptr ? static_cast<const void*>(plaintext) : nullptr, plaintext_len);
        std::istream in(&in_buf);
        detail::WipingOutputBuf out_buf;
        std::ostream out(&out_buf);
        encrypt_native(in, out, list.items, context_data(context)->native_policy);
        out.flush();
        if (out_buf.out_of_memory()) throw std::bad_alloc();
        if (!out.good()) throw Error("output write failed");
        bloom_seal_buf result{};
        if (!make_buf(context_alloc(context), out_buf.view(), &result))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate ciphertext buffer");
        *out_ciphertext = result;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_native_decrypt(
    const bloom_seal_context* context, const char* const* identities, size_t identity_count,
    const uint8_t* ciphertext, size_t ciphertext_len, bloom_seal_buf* out_plaintext) {
    return guarded(BLOOM_SEAL_ERR_FORMAT, [&]() -> bloom_seal_status {
        if (out_plaintext == nullptr) return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "output buffer is NULL");
        if (ciphertext == nullptr || ciphertext_len == 0)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "ciphertext is empty");
        if (identity_count == 0)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "at least one identity is required");
        WipingStringList ids;
        copy_string_list(identities, identity_count, ids);
        detail::ConstInputBuf in_buf(ciphertext, ciphertext_len);
        std::istream in(&in_buf);
        detail::WipingOutputBuf out_buf;
        std::ostream out(&out_buf);
        decrypt_native(in, out, ids.items, context_data(context)->native_policy);
        out.flush();
        if (out_buf.out_of_memory()) throw std::bad_alloc();
        if (!out.good()) throw Error("output write failed");
        bloom_seal_buf result{};
        if (!make_buf(context_alloc(context), out_buf.view(), &result))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate plaintext buffer");
        *out_plaintext = result;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_native_verify(
    const bloom_seal_context* context, const char* const* identities, size_t identity_count,
    const uint8_t* ciphertext, size_t ciphertext_len) {
    return guarded(BLOOM_SEAL_ERR_FORMAT, [&]() -> bloom_seal_status {
        if (ciphertext == nullptr || ciphertext_len == 0)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "ciphertext is empty");
        if (identity_count == 0)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "at least one identity is required");
        WipingStringList ids;
        copy_string_list(identities, identity_count, ids);
        detail::ConstInputBuf in_buf(ciphertext, ciphertext_len);
        std::istream in(&in_buf);
        // Authenticates every chunk into a discarding sink: no plaintext is
        // buffered in memory or staged in a temporary file.
        verify_native(in, ids.items, context_data(context)->native_policy);
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_native_inspect(
    const bloom_seal_context* context, const uint8_t* ciphertext, size_t ciphertext_len,
    bloom_seal_native_header_info* out_info) {
    return guarded(BLOOM_SEAL_ERR_FORMAT, [&]() -> bloom_seal_status {
        if (out_info == nullptr) return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "output descriptor is NULL");
        if (!valid_struct_size(out_info->struct_size, sizeof(bloom_seal_native_header_info)))
            return fail(BLOOM_SEAL_ERR_ABI_MISMATCH, "native header info struct_size mismatch");
        if (ciphertext == nullptr || ciphertext_len == 0)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "ciphertext is empty");
        detail::ConstInputBuf in_buf(ciphertext, ciphertext_len);
        std::istream in(&in_buf);
        const NativeHeaderInfo info = inspect_native(in, context_data(context)->native_policy);
        bloom_seal_buf suite_name{};
        if (!make_buf(context_alloc(context), info.suite_name, &suite_name))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate native header info");
        *out_info = bloom_seal_native_header_info{};
        out_info->struct_size = sizeof(bloom_seal_native_header_info);
        out_info->suite_id = info.suite_id;
        out_info->recipient_count = info.recipient_count;
        out_info->ext_len = info.ext_len;
        out_info->has_noncritical_extensions = info.has_noncritical_extensions ? 1 : 0;
        out_info->header_len = info.header_len;
        out_info->header_bytes = info.header_bytes;
        out_info->suite_name = suite_name;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API void bloom_seal_native_header_info_free(bloom_seal_native_header_info* info) {
    if (info == nullptr) return;
    try {
        bloom_seal_buf_free(&info->suite_name);
        const size_t size = sizeof(bloom_seal_native_header_info);
        *info = bloom_seal_native_header_info{};
        info->struct_size = size;
    } catch (...) {
    }
}
