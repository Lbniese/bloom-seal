// Stable C ABI: age v1 key generation, encryption, decryption, verification,
// inspection and ASCII armor. All functions catch every exception at the
// boundary and never modify output parameters on failure.
#include "capi_internal.hpp"
#include <istream>
#include <ostream>

using namespace bloom::seal;
using namespace bloom::seal::capi;

namespace {

// Allocates the three string lists of a header info into locals with rollback.
bool make_header_lists(const bloom_seal_allocator& alloc, const HeaderInfo& info, bloom_seal_header_info* out) {
    bloom_seal_strlist a{}, b{}, c{};
    if (!make_strlist(alloc, info.recipient_types, &a)) return false;
    if (!make_strlist(alloc, info.unknown_recipient_types, &b)) {
        bloom_seal_strlist_free(&a);
        return false;
    }
    if (!make_strlist(alloc, info.deprecated_recipient_types, &c)) {
        bloom_seal_strlist_free(&a);
        bloom_seal_strlist_free(&b);
        return false;
    }
    *out = bloom_seal_header_info{};
    out->struct_size = sizeof(bloom_seal_header_info);
    out->header_bytes = info.header_bytes;
    out->all_hybrid_pq = info.all_hybrid_pq ? 1 : 0;
    out->recipient_types = a;
    out->unknown_recipient_types = b;
    out->deprecated_recipient_types = c;
    return true;
}

// Copies an optional passphrase into a wiping string. Returns false for NULL
// pointer with non-zero length or non-zero length zero? (empty is allowed by
// this helper; callers decide whether empty is valid).
bool copy_optional_passphrase(const uint8_t* passphrase, size_t len, WipingString& out) {
    if (len == 0) return true;
    if (passphrase == nullptr) return false;
    out.value.assign(reinterpret_cast<const char*>(passphrase), len);
    return true;
}

} // namespace

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_age_generate_identity(
    bloom_seal_recipient_kind kind, bloom_seal_buf* out_recipient, bloom_seal_buf* out_secret_identity) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (out_recipient == nullptr || out_secret_identity == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "output buffer is NULL");
        RecipientKind core_kind;
        switch (kind) {
        case BLOOM_SEAL_RECIPIENT_HYBRID_PQ: core_kind = RecipientKind::hybrid_pq; break;
        case BLOOM_SEAL_RECIPIENT_LEGACY_X25519: core_kind = RecipientKind::legacy_x25519; break;
        default: return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "unknown recipient kind");
        }
        const KeyPair pair = generate_identity(core_kind);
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

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_age_generate_identity_file(
    bloom_seal_recipient_kind kind, const char* identity_path, bloom_seal_buf* out_recipient) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (identity_path == nullptr || out_recipient == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "identity path or output buffer is NULL");
        RecipientKind core_kind;
        switch (kind) {
        case BLOOM_SEAL_RECIPIENT_HYBRID_PQ: core_kind = RecipientKind::hybrid_pq; break;
        case BLOOM_SEAL_RECIPIENT_LEGACY_X25519: core_kind = RecipientKind::legacy_x25519; break;
        default: return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "unknown recipient kind");
        }
        const KeyPair pair = generate_identity(core_kind);
        // Allocate the public result before creating the file so an allocation
        // failure cannot leave a newly created key file behind.
        const bloom_seal_allocator alloc = default_allocator();
        bloom_seal_buf recipient{};
        if (!make_buf(alloc, pair.recipient, &recipient))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate recipient buffer");
        WipingString content;
        content.value = "# public key: " + pair.recipient + "\n" + pair.identity + "\n";
        const bloom_seal_status st = write_secret_file_exclusive(identity_path, content.value);
        if (st != BLOOM_SEAL_OK) {
            bloom_seal_buf_free(&recipient);
            return st;
        }
        *out_recipient = recipient;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_age_derive_recipient(
    const char* identity, size_t identity_len, bloom_seal_buf* out_recipient) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (identity == nullptr || out_recipient == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "identity or output buffer is NULL");
        WipingString owned(std::string(identity, identity_len));
        const std::string recipient = derive_recipient(owned.value);
        bloom_seal_buf result{};
        if (!make_buf(default_allocator(), recipient, &result))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate recipient buffer");
        *out_recipient = result;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_age_describe_recipient(
    const char* recipient, size_t recipient_len, bloom_seal_recipient_desc* out_desc) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (recipient == nullptr || out_desc == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "recipient or output descriptor is NULL");
        if (!valid_struct_size(out_desc->struct_size, sizeof(bloom_seal_recipient_desc)))
            return fail(BLOOM_SEAL_ERR_ABI_MISMATCH, "recipient descriptor struct_size mismatch");
        WipingString owned(std::string(recipient, recipient_len));
        const RecipientInfo info = describe_recipient(owned.value);
        const bloom_seal_allocator alloc = default_allocator();
        bloom_seal_buf canonical{}, kind{};
        if (!make_buf(alloc, info.recipient, &canonical))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate recipient descriptor");
        if (!make_buf(alloc, info.kind, &kind)) {
            bloom_seal_buf_free(&canonical);
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate recipient descriptor");
        }
        *out_desc = bloom_seal_recipient_desc{};
        out_desc->struct_size = sizeof(bloom_seal_recipient_desc);
        out_desc->recipient = canonical;
        out_desc->kind = kind;
        out_desc->post_quantum = info.post_quantum ? 1 : 0;
        out_desc->deprecated = info.deprecated ? 1 : 0;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API void bloom_seal_age_recipient_desc_free(bloom_seal_recipient_desc* desc) {
    if (desc == nullptr) return;
    try {
        bloom_seal_buf_free(&desc->recipient);
        bloom_seal_buf_free(&desc->kind);
        const size_t size = sizeof(bloom_seal_recipient_desc);
        *desc = bloom_seal_recipient_desc{};
        desc->struct_size = size;
    } catch (...) {
    }
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_age_encrypt(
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
        encrypt(in, out, list.items, context_data(context)->policy);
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

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_age_encrypt_passphrase(
    const bloom_seal_context* context, const uint8_t* passphrase, size_t passphrase_len,
    const uint8_t* plaintext, size_t plaintext_len, bloom_seal_buf* out_ciphertext) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (out_ciphertext == nullptr) return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "output buffer is NULL");
        if (plaintext == nullptr && plaintext_len != 0)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "plaintext is NULL with non-zero length");
        if (passphrase == nullptr || passphrase_len == 0)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "passphrase is required");
        WipingString pass;
        pass.value.assign(reinterpret_cast<const char*>(passphrase), passphrase_len);
        detail::ConstInputBuf in_buf(plaintext != nullptr ? static_cast<const void*>(plaintext) : nullptr, plaintext_len);
        std::istream in(&in_buf);
        detail::WipingOutputBuf out_buf;
        std::ostream out(&out_buf);
        encrypt_passphrase(in, out, pass.value, context_data(context)->policy);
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

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_age_decrypt(
    const bloom_seal_context* context, const char* const* identities, size_t identity_count,
    const uint8_t* passphrase, size_t passphrase_len, const uint8_t* ciphertext, size_t ciphertext_len,
    bloom_seal_buf* out_plaintext) {
    return guarded(BLOOM_SEAL_ERR_FORMAT, [&]() -> bloom_seal_status {
        if (out_plaintext == nullptr) return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "output buffer is NULL");
        if (ciphertext == nullptr || ciphertext_len == 0)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "ciphertext is empty");
        WipingString pass;
        if (!copy_optional_passphrase(passphrase, passphrase_len, pass))
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "passphrase is NULL with non-zero length");
        if (identity_count == 0 && pass.value.empty())
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "an identity or passphrase is required");
        WipingStringList ids;
        copy_string_list(identities, identity_count, ids);
        detail::ConstInputBuf in_buf(ciphertext, ciphertext_len);
        std::istream in(&in_buf);
        detail::WipingOutputBuf out_buf;
        std::ostream out(&out_buf);
        decrypt(in, out, ids.items, pass.value, context_data(context)->policy);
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

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_age_verify(
    const bloom_seal_context* context, const char* const* identities, size_t identity_count,
    const uint8_t* passphrase, size_t passphrase_len, const uint8_t* ciphertext, size_t ciphertext_len) {
    return guarded(BLOOM_SEAL_ERR_FORMAT, [&]() -> bloom_seal_status {
        if (ciphertext == nullptr || ciphertext_len == 0)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "ciphertext is empty");
        WipingString pass;
        if (!copy_optional_passphrase(passphrase, passphrase_len, pass))
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "passphrase is NULL with non-zero length");
        if (identity_count == 0 && pass.value.empty())
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "an identity or passphrase is required");
        WipingStringList ids;
        copy_string_list(identities, identity_count, ids);
        detail::ConstInputBuf in_buf(ciphertext, ciphertext_len);
        std::istream in(&in_buf);
        // Authenticates into a discarding sink: no plaintext buffer or copy
        // proportional to the plaintext is allocated.
        detail::DiscardBuf sink;
        std::ostream sink_stream(&sink);
        decrypt(in, sink_stream, ids.items, pass.value, context_data(context)->policy);
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_age_inspect(
    const bloom_seal_context* context, const uint8_t* ciphertext, size_t ciphertext_len,
    bloom_seal_header_info* out_info) {
    return guarded(BLOOM_SEAL_ERR_FORMAT, [&]() -> bloom_seal_status {
        if (out_info == nullptr) return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "output descriptor is NULL");
        if (!valid_struct_size(out_info->struct_size, sizeof(bloom_seal_header_info)))
            return fail(BLOOM_SEAL_ERR_ABI_MISMATCH, "header info struct_size mismatch");
        if (ciphertext == nullptr || ciphertext_len == 0)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "ciphertext is empty");
        detail::ConstInputBuf in_buf(ciphertext, ciphertext_len);
        std::istream in(&in_buf);
        const HeaderInfo info = inspect(in, context_data(context)->policy);
        if (!make_header_lists(context_alloc(context), info, out_info))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate header info");
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API void bloom_seal_header_info_free(bloom_seal_header_info* info) {
    if (info == nullptr) return;
    try {
        bloom_seal_strlist_free(&info->recipient_types);
        bloom_seal_strlist_free(&info->unknown_recipient_types);
        bloom_seal_strlist_free(&info->deprecated_recipient_types);
        const size_t size = sizeof(bloom_seal_header_info);
        *info = bloom_seal_header_info{};
        info->struct_size = size;
    } catch (...) {
    }
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_armor(
    const uint8_t* input, size_t input_len, bloom_seal_buf* out_armored) {
    return guarded(BLOOM_SEAL_ERR_FORMAT, [&]() -> bloom_seal_status {
        if (out_armored == nullptr) return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "output buffer is NULL");
        if (input == nullptr && input_len != 0)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "input is NULL with non-zero length");
        detail::ConstInputBuf in_buf(input != nullptr ? static_cast<const void*>(input) : nullptr, input_len);
        std::istream in(&in_buf);
        detail::WipingOutputBuf out_buf;
        std::ostream out(&out_buf);
        armor(in, out);
        out.flush();
        if (out_buf.out_of_memory()) throw std::bad_alloc();
        if (!out.good()) throw Error("output write failed");
        bloom_seal_buf result{};
        if (!make_buf(default_allocator(), out_buf.view(), &result))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate armor buffer");
        *out_armored = result;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_dearmor(
    const uint8_t* input, size_t input_len, bloom_seal_buf* out_binary) {
    return guarded(BLOOM_SEAL_ERR_FORMAT, [&]() -> bloom_seal_status {
        if (out_binary == nullptr) return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "output buffer is NULL");
        if (input == nullptr || input_len == 0)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "armored input is empty");
        detail::ConstInputBuf in_buf(input, input_len);
        std::istream in(&in_buf);
        detail::WipingOutputBuf out_buf;
        std::ostream out(&out_buf);
        dearmor(in, out);
        out.flush();
        if (out_buf.out_of_memory()) throw std::bad_alloc();
        if (!out.good()) throw Error("output write failed");
        bloom_seal_buf result{};
        if (!make_buf(default_allocator(), out_buf.view(), &result))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate dearmor buffer");
        *out_binary = result;
        return BLOOM_SEAL_OK;
    });
}
