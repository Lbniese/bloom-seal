// Stable C ABI: detached signatures (bloom-seal/signature/v1, experimental).
#include "capi_internal.hpp"
#include <istream>
#include <ostream>

using namespace bloom::seal;
using namespace bloom::seal::capi;

namespace {

bool to_signature_algorithm(bloom_seal_signature_algorithm algorithm, SignatureAlgorithm* out) noexcept {
    switch (algorithm) {
    case BLOOM_SEAL_SIG_ED25519: *out = SignatureAlgorithm::ed25519; return true;
    case BLOOM_SEAL_SIG_ML_DSA_65: *out = SignatureAlgorithm::ml_dsa_65; return true;
    case BLOOM_SEAL_SIG_ML_DSA_87: *out = SignatureAlgorithm::ml_dsa_87; return true;
    }
    return false;
}

std::string_view algorithm_label(SignatureAlgorithm algorithm) noexcept {
    switch (algorithm) {
    case SignatureAlgorithm::ed25519: return "ed25519";
    case SignatureAlgorithm::ml_dsa_65: return "ml-dsa-65";
    case SignatureAlgorithm::ml_dsa_87: return "ml-dsa-87";
    }
    return "unknown";
}

} // namespace

extern "C" BLOOM_SEAL_API int bloom_seal_signature_algorithm_available(bloom_seal_signature_algorithm algorithm) {
    try {
        SignatureAlgorithm core_algorithm;
        if (!to_signature_algorithm(algorithm, &core_algorithm)) return 0;
        return signature_algorithm_available(core_algorithm) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

extern "C" BLOOM_SEAL_API const char* bloom_seal_signature_algorithm_name(bloom_seal_signature_algorithm algorithm) {
    switch (algorithm) {
    case BLOOM_SEAL_SIG_ED25519: return "ed25519";
    case BLOOM_SEAL_SIG_ML_DSA_65: return "ml-dsa-65";
    case BLOOM_SEAL_SIG_ML_DSA_87: return "ml-dsa-87";
    }
    return nullptr;
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_generate_key(
    bloom_seal_signature_algorithm algorithm, bloom_seal_buf* out_public_key,
    bloom_seal_buf* out_secret_identity) {
    return guarded(BLOOM_SEAL_ERR_UNSUPPORTED, [&]() -> bloom_seal_status {
        if (out_public_key == nullptr || out_secret_identity == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "output buffer is NULL");
        SignatureAlgorithm core_algorithm;
        if (!to_signature_algorithm(algorithm, &core_algorithm))
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "unknown signature algorithm");
        const SigningKeyPair pair = generate_signing_key(core_algorithm);
        const bloom_seal_allocator alloc = default_allocator();
        bloom_seal_buf pub{}, secret{};
        if (!make_buf(alloc, pair.public_key, &pub))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate public key buffer");
        if (!make_buf(alloc, pair.identity, &secret)) {
            bloom_seal_buf_free(&pub);
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate identity buffer");
        }
        *out_public_key = pub;
        *out_secret_identity = secret;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_generate_key_file(
    bloom_seal_signature_algorithm algorithm, const char* identity_path, bloom_seal_buf* out_public_key) {
    return guarded(BLOOM_SEAL_ERR_UNSUPPORTED, [&]() -> bloom_seal_status {
        if (identity_path == nullptr || out_public_key == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "identity path or output buffer is NULL");
        SignatureAlgorithm core_algorithm;
        if (!to_signature_algorithm(algorithm, &core_algorithm))
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "unknown signature algorithm");
        const SigningKeyPair pair = generate_signing_key(core_algorithm);
        const bloom_seal_allocator alloc = default_allocator();
        bloom_seal_buf pub{};
        if (!make_buf(alloc, pair.public_key, &pub))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate public key buffer");
        WipingString content;
        content.value = "# public key: " + pair.public_key + "\n# algorithm: " +
                        std::string(algorithm_label(pair.algorithm)) + "\n# fingerprint: " + pair.fingerprint +
                        "\n" + pair.identity + "\n";
        const bloom_seal_status st = write_secret_file_exclusive(identity_path, content.value);
        if (st != BLOOM_SEAL_OK) {
            bloom_seal_buf_free(&pub);
            return st;
        }
        *out_public_key = pub;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_derive_public_key(
    const char* identity, size_t identity_len, bloom_seal_buf* out_public_key) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (identity == nullptr || out_public_key == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "identity or output buffer is NULL");
        WipingString owned(std::string(identity, identity_len));
        const std::string public_key = derive_signing_public_key(owned.value);
        bloom_seal_buf result{};
        if (!make_buf(default_allocator(), public_key, &result))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate public key buffer");
        *out_public_key = result;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_describe_public_key(
    const char* public_key, size_t public_key_len, bloom_seal_signing_key_info* out_info) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (public_key == nullptr || out_info == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "public key or output descriptor is NULL");
        if (!valid_struct_size(out_info->struct_size, sizeof(bloom_seal_signing_key_info)))
            return fail(BLOOM_SEAL_ERR_ABI_MISMATCH, "signing key info struct_size mismatch");
        const SigningKeyInfo info = describe_signing_public_key(std::string_view(public_key, public_key_len));
        const bloom_seal_allocator alloc = default_allocator();
        bloom_seal_buf key{}, fingerprint{};
        if (!make_buf(alloc, info.public_key, &key))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate signing key info");
        if (!make_buf(alloc, info.fingerprint, &fingerprint)) {
            bloom_seal_buf_free(&key);
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate signing key info");
        }
        *out_info = bloom_seal_signing_key_info{};
        out_info->struct_size = sizeof(bloom_seal_signing_key_info);
        out_info->algorithm = static_cast<uint16_t>(info.algorithm);
        out_info->public_key_bytes = info.public_key_bytes;
        out_info->public_key = key;
        out_info->fingerprint = fingerprint;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API void bloom_seal_signing_key_info_free(bloom_seal_signing_key_info* info) {
    if (info == nullptr) return;
    try {
        bloom_seal_buf_free(&info->public_key);
        bloom_seal_buf_free(&info->fingerprint);
        const size_t size = sizeof(bloom_seal_signing_key_info);
        *info = bloom_seal_signing_key_info{};
        info->struct_size = size;
    } catch (...) {
    }
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_is_public_key(
    const char* text, size_t text_len, int* out_is) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (text == nullptr || out_is == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "text or output flag is NULL");
        *out_is = is_signing_public_key(std::string_view(text, text_len)) ? 1 : 0;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_is_identity(
    const char* text, size_t text_len, int* out_is) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (text == nullptr || out_is == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "text or output flag is NULL");
        *out_is = is_signing_identity(std::string_view(text, text_len)) ? 1 : 0;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_detached(
    const char* identity, size_t identity_len, const uint8_t* payload, size_t payload_len,
    bloom_seal_buf* out_signature) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (identity == nullptr || out_signature == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "identity or output buffer is NULL");
        if (payload == nullptr && payload_len != 0)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "payload is NULL with non-zero length");
        WipingString owned(std::string(identity, identity_len));
        if (!is_signing_identity(owned.value))
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "invalid signing identity");
        const std::string public_key = derive_signing_public_key(owned.value);
        const SigningKeyInfo info = describe_signing_public_key(public_key);
        if (!signature_algorithm_available(info.algorithm))
            return fail(BLOOM_SEAL_ERR_UNSUPPORTED, "signing algorithm is not available in the OpenSSL provider");
        detail::ConstInputBuf in_buf(payload != nullptr ? static_cast<const void*>(payload) : nullptr, payload_len);
        std::istream in(&in_buf);
        detail::WipingOutputBuf out_buf;
        std::ostream out(&out_buf);
        sign_detached(in, out, owned.value);
        out.flush();
        if (out_buf.out_of_memory()) throw std::bad_alloc();
        if (!out.good()) throw Error("output write failed");
        bloom_seal_buf result{};
        if (!make_buf(default_allocator(), out_buf.view(), &result))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate signature buffer");
        *out_signature = result;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_parse_detached(
    const uint8_t* signature, size_t signature_len, bloom_seal_signature_info* out_info) {
    return guarded(BLOOM_SEAL_ERR_SIGNATURE, [&]() -> bloom_seal_status {
        if (signature == nullptr || out_info == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "signature or output descriptor is NULL");
        if (!valid_struct_size(out_info->struct_size, sizeof(bloom_seal_signature_info)))
            return fail(BLOOM_SEAL_ERR_ABI_MISMATCH, "signature info struct_size mismatch");
        detail::ConstInputBuf in_buf(signature, signature_len);
        std::istream in(&in_buf);
        const SignatureFileInfo info = parse_detached_signature(in);
        const bloom_seal_allocator alloc = default_allocator();
        bloom_seal_buf key_id{}, payload_sha256{};
        if (!make_buf(alloc, info.key_id, &key_id))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate signature info");
        if (!make_buf(alloc, info.payload_sha256, &payload_sha256)) {
            bloom_seal_buf_free(&key_id);
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate signature info");
        }
        *out_info = bloom_seal_signature_info{};
        out_info->struct_size = sizeof(bloom_seal_signature_info);
        out_info->algorithm = static_cast<uint16_t>(info.algorithm);
        out_info->payload_size = info.payload_size;
        out_info->signature_bytes = info.signature_bytes;
        out_info->key_id = key_id;
        out_info->payload_sha256 = payload_sha256;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API void bloom_seal_signature_info_free(bloom_seal_signature_info* info) {
    if (info == nullptr) return;
    try {
        bloom_seal_buf_free(&info->key_id);
        bloom_seal_buf_free(&info->payload_sha256);
        const size_t size = sizeof(bloom_seal_signature_info);
        *info = bloom_seal_signature_info{};
        info->struct_size = size;
    } catch (...) {
    }
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_verify_detached(
    const uint8_t* payload, size_t payload_len, const uint8_t* signature, size_t signature_len,
    const char* const* trusted_public_keys, size_t trusted_count,
    bloom_seal_signature_verification* out_verification) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (payload == nullptr && payload_len != 0)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "payload is NULL with non-zero length");
        if (signature == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "signature is NULL");
        if (trusted_count == 0 || trusted_public_keys == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "at least one trusted public key is required");
        if (out_verification != nullptr &&
            !valid_struct_size(out_verification->struct_size, sizeof(bloom_seal_signature_verification)))
            return fail(BLOOM_SEAL_ERR_ABI_MISMATCH, "signature verification struct_size mismatch");
        WipingStringList trusted;
        copy_string_list(trusted_public_keys, trusted_count, trusted);
        // Pre-parse so malformed envelopes map to SIGNATURE even with an invalid
        // trust list, and so an unavailable provider algorithm maps to UNSUPPORTED.
        detail::ConstInputBuf probe_buf(signature, signature_len);
        std::istream probe(&probe_buf);
        const SignatureFileInfo parsed = parse_detached_signature(probe);
        if (!signature_algorithm_available(parsed.algorithm))
            return fail(BLOOM_SEAL_ERR_UNSUPPORTED, "signature algorithm is not available in the OpenSSL provider");

        detail::ConstInputBuf payload_buf(payload != nullptr ? static_cast<const void*>(payload) : nullptr, payload_len);
        std::istream payload_in(&payload_buf);
        detail::ConstInputBuf signature_buf(signature, signature_len);
        std::istream signature_in(&signature_buf);
        const SignatureVerification result = verify_detached(payload_in, signature_in, trusted.items);
        if (out_verification != nullptr) {
            const bloom_seal_allocator alloc = default_allocator();
            bloom_seal_buf key_id{}, trusted_key{}, payload_sha256{};
            if (!make_buf(alloc, result.key_id, &key_id))
                return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate verification result");
            if (!make_buf(alloc, result.trusted_public_key, &trusted_key)) {
                bloom_seal_buf_free(&key_id);
                return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate verification result");
            }
            if (!make_buf(alloc, result.payload_sha256, &payload_sha256)) {
                bloom_seal_buf_free(&key_id);
                bloom_seal_buf_free(&trusted_key);
                return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate verification result");
            }
            *out_verification = bloom_seal_signature_verification{};
            out_verification->struct_size = sizeof(bloom_seal_signature_verification);
            out_verification->verified = result.verified ? 1 : 0;
            out_verification->algorithm = static_cast<uint16_t>(result.algorithm);
            out_verification->payload_size = result.payload_size;
            out_verification->key_id = key_id;
            out_verification->trusted_public_key = trusted_key;
            out_verification->payload_sha256 = payload_sha256;
        }
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API void bloom_seal_signature_verification_free(
    bloom_seal_signature_verification* verification) {
    if (verification == nullptr) return;
    try {
        bloom_seal_buf_free(&verification->key_id);
        bloom_seal_buf_free(&verification->trusted_public_key);
        bloom_seal_buf_free(&verification->payload_sha256);
        const size_t size = sizeof(bloom_seal_signature_verification);
        *verification = bloom_seal_signature_verification{};
        verification->struct_size = size;
    } catch (...) {
    }
}
