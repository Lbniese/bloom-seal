// Native v1 recipient wrap/unwrap component: HPKE base-mode SealBase/OpenBase
// with the pinned X-Wing (0x647A) and MLKEM768-P256 (0x0050) KEMs, wrap AAD
// context, header key schedule and bounded recipient scanning (§5.3, §7).
// Uses only bloom::seal::crypto provider primitives.
#include "native.hpp"
#include <algorithm>

namespace bloom::seal::native {

namespace {

void append_u16(Bytes& out, std::uint16_t v) {
    out.push_back(static_cast<Byte>(v >> 8));
    out.push_back(static_cast<Byte>(v & 0xff));
}

} // namespace

Bytes public_key_from_seed(const SuiteDesc& suite, View seed) {
    if (seed.size() != 32) throw Error("invalid native private seed length");
    if (suite.id == 0x0001) return crypto::pq_public(seed);
    return crypto::mlkem768_p256_public_native(seed);
}

void validate_recipient_public_key(const SuiteDesc& suite, View public_key) {
    if (public_key.size() != suite.public_key_size) throw Error("invalid native recipient public key length");
    if (!crypto::mlkem768_public_valid(public_key.first(1184)))
        throw Error("invalid native recipient ML-KEM-768 public key");
    if (suite.id == 0x0002 && !crypto::p256_public_valid(public_key.subspan(1184, 65)))
        throw Error("invalid native recipient P-256 public key");
}

Bytes wrap_context(const SuiteDesc& suite, std::uint16_t recipient_count, std::uint16_t index, View ext_block) {
    Bytes out;
    out.reserve(magic_size + 8 + ext_block.size());
    out.insert(out.end(), magic.begin(), magic.end());
    append_u16(out, suite.id);
    append_u16(out, recipient_count);
    append_u16(out, index);
    append_u16(out, static_cast<std::uint16_t>(ext_block.size()));
    out.insert(out.end(), ext_block.begin(), ext_block.end());
    return out;
}

Bytes wrap_aad(const SuiteDesc& suite, std::uint16_t recipient_count, std::uint16_t index, View ext_block) {
    Bytes ctx = wrap_context(suite, recipient_count, index, ext_block);
    Bytes out;
    out.reserve(label_wrap_aad.size() + 1 + ctx.size());
    out.insert(out.end(), label_wrap_aad.begin(), label_wrap_aad.end());
    out.push_back(0x00);
    out.insert(out.end(), ctx.begin(), ctx.end());
    return out;
}

Secret header_key(View file_key) {
    return crypto::hkdf(file_key, View{}, label_header_key, 32);
}

Bytes compute_header_tag(View header_key_bytes, View h0) {
    Bytes mac_input;
    mac_input.reserve(label_header_tag.size() + 1 + h0.size());
    mac_input.insert(mac_input.end(), label_header_tag.begin(), label_header_tag.end());
    mac_input.push_back(0x00);
    mac_input.insert(mac_input.end(), h0.begin(), h0.end());
    return crypto::hmac(header_key_bytes, mac_input);
}

Bytes derive_payload_key(View file_key, View header, Bytes* header_hash_out) {
    Bytes header_hash = crypto::sha256(header);
    if (header_hash_out != nullptr) *header_hash_out = header_hash;
    Secret pk = crypto::hkdf(file_key, header_hash, label_payload_key, 32);
    return Bytes(View(pk).begin(), View(pk).end());
}

WrapResult wrap_file_key(const SuiteDesc& suite, View recipient_public_key, std::uint16_t recipient_count,
                         std::uint16_t index, View ext_block, View file_key) {
    if (file_key.size() != file_key_size) throw Error("invalid native file key length");
    validate_recipient_public_key(suite, recipient_public_key);
    Bytes enc;
    Secret shared(0);
    try {
        if (suite.id == 0x0001) {
            crypto::Encapsulation e = crypto::pq_encap(recipient_public_key);
            enc = std::move(e.enc);
            shared = std::move(e.shared);
        } else {
            crypto::KemEncapsulation e = crypto::mlkem768_p256_encap_native(recipient_public_key);
            enc = std::move(e.enc);
            shared = std::move(e.shared);
        }
    } catch (const Error&) {
        throw; // RNG / invalid key failures surface as Error; no fallback
    }
    if (enc.size() != suite.nenc || shared.size() != 32) throw Error("native KEM encapsulation size mismatch");
    crypto::HpkeBaseSchedule sched = crypto::hpke_base_schedule(*suite.hpke, shared, detail::bytes(label_hpke_info));
    Bytes aad = wrap_aad(suite, recipient_count, index, ext_block);
    Bytes wrapped = crypto::seal(sched.key, sched.base_nonce, file_key, aad);
    if (wrapped.size() != wrapped_key_size) throw Error("native HPKE wrapped key size mismatch");
    return {std::move(enc), std::move(wrapped)};
}

std::optional<Secret> open_record(const SuiteDesc& suite, const NativeIdentity& identity, View aad, View enc,
                                  View wrapped_key) noexcept {
    try {
        if (identity.suite != suite.suite) return std::nullopt;
        if (enc.size() != suite.nenc || wrapped_key.size() != wrapped_key_size) return std::nullopt;
        Secret shared(0);
        if (suite.id == 0x0001) {
            shared = crypto::pq_decap(identity.seed, enc);
        } else {
            shared = crypto::mlkem768_p256_decap_native(identity.seed, enc);
        }
        crypto::HpkeBaseSchedule sched = crypto::hpke_base_schedule(*suite.hpke, shared, detail::bytes(label_hpke_info));
        std::optional<Secret> candidate = crypto::open(sched.key, sched.base_nonce, wrapped_key, aad);
        if (!candidate.has_value() || candidate->size() != file_key_size) return std::nullopt;
        return std::optional<Secret>(std::move(*candidate));
    } catch (...) {
        // Per-record non-match: KEM failure, all-zero X25519 share, invalid or
        // off-curve P-256 point, malformed ciphertext, AEAD failure. Continue
        // scanning remaining records/identities (§5.3, §7.2).
        return std::nullopt;
    }
}

UnwrapResult unwrap_header_file_key(const ParsedHeader& header, std::span<const NativeIdentity> identities,
                                    const Limits& lim) {
    const SuiteDesc& suite = *header.suite;
    std::size_t attempts = 0;
    for (const NativeIdentity& id : identities) {
        // NR1-02: candidate pairs are identities whose KEM type matches the
        // suite times recipient_count; other identities are filtered out
        // before counting or attempting anything.
        if (id.suite != suite.suite) continue;
        for (std::size_t i = 0; i < header.recipient_count; ++i) {
            if (attempts >= lim.max_unwrap_attempts)
                fail(NativeErrorClass::limit_exceeded, "max_unwrap_attempts exceeded before a record authenticated");
            ++attempts;
            View record = header.record(i);
            View enc = record.first(suite.nenc);
            View wrapped = record.subspan(suite.nenc, wrapped_key_size);
            Bytes aad = wrap_aad(suite, header.recipient_count, static_cast<std::uint16_t>(i), header.ext_block);
            std::optional<Secret> candidate = open_record(suite, id, aad, enc, wrapped);
            if (!candidate.has_value()) continue;
            Secret hk = header_key(*candidate);
            Bytes expected = compute_header_tag(hk, header.h0());
            if (detail::constant_time_equal(expected, header.tag())) {
                UnwrapResult r;
                r.file_key = std::move(*candidate);
                r.attempts = attempts;
                return r;
            }
            // HPKE opened under a different file key (planted record): keep scanning.
        }
    }
    fail(NativeErrorClass::authentication_failed, "no recipient record authenticated the header");
}

} // namespace bloom::seal::native
