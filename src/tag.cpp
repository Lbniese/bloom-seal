#include "tag.hpp"
#include "encoding.hpp"
#include <array>

namespace bloom::seal::tag {
using detail::check;
using detail::Nonce;

namespace {
constexpr std::size_t p256_compressed_size = 33;
constexpr std::size_t p256_uncompressed_size = 65;
constexpr std::size_t mlkem_pk_size = 1184;
constexpr std::size_t mlkem_ct_size = 1088;
constexpr std::size_t hybrid_recipient_size = mlkem_pk_size + p256_uncompressed_size; // 1249
constexpr std::size_t hybrid_enc_size = mlkem_ct_size + p256_uncompressed_size;        // 1153

struct StanzaShape {
    Bytes tag;
    Bytes enc;
};

StanzaShape parse_stanza(const recipient::Stanza& s) {
    const bool hybrid = s.type == "mlkem768p256tag" || s.type == "mlkem768p256tagv2";
    const bool classic = s.type == "p256tag" || s.type == "p256tagv2";
    check(hybrid || classic, "not a tagged recipient stanza");
    check(s.args.size() == 2, "malformed tagged recipient stanza");
    Bytes tag = detail::unb64(s.args[0]);
    Bytes enc = detail::unb64(s.args[1]);
    check(tag.size() == 4, "invalid tagged recipient tag length");
    check(enc.size() == (hybrid ? hybrid_enc_size : p256_uncompressed_size), "invalid tagged recipient encapsulation length");
    check(s.body.size() == 32, "invalid tagged recipient body length");
    return {std::move(tag), std::move(enc)};
}

bool is_hybrid_type(std::string_view type) noexcept {
    return type == "mlkem768p256tag" || type == "mlkem768p256tagv2";
}

} // namespace

bool is_tag_stanza(std::string_view type) noexcept {
    return type == "p256tag" || type == "p256tagv2" || type == "mlkem768p256tag" || type == "mlkem768p256tagv2";
}

void validate_stanza_shape(const recipient::Stanza& stanza) {
    (void)parse_stanza(stanza);
}

Recipient parse_recipient(std::string_view text) {
    detail::Decoded d = detail::unbech32(text);
    Recipient r;
    // Canonical HRPs are bloomseal-tag / bloomseal-tagpq; the legacy
    // age1tag / age1tagpq HRPs remain accepted as silent input aliases. The
    // wire encoding (message hashed, stanza types) is unchanged.
    if (d.hrp == "bloomseal-tag" || d.hrp == "age1tag") {
        r.hybrid = false;
        check(d.data.size() == p256_compressed_size, "invalid tag recipient public key size");
        r.p256_uncompressed = crypto::p256_decompress(d.data);
    } else if (d.hrp == "bloomseal-tagpq" || d.hrp == "age1tagpq") {
        r.hybrid = true;
        check(d.data.size() == hybrid_recipient_size, "invalid tagpq recipient public key size");
        View ml = View(d.data).first(mlkem_pk_size);
        check(crypto::mlkem768_public_valid(ml), "invalid tagpq ML-KEM public key");
        r.mlkem_pk.assign(ml.begin(), ml.end());
        View p256_part = View(d.data).subspan(mlkem_pk_size, p256_uncompressed_size);
        r.p256_uncompressed = crypto::p256_decompress(crypto::p256_compress(p256_part));
    } else {
        throw Error("unsupported tagged recipient type");
    }
    r.encoding.assign(View(d.data).begin(), View(d.data).end());
    return r;
}

Recipient recipient_from_identity(const Identity& id) {
    Recipient r;
    r.hybrid = id.hybrid;
    r.p256_uncompressed = crypto::p256_public_key(id.p256_scalar);
    if (id.hybrid) {
        check(id.mlkem_seed.size() == 64, "invalid MLKEM768-P256 ML-KEM seed");
        r.mlkem_pk = crypto::mlkem768_public(id.mlkem_seed);
        r.encoding = detail::concat({r.mlkem_pk, r.p256_uncompressed});
    } else {
        r.encoding = crypto::p256_compress(r.p256_uncompressed);
    }
    return r;
}

Bytes tag_v2(const Recipient& r, View enc) {
    const std::size_t expected = r.hybrid ? hybrid_enc_size : p256_uncompressed_size;
    check(enc.size() == expected, "invalid tagged recipient encapsulation length");
    Bytes recipient_hash = crypto::sha256(r.encoding);
    Bytes input = detail::concat({enc, recipient_hash});
    std::string_view label = r.hybrid ? "age-encryption.org/mlkem768p256tagv2" : "age-encryption.org/p256tagv2";
    Bytes mac = crypto::hmac(detail::bytes(label), input);
    return Bytes(mac.begin(), mac.begin() + 4);
}

Bytes tag_legacy(const Recipient& r, View enc) {
    const std::size_t expected = r.hybrid ? hybrid_enc_size : p256_uncompressed_size;
    check(enc.size() == expected, "invalid tagged recipient encapsulation length");
    // Legacy tags hash only the P-256 component (compressed for classic, the
    // uncompressed point for hybrid) and truncate to 4 bytes before hashing.
    Bytes source = r.hybrid ? crypto::sha256(r.p256_uncompressed) : crypto::sha256(r.encoding);
    Bytes input = detail::concat({enc, View(source).first(4)});
    std::string_view label = r.hybrid ? "age-encryption.org/mlkem768p256tag" : "age-encryption.org/p256tag";
    Bytes mac = crypto::hmac(detail::bytes(label), input);
    return Bytes(mac.begin(), mac.begin() + 4);
}

recipient::Stanza wrap(const Recipient& r, View file_key) {
    if (!r.hybrid) {
        crypto::KemEncapsulation e = crypto::p256_hpke_encap(r.p256_uncompressed);
        crypto::HpkeContext ctx = crypto::hpke_context(crypto::hpke_p256_suite, e.shared, "age-encryption.org/p256tagv2");
        Bytes tag = tag_v2(r, e.enc);
        Bytes ct = crypto::seal(ctx.key, ctx.nonce, file_key);
        return recipient::Stanza{"p256tagv2", {detail::b64(tag), detail::b64(e.enc)}, std::move(ct)};
    }
    check(r.encoding.size() == hybrid_recipient_size, "invalid tagpq recipient");
    crypto::KemEncapsulation e = crypto::mlkem768_p256_hpke_encap(r.encoding);
    crypto::HpkeContext ctx = crypto::hpke_context(crypto::hpke_mlkem768_p256_suite, e.shared,
                                                   "age-encryption.org/mlkem768p256tagv2");
    Bytes tag = tag_v2(r, e.enc);
    Bytes ct = crypto::seal(ctx.key, ctx.nonce, file_key);
    return recipient::Stanza{"mlkem768p256tagv2", {detail::b64(tag), detail::b64(e.enc)}, std::move(ct)};
}

std::optional<Secret> unwrap(const Identity& identity, std::span<const recipient::Stanza> stanzas) {
    const Recipient recipient = recipient_from_identity(identity);
    for (const auto& s : stanzas) {
        if (!is_tag_stanza(s.type)) continue;
        if (is_hybrid_type(s.type) != identity.hybrid) continue;
        StanzaShape shape = parse_stanza(s);
        const bool v2 = s.type.ends_with("v2");
        Bytes expected = v2 ? tag_v2(recipient, shape.enc) : tag_legacy(recipient, shape.enc);
        if (!detail::constant_time_equal(expected, shape.tag)) continue;
        const std::string info = "age-encryption.org/" + s.type;
        Secret shared = identity.hybrid
            ? crypto::mlkem768_p256_decap_components(identity.mlkem_seed, identity.p256_scalar, shape.enc)
            : crypto::p256_hpke_decap(identity.p256_scalar, shape.enc);
        crypto::HpkeContext ctx = crypto::hpke_context(
            identity.hybrid ? crypto::hpke_mlkem768_p256_suite : crypto::hpke_p256_suite, shared, info);
        auto fk = crypto::open(ctx.key, ctx.nonce, s.body);
        if (fk) return fk; // authentication failure is treated as a tag collision: try next stanza
    }
    return std::nullopt;
}

} // namespace bloom::seal::tag
