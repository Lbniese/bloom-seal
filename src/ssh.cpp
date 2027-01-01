#include "ssh.hpp"
#include "encoding.hpp"
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <algorithm>
#include <cstdint>
#include <utility>

namespace bloom::seal::ssh {
using detail::check;
using detail::Nonce;

namespace {
// age SSH recipient labels (from the age SSH recipient specification / agessh).
constexpr std::string_view ed25519_label = "age-encryption.org/v1/ssh-ed25519";
constexpr std::string_view rsa_oaep_label = "age-encryption.org/v1/ssh-rsa";

class Wire {
    View data_;
    std::size_t pos_ = 0;
public:
    explicit Wire(View d) : data_(d) {}
    std::size_t remaining() const noexcept { return data_.size() - pos_; }
    bool empty() const noexcept { return remaining() == 0; }
    std::uint32_t u32() {
        check(remaining() >= 4, "truncated SSH wire data");
        const detail::Byte* p = data_.data() + pos_;
        std::uint32_t v = (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
                          (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
        pos_ += 4;
        return v;
    }
    View bytes(std::size_t n) {
        check(n <= remaining(), "truncated SSH wire data");
        View v = data_.subspan(pos_, n);
        pos_ += n;
        return v;
    }
    View string() {
        std::uint32_t n = u32();
        return bytes(n);
    }
    // Unsigned canonical positive mpint: strips leading zero bytes, rejects negatives.
    View mpint() {
        View s = string();
        check(s.empty() || !(s[0] & 0x80), "invalid SSH mpint");
        while (!s.empty() && s[0] == 0) s = s.subspan(1);
        return s;
    }
};

void append_u32(Bytes& out, std::uint32_t v) {
    out.push_back(static_cast<detail::Byte>(v >> 24));
    out.push_back(static_cast<detail::Byte>(v >> 16));
    out.push_back(static_cast<detail::Byte>(v >> 8));
    out.push_back(static_cast<detail::Byte>(v));
}
void append_string(Bytes& out, View v, bool mpint = false) {
    std::size_t extra = mpint && !v.empty() && (v[0] & 0x80) ? 1 : 0;
    append_u32(out, static_cast<std::uint32_t>(v.size() + extra));
    if (extra) out.push_back(0);
    out.insert(out.end(), v.begin(), v.end());
}
void append_string(Bytes& out, std::string_view s) { append_string(out, detail::bytes(s)); }
std::string to_string(View v) {
    return std::string(reinterpret_cast<const char*>(v.data()), v.size());
}

bool rsa_size_ok(const crypto::RsaKey& key) {
    if (key.n.empty() || key.e.empty()) return false;
    BIGNUM* n = BN_bin2bn(key.n.data(), static_cast<int>(key.n.size()), nullptr);
    if (n == nullptr) return false;
    const int bits = BN_num_bits(n);
    BN_free(n);
    return bits >= 2048;
}

void bio_free_fn(BIO* b) { BIO_free(b); }

Bytes ed25519_public_from_seed(View seed) {
    detail::Ptr<EVP_PKEY, EVP_PKEY_free> pk(
        EVP_PKEY_new_raw_private_key_ex(nullptr, "ED25519", nullptr, seed.data(), seed.size()), EVP_PKEY_free);
    check(pk != nullptr, "invalid Ed25519 seed");
    Bytes out(32);
    std::size_t len = out.size();
    check(EVP_PKEY_get_raw_public_key(pk.get(), out.data(), &len) == 1 && len == out.size(),
          "Ed25519 public key derivation failed");
    return out;
}

PublicKey parse_public_blob(View blob) {
    Wire w(blob);
    View type = w.string();
    PublicKey out;
    out.type = to_string(type);
    if (out.type == "ssh-ed25519") {
        View pk = w.string();
        check(pk.size() == 32 && w.empty(), "malformed ssh-ed25519 public key");
        out.x25519_pub = crypto::ed25519_public_to_x25519(pk);
    } else if (out.type == "ssh-rsa") {
        View e = w.mpint();
        View n = w.mpint();
        check(!e.empty() && !n.empty() && w.empty(), "malformed ssh-rsa public key");
        out.rsa.n.assign(n.begin(), n.end());
        out.rsa.e.assign(e.begin(), e.end());
    } else {
        throw Error("unsupported SSH key type: " + out.type);
    }
    out.blob.assign(blob.begin(), blob.end());
    Bytes hash = crypto::sha256(out.blob);
    out.fingerprint = detail::b64(View(hash).first(4));
    return out;
}

std::string_view trim(std::string_view s) {
    auto space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!s.empty() && space(s.front())) s.remove_prefix(1);
    while (!s.empty() && space(s.back())) s.remove_suffix(1);
    return s;
}

Identity parse_openssh_private(std::string_view pem) {
    constexpr std::string_view end_marker = "-----END OPENSSH PRIVATE KEY-----";
    auto body_start = pem.find('\n');
    check(body_start != std::string_view::npos, "invalid OpenSSH private key");
    ++body_start;
    auto end_pos = pem.find(end_marker, body_start);
    check(end_pos != std::string_view::npos, "invalid OpenSSH private key");
    std::string encoded;
    struct WipeEncoded {
        std::string& s;
        ~WipeEncoded() { if (!s.empty()) OPENSSL_cleanse(s.data(), s.size()); }
    } wipe_encoded{encoded};
    encoded.reserve(end_pos - body_start);
    for (char c : pem.substr(body_start, end_pos - body_start)) {
        if (c != '\r' && c != '\n' && c != ' ' && c != '\t') encoded.push_back(c);
    }
    // Private key wire bytes are decoded into a preallocated Secret so the
    // base64 and decoded DER/OpenSSH intermediates are cleansed on all paths.
    Secret raw_secret = detail::unb64_secret(encoded, true);
    Wire w(raw_secret);
    View magic = w.bytes(15);
    check(to_string(magic) == std::string("openssh-key-v1\0", 15), "invalid OpenSSH private key magic");
    std::string cipher = to_string(w.string());
    std::string kdf = to_string(w.string());
    View kdfopts = w.string();
    if (cipher != "none" || kdf != "none") {
        if (cipher == "none") throw Error("malformed OpenSSH private key (KDF without cipher)");
        (void)kdfopts;
        throw Error("encrypted OpenSSH private keys are not supported");
    }
    const std::uint32_t nkeys = w.u32();
    check(nkeys == 1, "OpenSSH private key files with multiple keys are not supported");
    View outer_blob = w.string();
    View priv_block = w.string();
    check(w.empty(), "malformed OpenSSH private key");
    PublicKey outer = parse_public_blob(outer_blob);
    Wire pw(priv_block);
    const std::uint32_t c1 = pw.u32(), c2 = pw.u32();
    check(c1 == c2, "invalid OpenSSH private key checkint");
    std::string key_type = to_string(pw.string());
    check(key_type == outer.type, "OpenSSH private key type mismatch");
    Identity id;
    if (outer.type == "ssh-ed25519") {
        View pub = pw.string();
        View priv = pw.string();
        check(pub.size() == 32 && priv.size() == 64, "malformed OpenSSH Ed25519 private key");
        check(detail::constant_time_equal(pub, priv.subspan(32, 32)), "malformed OpenSSH Ed25519 private key");
        View seed = priv.first(32);
        Secret seed_copy(Bytes(seed.begin(), seed.end()));
        Bytes derived = ed25519_public_from_seed(seed_copy);
        check(detail::constant_time_equal(derived, pub), "OpenSSH Ed25519 key pair mismatch");
        Bytes expected;
        append_string(expected, "ssh-ed25519");
        append_string(expected, derived);
        check(detail::constant_time_equal(expected, outer_blob), "OpenSSH Ed25519 public key mismatch");
        id.x_secret = crypto::ed25519_seed_to_x25519(seed_copy);
        id.pub = std::move(outer);
    } else if (outer.type == "ssh-rsa") {
        View n = pw.mpint(), e = pw.mpint(), d = pw.mpint(), iqmp = pw.mpint(), p = pw.mpint(), q = pw.mpint();
        check(!n.empty() && !e.empty() && !d.empty() && !iqmp.empty() && !p.empty() && !q.empty(),
              "malformed OpenSSH RSA private key");
        check(detail::constant_time_equal(n, outer.rsa.n) && detail::constant_time_equal(e, outer.rsa.e),
              "OpenSSH RSA public key mismatch");
        crypto::RsaKey key;
        key.n = outer.rsa.n;
        key.e = outer.rsa.e;
        key.d = Secret(Bytes(d.begin(), d.end()));
        key.p = Secret(Bytes(p.begin(), p.end()));
        key.q = Secret(Bytes(q.begin(), q.end()));
        key.iqmp = Secret(Bytes(iqmp.begin(), iqmp.end()));
        id.pub = std::move(outer);
        id.rsa = std::move(key);
    } else {
        throw Error("unsupported SSH identity type: " + outer.type);
    }
    (void)pw.string(); // key comment (not part of the key material)
    detail::Byte expected = 1;
    while (!pw.empty()) {
        detail::Byte b = pw.bytes(1)[0];
        check(b == expected, "invalid OpenSSH private key padding");
        check(expected != 255, "invalid OpenSSH private key padding");
        ++expected;
    }
    return id;
}

Identity parse_pem_private(std::string_view pem) {
    if (pem.find("ENCRYPTED PRIVATE KEY") != std::string_view::npos ||
        pem.find("Proc-Type: 4,ENCRYPTED") != std::string_view::npos ||
        pem.find("DEK-Info:") != std::string_view::npos) {
        throw Error("encrypted SSH private keys are not supported");
    }
    detail::Ptr<BIO, bio_free_fn> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), bio_free_fn);
    check(bio != nullptr, "SSH private key setup failed");
    auto no_password = [](char*, int, int, void*) -> int { return 0; };
    detail::Ptr<EVP_PKEY, EVP_PKEY_free> pkey(
        PEM_read_bio_PrivateKey(bio.get(), nullptr, no_password, nullptr), EVP_PKEY_free);
    if (pkey == nullptr) {
        ERR_clear_error();
        throw Error("unsupported or malformed SSH private key");
    }
    if (EVP_PKEY_is_a(pkey.get(), "ED25519")) {
        Secret seed(32);
        std::size_t len = seed.size();
        check(EVP_PKEY_get_raw_private_key(pkey.get(), seed.data(), &len) == 1 && len == seed.size(),
              "invalid Ed25519 private key");
        Bytes pub(32);
        len = pub.size();
        check(EVP_PKEY_get_raw_public_key(pkey.get(), pub.data(), &len) == 1 && len == pub.size(),
              "invalid Ed25519 public key");
        Bytes blob;
        append_string(blob, "ssh-ed25519");
        append_string(blob, pub);
        Identity id;
        id.pub = parse_public_blob(blob);
        id.x_secret = crypto::ed25519_seed_to_x25519(seed);
        return id;
    }
    if (EVP_PKEY_is_a(pkey.get(), "RSA")) {
        auto get_bn = [&](const char* name) {
            BIGNUM* bn = nullptr;
            check(EVP_PKEY_get_bn_param(pkey.get(), name, &bn) == 1 && bn != nullptr, "RSA key component missing");
            Bytes out(static_cast<std::size_t>(BN_num_bytes(bn)));
            if (!out.empty()) BN_bn2bin(bn, out.data());
            BN_clear_free(bn);
            return out;
        };
        crypto::RsaKey key;
        key.n = get_bn(OSSL_PKEY_PARAM_RSA_N);
        key.e = get_bn(OSSL_PKEY_PARAM_RSA_E);
        key.d = Secret(get_bn(OSSL_PKEY_PARAM_RSA_D));
        key.p = Secret(get_bn(OSSL_PKEY_PARAM_RSA_FACTOR1));
        key.q = Secret(get_bn(OSSL_PKEY_PARAM_RSA_FACTOR2));
        key.iqmp = Secret(get_bn(OSSL_PKEY_PARAM_RSA_COEFFICIENT1));
        check(!key.n.empty() && !key.e.empty() && !key.d.empty() && !key.p.empty() && !key.q.empty() && !key.iqmp.empty(),
              "invalid RSA private key");
        Bytes blob;
        append_string(blob, "ssh-rsa");
        append_string(blob, key.e, true);
        append_string(blob, key.n, true);
        Identity id;
        id.pub = parse_public_blob(blob);
        id.rsa = std::move(key);
        return id;
    }
    throw Error("unsupported SSH identity type");
}

} // namespace

bool is_unsupported_public_line(std::string_view line, std::string* type_out) {
    line = trim(line);
    auto sp = line.find_first_of(" \t");
    if (sp == std::string_view::npos) return false;
    std::string_view type = line.substr(0, sp);
    std::string_view rest = line.substr(sp);
    while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) rest.remove_prefix(1);
    auto sp2 = rest.find_first_of(" \t");
    std::string_view encoded = rest.substr(0, sp2);
    if (type.size() < 4 || encoded.empty()) return false;
    try {
        Bytes blob = detail::unb64(encoded, true);
        Wire w(blob);
        std::string inner = to_string(w.string());
        if (inner != type) return false;
        if (inner == "ssh-ed25519") return false;
        if (inner == "ssh-rsa") {
            View e = w.mpint();
            View n = w.mpint();
            if (e.empty() || n.empty() || !w.empty()) return false;
            BIGNUM* bn = BN_bin2bn(n.data(), static_cast<int>(n.size()), nullptr);
            if (bn == nullptr) return false;
            int bits = BN_num_bits(bn);
            BN_free(bn);
            if (bits < 2048) {
                if (type_out) *type_out = inner;
                return true;
            }
            return false;
        }
        if (type_out) *type_out = inner;
        return true;
    } catch (const Error&) {
        return false;
    }
}

PublicKey parse_public_line(std::string_view line) {
    line = trim(line);
    auto sp = line.find_first_of(" \t");
    check(sp != std::string_view::npos, "malformed SSH public key");
    std::string_view type = line.substr(0, sp);
    std::string_view rest = line.substr(sp);
    while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) rest.remove_prefix(1);
    auto sp2 = rest.find_first_of(" \t");
    std::string_view encoded = rest.substr(0, sp2);
    check(!encoded.empty(), "malformed SSH public key");
    Bytes blob = detail::unb64(encoded, true);
    PublicKey key = parse_public_blob(blob);
    check(key.type == type, "SSH public key type mismatch");
    if (key.is_rsa()) check(rsa_size_ok(key.rsa), "RSA key size is too small");
    return key;
}

std::string format_public(const PublicKey& key) {
    if (key.is_rsa()) check(rsa_size_ok(key.rsa), "RSA key size is too small");
    return key.type + " " + detail::b64(key.blob, true);
}

Identity parse_private_key(std::string_view pem) {
    std::string_view t = trim(pem);
    if (t.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")) return parse_openssh_private(t);
    if (t.starts_with("-----BEGIN ")) return parse_pem_private(t);
    throw Error("not an SSH private key");
}

recipient::Stanza wrap_ed25519(const PublicKey& key, View file_key) {
    check(!key.is_rsa() && key.type == "ssh-ed25519" && key.x25519_pub.size() == 32 && !key.blob.empty(),
          "not an ssh-ed25519 public key");
    Secret ephemeral = crypto::random_secret(32);
    Bytes our_pub = crypto::x_public(ephemeral);
    Secret shared = crypto::x_shared(ephemeral, key.x25519_pub);
    Secret tweak = crypto::hkdf(View{}, key.blob, ed25519_label);
    Secret tweaked = crypto::x_shared(tweak, shared);
    Secret wrap_key = crypto::hkdf(tweaked, detail::concat({our_pub, key.x25519_pub}), ed25519_label);
    return recipient::Stanza{"ssh-ed25519", {key.fingerprint, detail::b64(our_pub)},
                             crypto::seal(wrap_key, Nonce{}, file_key)};
}

recipient::Stanza wrap_rsa(const PublicKey& key, View file_key) {
    check(key.is_rsa() && rsa_size_ok(key.rsa), "RSA key size is too small");
    Bytes body = crypto::rsa_oaep_sha256_seal(key.rsa, detail::bytes(rsa_oaep_label), file_key);
    return recipient::Stanza{"ssh-rsa", {key.fingerprint}, std::move(body)};
}

std::optional<Secret> unwrap_ed25519(const Identity& id, const recipient::Stanza& stanza) {
    if (stanza.type != "ssh-ed25519") return std::nullopt;
    check(stanza.args.size() == 2, "invalid ssh-ed25519 recipient block");
    Bytes share = detail::unb64(stanza.args[1]);
    check(share.size() == 32 && stanza.body.size() == 32, "invalid ssh-ed25519 recipient block");
    if (!detail::constant_time_equal(detail::bytes(stanza.args[0]), detail::bytes(id.pub.fingerprint))) return std::nullopt;
    Secret shared = crypto::x_shared(id.x_secret, share);
    Secret tweak = crypto::hkdf(View{}, id.pub.blob, ed25519_label);
    Secret tweaked = crypto::x_shared(tweak, shared);
    Secret wrap_key = crypto::hkdf(tweaked, detail::concat({share, id.pub.x25519_pub}), ed25519_label);
    return crypto::open(wrap_key, Nonce{}, stanza.body);
}

std::optional<Secret> unwrap_rsa(const Identity& id, const recipient::Stanza& stanza) {
    if (stanza.type != "ssh-rsa") return std::nullopt;
    check(stanza.args.size() == 1, "invalid ssh-rsa recipient block");
    if (!detail::constant_time_equal(detail::bytes(stanza.args[0]), detail::bytes(id.pub.fingerprint))) return std::nullopt;
    return crypto::rsa_oaep_sha256_open(id.rsa, detail::bytes(rsa_oaep_label), stanza.body);
}

void validate_stanza_shape(const recipient::Stanza& stanza) {
    if (stanza.type == "ssh-rsa") {
        check(stanza.args.size() == 1 && stanza.body.size() >= 64 && stanza.body.size() <= 2048,
              "invalid ssh-rsa recipient block");
        check(detail::unb64(stanza.args[0]).size() == 4, "invalid ssh-rsa recipient block");
    } else if (stanza.type == "ssh-ed25519") {
        check(stanza.args.size() == 2 && stanza.body.size() == 32, "invalid ssh-ed25519 recipient block");
        check(detail::unb64(stanza.args[0]).size() == 4, "invalid ssh-ed25519 recipient block");
        check(detail::unb64(stanza.args[1]).size() == 32, "invalid ssh-ed25519 recipient block");
    } else {
        throw Error("not an SSH recipient stanza");
    }
}

} // namespace bloom::seal::ssh
