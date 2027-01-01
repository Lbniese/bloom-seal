// libFuzzer target: text encodings used for keys, recipients and headers —
// Base64 (padded and unpadded), age Bech32, native Bech32m strings/keys and the
// native TLV extension block parser. Inputs are capped at 256 KiB; every decoder
// validates lengths/characters before allocating proportionally to the input,
// and the encoders are only re-run on decoded payloads of at most 4 KiB.
#include "encoding.hpp"
#include "native/native.hpp"
#include <cstddef>
#include <cstdint>
#include <string_view>
using namespace bloom::seal;
using namespace bloom::seal::native;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > 256 * 1024) return 0;
    const std::string_view s(reinterpret_cast<const char*>(data), size);
    const detail::View bytes(data, size);
    // Base64 decoders (armor bodies, SSH wire blobs and other key material).
    try { (void)detail::unb64(s, false); } catch (const std::exception&) {}
    try { (void)detail::unb64(s, true); } catch (const std::exception&) {}
    try { (void)detail::unb64_secret(s, false); } catch (const std::exception&) {}
    try { (void)detail::unb64_secret(s, true); } catch (const std::exception&) {}
    // age Bech32 (recipient/identity/plugin keys), then re-encode the decoded
    // payload to exercise the encoder on validated HRP/data pairs.
    try {
        detail::Decoded d = detail::unbech32(s);
        if (d.data.size() <= 4096) {
            const detail::View view(d.data.data(), d.data.size());
            (void)detail::bech32(d.hrp, view, false);
            (void)detail::bech32(d.hrp, view, true);
        }
    } catch (const std::exception&) {
    }
    // Native Bech32m recipient/identity strings (BIP-350 checksum, fixed HRPs).
    try { (void)decode_native_string(s); } catch (const std::exception&) {}
    try { (void)is_native_recipient(s); } catch (const std::exception&) {}
    try { (void)is_native_identity(s); } catch (const std::exception&) {}
    (void)looks_like_native_identity(s);
    // Native TLV extension blocks: arbitrary bytes, bounded by the input length.
    try { (void)parse_extension_entries(bytes); } catch (const std::exception&) {}
    return 0;
}
