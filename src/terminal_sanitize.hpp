#pragma once
// Terminal-output sanitizer shared by the plugin host and CLI warnings.
//
// Untrusted text (plugin messages/prompts/errors, executable provenance and
// decoded SSH key type names) is decoded as strict UTF-8 and emitted with only
// printable ASCII, newline and tab preserved. C0/C1 controls, DEL, invalid
// UTF-8 byte sequences, Unicode bidi embedding/override/isolate controls and
// other format/control code points that terminals may interpret as escape
// sequences or visual reordering are replaced with '?'. Normal printable
// UTF-8 is passed through unchanged. Output is bounded to `limit` bytes plus
// an optional "..." truncation marker.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace bloom::seal::detail {

inline bool terminal_disallowed_codepoint(std::uint32_t cp) noexcept {
    if (cp <= 0x9F) return true; // C0 (ASCII handled separately) and C1 controls
    if (cp == 0x00AD || cp == 0x061C || cp == 0x180E || cp == 0xFEFF) return true;
    if (cp >= 0x200B && cp <= 0x200F) return true; // zero-width / LRM / RLM
    if (cp >= 0x2028 && cp <= 0x202E) return true; // line/paragraph separators, bidi embeddings/overrides
    if (cp >= 0x2060 && cp <= 0x206F) return true; // word joiner, bidi isolates, deprecated format chars
    if (cp >= 0xFFF9 && cp <= 0xFFFB) return true; // interlinear annotation controls
    if (cp >= 0x110BD && cp <= 0x110CD) return true;
    if (cp >= 0x13430 && cp <= 0x1343F) return true; // Egyptian hieroglyph format controls
    if (cp >= 0x1BCA0 && cp <= 0x1BCA3) return true;
    if (cp >= 0x1D173 && cp <= 0x1D17A) return true; // musical symbol format controls
    if (cp >= 0xE0000 && cp <= 0xE007F) return true; // tags
    return false;
}

inline std::string sanitize_terminal_text(std::string_view text, std::size_t limit = 4096) {
    std::string out;
    out.reserve(text.size() < limit ? text.size() : limit);
    auto append_piece = [&](std::string_view piece) -> bool {
        if (out.size() >= limit || piece.size() > limit - out.size()) {
            out += "...";
            return false;
        }
        out.append(piece);
        return true;
    };
    auto append_char = [&](char c) -> bool {
        if (out.size() >= limit) {
            out += "...";
            return false;
        }
        out.push_back(c);
        return true;
    };
    std::size_t i = 0;
    while (i < text.size()) {
        const auto c = static_cast<unsigned char>(text[i]);
        if (c < 0x80) {
            const bool allowed = c == '\n' || c == '\t' || (c >= 0x20 && c <= 0x7E);
            if (!(allowed ? append_char(static_cast<char>(c)) : append_char('?'))) break;
            ++i;
            continue;
        }
        int extra = 0;
        std::uint32_t cp = 0;
        if ((c & 0xE0) == 0xC0) {
            extra = 1;
            cp = c & 0x1Fu;
        } else if ((c & 0xF0) == 0xE0) {
            extra = 2;
            cp = c & 0x0Fu;
        } else if ((c & 0xF8) == 0xF0) {
            extra = 3;
            cp = c & 0x07u;
        } else {
            if (!append_char('?')) break;
            ++i;
            continue;
        }
        if (i + static_cast<std::size_t>(extra) >= text.size()) {
            if (!append_char('?')) break;
            ++i;
            continue;
        }
        bool valid = true;
        for (int k = 1; k <= extra; ++k) {
            const auto cc = static_cast<unsigned char>(text[i + static_cast<std::size_t>(k)]);
            if ((cc & 0xC0) != 0x80) {
                valid = false;
                break;
            }
            cp = (cp << 6) | (cc & 0x3F);
        }
        if (!valid || (extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) ||
            (extra == 3 && cp < 0x10000) || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
            if (!append_char('?')) break;
            ++i; // resynchronize at the next byte
            continue;
        }
        const std::size_t seq = static_cast<std::size_t>(extra) + 1;
        if (terminal_disallowed_codepoint(cp)) {
            if (!append_char('?')) break;
        } else if (!append_piece(text.substr(i, seq))) {
            break;
        }
        i += seq;
    }
    return out;
}

} // namespace bloom::seal::detail
