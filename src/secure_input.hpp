#pragma once
#include <string>
#include <string_view>

namespace bloom::seal::detail {

enum class PromptStatus { ok, no_terminal, error, too_long, eof, timeout };

// Reads one line (at most 4096 bytes, trailing CR stripped) from the
// controlling terminal, never from stdin. If echo is false, terminal echo is
// disabled while reading and restored on every return path and on terminating
// signals (SIGINT/SIGTERM/SIGHUP/SIGQUIT on POSIX; console Ctrl events on
// Windows). The label is written to the terminal. On failure out is wiped.
// timeout_ms < 0 means no deadline (ordinary CLI prompts). timeout_ms >= 0
// bounds the wait for input; on expiry PromptStatus::timeout is returned with
// terminal state restored (enforced with poll(2) on POSIX; on Windows a
// best-effort console wait precedes the line read, runtime untested).
PromptStatus prompt_terminal(std::string_view label, bool echo, std::string& out, std::string& error,
                             int timeout_ms = -1);

// Writes text to the controlling terminal only (never to stdout/stderr pipes).
PromptStatus write_terminal(std::string_view text, std::string& error);

// CSPRNG passphrase: 26 characters from the RFC 4648 base32 alphabet (A-Z,
// 2-7), carrying 128 bits of entropy from OpenSSL RAND_bytes. The caller must
// wipe the returned string when done.
std::string generate_passphrase();

} // namespace bloom::seal::detail
