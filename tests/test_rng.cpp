// Test-only deterministic RNG seam. Compiled only into the test library and
// test executables; the production bloom_seal target never includes this file
// or the BLOOM_SEAL_TESTING macro.
#include "crypto/provider.hpp"
#include <optional>

namespace bloom::seal::detail {
namespace {
struct TestRngState {
    explicit TestRngState(Bytes b) : buffer(std::move(b)), offset(0) {}
    Secret buffer;
    std::size_t offset;
};
thread_local std::optional<TestRngState> state;
}

void set_test_rng(View bytes) {
    state.emplace(Bytes(bytes.begin(), bytes.end()));
}

void clear_test_rng() { state.reset(); }

bool test_rng_active() { return state.has_value(); }

Bytes test_rng_take(std::size_t n) {
    check(state.has_value(), "test RNG not active");
    View buffer = state->buffer.view();
    check(state->offset <= buffer.size() && buffer.size() - state->offset >= n, "test RNG exhausted");
    const auto first = buffer.begin() + static_cast<std::ptrdiff_t>(state->offset);
    Bytes out(first, first + static_cast<std::ptrdiff_t>(n));
    state->offset += n;
    return out;
}
}
