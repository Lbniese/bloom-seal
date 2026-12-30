CXX ?= c++
CPPFLAGS ?=
CXXFLAGS ?= -O2 -g
LDFLAGS ?=
LDLIBS ?=
OPENSSL_PREFIX ?=
PKG_CONFIG ?= pkg-config

# Project-required flags are kept separate so command-line CPPFLAGS/CXXFLAGS/LDFLAGS
# are additive. OpenSSL 3.5+ is located from OPENSSL_PREFIX when set, otherwise
# from pkg-config, otherwise from Homebrew's keg-only openssl@4 on macOS, with
# plain system -lcrypto as the final fallback.
BLOOM_SEAL_CPPFLAGS := -Iinclude -Isrc
BLOOM_SEAL_LDFLAGS :=
BLOOM_SEAL_LDLIBS :=
ifeq ($(strip $(OPENSSL_PREFIX)),)
  OPENSSL_PC_CFLAGS := $(shell $(PKG_CONFIG) --cflags openssl 2>/dev/null)
  OPENSSL_PC_LIBS := $(shell $(PKG_CONFIG) --libs openssl 2>/dev/null)
  ifeq ($(strip $(OPENSSL_PC_LIBS)),)
    BREW_OPENSSL := $(shell command -v brew >/dev/null 2>&1 && brew --prefix openssl@4 2>/dev/null)
    ifneq ($(strip $(BREW_OPENSSL)),)
      BLOOM_SEAL_CPPFLAGS += -I$(BREW_OPENSSL)/include
      BLOOM_SEAL_LDFLAGS += -L$(BREW_OPENSSL)/lib
    endif
  endif
else
  BLOOM_SEAL_CPPFLAGS += -I$(OPENSSL_PREFIX)/include
  BLOOM_SEAL_LDFLAGS += -L$(OPENSSL_PREFIX)/lib
endif
ifeq ($(strip $(OPENSSL_PC_LIBS)),)
  BLOOM_SEAL_LDLIBS += -lcrypto
else
  BLOOM_SEAL_CPPFLAGS += $(OPENSSL_PC_CFLAGS)
  BLOOM_SEAL_LDLIBS += $(OPENSSL_PC_LIBS)
endif
BLOOM_SEAL_CXXFLAGS := -std=c++23 -Wall -Wextra -Wpedantic

# Deterministic test randomness is restricted to the dedicated test recipes.
# Reject BLOOM_SEAL_TESTING supplied through user flags for production builds.
ifneq ($(findstring BLOOM_SEAL_TESTING,$(CPPFLAGS) $(CXXFLAGS) $(LDFLAGS) $(LDLIBS)),)
$(error BLOOM_SEAL_TESTING is reserved for internal test targets and cannot be enabled in production builds)
endif
# macOS builds use Keychain Services (Security framework) for the local keyring.
ifeq ($(shell uname -s),Darwin)
  BLOOM_SEAL_LDLIBS += -framework Security -framework CoreFoundation
endif

SOURCES := src/crypto/provider.cpp src/encoding.cpp src/recipient.cpp src/ssh.cpp src/tag.cpp src/plugin.cpp src/secure_input.cpp src/policy.cpp src/keyring.cpp src/keychain.cpp src/age.cpp
HEADERS := include/bloom/seal/seal.hpp src/internal.hpp src/secret.hpp src/stanza.hpp src/crypto/provider.hpp src/encoding.hpp src/recipient.hpp src/ssh.hpp src/tag.hpp src/plugin.hpp src/secure_input.hpp src/keyring.hpp src/keychain.hpp
TEST_RNG := tests/test_rng.cpp
BIN := build/bloom-seal
KAT := build/bloom-seal-kat
UNIT := build/bloom-seal-unit
DRIVER := build/bloom-seal-test-driver

BENCH := build/bloom-seal-bench
BENCH_MIB ?= 64
BENCH_ITERS ?= 200

.PHONY: all test hooks clean bench fuzz-standalone
all: $(BIN)

# Enable the tracked local pre-commit hook (runs `make test` on every commit).
hooks:
	git config core.hooksPath .githooks
	@echo "Pre-commit hook enabled: .githooks/pre-commit runs 'make test'."

build:
	mkdir -p build

$(BIN): $(SOURCES) cli/main.cpp $(HEADERS) | build
	$(CXX) $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(SOURCES) cli/main.cpp $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) -o $@

$(KAT): $(SOURCES) $(TEST_RNG) tests/kat.cpp $(HEADERS) | build
	$(CXX) -DBLOOM_SEAL_TESTING -DBLOOM_SEAL_TEST_LIBRARY -DKAT_DIR='"$(CURDIR)/tests/fixtures/kat"' $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(SOURCES) $(TEST_RNG) tests/kat.cpp $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) -o $@

$(UNIT): $(SOURCES) $(TEST_RNG) tests/unit.cpp $(HEADERS) | build
	$(CXX) -DBLOOM_SEAL_TESTING -DBLOOM_SEAL_TEST_LIBRARY -DBLOOM_SEAL_TEST_ROOT='"$(CURDIR)"' $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(SOURCES) $(TEST_RNG) tests/unit.cpp $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) -o $@

$(DRIVER): tests/test_driver.cpp $(SOURCES) $(HEADERS) | build
	$(CXX) $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) tests/test_driver.cpp $(SOURCES) $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) -o $@

# Local benchmarks (not part of `make test`; POSIX only). Override sizes/iterations:
#   make bench BENCH_MIB=256 BENCH_ITERS=500
$(BENCH): tests/bench.cpp $(SOURCES) $(HEADERS) | build
	$(CXX) $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) tests/bench.cpp $(SOURCES) $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) -o $@

bench: $(BENCH)
	./$(BENCH) --size-mib $(BENCH_MIB) --iterations $(BENCH_ITERS)

# Standalone ASan/UBSan fuzz-target smoke run for environments without the
# libFuzzer runtime (e.g. Apple Command Line Tools). CMake's BLOOM_SEAL_FUZZ=ON
# builds the same targets as libFuzzer executables when a fuzzer runtime exists.
FUZZ_FLAGS ?= -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1
FUZZ_SEEDS := tests/fixtures/scrypt tests/fixtures/armor_hybrid tests/fixtures/hybrid_multiple_recipients tests/fixtures/stream_three_chunks README.md
fuzz-standalone: | build
	$(CXX) $(BLOOM_SEAL_CPPFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(FUZZ_FLAGS) tests/fuzz_header.cpp tests/fuzz_standalone.cpp $(SOURCES) $(BLOOM_SEAL_LDFLAGS) $(BLOOM_SEAL_LDLIBS) -o build/fuzz_header_standalone
	$(CXX) $(BLOOM_SEAL_CPPFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(FUZZ_FLAGS) tests/fuzz_armor.cpp tests/fuzz_standalone.cpp $(SOURCES) $(BLOOM_SEAL_LDFLAGS) $(BLOOM_SEAL_LDLIBS) -o build/fuzz_armor_standalone
	$(CXX) $(BLOOM_SEAL_CPPFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(FUZZ_FLAGS) tests/fuzz_recipient.cpp tests/fuzz_standalone.cpp $(SOURCES) $(BLOOM_SEAL_LDFLAGS) $(BLOOM_SEAL_LDLIBS) -o build/fuzz_recipient_standalone
	$(CXX) -DBLOOM_SEAL_TESTING -DBLOOM_SEAL_TEST_LIBRARY $(BLOOM_SEAL_CPPFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(FUZZ_FLAGS) tests/fuzz_stream.cpp tests/fuzz_standalone.cpp $(TEST_RNG) $(SOURCES) $(BLOOM_SEAL_LDFLAGS) $(BLOOM_SEAL_LDLIBS) -o build/fuzz_stream_standalone
	ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ./build/fuzz_header_standalone $(FUZZ_SEEDS)
	ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ./build/fuzz_armor_standalone $(FUZZ_SEEDS)
	ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ./build/fuzz_recipient_standalone $(FUZZ_SEEDS)
	ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ./build/fuzz_stream_standalone $(FUZZ_SEEDS)

# The optional live age interoperability suite exits 77 when Go age is not on
# PATH; report that as skipped rather than passed.
test: all $(KAT) $(DRIVER) $(UNIT)
	./$(KAT) tests/fixtures/kat
	./$(UNIT)
	python3 tests/test_cctv.py ./$(DRIVER) tests/fixtures/cctv/age
	python3 tests/test_cli.py ./$(BIN)
	python3 tests/test_cli_safety.py ./$(BIN)
	python3 tests/test_keyring.py ./$(BIN)
	python3 tests/test_hardening.py ./$(BIN)
	python3 tests/test_plugin_protocol_fuzz.py ./$(BIN)
	python3 tests/test_migration.py ./$(BIN)
	python3 tests/test_random_access.py ./$(BIN)
	@python3 tests/test_interop.py ./$(BIN); rc=$$?; \
	if [ $$rc -eq 77 ]; then echo "SKIP test_interop.py (Go age not found on PATH)"; \
	elif [ $$rc -ne 0 ]; then exit $$rc; fi

clean:
	rm -rf build
