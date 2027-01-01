CXX ?= c++
AR ?= ar
INSTALL ?= install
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
ifneq ($(strip $(OPENSSL_PREFIX)),)
  BLOOM_SEAL_CPPFLAGS += -I$(OPENSSL_PREFIX)/include
  BLOOM_SEAL_LDFLAGS += -L$(OPENSSL_PREFIX)/lib
else
  OPENSSL_PC_CFLAGS := $(shell $(PKG_CONFIG) --cflags openssl 2>/dev/null)
  OPENSSL_PC_LIBS := $(shell $(PKG_CONFIG) --libs openssl 2>/dev/null)
  ifeq ($(strip $(OPENSSL_PC_LIBS)),)
    BREW_OPENSSL := $(shell command -v brew >/dev/null 2>&1 && brew --prefix openssl@4 2>/dev/null)
    ifneq ($(strip $(BREW_OPENSSL)),)
      BLOOM_SEAL_CPPFLAGS += -I$(BREW_OPENSSL)/include
      BLOOM_SEAL_LDFLAGS += -L$(BREW_OPENSSL)/lib
    endif
  endif
endif
ifeq ($(strip $(OPENSSL_PC_LIBS)),)
  BLOOM_SEAL_LDLIBS += -lcrypto
else
  BLOOM_SEAL_CPPFLAGS += $(OPENSSL_PC_CFLAGS)
  BLOOM_SEAL_LDLIBS += $(OPENSSL_PC_LIBS)
endif
ifeq ($(UNAME_S),Darwin)
  THREAD_FLAGS :=
else
  THREAD_FLAGS := -pthread
endif
BLOOM_SEAL_CXXFLAGS := -std=c++23 -Wall -Wextra -Wpedantic $(THREAD_FLAGS)

# Deterministic test randomness is restricted to the dedicated test recipes.
# Reject BLOOM_SEAL_TESTING supplied through user flags for production builds.
ifneq ($(findstring BLOOM_SEAL_TESTING,$(CPPFLAGS) $(CXXFLAGS) $(LDFLAGS) $(LDLIBS)),)
$(error BLOOM_SEAL_TESTING is reserved for internal test targets and cannot be enabled in production builds)
endif

UNAME_S := $(shell uname -s)
# macOS builds use Keychain Services (Security framework) for the local keyring.
ifeq ($(UNAME_S),Darwin)
  BLOOM_SEAL_LDLIBS += -framework Security -framework CoreFoundation
  SOEXT := dylib
  SHARED_LINK := -dynamiclib -install_name @rpath/libbloom-seal.dylib
  PC_LIBS_PRIVATE := -framework Security -framework CoreFoundation -lc++
else
  SOEXT := so
  SHARED_LINK := -shared -Wl,-soname,libbloom-seal.so
  PC_LIBS_PRIVATE := -lstdc++ -pthread
endif
# Let the Makefile-built shared library find a non-system OpenSSL at runtime
# (used on Linux; Homebrew dylibs carry absolute install names).
ifneq ($(strip $(OPENSSL_PREFIX)),)
  SHARED_RPATH := -Wl,-rpath,$(OPENSSL_PREFIX)/lib
else
  SHARED_RPATH :=
endif

SOURCES := src/crypto/provider.cpp src/encoding.cpp src/recipient.cpp src/ssh.cpp src/tag.cpp src/plugin.cpp src/secure_input.cpp src/policy.cpp src/keyring.cpp src/keychain.cpp src/age.cpp src/secure_memory.cpp src/native/policy.cpp src/native/format.cpp src/native/recipient.cpp src/native/payload.cpp src/native/encoding.cpp src/native/api.cpp src/sig/encoding.cpp src/sig/sign.cpp src/archive/manifest.cpp src/archive/archive.cpp src/capi/common.cpp src/capi/age.cpp src/capi/native.cpp src/capi/reader.cpp src/capi/sign.cpp src/capi/archive.cpp
HEADERS := include/bloom/seal/seal.hpp include/bloom/seal/bloom_seal.h src/internal.hpp src/secret.hpp src/stanza.hpp src/crypto/provider.hpp src/encoding.hpp src/recipient.hpp src/ssh.hpp src/tag.hpp src/plugin.hpp src/secure_input.hpp src/keyring.hpp src/keychain.hpp src/native/native.hpp src/sig/sig.hpp src/archive/archive.hpp src/capi/capi_internal.hpp src/parallel.hpp src/wipe_stream.hpp src/terminal_sanitize.hpp
TEST_RNG := tests/test_rng.cpp
BIN := build/bloom-seal
LIB := build/libbloom-seal.a
SHLIB := build/libbloom-seal.$(SOEXT)
LIBOBJ := $(patsubst src/%.cpp,build/obj/%.o,$(SOURCES))
KAT := build/bloom-seal-kat
UNIT := build/bloom-seal-unit
NATIVE_TEST := build/bloom-seal-native-test
SIG_ARCHIVE_TEST := build/bloom-seal-sig-archive-test
CABI_TEST := build/bloom-seal-cabi-test
DRIVER := build/bloom-seal-test-driver
PARALLEL_TEST := build/bloom-seal-parallel-test

BENCH := build/bloom-seal-bench
BENCH_PRESET ?= default
BENCH_ARGS ?=
BENCH_JSON ?=
BENCH_CSV ?=
BENCH_COMPARE_ARGS ?=

# Installation layout (used by `make install` / `make uninstall`). CMake's
# install rules additionally install the CMake package config files and the
# versioned shared-library symlinks; see README.
PREFIX ?= /usr/local
LIBSUBDIR ?= lib
INCLUDESUBDIR ?= include
BINDIR ?= $(PREFIX)/bin
LIBDIR ?= $(PREFIX)/$(LIBSUBDIR)
INCLUDEDIR ?= $(PREFIX)/$(INCLUDESUBDIR)
DOCDIR ?= $(PREFIX)/share/doc/bloom-seal
PKGCONFIGDIR ?= $(LIBDIR)/pkgconfig
DESTDIR ?=

.PHONY: all test hooks clean bench bench-compare fuzz-standalone fuzz-corpus fuzz-compile-check fuzz-campaign lib shared install uninstall FORCE
all: $(BIN)

# Enable the tracked local pre-commit hook (runs `make test` on every commit).
hooks:
	git config core.hooksPath .githooks
	@echo "Pre-commit hook enabled: .githooks/pre-commit runs 'make test'."

build:
	mkdir -p build

$(BIN): $(SOURCES) cli/main.cpp $(HEADERS) | build
	$(CXX) $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(SOURCES) cli/main.cpp $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) $(THREAD_FLAGS) -o $@

# Static library (production build; no deterministic RNG seam).
build/obj/%.o: src/%.cpp $(HEADERS) | build
	@mkdir -p $(dir $@)
	$(CXX) -fPIC $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) -c $< -o $@

$(LIB): $(LIBOBJ) | build
	rm -f $@
	$(AR) rcs $@ $(LIBOBJ)

lib: $(LIB)

# Shared library for the stable C ABI (exports the C++ API too on POSIX).
$(SHLIB): $(SOURCES) $(HEADERS) | build
	$(CXX) -fPIC -DBLOOM_SEAL_BUILDING_LIBRARY -DBLOOM_SEAL_SHARED $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(SOURCES) $(SHARED_LINK) $(SHARED_RPATH) $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) $(THREAD_FLAGS) -o $@

shared: $(SHLIB)

$(CABI_TEST): tests/cabi_test.cpp $(LIB) $(HEADERS) | build
	$(CXX) $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) tests/cabi_test.cpp $(LIB) $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) $(THREAD_FLAGS) -o $@

$(KAT): $(SOURCES) $(TEST_RNG) tests/kat.cpp $(HEADERS) | build
	$(CXX) -DBLOOM_SEAL_TESTING -DBLOOM_SEAL_TEST_LIBRARY -DKAT_DIR='"$(CURDIR)/tests/fixtures/kat"' $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(SOURCES) $(TEST_RNG) tests/kat.cpp $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) $(THREAD_FLAGS) -o $@

$(UNIT): $(SOURCES) $(TEST_RNG) tests/unit.cpp $(HEADERS) | build
	$(CXX) -DBLOOM_SEAL_TESTING -DBLOOM_SEAL_TEST_LIBRARY -DBLOOM_SEAL_TEST_ROOT='"$(CURDIR)"' $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(SOURCES) $(TEST_RNG) tests/unit.cpp $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) $(THREAD_FLAGS) -o $@

$(NATIVE_TEST): $(SOURCES) $(TEST_RNG) tests/native_test.cpp $(HEADERS) | build
	$(CXX) -DBLOOM_SEAL_TESTING -DBLOOM_SEAL_TEST_LIBRARY -DNATIVE_VECTOR_FILE='"$(CURDIR)/tests/fixtures/native/seal_v1_vectors.json"' -DNATIVE_KAT_DIR='"$(CURDIR)/tests/fixtures/kat"' $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(SOURCES) $(TEST_RNG) tests/native_test.cpp $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) $(THREAD_FLAGS) -o $@

$(SIG_ARCHIVE_TEST): $(SOURCES) tests/sig_archive_test.cpp $(HEADERS) | build
	$(CXX) -DSIG_FIXTURE_DIR='"$(CURDIR)/tests/fixtures/sig"' $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(SOURCES) tests/sig_archive_test.cpp $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) $(THREAD_FLAGS) -o $@

$(PARALLEL_TEST): $(SOURCES) $(TEST_RNG) tests/parallel_test.cpp $(HEADERS) | build
	$(CXX) -DBLOOM_SEAL_TESTING -DBLOOM_SEAL_TEST_LIBRARY $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(SOURCES) $(TEST_RNG) tests/parallel_test.cpp $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) $(THREAD_FLAGS) -o $@

$(DRIVER): tests/test_driver.cpp $(SOURCES) $(HEADERS) | build
	$(CXX) $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) tests/test_driver.cpp $(SOURCES) $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) $(THREAD_FLAGS) -o $@

# Local benchmarks (not part of `make test`; POSIX only). Presets: quick,
# default (about a minute) and full (1 GiB payloads, logN 20 scrypt).
#   make bench
#   make bench BENCH_PRESET=quick
#   make bench BENCH_PRESET=full BENCH_JSON=/tmp/bench.json BENCH_CSV=/tmp/bench.csv
#   make bench BENCH_ARGS="--suite random --samples 7"
#   make bench-compare BENCH_COMPARE_ARGS="--preset default"
empty :=
space := $(empty) $(empty)
BENCH_BUILD_INFO := make,$(subst $(space),_,$(CXX)),$(subst $(space),_,$(CXXFLAGS)),$(subst $(space),_,$(BLOOM_SEAL_CXXFLAGS))
$(BENCH): tests/bench.cpp $(SOURCES) $(HEADERS) | build
	$(CXX) -DBLOOM_SEAL_BENCH_BUILD_INFO=$(BENCH_BUILD_INFO) $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) tests/bench.cpp $(SOURCES) $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) $(THREAD_FLAGS) -o $@

bench: $(BENCH) $(BIN)
	./$(BENCH) --preset $(BENCH_PRESET) --cli ./$(BIN) $(if $(BENCH_JSON),--json $(BENCH_JSON)) $(if $(BENCH_CSV),--csv $(BENCH_CSV)) $(BENCH_ARGS)

bench-compare: $(BIN)
	python3 tests/bench_compare.py --bloom ./$(BIN) $(BENCH_COMPARE_ARGS)

# pkg-config metadata for `make install` (CMake generates the same file for
# CMake installs; ${prefix} is PREFIX so the file stays usable with DESTDIR).
# FORCE regenerates it on every build so a changed PREFIX is always reflected.
FORCE:
build/bloom-seal.pc: cmake/bloom-seal.pc.in FORCE | build
	sed -e 's|@CMAKE_INSTALL_PREFIX@|$(PREFIX)|g' \
	    -e 's|@CMAKE_INSTALL_LIBDIR@|$(LIBSUBDIR)|g' \
	    -e 's|@CMAKE_INSTALL_INCLUDEDIR@|$(INCLUDESUBDIR)|g' \
	    -e 's|@PROJECT_VERSION@|0.1|g' \
	    -e 's|@BLOOM_SEAL_PC_CFLAGS@||g' \
	    -e 's|@BLOOM_SEAL_PC_REQUIRES@||g' \
	    -e 's|@BLOOM_SEAL_PC_REQUIRES_PRIVATE@|libcrypto >= 3.5|g' \
	    -e 's|@BLOOM_SEAL_PC_LIBS@|-L\$${libdir} -lbloom-seal|g' \
	    -e 's|@BLOOM_SEAL_PC_LIBS_PRIVATE@|$(PC_LIBS_PRIVATE)|g' $< > $@

install: all $(LIB) $(SHLIB) build/bloom-seal.pc
	$(INSTALL) -d "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(LIBDIR)" "$(DESTDIR)$(INCLUDEDIR)/bloom/seal" "$(DESTDIR)$(DOCDIR)" "$(DESTDIR)$(PKGCONFIGDIR)"
	$(INSTALL) -m 0755 $(BIN) "$(DESTDIR)$(BINDIR)/bloom-seal"
	$(INSTALL) -m 0644 $(LIB) "$(DESTDIR)$(LIBDIR)/libbloom-seal.a"
	$(INSTALL) -m 0755 $(SHLIB) "$(DESTDIR)$(LIBDIR)/libbloom-seal.$(SOEXT)"
	$(INSTALL) -m 0644 include/bloom/seal/seal.hpp include/bloom/seal/bloom_seal.h "$(DESTDIR)$(INCLUDEDIR)/bloom/seal/"
	$(INSTALL) -m 0644 README.md LICENSE NOTICE THIRD_PARTY_NOTICES "$(DESTDIR)$(DOCDIR)/"
	$(INSTALL) -m 0644 build/bloom-seal.pc "$(DESTDIR)$(PKGCONFIGDIR)/bloom-seal.pc"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/bloom-seal" \
	      "$(DESTDIR)$(LIBDIR)/libbloom-seal.a" \
	      "$(DESTDIR)$(LIBDIR)/libbloom-seal.$(SOEXT)" \
	      "$(DESTDIR)$(INCLUDEDIR)/bloom/seal/seal.hpp" \
	      "$(DESTDIR)$(INCLUDEDIR)/bloom/seal/bloom_seal.h" \
	      "$(DESTDIR)$(DOCDIR)/README.md" "$(DESTDIR)$(DOCDIR)/LICENSE" \
	      "$(DESTDIR)$(DOCDIR)/NOTICE" "$(DESTDIR)$(DOCDIR)/THIRD_PARTY_NOTICES" \
	      "$(DESTDIR)$(PKGCONFIGDIR)/bloom-seal.pc"
	-rmdir "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(LIBDIR)" "$(DESTDIR)$(INCLUDEDIR)/bloom/seal" \
	       "$(DESTDIR)$(INCLUDEDIR)/bloom" "$(DESTDIR)$(DOCDIR)" "$(DESTDIR)$(PKGCONFIGDIR)" 2>/dev/null || true

# Standalone ASan/UBSan fuzz binaries for environments without the libFuzzer
# runtime (e.g. Apple Command Line Tools). CMake's BLOOM_SEAL_FUZZ=ON builds the
# same targets as libFuzzer executables when a fuzzer runtime exists;
# BLOOM_SEAL_FUZZ_COMPILE_ONLY=ON only compile-checks the targets with
# -fsanitize=fuzzer-no-link. All fuzz binaries link one ASan/UBSan-instrumented
# static archive built with the test-only deterministic RNG seam (fuzz builds
# are explicitly allowed deterministic randomness; production builds are not).
FUZZ_FLAGS ?= -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1
FUZZ_TARGETS := header armor recipient encoding stream native_header native_unwrap native_stream sig archive archive_fs
FUZZ_BIN := $(addprefix build/fuzz_,$(addsuffix _standalone,$(FUZZ_TARGETS)))
FUZZ_OBJ := $(patsubst src/%.cpp,build/fuzz/obj/%.o,$(SOURCES)) build/fuzz/obj/tests/test_rng.o
FUZZ_CPPFLAGS := -DBLOOM_SEAL_TESTING -DBLOOM_SEAL_TEST_LIBRARY $(CPPFLAGS) $(BLOOM_SEAL_CPPFLAGS)
FUZZ_CAMPAIGN_SECONDS ?= 30

build/fuzz/obj/%.o: src/%.cpp $(HEADERS) | build
	@mkdir -p $(dir $@)
	$(CXX) $(FUZZ_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(FUZZ_FLAGS) -c $< -o $@

build/fuzz/obj/tests/test_rng.o: tests/test_rng.cpp $(HEADERS) | build
	@mkdir -p $(dir $@)
	$(CXX) $(FUZZ_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(FUZZ_FLAGS) -c $< -o $@

build/fuzz/libbloom_seal_fuzz.a: $(FUZZ_OBJ) | build
	rm -f $@
	$(AR) rcs $@ $(FUZZ_OBJ)

build/fuzz_%_standalone: tests/fuzz_%.cpp build/fuzz/libbloom_seal_fuzz.a $(HEADERS) | build
	$(CXX) $(FUZZ_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) $(FUZZ_FLAGS) $< tests/fuzz_standalone.cpp build/fuzz/libbloom_seal_fuzz.a $(LDFLAGS) $(BLOOM_SEAL_LDFLAGS) $(LDLIBS) $(BLOOM_SEAL_LDLIBS) $(THREAD_FLAGS) -o $@

# Fast corpus regression: replay tests/fixtures/fuzz/<target>/seed/ through
# every target under ASan/UBSan (part of `make test`).
fuzz-corpus: $(FUZZ_BIN)
	python3 tests/test_fuzz_corpus.py build

# Build all standalone fuzz binaries and run the corpus regression.
fuzz-standalone: $(FUZZ_BIN)
	python3 tests/test_fuzz_corpus.py build

# Compile-check every libFuzzer target with -fsanitize=fuzzer-no-link (works
# without libclang_rt.fuzzer; linking is what requires the runtime).
# -fsanitize=fuzzer-no-link is a Clang-only option: GCC hosts skip this check
# and rely on the ASan/UBSan standalone build (`make fuzz-standalone`), which
# compiles the same target sources with GCC.
ifneq ($(shell $(CXX) --version 2>/dev/null | grep -ci clang),0)
build/fuzz/obj/targets/%.o: tests/fuzz_%.cpp $(HEADERS) | build
	@mkdir -p $(dir $@)
	$(CXX) $(FUZZ_CPPFLAGS) $(CXXFLAGS) $(BLOOM_SEAL_CXXFLAGS) -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer -c $< -o $@

fuzz-compile-check: $(addprefix build/fuzz/obj/targets/,$(addsuffix .o,$(FUZZ_TARGETS)))
	@echo "libFuzzer targets compile-checked (fuzzer-no-link): $(FUZZ_TARGETS)"
else
fuzz-compile-check:
	@echo "SKIP fuzz-compile-check: $(CXX) is not Clang (-fsanitize=fuzzer-no-link is Clang-only); GCC hosts compile and run the same targets via 'make fuzz-standalone'"
endif

# Opt-in sustained standalone mutation campaign; see scripts/fuzz_campaign.py.
# Example: make fuzz-campaign FUZZ_CAMPAIGN_SECONDS=90
fuzz-campaign: $(FUZZ_BIN)
	python3 scripts/fuzz_campaign.py --repo . --build-dir build --seconds-per-target $(FUZZ_CAMPAIGN_SECONDS)

# The optional live age interoperability suite exits 77 when Go age is not on
# PATH; report that as skipped rather than passed.
test: all $(KAT) $(DRIVER) $(UNIT) $(NATIVE_TEST) $(SIG_ARCHIVE_TEST) $(PARALLEL_TEST) $(LIB) $(CABI_TEST) $(SHLIB) fuzz-corpus
	./$(KAT) tests/fixtures/kat
	./$(UNIT)
	./$(NATIVE_TEST) tests/fixtures/native/seal_v1_vectors.json
	./$(SIG_ARCHIVE_TEST)
	./$(PARALLEL_TEST)
	./$(CABI_TEST)
	python3 examples/python/test_bloom_seal.py ./$(SHLIB)
	python3 tests/test_cctv.py ./$(DRIVER) tests/fixtures/cctv/age
	python3 tests/test_cli.py ./$(BIN)
	python3 tests/test_rebrand.py ./$(BIN)
	python3 tests/test_cli_safety.py ./$(BIN)
	python3 tests/test_keyring.py ./$(BIN)
	python3 tests/test_hardening.py ./$(BIN)
	python3 tests/test_plugin_protocol_fuzz.py ./$(BIN)
	python3 tests/test_migration.py ./$(BIN)
	python3 tests/test_random_access.py ./$(BIN)
	python3 tests/test_parallel_cli.py ./$(BIN)
	python3 tests/test_security_fixes.py ./$(BIN)
	python3 tests/test_native_cli.py ./$(BIN)
	python3 tests/test_sign_cli.py ./$(BIN)
	python3 tests/test_archive_cli.py ./$(BIN)
	python3 tests/test_adversarial.py ./$(BIN)
	@python3 tests/test_interop.py ./$(BIN); rc=$$?; \
	if [ $$rc -eq 77 ]; then echo "SKIP test_interop.py (Go age not found on PATH)"; \
	elif [ $$rc -ne 0 ]; then exit $$rc; fi

clean:
	rm -rf build
