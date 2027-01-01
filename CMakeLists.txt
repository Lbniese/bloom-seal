cmake_minimum_required(VERSION 3.25)
# Product version 0.1 is independent from the C ABI version (1.0) and the
# shared-library ABI version (SOVERSION 1, set below).
project(bloom-seal VERSION 0.1 LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# The deterministic RNG seam is test-only. Production builds must never accept
# BLOOM_SEAL_TESTING from cache variables, global flags, toolchains or directory
# compile definitions; only the dedicated test targets below define it together
# with the private BLOOM_SEAL_TEST_LIBRARY guard macro.
if(DEFINED BLOOM_SEAL_TESTING)
  message(FATAL_ERROR "BLOOM_SEAL_TESTING is reserved for internal test targets and cannot be enabled in production builds")
endif()
foreach(_bloom_flag_var CMAKE_CXX_FLAGS CMAKE_CXX_FLAGS_DEBUG CMAKE_CXX_FLAGS_RELEASE
                        CMAKE_CXX_FLAGS_RELWITHDEBINFO CMAKE_CXX_FLAGS_MINSIZEREL)
  if(${_bloom_flag_var} MATCHES "(^|[ ;])-?D?BLOOM_SEAL_TESTING(=|$|[ ;])")
    message(FATAL_ERROR "BLOOM_SEAL_TESTING is reserved for internal test targets and cannot be enabled in ${_bloom_flag_var}")
  endif()
endforeach()
get_directory_property(_bloom_dir_defs COMPILE_DEFINITIONS)
if(_bloom_dir_defs MATCHES "BLOOM_SEAL_TESTING")
  message(FATAL_ERROR "BLOOM_SEAL_TESTING is reserved for internal test targets and cannot be set as a directory compile definition")
endif()

# Standard CMake discovery: honors OPENSSL_ROOT_DIR (cache or environment) and
# CMAKE_PREFIX_PATH. Homebrew's openssl@4 is keg-only, so on macOS set:
#   OPENSSL_ROOT_DIR="$(brew --prefix openssl@4)" cmake --preset release
find_package(OpenSSL 3.5 COMPONENTS Crypto QUIET)
if(NOT OpenSSL_FOUND)
  message(FATAL_ERROR "OpenSSL 3.5+ (libcrypto) not found. Set OPENSSL_ROOT_DIR or CMAKE_PREFIX_PATH to an OpenSSL 3.5+ installation.")
endif()
# std::thread (opt-in parallel payload scheduler in src/parallel.hpp).
find_package(Threads REQUIRED)

option(BLOOM_SEAL_SANITIZERS "Enable ASan and UBSan" OFF)
option(BLOOM_SEAL_BUILD_CLI "Build the command-line application (POSIX; Windows best-effort)" ON)
option(BLOOM_SEAL_BUILD_EXAMPLES "Build the C and C++ sample programs" ON)
if(WIN32)
  option(BLOOM_SEAL_BUILD_SHARED "Also build/install the shared library (C ABI exported)" OFF)
else()
  option(BLOOM_SEAL_BUILD_SHARED "Also build/install the shared library (C ABI and C++ API exported on POSIX)" ON)
endif()

function(bloom_seal_options target)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    if(BLOOM_SEAL_SANITIZERS)
      target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
      target_link_options(${target} PRIVATE -fsanitize=address,undefined)
    endif()
  endif()
endfunction()

set(BLOOM_SEAL_SOURCES src/crypto/provider.cpp src/encoding.cpp src/recipient.cpp src/ssh.cpp src/tag.cpp src/plugin.cpp src/secure_input.cpp src/policy.cpp src/keyring.cpp src/keychain.cpp src/age.cpp src/secure_memory.cpp
  src/native/policy.cpp src/native/format.cpp src/native/recipient.cpp src/native/payload.cpp src/native/encoding.cpp src/native/api.cpp
  src/sig/encoding.cpp src/sig/sign.cpp src/archive/manifest.cpp src/archive/archive.cpp
  src/capi/common.cpp src/capi/age.cpp src/capi/native.cpp src/capi/reader.cpp src/capi/sign.cpp src/capi/archive.cpp)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

if(APPLE)
  # Keychain Services backend for the local keyring (src/keychain.cpp). Also
  # reachable from static-library link interfaces via $<LINK_ONLY:...>.
  find_library(BLOOM_SEAL_SECURITY_FRAMEWORK Security REQUIRED)
  find_library(BLOOM_SEAL_COREFOUNDATION_FRAMEWORK CoreFoundation REQUIRED)
endif()

# Static library: canonical build-tree target bloom::seal, exported as
# bloom_seal::bloom_seal. Public headers include the stable C ABI
# (include/bloom/seal/bloom_seal.h), whose functions take only C types.
add_library(bloom_seal ${BLOOM_SEAL_SOURCES})
add_library(bloom::seal ALIAS bloom_seal)
set_target_properties(bloom_seal PROPERTIES OUTPUT_NAME bloom-seal EXPORT_NAME bloom_seal)
target_include_directories(bloom_seal PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_link_libraries(bloom_seal PUBLIC OpenSSL::Crypto)
target_link_libraries(bloom_seal PRIVATE Threads::Threads)
if(WIN32)
  # System libraries needed by the Windows code paths (private DACL helpers,
  # Credential Manager, static OpenSSL builds on MinGW).
  target_link_libraries(bloom_seal PRIVATE advapi32 ws2_32 crypt32 bcrypt userenv)
endif()
if(APPLE)
  # Linker-flag form avoids baking a machine-specific SDK framework path into
  # the exported static-library link interface.
  target_link_libraries(bloom_seal PRIVATE "-framework Security" "-framework CoreFoundation")
endif()
target_compile_features(bloom_seal PUBLIC cxx_std_23)
target_compile_definitions(bloom_seal PRIVATE BLOOM_SEAL_BUILDING_LIBRARY PUBLIC BLOOM_SEAL_STATIC)
bloom_seal_options(bloom_seal)

if(BLOOM_SEAL_BUILD_SHARED)
  # Shared library (C ABI guaranteed; on POSIX all default-visibility C++
  # symbols are also exported, on Windows only the BLOOM_SEAL_API C functions).
  # Its VERSION/SOVERSION track the separate library ABI (1.x), not product 0.1.
  add_library(bloom_seal_shared SHARED ${BLOOM_SEAL_SOURCES})
  add_library(bloom::seal_shared ALIAS bloom_seal_shared)
  set_target_properties(bloom_seal_shared PROPERTIES
    OUTPUT_NAME bloom-seal
    EXPORT_NAME bloom_seal_shared
    VERSION 1.0.0
    SOVERSION 1)
  target_include_directories(bloom_seal_shared PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
  target_link_libraries(bloom_seal_shared PRIVATE OpenSSL::Crypto Threads::Threads)
  if(WIN32)
    target_link_libraries(bloom_seal_shared PRIVATE advapi32 ws2_32 crypt32 bcrypt userenv)
  endif()
  if(APPLE)
    target_link_libraries(bloom_seal_shared PRIVATE "-framework Security" "-framework CoreFoundation")
  endif()
  target_compile_features(bloom_seal_shared PUBLIC cxx_std_23)
  target_compile_definitions(bloom_seal_shared PRIVATE BLOOM_SEAL_BUILDING_LIBRARY BLOOM_SEAL_SHARED)
  bloom_seal_options(bloom_seal_shared)
endif()

# ---------------------------------------------------------------------------
# Install / export / package metadata
# ---------------------------------------------------------------------------
set(BLOOM_SEAL_CMAKE_INSTALL_DIR ${CMAKE_INSTALL_LIBDIR}/cmake/bloom-seal)

install(TARGETS bloom_seal EXPORT bloom-sealTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
if(BLOOM_SEAL_BUILD_SHARED)
  install(TARGETS bloom_seal_shared EXPORT bloom-sealTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
endif()
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES README.md LICENSE NOTICE THIRD_PARTY_NOTICES DESTINATION ${CMAKE_INSTALL_DOCDIR})
install(EXPORT bloom-sealTargets
  NAMESPACE bloom_seal::
  FILE bloom-sealTargets.cmake
  DESTINATION ${BLOOM_SEAL_CMAKE_INSTALL_DIR})

configure_package_config_file(
  ${CMAKE_CURRENT_SOURCE_DIR}/cmake/bloom-sealConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/bloom-sealConfig.cmake
  INSTALL_DESTINATION ${BLOOM_SEAL_CMAKE_INSTALL_DIR})
write_basic_package_version_file(
  ${CMAKE_CURRENT_BINARY_DIR}/bloom-sealConfigVersion.cmake
  VERSION ${PROJECT_VERSION}
  COMPATIBILITY SameMinorVersion)
install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/bloom-sealConfig.cmake
  ${CMAKE_CURRENT_BINARY_DIR}/bloom-sealConfigVersion.cmake
  DESTINATION ${BLOOM_SEAL_CMAKE_INSTALL_DIR})

# pkg-config: shared linking uses Libs; static linking uses --static and pulls
# OpenSSL (Requires.private: libcrypto >= 3.5) plus platform system libraries
# and the C++ runtime needed by a C compiler driver.
if(APPLE)
  set(_bloom_pc_system_libs "-framework Security -framework CoreFoundation -lc++")
elseif(WIN32)
  set(_bloom_pc_system_libs "-lstdc++ -ladvapi32 -lws2_32 -lcrypt32 -lbcrypt -luserenv")
else()
  set(_bloom_pc_system_libs "-lstdc++ -pthread")
endif()
if(BLOOM_SEAL_BUILD_SHARED)
  # Shared library present: plain --libs links it; --static adds OpenSSL via
  # Requires.private and the platform/C++ runtime libraries via Libs.private.
  set(BLOOM_SEAL_PC_REQUIRES "")
  set(BLOOM_SEAL_PC_REQUIRES_PRIVATE "libcrypto >= 3.5")
  set(BLOOM_SEAL_PC_LIBS "-L\${libdir} -lbloom-seal")
  set(BLOOM_SEAL_PC_LIBS_PRIVATE "${_bloom_pc_system_libs}")
else()
  # Static-only install: --libs must already carry the full link line.
  set(BLOOM_SEAL_PC_REQUIRES "libcrypto >= 3.5")
  set(BLOOM_SEAL_PC_REQUIRES_PRIVATE "")
  set(BLOOM_SEAL_PC_LIBS "-L\${libdir} -lbloom-seal ${_bloom_pc_system_libs}")
  set(BLOOM_SEAL_PC_LIBS_PRIVATE "")
endif()
if(WIN32 AND NOT BLOOM_SEAL_BUILD_SHARED)
  set(BLOOM_SEAL_PC_CFLAGS "-DBLOOM_SEAL_STATIC")
else()
  set(BLOOM_SEAL_PC_CFLAGS "")
endif()
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/cmake/bloom-seal.pc.in ${CMAKE_CURRENT_BINARY_DIR}/bloom-seal.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/bloom-seal.pc DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

include(CTest)
if(BUILD_TESTING)
  find_package(Python3 REQUIRED COMPONENTS Interpreter)

  # Tests that need deterministic randomness link a separate library build with
  # the internal test-only RNG seam compiled in. Production targets never see it.
  add_library(bloom_seal_test STATIC ${BLOOM_SEAL_SOURCES} tests/test_rng.cpp)
  target_include_directories(bloom_seal_test PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_link_libraries(bloom_seal_test PUBLIC OpenSSL::Crypto)
  if(APPLE)
    target_link_libraries(bloom_seal_test PRIVATE ${BLOOM_SEAL_SECURITY_FRAMEWORK} ${BLOOM_SEAL_COREFOUNDATION_FRAMEWORK})
  endif()
  target_compile_features(bloom_seal_test PUBLIC cxx_std_23)
  target_compile_definitions(bloom_seal_test PRIVATE BLOOM_SEAL_TESTING BLOOM_SEAL_TEST_LIBRARY)
  bloom_seal_options(bloom_seal_test)

  add_executable(bloom-seal-kat tests/kat.cpp)
  target_include_directories(bloom-seal-kat PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_definitions(bloom-seal-kat PRIVATE BLOOM_SEAL_TESTING BLOOM_SEAL_TEST_LIBRARY KAT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/kat")
  target_link_libraries(bloom-seal-kat PRIVATE bloom_seal_test)
  bloom_seal_options(bloom-seal-kat)
  add_test(NAME kat COMMAND bloom-seal-kat ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/kat)

  add_executable(bloom-seal-unit tests/unit.cpp)
  target_include_directories(bloom-seal-unit PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_definitions(bloom-seal-unit PRIVATE BLOOM_SEAL_TESTING BLOOM_SEAL_TEST_LIBRARY BLOOM_SEAL_TEST_ROOT="${CMAKE_CURRENT_SOURCE_DIR}")
  target_link_libraries(bloom-seal-unit PRIVATE bloom_seal_test)
  bloom_seal_options(bloom-seal-unit)
  add_test(NAME unit COMMAND bloom-seal-unit)

  add_executable(bloom-seal-native-test tests/native_test.cpp)
  target_include_directories(bloom-seal-native-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_definitions(bloom-seal-native-test PRIVATE BLOOM_SEAL_TESTING BLOOM_SEAL_TEST_LIBRARY
    NATIVE_VECTOR_FILE="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/native/seal_v1_vectors.json"
    NATIVE_KAT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/kat")
  target_link_libraries(bloom-seal-native-test PRIVATE bloom_seal_test)
  bloom_seal_options(bloom-seal-native-test)
  add_test(NAME native_conformance COMMAND bloom-seal-native-test ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/native/seal_v1_vectors.json)

  add_executable(bloom-seal-parallel-test tests/parallel_test.cpp)
  target_include_directories(bloom-seal-parallel-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_definitions(bloom-seal-parallel-test PRIVATE BLOOM_SEAL_TESTING BLOOM_SEAL_TEST_LIBRARY)
  target_link_libraries(bloom-seal-parallel-test PRIVATE bloom_seal_test)
  bloom_seal_options(bloom-seal-parallel-test)
  add_test(NAME parallel_scheduler COMMAND bloom-seal-parallel-test)

  add_executable(bloom-seal-sig-archive-test tests/sig_archive_test.cpp)
  target_include_directories(bloom-seal-sig-archive-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_definitions(bloom-seal-sig-archive-test PRIVATE
    SIG_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/sig")
  target_link_libraries(bloom-seal-sig-archive-test PRIVATE bloom::seal)
  bloom_seal_options(bloom-seal-sig-archive-test)
  add_test(NAME sig_archive COMMAND bloom-seal-sig-archive-test)

  add_executable(bloom-seal-test-driver tests/test_driver.cpp)
  target_link_libraries(bloom-seal-test-driver PRIVATE bloom_seal)
  bloom_seal_options(bloom-seal-test-driver)
  add_test(NAME cctv_corpus COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cctv.py $<TARGET_FILE:bloom-seal-test-driver> ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/cctv/age)

  # Stable C ABI tests, linked once against the static library and (when
  # built) once against the shared library, plus the sample programs.
  add_executable(bloom-seal-cabi-test tests/cabi_test.cpp)
  target_link_libraries(bloom-seal-cabi-test PRIVATE bloom::seal Threads::Threads)
  bloom_seal_options(bloom-seal-cabi-test)
  add_test(NAME cabi COMMAND bloom-seal-cabi-test)
  if(BLOOM_SEAL_BUILD_SHARED)
    add_executable(bloom-seal-cabi-shared-test tests/cabi_test.cpp)
    target_link_libraries(bloom-seal-cabi-shared-test PRIVATE bloom::seal_shared Threads::Threads)
    bloom_seal_options(bloom-seal-cabi-shared-test)
    add_test(NAME cabi_shared COMMAND bloom-seal-cabi-shared-test)
  endif()

  if(BLOOM_SEAL_BUILD_SHARED AND UNIX AND NOT BLOOM_SEAL_SANITIZERS)
    # ctypes loads the shared library into the Python interpreter process; an
    # ASan-instrumented library would need the ASan runtime preloaded, so the
    # Python binding test is registered for non-sanitizer builds only. The
    # sanitizer gate still covers the C ABI through the cabi/cabi_shared tests.
    add_test(NAME python_binding COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/examples/python/test_bloom_seal.py $<TARGET_FILE:bloom_seal_shared>)
  endif()
endif()

if(BLOOM_SEAL_BUILD_EXAMPLES)
  add_executable(bloom-seal-c-sample examples/c_sample.c)
  target_link_libraries(bloom-seal-c-sample PRIVATE bloom::seal)
  bloom_seal_options(bloom-seal-c-sample)
  add_executable(bloom-seal-cpp-sample examples/cpp_sample.cpp)
  target_link_libraries(bloom-seal-cpp-sample PRIVATE bloom::seal)
  bloom_seal_options(bloom-seal-cpp-sample)
  if(BUILD_TESTING)
    add_test(NAME c_sample COMMAND bloom-seal-c-sample)
    add_test(NAME cpp_sample COMMAND bloom-seal-cpp-sample)
  endif()
endif()

if(BLOOM_SEAL_BUILD_CLI)
  add_executable(bloom-seal cli/main.cpp)
  target_include_directories(bloom-seal PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_link_libraries(bloom-seal PRIVATE bloom::seal)
  bloom_seal_options(bloom-seal)
  install(TARGETS bloom-seal RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  if(BUILD_TESTING AND UNIX)
    # The CLI test suites drive /dev/tty, pty prompts and POSIX permissions.
    add_test(NAME cli_conformance COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cli.py $<TARGET_FILE:bloom-seal>)
    add_test(NAME rebrand COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_rebrand.py $<TARGET_FILE:bloom-seal>)
    add_test(NAME cli_io_safety COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cli_safety.py $<TARGET_FILE:bloom-seal>)
    add_test(NAME keyring_policy COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_keyring.py $<TARGET_FILE:bloom-seal>)
    add_test(NAME hardening COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_hardening.py $<TARGET_FILE:bloom-seal>)
    add_test(NAME plugin_protocol_fuzz COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_plugin_protocol_fuzz.py $<TARGET_FILE:bloom-seal>)
    add_test(NAME migration_rekey COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_migration.py $<TARGET_FILE:bloom-seal>)
    add_test(NAME random_access COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_random_access.py $<TARGET_FILE:bloom-seal>)
    add_test(NAME native_cli COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_native_cli.py $<TARGET_FILE:bloom-seal>)
    add_test(NAME sign_cli COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_sign_cli.py $<TARGET_FILE:bloom-seal>)
    add_test(NAME archive_cli COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_archive_cli.py $<TARGET_FILE:bloom-seal>)
    add_test(NAME parallel_cli COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_parallel_cli.py $<TARGET_FILE:bloom-seal>)
    add_test(NAME security_fixes COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_security_fixes.py $<TARGET_FILE:bloom-seal>)
    add_test(NAME adversarial COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_adversarial.py $<TARGET_FILE:bloom-seal>)
    add_test(NAME interop_age COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_interop.py $<TARGET_FILE:bloom-seal>)
    set_tests_properties(interop_age PROPERTIES SKIP_RETURN_CODE 77)
  endif()
endif()

option(BLOOM_SEAL_BENCHMARKS "Build the local benchmark executable (not run by ctest)" OFF)
if(BLOOM_SEAL_BENCHMARKS)
  add_executable(bloom-seal-bench tests/bench.cpp)
  target_include_directories(bloom-seal-bench PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_link_libraries(bloom-seal-bench PRIVATE bloom::seal Threads::Threads)
  string(TOUPPER "${CMAKE_BUILD_TYPE}" _bloom_bench_bt_upper)
  set(_bloom_bench_build_info "CMake,compiler=${CMAKE_CXX_COMPILER},build_type=${CMAKE_BUILD_TYPE},flags=${CMAKE_CXX_FLAGS}_${CMAKE_CXX_FLAGS_${_bloom_bench_bt_upper}}")
  string(REPLACE " " "_" _bloom_bench_build_info "${_bloom_bench_build_info}")
  string(REPLACE ";" "," _bloom_bench_build_info "${_bloom_bench_build_info}")
  string(REPLACE "\"" "'" _bloom_bench_build_info "${_bloom_bench_build_info}")
  target_compile_definitions(bloom-seal-bench PRIVATE "BLOOM_SEAL_BENCH_BUILD_INFO=${_bloom_bench_build_info}")
  bloom_seal_options(bloom-seal-bench)
endif()

option(BLOOM_SEAL_FUZZ "Build Clang libFuzzer parser/protocol targets" OFF)
option(BLOOM_SEAL_FUZZ_COMPILE_ONLY "With BLOOM_SEAL_FUZZ: compile-check targets with -fsanitize=fuzzer-no-link without linking a libFuzzer runtime (use on hosts where libclang_rt.fuzzer is absent)" OFF)
if(BLOOM_SEAL_FUZZ)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "Clang is required for libFuzzer")
  endif()
  # Parser targets: age header/inspect, ASCII armor, recipient/identity codecs,
  # Base64/Bech32/Bech32m/TLV encoding decoders, detached signature envelopes,
  # archive manifests/paths, and the bounded archive writer/extraction
  # filesystem harness (no-op on Windows). The stream and native targets below
  # link the test-only deterministic RNG seam.
  set(BLOOM_SEAL_FUZZ_SIMPLE_TARGETS fuzz_header fuzz_armor fuzz_recipient fuzz_encoding fuzz_sig fuzz_archive fuzz_archive_fs)
  set(BLOOM_SEAL_FUZZ_TEST_TARGETS fuzz_stream fuzz_native_header fuzz_native_unwrap fuzz_native_stream)
  if(BLOOM_SEAL_FUZZ_COMPILE_ONLY)
    # No libFuzzer runtime on the host: compile every target file with
    # -fsanitize=fuzzer-no-link,address,undefined as an OBJECT library so the
    # sources and flags stay compile-checked. Linking requires a real runtime.
    foreach(fuzz_target IN LISTS BLOOM_SEAL_FUZZ_SIMPLE_TARGETS)
      add_library(${fuzz_target} OBJECT tests/${fuzz_target}.cpp)
      target_include_directories(${fuzz_target} PRIVATE include src)
      target_link_libraries(${fuzz_target} PRIVATE OpenSSL::Crypto)
      target_compile_options(${fuzz_target} PRIVATE -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer)
    endforeach()
    foreach(fuzz_target IN LISTS BLOOM_SEAL_FUZZ_TEST_TARGETS)
      add_library(${fuzz_target} OBJECT tests/${fuzz_target}.cpp tests/test_rng.cpp)
      target_include_directories(${fuzz_target} PRIVATE include src)
      target_link_libraries(${fuzz_target} PRIVATE OpenSSL::Crypto)
      target_compile_definitions(${fuzz_target} PRIVATE BLOOM_SEAL_TESTING BLOOM_SEAL_TEST_LIBRARY)
      target_compile_options(${fuzz_target} PRIVATE -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer)
    endforeach()
    message(STATUS "BLOOM_SEAL_FUZZ_COMPILE_ONLY=ON: fuzz targets are compile-checked as OBJECT libraries")
  else()
  foreach(fuzz_target IN LISTS BLOOM_SEAL_FUZZ_SIMPLE_TARGETS)
    add_executable(${fuzz_target} tests/${fuzz_target}.cpp ${BLOOM_SEAL_SOURCES})
    target_include_directories(${fuzz_target} PRIVATE include src)
    target_link_libraries(${fuzz_target} PRIVATE OpenSSL::Crypto Threads::Threads)
    if(WIN32)
      target_link_libraries(${fuzz_target} PRIVATE advapi32 ws2_32 crypt32 bcrypt userenv)
    endif()
    if(APPLE)
      find_library(BLOOM_SEAL_FUZZ_SECURITY Security REQUIRED)
      find_library(BLOOM_SEAL_FUZZ_COREFOUNDATION CoreFoundation REQUIRED)
      target_link_libraries(${fuzz_target} PRIVATE ${BLOOM_SEAL_FUZZ_SECURITY} ${BLOOM_SEAL_FUZZ_COREFOUNDATION})
    endif()
    target_compile_options(${fuzz_target} PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(${fuzz_target} PRIVATE -fsanitize=fuzzer,address,undefined)
  endforeach()
  # Full stream/protocol and native targets with the test-only deterministic
  # RNG seam.
  foreach(fuzz_native_target IN LISTS BLOOM_SEAL_FUZZ_TEST_TARGETS)
    add_executable(${fuzz_native_target} tests/${fuzz_native_target}.cpp ${BLOOM_SEAL_SOURCES} tests/test_rng.cpp)
    target_include_directories(${fuzz_native_target} PRIVATE include src)
    target_compile_definitions(${fuzz_native_target} PRIVATE BLOOM_SEAL_TESTING BLOOM_SEAL_TEST_LIBRARY)
    target_link_libraries(${fuzz_native_target} PRIVATE OpenSSL::Crypto Threads::Threads)
    if(WIN32)
      target_link_libraries(${fuzz_native_target} PRIVATE advapi32 ws2_32 crypt32 bcrypt userenv)
    endif()
    if(APPLE)
      find_library(BLOOM_SEAL_FUZZ_SECURITY3 Security REQUIRED)
      find_library(BLOOM_SEAL_FUZZ_COREFOUNDATION3 CoreFoundation REQUIRED)
      target_link_libraries(${fuzz_native_target} PRIVATE ${BLOOM_SEAL_FUZZ_SECURITY3} ${BLOOM_SEAL_FUZZ_COREFOUNDATION3})
    endif()
    target_compile_options(${fuzz_native_target} PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(${fuzz_native_target} PRIVATE -fsanitize=fuzzer,address,undefined)
  endforeach()
  endif()
endif()
