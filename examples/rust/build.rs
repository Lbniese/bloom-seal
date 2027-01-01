// Links the example against an installed bloom-seal (C ABI 1.0).
//
// Environment:
//   BLOOM_SEAL_LIB_DIR  directory containing libbloom-seal.dylib/.so/.a (required)
//   BLOOM_SEAL_STATIC   "1" links the static libbloom-seal.a (default: shared)
//   OPENSSL_LIB_DIR     directory containing libcrypto for static linking
//                       (e.g. $(brew --prefix openssl@4)/lib or /opt/openssl/lib)
//
// The shared library is preferred by default; a build-tree copy at
// out/release or build/ can also be used by pointing BLOOM_SEAL_LIB_DIR there.
use std::env;

fn main() {
    println!("cargo:rerun-if-env-changed=BLOOM_SEAL_LIB_DIR");
    println!("cargo:rerun-if-env-changed=BLOOM_SEAL_STATIC");
    println!("cargo:rerun-if-env-changed=OPENSSL_LIB_DIR");

    let lib_dir = env::var("BLOOM_SEAL_LIB_DIR").expect(
        "set BLOOM_SEAL_LIB_DIR to the directory containing the installed libbloom-seal \
         (for example $PREFIX/lib)",
    );
    println!("cargo:rustc-link-search=native={lib_dir}");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let static_link = env::var("BLOOM_SEAL_STATIC").map(|v| v == "1").unwrap_or(false);

    if static_link {
        println!("cargo:rustc-link-lib=static=bloom-seal");
        if let Ok(openssl_dir) = env::var("OPENSSL_LIB_DIR") {
            println!("cargo:rustc-link-search=native={openssl_dir}");
        }
        // OpenSSL libcrypto is linked by the static bloom-seal archive.
        println!("cargo:rustc-link-lib=dylib=crypto");
        if target_os == "macos" {
            println!("cargo:rustc-link-lib=dylib=c++");
            println!("cargo:rustc-link-lib=framework=Security");
            println!("cargo:rustc-link-lib=framework=CoreFoundation");
        } else {
            println!("cargo:rustc-link-lib=dylib=stdc++");
            println!("cargo:rustc-link-lib=dylib=pthread");
        }
    } else {
        println!("cargo:rustc-link-lib=dylib=bloom-seal");
        // Let the example binary find the installed shared library without
        // requiring DYLD_LIBRARY_PATH / LD_LIBRARY_PATH.
        if target_os == "macos" || target_os == "linux" {
            println!("cargo:rustc-link-arg=-Wl,-rpath,{lib_dir}");
        }
    }
}
