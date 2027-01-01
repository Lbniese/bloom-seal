//! Runnable demo/self-test for the safe Rust binding example.
//!
//! Build and run against an installed bloom-seal (shared library):
//!   BLOOM_SEAL_LIB_DIR="$PREFIX/lib" cargo run --release --offline
//! Static linking:
//!   BLOOM_SEAL_LIB_DIR="$PREFIX/lib" BLOOM_SEAL_STATIC=1 \
//!   OPENSSL_LIB_DIR="$(brew --prefix openssl@4)/lib" cargo run --release --offline

use bloom_seal_example::ffi::*;
use bloom_seal_example::*;

const ERR_INVALID_ARGUMENT: i32 = BLOOM_SEAL_ERR_INVALID_ARGUMENT;
const ERR_AUTHENTICATION: i32 = BLOOM_SEAL_ERR_AUTHENTICATION;
const ERR_POLICY: i32 = BLOOM_SEAL_ERR_POLICY;
const ERR_SIGNATURE: i32 = BLOOM_SEAL_ERR_SIGNATURE;
const ERR_ARCHIVE: i32 = BLOOM_SEAL_ERR_ARCHIVE;
const ERR_RANGE: i32 = BLOOM_SEAL_ERR_RANGE;
const ERR_IO: i32 = BLOOM_SEAL_ERR_IO;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

macro_rules! ensure {
    ($checks:expr, $cond:expr, $msg:expr) => {
        if !($cond) {
            return Err(format!("check failed: {}", $msg).into());
        }
        $checks += 1;
    };
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| ((i.wrapping_mul(131).wrapping_add(seed as usize)) & 0xff) as u8).collect()
}

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    std::env::temp_dir().join(format!("bloom-seal-rust-{}-{}", std::process::id(), nanos))
}

fn expect_status<T>(result: Result<T, BloomError>, status: i32, what: &str) -> Result<(), String> {
    match result {
        Err(e) if e.status == status => Ok(()),
        Err(e) => Err(format!("{what}: expected status {status}, got {e}")),
        Ok(_) => Err(format!("{what}: expected status {status}, got Ok")),
    }
}

fn run(checks: &mut usize) -> Result<(), Box<dyn std::error::Error>> {
    // Version / ABI / status text
    ensure!(*checks, product_version() == "0.1", "product version 0.1");
    ensure!(*checks, runtime_abi_version() == expected_abi_version(), "ABI version matches header");
    ensure!(*checks, expected_abi_version() == (1 << 16), "ABI 1.0 encoding");
    ensure!(*checks, runtime_abi_version_string() == "1.0", "ABI version string");
    ensure!(*checks, strerror(BLOOM_SEAL_OK) == "success", "strerror OK");
    ensure!(*checks, product_version() != runtime_abi_version_string(), "product and ABI versions separate");

    let compat = Context::new(Profile::Compatibility)?;
    let hybrid = Context::new(Profile::HybridOnly)?;

    // --- wire-format round trips ---------------------------------------------
    let (r1, s1) = age_generate_identity(BLOOM_SEAL_RECIPIENT_HYBRID_PQ)?;
    let (r2, s2) = age_generate_identity(BLOOM_SEAL_RECIPIENT_HYBRID_PQ)?;
    let (_r3, s3) = age_generate_identity(BLOOM_SEAL_RECIPIENT_HYBRID_PQ)?;
    ensure!(*checks, !format!("{:?}", s1).contains(s1.expose_secret()), "Debug of secret is redacted");
    ensure!(*checks, format!("{:?}", s1).contains("redacted"), "Debug says redacted");
    ensure!(*checks, age_derive_recipient(s1.expose_secret())?.as_str() == r1.as_str(), "derive recipient");
    *checks += 1;

    let plain = pattern(70_000, 5);
    let ct = age_encrypt(&[r1.as_str(), r2.as_str()], &plain, Some(&compat))?;
    {
        let pt = age_decrypt(ct.as_bytes(), &[s2.expose_secret()], None, Some(&compat))?;
        ensure!(*checks, pt.as_bytes() == plain.as_slice(), "wire multi-recipient round trip");
    }
    expect_status(
        age_decrypt(ct.as_bytes(), &[s3.expose_secret()], None, Some(&compat)),
        ERR_AUTHENTICATION,
        "wrong identity",
    )?;
    *checks += 1;
    let mut tampered = ct.as_bytes().to_vec();
    *tampered.last_mut().unwrap() ^= 0x01;
    expect_status(
        age_decrypt(&tampered, &[s1.expose_secret()], None, Some(&compat)),
        ERR_AUTHENTICATION,
        "tampered ciphertext",
    )?;
    *checks += 1;

    // Policies: classical recipients need opt-in and hybrid_only refuses them.
    let (legacy_pub, legacy_sec) = age_generate_identity(BLOOM_SEAL_RECIPIENT_LEGACY_X25519)?;
    expect_status(age_encrypt(&[legacy_pub.as_str()], b"legacy", Some(&compat)), ERR_POLICY, "legacy opt-in")?;
    *checks += 1;
    let mut opts = bloom_seal_context_options::new(BLOOM_SEAL_PROFILE_COMPATIBILITY);
    opts.allow_legacy_encryption = 1;
    let opt_in = Context::from_options(&opts)?;
    let legacy_ct = age_encrypt(&[legacy_pub.as_str()], b"legacy", Some(&opt_in))?;
    let legacy_pt =
        age_decrypt(legacy_ct.as_bytes(), &[legacy_sec.expose_secret()], None, Some(&opt_in))?;
    ensure!(*checks, legacy_pt.as_bytes() == b"legacy", "legacy round trip with opt-in");
    expect_status(
        age_decrypt(legacy_ct.as_bytes(), &[legacy_sec.expose_secret()], None, Some(&hybrid)),
        ERR_POLICY,
        "hybrid_only refuses legacy ciphertext",
    )?;
    *checks += 1;
    expect_status(
        age_encrypt(&[legacy_pub.as_str()], b"x", Some(&hybrid)),
        ERR_POLICY,
        "hybrid_only refuses legacy encryption",
    )?;
    *checks += 1;

    // Passphrase round trip and failure mapping.
    let pass_ct = age_encrypt_passphrase("correct horse battery staple", b"secret message", Some(&compat))?;
    let pass_pt = age_decrypt(pass_ct.as_bytes(), &[], Some("correct horse battery staple"), Some(&compat))?;
    ensure!(*checks, pass_pt.as_bytes() == b"secret message", "passphrase round trip");
    let err = age_decrypt(pass_ct.as_bytes(), &[], Some("wrong passphrase"), Some(&compat)).unwrap_err();
    ensure!(*checks, err.status == ERR_AUTHENTICATION, "wrong passphrase status");
    ensure!(*checks, !err.detail.contains("correct horse") && !err.detail.contains("wrong passphrase"),
        "error detail excludes passphrases");

    // --- native format (both suites) ---------------------------------------
    for (suite, seed) in [(BLOOM_SEAL_NATIVE_SUITE_XWING, 7u8), (BLOOM_SEAL_NATIVE_SUITE_MLKEM768_P256, 9u8)] {
        let (npub, nsec) = native_generate_identity(suite)?;
        let (_wrong_pub, wrong_sec) = native_generate_identity(suite)?;
        let nplain = pattern(70_000, seed);
        let nct = native_encrypt(&[npub.as_str()], &nplain, Some(&compat))?;
        let npt = native_decrypt(nct.as_bytes(), &[nsec.expose_secret()], Some(&compat))?;
        ensure!(*checks, npt.as_bytes() == nplain.as_slice(), "native round trip");
        expect_status(
            native_decrypt(nct.as_bytes(), &[wrong_sec.expose_secret()], Some(&compat)),
            ERR_AUTHENTICATION,
            "native wrong identity",
        )?;
        *checks += 1;
        let mut ntampered = nct.as_bytes().to_vec();
        *ntampered.last_mut().unwrap() ^= 0x01;
        expect_status(
            native_decrypt(&ntampered, &[nsec.expose_secret()], Some(&compat)),
            ERR_AUTHENTICATION,
            "native tampered ciphertext",
        )?;
        *checks += 1;
    }

    // --- random-access reader ----------------------------------------------
    let dir = temp_dir();
    fs::create_dir_all(&dir)?;
    let wire_path = dir.join("data.bloom");
    fs::write(&wire_path, ct.as_bytes())?;
    {
        let mut reader = Reader::open(&wire_path, &[s1.expose_secret()], None, Some(&compat), BLOOM_SEAL_FORMAT_AUTO)?;
        ensure!(*checks, reader.size()? == plain.len() as u64, "reader size");
        ensure!(*checks, reader.chunk_count()? == 2, "reader chunk count");
        let status = reader.status()?;
        ensure!(*checks, status.final_chunk_authenticated == 1 && status.whole_file_verified == 0,
            "reader partial status at open");
        let head = reader.read(0, 10)?;
        ensure!(*checks, head.as_bytes() == &plain[..10], "reader read start");
        let crossing = reader.read(65_530, 20)?;
        ensure!(*checks, crossing.as_bytes() == &plain[65_530..65_550], "reader read across chunks");
        let tail = reader.read(plain.len() as u64 - 5, 5)?;
        ensure!(*checks, tail.as_bytes() == &plain[plain.len() - 5..], "reader read end");
        expect_status(reader.read(plain.len() as u64, 1), ERR_RANGE, "reader range check")?;
        *checks += 1;
        reader.verify_all()?;
        ensure!(*checks, reader.status()?.whole_file_verified == 1, "reader verified after verify_all");
    }
    expect_status(
        Reader::open(&wire_path, &[s3.expose_secret()], None, Some(&compat), BLOOM_SEAL_FORMAT_AUTO),
        ERR_AUTHENTICATION,
        "reader wrong identity",
    )?;
    *checks += 1;

    // --- detached signatures -----------------------------------------------
    let (pubk, seck) = sign_generate_key(BLOOM_SEAL_SIG_ED25519)?;
    let (pubk2, _seck2) = sign_generate_key(BLOOM_SEAL_SIG_ED25519)?;
    let payload = b"rust detached signature payload";
    let sig = sign_detached(seck.expose_secret(), payload)?;
    ensure!(*checks, sig.len() == 148, "Ed25519 envelope size");
    let parsed = sign_parse_detached(sig.as_bytes())?;
    ensure!(*checks, parsed.algorithm == BLOOM_SEAL_SIG_ED25519 as u16 && parsed.payload_size == payload.len() as u64,
        "parsed signature info");
    ensure!(*checks, parsed.signature_bytes == 64 && parsed.key_id.len() == 32 && parsed.payload_sha256.len() == 64,
        "parsed signature sizes");
    let verified = sign_verify_detached(payload, sig.as_bytes(), &[pubk.as_str()])?;
    ensure!(*checks, verified.verified && verified.trusted_public_key == pubk.as_str(), "signature verified");
    expect_status(
        sign_verify_detached(payload, sig.as_bytes(), &[pubk2.as_str()]),
        ERR_SIGNATURE,
        "untrusted signer",
    )?;
    *checks += 1;
    expect_status(
        sign_verify_detached(b"other payload", sig.as_bytes(), &[pubk.as_str()]),
        ERR_SIGNATURE,
        "payload mismatch",
    )?;
    *checks += 1;
    expect_status(
        sign_verify_detached(payload, b"garbage", &[pubk.as_str()]),
        ERR_SIGNATURE,
        "malformed signature",
    )?;
    *checks += 1;
    expect_status(sign_verify_detached(payload, sig.as_bytes(), &[]), ERR_INVALID_ARGUMENT, "empty trust list")?;
    *checks += 1;

    // --- archive container composed with wire encryption ---------------------
    let src = dir.join("archive-src");
    fs::create_dir_all(src.join("nested"))?;
    fs::write(src.join("a.txt"), b"alpha\n")?;
    let b_data = pattern(600, 21);
    fs::write(src.join("nested").join("b.bin"), &b_data)?;
    let plain_archive = archive_create_plain(&src)?;
    let listing = archive_list_plain(plain_archive.as_bytes())?;
    let paths: Vec<&str> = listing.entries.iter().map(|e| e.path.as_str()).collect();
    ensure!(*checks, paths == vec!["a.txt", "nested", "nested/b.bin"], "archive canonical entry order");
    ensure!(*checks, listing.entries[0].entry_type == BLOOM_SEAL_ARCHIVE_ENTRY_FILE, "archive entry type");
    let entry = archive_read_plain(plain_archive.as_bytes(), "nested/b.bin", 100, 40)?;
    ensure!(*checks, entry.as_bytes() == &b_data[100..140], "archive entry range read");
    expect_status(
        archive_read_plain(plain_archive.as_bytes(), "a.txt", 100, 1),
        ERR_RANGE,
        "archive read out of range",
    )?;
    *checks += 1;
    let outer = age_encrypt(&[r1.as_str()], plain_archive.as_bytes(), Some(&compat))?;
    let decrypted_archive = age_decrypt(outer.as_bytes(), &[s1.expose_secret()], None, Some(&compat))?;
    let dest = dir.join("archive-dest");
    fs::create_dir_all(&dest)?;
    let extraction = archive_extract_plain(decrypted_archive.as_bytes(), &dest, &[])?;
    ensure!(*checks, extraction.extracted == paths && extraction.whole_archive_verified,
        "archive extraction result");
    ensure!(*checks, fs::read(dest.join("nested").join("b.bin"))? == b_data, "extracted file content");
    match archive_extract_plain(decrypted_archive.as_bytes(), &dest, &[]) {
        Err(e) if e.status == ERR_ARCHIVE || e.status == ERR_IO => *checks += 1,
        Err(e) => return Err(format!("no-clobber re-extraction: unexpected {e}").into()),
        Ok(_) => return Err("no-clobber re-extraction unexpectedly succeeded".into()),
    }

    fs::remove_dir_all(&dir).ok();
    Ok(())
}

fn main() {
    let mut checks = 0usize;
    match run(&mut checks) {
        Ok(()) => println!(
            "rust_example: ok ({} checks, product {}, C ABI {})",
            checks,
            product_version(),
            runtime_abi_version_string()
        ),
        Err(e) => {
            eprintln!("rust_example: FAILED: {e}");
            std::process::exit(1);
        }
    }
}

#[allow(dead_code)]
fn _unused(_: &Path) {}
