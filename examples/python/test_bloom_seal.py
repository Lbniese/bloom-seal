#!/usr/bin/env python3
"""Runnable test for the Python ctypes binding example (bloom_seal.py).

Usage: python3 examples/python/test_bloom_seal.py [path/to/libbloom-seal]
Falls back to BLOOM_SEAL_LIBRARY or a library in the current directory.
"""

import os
import shutil
import stat
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bloom_seal as bs  # noqa: E402

checks = 0
skipped = 0


def check(cond, what):
    global checks
    checks += 1
    if not cond:
        raise AssertionError(what)


def expect_error(status, fn, what):
    global checks
    checks += 1
    try:
        fn()
    except bs.BloomSealError as exc:
        if exc.status != status:
            raise AssertionError(f"{what}: expected status {status}, got {exc.status} ({exc.detail})")
        return exc
    raise AssertionError(f"{what}: expected BloomSealError {status}, but the call succeeded")


def skip(what):
    global skipped
    skipped += 1
    print(f"SKIP [python_binding] {what}")


def test_version(lib):
    check(lib.version() == "0.1", "product version is 0.1")
    check(lib.abi_version() == bs.ABI_VERSION, "runtime ABI equals header ABI")
    check(lib.abi_version_string() == "1.0", "ABI version string is 1.0")
    check(lib.strerror(bs.OK) == "success", "strerror OK")
    check(bool(lib.strerror(bs.ERR_POLICY)), "strerror policy")
    lib.clear_error()
    check(lib.last_error_message() == "", "clear_error empties detail")
    exc = expect_error(bs.ERR_INVALID_ARGUMENT, lambda: lib.age_derive_recipient(b"garbage"),
                       "derive recipient on garbage")
    check(exc.status_name == "BLOOM_SEAL_ERR_INVALID_ARGUMENT", "status name in exception")
    check(lib.last_error_message() != "", "thread-local error detail populated")
    lib.clear_error()


def test_age(lib, tmp):
    pub, sec = lib.age_keygen()
    pub2, sec2 = lib.age_keygen()
    wrong_pub, wrong_sec = lib.age_keygen()
    sec_text = sec.take_text()
    check(pub.text() and sec_text, "wire keys generated")
    check(sec_text not in repr(sec), "SecretBuffer repr is redacted")
    check("redacted" in repr(sec), "SecretBuffer repr says redacted")
    check(lib.age_derive_recipient(sec_text) == pub.text(), "derived recipient matches")
    desc = lib.age_describe_recipient(pub.text())
    check(desc == {"recipient": pub.text(), "kind": "hybrid-xwing", "post_quantum": True, "deprecated": False},
          "describe hybrid recipient")
    expect_error(bs.ERR_INVALID_ARGUMENT, lambda: lib.age_describe_recipient(sec_text),
                 "identity is not a recipient")

    plain = bytes((i * 37 + 11) & 0xFF for i in range(150_000))
    ct = lib.age_encrypt([pub.text(), pub2.text()], plain)
    with lib.age_decrypt(ct, [sec_text]) as out:
        check(out.bytes() == plain, "wire multi-recipient multi-chunk round trip")
    lib.age_verify(ct, [sec_text])
    with lib.age_decrypt(ct, [sec2.take_text()]) as out2:
        check(out2.bytes() == plain, "decrypt with second identity")
    # empty plaintext
    empty_ct = lib.age_encrypt([pub.text()], b"")
    with lib.age_decrypt(empty_ct, [sec_text]) as empty_out:
        check(empty_out.length == 0 and empty_out.bytes() == b"", "empty plaintext round trip")
    # failures never expose secrets in the error detail
    wrong_text = wrong_sec.take_text()
    e = expect_error(bs.ERR_AUTHENTICATION, lambda: lib.age_decrypt(ct, [wrong_text]),
                     "wrong identity")
    check(wrong_text not in e.detail and sec_text not in e.detail, "error detail excludes identity")
    tampered = bytearray(ct)
    tampered[-1] ^= 0x01
    expect_error(bs.ERR_AUTHENTICATION, lambda: lib.age_decrypt(bytes(tampered), [sec_text]),
                 "tampered ciphertext")
    expect_error(bs.ERR_FORMAT, lambda: lib.age_decrypt(b"not a valid ciphertext", [sec_text]), "garbage ciphertext")
    info = lib.age_inspect(ct)
    check(info["header_bytes"] > 0 and info["all_hybrid_pq"] is True and
          info["recipient_types"] == ["mlkem768x25519", "mlkem768x25519"], "wire inspect hybrid")
    check(info["unknown_recipient_types"] == [] and info["deprecated_recipient_types"] == [],
          "wire inspect no unknown/deprecated stanzas")

    # policies and legacy recipients
    lpub, lsec = lib.age_keygen(bs.RECIPIENT_LEGACY_X25519)
    lsec_text = lsec.take_text()
    expect_error(bs.ERR_POLICY, lambda: lib.age_encrypt([lpub.text()], b"legacy data"),
                 "classical recipient requires opt-in")
    with lib.context(allow_legacy_encryption=True) as optin:
        lct = lib.age_encrypt([lpub.text()], b"legacy data", optin)
    with lib.context(bs.PROFILE_HYBRID_ONLY) as hybrid_only:
        expect_error(bs.ERR_POLICY, lambda: lib.age_encrypt([lpub.text()], b"legacy data", hybrid_only),
                     "hybrid_only refuses classical even with profile")
        hct = lib.age_encrypt([pub.text()], b"pq data", hybrid_only)
        with lib.age_decrypt(hct, [sec_text], context=hybrid_only) as out:
            check(out.text() == "pq data", "hybrid_only round trip")
        expect_error(bs.ERR_POLICY, lambda: lib.age_decrypt(lct, [lsec_text], context=hybrid_only),
                     "hybrid_only refuses legacy ciphertext")
        expect_error(bs.ERR_POLICY,
                     lambda: lib.age_encrypt_passphrase("pw", b"data", context=hybrid_only),
                     "hybrid_only refuses passphrase encryption")
    with lib.age_decrypt(lct, [lsec_text]) as lout:
        check(lout.text() == "legacy data", "default context decrypts legacy ciphertext")
    linfo = lib.age_inspect(lct)
    check(linfo["all_hybrid_pq"] is False and linfo["deprecated_recipient_types"] == ["X25519"],
          "legacy inspect reports deprecated stanza")
    with lib.context(bs.PROFILE_LEGACY_DECRYPT_ONLY) as decrypt_only:
        expect_error(bs.ERR_POLICY, lambda: lib.age_encrypt([pub.text()], b"x", decrypt_only),
                     "legacy_decrypt_only refuses encryption")
        with lib.age_decrypt(lct, [lsec_text], context=decrypt_only) as out:
            check(out.text() == "legacy data", "legacy_decrypt_only decrypts legacy")

    # passphrase
    pw = "correct horse battery staple"
    wrong = "incorrect horse battery staple"
    pct = lib.age_encrypt_passphrase(pw, b"passphrase plaintext")
    with lib.age_decrypt(pct, passphrase=pw) as out:
        check(out.text() == "passphrase plaintext", "passphrase round trip")
    e = expect_error(bs.ERR_AUTHENTICATION, lambda: lib.age_decrypt(pct, passphrase=wrong),
                     "wrong passphrase")
    check(pw not in e.detail and wrong not in e.detail, "error detail excludes passphrases")
    expect_error(bs.ERR_INVALID_ARGUMENT, lambda: lib.age_decrypt(pct), "no credentials")
    expect_error(bs.ERR_INVALID_ARGUMENT, lambda: lib.age_encrypt_passphrase("", b"x"), "empty passphrase")

    # armor
    armored = lib.armor(ct)
    check(armored.startswith(b"-----BEGIN AGE ENCRYPTED FILE-----"), "armor header")
    check(lib.dearmor(armored) == ct, "dearmor(armor(x)) == x")
    expect_error(bs.ERR_FORMAT, lambda: lib.age_decrypt(armored, [sec_text]), "armored input must be dearmored")

    # exclusive key files (0600)
    path = os.path.join(tmp, "identity.txt")
    recipient_text = lib.age_keygen_file(path)
    with open(path, "rb") as f:
        content = f.read()
    check(content.startswith(b"# public key: " + recipient_text.encode() + b"\n"), "key file comment")
    check(stat.S_IMODE(os.stat(path).st_mode) == 0o600, "identity key file mode 0600")
    expect_error(bs.ERR_OVERWRITE_REFUSED, lambda: lib.age_keygen_file(path), "key file no-clobber")
    with open(path, "rb") as f:
        check(f.read() == content, "key file unchanged after refusal")
    expect_error(bs.ERR_INVALID_ARGUMENT, lambda: lib.age_encrypt([], b"x"), "empty recipients")
    expect_error(bs.ERR_INVALID_ARGUMENT, lambda: lib.age_decrypt(ct, []), "empty credentials")

    # buffers wipe/close cleanly and close is idempotent
    sec.close()
    sec.close()
    check(sec.length == 0, "closed SecretBuffer reports zero length")
    lib.clear_error()


def test_native(lib, tmp):
    for suite, suite_name in ((bs.NATIVE_SUITE_XWING, "xwing"), (bs.NATIVE_SUITE_MLKEM768_P256, "p256")):
        pub, sec = lib.native_keygen(suite)
        pub2, sec2 = lib.native_keygen(suite)
        _wrong_pub, wrong_sec = lib.native_keygen(suite)
        wrong_text = wrong_sec.take_text()
        sec_text = sec.take_text()
        check(lib.native_is_recipient(pub.text()) and not lib.native_is_recipient(sec_text),
              f"{suite_name} recipient predicate")
        check(lib.native_is_identity(sec_text) and not lib.native_is_identity(pub.text()),
              f"{suite_name} identity predicate")
        check(lib.native_derive_recipient(sec_text) == pub.text(), f"{suite_name} derive recipient")
        desc = lib.native_describe_recipient(pub.text())
        check(desc["suite_id"] == suite and desc["public_key_bytes"] > 1000 and len(desc["fingerprint"]) == 32,
              f"{suite_name} describe recipient")
        plain = bytes((i * 17 + suite) & 0xFF for i in range(150_000))
        ct = lib.native_encrypt([pub.text(), pub2.text()], plain)
        with lib.native_decrypt(ct, [sec_text]) as out:
            check(out.bytes() == plain, f"{suite_name} native round trip")
        lib.native_verify(ct, [sec_text])
        info = lib.native_inspect(ct)
        check(info["suite_id"] == suite and info["recipient_count"] == 2 and
              info["header_bytes"] == 25 + info["header_len"], f"{suite_name} native inspect")
        expect_error(bs.ERR_AUTHENTICATION, lambda: lib.native_decrypt(ct, [wrong_text]),
                     f"{suite_name} wrong identity")
        tampered = bytearray(ct)
        tampered[-1] ^= 0x01
        expect_error(bs.ERR_AUTHENTICATION, lambda: lib.native_decrypt(bytes(tampered), [sec_text]),
                     f"{suite_name} tampered ciphertext")
        expect_error(bs.ERR_FORMAT, lambda: lib.native_decrypt(b"garbage", [sec_text]),
                     f"{suite_name} bad magic")
        # empty payload
        ect = lib.native_encrypt([pub.text()], b"")
        with lib.native_decrypt(ect, [sec_text]) as eout:
            check(eout.bytes() == b"", f"{suite_name} empty native plaintext")
        if suite == bs.NATIVE_SUITE_XWING:
            with lib.context(bs.PROFILE_LEGACY_DECRYPT_ONLY) as decrypt_only:
                expect_error(bs.ERR_POLICY, lambda: lib.native_encrypt([pub.text()], b"x", decrypt_only),
                             "native legacy_decrypt_only refuses encryption")
                with lib.native_decrypt(ct, [sec_text], context=decrypt_only) as out:
                    check(out.bytes() == plain, "native legacy_decrypt_only decrypts")
            with lib.context(native_suite_mask=2) as p256_only:
                expect_error(bs.ERR_POLICY, lambda: lib.native_encrypt([pub.text()], b"x", p256_only),
                             "native suite mask refuses disallowed suite")
            path = os.path.join(tmp, "native-key.txt")
            recipient_text = lib.native_keygen_file(path, suite)
            check(stat.S_IMODE(os.stat(path).st_mode) == 0o600, "native key file mode 0600")
            expect_error(bs.ERR_OVERWRITE_REFUSED, lambda: lib.native_keygen_file(path, suite),
                         "native key file no-clobber")
            check(recipient_text.startswith("bloomseal-xw1"), "native recipient prefix")
    # wire recipient is not a native recipient
    apub, _ = lib.age_keygen()
    expect_error(bs.ERR_INVALID_ARGUMENT, lambda: lib.native_encrypt([apub.text()], b"x"),
                 "wire recipient refused by native encrypt")


def test_reader(lib, tmp):
    pub, sec = lib.age_keygen()
    sec_text = sec.take_text()
    plain = bytes((i * 13 + 7) & 0xFF for i in range(200_000))
    ct = lib.age_encrypt([pub.text()], plain)
    path = os.path.join(tmp, "reader.age")
    with open(path, "wb") as f:
        f.write(ct)
    with lib.reader(path, [sec_text]) as reader:
        check(reader.size() == len(plain), "reader size")
        check(reader.chunk_count() == 4, "reader chunk count")
        st = reader.status()
        check(st["whole_file_verified"] is False and st["final_chunk_authenticated"] is True and
              st["authenticated_chunks"] >= 1 and st["chunk_size"] == 65536, "reader initial status")
        with reader.read(0, 10) as b:
            check(b.bytes() == plain[:10], "reader read at start")
        with reader.read(65530, 20) as b:
            check(b.bytes() == plain[65530:65550], "reader read across chunk boundary")
        with reader.read(199_990, 10) as b:
            check(b.bytes() == plain[199_990:], "reader read at end")
        with reader.read(0, 0) as b:
            check(b.length == 0, "reader zero-length read")
        expect_error(bs.ERR_RANGE, lambda: reader.read(len(plain), 1), "reader read past EOF")
        expect_error(bs.ERR_RANGE, lambda: reader.read(2**64 - 1, 1), "reader overflowing offset")
        reader.verify_all()
        st = reader.status()
        check(st["whole_file_verified"] is True and st["authenticated_chunks"] == 4, "reader after verify_all")
    try:
        reader.read(0, 1)
        check(False, "closed reader rejects reads")
    except ValueError:
        check(True, "closed reader rejects reads")
    expect_error(bs.ERR_AUTHENTICATION, lambda: lib.reader(path, [lib.age_keygen()[1].take_text()]),
                 "reader wrong identity")
    expect_error(bs.ERR_IO, lambda: lib.reader(os.path.join(tmp, "missing.bloom"), [sec_text]),
                 "reader missing file")
    expect_error(bs.ERR_INVALID_ARGUMENT, lambda: lib.reader(path, []), "reader without credentials")

    # native reader (AUTO detection)
    npub, nsec = lib.native_keygen()
    nsec_text = nsec.take_text()
    nplain = bytes((i * 29 + 3) & 0xFF for i in range(150_000))
    nct = lib.native_encrypt([npub.text()], nplain)
    npath = os.path.join(tmp, "reader.native")
    with open(npath, "wb") as f:
        f.write(nct)
    with lib.reader(npath, [nsec_text]) as reader:
        check(reader.size() == len(nplain) and reader.chunk_count() == 3, "native reader size/chunks")
        with reader.read(65530, 20) as b:
            check(b.bytes() == nplain[65530:65550], "native reader crosses chunk boundary")
        reader.verify_all()
        check(reader.status()["whole_file_verified"] is True, "native reader verified")

    # tampered middle chunk invalidates the reader
    bad = bytearray(ct)
    dash = bad.find(b"\n--- ")
    header_end = bad.find(b"\n", dash + 1)
    chunk1 = header_end + 1 + 16 + 65536 + 16
    bad[chunk1 + 10] ^= 0x20
    badpath = os.path.join(tmp, "reader-tampered.age")
    with open(badpath, "wb") as f:
        f.write(bad)
    with lib.reader(badpath, [sec_text]) as reader:
        with reader.read(10, 20) as b:
            check(b.bytes() == plain[10:30], "untampered chunk readable")
        expect_error(bs.ERR_AUTHENTICATION, lambda: reader.read(65536, 100), "tampered chunk rejected")
        st = reader.status()
        check(st["whole_file_verified"] is False and st["final_chunk_authenticated"] is False and
              st["authenticated_chunks"] == 0, "reader invalidated after failure")
        expect_error(bs.ERR_AUTHENTICATION, lambda: reader.read(0, 1), "invalidated reader stays failed")


def test_signatures(lib, tmp):
    pub, sec = lib.sign_keygen()
    pub2, sec2 = lib.sign_keygen()
    sec_text = sec.take_text()
    pub_text = pub.text()
    check(lib.sign_is_public_key(pub_text) and not lib.sign_is_public_key(sec_text), "signature key predicates")
    check(lib.sign_derive_public_key(sec_text) == pub_text, "derive signing public key")
    desc = lib.sign_describe_public_key(pub_text)
    check(desc["algorithm"] == bs.SIG_ED25519 and desc["public_key_bytes"] == 32 and len(desc["fingerprint"]) == 32,
          "describe signing public key")
    expect_error(bs.ERR_INVALID_ARGUMENT, lambda: lib.sign_describe_public_key(sec_text),
                 "identity is not a signing public key")

    payload = b"payload for detached signature \x00 bytes"
    sig = lib.sign_detached(sec_text, payload)
    check(len(sig) == 148, "Ed25519 envelope size")
    info = lib.sign_parse_detached(sig)
    check(info["algorithm"] == bs.SIG_ED25519 and info["payload_size"] == len(payload) and
          info["signature_bytes"] == 64 and len(info["key_id"]) == 32 and len(info["payload_sha256"]) == 64,
          "parsed signature info")
    ver = lib.sign_verify_detached(payload, sig, [pub_text])
    check(ver["verified"] is True and ver["trusted_public_key"] == pub_text and ver["key_id"] == info["key_id"],
          "verified signature")
    check(lib.sign_verify_detached(payload, sig, [pub2.text(), pub_text])["trusted_public_key"] == pub_text,
          "multi-key trust reports actual signer")
    expect_error(bs.ERR_SIGNATURE, lambda: lib.sign_verify_detached(payload, sig, [pub2.text()]),
                 "untrusted signer")
    expect_error(bs.ERR_SIGNATURE, lambda: lib.sign_verify_detached(payload + b"!", sig, [pub_text]),
                 "payload mismatch")
    badsig = bytearray(sig)
    badsig[100] ^= 1
    expect_error(bs.ERR_SIGNATURE, lambda: lib.sign_verify_detached(payload, bytes(badsig), [pub_text]),
                 "tampered signature")
    expect_error(bs.ERR_SIGNATURE, lambda: lib.sign_verify_detached(payload, sig + b"x", [pub_text]),
                 "trailing signature byte")
    expect_error(bs.ERR_INVALID_ARGUMENT, lambda: lib.sign_verify_detached(payload, sig, []),
                 "empty trust list")
    expect_error(bs.ERR_INVALID_ARGUMENT, lambda: lib.sign_verify_detached(payload, sig, [pub2.text(), "garbage"]),
                 "invalid trusted key")
    expect_error(bs.ERR_SIGNATURE, lambda: lib.sign_parse_detached(sig[:-1]), "truncated signature parse")
    expect_error(bs.ERR_INVALID_ARGUMENT, lambda: lib.sign_detached("garbage", payload), "invalid signing identity")
    # key file: exclusive, 0600, CLI-compatible comments
    path = os.path.join(tmp, "signing.key")
    returned = lib.sign_keygen_file(path)
    with open(path, "rb") as f:
        lines = f.read().decode().splitlines()
    check(lines[0] == "# public key: " + returned, "signing key file header")
    check(lines[1] == "# algorithm: ed25519" and lines[2].startswith("# fingerprint: "), "signing key comments")
    check(lines[3].startswith("BLOOMSEAL-SIG-ED25519-SK1"), "signing identity line")
    check(lib.sign_derive_public_key(lines[3]) == returned, "file identity derives returned public key")
    check(stat.S_IMODE(os.stat(path).st_mode) == 0o600, "signing key file mode 0600")
    expect_error(bs.ERR_OVERWRITE_REFUSED, lambda: lib.sign_keygen_file(path), "signing key file no-clobber")

    # ML-DSA when available
    for alg, label in ((bs.SIG_ML_DSA_65, "ml-dsa-65"), (bs.SIG_ML_DSA_87, "ml-dsa-87")):
        if not lib.signature_algorithm_available(alg):
            skip(f"{label} not available in the OpenSSL provider")
            expect_error(bs.ERR_UNSUPPORTED, lambda alg=alg: lib.sign_keygen(alg), f"{label} unavailable")
            continue
        mpub, msec = lib.sign_keygen(alg)
        msec_text = msec.take_text()
        msig = lib.sign_detached(msec_text, payload)
        minfo = lib.sign_parse_detached(msig)
        check(minfo["algorithm"] == alg and minfo["payload_size"] == len(payload) and
              minfo["signature_bytes"] == (3309 if alg == bs.SIG_ML_DSA_65 else 4627), f"{label} signature info")
        mver = lib.sign_verify_detached(payload, msig, [mpub.text()])
        check(mver["verified"] is True and mver["algorithm"] == alg, f"{label} verify")
        expect_error(bs.ERR_SIGNATURE, lambda: lib.sign_verify_detached(payload + b"x", msig, [mpub.text()]),
                     f"{label} payload mismatch")


def test_archive(lib, tmp):
    src = os.path.join(tmp, "archive-src")
    os.makedirs(os.path.join(src, "sub"))
    os.makedirs(os.path.join(src, "empty"))
    a_text = b"alpha\n"
    b_text = bytes((i * 31 + 5) & 0xFF for i in range(900))
    with open(os.path.join(src, "a.txt"), "wb") as f:
        f.write(a_text)
    with open(os.path.join(src, "sub", "b.bin"), "wb") as f:
        f.write(b_text)
    with lib.archive_create_plain(src) as plain_buf:
        plain = plain_buf.bytes()
        listing = lib.archive_list_plain(plain)
        paths = [e["path"] for e in listing["entries"]]
        check(paths == ["a.txt", "empty", "sub", "sub/b.bin"], "archive canonical entry order")
        check(listing["plaintext_size"] == len(plain) and listing["data_offset"] == 30 + listing["manifest_bytes"],
              "archive layout fields")
        check(listing["entries"][0]["type"] == bs.ARCHIVE_ENTRY_FILE and
              listing["entries"][1]["type"] == bs.ARCHIVE_ENTRY_DIRECTORY, "archive entry types")
        with lib.archive_read_plain(plain, "a.txt", 0, len(a_text)) as b:
            check(b.bytes() == a_text, "archive read full entry")
        with lib.archive_read_plain(plain, "a.txt", 1, 3) as b:
            check(b.bytes() == b"lph", "archive read partial entry")
        with lib.archive_read_plain(plain, "sub/b.bin", 100, 50) as b:
            check(b.bytes() == b_text[100:150], "archive read binary range")
        expect_error(bs.ERR_RANGE, lambda: lib.archive_read_plain(plain, "a.txt", len(a_text), 1),
                     "archive read beyond entry")
        expect_error(bs.ERR_ARCHIVE, lambda: lib.archive_read_plain(plain, "missing", 0, 1),
                     "archive read missing entry")
        expect_error(bs.ERR_ARCHIVE, lambda: lib.archive_read_plain(plain, "sub", 0, 0),
                     "archive read directory entry")
        # tampered content: full-entry hash check fails
        bad = bytearray(plain)
        off = listing["data_offset"] + listing["entries"][3]["data_offset"] + 5
        bad[off] ^= 1
        expect_error(bs.ERR_ARCHIVE, lambda: lib.archive_read_plain(bytes(bad), "sub/b.bin", 0, len(b_text)),
                     "archive full-entry hash mismatch")
        with lib.archive_read_plain(bytes(bad), "sub/b.bin", 0, 10) as b:
            check(len(b.bytes()) == 10, "archive partial read is not hash-verified")
        # policy limits
        expect_error(bs.ERR_ARCHIVE, lambda: lib.archive_list_plain(plain, {"max_entries": 2}),
                     "archive max_entries limit")
        expect_error(bs.ERR_ARCHIVE, lambda: lib.archive_list_plain(plain, {"max_entry_bytes": 10}),
                     "archive max_entry_bytes limit")
        expect_error(bs.ERR_IO, lambda: lib.archive_create_plain(os.path.join(tmp, "missing-root")),
                     "archive create missing root -> IO")

        # compose with wire-format encryption
        pub, sec = lib.age_keygen()
        sec_text = sec.take_text()
        ct = lib.age_encrypt([pub.text()], plain)
        with lib.age_decrypt(ct, [sec_text]) as dec:
            dec_plain = dec.bytes()
        dest = os.path.join(tmp, "archive-dest")
        os.makedirs(dest)
        result = lib.archive_extract_plain(dec_plain, dest)
        check(result["extracted"] == paths and result["selected_entries"] == 4 and result["total_entries"] == 4 and
              result["verified_entries"] == 2 and result["whole_archive_verified"] is True, "archive extract all")
        with open(os.path.join(dest, "a.txt"), "rb") as f:
            check(f.read() == a_text, "extracted a.txt content")
        with open(os.path.join(dest, "sub", "b.bin"), "rb") as f:
            check(f.read() == b_text, "extracted b.bin content")
        check(os.path.isdir(os.path.join(dest, "empty")), "extracted empty directory")
        try:
            lib.archive_extract_plain(dec_plain, dest)
            raise AssertionError("no-clobber re-extraction succeeded")
        except bs.BloomSealError as exc:
            check(exc.status in (bs.ERR_ARCHIVE, bs.ERR_IO), "no-clobber re-extraction status")

        dest2 = os.path.join(tmp, "archive-dest-selected")
        os.makedirs(dest2)
        sel = lib.archive_extract_plain(dec_plain, dest2, selected=["sub"])
        check(sel["extracted"] == ["sub", "sub/b.bin"] and sel["selected_entries"] == 2 and
              sel["whole_archive_verified"] is False, "archive selective extraction")
        check(not os.path.exists(os.path.join(dest2, "a.txt")), "unselected entry not extracted")
        dest3 = os.path.join(tmp, "archive-dest-missing")
        os.makedirs(dest3)
        expect_error(bs.ERR_ARCHIVE, lambda: lib.archive_extract_plain(dec_plain, dest3, selected=["nope"]),
                     "archive missing selection")
        check(os.listdir(dest3) == [], "nothing published on failed selection")


def test_secret_hygiene(lib):
    pub, sec = lib.age_keygen()
    sec_text = sec.take_text()
    ct = lib.age_encrypt([pub.text()], b"hidden marker")
    check(b"hidden marker" not in ct and sec_text.encode() not in ct, "ciphertext hides plaintext and identity")
    e = expect_error(bs.ERR_FORMAT, lambda: lib.age_decrypt(b"garbage", [sec_text]), "garbage decrypt")
    check(sec_text not in e.detail and sec_text not in str(e), "error text never contains the identity")
    check(sec_text not in repr(sec), "secret repr never contains the identity")
    sec.close()


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else None
    lib = bs.load_library(path) if path else bs.load_library()
    tmp = tempfile.mkdtemp(prefix="bloom-seal-py-")
    try:
        test_version(lib)
        test_age(lib, tmp)
        test_native(lib, tmp)
        test_reader(lib, tmp)
        test_signatures(lib, tmp)
        test_archive(lib, tmp)
        test_secret_hygiene(lib)
        print(f"python_binding: {checks} checks passed, 0 failed, {skipped} skipped")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"python_binding: FAILED after {checks} checks: {type(exc).__name__}: {exc}")
        return 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
