#!/usr/bin/env python3
"""Generate or validate the CycloneDX 1.5 SBOM for bloom-seal 0.1.

No SBOM generator (syft, cyclonedx-cli, ...) is installed on the validation
host, so the BOM is built directly from the pinned inventory below with the
CycloneDX 1.5 JSON field names. The script is the single source of truth:

  scripts/sbom.py --write sbom/bloom-seal-0.1.cdx.json
  scripts/sbom.py --check [sbom/bloom-seal-0.1.cdx.json]

`--check` validates the JSON structure, SPDX identifiers, unique bom-refs,
dependency references, the product version (0.1) and ABI version (1.0)
against the repository, and that the committed file is byte-identical to the
regenerated one.
"""
import argparse
import json
from pathlib import Path
import re
import sys
import uuid

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PATH = ROOT / "sbom" / "bloom-seal-0.1.cdx.json"
PRODUCT_VERSION = "0.1"
ABI_VERSION = "1.0"
REPO_URL = "https://github.com/Lbniese/bloom-seal"
SPDX_IDS = {
    "Apache-2.0", "BSD-3-Clause", "MIT", "MIT-0", "0BSD", "CC0-1.0", "Unlicense",
}
LICENSE_EXPRESSIONS = {
    "Apache-2.0 OR BSD-3-Clause", "0BSD OR CC0-1.0 OR Unlicense", "Apache-2.0",
    "BSD-3-Clause", "MIT", "MIT-0",
}
# License names for third-party data whose terms are not a single SPDX id.
LICENSE_NAMES = {
    "IETF-TRUST-BCP78": "IETF Trust Legal Provisions (BCP 78); code components BSD-3-Clause",
    "NIST-ACVP": "NIST ACVP-Server License (NIST-developed software notice; public domain in the US)",
    "UBUNTU-IMAGE": "Multiple open-source licenses (Ubuntu 24.04 base image components; not redistributed)",
}


def lic(expr):
    if expr in LICENSE_EXPRESSIONS:
        if " OR " in expr or " AND " in expr:
            return [{"expression": expr}]
        return [{"license": {"id": expr}}]
    if expr in LICENSE_NAMES:
        return [{"license": {"name": LICENSE_NAMES[expr]}}]
    raise ValueError(f"unknown license expression {expr!r}")


def comp(ref, name, version, ctype, license_expr, scope, description, purl=None, props=None, urls=None):
    c = {
        "type": ctype,
        "bom-ref": ref,
        "name": name,
        "version": version,
        "scope": scope,
        "licenses": lic(license_expr),
        "description": description,
    }
    if purl:
        c["purl"] = purl
    if urls:
        c["externalReferences"] = [{"type": "website", "url": u} for u in urls]
    if props:
        c["properties"] = [{"name": k, "value": v} for k, v in props.items()]
    return c


def components():
    test_only = {"bloom-seal:distribution": "test-only / not linked into or shipped with bloom-seal binaries"}
    return [
        comp("openssl", "OpenSSL", "4.1.1", "library", "Apache-2.0", "required",
             "Cryptographic library (libcrypto) linked at build time as a system/Homebrew dependency; not bundled or redistributed by bloom-seal. Minimum supported version is 3.5; 4.1.1 is the tested pinned version.",
             purl="pkg:generic/openssl@4.1.1",
             props={"bloom-seal:distribution": "runtime dependency (not redistributed)",
                    "bloom-seal:minimum-version": "3.5",
                    "bloom-seal:tested-version": "4.1.1"},
             urls=["https://openssl-library.org/", "https://github.com/openssl/openssl/releases/tag/openssl-4.1.1"]),
        comp("go-age", "Go age", "v1.4.0", "application", "BSD-3-Clause", "optional",
             "Reference age CLI/keygen used only by the optional live interoperability suite (tests/test_interop.py) and as the generator of public tagged-recipient test vectors; not linked or redistributed.",
             purl="pkg:golang/filippo.io/age@v1.4.0", props=test_only,
             urls=["https://github.com/FiloSottile/age/releases/tag/v1.4.0"]),
        comp("age-plugin-batchpass", "age-plugin-batchpass", "v1.4.0", "application", "BSD-3-Clause", "optional",
             "Go age plugin (cmd/age-plugin-batchpass in filippo.io/age v1.4.0) used only by optional plugin interoperability tests; not linked or redistributed.",
             purl="pkg:golang/filippo.io/age@v1.4.0#cmd/age-plugin-batchpass", props=test_only,
             urls=["https://github.com/FiloSottile/age/tree/v1.4.0/cmd/age-plugin-batchpass"]),
        comp("filippo-hpke-v040-testdata", "filippo.io/hpke testdata", "v0.4.0", "data", "BSD-3-Clause", "optional",
             "Supplementary public HPKE test vectors (tests/fixtures/kat/hpke_xwing_base.txt, hpke_mlkem768_p256.txt) derived from filippo.io/hpke v0.4.0 testdata/hpke-pq.json; test-only fixture data.",
             purl="pkg:golang/filippo.io/hpke@v0.4.0", props=test_only,
             urls=["https://github.com/FiloSottile/hpke"]),
        comp("c2sp-cctv-age-vectors", "C2SP CCTV age test vectors", "b88c4b206254ac543df240097e0f1fcc6a664821", "data",
             "0BSD OR CC0-1.0 OR Unlicense", "optional",
             "Public age conformance corpus at tests/fixtures/cctv/age/ (147 vectors) and selected copies in tests/fixtures/; test-only fixture data.",
             purl="pkg:github/C2SP/CCTV@b88c4b206254ac543df240097e0f1fcc6a664821", props=test_only,
             urls=["https://github.com/C2SP/CCTV/tree/main/age"]),
        comp("ietf-draft-test-vectors", "IETF draft and C2SP specification test vectors", "draft-ietf-hpke-pq-05 / draft-irtf-cfrg-concrete-hybrid-kems-04 / draft-connolly-cfrg-xwing-11 / C2SP#402 (2026-12-30)", "data",
             "IETF-TRUST-BCP78", "optional",
             "Public specification KAT excerpts at tests/fixtures/kat/{hpke_pq_05_a5,concrete_hybrid_kems_04_b1,xwing_draft_a2,tagged_vectors}.txt; test-only fixture data under the IETF Trust Legal Provisions (BCP 78) and C2SP specification licenses.",
             props=test_only,
             urls=["https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/05/",
                   "https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/04/",
                   "https://trustee.ietf.org/license-info"]),
        comp("rfc8032-ed25519-test-vectors", "RFC 8032 Ed25519 test vectors", "RFC 8032 (2017-01)", "data",
             "IETF-TRUST-BCP78", "optional",
             "Public Ed25519 TEST 1/2/3/1024 vectors (tests/fixtures/sig/rfc8032_ed25519.json) excerpted from RFC 8032 Section 7.1; test-only fixture data.",
             props=test_only, urls=["https://www.rfc-editor.org/rfc/rfc8032#section-7.1"]),
        comp("nist-acvp-mldsa-vectors", "NIST ACVP-Server ML-DSA test vectors", "ML-DSA-sigGen-FIPS204 / ML-DSA-sigVer-FIPS204 (retrieved 2026-12-30)", "data",
             "NIST-ACVP", "optional",
             "Excerpts of public NIST ACVP ML-DSA-65/87 vectors (tests/fixtures/sig/mldsa_acvp_siggen.json, mldsa_acvp_sigver.json) from https://github.com/usnistgov/ACVP-Server; test-only fixture data.",
             props=test_only,
             urls=["https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files"]),
        comp("bloom-seal-native-design-vectors", "bloom-seal native design vectors", "revision 1 (2026-12-30)", "data", "Apache-2.0", "optional",
             "Locally generated public deterministic design vectors for the experimental native format (tests/fixtures/native/seal_v1_vectors.json); original Apache-2.0 test material, test-only.",
             props=test_only),
        comp("bloom-seal-fuzz-seed-corpus", "bloom-seal fuzz seed corpus", "prompt-12 (2026-12-31)", "data", "Apache-2.0", "optional",
             "Minimal public regression seeds under tests/fixtures/fuzz/ (deterministic test-only material derived from Apache-2.0 code plus unmodified copies of C2SP CCTV fixtures); see tests/fixtures/fuzz/PROVENANCE.txt. Test-only.",
             props=test_only),
        comp("python-cryptography", "pyca/cryptography", "51.0.1", "library", "Apache-2.0 OR BSD-3-Clause", "optional",
             "Python cryptography package in the scratch test virtualenv; used only by the optional wire oracle test (tests/test_wire_oracle.py), not by `make test` or the build; not redistributed.",
             purl="pkg:pypi/cryptography@51.0.1", props=test_only, urls=["https://github.com/pyca/cryptography"]),
        comp("python-cffi", "cffi", "2.1.1", "library", "MIT-0", "optional",
             "Transitive dependency of python-cryptography in the scratch test virtualenv; test-only, not redistributed.",
             purl="pkg:pypi/cffi@2.1.1", props=test_only, urls=["https://cffi.readthedocs.io/"]),
        comp("python-pycparser", "pycparser", "3.12", "library", "BSD-3-Clause", "optional",
             "Transitive dependency of cffi/python-cryptography in the scratch test virtualenv; test-only, not redistributed.",
             purl="pkg:pypi/pycparser@3.12", props=test_only, urls=["https://github.com/eliben/pycparser"]),
        comp("ubuntu-2404-build-image", "Ubuntu 24.04 build/test container", "24.04 (bloom-seal-linux:24.04)", "platform", "UBUNTU-IMAGE", "excluded",
             "Local Docker image used only for Linux build/test validation (GCC 13.3, CMake 3.28, OpenSSL 4.1.1 at /opt/openssl). Not redistributed; its own components (glibc, GCC runtime, etc.) are not part of the bloom-seal archive.",
             props={"bloom-seal:distribution": "build/test environment only; not redistributed"}),
    ]


def build_sbom():
    root_ref = f"bloom-seal@{PRODUCT_VERSION}"
    comps = components()
    deps = [{"ref": root_ref, "dependsOn": ["openssl"] + [c["bom-ref"] for c in comps if c["scope"] == "optional"]}]
    deps += [{"ref": c["bom-ref"], "dependsOn": []} for c in comps]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"{REPO_URL}/sbom/{PRODUCT_VERSION}")),
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-31T00:00:00Z",
            "lifecycles": [{"phase": "build"}],
            "tools": {
                "components": [
                    {"type": "application", "name": "scripts/sbom.py", "version": "1",
                     "description": "Hand-built CycloneDX 1.5 generator/validator (no SBOM generator installed on the validation host)"},
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": "bloom-seal",
                "version": PRODUCT_VERSION,
                "scope": "required",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "purl": f"pkg:github/Lbniese/bloom-seal@{PRODUCT_VERSION}",
                "description": "C++23 encryption engine, CLI and library implementing the wire-compatible bloom-seal v1 format, a native format v1, detached signatures and an encrypted archive container.",
                "externalReferences": [
                    {"type": "vcs", "url": REPO_URL},
                    {"type": "website", "url": REPO_URL},
                ],
                "properties": [
                    {"name": "bloom-seal:product-version", "value": PRODUCT_VERSION},
                    {"name": "bloom-seal:c-abi-version", "value": ABI_VERSION},
                    {"name": "bloom-seal:maturity", "value": "0.1 release (pre-1.0)"},
                ],
            },
        },
        "components": comps,
        "dependencies": deps,
    }


def validate(doc):
    errors = []
    if doc.get("bomFormat") != "CycloneDX" or doc.get("specVersion") != "1.5":
        errors.append("bomFormat/specVersion must be CycloneDX 1.5")
    if not re.fullmatch(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", str(doc.get("serialNumber", ""))):
        errors.append("serialNumber must be a urn:uuid")
    if doc.get("version") != 1:
        errors.append("version must be 1")
    md = doc.get("metadata", {})
    root = md.get("component", {})
    if root.get("name") != "bloom-seal" or root.get("version") != PRODUCT_VERSION:
        errors.append(f"root component must be bloom-seal {PRODUCT_VERSION}")
    # Cross-check product and ABI versions against the repository.
    cmake = (ROOT / "CMakeLists.txt").read_text()
    m = re.search(r"^project\(bloom-seal VERSION ([0-9.]+) LANGUAGES", cmake, re.M)
    if not m or m.group(1) != PRODUCT_VERSION:
        errors.append("CMakeLists.txt project version does not match the SBOM")
    header = (ROOT / "include" / "bloom" / "seal" / "bloom_seal.h").read_text()
    major = re.search(r"#define BLOOM_SEAL_ABI_VERSION_MAJOR (\d+)u", header)
    minor = re.search(r"#define BLOOM_SEAL_ABI_VERSION_MINOR (\d+)u", header)
    if not major or not minor or f"{major.group(1)}.{minor.group(1)}" != ABI_VERSION:
        errors.append("C ABI version in bloom_seal.h does not match the SBOM")
    refs = [root.get("bom-ref")] + [c.get("bom-ref") for c in doc.get("components", [])]
    if any(not r for r in refs) or len(set(refs)) != len(refs):
        errors.append("missing or duplicate bom-ref values")
    allowed_types = {"application", "library", "framework", "container", "operating-system", "device",
                     "firmware", "file", "platform", "data", "cryptographic-asset"}
    for c in doc.get("components", []):
        name = c.get("name", "?")
        if c.get("type") not in allowed_types:
            errors.append(f"{name}: invalid component type {c.get('type')!r}")
        if not c.get("name") or not c.get("version"):
            errors.append(f"{name}: missing name/version")
        if c.get("scope") not in {"required", "optional", "excluded"}:
            errors.append(f"{name}: invalid scope")
        lics = c.get("licenses") or []
        if not lics:
            errors.append(f"{name}: missing license")
        for entry in lics:
            if "expression" in entry:
                if entry["expression"] not in LICENSE_EXPRESSIONS:
                    errors.append(f"{name}: unverified license expression {entry['expression']!r}")
            elif "license" in entry:
                l = entry["license"]
                if "id" in l and l["id"] not in SPDX_IDS:
                    errors.append(f"{name}: unknown SPDX id {l['id']!r}")
                if "id" not in l and "name" not in l:
                    errors.append(f"{name}: license needs id, name or expression")
            else:
                errors.append(f"{name}: malformed license entry")
    dep_refs = {d["ref"] for d in doc.get("dependencies", [])}
    for d in doc.get("dependencies", []):
        if d["ref"] not in refs:
            errors.append(f"dependency ref {d['ref']!r} is not a component")
        for target in d.get("dependsOn", []):
            if target not in refs:
                errors.append(f"dependency edge {d['ref']} -> {target} references an unknown component")
    if "openssl" not in dep_refs or "openssl" not in next((d["dependsOn"] for d in doc["dependencies"] if d["ref"] == root.get("bom-ref")), []):
        errors.append("root must depend on OpenSSL")
    if "bloom-seal:distribution" not in json.dumps(doc):
        errors.append("components must record distribution scope properties")
    return errors


def dump(doc):
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", nargs="?", const=str(DEFAULT_PATH), help="write the generated SBOM JSON")
    ap.add_argument("--check", nargs="?", const=str(DEFAULT_PATH), help="validate a committed SBOM file and compare with the generated one")
    ap.add_argument("path", nargs="?", default=str(DEFAULT_PATH) + ".tmp", help=argparse.SUPPRESS)
    args = ap.parse_args()
    doc = build_sbom()
    errors = validate(doc)
    if args.write:
        if errors:
            print("SBOM generation errors:", *errors, sep="\n  ", file=sys.stderr)
            return 1
        p = Path(args.write)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(dump(doc), encoding="utf-8")
        print(f"wrote {p} ({len(doc['components'])} components)")
        return 0
    path = Path(args.check) if args.check else DEFAULT_PATH
    if not path.is_file():
        print(f"SBOM file not found: {path}", file=sys.stderr)
        return 1
    try:
        committed = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"SBOM is not valid JSON: {exc}", file=sys.stderr)
        return 1
    errors += validate(committed)
    if path.read_text(encoding="utf-8") != dump(doc):
        errors.append("committed SBOM differs from scripts/sbom.py output (regenerate with --write)")
    if errors:
        print("SBOM validation failed:", *errors, sep="\n  ", file=sys.stderr)
        return 1
    n = len(committed["components"])
    req = sum(1 for c in committed["components"] if c["scope"] == "required")
    print(f"SBOM valid: {path.relative_to(ROOT) if path.is_relative_to(ROOT) else path} — CycloneDX 1.5, "
          f"{n} components ({req} required runtime, {sum(1 for c in committed['components'] if c['scope'] == 'optional')} optional test-only, "
          f"{sum(1 for c in committed['components'] if c['scope'] == 'excluded')} excluded build env), "
          f"product {PRODUCT_VERSION}, ABI {ABI_VERSION}, JSON/schema checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
