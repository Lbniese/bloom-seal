#!/usr/bin/env python3
"""Deterministic test-only age plugin used by the CLI and interop tests.

This is NOT cryptography: it implements the C2SP age-plugin stdio state machines
(recipient-v1 and identity-v1) with an identity "wrap" that simply stores the
file key in the stanza body. It is installed under names like age-plugin-mock
(symlink or copy) and selects behavior from argv[0].

Names/behaviors:
  mock            classical plugin recipient/identity (no labels)
  mockpq          declares the "postquantum" label
  mocklabel       declares labels ["labelb", "labela"] (sorted set: labela,labelb)
  mocklabelb      declares labels ["labela", "labelb"] (same set as mocklabel)
  mocklabelsdiff  declares labels ["labelc"] (incompatible with the others)
  mockduplabels   declares duplicate labels (malformed)
  mockmulti       emits two recipient stanzas per file key
  mockerr         sends an error command in phase 2
  mockexit        exits immediately without speaking
  mockhang        never answers (for timeout handling)
  mockbadproto    writes a malformed protocol line
  mockbigline     writes a line exceeding the client line limit
  mockwronglen    identity-v1 returns a 15-byte file key
  mockdupkey      identity-v1 sends duplicate file-key commands
  mockui          sends msg/request-secret/confirm before returning the key
  mockunknown     sends an unknown bi-directional command and expects "unsupported"
  mockstderr      writes a diagnostic line to stderr, then behaves like mock
  mockbadstanza   recipient-v1 returns a malformed known stanza type (scrypt)
  mockdrip        recipient-v1 sends a valid stanza one byte at a time (deadline test)
  mocknoread      sleeps without reading stdin (nonblocking write deadline test)
  mockscrypt      recipient-v1 returns a structurally valid scrypt stanza (log N 18)
  mockfd          records its inherited file descriptors (>= 3) in the log entry
  mockctrl        sends a msg containing C0/C1/bidi controls and valid UTF-8
  mockctrlerr     sends an error containing C1/bidi controls

Set AGE_PLUGIN_MOCK_LOG to a file path to record received environment names,
working directory, and phase-1 commands (public test diagnostics only). It is
only passed through when explicitly allowlisted for the mock plugin:
BLOOM_SEAL_PLUGIN_ENV_MOCK=AGE_PLUGIN_MOCK_LOG
"""
import base64
import json
import os
import stat
import sys
import time

NAME = os.path.basename(sys.argv[0])
for _prefix in ("bloom-seal-plugin-", "age-plugin-"):
    if NAME.startswith(_prefix):
        NAME = NAME[len(_prefix):]
        break

PROTOCOL = None
for a in sys.argv[1:]:
    if a.startswith("--age-plugin="):
        PROTOCOL = a.split("=", 1)[1]

LOG = os.environ.get("AGE_PLUGIN_MOCK_LOG")


def scan_inherited_fds():
    found = []
    for fd in range(3, 128):
        try:
            st = os.fstat(fd)
        except OSError:
            continue
        item = {"fd": fd, "regular": stat.S_ISREG(st.st_mode), "size": st.st_size}
        if item["regular"] and st.st_size > 0:
            try:
                with open("/dev/fd/%d" % fd, "rb") as f:
                    item["head"] = f.read(64).decode("latin1")
            except OSError:
                pass
        found.append(item)
    return found


def log(entry):
    if not LOG:
        return
    entry = dict(entry)
    entry["name"] = NAME
    entry["protocol"] = PROTOCOL
    entry["cwd"] = os.getcwd()
    entry["env_keys"] = sorted(os.environ.keys())
    if NAME == "mockfd":
        entry["fds"] = scan_inherited_fds()
    with open(LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")


def b64(data):
    return base64.b64encode(data).decode().rstrip("=")


def unb64(text):
    if "=" in text:
        raise ValueError("padding")
    return base64.b64decode(text + "=" * (-len(text) % 4))


def stanza_frame(typ, args=(), body=b""):
    enc = b64(body)
    lines = [enc[i:i + 64] for i in range(0, len(enc), 64)]
    if not enc or len(enc) % 64 == 0:
        lines.append("")
    out = "-> " + typ + ("" if not args else " " + " ".join(args)) + "\n"
    out += "\n".join(lines) + "\n"
    return out.encode()


def write_stanza(stream, typ, args=(), body=b""):
    stream.write(stanza_frame(typ, args, body))
    stream.flush()


def read_stanza(stream):
    line = stream.readline()
    if not line:
        return None
    if not line.endswith(b"\n") or not line.startswith(b"-> "):
        raise SystemExit(3)
    parts = line[3:-1].decode("ascii").split(" ")
    body = ""
    while True:
        ln = stream.readline()
        if not ln:
            raise SystemExit(3)
        text = ln[:-1].decode("ascii")
        body += text
        if len(text) < 64:
            break
    return parts[0], parts[1:], unb64(body)


def expect_ok(stream, allow_args=False, allow_body=False):
    s = read_stanza(stream)
    if s is None or s[0] != "ok" or (s[1] and not allow_args) or (s[2] and not allow_body):
        raise SystemExit(4)
    return s


def expect_type(stream, typ):
    s = read_stanza(stream)
    if s is None or s[0] != typ:
        raise SystemExit(6)
    return s


def bech_data(text):
    # Public key material of a Bech32 string, independent of HRP case.
    return text[text.rfind("1") + 1:-6].lower()


def phase1(stream):
    commands = []
    while True:
        s = read_stanza(stream)
        if s is None:
            raise SystemExit(5)
        commands.append(s)
        if s[0] == "done":
            return commands


def labels_for(name):
    if name == "mockpq":
        return ["postquantum"]
    if name == "mocklabel":
        return ["labelb", "labela"]
    if name == "mocklabelb":
        return ["labela", "labelb"]
    if name == "mocklabelsdiff":
        return ["labelc"]
    if name == "mockduplabels":
        return ["x", "x"]
    return []


def recipient_v1(stream):
    if NAME == "mocknoread":
        time.sleep(60)
        return
    cmds = phase1(stream)
    unknown = [c[0] for c in cmds if c[0] not in ("add-recipient", "add-identity", "wrap-file-key",
                                                  "extension-labels", "done")]
    log({"commands": [[c[0], c[1]] for c in cmds], "unknown": unknown})
    if NAME == "mockexit":
        sys.exit(1)
    if NAME == "mockhang":
        time.sleep(60)
        return
    if NAME == "mockbadproto":
        stream.write(b"this is not a stanza\n")
        stream.flush()
        stream.readline()
        return
    if NAME == "mockbigline":
        stream.write(b"-> " + b"a" * (1024 * 1024 + 64) + b"\n\n")
        stream.flush()
        try:
            stream.readline()
        except Exception:
            pass
        return
    if NAME == "mockerr":
        write_stanza(stream, "error", ["internal"], b"mock failure message")
        expect_ok(stream)
        return
    if NAME == "mockctrlerr":
        write_stanza(stream, "error", ["internal"], b"bad \xc2\x9b31m \xe2\x80\xae error")
        expect_ok(stream)
        return
    if NAME == "mockctrl":
        write_stanza(stream, "msg", [], b"caf\xc3\xa9 \x1b[31m \xc2\x9b31m \xe2\x80\xae RTL \xe2\x81\xa6 iso\tend")
        expect_ok(stream)
    if NAME == "mockstderr":
        sys.stderr.write("mock plugin diagnostic\n")
        sys.stderr.flush()
    if NAME == "mockunknown":
        write_stanza(stream, "vendor-unknown-command", ["meta"], b"opaque data")
        expect_type(stream, "unsupported")
    if NAME == "mockui":
        write_stanza(stream, "msg", [], b"mock message for user")
        expect_ok(stream)
        write_stanza(stream, "confirm", [b64(b"Yes"), b64(b"No")], b"Proceed?")
        r = expect_ok(stream, allow_args=True)
        if r[1] != ["yes"]:
            write_stanza(stream, "error", ["internal"], b"confirmation declined")
            expect_ok(stream)
            return
        write_stanza(stream, "request-secret", [], b"Enter mock PIN:")
        r = expect_ok(stream, allow_body=True)
        if r[2] != b"1234":
            write_stanza(stream, "error", ["internal"], b"incorrect mock PIN")
            expect_ok(stream)
            return
    labels = labels_for(NAME)
    if labels:
        write_stanza(stream, "labels", labels)
        expect_ok(stream)
    file_keys = [c[2] for c in cmds if c[0] == "wrap-file-key"]
    out = []
    for t, args, body in cmds:
        if t in ("add-recipient", "add-identity") and len(args) == 1:
            out.append((bech_data(args[0]), None))
    keys = [fk for fk in file_keys]
    if NAME == "mockbadstanza":
        # A plugin-generated stanza must still be structurally valid before
        # publication: scrypt with no arguments and a 16-byte body is invalid.
        write_stanza(stream, "recipient-stanza", ["0", "scrypt"], keys[0])
        expect_ok(stream)
        write_stanza(stream, "done")
        return
    if NAME == "mockscrypt":
        # Structurally valid scrypt stanza wrapping nothing real (test-only):
        # used to verify outgoing scrypt cost policy symmetry.
        write_stanza(stream, "recipient-stanza", ["0", "scrypt", b64(b"\x00" * 16), "18"], b"\x42" * 32)
        expect_ok(stream)
        write_stanza(stream, "done")
        return
    if NAME == "mockdrip":
        # Valid stanza, but emitted one byte at a time over several seconds so
        # an absolute deadline fires while per-poll deadlines would not.
        enc_recipient = out[0][0]
        frame = stanza_frame("recipient-stanza", ["0", "mock", enc_recipient, "0"], keys[0])
        for byte in frame:
            stream.write(bytes([byte]))
            stream.flush()
            time.sleep(0.05)
        expect_ok(stream)
        write_stanza(stream, "done")
        return
    for idx, (enc_recipient, _) in enumerate(out):
        for fk_index, fk in enumerate(keys):
            write_stanza(stream, "recipient-stanza", ["0", "mock", enc_recipient, str(fk_index)], fk)
            expect_ok(stream)
            if NAME == "mockmulti":
                write_stanza(stream, "recipient-stanza", ["0", "mock", enc_recipient, "second"], fk)
                expect_ok(stream)
    write_stanza(stream, "done")


def identity_v1(stream):
    if NAME == "mocknoread":
        time.sleep(60)
        return
    cmds = phase1(stream)
    unknown = [c[0] for c in cmds if c[0] not in ("add-identity", "recipient-stanza", "done")]
    log({"commands": [[c[0], c[1]] for c in cmds], "unknown": unknown})
    if NAME == "mockexit":
        sys.exit(1)
    if NAME == "mockhang":
        time.sleep(60)
        return
    if NAME == "mockbadproto":
        stream.write(b"garbage\n")
        stream.flush()
        try:
            stream.readline()
        except Exception:
            pass
        return
    if NAME == "mockerr":
        write_stanza(stream, "error", ["internal"], b"mock failure message")
        expect_ok(stream)
        return
    if NAME == "mockctrlerr":
        write_stanza(stream, "error", ["internal"], b"bad \xc2\x9b31m \xe2\x80\xae error")
        expect_ok(stream)
        return
    if NAME == "mockctrl":
        write_stanza(stream, "msg", [], b"caf\xc3\xa9 \x1b[31m \xc2\x9b31m \xe2\x80\xae RTL \xe2\x81\xa6 iso\tend")
        expect_ok(stream)
    identities = [c[1][0] for c in cmds if c[0] == "add-identity" and len(c[1]) == 1]
    stanzas = [(c[1], c[2]) for c in cmds if c[0] == "recipient-stanza"]
    if NAME == "mockstderr":
        sys.stderr.write("mock plugin diagnostic\n")
        sys.stderr.flush()
    if NAME == "mockunknown":
        write_stanza(stream, "vendor-unknown-command", [], b"")
        expect_type(stream, "unsupported")
    if NAME == "mockui":
        write_stanza(stream, "msg", [], b"mock decrypt message")
        expect_ok(stream)
        write_stanza(stream, "request-public", [], b"Enter mock token:")
        r = expect_ok(stream, allow_body=True)
        if r[2] != b"token":
            write_stanza(stream, "error", ["internal"], b"incorrect mock token")
            expect_ok(stream)
            return
    for ident in identities:
        wanted = bech_data(ident)
        for args, body in stanzas:
            if len(args) < 2 or args[0] != "0" or args[1] != "mock" or len(args) < 3:
                continue
            if args[2] != wanted:
                continue
            key = body
            if NAME == "mockwronglen":
                key = body[:15]
            write_stanza(stream, "file-key", ["0"], key)
            expect_ok(stream)
            if NAME == "mockdupkey":
                write_stanza(stream, "file-key", ["0"], body)
                expect_ok(stream)
            write_stanza(stream, "done")
            return
    write_stanza(stream, "done")


class Stdio:
    def readline(self):
        return sys.stdin.buffer.readline()

    def write(self, data):
        sys.stdout.buffer.write(data)

    def flush(self):
        sys.stdout.buffer.flush()


def main():
    stream = Stdio()
    if PROTOCOL == "recipient-v1":
        recipient_v1(stream)
    elif PROTOCOL == "identity-v1":
        identity_v1(stream)
    else:
        sys.exit(2)


if __name__ == "__main__":
    main()
