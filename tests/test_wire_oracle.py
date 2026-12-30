"""Independent Python byte-level check of C++ encryption; optional cryptography >= 48.
Not a substitute for testing the official age executable or an independent security audit.
"""
import base64
import hashlib
import hmac
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

EXE = Path(sys.argv[1]).resolve()
ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

def b32_key(text):
    digits = text.strip().lower().rsplit("1", 1)[1][:-6]
    bits = "".join(f"{ALPHABET.index(c):05b}" for c in digits)
    return bytes(int(bits[i:i+8], 2) for i in range(0, len(bits)-7, 8))

def b64(s):
    return base64.b64decode(s + b"=" * (-len(s) % 4), validate=True)

def mac(k, m):
    return hmac.digest(k, m, "sha256")

def hkdf(k, salt, info):
    return mac(mac(salt,k),info+b"\x01")

def hybrid(file_share, seed):
    expanded=hashlib.shake_256(seed).digest(96)
    q=mlkem.MLKEM768PrivateKey.from_seed_bytes(expanded[:64])
    x=x25519.X25519PrivateKey.from_private_bytes(expanded[64:])
    xp=x.public_key().public_bytes_raw()
    sx=x.exchange(x25519.X25519PublicKey.from_public_bytes(file_share[1088:]))
    sq=q.decapsulate(file_share[:1088])
    shared=hashlib.sha3_256(sq+sx+file_share[1088:]+xp+bytes.fromhex("5c2e2f2f5e5c")).digest()
    suite=b"HPKE"+bytes.fromhex("647a00010003")
    prefix=b"HPKE-v1"+suite
    ctx=b"\0"+mac(b"",prefix+b"psk_id_hash")+mac(b"",prefix+b"info_hash"+b"age-encryption.org/mlkem768x25519")
    secret=mac(shared,prefix+b"secret")
    def expand(label,n):
        return mac(secret,n.to_bytes(2,"big")+prefix+label+ctx+b"\x01")[:n]
    return expand(b"key",32),expand(b"base_nonce",12)

def oracle(blob,identity=None,password=None):
    header,body=blob.split(b"\n--- ",1)
    tag,payload=body.split(b"\n",1)
    lines=header.split(b"\n")
    assert lines[0]==b"age-encryption.org/v1"
    assert len(lines)==3
    kind,*args=lines[1].split()[1:]
    nonce=bytes(12)
    if kind==b"mlkem768x25519":
        key,nonce=hybrid(b64(args[0]),b32_key(identity))
    elif kind==b"X25519":
        enc=b64(args[0]); sk=x25519.X25519PrivateKey.from_private_bytes(b32_key(identity))
        key=hkdf(sk.exchange(x25519.X25519PublicKey.from_public_bytes(enc)),
                 enc+sk.public_key().public_bytes_raw(),b"age-encryption.org/v1/X25519")
    elif kind==b"scrypt":
        key=hashlib.scrypt(password,salt=b"age-encryption.org/v1/scrypt"+b64(args[0]),n=1<<int(args[1]),r=8,p=1,maxmem=512*1024*1024,dklen=32)
    else: raise AssertionError(kind)
    fk=ChaCha20Poly1305(key).decrypt(nonce,b64(lines[2]),None)
    assert hmac.compare_digest(b64(tag),mac(hkdf(fk,b"",b"header"),header+b"\n---"))
    salt,ct=payload[:16],payload[16:]
    aead=ChaCha20Poly1305(hkdf(fk,salt,b"payload"))
    chunks=[ct[i:i+65552] for i in range(0,len(ct),65552)]
    return b"".join(aead.decrypt(i.to_bytes(11,"big")+bytes([i==len(chunks)-1]),c,None) for i,c in enumerate(chunks))

with tempfile.TemporaryDirectory(dir=EXE.parent) as tmp:
    os.environ["TMPDIR"]=tmp
    def run(*args, data=b""):
        return subprocess.run([str(EXE),*map(str,args)],input=data,stdout=subprocess.PIPE,check=True).stdout
    plain=os.urandom(131073)
    for legacy in (False,True):
        path=Path(tmp)/("legacy" if legacy else "hybrid")
        run("keygen","-o",path,*(["--legacy"] if legacy else []))
        identity=path.read_text().splitlines()[-1]
        pub=run("recipient","-i",path).decode().strip()
        blob=run("encrypt","-r",pub,*(["--allow-legacy"] if legacy else []),data=plain)
        assert oracle(blob,identity)==plain
        print("PASS independent Python "+("X25519" if legacy else "X-Wing/HPKE")+" decrypt of C++ output")
    password=b"test-only-oracle-password"
    p=Path(tmp)/"password";p.write_bytes(password+b"\n")
    blob=run("encrypt","--passphrase-file",p,data=plain)
    assert oracle(blob,password=password)==plain
    print("PASS independent Python scrypt decrypt of C++ output")
