# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Builds conformance vectors for Arc's PQ Signature Verify precompile (0x1800000000000000000000000000000000000004,
IPQ.verifySlhDsaSha2128s(bytes vk, bytes message, bytes sig) returns (bool); circlefin/arc-node, Apache-2.0).

What the precompile does was read from its source (crates/pq-precompile/src/lib.rs at the arc-node commit given on
the command line): ABI call with selector; vk of 32 and sig of 7856 bytes, otherwise a revert "Invalid verifying key
length" / "Invalid signature length"; verification by the RustCrypto slh-dsa crate 0.2.0-rc.5 through the Verifier
trait, which is FIPS 205 slh_verify (external, pure) with an empty context; output abi.encode(bool); gas 230000 + 6 per
32-byte word of message on the verification path.

Every verdict is computed by two implementations: the Python package SLH-DSA 0.2.5 (verify_pure, ctx = b"") and a
small Rust program on slh-dsa 0.2.0-rc.5, the crate and version Arc pins. The build stops on any disagreement.

Usage: build_arc_slhdsa.py <ACVP SLH-DSA-keyGen-FIPS205 dir> <ACVP SLH-DSA-sigVer-FIPS205 dir> <rust verifier> <out dir>
                           <acvp commit> <arc-node commit>
"""
import hashlib
import json
import math
import os
import subprocess
import sys

from slhdsa import PublicKey, SecretKey, sha2_128s

VK_LEN, SIG_LEN, N = 32, 7856, 16
BASE_GAS, WORD_GAS = 230_000, 6
ERROR_SELECTOR = bytes.fromhex("08c379a0")


# ── Keccak-256 (the pre-SHA-3 padding), written here to compute the selector independently of the Rust side ──
def keccak256(data: bytes) -> bytes:
    rc = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
          0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
          0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
          0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
          0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
    rot = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
    m = 0xFFFFFFFFFFFFFFFF

    def f(a):
        for r in rc:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & m) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    s = rot[x][y]
                    b[y][(2 * x + 3 * y) % 5] = ((a[x][y] << s) | (a[x][y] >> (64 - s))) & m if s else a[x][y]
            a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= r
        return a
    rate = 136
    p = bytearray(data) + b"\x01"
    p += b"\x00" * (-len(p) % rate)
    p[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for i in range(0, len(p), rate):
        blk = p[i:i + rate]
        for j in range(rate // 8):
            x, y = j % 5, j // 5
            a[x][y] ^= int.from_bytes(blk[8 * j:8 * j + 8], "little")
        a = f(a)
    return b"".join(a[j % 5][j // 5].to_bytes(8, "little") for j in range(4))


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
SELECTOR = keccak256(b"verifySlhDsaSha2128s(bytes,bytes,bytes)")[:4]


def abi_bytes3(a: bytes, b: bytes, c: bytes) -> bytes:
    """abi.encode(bytes, bytes, bytes), canonical: three head offsets, then each tail as length || data padded."""
    tails, heads, off = b"", b"", 96
    for x in (a, b, c):
        t = len(x).to_bytes(32, "big") + x + b"\x00" * (-len(x) % 32)
        heads += off.to_bytes(32, "big")
        tails += t
        off += len(t)
    return heads + tails


def revert_data(msg: str) -> bytes:
    e = msg.encode()
    return ERROR_SELECTOR + (32).to_bytes(32, "big") + len(e).to_bytes(32, "big") + e + b"\x00" * (-len(e) % 32)


class Rust:
    def __init__(self, exe):
        self.exe = exe
        r = subprocess.run([exe], input="", capture_output=True, text=True, timeout=60)
        self.selector = r.stderr.split()[-1]

    def verify(self, triples):
        lines = "".join(f"{vk.hex()} {m.hex()} {s.hex()}\n" for vk, m, s in triples)
        r = subprocess.run([self.exe], input=lines, capture_output=True, text=True, timeout=3600, check=True)
        return r.stdout.split()


def check_selector(rust_selector):
    if rust_selector != SELECTOR.hex():
        raise SystemExit(f"selector: Rust {rust_selector} != Python {SELECTOR.hex()}")


def agree(py, r, want, name):
    """Stops the build unless the Rust answer is a verdict equal to the Python one, and to the case's label if any."""
    if r not in ("0", "1") or (r == "1") != py:
        raise SystemExit(f"DISAGREEMENT python={py} rust={r}: {name}")
    if want is not None and want != py:
        raise SystemExit(f"EXPECTATION python/rust={py}, case says {want}: {name}")


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main(keygen_dir, sigver_dir, rust_exe, out, acvp_commit, arc_commit):
    rust = Rust(rust_exe)
    check_selector(rust.selector)
    kp = load(os.path.join(keygen_dir, "prompt.json"))
    ke = {(g["tgId"], t["tcId"]): t for g in load(os.path.join(keygen_dir, "expectedResults.json"))["testGroups"]
          for t in g["tests"]}
    g = next(g for g in kp["testGroups"] if g["parameterSet"] == "SLH-DSA-SHA2-128s")
    key = ke[(g["tgId"], g["tests"][0]["tcId"])]
    sk = SecretKey.from_digest(bytes.fromhex(key["sk"]), sha2_128s)
    vk = bytes.fromhex(key["pk"])
    pk = PublicKey.from_digest(vk, sha2_128s)
    cases = []   # (name, source, vk, msg, sig, expected verdict or None for "compute", revert message or None)
    # 1. NIST ACVP sigVer: external, pure, empty context (the precompile's interface)
    sp = load(os.path.join(sigver_dir, "prompt.json"))
    se = {(g["tgId"], t["tcId"]): t["testPassed"] for g in load(os.path.join(sigver_dir, "expectedResults.json"))["testGroups"]
          for t in g["tests"]}
    for g2 in sp["testGroups"]:
        if g2["parameterSet"] != "SLH-DSA-SHA2-128s" or g2["signatureInterface"] != "external" or g2.get("preHash") != "pure":
            continue
        for t in g2["tests"]:
            if not t.get("context"):
                cases.append((f"acvp sigVer tg{g2['tgId']} tc{t['tcId']}", "NIST ACVP SLH-DSA-sigVer-FIPS205",
                              bytes.fromhex(t["pk"]), bytes.fromhex(t["message"]), bytes.fromhex(t["signature"]),
                              se[(g2["tgId"], t["tcId"])], None))
    # 2. valid signatures (deterministic signing: the bytes are the same on every run), messages around 32-byte words
    sigs = {}
    for n in (0, 1, 31, 32, 33, 63, 64, 65, 100, 1000):
        msg = bytes((i * 7 + n) % 256 for i in range(n))
        sigs[n] = (msg, sk.sign_pure(msg))
        cases.append((f"valid, message of {n} bytes", "generated", vk, msg, sigs[n][1], True, None))
    msg, sig = sigs[32]
    # 3. one bit flipped in each region of the signature (FIPS 205: R = n bytes, then the FORS signature, then the
    #    hypertree signature) and in each half of the key
    fors_len = 14 * 13 * N   # k (a+1) n for SHA2-128s: k = 14, a = 12
    for name, off in (("R (randomizer)", 0), ("first FORS byte", N), ("last FORS byte", N + fors_len - 1),
                      ("first hypertree byte", N + fors_len), ("middle hypertree byte", (N + fors_len + SIG_LEN) // 2),
                      ("last byte", SIG_LEN - 1)):
        b = bytearray(sig)
        b[off] ^= 1
        cases.append((f"bit flipped in the {name} (offset {off})", "generated", vk, msg, bytes(b), False, None))
    for name, off in (("PK.seed", 0), ("PK.root", N)):
        b = bytearray(vk)
        b[off] ^= 1
        cases.append((f"bit flipped in {name} of the key", "generated", bytes(b), msg, sig, False, None))
    cases.append(("message with one bit flipped", "generated", vk, bytes([msg[0] ^ 1]) + msg[1:], sig, False, None))
    cases.append(("signature of another message (empty)", "generated", vk, msg, sigs[0][1], False, None))
    # 4. interface confusion: signatures that are valid under ANOTHER FIPS 205 interface must not verify here
    cases.append(("signed with a non-empty context ('x')", "interface", vk, msg, sk.sign_pure(msg, ctx=b"x"), False, None))
    cases.append(("signed with the internal interface (slh_sign_internal, no 0x00 0x00 prefix)", "interface", vk, msg,
                  sk.sign(msg), False, None))
    cases.append(("signed with HashSLH-DSA (pre-hash SHA-256)", "interface", vk, msg,
                  sk.sign_hash(msg, prehash=lambda m: hashlib.sha256(m).digest()), False, None))
    # 5. lengths: the precompile reverts (it does not return false)
    for name, v, s, why in (("key of 31 bytes", vk[:31], sig, "Invalid verifying key length"),
                            ("key of 33 bytes", vk + b"\x00", sig, "Invalid verifying key length"),
                            ("signature of 7855 bytes", vk, sig[:-1], "Invalid signature length"),
                            ("signature of 7857 bytes", vk, sig + b"\x00", "Invalid signature length")):
        cases.append((name, "length", v, msg, s, None, why))
    # verdicts: Python and Rust on every case that reaches verification
    reach = [c for c in cases if c[6] is None]
    rs = rust.verify([(c[2], c[3], c[4]) for c in reach])
    vs, it = [], iter(rs)
    for name, src, v, m, s, want, why in cases:
        call = SELECTOR + abi_bytes3(v, m, s)
        if why is not None:
            vs.append({"name": name, "source": src, "calldata": call.hex(), "expected": "revert",
                       "revert_data": revert_data(why).hex(), "revert_reason": why})
            continue
        py = bool(PublicKey.from_digest(v, sha2_128s).verify_pure(m, s))
        agree(py, next(it), want, name)
        vs.append({"name": name, "source": src, "calldata": call.hex(), "expected": "return",
                   "return_data": (1 if py else 0).to_bytes(32, "big").hex(), "gas": BASE_GAS + WORD_GAS * math.ceil(len(m) / 32)})
    doc = {"system": "Arc PQ Signature Verify precompile", "address": "0x1800000000000000000000000000000000000004",
           "function": "verifySlhDsaSha2128s(bytes,bytes,bytes) returns (bool)", "selector": "0x" + SELECTOR.hex(),
           "scheme": "SLH-DSA-SHA2-128s, FIPS 205 slh_verify, external, pure, empty context",
           "sources": {"behaviour": f"circlefin/arc-node@{arc_commit} crates/pq-precompile/src/lib.rs",
                       "acvp": f"usnistgov/ACVP-Server@{acvp_commit} gen-val/json-files/SLH-DSA-{{keyGen,sigVer}}-FIPS205",
                       "key": f"ACVP SLH-DSA-keyGen-FIPS205, SLH-DSA-SHA2-128s, tcId {g['tests'][0]['tcId']}"},
           "checked_by": ["SLH-DSA 0.2.5 (Python)", "slh-dsa 0.2.0-rc.5 (Rust, the crate Arc pins)"],
           "notes": ["revert gas is not given: it is 200 from Arc's Zero9 hardfork and was different before it (lib.rs)"],
           "vectors": vs}
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "arc-slh-dsa-sha2-128s.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    print(json.dumps({"vectors": len(vs), "valid": sum(v.get("return_data", "").endswith("1") for v in vs),
                      "reverts": sum(v["expected"] == "revert" for v in vs), "selector": SELECTOR.hex()}))


if __name__ == "__main__":
    if len(sys.argv) != 7:
        raise SystemExit("usage: build_arc_slhdsa.py <ACVP SLH-DSA-keyGen-FIPS205 dir> <ACVP SLH-DSA-sigVer-FIPS205 dir> "
                         "<rust verifier> <out dir> <acvp commit> <arc-node commit>")
    main(*sys.argv[1:7])
