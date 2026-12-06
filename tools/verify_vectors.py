# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Checks the committed vectors without rebuilding them and without the network. It shares no code with the builders.

  verify_vectors.py eip8355 <vectors/eip-8355 dir>          needs cryptography and dilithium-py
  verify_vectors.py arc <arc-slh-dsa-sha2-128s.json> [rust verifier]   needs the Python package SLH-DSA

eip8355: for every vector the SHA-256 of the input, the gas formula, and the expected output recomputed by both
implementations with EIP-8355's fixed field lengths and an empty context; the two cases EIP-8355 publishes.
arc: the calldata decoded as canonical abi.encode(bytes, bytes, bytes) after the selector; return data and gas, or the
revert data that the lengths call for; the verdict by the Python package and, when given, by the Rust verifier.
Prints the counts and exits 1 on the first difference."""
import collections
import hashlib
import json
import os
import subprocess
import sys

OK, FAIL = "00" * 31 + "01", "00" * 32
EIP8355 = {"44": (1312, 2420, 6500, "0x12"), "65": (1952, 3309, 9000, "0x13"), "87": (2592, 4627, 13500, "0x14")}
PUBLISHED = {("44", "872ee5f073e71700e7f355e5e086cf380127390a6b5d0cc3e5912f42db4f25ae"): (OK, 6506),
             ("44", "56d2be7f5895ade316de20f76b4fa7138f8e232fd59fda6ba5faf879ed63b0cd"): (FAIL, 6506)}


class Mismatch(Exception):
    pass


def need(cond, what):
    if not cond:
        raise Mismatch(what)


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def eip8355_gas(base, pk_len, sig_len, length):
    return base + 6 * -(-max(0, length - pk_len - sig_len) // 32)


def eip8355_file(k, doc, verifiers):
    """verifiers: functions (pk, sig, msg) -> bool. Returns counts; raises Mismatch."""
    pk_len, sig_len, base, addr = EIP8355[k]
    need(doc.get("address") == addr and doc.get("precompile") == "ML-DSA-" + k, f"ml-dsa-{k}: address or precompile")
    c = collections.Counter()
    seen = set()
    published = set()
    for v in doc["vectors"]:
        name = f"ml-dsa-{k}: {v.get('name')}"
        need(set(v) == {"name", "source", "input", "input_sha256", "expected", "gas"}, name + ": fields")
        data = bytes.fromhex(v["input"])
        need(v["input"] == data.hex(), name + ": input is not lower-case hex")
        need(hashlib.sha256(data).hexdigest() == v["input_sha256"], name + ": input_sha256")
        need(v["gas"] == eip8355_gas(base, pk_len, sig_len, len(data)), name + ": gas")
        need(v["expected"] in (OK, FAIL), name + ": expected is not one of the two 32-byte outputs")
        want = v["expected"] == OK
        if len(data) < pk_len + sig_len:
            got = [False] * len(verifiers)
        else:
            got = [f(data[:pk_len], data[pk_len:pk_len + sig_len], data[pk_len + sig_len:]) for f in verifiers]
        need(all(g == want for g in got), f"{name}: expected {want}, implementations say {got}")
        if (k, v["input_sha256"]) in PUBLISHED:
            need((v["expected"], v["gas"]) == PUBLISHED[(k, v["input_sha256"])], name + ": differs from the case EIP-8355 publishes")
            published.add(v["input_sha256"])
        c["vectors"] += 1
        c["valid"] += want
        c["distinct"] += v["input"] not in seen
        seen.add(v["input"])
        c[v["source"].split()[0]] += 1
    need(len(published) == sum(1 for p in PUBLISHED if p[0] == k), f"ml-dsa-{k}: the cases EIP-8355 publishes are missing")
    return c


def eip8355(vdir):
    from cryptography.hazmat.primitives.asymmetric import mldsa
    from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
    impl = {"44": (mldsa.MLDSA44PublicKey, ML_DSA_44), "65": (mldsa.MLDSA65PublicKey, ML_DSA_65), "87": (mldsa.MLDSA87PublicKey, ML_DSA_87)}
    total = collections.Counter()
    for k in EIP8355:
        pyca_cls, dpy = impl[k]

        def pyca(pk, sig, msg, cls=pyca_cls):
            try:
                cls.from_public_bytes(pk).verify(sig, msg, b"")
                return True
            except Exception:
                return False

        def dilithium(pk, sig, msg, d=dpy):
            try:
                return bool(d.verify(pk, msg, sig, ctx=b""))
            except Exception:
                return False
        c = eip8355_file(k, load(os.path.join(vdir, f"ml-dsa-{k}.json")), [pyca, dilithium])
        print(f"ml-dsa-{k}: {dict(c)}")
        total.update(c)
    print(f"eip-8355: {total['vectors']} vectors, {total['valid']} expected valid, 0 differences")


def abi_decode_bytes3(b):
    """The three byte strings of a canonical abi.encode(bytes, bytes, bytes); raises Mismatch on any other encoding."""
    out, end = [], 96
    for i in range(3):
        need(int.from_bytes(b[32 * i:32 * i + 32], "big") == end, "ABI: offset is not the canonical one")
        n = int.from_bytes(b[end:end + 32], "big")
        x, pad = b[end + 32:end + 32 + n], b[end + 32 + n:end + 32 + n + (-n % 32)]
        need(len(x) == n and pad == bytes(-n % 32), "ABI: length or padding")
        out.append(x)
        end += 32 + n + (-n % 32)
    need(end == len(b), "ABI: trailing bytes")
    return out


def arc_revert(reason):
    e = reason.encode()
    return (bytes.fromhex("08c379a0") + (32).to_bytes(32, "big") + len(e).to_bytes(32, "big") + e + bytes(-len(e) % 32)).hex()


def arc_file(doc, verifiers):
    """verifiers: functions (vk, msg, sig) -> bool, called only with a 32-byte key and a 7856-byte signature."""
    need(doc.get("address") == "0x1800000000000000000000000000000000000004" and doc.get("selector") == "0xbf4db8ba", "arc: address or selector")
    c = collections.Counter()
    for v in doc["vectors"]:
        name = "arc: " + str(v.get("name"))
        call = bytes.fromhex(v["calldata"])
        need(call[:4].hex() == "bf4db8ba", name + ": selector")
        try:
            vk, msg, sig = abi_decode_bytes3(call[4:])
        except Mismatch as e:
            raise Mismatch(f"{name}: {e}") from None
        why = "Invalid verifying key length" if len(vk) != 32 else "Invalid signature length" if len(sig) != 7856 else None
        if why:
            need(v.get("expected") == "revert" and v.get("revert_reason") == why and v.get("revert_data") == arc_revert(why), name + ": revert")
            c["reverts"] += 1
            continue
        got = [f(vk, msg, sig) for f in verifiers]
        need(v.get("expected") == "return" and v.get("return_data") in ("%064x" % 0, "%064x" % 1), name + ": return data")
        want = v["return_data"] == "%064x" % 1
        need(all(g == want for g in got), f"{name}: expected {want}, implementations say {got}")
        need(v.get("gas") == 230_000 + 6 * -(-len(msg) // 32), name + ": gas")
        c["true" if want else "false"] += 1
    need(len({v["calldata"] for v in doc["vectors"]}) == len(doc["vectors"]), "arc: repeated calldata")
    return c


def arc(path, rust=None):
    from slhdsa import PublicKey, sha2_128s
    doc = load(path)

    def python(vk, msg, sig):
        return bool(PublicKey.from_digest(vk, sha2_128s).verify_pure(msg, sig))
    verifiers = [python]
    if rust:
        cache = {}

        def rs(vk, msg, sig):
            key = (vk, msg, sig)
            if key not in cache:
                r = subprocess.run([rust], input=f"{vk.hex()} {msg.hex()} {sig.hex()}\n", capture_output=True, text=True, check=True, timeout=600)
                need(r.stdout.strip() in ("0", "1"), "rust verifier: unexpected answer " + r.stdout.strip()[:20])
                cache[key] = r.stdout.strip() == "1"
            return cache[key]
        verifiers.append(rs)
    c = arc_file(doc, verifiers)
    print(f"arc: {len(doc['vectors'])} vectors {dict(c)}, checked by {len(verifiers)} implementation(s), 0 differences")


def main(argv):
    try:
        if len(argv) == 3 and argv[1] == "eip8355":
            eip8355(argv[2])
        elif len(argv) in (3, 4) and argv[1] == "arc":
            arc(*argv[2:])
        else:
            print("usage: verify_vectors.py eip8355 <vectors/eip-8355 dir> | arc <arc json> [rust verifier]", file=sys.stderr)
            return 2
    except Mismatch as e:
        print("DIFFERENCE:", e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
