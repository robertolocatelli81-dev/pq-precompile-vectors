# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Builds the test vectors that the open note in the Test Cases of EIP-8355 ("Precompiles for ML-DSA Verification", ethereum/EIPs, Draft)
asks for: the NIST ACVP ML-DSA-sigVer-FIPS204 cases and the Wycheproof mldsa_{44,65,87}_verify cases with an empty
context, re-encoded as the precompile input pubkey || signature || message, plus the EVM-specific cases (empty
message, messages around 32-byte words, inputs one byte short of and one byte over the minimum).

The EVM cases are signed by dilithium-py with the deterministic variant of FIPS 204 (rnd = 0), from a key derived from a
fixed seed: every run writes the same bytes.

Every vector's expected output is COMPUTED with the semantics of EIP-8355 (fixed field lengths, FIPS 204 ML-DSA.Verify
with ctx = "") by two independent implementations, pyca/cryptography and dilithium-py, and compared with the label
of the source. Any disagreement is reported and stops the build.

Usage: build_eip8355.py <acvp ML-DSA-sigVer-FIPS204 dir> <wycheproof testvectors_v1 dir> <out dir> <acvp commit> <wycheproof commit>
"""
import hashlib
import json
import math
import os
import sys

from cryptography.hazmat.primitives.asymmetric import mldsa
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

PARAMS = {  # EIP-8355 "Sizes" and "Gas cost"
    "ML-DSA-44": dict(pk=1312, sig=2420, base=6500, addr="0x12", pyca=mldsa.MLDSA44PublicKey, priv=mldsa.MLDSA44PrivateKey, dpy=ML_DSA_44),
    "ML-DSA-65": dict(pk=1952, sig=3309, base=9000, addr="0x13", pyca=mldsa.MLDSA65PublicKey, priv=mldsa.MLDSA65PrivateKey, dpy=ML_DSA_65),
    "ML-DSA-87": dict(pk=2592, sig=4627, base=13500, addr="0x14", pyca=mldsa.MLDSA87PublicKey, priv=mldsa.MLDSA87PrivateKey, dpy=ML_DSA_87),
}
OK, FAIL = "00" * 31 + "01", "00" * 32


def gas(p, L):
    return p["base"] + 6 * math.ceil(max(0, L - p["pk"] - p["sig"]) / 32)


def precompile(p, data: bytes):
    """EIP-8355 Semantics, twice: (pyca, dilithium-py) verdicts on the parsed fields; a too-short input fails."""
    if len(data) < p["pk"] + p["sig"]:
        return False, False
    pk, sig, msg = data[:p["pk"]], data[p["pk"]:p["pk"] + p["sig"]], data[p["pk"] + p["sig"]:]
    try:
        p["pyca"].from_public_bytes(pk).verify(sig, msg, b"")
        a = True
    except Exception:
        a = False
    try:
        b = bool(p["dpy"].verify(pk, msg, sig, ctx=b""))
    except Exception:
        b = False
    return a, b


def vector(p, name, source, data: bytes, label):
    a, b = precompile(p, data)
    if a != b:
        raise SystemExit(f"DISAGREEMENT pyca={a} dilithium-py={b}: {name}")
    if label is not None and label != a:
        raise SystemExit(f"LABEL MISMATCH source says {label}, both implementations say {a}: {name}")
    return {"name": name, "source": source, "input": data.hex(), "input_sha256": hashlib.sha256(data).hexdigest(),
            "expected": OK if a else FAIL, "gas": gas(p, len(data))}


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


# positive control inside the build: the encoder must reproduce the two cases EIP-8355 publishes (Test Cases, cases 1
# and 2: Wycheproof mldsa_44 group 1, tcId 1 and 8), by the SHA-256 of the input, the output and the gas
PUBLISHED = {1: ("872ee5f073e71700e7f355e5e086cf380127390a6b5d0cc3e5912f42db4f25ae", OK, 6506),
             8: ("56d2be7f5895ade316de20f76b4fa7138f8e232fd59fda6ba5faf879ed63b0cd", FAIL, 6506)}


def check_published(vs):
    for tc, want in PUBLISHED.items():
        got = [(v["input_sha256"], v["expected"], v["gas"]) for v in vs if v["name"].startswith(f"wycheproof tc{tc} ")]
        if got != [want]:
            raise SystemExit(f"PUBLISHED CASE tcId {tc}: EIP-8355 gives {want}, this build gives {got}")


def main(acvp_dir, wyche_dir, out, acvp_commit, wyche_commit):
    prompt = load(os.path.join(acvp_dir, "prompt.json"))
    expected = {(g["tgId"], t["tcId"]): t["testPassed"]
                for g in load(os.path.join(acvp_dir, "expectedResults.json"))["testGroups"] for t in g["tests"]}
    os.makedirs(out, exist_ok=True)
    summary = {}
    for ps, p in PARAMS.items():
        vs, skipped = [], {"acvp_nonempty_context": 0, "acvp_prehash_or_internal": 0, "wycheproof_context": 0}
        for g in prompt["testGroups"]:
            if g["parameterSet"] != ps:
                continue
            for t in g["tests"]:
                if g["signatureInterface"] != "external" or g.get("preHash") != "pure":
                    skipped["acvp_prehash_or_internal"] += 1
                    continue
                if t.get("context"):
                    skipped["acvp_nonempty_context"] += 1
                    continue
                data = bytes.fromhex(t["pk"]) + bytes.fromhex(t["signature"]) + bytes.fromhex(t["message"])
                vs.append(vector(p, f"acvp tg{g['tgId']} tc{t['tcId']}", "NIST ACVP ML-DSA-sigVer-FIPS204", data,
                                 expected[(g["tgId"], t["tcId"])]))
        w = load(os.path.join(wyche_dir, f"mldsa_{ps[-2:]}_verify_test.json"))
        for g in w["testGroups"]:
            pk = bytes.fromhex(g["publicKey"])
            for t in g["tests"]:
                if t.get("ctx"):
                    skipped["wycheproof_context"] += 1
                    continue
                sig, msg = bytes.fromhex(t["sig"]), bytes.fromhex(t["msg"])
                exact = len(pk) == p["pk"] and len(sig) == p["sig"]
                # a key or signature of another length is a different reading of the same bytes here: its expected
                # output is computed with EIP-8355's fixed lengths, not taken from the label
                label = (t["result"] == "valid") if exact else None
                vs.append(vector(p, f"wycheproof tc{t['tcId']} {t.get('comment', '')}".strip(),
                                 "Wycheproof " + ",".join(t.get("flags", [])) + ("" if exact else " (lengths reinterpreted)"),
                                 pk + sig + msg, label))
        if ps == "ML-DSA-44":
            check_published(vs)
        # EVM-specific cases listed in that note: one key from a fixed seed, deterministic signing (dilithium-py); the
        # public key must be the one pyca/cryptography derives from the same seed
        seed = hashlib.sha256(f"eip-8355 vectors {ps}".encode()).digest()
        pk, sk = p["dpy"].key_derive(seed)
        if pk != p["priv"].from_seed_bytes(seed).public_key().public_bytes_raw():
            raise SystemExit(f"KEY DERIVATION differs between the two implementations: {ps}")

        def sign(m):
            return p["dpy"].sign(sk, m, ctx=b"", deterministic=True)
        for n in (0, 1, 31, 32, 33, 63, 64, 65):
            msg = bytes(range(n))
            sig = sign(msg)
            vs.append(vector(p, f"evm message of {n} bytes", "EVM case", pk + sig + msg, True))
            bad = bytearray(sig)
            bad[0] ^= 1
            vs.append(vector(p, f"evm message of {n} bytes, first byte of c~ flipped", "EVM case", pk + bytes(bad) + msg, False))
        sig0 = sign(b"")
        vs.append(vector(p, "evm input one byte short of the minimum", "EVM case", (pk + sig0)[:-1], False))
        sig1 = sign(b"\xff")   # another message than the 1-byte case above, so that the input is not a repetition of it
        vs.append(vector(p, "evm input one byte over the minimum (1-byte message)", "EVM case", pk + sig1 + b"\xff", True))
        vs.append(vector(p, "evm empty input", "EVM case", b"", False))
        doc = {"eip": "EIP-8355", "precompile": ps, "address": p["addr"], "context": "empty (ctx = \"\")",
               "sources": {"acvp": f"usnistgov/ACVP-Server@{acvp_commit} gen-val/json-files/ML-DSA-sigVer-FIPS204",
                           "wycheproof": f"C2SP/wycheproof@{wyche_commit} testvectors_v1/mldsa_{ps[-2:]}_verify_test.json"},
               "checked_by": ["pyca/cryptography", "dilithium-py"], "skipped": skipped, "vectors": vs}
        with open(os.path.join(out, f"{ps.lower()}.json"), "w", encoding="utf-8", newline="\n") as f:
            json.dump(doc, f, indent=1)
            f.write("\n")
        summary[ps] = {"vectors": len(vs), "valid": sum(v["expected"] == OK for v in vs), "skipped": skipped,
                       "by_source": {s: sum(v["source"].startswith(s) for v in vs) for s in ("NIST", "Wycheproof", "EVM")}}
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    if len(sys.argv) != 6:
        raise SystemExit("usage: build_eip8355.py <acvp ML-DSA-sigVer-FIPS204 dir> <wycheproof testvectors_v1 dir> <out dir> "
                         "<acvp commit> <wycheproof commit>")
    main(*sys.argv[1:6])
