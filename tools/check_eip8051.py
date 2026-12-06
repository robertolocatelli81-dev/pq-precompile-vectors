# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""EIP-8051 (ethereum/EIPs, Draft): its VERIFY_MLDSA pseudocode computes mu = SHAKE256(tr || message), the FIPS 204
internal verification (Algorithm 8) on the bare message; its test file mldsa_nist.rsp holds signatures made with the
external interface (Algorithm 3, M' = 0x00 || len(ctx) || ctx || M) and an empty context. This script counts, over
that file, the signatures that verify under each reading, with two implementations.
Usage: check_eip8051.py <mldsa_nist.rsp>"""
import sys

from cryptography.hazmat.primitives.asymmetric import mldsa
from dilithium_py.ml_dsa import ML_DSA_44


def records(path):
    cur = {}
    for line in open(path):
        if "=" in line:
            k, v = (x.strip() for x in line.split("=", 1))
            cur[k] = v
            if k == "sm":
                yield cur
                cur = {}


def pyca(pk, msg, sig):
    try:
        mldsa.MLDSA44PublicKey.from_public_bytes(pk).verify(sig, msg, b"")
        return True
    except Exception:
        return False


def main(path):
    n = ext_d = ext_p = internal = flipped = 0
    for r in records(path):
        pk, msg, sm = bytes.fromhex(r["pk"]), bytes.fromhex(r["msg"]), bytes.fromhex(r["sm"])
        assert sm.endswith(msg) and int(r["mlen"]) == len(msg)
        sig = sm[:-len(msg)]
        n += 1
        ext_d += ML_DSA_44.verify(pk, msg, sig, ctx=b"")
        ext_p += pyca(pk, msg, sig)
        internal += ML_DSA_44._verify_internal(pk, msg, sig)       # the EIP's pseudocode: mu = H(tr || message)
        bad = bytearray(sig)
        bad[5] ^= 1
        flipped += ML_DSA_44.verify(pk, msg, bytes(bad), ctx=b"")
    print(f"records {n}")
    print(f"FIPS 204 Algorithm 3, empty context: dilithium-py {ext_d}, pyca/cryptography {ext_p}")
    print(f"FIPS 204 Algorithm 8 on the bare message (the EIP pseudocode): {internal}")
    print(f"positive control, one byte of the signature flipped, accepted: {flipped}")


if __name__ == "__main__":
    main(sys.argv[1])
