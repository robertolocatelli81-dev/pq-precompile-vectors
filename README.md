# pq-precompile-vectors

Test vectors for post-quantum signature verification precompiles, re-encoded in the exact input layout each proposal
defines, with the expected output computed by two independent implementations.

## EIP-8355 — Precompiles for ML-DSA Verification

[EIP-8355](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8355.md) (Draft, read 2026-12-06 at its commit
54e1f09) ends its Test Cases with a note asking, before Last Call, for the NIST ACVP `ML-DSA-sigVer-FIPS204` set and the
Wycheproof `mldsa_{44,65,87}_verify` sets re-encoded into the precompile layout, without the cases that carry a context,
plus EVM-specific cases. `vectors/eip-8355/` holds them:

| File | Precompile | Vectors | Expected valid | ACVP | Wycheproof | EVM cases |
|---|---|---|---|---|---|---|
| `ml-dsa-44.json` | `0x12` | 194 | 84 | 2 | 173 | 19 |
| `ml-dsa-65.json` | `0x13` | 223 | 86 | 1 | 203 | 19 |
| `ml-dsa-87.json` | `0x14` | 254 | 78 | 1 | 234 | 19 |

Each vector: `input` (hex, `pubkey || signature || message`), `input_sha256`, `expected` (the 32-byte output,
`0x00..01` or `0x00..00`) and `gas` (`BASE + 6 * ceil(max(0, L − PK_LEN − SIG_LEN) / 32)`).

How they were made (`tools/build_eip8355.py`):

- every input is parsed with EIP-8355's fixed field lengths and verified with FIPS 204 `ML-DSA.Verify` and an empty
  context by **pyca/cryptography 50.0.2** and by **dilithium-py 1.5.1** (pure Python, another author); the build stops
  on any disagreement between them, and on any disagreement with the label of the source;
- Wycheproof cases whose key or signature has another length become, in this layout, another reading of the same
  bytes: their expected output is computed with EIP-8355's lengths, not copied from the label;
- EVM cases: messages of 0, 1, 31, 32, 33, 63, 64 and 65 bytes, valid and with one bit of `c~` flipped; an input one
  byte short of the minimum; one byte over it; the empty input. Their signatures are hedged: the bytes are recorded.

Measured on 2026-12-06:

- 671 vectors, 0 disagreements between the two implementations, 0 disagreements with the source labels;
- positive controls: the encoder reproduces the SHA-256 of EIP-8355's published cases 1 and 2 (Wycheproof group 1,
  tcId 1 and 8: inputs `872ee5f0…25ae` and `56d2be7f…b0cd`, gas 6506); with dilithium-py given a wrong context the
  build stops at the first vector;
- of the ACVP `ML-DSA-sigVer-FIPS204` external pure cases, only 4 of 45 carry an empty context, so the ACVP set
  contributes 4 vectors in all; Wycheproof contributes the malformed-encoding classes (invalid hint encoding,
  infinity-norm violation, zero public key) that EIP-8355's Semantics names;
- 4 inputs appear twice: a Wycheproof case without a context and the same case with an explicitly empty context encode
  the same bytes here (for example tcId 1 and tcId 2).

## EIP-8051 — the pseudocode does not verify the EIP's own test vectors

[EIP-8051](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8051.md) (Draft; text last changed 2026-02-06,
commit 1ccf659) gives `VERIFY_MLDSA` with `μ = shake_256(tr+message).extract(64)`: the FIPS 204 internal verification
(Algorithm 8) on the bare message. Its test file `assets/eip-8051/mldsa_nist.rsp` (git blob 58d229c) holds 100
ML-DSA-44 signatures made with the external interface (Algorithm 3, M′ = 0x00 ‖ len(ctx) ‖ ctx ‖ M) and an empty
context. Measured on 2026-12-06 with `tools/check_eip8051.py`:

| Reading | pyca/cryptography 50.0.2 | dilithium-py 1.5.1 |
|---|---|---|
| FIPS 204 Algorithm 3, empty context | 100 of 100 | 100 of 100 |
| Algorithm 8 on the bare message (the EIP's pseudocode) | — | 0 of 100 |
| Positive control: one signature byte flipped, accepted | — | 0 of 100 |

An implementation written from the pseudocode rejects every vector the EIP points to; written to FIPS 204's external
interface, it accepts them. Either the pseudocode or the vectors would need to change for the two to agree.

## Arc — PQ Signature Verify precompile (USDC's chain, Circle)

`vectors/arc/arc-slh-dsa-sha2-128s.json`: 28 calls to `0x1800000000000000000000000000000000000004`,
`verifySlhDsaSha2128s(bytes vk, bytes message, bytes sig) returns (bool)`, selector `0xbf4db8ba`, as calldata with
the expected return data, or the expected revert data and reason.

What the precompile does was read from its source, circlefin/arc-node (Apache-2.0) at commit 69280c0,
`crates/pq-precompile/src/lib.rs`: a key of 32 and a signature of 7856 bytes, otherwise a revert ("Invalid verifying key
length", "Invalid signature length"), not a `false`; verification by the RustCrypto `slh-dsa` crate 0.2.0-rc.5 (the
checksum of the downloaded crate equals the one in arc-node's Cargo.lock) through its `Verifier` trait, which is FIPS
205 `slh_verify`, external, pure, with an empty context; gas 230 000 + 6 per 32-byte word of message.

Vectors: the only NIST ACVP `SLH-DSA-sigVer-FIPS205` case for SHA2-128s with the external pure interface and an empty
context (1 of 42 SHA2-128s cases: 13 carry a context, 14 are pre-hash, 14 internal); 10 valid signatures (messages of 0,
1, 31, 32, 33, 63, 64, 65, 100, 1000 bytes; key from ACVP SLH-DSA-keyGen-FIPS205; deterministic signing, so every run
gives the same bytes); one bit flipped in R, in the FORS and hypertree parts and in each half of the key; signatures
made under another FIPS 205 interface (a non-empty context, the internal interface, HashSLH-DSA with SHA-256), which
must not verify; four wrong lengths. Every verdict is computed by the Python package SLH-DSA 0.2.5 and by a Rust
program on slh-dsa 0.2.0-rc.5, which agree on all 24 that reach verification; the selector is computed by both
(Keccak-256 written in `tools/build_arc_slhdsa.py`, and the `sha3` crate). With the Python side given a wrong context
the build stops at the first valid vector.

Measured against Arc mainnet on 2026-12-06 (`tools/check_arc_rpc.py`, read-only `eth_call` to Circle's public
endpoint `https://rpc.mainnet.arc.io`, no transaction): the node returns the expected return data or revert data for
28 of 28 vectors; an empty call reverts with "Input too short", as the source says. Positive control: with one expected
value flipped, the check reports that vector as a difference. Gas was not measured on the node.

## Reproduce

```
python3 -m venv v && v/bin/pip install cryptography==50.0.2 dilithium-py==1.5.1
v/bin/python tools/build_eip8355.py <ACVP-Server>/gen-val/json-files/ML-DSA-sigVer-FIPS204 <wycheproof>/testvectors_v1 out <acvp commit> <wycheproof commit>
```

ACVP-Server at c719d09ba78c58c8a2083f0967c23fafb2e088bc, Wycheproof at c0cfeee0654850a5f407628a00381e6e685227cd.
Arc: `tools/build_arc_slhdsa.py <ACVP SLH-DSA-keyGen-FIPS205> <ACVP SLH-DSA-sigVer-FIPS205> <rust verifier> out <acvp commit> <arc-node commit>`,
with the Python package SLH-DSA 0.2.5 (LGPL-3.0, used as a tool, not included) and a Rust verifier built on slh-dsa 0.2.0-rc.5 (`tools/rsverify/`).
The EVM cases are re-signed on every run (hedged signing), so their bytes differ from run to run; every other vector
is the same.

## Sources and credits

NIST ACVP-Server and Project Wycheproof: see NOTICE. EIP-8355 is by its authors (see its header).

## License

Code: Apache-2.0. Vectors: derived from NIST ACVP (NIST notice in NOTICE) and Wycheproof (Apache-2.0).
