# pq-precompile-vectors

Test vectors for post-quantum signature verification precompiles, re-encoded in the exact input layout each proposal
defines, with the expected output computed by two independent implementations.

## EIP-8355 — Precompiles for ML-DSA Verification

[EIP-8355](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8355.md) (Draft; text read 2026-12-06 at commit
54e1f09) ends its Test Cases with a `TODO before Last Call` comment in the source (it is not shown on the rendered
page) asking for the NIST ACVP `ML-DSA-sigVer-FIPS204` set and the Wycheproof `mldsa_{44,65,87}_verify` sets
re-encoded into the precompile layout, without the cases that carry a non-empty context, plus EVM-specific cases.
`vectors/eip-8355/` holds them:

| File | Precompile | Vectors | Distinct inputs | Expected valid | ACVP | Wycheproof | EVM cases |
|---|---|---|---|---|---|---|---|
| `ml-dsa-44.json` | `0x12` | 194 | 189 | 84 | 2 | 173 | 19 |
| `ml-dsa-65.json` | `0x13` | 223 | 216 | 86 | 1 | 203 | 19 |
| `ml-dsa-87.json` | `0x14` | 254 | 246 | 78 | 1 | 234 | 19 |

Each vector: `input` (hex, `pubkey || signature || message`), `input_sha256`, `expected` (the 32-byte output,
`0x00..01` or `0x00..00`) and `gas` (`BASE + 6 * ceil(max(0, L − PK_LEN − SIG_LEN) / 32)`).

What EIP-8355 already has: its `assets/eip-8355/test-vectors.json` holds 60 vectors since commit 542e62e
(2026-11-07, ethereum/EIPs#12610): 59 Wycheproof cases over the three parameter sets and one short input. Run through
the same two implementations here on 2026-12-06, the 60 expected outputs and the 60 gas values are confirmed, 60 of
60. 50 of them are also in this set; the other 10 are the short input and 9 Wycheproof cases about the context (a
non-empty context, a context too long, a 256-byte context; expected `0x00..00`), which this set leaves out as the
comment asks.

How the vectors were made (`tools/build_eip8355.py`):

- every input is parsed with EIP-8355's fixed field lengths and verified with FIPS 204 `ML-DSA.Verify` and an empty
  context by **pyca/cryptography 50.0.2** and by **dilithium-py 1.5.1** (pure Python, another author); the build stops
  on any disagreement between them, and on any disagreement with the label of the source;
- Wycheproof cases whose key or signature has another length (7 per parameter set) become, in this layout, another
  reading of the same bytes: their expected output is computed with EIP-8355's lengths, not copied from the label (all
  21 come out as `0x00..00`);
- EVM cases: messages of 0, 1, 31, 32, 33, 63, 64 and 65 bytes, valid and with one bit of `c~` flipped; an input one
  byte short of the minimum; one byte over it; the empty input. They are signed by dilithium-py with the deterministic
  variant of FIPS 204, from a key derived from a fixed seed (pyca/cryptography derives the same public key), so the
  build writes the same bytes on every run.

Measured on 2026-12-06:

- 671 vectors, 0 disagreements between the two implementations, 0 disagreements with the source labels;
- positive controls: the build checks that its encoder reproduces the two cases EIP-8355 publishes (Wycheproof group
  1, tcId 1 and 8: inputs with SHA-256 `872ee5f0…25ae` and `56d2be7f…b0cd`, gas 6506) and stops otherwise; with
  dilithium-py given a wrong context the build stops at the first vector; `tests/test_tools.py` changes one expected
  output and one gas value in a copy of the vectors and requires `tools/verify_vectors.py` to report each;
- of the 45 ACVP `ML-DSA-sigVer-FIPS204` cases with the external pure interface, only 4 carry an empty context, so the
  ACVP set contributes 4 vectors in all; Wycheproof contributes the malformed-encoding classes that EIP-8355's
  Semantics names (its flags `InvalidHintsEncoding` and `InfinityNormViolation`) and others it does not name (for
  example `ZeroPublicKey`);
- 649 of the 671 inputs are distinct. 17 inputs appear more than once inside a file (4, 7 and 6: Wycheproof uses the
  same key, message and signature in several of its cases; one of them per file is the case without a context and the
  same case with an explicitly empty context, tcId 1 and tcId 2), and the empty input is in all three files.

## EIP-8051 — the pseudocode does not verify the EIP's own test vectors

[EIP-8051](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8051.md) (Draft; text last changed 2026-02-06,
commit 1ccf659) gives `VERIFY_MLDSA` with `μ = shake_256(tr+message).extract(64)` and says it "follows Algorithm 8
of FIPS-204": the internal verification, on the message as given. Its test file `assets/eip-8051/mldsa_nist.rsp`
(git blob 58d229c) holds 100 ML-DSA-44 signatures that verify with the external interface (Algorithm 3,
M′ = 0x00 ‖ len(ctx) ‖ ctx ‖ M) and an empty context. Measured on 2026-12-06 with `tools/check_eip8051.py`:

| Reading | pyca/cryptography 50.0.2 | dilithium-py 1.5.1 |
|---|---|---|
| FIPS 204 Algorithm 3, empty context | 100 of 100 | 100 of 100 |
| Algorithm 8 on the message of the file (the EIP's pseudocode, read literally) | — | 0 of 100 |
| Algorithm 8 on 0x00 ‖ 0x00 ‖ message | — | 100 of 100 |
| Positive control: one signature byte flipped, accepted | — | 0 of 100 |
| Positive control: Algorithm 8 accepts a signature made with the internal interface | — | yes |

An implementation written from the pseudocode, fed the `msg` field of the file, rejects every vector; it accepts them
when the two bytes 0x00 0x00 are put before the message, which is FIPS 204's external interface with an empty context.
The EIP does not say who adds those two bytes. Two more things a reader of the file meets: its messages are 33 to 3300
bytes long, while the precompile's input has "32 bytes for the message", and its public keys are the 1312-byte FIPS 204
encoding, while the precompile takes a 20512-byte expanded key.

## Arc — PQ Signature Verify precompile (USDC's chain, Circle)

`vectors/arc/arc-slh-dsa-sha2-128s.json`: 28 calls to `0x1800000000000000000000000000000000000004`,
`verifySlhDsaSha2128s(bytes vk, bytes message, bytes sig) returns (bool)`, selector `0xbf4db8ba`, as calldata with
the expected return data, or the expected revert data and reason.

What the precompile does was read from its source, circlefin/arc-node (Apache-2.0) at commit 69280c0,
`crates/pq-precompile/src/lib.rs`: a key of 32 and a signature of 7856 bytes, otherwise a revert ("Invalid verifying key
length", "Invalid signature length"), not a `false`; verification by the RustCrypto `slh-dsa` crate 0.2.0-rc.5 (the
checksum of the downloaded crate equals the one in arc-node's Cargo.lock) through its `Verifier` trait, which is FIPS
205 `slh_verify`, external, pure, with an empty context; gas 230 000 + 6 per 32-byte word of message.

Vectors (28): the only NIST ACVP `SLH-DSA-sigVer-FIPS205` case for SHA2-128s with the external pure interface and an
empty context (1 of 42 SHA2-128s cases: 13 carry a context, 14 are pre-hash, 14 internal; its expected result is
`false`); 10 valid signatures (messages of 0, 1, 31, 32, 33, 63, 64, 65, 100, 1000 bytes; key from ACVP
SLH-DSA-keyGen-FIPS205; deterministic signing, so every run gives the same bytes); one bit flipped in R, in the FORS
and hypertree parts (6 cases) and in each half of the key (2); the message with one bit flipped and the signature of
another message (2); signatures made under another FIPS 205 interface (a non-empty context, the internal interface,
HashSLH-DSA with SHA-256), which must not verify (3); four wrong lengths. So every vector expected `true` is signed
here: none comes from NIST. Every verdict is computed by the Python package SLH-DSA 0.2.5 and by a Rust program on
slh-dsa 0.2.0-rc.5, which agree on all 24 that reach verification; the selector is computed by both (Keccak-256 written
in `tools/build_arc_slhdsa.py`, and the `sha3` crate). With the Python side given a wrong context the build stops at
the first valid vector. Not covered: the other reverts of the source ("Input too short" is checked by
`tools/check_arc_rpc.py`; "Invalid selector" and the ABI decoding error are not in the vectors) and non-canonical ABI
encodings.

Measured against Arc mainnet (chain id 5042) on 2026-12-06 (`tools/check_arc_rpc.py`, read-only `eth_call` to
Circle's public endpoint `https://rpc.mainnet.arc.io`, no transaction): the node returns the expected return data or
revert data for 28 of 28 vectors; an empty call reverts with "Input too short", as the source says. Positive control
(`tests/test_tools.py`, against a local node that answers from a table): a flipped return value, a revert answered
with a result, another revert reason and a wrong answer to the empty call are each reported. Gas was not measured on
the node.

## Check and reproduce

```
python3 tests/test_tools.py                                  # everywhere; the checks of the vectors need the libraries below
python3 -m venv v && v/bin/pip install cryptography==50.0.2 dilithium-py==1.5.1
v/bin/python tools/verify_vectors.py eip8355 vectors/eip-8355
v/bin/python tools/build_eip8355.py <ACVP-Server>/gen-val/json-files/ML-DSA-sigVer-FIPS204 <wycheproof>/testvectors_v1 out <acvp commit> <wycheproof commit>
```

ACVP-Server at c719d09ba78c58c8a2083f0967c23fafb2e088bc, Wycheproof at c0cfeee0654850a5f407628a00381e6e685227cd: the
build writes the files of `vectors/eip-8355/` byte for byte.
Arc: `tools/build_arc_slhdsa.py <ACVP SLH-DSA-keyGen-FIPS205> <ACVP SLH-DSA-sigVer-FIPS205> <rust verifier> out <acvp commit> <arc-node commit>`
and `tools/verify_vectors.py arc vectors/arc/arc-slh-dsa-sha2-128s.json [rust verifier]`, with the Python package
SLH-DSA 0.2.5 (LGPL-3.0-or-later, used as a tool, not included) and the Rust verifier of `tools/rsverify/`
(`cargo build --release --locked`; slh-dsa 0.2.0-rc.5); it also writes the committed file byte for byte.

## Sources and credits

NIST ACVP-Server, Project Wycheproof and circlefin/arc-node: see NOTICE. EIP-8355 and EIP-8051 are by their authors
(see their headers; EIPs are CC0-1.0). Tools used and not included: pyca/cryptography (Apache-2.0 OR BSD-3-Clause),
dilithium-py (MIT), SLH-DSA (LGPL-3.0-or-later), RustCrypto slh-dsa (Apache-2.0 OR MIT).

## License

Code: Apache-2.0. Vectors: derived from NIST ACVP (NIST notice in NOTICE) and Wycheproof (Apache-2.0).
