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

## Reproduce

```
python3 -m venv v && v/bin/pip install cryptography==50.0.2 dilithium-py==1.5.1
v/bin/python tools/build_eip8355.py <ACVP-Server>/gen-val/json-files/ML-DSA-sigVer-FIPS204 <wycheproof>/testvectors_v1 out <acvp commit> <wycheproof commit>
```

ACVP-Server at c719d09ba78c58c8a2083f0967c23fafb2e088bc, Wycheproof at c0cfeee0654850a5f407628a00381e6e685227cd.
The EVM cases are re-signed on every run (hedged signing), so their bytes differ from run to run; every other vector
is the same.

## Sources and credits

NIST ACVP-Server and Project Wycheproof: see NOTICE. EIP-8355 is by its authors (see its header).

## License

Code: Apache-2.0. Vectors: derived from NIST ACVP (NIST notice in NOTICE) and Wycheproof (Apache-2.0).
