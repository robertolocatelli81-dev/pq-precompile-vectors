// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Roberto Locatelli
// Reads lines "vk_hex msg_hex sig_hex" and prints 1 / 0 / E (lengths): the RustCrypto slh-dsa crate at the exact
// version Arc's node pins (0.2.0-rc.5), through the same Verifier trait call the precompile makes.
use sha3::{Digest, Keccak256};
use slh_dsa::{signature::Verifier, Sha2_128s, Signature, VerifyingKey};
use std::io::{self, BufRead, Write};

fn main() {
    let sel = Keccak256::digest(b"verifySlhDsaSha2128s(bytes,bytes,bytes)");
    eprintln!("selector {}", hex::encode(&sel[..4]));
    let out = io::stdout();
    let mut out = out.lock();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let f: Vec<&str> = line.split(' ').collect();
        if f.len() != 3 {
            if !line.trim().is_empty() {
                writeln!(out, "E").unwrap();
            }
            continue;
        }
        let (vk, msg, sig) = match (hex::decode(f[0]), hex::decode(f[1]), hex::decode(f[2])) {
            (Ok(a), Ok(b), Ok(c)) => (a, b, c),
            _ => {
                writeln!(out, "E").unwrap();
                continue;
            }
        };
        let r = match (VerifyingKey::<Sha2_128s>::try_from(vk.as_slice()), Signature::<Sha2_128s>::try_from(sig.as_slice())) {
            (Ok(k), Ok(s)) => if k.verify(&msg, &s).is_ok() { "1" } else { "0" },
            _ => "E",
        };
        writeln!(out, "{}", r).unwrap();
    }
}
