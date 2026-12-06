# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Runs vectors/arc/*.json against an Arc node with eth_call (read-only: no transaction, no fee) and compares the
return data, or the revert data, with the expected one. It also prints the chain id and the block number, and checks
that an empty call reverts with "Input too short" (crates/pq-precompile/src/lib.rs).
Usage: check_arc_rpc.py <vectors json> <rpc url> [pause seconds, default 0.5]"""
import json
import sys
import time
import urllib.request

# abi.encodeWithSignature("Error(string)", "Input too short")
INPUT_TOO_SHORT = ("08c379a0" + "%064x" % 32 + "%064x" % 15 + b"Input too short".hex()).ljust(8 + 64 * 3, "0")


def rpc(url, method, params, i):
    body = json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"Content-Type": "application/json", "User-Agent": "pq-precompile-vectors"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def call(url, to, data, i):
    return rpc(url, "eth_call", [{"to": to, "data": "0x" + data}, "latest"], i)


def revert_data(r):
    data = (r.get("error") or {}).get("data")
    return data[2:] if isinstance(data, str) and data.startswith("0x") else None


def main(path, url, pause=0.5):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    print("chain id:", rpc(url, "eth_chainId", [], 0).get("result"), "| block:", rpc(url, "eth_blockNumber", [], 0).get("result"))
    head = call(url, d["address"], "", 0)
    empty = revert_data(head) == INPUT_TOO_SHORT
    print(f"{'OK  ' if empty else 'DIFF'} revert empty call (\"Input too short\")" + ("" if empty else f"  got {json.dumps(head)[:200]}"))
    ok = bad = 0
    for i, v in enumerate(d["vectors"], 1):
        r = call(url, d["address"], v["calldata"], i)
        if v["expected"] == "return":
            good = isinstance(r.get("result"), str) and r["result"][2:] == v["return_data"]
        else:
            good = revert_data(r) == v["revert_data"]
        ok += good
        bad += not good
        print(f"{'OK  ' if good else 'DIFF'} {v['expected']:6} {v['name'][:70]}" + ("" if good else f"  got {json.dumps(r)[:200]}"))
        time.sleep(pause)
    print(f"node agrees with {ok} of {ok + bad} vectors; empty call as expected: {empty}")
    return 0 if bad == 0 and empty else 1


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        raise SystemExit("usage: check_arc_rpc.py <vectors json> <rpc url> [pause seconds]")
    sys.exit(main(sys.argv[1], sys.argv[2], *(float(x) for x in sys.argv[3:])))
