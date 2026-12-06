# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Runs vectors/arc/*.json against an Arc node with eth_call (read-only: no transaction, no fee) and compares the
return data, or the revert data, with the expected one. Usage: check_arc_rpc.py <vectors json> <rpc url>"""
import json
import sys
import time
import urllib.error
import urllib.request


def call(url, to, data, i):
    body = json.dumps({"jsonrpc": "2.0", "id": i, "method": "eth_call",
                       "params": [{"to": to, "data": "0x" + data}, "latest"]}).encode()
    req = urllib.request.Request(url, body, {"Content-Type": "application/json", "User-Agent": "pq-precompile-vectors"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def main(path, url):
    d = json.load(open(path))
    head = call(url, d["address"], "", 0)   # chain sanity: an empty call to the precompile must revert ("Input too short")
    print("empty call:", json.dumps(head)[:160])
    ok = bad = 0
    for i, v in enumerate(d["vectors"], 1):
        r = call(url, d["address"], v["calldata"], i)
        if v["expected"] == "return":
            got = r.get("result", "")[2:]
            good = got == v["return_data"]
        else:
            err = r.get("error") or {}
            got = str(err.get("data", ""))[2:] if str(err.get("data", "")).startswith("0x") else str(err)
            good = got == v["revert_data"]
        ok += good
        bad += not good
        print(f"{'OK  ' if good else 'DIFF'} {v['expected']:6} {v['name'][:70]}" + ("" if good else f"  got {json.dumps(r)[:200]}"))
        time.sleep(0.5)
    print(f"node agrees with {ok} of {ok + bad} vectors")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
