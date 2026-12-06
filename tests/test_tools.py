# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Tests of the tools: python3 tests/test_tools.py. The parts that need no cryptographic library run everywhere;
the checks of the committed vectors run when cryptography + dilithium-py (EIP-8355) or SLH-DSA (Arc) are installed,
and are skipped with the reason otherwise."""
import contextlib
import copy
import hashlib
import http.server
import importlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))


def have(*mods):
    return all(importlib.util.find_spec(m) is not None for m in mods)


HAVE_MLDSA = have("cryptography", "dilithium_py") and have("cryptography.hazmat.primitives.asymmetric.mldsa")
HAVE_SLHDSA = have("slhdsa")


def load_builder(name, stubs):
    """Imports a builder; when its libraries are missing, the pure functions are still importable through stubs."""
    added = []
    for mod, attrs in stubs.items():
        if not have(mod.split(".")[0]) or (mod.endswith("mldsa") and not HAVE_MLDSA):
            parts = mod.split(".")
            for i in range(1, len(parts) + 1):
                m = ".".join(parts[:i])
                if m not in sys.modules:
                    sys.modules[m] = types.ModuleType(m)
                    added.append(m)
            for a in attrs:
                setattr(sys.modules[mod], a, type(a, (), {}))
            for i in range(1, len(parts)):
                setattr(sys.modules[".".join(parts[:i])], parts[i], sys.modules[".".join(parts[:i + 1])])
    try:
        return importlib.import_module(name)
    finally:
        for m in added:
            sys.modules.pop(m, None)


B8355 = load_builder("build_eip8355", {
    "cryptography.hazmat.primitives.asymmetric.mldsa": [f"MLDSA{k}{side}Key" for k in (44, 65, 87) for side in ("Public", "Private")],
    "dilithium_py.ml_dsa": ["ML_DSA_44", "ML_DSA_65", "ML_DSA_87"]})
BARC = load_builder("build_arc_slhdsa", {"slhdsa": ["PublicKey", "SecretKey", "sha2_128s"]})
import check_arc_rpc as RPC  # noqa: E402
import verify_vectors as VV  # noqa: E402

OK, FAIL = "00" * 31 + "01", "00" * 32


class Gas(unittest.TestCase):
    def test_eip8355_cases(self):
        p = B8355.PARAMS["ML-DSA-44"]
        for length, want in ((3743, 6506), (21, 6500), (0, 6500), (3731, 6500), (3732, 6500), (3733, 6506),
                             (3764, 6506), (3765, 6512)):
            self.assertEqual(B8355.gas(p, length), want, length)
            self.assertEqual(VV.eip8355_gas(6500, 1312, 2420, length), want, length)
        self.assertEqual([(p["pk"], p["sig"], p["base"], p["addr"]) for p in B8355.PARAMS.values()],
                         [(1312, 2420, 6500, "0x12"), (1952, 3309, 9000, "0x13"), (2592, 4627, 13500, "0x14")])
        self.assertEqual((B8355.OK, B8355.FAIL), (OK, FAIL))


class Keccak(unittest.TestCase):
    def test_known_answers(self):
        k = BARC.keccak256
        self.assertEqual(k(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(k(b"abc").hex(), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
        self.assertEqual(k(b"transfer(address,uint256)")[:4].hex(), "a9059cbb")
        self.assertEqual(k(b"Error(string)")[:4], BARC.ERROR_SELECTOR)
        self.assertEqual(k(b"a" * 135).hex(), k(bytes(b"a" * 135)).hex())
        self.assertEqual(len({k(b"a" * n) for n in (135, 136, 137, 272)}), 4)   # around the 136-byte rate
        self.assertEqual(BARC.SELECTOR.hex(), "bf4db8ba")


class Abi(unittest.TestCase):
    def test_round_trip_and_canonical_only(self):
        for a, b, c in ((b"", b"", b""), (b"\x01" * 32, b"m", b"\x02" * 7856), (b"k" * 31, b"x" * 33, b"s" * 64)):
            enc = BARC.abi_bytes3(a, b, c)
            self.assertEqual(len(enc) % 32, 0)
            self.assertEqual(VV.abi_decode_bytes3(enc), [a, b, c])
        enc = bytearray(BARC.abi_bytes3(b"k" * 31, b"m", b"s"))
        for mutate in (lambda e: e.__setitem__(31, e[31] + 32), lambda e: e.__setitem__(96 + 32 + 31, 1), lambda e: e.append(0)):
            bad = bytearray(enc)
            mutate(bad)
            with self.assertRaises(VV.Mismatch):
                VV.abi_decode_bytes3(bytes(bad))

    def test_revert_data(self):
        for reason in ("Input too short", "Invalid verifying key length", "Invalid signature length"):
            self.assertEqual(BARC.revert_data(reason).hex(), VV.arc_revert(reason))
        self.assertEqual(RPC.INPUT_TOO_SHORT, VV.arc_revert("Input too short"))
        self.assertEqual(VV.arc_revert("Input too short"),
                         "08c379a0" + "00" * 31 + "20" + "00" * 31 + "0f" + b"Input too short".hex() + "00" * 17)


class BuilderStops(unittest.TestCase):
    """The two stop conditions of build_eip8355.vector, with the implementations replaced."""

    def run_vector(self, verdicts, label):
        old = B8355.precompile
        B8355.precompile = lambda p, data: verdicts
        try:
            return B8355.vector(B8355.PARAMS["ML-DSA-44"], "n", "s", b"abc", label)
        finally:
            B8355.precompile = old

    def test_disagreement_and_label(self):
        for verdicts in ((True, False), (False, True)):
            with self.assertRaises(SystemExit) as e:
                self.run_vector(verdicts, None)
            self.assertIn("DISAGREEMENT", str(e.exception))
        for verdicts, label in (((True, True), False), ((False, False), True)):
            with self.assertRaises(SystemExit) as e:
                self.run_vector(verdicts, label)
            self.assertIn("LABEL MISMATCH", str(e.exception))
        v = self.run_vector((True, True), True)
        self.assertEqual((v["expected"], v["gas"], v["input"], v["input_sha256"]),
                         (OK, 6500, "616263", hashlib.sha256(b"abc").hexdigest()))
        self.assertEqual(self.run_vector((False, False), None)["expected"], FAIL)

    def test_published_cases(self):
        good = [{"name": f"wycheproof tc{tc} x", "input_sha256": h, "expected": e, "gas": g} for tc, (h, e, g) in B8355.PUBLISHED.items()]
        B8355.check_published(good)
        for field, value in (("input_sha256", "00"), ("expected", OK if good[1]["expected"] == FAIL else FAIL), ("gas", 6500)):
            bad = copy.deepcopy(good)
            bad[1][field] = value
            with self.assertRaises(SystemExit):
                B8355.check_published(bad)
        with self.assertRaises(SystemExit):
            B8355.check_published(good[:1])


class ArcBuilderStops(unittest.TestCase):
    def test_agree_and_selector(self):
        for py, r, want in ((True, "0", None), (False, "1", None), (True, "E", None), (False, "", None), (True, "2", None)):
            with self.assertRaises(SystemExit) as e:
                BARC.agree(py, r, want, "n")
            self.assertIn("DISAGREEMENT", str(e.exception))
        for py, r, want in ((True, "1", False), (False, "0", True)):
            with self.assertRaises(SystemExit) as e:
                BARC.agree(py, r, want, "n")
            self.assertIn("EXPECTATION", str(e.exception))
        for py, r, want in ((True, "1", True), (False, "0", False), (True, "1", None), (False, "0", None)):
            BARC.agree(py, r, want, "n")
        BARC.check_selector("bf4db8ba")
        with self.assertRaises(SystemExit):
            BARC.check_selector("bf4db8bb")
        self.assertEqual((BARC.VK_LEN, BARC.SIG_LEN, BARC.BASE_GAS, BARC.WORD_GAS), (32, 7856, 230_000, 6))


@unittest.skipUnless(HAVE_MLDSA, "needs cryptography (with ML-DSA) and dilithium-py")
class Eip8355MainLabels(unittest.TestCase):
    """build_eip8355.main compares the label of every source: a wrong label in each one must stop the build."""

    def build(self, acvp_tests, wyche_tests, verdicts, skip_published=False):
        tmp = tempfile.mkdtemp()
        try:
            group = {"tgId": 1, "parameterSet": "ML-DSA-44", "signatureInterface": "external", "preHash": "pure", "tests": acvp_tests}
            for name, doc in (("prompt.json", {"testGroups": [group]}),
                              ("expectedResults.json", {"testGroups": [{"tgId": 1, "tests": [{"tcId": t["tcId"], "testPassed": False} for t in acvp_tests]}]})):
                with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
                    json.dump(doc, f)
            for k in ("44", "65", "87"):
                with open(os.path.join(tmp, f"mldsa_{k}_verify_test.json"), "w", encoding="utf-8") as f:
                    json.dump({"testGroups": [{"publicKey": "00" * 1312, "tests": wyche_tests if k == "44" else []}]}, f)
            old = B8355.precompile, B8355.check_published
            B8355.precompile = lambda p, data: verdicts
            if skip_published:
                B8355.check_published = lambda vs: None
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    B8355.main(tmp, tmp, os.path.join(tmp, "out"), "a", "w")
            finally:
                B8355.precompile, B8355.check_published = old
        finally:
            shutil.rmtree(tmp)

    def test_each_source(self):
        acvp = [{"tcId": 1, "pk": "00" * 1312, "signature": "00" * 2420, "message": "00"}]
        wyche = [{"tcId": 1, "msg": "00", "sig": "00" * 2420, "result": "invalid", "flags": []}]
        for args, text in (((acvp, [], (True, True)), "LABEL MISMATCH source says False, both implementations say True: acvp tg1 tc1"),
                           (([], wyche, (True, True)), "LABEL MISMATCH source says False, both implementations say True: wycheproof tc1"),
                           (([], [], (False, False), True), "LABEL MISMATCH source says True, both implementations say False: evm message of 0 bytes")):
            with self.assertRaises(SystemExit) as e:
                self.build(*args)
            self.assertIn(text, str(e.exception))
        with self.assertRaises(SystemExit) as e:        # and without the two published cases the build stops
            self.build([], [], (True, True))
        self.assertIn("PUBLISHED CASE", str(e.exception))


def doc65(n_msg=40, valid=True):
    data = b"\x01" * 1952 + b"\x02" * 3309 + b"m" * n_msg
    return {"address": "0x13", "precompile": "ML-DSA-65", "vectors": [
        {"name": "v", "source": "EVM case", "input": data.hex(), "input_sha256": hashlib.sha256(data).hexdigest(),
         "expected": OK if valid else FAIL, "gas": 9000 + 6 * 2}]}


class VerifyEip8355(unittest.TestCase):
    yes = [lambda pk, sig, msg: True, lambda pk, sig, msg: True]

    def test_good(self):
        c = VV.eip8355_file("65", doc65(), self.yes)
        self.assertEqual((c["vectors"], c["valid"], c["distinct"], c["EVM"]), (1, 1, 1, 1))

    def test_every_field_is_checked(self):
        def tamper(f):
            d = doc65()
            f(d, d["vectors"][0])
            return d
        cases = {
            "sha": lambda d, v: v.__setitem__("input_sha256", "00" * 32),
            "gas": lambda d, v: v.__setitem__("gas", v["gas"] + 6),
            "expected flipped": lambda d, v: v.__setitem__("expected", FAIL),
            "expected not an output": lambda d, v: v.__setitem__("expected", "01"),
            "extra field": lambda d, v: v.__setitem__("note", "x"),
            "missing field": lambda d, v: v.pop("source"),
            "upper-case hex": lambda d, v: v.__setitem__("input", v["input"].upper()),
            "address": lambda d, v: d.__setitem__("address", "0x12"),
            "precompile": lambda d, v: d.__setitem__("precompile", "ML-DSA-44"),
        }
        for name, f in cases.items():
            with self.assertRaises(VV.Mismatch, msg=name):
                VV.eip8355_file("65", tamper(f), self.yes)

    def test_each_implementation_counts(self):
        no = lambda pk, sig, msg: False  # noqa: E731
        for verifiers in ([self.yes[0], no], [no, self.yes[0]]):
            with self.assertRaises(VV.Mismatch):
                VV.eip8355_file("65", doc65(), verifiers)

    def test_field_boundaries_and_short_input(self):
        seen = []
        VV.eip8355_file("65", doc65(), [lambda pk, sig, msg: seen.append((len(pk), len(sig), len(msg), pk[-1], sig[0], sig[-1], msg[:1])) or True])
        self.assertEqual(seen, [(1952, 3309, 40, 1, 2, 2, b"m")])
        data = b"\x01" * (1952 + 3309 - 1)
        short = {"address": "0x13", "precompile": "ML-DSA-65", "vectors": [
            {"name": "s", "source": "EVM case", "input": data.hex(), "input_sha256": hashlib.sha256(data).hexdigest(), "expected": FAIL, "gas": 9000}]}
        VV.eip8355_file("65", short, self.yes)          # a short input fails whatever the implementations would say
        short["vectors"][0]["expected"] = OK
        with self.assertRaises(VV.Mismatch):
            VV.eip8355_file("65", short, self.yes)

    def test_published_cases_required_for_44(self):
        d = doc65()
        d.update(address="0x12", precompile="ML-DSA-44")
        data = b"\x01" * 1312 + b"\x02" * 2420
        d["vectors"][0].update(input=data.hex(), input_sha256=hashlib.sha256(data).hexdigest(), gas=6500)
        with self.assertRaises(VV.Mismatch) as e:
            VV.eip8355_file("44", d, self.yes)
        self.assertIn("publishes", str(e.exception))


def arc_doc():
    vk, sig = b"\x01" * 32, b"\x02" * 7856
    def ret(name, m, value):
        return {"name": name, "calldata": (BARC.SELECTOR + BARC.abi_bytes3(vk, m, sig)).hex(), "expected": "return",
                "return_data": "%064x" % value, "gas": 230_000 + 6 * -(-len(m) // 32)}
    def rev(name, v, s, why):
        return {"name": name, "calldata": (BARC.SELECTOR + BARC.abi_bytes3(v, b"m", s)).hex(), "expected": "revert",
                "revert_data": BARC.revert_data(why).hex(), "revert_reason": why}
    return {"address": "0x1800000000000000000000000000000000000004", "selector": "0xbf4db8ba", "vectors": [
        ret("valid", b"yes" * 11, 1), ret("invalid", b"no", 0), rev("short key", vk[:31], sig, "Invalid verifying key length"),
        rev("long signature", vk, sig + b"\x00", "Invalid signature length"),
        rev("both wrong: the key is checked first", vk + b"\x00", sig[:-1], "Invalid verifying key length")]}


class VerifyArc(unittest.TestCase):
    verifier = [lambda vk, msg, sig: msg.startswith(b"yes")]

    def test_good(self):
        c = VV.arc_file(arc_doc(), self.verifier)
        self.assertEqual((c["true"], c["false"], c["reverts"]), (1, 1, 3))

    def test_every_field_is_checked(self):
        cases = {
            "return flipped": lambda d: d["vectors"][0].__setitem__("return_data", "%064x" % 0),
            "return not a bool": lambda d: d["vectors"][0].__setitem__("return_data", "%064x" % 2),
            "gas": lambda d: d["vectors"][0].__setitem__("gas", 230_006),
            "revert reason": lambda d: d["vectors"][2].__setitem__("revert_reason", "Invalid signature length"),
            "revert data": lambda d: d["vectors"][3].__setitem__("revert_data", BARC.revert_data("Invalid verifying key length").hex()),
            "revert expected as return": lambda d: d["vectors"][2].__setitem__("expected", "return"),
            "selector": lambda d: d["vectors"][1].__setitem__("calldata", "00" + d["vectors"][1]["calldata"][2:]),
            "trailing byte": lambda d: d["vectors"][1].__setitem__("calldata", d["vectors"][1]["calldata"] + "00"),
            "repeated calldata": lambda d: d["vectors"].append(dict(d["vectors"][1])),
            "address": lambda d: d.__setitem__("address", "0x1800000000000000000000000000000000000005"),
        }
        for name, f in cases.items():
            d = arc_doc()
            f(d)
            with self.assertRaises(VV.Mismatch, msg=name):
                VV.arc_file(d, self.verifier)


class Node(http.server.BaseHTTPRequestHandler):
    """A JSON-RPC node that answers eth_call from a table calldata -> answer."""
    table = {}

    def do_POST(self):
        q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if q["method"] == "eth_call":
            a = self.table.get(q["params"][0]["data"][2:], {"error": {"code": 3, "message": "unknown"}})
        else:
            a = {"result": "0x13b2"}
        body = json.dumps(dict(a, jsonrpc="2.0", id=q["id"])).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class RpcCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Node)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.tmp = tempfile.mkdtemp()
        cls.path = os.path.join(cls.tmp, "v.json")
        with open(cls.path, "w", encoding="utf-8") as f:
            json.dump(arc_doc(), f)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        shutil.rmtree(cls.tmp)

    def answers(self):
        t = {"": {"error": {"code": 3, "message": "execution reverted: Input too short", "data": "0x" + RPC.INPUT_TOO_SHORT}}}
        for v in arc_doc()["vectors"]:
            t[v["calldata"]] = ({"result": "0x" + v["return_data"]} if v["expected"] == "return"
                                else {"error": {"code": 3, "message": "execution reverted", "data": "0x" + v["revert_data"]}})
        return t

    def run_check(self, table):
        Node.table = table
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = RPC.main(self.path, self.url, 0)
        return rc, out.getvalue()

    def test_agreement(self):
        rc, out = self.run_check(self.answers())
        self.assertEqual(rc, 0, out)
        self.assertIn("node agrees with 5 of 5 vectors; empty call as expected: True", out)
        self.assertIn("chain id: 0x13b2", out)

    def test_every_difference_is_reported(self):
        v = arc_doc()["vectors"]
        changes = {
            "return flipped": (v[0]["calldata"], {"result": "0x" + "%064x" % 0}),
            "return answered with a revert": (v[1]["calldata"], {"error": {"code": 3, "data": "0x" + v[2]["revert_data"]}}),
            "revert answered with a result": (v[2]["calldata"], {"result": "0x" + "%064x" % 0}),
            "another revert reason": (v[3]["calldata"], {"error": {"code": 3, "data": "0x" + v[2]["revert_data"]}}),
            "revert without data": (v[2]["calldata"], {"error": {"code": -32000, "message": "execution reverted"}}),
            "result is null": (v[0]["calldata"], {"result": None}),
        }
        for name, (key, answer) in changes.items():
            t = self.answers()
            t[key] = answer
            rc, out = self.run_check(t)
            self.assertEqual(rc, 1, name)
            self.assertIn("node agrees with 4 of 5 vectors", out, name)
            self.assertEqual(out.count("DIFF"), 1, name)
        t = self.answers()
        t[""] = {"result": "0x"}
        rc, out = self.run_check(t)
        self.assertEqual(rc, 1)
        self.assertIn("empty call as expected: False", out)


class Committed(unittest.TestCase):
    """The committed vectors, with the real implementations; a changed vector must be reported."""

    def run_tool(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, "tools", "verify_vectors.py"), *args], capture_output=True, text=True)

    @unittest.skipUnless(HAVE_MLDSA, "needs cryptography (with ML-DSA) and dilithium-py")
    def test_eip8355(self):
        vdir = os.path.join(ROOT, "vectors", "eip-8355")
        r = self.run_tool("eip8355", vdir)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("eip-8355: 671 vectors, 248 expected valid, 0 differences", r.stdout)
        for line in ("ml-dsa-44: {'vectors': 194, 'valid': 84, 'distinct': 189, 'NIST': 2, 'Wycheproof': 173, 'EVM': 19}",
                     "ml-dsa-65: {'vectors': 223, 'valid': 86, 'distinct': 216, 'NIST': 1, 'Wycheproof': 203, 'EVM': 19}",
                     "ml-dsa-87: {'vectors': 254, 'valid': 78, 'distinct': 246, 'NIST': 1, 'Wycheproof': 234, 'EVM': 19}"):
            self.assertIn(line, r.stdout)
        with tempfile.TemporaryDirectory() as tmp:
            for i, change in enumerate((lambda v: v.__setitem__("expected", OK if v["expected"] == FAIL else FAIL),
                                        lambda v: v.__setitem__("gas", v["gas"] + 6))):
                for k in ("44", "65", "87"):
                    shutil.copy(os.path.join(vdir, f"ml-dsa-{k}.json"), tmp)
                p = os.path.join(tmp, "ml-dsa-87.json")
                with open(p, encoding="utf-8") as f:
                    d = json.load(f)
                change(d["vectors"][-5 - i])
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(d, f)
                r = self.run_tool("eip8355", tmp)
                self.assertEqual(r.returncode, 1)
                self.assertIn("DIFFERENCE: ml-dsa-87", r.stderr)

    @unittest.skipUnless(HAVE_SLHDSA, "needs the Python package SLH-DSA")
    def test_arc(self):
        path = os.path.join(ROOT, "vectors", "arc", "arc-slh-dsa-sha2-128s.json")
        r = self.run_tool("arc", path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("arc: 28 vectors {'false': 14, 'true': 10, 'reverts': 4}, checked by 1 implementation(s), 0 differences", r.stdout)
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        with tempfile.TemporaryDirectory() as tmp:
            for i in (1, 11):   # a valid one made false, a false one made true
                e = copy.deepcopy(d)
                e["vectors"][i]["return_data"] = "%064x" % (1 - int(e["vectors"][i]["return_data"], 16))
                p = os.path.join(tmp, "a.json")
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(e, f)
                r = self.run_tool("arc", p)
                self.assertEqual(r.returncode, 1, i)
                self.assertIn("DIFFERENCE: arc", r.stderr)


class Usage(unittest.TestCase):
    def test_no_arguments(self):
        tools = ["verify_vectors.py", "check_arc_rpc.py"]
        tools += ["build_eip8355.py", "check_eip8051.py"] if HAVE_MLDSA else []
        tools += ["build_arc_slhdsa.py"] if HAVE_SLHDSA else []
        for t in tools:
            r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", t)], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, t)
            self.assertIn("usage:", r.stderr, t)
            self.assertNotIn("Traceback", r.stderr, t)


if __name__ == "__main__":
    unittest.main()
