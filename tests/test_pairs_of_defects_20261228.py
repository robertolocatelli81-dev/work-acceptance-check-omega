"""Several defects at once, and a check that cannot run beside them, through the command line (README, "Order of the exit
codes"): a refusal 2, a defect found 1, a check that could not run 74, nothing wrong 0, the first that holds; the report lists
what was not checked under exit 1 too. The expected codes are written from that rule, not from a run."""
import base64
import contextlib
import hashlib
import io
import itertools
import json
import os
import tempfile
import unittest
from unittest import mock

import _paths  # noqa: F401
import build
import testpki as tp
import war_verify as wv


def record(**kw):
    return lambda c: c["receipt"].update(kw)


def token(which, **kw):
    return lambda c: c[which].update(kw)


def flip_signature(inp):
    raw = bytearray(base64.b64decode(inp["receipt"]["signature"]["value"]))
    raw[3] ^= 1
    inp["receipt"]["signature"]["value"] = build.b64(bytes(raw))


# name: (how it is made, the checks it takes to find it: "" any reading, "s" the signature engine, "t" the TSA anchors too)
DEFECTS = {
    "signature": (lambda c: c["after"].append(flip_signature), "s"),
    "verdict": (record(verdict="fail"), ""),
    "independence": (record(independence="self-checked"), ""),
    "issued": (record(issued_utc="yesterday"), ""),
    "criteria after the check": (record(issued_utc="2026-01-01T00:00:00.000Z"), ""),
    "criteria file": (lambda c: c["after"].append(lambda i: i.update(criteria_file_base64=build.b64(b"another"))), ""),
    "delivered file": (lambda c: c["after"].append(lambda i: i.update(delivered_file_base64=build.b64(b"another"))), ""),
    "criteria token, another digest": (token("criteria", digest=b"\1" * 32), ""),
    "record token, another digest": (token("record", digest=b"\1" * 32), ""),
    "criteria token, forged": (token("criteria", flip_sig=True), "t"),
    "record token, forged": (token("record", flip_sig=True), "t"),
    "criteria token, another CA": (token("criteria", other=True), "t"),
    "record token, another CA": (token("record", other=True), "t"),
    "record token, no usable genTime": (token("record", gen="20261301000000Z"), "t"),
}
REFUSED = {
    "unknown schema": (record(schema="x"), ""),
    "unknown member": (lambda c: c["after"].append(lambda i: i.update(zz=1)), ""),
}
ALL = dict(DEFECTS, **REFUSED)
RUNS = {"st": "everything runs", "s": "no readable --tsa-roots", "": "no cryptography"}


def expected(names, can, clean=0):
    """The exit code of the rule, for the defects `names` when the checks in `can` run."""
    if set(names) & set(REFUSED):
        return 2
    if any(set(DEFECTS[n][1]) <= set(can) for n in names):
        return 1
    return clean if can == "st" else 74


class Pairs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca, cls.other = tp.make_ca(), tp.make_ca("another root")
        cls.tsa, cls.other_tsa = tp.make_tsa(cls.ca), tp.make_tsa(cls.other)

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def path(self, name, data):
        p = os.path.join(self.folder, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    def tsr(self, digest, gen, digest_given=None, flip_sig=False, other=False, **tst):
        tst = tp.tstinfo(digest_given or digest, gen=gen, **tst)
        ca, tsa = (self.other, self.other_tsa) if other else (self.ca, self.tsa)
        return build.b64(tp.signed_tsr(tst, tsa, ca[1], flip_sig=flip_sig))

    def make(self, names, before=()):
        """(inputs, key file) with the named defects; `before`: changes made before the record is signed."""
        inp = build.base(token=False)
        c = {"receipt": inp["receipt"]["receipt"], "criteria": {}, "record": {}, "after": []}
        for f in [ALL[n][0] for n in names] + list(before):
            f(c)
        build.sign(inp)
        d = hashlib.sha256(wv.jcs(c["receipt"])).digest()
        for which, member, dig, gen in (("record", "receipt_tsr_base64", d, "20260601120005Z"),
                                        ("criteria", "criteria_tsr_base64", bytes.fromhex(c["receipt"]["criteria"]["sha256"]),
                                         "20260301000000Z")):
            kw = dict(c[which])
            inp[member] = self.tsr(dig, kw.pop("gen", gen), kw.pop("digest", None), **kw)
        for f in c["after"]:
            f(inp)
        keys = build.keyfile()
        for k in keys["keys"]:
            k["status"] = "active"
        return inp, keys

    def main(self, *argv, can="st"):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(wv, "_CRYPTO_ERROR", None if "s" in can else "ImportError: x"):
            rc = wv.main(["war_verify.py"] + list(argv))
        rep = json.loads(out.getvalue())
        return rc, rep.get("report", rep)

    def run_cli(self, inp, keys, can="st", tokens="pkix", more=()):
        if keys is None:
            argv = []
        else:
            argv = ["--keys", self.path("keys.json", json.dumps(keys).encode())]
        roots = self.path("root.pem", tp.pem(self.ca[1])) if "t" in can or not can else os.path.join(self.folder, "none")
        if tokens:
            argv += ["--tokens", tokens, "--tsa-roots", roots]
        return self.main(*(argv + list(more) + [self.path("record.json", json.dumps(inp).encode())]), can=can)

    def check(self, names, can, **kw):
        made = self.made[names]
        rc, rep = self.run_cli(made[0], made[1], can, **kw)
        clean = 0 if kw.get("tokens", "pkix") == "pkix" else 1      # structural: a time from an unchecked token, never 0
        self.assertEqual(rc, expected(names, can, clean), (names, RUNS[can], kw, rep))
        if rc != 2:
            self.assertEqual(bool(rep["cannot_run"]), can != "st", (names, RUNS[can]))   # said under exit 1 too
            self.assertEqual(rep["accepted_as_stated"] and not rep["local_blocks"], rc == 0, (names, RUNS[can]))
            if can != "st" and kw:                                   # a token that is not evaluated is not one that fails
                self.assertNotIn("X_TSA_UNVERIFIED", rep["local_blocks"], (names, RUNS[can]))

    def test_none_one_and_two_with_each_check_missing(self):
        self.made = {ns: self.make(ns) for k in range(3) for ns in itertools.combinations(ALL, k)}
        self.assertEqual(expected((), "st"), 0)                       # the control: a clean record does give exit 0
        for names in self.made:
            for can in RUNS:
                self.check(names, can)
        for names in [ns for ns in self.made if len(ns) < 2]:         # anchors given without --tokens pkix
            for can in RUNS:
                self.check(names, can, tokens="structural")

    def test_a_token_whose_time_is_not_used_still_fails(self):
        # --tsa-roots without --tokens pkix, the only token has no usable genTime: tsa_signature failed, exit 0 up to 0.12.2
        inp, keys = self.make(("record token, no usable genTime",))
        inp["criteria_tsr_base64"] = None
        rc, rep = self.run_cli(inp, keys, tokens="structural")
        self.assertEqual((rc, rep["tsa_signature"], rep["local_blocks"]), (1, {"receipt": "failed"}, ["X_TSA_UNVERIFIED"]))
        self.assertEqual(self.run_cli(inp, keys, tokens=None)[0], 0)  # no anchors: not evaluated, and no time taken from it
        # the other outcomes that are not `verified` are the same local block (their time is used, so 1 for that too)
        inp, keys = self.make(())
        tst = tp.tstinfo(hashlib.sha256(wv.jcs(inp["receipt"]["receipt"])).digest(), gen="20260601120005Z")
        p521 = tp.make_tsa(self.ca, cn="war-verify TEST P-521 TSA", key_type="ec-p521")
        for outcome, tsr in (("untrusted", tp.signed_tsr(tst, self.other_tsa, self.other[1])),
                             ("unsupported", tp.signed_tsr(tst, p521, self.ca[1])), ("no_signer", tp.unsigned_tsr(tst))):
            inp["receipt_tsr_base64"] = build.b64(tsr)
            rc, rep = self.run_cli(inp, keys, tokens="structural")
            self.assertEqual((rc, rep["tsa_signature"]["receipt"]), (1, outcome))
            self.assertIn("X_TSA_UNVERIFIED", rep["local_blocks"], outcome)

    def test_how_the_verifier_was_called_is_no_defect_found(self):
        inp, keys = self.make(())
        for k in inp["keys"]["keys"]:
            k["status"] = "active"
        held = dict(inp, relying_party_keys=keys)
        for i, ks, block in ((inp, None, "X_KEY_FROM_INPUT"), (held, keys, "X_RP_KEYS_FROM_INPUT"),
                             (inp, build.keyfile(), "X_TEST_KEY")):
            for can in RUNS:
                rc, rep = self.run_cli(i, ks, can)
                self.assertEqual(rep["local_blocks"], sorted({block} | ({"X_TSA_UNVERIFIED"} if can != "st" else set())))
                self.assertEqual(rc, 1 if can == "st" else 74, (block, RUNS[can]))
        keys["keys"].append(dict(keys["keys"][0], key_id="signs-nothing", public_key_base64="AAAA"))
        for can in RUNS:                                              # a key that is rejected is a defect found, not a way of calling
            rc, rep = self.run_cli(inp, keys, can)
            self.assertEqual((rc, "X_UNUSED_KEY_REJECTED" in rep["local_blocks"]), (1, True), RUNS[can])

    def test_an_order_read_on_another_time_is_not_a_defect_found(self):
        # --reference-time covering-token: committed_at is after issued_utc and before the record token's genTime
        def between(seconds):
            return lambda c: (c["receipt"].update(issued_utc="2026-02-01T00:00:00.000Z"), c["record"].update(gen=seconds))
        more = ("--reference-time", "covering-token")
        for gen, full, missing in (("20260601120005Z", 0, 74), ("20260215000000Z", 1, 1), ("20260301000000Z", 1, 1)):
            inp, keys = self.make((), [between(gen)])
            for can in RUNS:
                rc, rep = self.run_cli(inp, keys, can, more=more)
                self.assertEqual(rc, full if can == "st" else missing, (gen, RUNS[can], rep))
            self.assertEqual(self.run_cli(inp, keys, "s")[0], 1)      # by default the reference is never after issued_utc
        # the order is a defect found where the time asked for was read, or where the token gives none
        after, late = {"issued_utc": "2026-02-01T00:00:00.000Z"}, "20260601120005Z"
        for name, can, tokens, kw in (("forged, roots read", "st", "pkix", {"gen": late, "flip_sig": True}),
                                      ("another digest", "s", "pkix", {"gen": late, "digest": b"\1" * 32}),
                                      ("no usable genTime", "s", "pkix", {"gen": "20261301000000Z"}),
                                      ("accuracy", "s", "structural", {"gen": late, "accuracy": (10 ** 8, None, None)})):
            inp, keys = self.make((), [record(**after), token("record", **kw)])
            rc, rep = self.run_cli(inp, keys, can, tokens=tokens, more=more)
            self.assertEqual((rc, rep["problem_codes"]), (1, ["CRITERIA_COMMITTED_AFTER_CHECK"]), name)
            self.assertNotIn("problem_codes_not_proven", rep["details"], name)

    def test_files_refused_and_files_not_readable(self):
        inp, keys = self.make(())
        good = {"record": json.dumps(inp).encode(), "keys": json.dumps(keys).encode(), "rp": json.dumps(keys).encode()}
        for states in itertools.product(("good", "refused", "missing"), repeat=3):
            p = {}
            for name, state in zip(good, states):
                p[name] = os.path.join(self.folder, "none-" + name) if state == "missing" else self.path(
                    name, good[name] if state == "good" else b"{")
            for vector in ((), ("--vector",)):
                rc, rep = self.main(*(vector + ("--keys", p["keys"], "--relying-party-keys", p["rp"], p["record"])))
                missing = "missing" in states
                if "refused" in states[1:] or (states[0] == "refused" and not vector):
                    self.assertEqual((rc, rep["refused"], len(rep.get("cannot_run", ()))), (2, True, states.count("missing")), states)
                    self.assertEqual("cannot_run" in rep, missing, states)
                elif missing:
                    self.assertEqual((rc, rep["cannot_run"], rep["reason"].count("cannot read input")),
                                     (74, True, states.count("missing")), states)
                else:
                    self.assertEqual(rc, 64 if vector else 1, states)   # no "expected" to compare; time from an unchecked token
        rc, rep = self.main("--keys", self.path("keys", b"\xff"), "--relying-party-keys", self.path("rp", b"{"), self.path("record", b"{"))
        self.assertEqual((rc, rep["reason"]), (2, "JSON text is not valid UTF-8"))             # the first file refused: the keys, then the list, then the record


if __name__ == "__main__":
    unittest.main()
