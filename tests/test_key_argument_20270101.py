"""0.12.4: a private key given by mistake as an argument is a usage error (exit 64), before anything is read, and is not repeated."""
import base64
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import _paths

sys.path.insert(0, _paths.ROOT)
import war_verify as wv  # noqa: E402

RULE = os.path.join(_paths.ROOT, "nucleo_arguments.py")
RULE_SHA256 = "e012fbdc06c56f5c3b3ded8453bed76805bee1bcab2d1a19fcba2d953b020980"   # nucleo/arguments.py of omega-nucleo-comune v0.11.2, 4362d25
REFUSED = wv._arguments.KEY_AS_ARGUMENT + "\n"
OPTIONS = sorted(set(re.findall(r"^  (--[a-z0-9-]+)", wv.USAGE, re.M)) - {"--vector"})
GOOD = {"--keys": "k.json", "--relying-party-keys": "r.json", "--tsa-roots": "t.pem", "--profile": "1.4.8", "--rp-input": "step12"}
GOOD.update({"--" + k.replace("_", "-"): sorted(v)[0] for k, v in wv.OPTION_VALUES.items() if k != "rp_input"})
TOOLS = ("differential_060 differential_070 differential_080 differential_090 differential_0100 differential_0110 fetch_sources fuzz "
         "mutate mutate0123 mutate14 mutate1411 mutate142 mutate143 mutate144 mutate145 mutate147 mutate148 mutate148_sites "
         "mutation_report score search0121").split()


def keys():
    """One key in each form, made here: what is given, and the characters that must not come back"""
    raw = os.urandom(64)
    b64 = base64.b64encode(b"\x00\xff" + raw[:30]).decode()   # letters of both cases, always
    pem = "-----BEGIN " + "PRIVATE KEY-----\n" + b64 + "\n-----END " + "PRIVATE KEY-----\n"
    numbers = json.dumps(list(raw))
    return [([raw[:32].hex()], raw[:32].hex()), ([b64], b64), ([pem], b64), (pem.split(), b64), ([numbers], numbers)]


def shows(out, secret):
    secret, out = "".join(secret.split()), "".join(out.split())
    return any(secret[i:i + 20] in out for i in range(len(secret) - 19))


class KeyAsAnArgument(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(d.name)
        for n in ("k.json", "r.json", "t.pem", "doc.json"):
            with open(n, "w", encoding="utf-8") as f:
                f.write("{}")

    def cli(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            return wv.main(["war_verify.py", *argv]), out.getvalue()

    def test_the_rule_is_the_published_file(self):
        with open(RULE, "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), RULE_SHA256)

    def test_every_option_is_tried(self):
        self.assertEqual(set(OPTIONS), set(GOOD) | {"--tsa-roots"})

    def test_refused_in_every_place(self):
        every = [x for o in OPTIONS for x in (o, GOOD[o])]
        for key, secret in keys():
            one, rest = key[0], key[1:]
            lists = [key, [*every, *key], [*every, "doc.json", *key], ["--vector", *key], ["--zz=" + one, *rest], ["--" + one, *rest],
                     ["--vector=" + one, *rest]]
            for i, o in enumerate(OPTIONS):
                others = every[:2 * i] + every[2 * i + 2:] + ["doc.json"]
                lists += [[*others, o, *key], [*others, o + "=" + one, *rest], [*every, "doc.json", o, *key]]   # the last: given twice
            for argv in lists:
                rc, out = self.cli(argv)
                self.assertEqual((rc, out), (64, REFUSED))
                self.assertFalse(shows(out, secret))
        self.assertEqual(sorted(os.listdir()), ["doc.json", "k.json", "r.json", "t.pem"])

    def test_a_name_is_repeated_as_before(self):
        for name in ("absent.json", "./" + "aB" * 22):       # the form of a key with ./ before it: a file
            rc, out = self.cli([name])
            self.assertEqual(rc, 74)
            self.assertIn(name, out)

    def test_the_tools(self):
        for tool in TOOLS:
            for key, secret in keys()[:2]:
                p = subprocess.run([sys.executable, "-B", os.path.join(_paths.ROOT, "tools", tool + ".py"), *key], capture_output=True,
                                   text=True, timeout=120)
                self.assertEqual((p.returncode, p.stdout, p.stderr), (2, "", REFUSED), tool)

    def test_every_tool_that_reads_its_arguments_is_tried(self):
        found = set()
        for n in os.listdir(os.path.join(_paths.ROOT, "tools")):
            if n.endswith(".py") and n != "_args.py":
                with open(os.path.join(_paths.ROOT, "tools", n), encoding="utf-8") as f:
                    if "sys.argv" in f.read():
                        found.add(n[:-3])
        self.assertEqual(found, set(TOOLS))

    def test_isolated_and_copied_alone(self):
        key = os.urandom(32).hex()
        p = subprocess.run([sys.executable, "-I", "-B", os.path.join(_paths.ROOT, "war_verify.py"), key], capture_output=True, text=True, timeout=120)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (64, "", REFUSED))
        try:
            os.symlink(os.path.join(_paths.ROOT, "war_verify.py"), "link.py")
        except OSError:      # Windows without the right to make one
            pass
        else:                # the rule is the one beside the real file
            p = subprocess.run([sys.executable, "-I", "-B", "link.py", key], capture_output=True, text=True, timeout=120)
            self.assertEqual((p.returncode, p.stdout, p.stderr), (64, "", REFUSED))
        alone = shutil.copy(os.path.join(_paths.ROOT, "war_verify.py"), "alone.py")
        p = subprocess.run([sys.executable, "-B", alone, "--help"], capture_output=True, text=True, timeout=120)
        self.assertEqual((p.returncode, p.stdout), (0, wv.USAGE))
        self.assertIn("nucleo_arguments.py is not beside war_verify.py", p.stderr)


if __name__ == "__main__":
    unittest.main()
