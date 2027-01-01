"""Targeted mutants of the 0.12.3 changes (README "Version 0.12.3" and "Order of the exit codes"): the local blocks X_TSA_UNVERIFIED
and X_RECORD_TOKEN_MISMATCH, the order of the exit codes, a problem code that is not proven, the files of the command line. Each one
must make at least one test fail. The unmutated copy is run first through the same driver (control): it must pass.
usage: python3 -B tools/mutate0123.py PYTHON [I/N]   (an interpreter with cryptography >= 40; I/N runs every Nth mutant from the Ith,
counted from 0, so that N processes share the list: the totals are then the sum of their lines)"""
import os, shutil, subprocess, sys, tempfile
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
from _args import no_private_key  # noqa: E402

no_private_key()
PY = sys.argv[1]
src = open(os.path.join(REPO, "war_verify.py"), encoding="utf-8").read()
GATE = 'if opts["tsa_roots"] and set(tsa_sig.values()) - {"verified", "not_evaluated"}:'
MISMATCH = '    if rec_ts == "imprint_mismatch":\n        ext.add("X_RECORD_TOKEN_MISMATCH")'
BLOCKS = '              "X_TSA_UNVERIFIED", "X_RECORD_TOKEN_MISMATCH",\n'
UNPROVEN = ('if opts["tokens"] == "pkix" and roots is None and opts["reference_time"] == "covering-token" and \\\n'
            '                    rec_ts == "imprint_match" and rgen is not None and commit_time < rgen["instant"]:')
NOT_FOUND = 'NOT_FOUND_DEFECTS = {"X_KEY_FROM_INPUT", "X_RP_KEYS_FROM_INPUT", "X_TEST_KEY", "X_TSA_NOT_VERIFIED", "X_TSA_UNVERIFIED"}'
REFUSED = '    if rep.get("refused"):\n        return 2\n    if rep["cannot_run"]'
PROVEN = '        proven = set(rep["problem_codes"]) - set(rep["details"].get("problem_codes_not_proven", ()))'
FOUND = '        return 1 if proven or set(rep["local_blocks"]) - NOT_FOUND_DEFECTS else 74'
CLEAN = '    return 0 if rep["accepted_as_stated"] and not rep["local_blocks"] else 1'
UNREAD = '        if unread:\n            emit({"cannot_run": True, "reason": "; ".join(unread)})\n            return 74\n'
FIRST = "        if refused:\n            raise refused[0]\n"
LISTED = '**({"cannot_run": unread} if unread else {})'
DOC = "doc = load(path, bytes if vector_mode else strict_json_loads)"
M = [
 # a token that does not hold, a record token over another record
 ("no block for a token that does not hold", GATE + '   # 0.12.3: under --tokens structural too\n        ext.add("X_TSA_UNVERIFIED")\n', ""),
 ("the anchors of the document block too", GATE, 'if set(tsa_sig.values()) - {"verified", "not_evaluated"}:'),
 ("only without --tsa-roots", GATE, 'if not opts["tsa_roots"] and set(tsa_sig.values()) - {"verified", "not_evaluated"}:'),
 ("not_evaluated blocks", GATE, 'if opts["tsa_roots"] and set(tsa_sig.values()) - {"verified"}:'),
 ("failed passes", GATE, GATE.replace('"not_evaluated"}', '"not_evaluated", "failed"}')),
 ("untrusted passes", GATE, GATE.replace('"not_evaluated"}', '"not_evaluated", "untrusted"}')),
 ("unsupported passes", GATE, GATE.replace('"not_evaluated"}', '"not_evaluated", "unsupported"}')),
 ("no_signer passes", GATE, GATE.replace('"not_evaluated"}', '"not_evaluated", "no_signer"}')),
 ("mismatch the wrong way", MISMATCH, MISMATCH.replace("==", "!=")),
 ("mismatch never", MISMATCH, MISMATCH.replace('rec_ts == "imprint_mismatch"', "False")),
 ("mismatch without a token too", MISMATCH, MISMATCH.replace('== "imprint_mismatch"', '!= "imprint_match"')),
 ("X_TSA_UNVERIFIED is no block", BLOCKS, '              "X_RECORD_TOKEN_MISMATCH",\n'),
 ("X_RECORD_TOKEN_MISMATCH is no block", BLOCKS, '              "X_TSA_UNVERIFIED",\n'),
 # an order read on another time is not proven
 ("unproven never", UNPROVEN, "if False:"),
 ("unproven without --tokens pkix", UNPROVEN, UNPROVEN.replace('opts["tokens"] == "pkix" and ', "")),
 ("unproven under structural", UNPROVEN, UNPROVEN.replace('opts["tokens"] == "pkix"', 'opts["tokens"] != "pkix"')),
 ("unproven with the roots read", UNPROVEN, UNPROVEN.replace("roots is None and ", "")),
 ("unproven only with the roots read", UNPROVEN, UNPROVEN.replace("roots is None", "roots is not None")),
 ("unproven under every reference", UNPROVEN, UNPROVEN.replace('opts["reference_time"] == "covering-token" and ', "")),
 ("unproven under the other reference", UNPROVEN, UNPROVEN.replace('== "covering-token"', '!= "covering-token"')),
 ("unproven with a token over another record", UNPROVEN, UNPROVEN.replace('rec_ts == "imprint_match" and ', "")),
 ("unproven only with a token over another record", UNPROVEN, UNPROVEN.replace('rec_ts == "imprint_match"', 'rec_ts != "imprint_match"')),
 ("unproven whatever the genTime", UNPROVEN, UNPROVEN.replace(' and commit_time < rgen["instant"]', "")),
 ("unproven with the genTime before", UNPROVEN, UNPROVEN.replace('commit_time < rgen["instant"]', 'commit_time > rgen["instant"]')),
 ("unproven with the genTime equal", UNPROVEN, UNPROVEN.replace('commit_time < rgen["instant"]', 'commit_time <= rgen["instant"]')),
 ("unproven names another code", '["problem_codes_not_proven"] = ["CRITERIA_COMMITTED_AFTER_CHECK"]', '["problem_codes_not_proven"] = ["CRITERIA_HASH_MISMATCH"]'),
 # the order of the exit codes
 ("X_KEY_FROM_INPUT a defect found", NOT_FOUND, NOT_FOUND.replace('"X_KEY_FROM_INPUT", ', "")),
 ("X_RP_KEYS_FROM_INPUT a defect found", NOT_FOUND, NOT_FOUND.replace('"X_RP_KEYS_FROM_INPUT", ', "")),
 ("X_TEST_KEY a defect found", NOT_FOUND, NOT_FOUND.replace('"X_TEST_KEY", ', "")),
 ("X_TSA_NOT_VERIFIED a defect found", NOT_FOUND, NOT_FOUND.replace('"X_TSA_NOT_VERIFIED", ', "")),
 ("X_TSA_UNVERIFIED a defect found", NOT_FOUND, NOT_FOUND.replace(', "X_TSA_UNVERIFIED"', "")),
 ("X_RECORD_TOKEN_MISMATCH not a defect found", NOT_FOUND, NOT_FOUND.replace('"X_TSA_UNVERIFIED"', '"X_TSA_UNVERIFIED", "X_RECORD_TOKEN_MISMATCH"')),
 ("a file that differs not a defect found", NOT_FOUND, NOT_FOUND.replace('"X_TSA_UNVERIFIED"', '"X_TSA_UNVERIFIED", "X_REMEDIATED_FILE_HASH_MISMATCH"')),
 ("a rejected key not a defect found", NOT_FOUND, NOT_FOUND.replace('"X_TSA_UNVERIFIED"', '"X_TSA_UNVERIFIED", "X_UNUSED_KEY_REJECTED"')),
 ("a refusal gives 1", REFUSED, REFUSED.replace("return 2", "return 1")),
 ("a refusal is not seen", REFUSED, REFUSED.replace('rep.get("refused")', "False")),
 ("74 before 1, as 0.12.2", FOUND, "        return 74"),
 ("cannot_run not looked at", '    if rep["cannot_run"]:       #', "    if False:       #"),
 ("every problem code proven", PROVEN, '        proven = set(rep["problem_codes"])'),
 ("no problem code proven", PROVEN, "        proven = set()"),
 ("a code and a block needed", FOUND, FOUND.replace("proven or", "proven and")),
 ("the blocks not looked at", FOUND, "        return 1 if proven else 74"),
 ("the codes not looked at", FOUND, '        return 1 if set(rep["local_blocks"]) - NOT_FOUND_DEFECTS else 74'),
 ("every block a defect found", FOUND, '        return 1 if proven or rep["local_blocks"] else 74'),
 ("74 and 1 the wrong way", FOUND, FOUND.replace("return 1 if", "return 74 if").replace("else 74", "else 1")),
 ("exit 0 with local blocks", CLEAN, '    return 0 if rep["accepted_as_stated"] else 1'),
 ("exit 0 not accepted as stated", CLEAN, '    return 0 if not rep["local_blocks"] else 1'),
 # the files of the command line
 ("a file not read is not said", '            unread.append("cannot read input: %s" % e)', "            pass"),
 ("a file refused is not said", "            refused.append(e)", "            pass"),
 ("the last refusal", "raise refused[0]", "raise refused[-1]"),
 ("a file not read hides a refusal", FIRST + UNREAD, UNREAD + FIRST),
 ("a file not read does not stop the run", UNREAD, ""),
 ("a file not read gives 2", UNREAD, UNREAD.replace("return 74", "return 2")),
 ("only the first file not read", '"; ".join(unread)', "unread[0]"),
 ("the refusal does not list the file not read", LISTED, "**{}"),
 ("the refusal always has cannot_run", LISTED, '**{"cannot_run": unread}'),
 ("the --keys file not read as a key file", "override = load(keyfile, key_file) if keyfile else None", "override = load(keyfile) if keyfile else None"),
 ("--vector parses the record as a file", DOC, "doc = load(path, strict_json_loads)"),
 ("the record read as bytes", DOC, "doc = load(path, bytes)"),
 ("--vector: 74 not given", '        if rep.get("cannot_run"):\n            return 74\n        return 0 if cmp_["agree"] else 3', '        return 0 if cmp_["agree"] else 3'),
]
TESTS = ["tests/test_pairs_of_defects_20261228.py", "tests/test_local_blocks.py", "tests/test_nemesis_141b.py", "tests/test_profile145.py",
         "tests/test_tsa_signature14.py", "tests/test_cli.py"]


def run(text):
    d = tempfile.mkdtemp()
    try:
        for x in ("tests", "tools", "vectors"):
            shutil.copytree(os.path.join(REPO, x), os.path.join(d, x))
        for x in ("fonti", "roots"):
            os.symlink(os.path.join(REPO, x), os.path.join(d, x))
        shutil.copy(os.path.join(REPO, "nucleo_arguments.py"), d)
        open(os.path.join(d, "war_verify.py"), "w", encoding="utf-8", newline="\n").write(text)
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        dead = []
        for t in TESTS:                                 # stops at the first test file that fails
            if subprocess.run([PY, "-B", t, "-f"], cwd=d, env=env, capture_output=True).returncode != 0:
                dead.append(t)
                break
        return dead
    finally:
        shutil.rmtree(d)


if len(sys.argv) > 2:
    part, parts = map(int, sys.argv[2].split("/"))
    M = M[part::parts]
ctl = run(src)
print("CONTROL (unmutated copy)", "FAILS %s" % ctl if ctl else "passes", flush=True)
if ctl:
    sys.exit(1)
killed = not_applicable = 0
for name, o, n in M:
    if src.count(o) != 1:
        print("NOT APPLICABLE", name, src.count(o), flush=True); not_applicable += 1; continue
    dead = run(src.replace(o, n))
    print("KILLED " if dead else "ALIVE  ", name, [os.path.basename(t) for t in dead], flush=True)
    killed += bool(dead)
print("killed %d/%d" % (killed, len(M)))
sys.exit(0 if killed == len(M) and not not_applicable else 1)   # a mutant not applied is a bench defect, not a kill
