# Changelog

Versions up to 0.12.0 are described in their commit messages and in the README sections named after each profile
("Profile 1.4.12", "Profile 1.4.11 rules", ...).

## 0.12.4 (2027-01-01)

- Security: a private key given to `war_verify.py` by mistake as an argument, in the place of a file or of an option's value, was repeated in
  the error (`cannot read input: ...`, `bad value ...`), so on the screen and in the log of a CI; 0.12.3 has the defect. Now it is a
  usage error, exit 64, nothing is read and the key is not repeated. **In the place of a file the exit was 74, or 1 or 2 for another defect
  found, and is now 64.** The form of a key: a PEM, 43 or more hexadecimal or base64 digits, a list of 31 or more bytes, a secret seed of
  Stellar; what is not recognised is in the README. A name with that form that is not there is refused too; for a file write `./` before it.
- The same for the programs of `tools/` that read arguments (exit 2).
- The rule is `nucleo_arguments.py`, a new file beside `war_verify.py`: copy both. Without it `war_verify.py` runs as before, with a
  warning on standard error.
- No reading of the profile changes, and no outcome of any vector.
- CI: on macOS on Arm Python 3.9 and 3.14, each set of dependencies at least once, no longer the versions between them; the author runs those on a
  Mac before a release. Linux, Windows and macOS on Intel are unchanged.

## 0.12.3 (2026-12-29)

The exit code of the command line changes in three cases; no reading of the profile changes, and no outcome of any vector
(README, "Version 0.12.3" and "Order of the exit codes").

- Security: `--keys K --tokens pkix --tsa-roots R` gave exit 0 to a record with a time-stamp token that did not hold (forged
  signature, another CA, any `tsa_signature` other than `verified`; criteria token or record token), and to a record whose record token covers another record, the latter
  without `--tokens pkix` too. The report said so (`tsa_signature`, `receipt_timestamp`), the exit code did not. **Exit 0 is
  now 1**, with `X_TSA_UNVERIFIED` or the new `X_RECORD_TOKEN_MISMATCH` in `local_blocks`. Concerned: whoever decides on the exit
  code of 0.12.2 or earlier. Without `--tokens pkix`, a token that fails the given `--tsa-roots` and whose time is not used is 1 too.
  0.12.2 never used the time of such a token; and a record with no token still gives exit 0, with the warning
  `CRITERIA_COMMITMENT_UNVERIFIED`. Without `--tsa-roots`, a token with no usable genTime is still no local block.
- A defect found comes before a check that could not run: **exit 74 is now 1** when a problem code or a local block that is a
  defect was found while `cryptography` or the `--tsa-roots` were missing. `cannot_run` still lists what was not checked. Exit 74 is
  left for "nothing found wrong, something not checked". Concerned: whoever retries on 74, or reads 1 as "every check ran".
  `--vector` is unchanged.
- A file refused as a file (not JSON, not I-JSON, a `--keys` file that holds `null`) is no longer hidden by one that cannot be read:
  exit 2 in every order (up to 0.12.2, 74 when the unreadable one came first), with the unreadable one in `cannot_run`. A record
  refused for what it holds, beside a file that cannot be read, is 74 as before: the record is not evaluated.
- `tests/test_pairs_of_defects_20261228.py`: 14 defects and 2 refusals, none, one and two at a time, with every check running,
  without readable roots and without `cryptography`; the 27 states of the three input files. All 5 tests fail on 0.12.2.
- `tools/fuzz.py`: the lax verifier (the positive control) stopped with an exception on every lone-surrogate case it
  failed, so that family had no real control. It now gives a verdict there; an exception is recorded (`lax_crashed`, 45 of its
  689 failures) and no longer satisfies the test that every family is caught. The README table said 42 for the family 1.4.11; it
  is 10, as `results/fuzz.txt` said.
- CI: macOS on Intel, Linux on Arm and Windows on Arm are added, each with the oldest Python it has and the newest; at most five
  macOS (Arm) jobs at a time. The CI runs every week too, and Dependabot proposes the new releases of the actions.
  The third-party inputs are downloaded by one job, `sources`, and kept in the Actions cache under the hash of `SOURCES.json`: a
  later run downloads only what is not there. Every job that uses them still checks each SHA-256.

## 0.12.2 (2026-11-28)

A secret given by mistake does not come out; no reading of the profile changes, and no outcome of any vector (README,
"Version 0.12.2").

- war-verify reads public material only, so a secret enters only by mistake: a private key, a seed or a password put in
  a key file, a relying party's list, a record or a TSA root file. 0.12.1 repeated some of it in its reports: a member
  name or a `key_id` of any length (in a refusal, a note, `details.rejected_keys`), the value of a key entry's
  `status`, a member name of the criteria document, and one byte of a file that is not UTF-8 ("can't decode byte 0x..
  in position N"). Measured on the files of the 0.12.1 release (SHA256SUMS checked): 9 of the 13 tests of
  `tests/test_secrets_20261127.py` fail there (61 failures and 3 errors of subtests, on Python 3.9.25 and 3.13.15); in
  43 of the 92 pairs of a key-file shape and a channel the canary comes out (13 of the 23 shapes).
- Now a member name (of the record, a key file, a relying party's list or the criteria document), and a `key_id` or a
  `status` of a key file or a relying party's list, is repeated up to 32 characters, a longer one only by its length
  ("<a name of 43 characters>"; long `key_id`s shown alike stay separate entries of `rejected_keys`, and a short one
  spelled like a shown one overwrites none); a file that is not UTF-8 is named by the position of the first bad byte,
  not by the byte. The values the signed record states, its `key_id`s among them, are repeated as written.
- A `--tsa-roots` file holding a private key is refused as a check that cannot run (exit 74, "holds a private key
  (PEM)" for any `-----BEGIN ... PRIVATE KEY-----` or `PRIVATE KEY BLOCK-----` block, encrypted or not, "(DER)" for
  PKCS#8, encrypted PKCS#8, PKCS#1 or SEC1), with any version of `cryptography`; 0.12.1 read the certificates beside
  it and ignored the key.
- `tests/test_secrets_20261127.py`: a canary (an Ed25519 seed, a key put where a name goes, a password, an environment
  variable) in every input that takes a key, searched in standard output and error and in every file left, raw and in
  hex, HEX, decimal, base64 and base64url at each offset; an audit hook checks that the command line starts no process
  and opens no connection; the source reads no environment variable. Positive control: the search finds each form, and
  a producer that repeats names is caught.

## 0.12.1 (2026-11-24)

Corrections of 0.12.0; no reading of the profile changes, and no outcome of any vector (README, "Version 0.12.1").

- `tools/fetch_sources.py` no longer fetches from a live URL. The issuer's key file had changed at
  api.babyblueviper.com (SHA-256 301a3531... against the pinned 2a4eb3cc...), so a fresh clone verified 449/450 sources
  and exited 1, and 4 of 455 tests failed. The key file is rebuilt from `selftest-pass.json` at 274159c (MIT),
  byte-identical to the file of 2026-10-18 (`fonti/issuer_274159c/checker-keys-20261018.json`); the two FreeTSA
  certificates come from web.archive.org captures with their pinned SHA-256. Rows of `SOURCES.json` have two closed
  forms (anything else: exit 2); downloads are read up to 16 MiB. `--live` reports drift (exit 3) or a URL that cannot
  be downloaded (exit 4) and writes nothing.
- `tools/score.py` refuses an unknown flag, option or value, a repeated option, an argument without `=` and an unknown
  `--set`, and a flag given another flag as its value, with exit 2 and the reason (0.12.0 ignored `criteria-noncharacters=report` and gave 129/129, exit 0).
  `war_verify.verify` raises `ValueError` on an unknown option key.
- `strict_json_loads` counts the nesting on the text before parsing, in constant memory: deeper than 64 is refused,
  deeper than 512 under `--criteria-limits readable`, with the same reason on every Python (0.12.0 relied on
  `RecursionError`: 2,000 nested arrays were refused on Python 3.9.25 and read on 3.14.8). A caller deep in its own
  stack that still reaches Python's limit gets the refusal "JSON nesting too deep for the call stack".
- Every file the command line reads (record, `--keys`, `--relying-party-keys`, `--tsa-roots`) is read up to 16 MiB,
  then refused (exit 2; a `--tsa-roots` file past the bound is a check that cannot run, exit 74).
- `tools/search0121.py`: the search of the entry points behind these corrections (`verify`, `inputs`, `argv`).
- `compare` (`--vector`) no longer stops with `TypeError` when an expected code list holds a list.
- Tests and tools open text files with `encoding="utf-8"`; `tools/score.py` names files with `/`; `.gitattributes`
  `* -text`.
- CI on every push: Linux, macOS and Windows, Python 3.9 to 3.14, each with the openssl command line, without it and
  without `cryptography`; actions pinned by commit; the live URLs as an informative job (warnings, red only if the tool
  fails). `release.yml`: the source archives of a tag, SHA256SUMS checked on its own line, build provenance attested.
- README: the babyblueviper1 files are under the MIT licence (the README said they state none); `SECURITY.md` added.
