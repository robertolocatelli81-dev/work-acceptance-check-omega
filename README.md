# war-verify: a clean-room verifier for work-acceptance records (profile 1.4.12)

`war_verify.py` checks a work-acceptance record (Trilatic draft profile 1.4.12 at
maximusrufus/work-acceptance-record@5f7517a, vectors 01-128, schema identifier `trilatic.acceptance-receipt/1.2`, unchanged since
1.2.1) the way the profile README describes, and refuses anything it does not understand. Version 0.12.4 does not repeat a private
key given by mistake as an argument (see "Version 0.12.4"). Version 0.12.3 corrects the exit code: a forged
time-stamp token no longer gives exit 0 (see "Version 0.12.3"). Version 0.12.2 keeps a secret given by
mistake out of its output and changes no reading (see "Version 0.12.2"). Version 0.12.1 corrects defects of
0.12.0 and changes no reading (see "Version 0.12.1"). Version 0.12.0 follows step 4 of 1.4.12,
which states in the text the readings Q36-Q38 that 0.12.0 already took (Q36 on the outcome fields; the note stays) and changes no
code here (see "Profile 1.4.12"), steps 4 and 12
of 1.4.11 (see "Profile 1.4.11 rules", X1-X7), steps 2 and 4 of 1.4.8 (see "Profile 1.4.8 rules", W1-W8), the
step 12 of 1.4.7 (see "Profile 1.4.7 rules", V1-V5, and "Profile 1.4.5 rules", U1-U9), on top of step 8 of 1.4.4 (see
"Profile 1.4.4 rules", T1-T7), the
1.4.3 clarifications (see "Profile 1.4.3 rules", S1-S8), the 1.4.2 rules (see "Profile 1.4.2 rules", R1-R10) and the
clarification of 2026-10-27 (cb7e8f1, vectors 88-90); the 1.4.11, 1.4.8, 1.4.7, 1.4.5, 1.4.4, 1.4.3, 1.4.2 and 1.4.1 sets (8ce7f42, 3e53aac, 6f7a075, c4b4bd4,
1b81ec9, 6bb7d0b, 85a310d, bc5a138, 48ab8c9, 06d3b94) still agree in full. The reading version 0.11.0 gave to profile 1.4.8 where 0.12.0
reads 1.4.11 otherwise (no note on a noncharacter, X4) is kept: `--profile 1.4.8` selects it. The readings version 0.10.0 gave to profile 1.4.7 where 1.4.8 fixes
them otherwise are kept: `--profile 1.4.7` selects them. The readings version 0.9.0 gave to profile 1.4.5 where 1.4.7 fixes
them otherwise are kept: `--profile 1.4.5` selects them. The reading version 0.8.0 gave to profile 1.4.4 where 1.4.5 fixes it
otherwise is kept: `--profile 1.4.4` selects it. The readings
version 0.7.0 gave to profile 1.4.3 where 1.4.4 fixes them otherwise are kept: `--profile 1.4.3` selects them, and
`--profile 1.4.2` the readings version 0.6.0 gave to profile 1.4.2 where 1.4.3 fixes them otherwise. The readings this
verifier gave to profile 1.2.1 (version 0.1.0) are kept: `--profile 1.2.1` selects all of them, and each one has
its own switch (see "Switches"). It was written from the profile README, the published test vectors and the RFCs it
names. No other implementation was opened, with these exceptions (see "What was read"): an issue comment that quotes
parts of the reference verifier was read before version 0.4.0, and the description of a probe vector before 0.4.1;
for 0.5.0 the payment form was taken from the function `_in_form` of the reference `verifier/check_payment.py`
(opened), and the reference `verifier/war_verify.py` of bc5a138 was searched once with `grep` and run as a black box
on this project's own probe documents. For 0.6.0, `verifier/`, `interop/` and `composition/` of 85a310d were not
opened; for 0.7.0, `verifier/` and `interop/` of 6bb7d0b were not opened, and of `composition/` only the
cb7e8f1..6bb7d0b diff of `COMPOSITION.md` was seen (printed with the README diff; it changes no rule this verifier
implements); for 0.8.0, `verifier/`, `interop/` and `composition/` of 1b81ec9 were not opened by the agent that wrote
it (two reviews and a fleet audit, under the same coordinator, opened parts of those folders at 1b81ec9 and 6bb7d0b: see
"What was read"); for 0.9.0, the agent that wrote it opened or downloaded no file of those folders, at any commit, and
it read the disclosure of those reads (see "What was read"); the same holds for 0.10.0, and its brief carried readings
of the coordinator (see "What was read"); the same holds for 0.11.0, and its brief carried a summary of the coordinator and
two reviews of 0.10.0 with measures of vectors 116-118 (see "What was read"); the same holds for 0.12.0, and its brief carried a
summary of the coordinator and the coordinator's measures of 0.11.0 on edge cases (see "What was read"). The set of 1.4.12 (5f7517a)
was made the default of 0.12.0, with no change of `war_verify.py`, by an agent that opened or downloaded no file of those folders or of
`x402_capture/capture_gate.py`, at any commit; its brief carried the coordinator's measures of 0.12.0 on 127-128 (see "What was read").

Licence of this project's own files: MIT OR Apache-2.0 (`LICENSE-MIT`,
`LICENSE-APACHE`), but for `nucleo_arguments.py`: Apache-2.0, the unmodified `nucleo/arguments.py` of
[omega-nucleo-comune](https://github.com/robertolocatelli81-dev/omega-nucleo-comune) v0.11.2 (commit 4362d25, same author). The new vectors in `vectors/` are CC0, like the upstream vectors.

Third-party inputs are **not included** in this repository. `python3 tools/fetch_sources.py` downloads them from the
commits and URLs pinned in `SOURCES.json` into `fonti/` and `roots/`, and keeps a file only if its SHA-256 matches;
the tests need them. Their licences are their authors': the profile README is CC BY 4.0
(maximusrufus/work-acceptance-record), the upstream vectors (127-128 at 5f7517a; 119-126 at 8ce7f42; 116-118 at 3e53aac; 112-115 at 6f7a075; 110-111 at c4b4bd4; 108-109 at 1b81ec9; 91-107 at 6bb7d0b; 88-90 at cb7e8f1; 01-87 at 85a310d; 01-59 at 48ab8c9, then the head of PR #1, merged on
2026-10-27; 01-57 at bc5a138; 01-47 at 06d3b94, 01-46 at 4daf721, 01-36 at eb0f30b, 01-27 at 42b4ed0) and the Tetsurohhori vectors carry
CC0-1.0, and the babyblueviper1 vectors and the issuer files (`selftest-pass.json` and its README) are under the MIT licence of
babyblueviper1/preaction-governance-conformance (its root `LICENSE`, the same blob at 431525f and 274159c, read on 2026-11-24; up to
0.12.0 this sentence said they state no licence). Every file is fetched from a dated copy: a commit, or for the two FreeTSA
certificates a web.archive.org capture (14 October and 5 November 2026) whose bytes have the SHA-256 pinned since 2026-10-18; their
site states no licence, so they are not included. The issuer's key file, which no licence covers at its live URL
(api.babyblueviper.com), is not fetched there: `checker-keys-20261018.json` is rebuilt from the `inputs.keys` of `selftest-pass.json`
at 274159c, in the member order of the file fetched from that URL on 2026-10-18, and has the SHA-256 of that file (2a4eb3cc...).
`python3 tools/fetch_sources.py --live` compares the live URLs with the pinned bytes and reports drift (exit 3; 4 when a live URL cannot be downloaded) without changing
anything; the suite never reads a live URL. Measured on 2026-11-24: the live key file has changed (SHA-256 301a3531..., a member
`evaluators` added; `keys` unchanged), and `war_verify.py` refuses it as a `--keys` file (exit 2, unknown member in `keys`); the
two FreeTSA files are unchanged. Up to 0.12.0 the key file was pinned at its live URL, so a fresh clone stopped at 449/450 sources
and four tests failed (`test_cli`, `test_local_blocks`, `test_profile145`, `test_profile147`).

## What it checks

Profile steps 1-9 and 12, with the problem and warning codes of step 8:

1. schema, canonicalization and suite are the ones of the profile, otherwise refusal with the outcome
   `{"refused": true, "reason": "unknown schema, canonicalization or suite"}`;
2. RFC 8785 canonical form of `receipt` (own implementation, tested on RFC 8785 Appendix B), Ed25519 signature with
   the key named by the signed `receipt.key_id`. An envelope `signature.key_id` that differs is `SIGNATURE_INVALID`.
   Key rule: if the key named by `receipt.key_id` is not a canonical encoding of a point of prime order, the
   record is `KEY_REJECTED` and no signature check runs (another bad entry in the key file gives the local block
   `X_UNUSED_KEY_REJECTED`, see `--key-rule`). From 0.11.0 (1.4.8) the R of the signature must be a canonical point of
   prime order, else `SIGNATURE_INVALID` (W1);
3. delivered and original files, when supplied (`delivered_file_base64`, `original_file_base64`);
4. criteria document hash, and that the results correspond to the criteria; from 0.11.0 (1.4.8), `CRITERIA_UNREADABLE` for
   a document that cannot be read (W3-W7); from 0.12.0 (1.4.11), also for the four cases step 4 names under "I-JSON" (X1), which
   0.11.0 already read so; a noncharacter, which RFC 7493 2.1 forbids, is read and noted (X4); profile 1.4.12 (5f7517a) states that it
   does not make the file unreadable (127, 128; Q36 closed);
5. criteria commitment: imprint of the criteria token (SHA-256 by OID), its genTime against `committed_at`,
   fallback to `committed_at` with `CRITERIA_COMMITMENT_UNVERIFIED`, strict "earlier than" against the reference
   time, which is the earlier of `issued_utc` and a covering record token's genTime. A token's stated `accuracy`
   widens the comparison, a token without one is taken at its genTime, and `ordering` is ignored. From 0.6.0
   (1.4.2): times to the millisecond (criteria up, reference down), a `genTime` outside DER UTC form gives no time,
   and a stated time outside `YYYY-MM-DDTHH:MM:SS[.fff]Z` is `RECEIPT_TIME_UNREADABLE` (R4, R5); from 0.7.0 (1.4.3)
   the fraction has one to three digits (S4) and `committed_at` agrees with `genTime` only to the second, without
   a fraction (S5);
6. record token imprint (`none` / `imprint_match` / `imprint_mismatch`); the unsigned envelope `timestamp` never
   decides it. Profile step 6: "the unsigned `timestamp.digest_sha256` field is informative and never decides the
   outcome": from 0.5.0 a `digest_sha256` outside its form (not a string of 64 lower-case hexadecimal digits) is the
   local code `X_TIMESTAMP_METADATA_MALFORMED` and a note, not a refusal (0.4.1 refused it). The other members of the
   envelope timestamp are not named by the profile and keep the issuer's form, as before (refused outside it; an
   unknown member is a note under `--unknown-fields report`);
7. verdict recomputed from the results;
8. independence: checker is the signer (by the signed `key_id`, R7), key collision (keys compared as decoded bytes),
   self-check label, producer declared by its name (T2, T3), a stated party `key_id` that is repeated or not canonical
   (derived `self-checked`, R6) or that is empty or unlisted under an independent claim (T5), a producer key the
   relying party's own list does not hold under an independent claim (step 12 of 1.4.5, U3-U5) or that fails the point
   rule of step 2 under the same claim (step 12 of 1.4.7, V3, V4), and the stated
   `independence` against the one derived from the parties block;
9. time-stamp authority signature (profile 1.4.1): with relying-party anchors (`inputs.tsa_roots_base64` in the
   vectors, or `--tsa-roots`), `tsa_signature` has one key per token present (`criteria`, `receipt`) with the value
   `verified`, `failed`, `untrusted`, `unsupported` or `no_signer`; without anchors `not_evaluated`. It never changes
   another member. `--tokens pkix` in addition stops using the time of a token that is not `verified`
   (`details.token_authentication`, a local choice, see "Switches").

How the values are assigned:
- `no_signer`: no SignerInfo, or no certificate in the token matches the SignerInfo's `sid` (certReq=false);
- `unsupported`: a TSA key or signature algorithm outside the closed list this verifier implements, which is the
  profile's required set: RSA PKCS#1 v1.5 and ECDSA on P-256 or P-384. RSASSA-PSS (optional in 1.4.1), other curves
  (P-521 included), Ed25519 and other key types are `unsupported`; so is a digest algorithm outside SHA-1/SHA-2. The
  key algorithm is read from the signer certificate's SubjectPublicKeyInfo by this verifier's own DER parser
  (`rsaEncryption`, `id-ecPublicKey`), so an unknown one is `unsupported` on every `cryptography` version, before the
  engine loads the key; a key under a listed algorithm that the engine cannot load is `failed`;
- `failed`: anything else about the token itself: content-type or message-digest attribute, the signature over the
  signed attributes, the ESS signing-certificate binding, EKU (`id-kp-timeStamping` only, critical, RFC 3161 2.3),
  `TSTInfo.tsa` naming another subject, the signer certificate outside its validity at genTime, more than one
  SignerInfo;
- chain: a chain of CA certificates (each signature verified, basicConstraints CA, keyUsage keyCertSign when
  present, and every issuer other than the anchor valid at genTime) must reach a supplied anchor. An issuer that
  fails one of these checks gives `failed` whether or not the chain reaches a supplied anchor (bc5a138 step 9,
  vectors 38 and 54; until 0.4.1, `untrusted` when it did not). No path to a supplied anchor is `untrusted`. The anchor's own validity period is not checked;
  the signer's is, even when the signer certificate is itself supplied as the anchor. A root carried in the token
  is used only if the same certificate is supplied as an anchor. The anchor is reached by subject name and public
  key (1.4.1 at d79a737: "matched by subject name and public key, RFC 5280 6.1.1, not by certificate bytes"): the
  supplied anchors are issuer candidates in the walk and the walk stops at the first of them, so a cross-signed copy
  of the anchor inside the token reaches it, and a certificate with the anchor's name but another key does not
  (`tests/test_nemesis_141b.py`).
- A certificate carried in the token whose DER or extensions do not parse (for example a duplicate extension) is
  not used: `failed`, and when it was the one named by the SignerInfo also `no_signer`. An anchor like that is
  refused in `inputs.tsa_roots_base64` and skipped by `--tsa-roots` (exit 74 when nothing readable is left). A
  `TSTInfo.tsa` that is not a directoryName holding a Name is `failed`.
- When one token has defects of several classes, the value is `failed` if any check that can run fails, otherwise
  `no_signer`, then `unsupported`, then `untrusted` (profile 1.4.1; `--tsa-precedence failed-first`, the default).
  `evaluability-first` (`no_signer`, then `unsupported`, before `failed`) is the order another verifier reported for
  1.4; it is kept for comparison and disagrees with vectors 44-46 by construction.
- An empty `tsa_roots_base64` array is "without relying-party anchors": `not_evaluated`, with a note (1.4.1, 43).
- Vector member `tsa_signature_accepted` (1.4.1, vector 40): per token, further values that also conform. Closed
  grammar (keys `criteria`/`receipt`, each a non-empty array of distinct step-9 values), otherwise refusal.

The output has the nine fields of the vectors' `expected` objects, plus `accepted_as_stated`, `extension_codes`
(this verifier's own observations, prefixed `X_`, never mixed with the profile's codes), `notes` and `details`.

## What it does not check

- Without anchors it does not verify the time-stamp authority's signature (profile 1.4.1 step 9: `not_evaluated`).
  The tokens of vectors 01-30 are "imprint-and-time fixtures" with no SignerInfo: with anchors they read `no_signer`.
- Revocation of TSA or CA certificates: no CRL or OCSP is fetched (profile 1.4.1: "Revocation is not checked").
- The optional `receipt.payment` member against a chain: it is covered by the signature like the rest of the body,
  but no settlement is looked up (the profile makes it outcome-neutral). Its form is the one bc5a138 states (README and
  `verifier/check_payment.py`): exactly `protocol`, `scheme`, `network`, `asset`, `payer`, `pay_to`, `amount`,
  `nonce` and optionally `settlement_tx`, all strings; `protocol` `x402`, `scheme` `exact`; `network` `eip155:` and a
  decimal chain id without leading zeros, 1 to 32 digits; `amount` a decimal string without leading zeros; `asset`,
  `payer` and `pay_to` 20 bytes, `nonce` and `settlement_tx` 32 bytes, each `0x` and hexadecimal digits of either
  case. "A member outside it changes no outcome" (vector 55): from 0.5.0 a payment outside the form is a note naming
  the defect and `unsupported`, not a refusal (0.4.1 refused it); one inside the form is a note too. The rules for the
  whole document still apply inside `payment`: an integer outside plus or minus (2^53 - 1), for example an `amount`
  of 1000000000000000000 written as a JSON number, refuses the record (see "Closed by construction"), although
  RFC 8785 3.1 only asks that a number be expressible as an IEEE 754 double.
- OpenTimestamps proofs. The issuer README says its criteria commitment comes with an OpenTimestamps proof, but
  `selftest-pass.json` contains no OpenTimestamps data, so there was nothing to check.
- Whether a criterion was judged correctly. A record states a checker's findings; this tool checks the record.
- How a `relying_party_keys` list was obtained, or who holds a key: profile 1.4.5 step 12, "Where the key came from
  shows who controls it, not that its holder is a party other than the issuer". See U8 and Q30.

## Closed by construction

Every member of every object is either understood or the input is refused with a reason naming the path, with the
exceptions the profile itself fixes, each listed in `notes` and never ignored silently: the members
`numbers_for_canonicalization` (bc5a138 vectors 52 and 57), `numbers_exponent_form` (85a310d vector 84) and
`keys_utf16_order` (85a310d vector 85) of `receipt.tools` (any other member of `receipt.tools` is an unknown member),
a `receipt.payment` outside its form (vector 55), a `digest_sha256` outside its form in the unsigned envelope
`timestamp` (step 6), a `statusString` whose `UTF8String` holds bytes that are not UTF-8 (vectors 50 and 51), and the
1.4.2 cases that are outcomes, not refusals (non-canonical base64 in a signature, a key entry, a token or a supplied
file; an upper-case digest; a token `genTime` that is no usable time; a stated time in another form; a repeated
`key_id`: see "Profile 1.4.2 rules"), and the 1.4.3 cases (a digest string that is not 64 hexadecimal digits,
`X_DIGEST_MALFORMED`; an empty signed or envelope `key_id`, `X_KEY_ID_EMPTY`; a non-canonical key entry that no
verification uses, the local block `X_UNUSED_KEY_REJECTED`: see "Profile 1.4.3 rules"), and the 1.4.4 cases (no
`parties.producer` or no `name` in it; a `parties.*.name` that is not a string, `X_NAME_NOT_STRING`: see "Profile 1.4.4
rules"), and the 1.4.5 cases (an entry of `relying_party_keys` that cannot be read holds no key, the local block
`X_UNUSED_KEY_REJECTED`: see "Profile 1.4.5 rules", U9), and the 1.4.7 cases (a `key_id` that `relying_party_keys` repeats,
the note `X_RP_KEY_ID_REPEATED`; a producer's key that fails the point rule, `X_RP_PRODUCER_KEY_POINT_RULE`: see "Profile
1.4.7 rules", V1, V3), and the 1.4.8 case (a criteria document that cannot be read, `CRITERIA_UNREADABLE`, with its reason in
`details.criteria_unreadable`: see "Profile 1.4.8 rules"; from 1.4.11 that includes a criteria file that is not I-JSON: see "Profile
1.4.11 rules"). A member of another type than the specification gives is refused with the step
1 outcome (1.4.2 R8). That includes duplicate JSON member names, lone surrogates, integers outside the I-JSON range of plus or minus
(2^53 - 1), a byte order mark, base64 that is not canonical in `tsa_roots_base64`, any non-DER encoding in a token
(a `genTime` element not tagged GeneralizedTime included). A signature whose R fails the rule is not refused: it is
`SIGNATURE_INVALID` (W1; the sentence here said "refused" up to 0.10.0, which no version did). An Ed25519 public key in the key file that is not
canonical or not of prime order is not refused: as the signer's key it is `KEY_REJECTED` (profile 1.3 step 2), as
any other entry it is the local block `X_UNUSED_KEY_REJECTED`. Under `--profile 1.2.1` the input is refused, as in
version 0.1.0.

Where a standard says what to do with an unknown element, that rule is followed and listed in `notes`: a
non-critical TSTInfo extension is ignored (RFC 5280 4.2), a critical one is refused, and an unknown PKIStatus is an
error (RFC 3161 2.4.2). The imprint, `genTime` and `accuracy` are read from the signed `TSTInfo` only, "never other
bytes of the response, such as `PKIStatusInfo.statusString`" (bc5a138 step 5). A `statusString` whose `UTF8String`
holds bytes that are not UTF-8 (the layout of vectors 50 and 51) is listed in `notes` and not read (0.4.1 refused the
response; `tests/test_status_info.py`), so an imprint copied there in the unsigned `statusString` of a genuine token
gives `CRITERIA_TIMESTAMP_MISMATCH` for the criteria token and `imprint_mismatch` for the record token, as vectors 50
and 51 expect. Anything else outside `PKIFreeText` (RFC 4210 5.1.1: an empty sequence, a member that is not a
`UTF8String`, a member that is not DER, an element of `PKIStatusInfo` other than one `statusString` sequence and one
`failInfo` in that order) is refused like any other DER defect of the response: no vector or sentence of the profile
fixes it (0.4.0 accepted any sequence silently). A `failInfo` must still be a DER `BIT STRING`
(unused bits zero and, as `PKIFailureInfo` is a named bit list, no trailing zero bits, X.690 11.2), else refusal: no
vector or sentence of the profile says otherwise.

The profile does not define the envelope, key-file or criteria-document formats. The member sets accepted for
them are those found in the published inputs (the 26 documents of the 1.2.1 round and the 27 vectors of 1.3). For the criteria document, only `criteria[].id`, `required` and
`title` are interpreted, and the other members are listed in `notes`; which of them have a type is reading Q34. `--unknown-fields report` turns refusals
for unknown members into notes (the four exceptions above are notes under both values).

The verifier's own limits (0.12.1) are fixed in the code, not left to the interpreter: a file (record, `--keys`,
`--relying-party-keys`, each `--tsa-roots` file) larger than 16 MiB (16,777,216 bytes) is not used, with the reason
"file larger than 16777216 bytes", before it is parsed, and is read no further: a refusal (exit 2) for the record and the two key files, a check that cannot run (exit 74) for a `--tsa-roots` file (0.12.0 read every file to its end); the nesting of a
JSON text is counted on the text before it is parsed, so a text deeper than 64 is refused with the same reason on every Python
(see "Version 0.12.1"); an option key that `war_verify.verify` does not know is an error (`ValueError`), and so is an option of
`tools/score.py` (exit 2, with the reason).

## Version 0.12.4: a private key given as an argument

A private key put by mistake in the place of a file, or of an option's value, was repeated in the error up to 0.12.3. Now any argument with the
form of a private key (a PEM, 43 or more hexadecimal or base64 digits, a list of 31 or more bytes, a secret seed of Stellar) is a usage error,
exit 64, before anything is read, and is not repeated. For a file whose name has that form write `./` before it. The rule is in `nucleo_arguments.py`, to be
kept beside `war_verify.py`; without it there is a warning on standard error and the rest works. No reading and no outcome of a vector changes.
Not always recognised, and then repeated as before: a secret shorter than 43 characters; a key with an extension (`KEY.json`); a key that is the
whole name of a file in a folder that is there; a hexadecimal key after a `/`; for the programs of `tools/`, a seed of Stellar after `--`; the
other cases are in the README of omega-nucleo-comune 0.11.2. The shell and its history have seen the key all the same: replace it.

## Version 0.12.3 (2026-12-29): the exit code when a token is forged, or a check cannot run

Three corrections of the exit code, which is this verifier's own: the profile states outcomes, and no exit code for a record. No reading of
the profile changes, and no outcome of any vector.

- **Security.** With `--keys K --tokens pkix --tsa-roots R`, versions up to 0.12.2 gave exit 0 to a record whose criteria token or
  record token did not hold (a forged signature, another CA, any `tsa_signature` other than `verified`), and to a record whose record token covers another record. The
  report was right (`tsa_signature` `failed` or `untrusted`, `X_TSA_UNVERIFIED`, `receipt_timestamp` `imprint_mismatch`); the exit
  code was not. All give exit 1 now. Who is concerned: a caller that reads the exit code and not the report. A record token over
  another record gives exit 1 without `--tokens pkix` too (`X_RECORD_TOKEN_MISMATCH`, a new extension code). What 0.12.2 did not do:
  it never used the time of a token that did not hold (the report fell back to `committed_at`, or to `issued_utc` as the reference).
  And exit 0 does not say that a token was supplied, in any version: the same record with its tokens taken away gives exit 0, with the
  warning `CRITERIA_COMMITMENT_UNVERIFIED`.
- **A defect found beside a check that cannot run.** Up to 0.12.2 the exit was 74 whatever had been found; now a defect found gives
  exit 1, and the report still lists in `cannot_run` what was not checked (see "Order of the exit codes"). Who is concerned: a
  caller that installs what is missing and tries again on 74, or that reads exit 1 as "every check ran".
- With a file that is refused as a file (not JSON, not I-JSON, a `--keys` file that holds `null`) and another one that cannot be
  read, the exit is 2 in every order (up to 0.12.2, 74 when the one that cannot be read came first), and the refusal names in
  `cannot_run` the file that was not read. A record refused for what it holds (an unknown schema, an unknown member) beside a file
  that cannot be read gives 74 as before: the record is not evaluated. Under `--vector` the record is not parsed as a file.

## Version 0.12.2 (2026-11-28): a secret given by mistake does not come out

war-verify reads public material only (a signed record, public Ed25519 keys, TSA certificates); it reads no environment
variable, starts no process and opens no connection. A secret can enter only by mistake: a private key, a seed or a
password put in `--keys`, `--relying-party-keys`, `inputs.keys`, `inputs.relying_party_keys`, `--tsa-roots`,
`inputs.tsa_roots_base64` or the record file itself. None of it comes out in the report, in standard error or in a
traceback:

- an unknown member (a JWK `d`, a `private_key`) is refused or noted by its name, never its value;
- a member name (of the record, a key file, a relying party's list or the criteria document), and a `key_id` or a
  `status` of a key file or a relying party's list, is repeated up to 32 characters, a longer one only by its length
  (`<a name of 43 characters>`), since a key put where a name goes is a key (0.12.1 repeated them whole). The values
  the signed record states, its `key_id`s among them (`signature.key_id`, `receipt.key_id`,
  `receipt.parties.*.key_id`), are the public evidence the verifier is asked about and are repeated as written
  (`details.verification_key_id`, `signature_reason`, `X_KEY_ID_SPLIT`), as is a key file's `key_id` that the record
  names;
- a file that is not UTF-8 (a raw seed given as a key file) is named by the position of its first bad byte (0.12.1
  repeated the byte);
- a `--tsa-roots` file that holds a private key, PEM (any `-----BEGIN ... PRIVATE KEY-----` or
  `PRIVATE KEY BLOCK-----` block, encrypted or not) or DER (PKCS#8, encrypted PKCS#8, PKCS#1, SEC1), is refused,
  a check that cannot run (exit 74 when no defect is found), with any version of `cryptography` (0.12.1 read the certificates beside it and ignored the key).

`tests/test_secrets_20261127.py` puts a canary in each of those inputs (23 key-file shapes by four channels, four raw
files by three, three PEM private keys as a `--tsa-roots` file and in a folder, four DER private keys as a file and
beside a certificate in a folder, three other root files, three
`tsa_roots_base64` items, a canary in the environment of every run) and
searches standard output, standard error and every file left, raw and in hex, HEX, decimal, base64 and base64url at
each offset; an audit hook counts any process or connection. On the files of the 0.12.1 release 9 of its 13 tests
fail (the canary comes out in 43 of the 92 pairs of a key-file shape and a channel); see "Tests" for the measures.

## Version 0.12.1 (2026-11-24): corrections, no reading changed

Defects of 0.12.0 found on 2026-11-24 by a review and by a search of every entry point; each correction has a test in
`tests/test_release_0121.py` that fails on 0.12.0 (see "Tests"). No outcome of any vector changes. Measured on 2026-11-24:
`tools/score.py` gives 129/129 documents and 1175/1175 fields on the default set (5f7517a with the live record), as 0.12.0 did; at
the head of maximusrufus/work-acceptance-record on that day, b56d959, vectors 01-128 are blob-identical to the default set, and 129
and 130 (control characters in the criteria file, CC0, published after 0.12.0) agree 9/9 fields each with `--vector`, on 0.12.1 and
on 0.12.0: 131/131 documents and 1193/1193 fields with the live record. The whole-set tests of the older sets pass unchanged (see
"Tests"); `tools/fuzz.py` gives 930/930, `tools/readings1411.py` and `tools/readings148.py` the counts stated below.

- `tools/fetch_sources.py` pinned the issuer's key file at its live URL, which changed: a fresh clone verified 449/450 sources and
  exited 1, and four tests failed. Every row of `SOURCES.json` is now a dated copy, and the key file is rebuilt from the record at its
  commit (see the licence paragraph above). The rows have two closed forms; any other row, a path outside `fonti/` and `roots/` or a
  URL that is not a dated copy is refused (exit 2), and a download is read up to 16 MiB. `--live` is the separate, optional drift check
  (exit 3 on a drift, 4 when a live URL cannot be downloaded; the CI reports both as warnings).
- `tools/score.py` accepted an unknown option and ignored it (`criteria-noncharacters=report`, with a hyphen, gave 129/129 and exit
  0). An unknown flag, option or value, an option given twice, an argument without `=`, an unknown `--set` and a flag given another flag as its value are now refused with
  exit 2 and the reason (0.12.0 kept the last of two values given for one option, and stopped with a traceback on an argument
  without `=` and on an unknown `--set`). `war_verify.verify` ignored an unknown option key
  too; it now raises `ValueError`.
- `strict_json_loads` left its nesting bound to `RecursionError`, which `json.loads` raises at a depth that depends on the Python
  and its stack: measured on 0.12.0 with 2,000 nested arrays under `--criteria-limits readable`, Python 3.9.25 refused the text
  ("JSON nesting too deep") and Python 3.14.8 read it. The depth is now counted on the text first, in constant memory: deeper than 64
  is refused as "JSON nesting deeper than 64" (the reason the limit already gave where Python parsed the text), and under
  `--criteria-limits readable` deeper than 512 as "JSON nesting deeper than 512", on every Python. A library caller already deep in its
  own stack can still reach Python's limit within 512 levels (a review measured it with a caller 600 frames deep: `RecursionError` on
  Python 3.9.25 and 3.11.2, read on 3.13.15 and 3.14.8); that is refused as "JSON nesting too deep for the call stack", never raised.
- Every file was read to its end, so a device or a pipe that never ends was read until memory ran out; now 16 MiB at most (see
  "Closed by construction").
- `compare`, used by `--vector`, stopped with a `TypeError` traceback when an expected `problem_codes` or `warning_codes` list held a
  list or an object; such a list now disagrees.
- Tests and tools open every text file with `encoding="utf-8"`, `tools/score.py` names files with `/` on every system, and
  `.gitattributes` keeps every file's bytes as committed (`* -text`). The CI runs on every branch push, on Linux and Windows,
  Python 3.9 to 3.14, each with the openssl command line, without it, and without `cryptography` (see "Tests"), and on macOS with 3.9
  and 3.14, each of the three at least once (the author runs the versions between on a Mac before a release), with the actions
  pinned by commit; `release.yml` publishes the source archives of a tag with SHA256SUMS and build provenance (see `CHANGELOG.md`;
  `SECURITY.md` for reports).

## Profile 1.4.12 (5f7517a, vectors 127-128; version 0.12.0, no change of code)

Profile 1.4.12 (maximusrufus/work-acceptance-record@5f7517a, 2026-11-10: one sentence of step 4 rewritten and two added, two new rows
of the vector table, the changelog entry, the heading, the sentence on the reference verifier and the implementations table) is the
default set from this commit. Its changelog: "Settles three questions raised by robertolocatelli81-dev (x402-foundation/tsc#4). Q36:
the four cases of profile 1.4.11 are the I-JSON checks and the list is closed; a noncharacter in a member name or a string value is
readable (127, 128). Q37: the integer limit applies to numbers written without fraction or exponent. Q38: a number overflows only when
it rounds to an infinite double. Text only: vectors 01-126 and their outcomes are unchanged, and the reference verifier is unchanged."
Step 4 at 5f7517a replaces "The file must also be I-JSON (RFC 7493) and is otherwise unreadable when" with "It is also unreadable
when", keeps the four cases of 1.4.11, and adds: "These four are this profile's I-JSON (RFC 7493) checks, and the list is closed
(profile 1.4.12): a noncharacter in a member name or a string value does not make the file unreadable (127, 128). An integer is a
number written without fraction or exponent, so `9007199254740992.0`, `9.007199254740992e15` and `1e16` are readable; a number
overflows only when it rounds to an infinite double, so underflow (`1e-400`) and digits beyond what a double holds are readable."
It states no new problem or warning code.

- **Q36 is closed, as read by 0.12.0 on the outcome fields.** 127 (U+FFFE, as UTF-8 bytes, in a string value) and 128 (U+FDD0, as
  UTF-8 bytes, in a member name) expect "readable, no problems". Under the default `--criteria-noncharacters report` both agree, 9/9
  fields each; the report also carries the note `X_CRITERIA_NOT_I_JSON` with the code point, in `notes`, which no outcome field reads.
  `--criteria-noncharacters readable`, and `--profile 1.4.8`, which selects it, give the same outcome with no note.
  `--criteria-noncharacters unreadable` is **outside profile 1.4.12** for 127 and 128 (`CRITERIA_UNREADABLE`, 8/9 fields each). The
  note cites RFC 7493 2.1, which 1.4.12 does not change; that the profile's I-JSON checks are the four of step 4 is what 1.4.12 adds.
- **Q37 and Q38 are stated as X2 and X3 read them.** The numbers the sentence names are readable under the defaults, and so are
  the edges of X2 and X3 that it implies; 2^53 written as an integer and a number that rounds to an infinite double stay unreadable
  (122, 123). Measured in "Results, profile 1.4.12".
- **No code changes.** `war_verify.py` is byte-identical to the one of `a5238a9` (0.12.0, the commit `CONFORMANCE.md` at 5f7517a
  lists as `ba53b5d`, which changed the README only), so the version stays 0.12.0 and the report still says `war_verify 0.12.0`. Its
  docstring and usage text name profile 1.4.11 at 8ce7f42 ("draft profile 1.4.11", "defaults follow profile 1.4.11
  (maximusrufus/work-acceptance-record@8ce7f42"): the rules they describe are those of 1.4.11, which 1.4.12 keeps. The note
  `X_CRITERIA_NOT_I_JSON` keeps its 0.12.0 words, "step 4 names no trigger for it: read (reading Q36; --criteria-noncharacters
  unreadable refuses it)": step 4 of 1.4.12 still names no trigger for a noncharacter, and Q36 is the question 1.4.12 closes. The
  vector set of `tools/score.py` and the tests change (see "Tests"). No `--profile 1.4.11` is added: 1.4.12 fixes no outcome that
  0.12.0 gave otherwise.
- Q32-Q34 are not answered by 1.4.12, and stay open.

## Profile 1.4.11 rules (8ce7f42, vectors 119-126; version 0.12.0)

Profile 1.4.11 (maximusrufus/work-acceptance-record@8ce7f42, 2026-11-07: the sentence added to step 4, the two sentences added to
step 12, eight new rows of the vector table, and the changelog entries of 1.4.9, 1.4.10 and 1.4.11) is the default from 0.12.0. It
states no new problem or warning code. Its changelog says it "Settles two questions raised by robertolocatelli81-dev": Q35 and Q31
of this README, and "Vectors 01-118 and their outcomes are unchanged". Releases 1.4.9 and 1.4.10 are errata, "Text only: no
requirement, reference verifier code or vector outcome changes"; the sentence 1.4.10 added to step 4 ("Inputs the list does not
name ... are not specified by this profile") is replaced by 1.4.11. Rules X1-X7 below are written from that text and RFC 7493; the
number after each rule is the vector that fixes it, and a rule with no number has no vector. Version 0.11.0 already gave every
outcome of 119-126 (measured below); the one rule that changes code is X4. Where 0.11.0 read the input otherwise, `--profile 1.4.8`
keeps it (see "Switches"); the rules W1-W8, V1-V5, U1-U9, T1-T7, S1-S8 and R1-R10 are unchanged, except as X1, X5 and X6 say.

- **X1 the limits of the criteria file** (121-126; closes Q35). "The file must also be I-JSON (RFC 7493) and is otherwise unreadable
  when it starts with a byte-order mark (121), holds an integer outside ±(2^53−1) (122), holds a number that overflows to infinity
  (123), or holds a value, scalar or container, more than 64 levels below the root, the root being level 0 (124-126)". These are the
  four cases Q35 named, and `CRITERIA_UNREADABLE` is the reading 0.11.0 took (`--criteria-limits unreadable`, the default): Q35 is
  closed, and the code that implements it is unchanged. `--criteria-limits readable` stays, and is **outside profile 1.4.11** for
  121-124 and 126. Depth: the root is level 0, so the value of a member of the root object is level 1; a scalar or an empty array
  or object at level 64 is readable (125: a number), and any value at level 65 is not, whether it is a number (126), an array (124),
  an object, a string, `true`, `false` or `null`, empty or not; so an array or an object at level 64 that holds anything is not. A member name is not a value: it sits with the value it names. W7 stands: the hash comes first, and the
  limits are read only when it matches.
- **X2 "an integer"** (122). A number written with neither a fraction nor an exponent, the `int` of RFC 8259 6 alone, as 122 writes
  2^53: `9007199254740992`, `-9007199254740992` and any integer of more digits are unreadable, `9007199254740991` and
  `-9007199254740991` are readable. A number with a fraction or an exponent is no integer here, even when its value is a whole number:
  `9007199254740992.0`, `9.007199254740992e15` and `1e16` are readable, as in 0.11.0. Reading Q37; **stated so by 1.4.12 (5f7517a,
  step 4)**: "An integer is a number written without fraction or exponent".
- **X3 "a number that overflows to infinity"** (123). A number whose value, rounded to the nearest double (round to nearest, ties
  to even, as the conversion of Python's `float`), is infinite: `1e400`, `-1e400` and `1.7976931348623159e308` are unreadable,
  `1.7976931348623157e308` is not. A number that underflows to zero (`1e-400`) does not overflow, and a number with more digits than
  a double holds (`3.141592653589793238462643383279`) is read as its nearest double: both are readable, as in 0.11.0. Reading Q38;
  **stated so by 1.4.12 (5f7517a, step 4)**: "a number overflows only when it rounds to an infinite double, so underflow (`1e-400`) and
  digits beyond what a double holds are readable".
- **X4 the rest of I-JSON** (no vector; reading Q36). "The file must also be I-JSON (RFC 7493)". RFC 7493 2.1: "Object member names,
  and string values in arrays and object members, MUST NOT include code points that identify Surrogates or Noncharacters as defined by
  [UNICODE]. This applies both to characters encoded directly in UTF-8 and to those which are escaped". Every other "MUST" of RFC
  7493 2 is already a trigger of step 4: UTF-8 (2.1), a lone surrogate (2.1; `"\uD800\uDEAD"` "would be legal", so a pair is one
  character and readable, W5), a repeated member name (2.3). Noncharacters are not: the 66 code points U+FDD0-U+FDEF and the last two
  of each plane, U+FFFE, U+FFFF, U+1FFFE, U+1FFFF ... U+10FFFE, U+10FFFF (Unicode 15.1, 23.7). What step 4 says a verifier does is
  the list after "and is otherwise unreadable when": four cases, and the changelog of 1.4.11 names the same four ("a byte-order mark,
  an integer outside ±(2^53−1), a number that overflows and a value more than 64 levels below the root are `CRITERIA_UNREADABLE`") and
  says "the reference verifier adds the I-JSON number and depth checks", with no check of noncharacters. The four do not follow
  RFC 7493 clause by clause: it sets no depth and names no byte-order mark, and of numbers it says that a message "SHOULD NOT"
  hold one of greater magnitude or precision than a double (2.2), while step 4 makes 2^53 unreadable (122), which a double holds
  exactly; so "I-JSON" in step 4 names the profile's own list, not every clause of RFC 7493. A criteria file that holds a noncharacter
  in a member name or a string value inside the document, as bytes or as an escape, is therefore read, as 0.11.0 read it, and the
  report carries the note `X_CRITERIA_NOT_I_JSON` with the code point (`--criteria-noncharacters report`, the default); the note is
  written only when the hash matches (W7) and the document is otherwise readable. The other reading, that a file which fails the
  "must" of step 4 takes the one code step 4 has for a file it does not take, is `--criteria-noncharacters unreadable`
  (`CRITERIA_UNREADABLE`, with the code point in `details.criteria_unreadable`). The text fixes neither and no vector decides. The
  changelog names no check of noncharacters in the reference verifier; whether it reads such a file was not measured here (its code
  was not opened, see "What was read"). This verifier does not refuse what the procedure of step 4 does not name, and the question
  goes to the profile author (Q36). A document that is one string is no member name and no string in an array or an
  object member: RFC 7493 2.1 does not reach it, and it stays Q33 under every value. No criteria file of the published vectors, of
  any set, and none of ours, holds a noncharacter (measured below). The "SHOULD NOT" of RFC 7493 2.2 on numbers is not a "MUST": what
  1.4.11 makes of it is X3; RFC 7493 4.1 and 4.2 are recommendations for protocol design, and a document that is no object stays Q33.
  **Fixed by 1.4.12 (5f7517a, step 4; vectors 127, 128), as read here on the outcome fields**: "a noncharacter in a member name or a
  string value does not make the file unreadable"; the sentences above that say the text fixes neither reading, that no vector decides
  and that no published criteria file holds a noncharacter are true of 1.4.11 and 8ce7f42, not of 1.4.12 (see "Profile 1.4.12").
- **X5 where the point rule applies** (119, 120; closes Q31). "Without `relying_party_keys` the rule is not applied, and `keys` is
  read as the relying party's list, as before (119). The point rule for the producer's key applies only under the conditions above;
  under a `self-checked` claim it is not applied, and derived independence decides as for any record (120)". This is V4, the
  default `--rp-point step12` of 0.10.0 and 0.11.0: Q31 is closed. `--rp-point always` stays, and is **outside profile 1.4.11** for
  119 and 120 (measured below); `--rp-point off` stays the 0.9.0 reading, behind `--profile 1.4.5`.
- **X6 the errata of 1.4.9 and 1.4.10**. No outcome changes. Step 12 now cites "step 10's canonical-base64 rule", as V2 read it;
  the heading of the profile README names 1.4.11; in the `description` of 113, "is not KEY_COLLISION" reads "is not KEY_REJECTED",
  and in that of 116 "(step 5)" reads "(step 2)" (the vector files are unchanged). The 1.4.10 sentence "Inputs the list does not name (for
  example a byte-order mark, integers beyond ±(2^53−1), or deep nesting) are not specified by this profile; no vector covers them, and
  verifiers may differ" is gone: its examples are now the four cases of X1, and step 4 no longer says what becomes of an input it
  does not name (X4, Q36); the 1.4.10 changelog, still in the text, keeps "the list is the specified set". Q32-Q34 are not answered
  by 1.4.11, and stay open.
- **X7 the older readings**. `--criteria-noncharacters readable` is the 0.11.0 reading of X4: read, with no note. `--profile 1.4.8` selects it and gives
  what 0.11.0 gave (measured below); `--profile 1.4.7`, `--profile 1.4.5`, `--profile 1.4.4`, `--profile 1.4.3`, `--profile 1.4.2` and
  `--profile 1.2.1` add it to their own, so each still gives what it gave.

Correction to the message of commit `a5238a9` (0.12.0), which stays as published: it says of the four cases of step 4 "two of
which are no requirement of RFC 7493". RFC 7493 sets no depth and names no byte-order mark, but of numbers it says in 2.2 that
a message "SHOULD NOT" hold one of greater magnitude or precision than a double, which covers the overflow of 123; what does
not follow RFC 7493 is that step 4 makes 2^53 unreadable (122), which a double holds exactly. X4 and Q36 above state it so since
`caf351b`; the code, the tests and the results are the same in both commits.

## Profile 1.4.8 rules (3e53aac, vectors 116-118; version 0.11.0)

Profile 1.4.8 (maximusrufus/work-acceptance-record@3e53aac, tag `v1.4.8`: the sentences added to steps 2 and 4, the
code `CRITERIA_UNREADABLE` added to the list of step 8, three new rows of the vector table and the changelog entry) is the
default from 0.11.0. Its changelog says "No outcome of vectors 01-115 changes", and that step 4 "documents `CRITERIA_UNREADABLE`,
already reported by the reference verifier, and adds two triggers". This verifier had neither the code nor any trigger, so the
whole sentence of step 4 is new text here. Rules W1-W8 below are written from that text; the number after each
rule is the vector that fixes it, and a rule with no number has no vector. The heading of the README at 3e53aac still reads
"draft profile 1.4.3", and the `description` of 116 cites "step 5" for a rule that is in step 2. Where 0.10.0 read the input otherwise, `--profile 1.4.7` keeps it (see "Switches"); the rules V1-V5,
U1-U9, T1-T7, S1-S8 and R1-R10 are unchanged.

- **W1 the R of a signature** (116). "In addition to RFC 8032 verification, which does not require it, the signature's R must
  be a canonical point of prime order, as the key must be; a verifier must check this explicitly; a signature whose R fails it
  is not valid (`SIGNATURE_INVALID`)". Read as the key is read in step 2, so every class fails it: an encoding with y >= p or
  x = 0 with the sign bit set, 32 bytes that are no curve point, the eight points of small order, and a point of mixed order.
  Under `--ed25519 strict`, the default, 0.10.0 already gave `SIGNATURE_INVALID` for the first three and for small order: that
  is why 116 agreed before this version. New in 0.11.0 is the explicit check of mixed order (`--sig-r prime-order`, the default).
  It changes `details.signature_reason`, and not the outcome: under the key rule A has prime order, so S*B - k*A lies in the
  subgroup of prime order, and an R of mixed or non-neutral small order cannot meet the equation. The neutral point is the
  one R that can meet it and fail the rule, which is what 116 holds.
- **W2 which key, which order**. Step 2 keeps "no signature check is run" for a key that fails the key rule, and the rule on R is
  stated "in addition to RFC 8032 verification": it is part of that check, so with a rejected key R is not read and the record
  is `KEY_REJECTED` without `SIGNATURE_INVALID`. S >= L and a non-canonical `signature.value` stay what they were.
  `--ed25519 rfc8032` is "RFC 8032 5.1.7 only": it does not apply W1, and is outside the profile for 116.
- **W3 what cannot be read** (117, 118; the others no vector). "A criteria document that cannot be read is `CRITERIA_UNREADABLE`:
  it is not UTF-8, not JSON, uses NaN or Infinity, has a wrongly typed member (such as a criterion id that is not a string),
  repeats a member name in any object, or holds a lone surrogate". An empty file is not JSON, and neither is trailing text after
  the value. `Infinity`, `-Infinity` and `NaN` are refused as tokens. Each case carries its reason in `details.criteria_unreadable`.
  What this verifier's parser refuses beyond that list (a byte order mark, an integer outside +-(2^53-1), a number that overflows
  to infinity, nesting deeper than 64) is read as a document that cannot be read: reading Q35.
- **W4 a repeated member name** (117). In any object, at any depth, also inside arrays. Names are compared after their escapes are
  decoded (`"\u0061"` and `"a"` are one name), code point by code point, with no Unicode normalisation (RFC 8259 8.3): U+00E9
  and U+0065 U+0301 are two names. Two equal values in an array are no repeated name, and neither are two criteria with one `id`:
  that stays `CRITERIA_RESULTS_MISMATCH`, as our vector omega-06.
- **W5 a lone surrogate** (118). "An escape for U+D800-U+DFFF that is not part of a pair", in a member name or in a value. A high
  surrogate followed by a low one is a pair and readable; the reverse order is two lone surrogates. Surrogates written as bytes
  (ED A0 80) are not UTF-8, so W3 reaches them first.
- **W6 a wrongly typed member** (no vector). The profile does not define the format of the criteria document. Read on the members
  this verifier reads, as a closed list: `criteria` is an array, each of its elements an object, `criteria[].id` a string and
  `criteria[].required` a boolean; a member present with `null` is wrongly typed. The members it does not read stay notes, but for the `title` of a criterion: it gives no note, and
  `--correspondence strict` compares it, so a `title` of another type is then `CRITERIA_RESULTS_MISMATCH`: reading Q34. A member that is absent is not wrongly typed, and a document that is no object has no member: both stay
  `CRITERIA_RESULTS_MISMATCH`, as our vectors omega-04 and omega-05: reading Q33.
- **W7 precedence** (117, 118; 07, 89). The hash comes first, as in the first sentence of step 4: on a mismatch the code is
  `CRITERIA_HASH_MISMATCH` and the document, which is not the committed one, is not read: reading Q32. When the hash matches and
  the document cannot be read, `CRITERIA_UNREADABLE` stands alone: the correspondence is not checked, so there is no
  `CRITERIA_RESULTS_MISMATCH` (117 and 118 expect none). A criteria file that is not canonical base64 matches nothing (89,
  step 10). A document not supplied is not read, and `criteria_hash` stays `not-supplied`.
- **W8 the older readings**. `--sig-r not-small` and `--criteria-unreadable mismatch` are the 0.10.0 readings of W1 and W3.
  `--profile 1.4.7` selects both, and gives what 0.10.0 gave (measured below); `--profile 1.4.5`, `--profile 1.4.4`,
  `--profile 1.4.3`, `--profile 1.4.2` and `--profile 1.2.1` add them to their own, so each still gives what it gave.

## Profile 1.4.7 rules (6f7a075, vectors 112-115; version 0.10.0)

Profile 1.4.7 (maximusrufus/work-acceptance-record@6f7a075, tag `v1.4.7`: the three sentences added to step 12, the four
new rows of the vector table and the two changelog entries) is the default from 0.10.0. It states no new problem or
warning code. Its changelog says "no outcome of vectors 01-113 changes"; 1.4.6 (0fed63f) changed licences only, so there
is no reading of its own to select. Rules V1-V5 below are written from that text; the number after each rule is the
vector that fixes it, and a rule with no number has no vector. The heading of the README at 6f7a075 still reads "draft
profile 1.4.3"; step 12, the changelog and the sentence on the reference verifier say 1.4.7. Where 0.9.0 read the input
otherwise, `--profile 1.4.5` keeps it (see "Switches"); the rules U1-U9, T1-T7, S1-S8 and R1-R10 are unchanged, except as
V1 and V2 say.

- **V1 a repeated `key_id` in the list** (113; closes Q26). "Entries are matched by key, not by `key_id`, so a repeated
  `key_id` changes nothing and the repeated-identifier rule (75, 79) does not apply to them". The default of
  `--rp-repeated` is `bytes`: every entry is compared by its bytes, in any position and order. "Changes nothing" is read
  for this verifier's own block too: a repeated `key_id` is not a defect of the list, so it gives neither
  `X_UNUSED_KEY_REJECTED` nor, under `--rp-entry-defect key-rejected`, `KEY_REJECTED`. It is not ignored in silence: the note
  `X_RP_KEY_ID_REPEATED` names the entry, and is not a local block. An entry with a defect of its own (V2, or a key that
  is no point) keeps that defect, repeated or not. The value `bytes` of 0.9.0 kept the block; `no-key`, the 0.9.0 default,
  stays only as the old reading. In `inputs.keys`, the key file, a repeated `key_id` is what it was (75, 79; T5).
- **V2 an entry that does not decode** (112; part of Q27). "Entries compare as decoded bytes under step 2's canonical-base64
  rule; an entry that does not decode matches nothing". That is what U9 already did: the entry holds no key, the record
  is `INDEPENDENCE_INCONSISTENT` if no other entry holds the key, and it is not `KEY_REJECTED`. (The rule on base64 is
  stated in step 10, "Canonical base64"; step 2 holds the point rule.) So `--rp-entry-defect key-rejected`, which adds that
  code, is outside the profile for this case: see Q27.
- **V3 the point rule on the producer's key** (114, 115). "The producer's key must pass step 2's point rule (a canonical
  point of prime order): a small-order key such as the neutral point is held by no one and identifies no producer, so it
  never establishes the producer's key and derived independence is `self-checked`". The key is the one U4 compares, and it
  is read by the rule of step 2: "the public key must be a canonical encoding (y < p) of a point of prime order; any other
  key (neutral point, small or mixed order, non-canonical) is `KEY_REJECTED`". So all of these fail it, each with the
  note `X_RP_PRODUCER_KEY_POINT_RULE`, and with or without the key in the list: the eight points of small order, a point
  of mixed order (although the reason given, "held by no one", is the reason for small order: the parenthesis and step 2
  name the whole class), an encoding with y >= p or x = 0 with the sign bit set, 32 bytes that are no curve point, and a
  value of another length. The vectors hold only the neutral point; the other cases rest on the sentence.
  Outcome as in U5: the member `independence` stays the stated `independent`, no warning is added, and
  `INDEPENDENCE_INCONSISTENT` is raised. 114 and 115 also expect no `KEY_REJECTED` for a producer's key that the rule of
  step 2 refuses: the key list stays a finding of the local block (Q16). A key that fails the rule and is not held gets both
  notes. U6 stands: the rule is one more condition and cures nothing.
- **V4 where the point rule applies** (no vector; Q31). Under the conditions of the sentence it follows (U3): the list is
  supplied, the record claims `independent`, and the producer states a `key_id`. Outside them it does not run, so "Without
  `relying_party_keys` the rule is not applied, and `keys` is read as the relying party's list, as before" holds for it as well
  (`X_RP_KEYS_NOT_APPLIED` when a list is supplied).
- **V5 the older readings**. `--rp-point off` is the 0.9.0 reading of V3. `--profile 1.4.5` selects it with `--rp-repeated
  no-key`, and gives what 0.9.0 gave (measured below); `--profile 1.4.4`, `--profile 1.4.3`, `--profile 1.4.2` and `--profile
  1.2.1` add them to their own, so each still gives what it gave.

## Profile 1.4.5 rules (c4b4bd4, vectors 110-111; version 0.9.0)

Profile 1.4.5 (maximusrufus/work-acceptance-record@c4b4bd4, README step 12 "the relying party's keys", the two new rows
of the vector table and the changelog entry) is the default from 0.9.0. It states no new problem or warning code and
changes no outcome of vectors 01-109. Rules U1-U9 below are written from that text; the number after each rule is the
vector that fixes it, and a rule with no number has no vector. The heading of the README at c4b4bd4 still reads "draft
profile 1.4.3"; step 12, the changelog and the sentence on the reference verifier say 1.4.5. Where 0.8.0 read the input
otherwise, `--profile 1.4.4` keeps it (see "Switches"); the rules T1-T7, S1-S8 and R1-R10 are unchanged.

- **U1 the input** (110, 111). `inputs.relying_party_keys` is an optional input of the default `--rp-input step12`
  (0.8.0: an unknown member, refused, or a note under `--unknown-fields report`; `--rp-input unknown`). Absent, no
  rule of this section applies: "Without `relying_party_keys` the rule is not applied, and `keys` is read as the
  relying party's list, as before".
- **U2 its form** (110, 111; Q24). An object with the member `keys`, a list of entries, as in 110 and 111. It has the
  grammar of `inputs.keys`, entry by entry, with `issuer` optional, because the two vectors have none: the other
  members of a key file (`issuer`, `version`, `purpose`, `also_published`) keep their types; an entry has `alg`
  (`Ed25519`), a non-empty `key_id`, `public_key_base64`, `status` and optionally `since`. Any other member, at either
  level, is refused (`--unknown-fields report`: a note), and a member of another type, the value itself included (a
  list, `null`, a string, a number), is refused with the step 1 outcome (step 10 "Types"). `null` is not "without
  `relying_party_keys`": a list that cannot be read must not switch the rule off.
- **U3 when the rule applies** (110, 111). When the list is supplied, the record claims `independent` and the producer
  states a `key_id`. A record that states `self-checked` and a producer with no `key_id` or a null one (82: it "rests
  on the party names") are outside the rule: nothing changes, and the note `X_RP_KEYS_NOT_APPLIED` says why, so a list
  supplied is never ignored in silence. An empty `key_id` is stated: the rule applies, it names no key, and the outcome
  is that of T5.
- **U4 the same decoded key** (111). The bytes of `public_key_base64` of the entry that the producer's `key_id` names
  in the key list in use (`inputs.keys`, or `--keys`) are compared with the bytes of each entry of `relying_party_keys`.
  The `key_id` of the entries of `relying_party_keys` is not compared: another identifier for the same bytes counts,
  the same identifier with other bytes does not. The comparison is equality of bytes, not `ed_same_key`: two
  encodings that differ by a small-order component are not "the same decoded key", although `KEY_COLLISION` treats
  them as one key.
- **U5 the outcome** (110). "Otherwise derived independence is `self-checked` and the record is
  `INDEPENDENCE_INCONSISTENT`". The outcome member `independence` stays the stated `independent` and no warning is
  added (T6); the note `X_RP_PRODUCER_KEY_NOT_HELD` gives the reason.
- **U6 nothing else is relaxed** (no vector). "Counts only when": the list is a further condition, not a replacement.
  A key held by the list does not cure equal names, one key for two parties (`KEY_COLLISION`; "listed or used to sign"
  included), an undeclared producer (T2), a `key_id` that `inputs.keys` does not list (T5; Q28) or an entry that cannot
  be read (T5). The checker's key need not be in the list: the sentence names the producer's.
- **U7 with `--keys`** (no vector). `--keys` replaces `inputs.keys` only; `relying_party_keys` is another input and is
  read as before. `--relying-party-keys FILE` supplies the list from outside the document, replaces
  `inputs.relying_party_keys` with a note, and leaves its grammar closed (as `--tsa-roots` with
  `inputs.tsa_roots_base64`). The option under `--rp-input unknown`, so under `--profile 1.4.4` and earlier, is a usage
  error (exit 64), as are an empty value and a second one. A file that holds `null` is refused, not read as "no list".
- **U8 where the list came from** (no vector). A list inside the document travels with the record, as `inputs.keys`
  does, and the text wants one the relying party "obtained itself": the local block `X_RP_KEYS_FROM_INPUT` then
  stops exit 0, and `details.relying_party_keys_source` says which it was. The block is this verifier's own, not a rule
  of the profile: vectors 110 and 111 carry the list in the document. The profile fields do not depend on it, so
  `--vector` scoring is the profile's. The verifier cannot see how a list was obtained: a list equal to `keys.keys` is
  accepted, and 111 is one (Q30). "Where the key came from shows who controls it, not that its holder is a party other
  than the issuer": `independent` under step 12 says no more than that.
- **U9 entries that cannot be read** (112 for the producer's entry; Q27). A `public_key_base64` that is not canonical base64
  decodes to nothing (step 10 "Every base64 value read is canonical"): it holds no key and is not a refusal. It gives the
  local block `X_UNUSED_KEY_REJECTED` with its path and reason in `notes`; so does a readable entry that is not a key
  under the rule of step 2, which is still compared by its bytes (U4), except that as the producer's key it now also
  fails V3. Until 0.9.0 an entry whose `key_id` the list repeats named no single key (step 10, whichever entry comes
  first), held no key and gave the same local block; vector 113 fixes it otherwise (V1), and `--rp-repeated no-key` keeps
  that reading.

`--profile 1.4.4` selects the 0.8.0 reading of U1 (`--rp-input unknown`) with those of `--profile 1.4.5`; `--profile 1.4.3`,
`--profile 1.4.2` and `--profile 1.2.1` add it to their own, so each gives what 0.8.0 gave under that profile (measured below).

## Profile 1.4.4 rules (1b81ec9, vectors 108-109; version 0.8.0)

Profile 1.4.4 (maximusrufus/work-acceptance-record@1b81ec9, README step 8 "Derived independence" and "Stated and
derived", property 3, the two new rows of the vector table and the changelog entry) is the default from 0.8.0. It
states no new problem or warning code and changes no outcome of vectors 01-107. Rules T1-T7 below are written from
that text; the number after each rule is the vector that fixes it, and a rule with no number has no vector. Where
0.7.0 read the text otherwise, the 0.7.0 reading stays selectable with `--profile 1.4.3` (see "Switches"); the rules
S1-S8 and R1-R10 are unchanged except where T2 and T5 replace a sentence of R6 and S2 (said there).

- **T1 name comparison** (no vector). "Names are compared after removing leading and trailing white space and
  Unicode lower-casing": the default `--name-compare trim-lower` compares the two strings so (0.7.0: exact bytes,
  `--name-compare exact`). **Reading (Q22):** white space is the Unicode `White_Space` property (25 code points; not
  U+001C-U+001F, which Python's `str.strip()` also removes), lower-casing is the full Unicode mapping of `str.lower()`
  (final sigma included), not `casefold()`, and no NFKC. The local note `X_NAMES_EQUAL_AFTER_NORMALIZATION` stays for
  two names that only NFKC, case folding or inner spaces make equal.
- **T2 undeclared by the name alone** (20, 109). Derived independence is `undeclared` when there is no
  `parties.producer` or its `name` is absent, null, empty, `unspecified` or `unknown`, whether or not the producer
  states a `key_id`, and `PRODUCER_UNDECLARED` follows it (0.7.0: only a null or blank name and no `key_id`, the last
  sentences of "Other decisions"; `--undeclared no-key`). A name that is null, `false`, a number equal to zero
  (`0`, `0.0`, `-0.0`, and any number the IEEE double of RFC 8785 reads as zero, such as `1e-400`), or an empty string,
  array or object counts as absent. `unspecified` and `unknown` are matched after the T1 removal and lower-casing,
  whatever `--name-compare` says, and so is "empty": a name of white space only is empty, as blank was in 0.7.0
  (Q22). `undeclared` comes first in the order of step 8: the key checks still raise their codes (`KEY_COLLISION`,
  `KEY_REJECTED`), the derived value stays `undeclared`. The record can only state `independent` or `self-checked`
  (anything else is refused, as before), so a derived `undeclared` always differs from the stated value:
  `INDEPENDENCE_INCONSISTENT`, for a stated `self-checked` too.
- **T3 producer optional** (109). `parties.producer` may be absent, and `name` may be absent from it; a producer
  object with neither member is a producer with no name. Absent members read as null (0.7.0: refused,
  "lacks required member(s)"; `--producer-presence required`). Nothing else is relaxed: an unknown member of
  `parties` or of a party is refused as before, and so are a `producer` that is not an object (`null` included),
  a missing `parties.checker` and a checker with no `name` member (Q20).
- **T4 a name that is not a string** (no vector; Q19). Step 8: "any other value that is not a string counts as
  declared", and null, `false`, zero and empty arrays and objects count as absent (T2). So `true`, a non-zero number,
  a non-empty array or object in `parties.*.name` is not refused: the default `--name-type step8` reads the value and
  adds the note `X_NAME_NOT_STRING`, which is no problem or warning code (0.7.0: refused with the step 1 outcome by
  the Types rule of step 10, vector 77; `--name-type refuse`). This is one of the two places where the text gives two
  outcomes (the other is the empty or unlisted identifier of Q23): see Q19, with both alternatives measured.
- **T5 key rules that depend on the claim** (80, 81, 103; 69, 75, 108). A stated party `key_id` that is empty or
  listed by no entry derives `self-checked` only when the record claims `independent`. A record that states
  `self-checked` with such an identifier and different names derives `independent`, so it is
  `INDEPENDENCE_INCONSISTENT` (0.7.0: derived `self-checked`, no `INDEPENDENCE_INCONSISTENT`; `--key-claim always`).
  This replaces, for that case, "gives `self-checked`" of S2 and step 11 (Q23). A key entry that cannot be read gives
  `self-checked` under either claim (69). **Reading (Q23):** a repeated identifier is such an entry, although step 8
  lists "not listed once" under the independent claim only: vector 75 states `self-checked`, names different parties,
  has the checker's identifier listed twice and expects no `INDEPENDENCE_INCONSISTENT`, and step 10 says a repeated
  identifier of a party derives `self-checked`. Read literally, the sentence of step 8 would change the outcome of 75,
  which the changelog excludes.
- **T6 stated and derived** (13, 108). The outcome member `independence` reports the stated value, `SELF_CHECKED` is
  warned when the stated value is `self-checked`, and a derived value that differs is `INDEPENDENCE_INCONSISTENT`.
  A record that states `self-checked` while naming different parties is inconsistent unless the two keys are one key
  or a key entry cannot be read. Already so in 0.7.0: no switch.
- **T7 two names that are not strings** (no vector; Q21). "The producer and checker names are equal" for two declared
  values that are not strings: **reading:** equal when their RFC 8785 forms are equal (`1` and `1.0` are equal, the
  order of object members does not count, `true` and `1` differ); a string and a value of another type are never equal.

`--profile 1.4.3` selects the 0.7.0 readings of T1-T5 together (`--name-compare exact`, `--undeclared no-key`,
`--producer-presence required`, `--name-type refuse`, `--key-claim always`); `--profile 1.4.2` and `--profile 1.2.1`
add them to their own, so each gives what 0.7.0 gave under that profile (measured below).

## Profile 1.4.3 rules (6bb7d0b, vectors 91-107; version 0.7.0)

Profile 1.4.3 (maximusrufus/work-acceptance-record@6bb7d0b, README step 11 "Profile 1.4.3 clarifications", the 17
new rows of the vector table and the changelog entry) is the default from 0.7.0. It states no new problem or warning
code and changes no outcome of vectors 01-90; it fixes the readings this README listed as Q1-Q15 (see "Readings not
fixed by the text"). Rules S1-S8 below are written from that text; the number after each rule is the vector that
fixes it. Where 0.6.0 read the 1.4.2 text otherwise, the 0.6.0 reading stays selectable with `--profile 1.4.2` (see
"Switches"); every other rule of "Profile 1.4.2 rules" (R1-R10) is unchanged.

- **S1 key rule scope** (91, 79, 69; Q1). The canonical-base64 rule for a key entry applies to the entries a
  verification uses: the one named by the signed `receipt.key_id` (the signer's) and any entry whose `key_id` a
  stated party (`parties.checker.key_id`, `parties.producer.key_id`, present and not null) names. A non-canonical
  `public_key_base64` in any other entry is not read: no `KEY_REJECTED`; it gives the local block
  `X_UNUSED_KEY_REJECTED` and a note, like any other bad entry that signs nothing (0.6.0: `KEY_REJECTED`; switch
  `--key-scope all-entries`). A `key_id` listed more than once is still `KEY_REJECTED` wherever it is (79), and it is never listed in the `X_UNUSED_KEY_REJECTED` note. The point
  rule of step 2 (y < p, prime order) is unchanged: it decides `KEY_REJECTED` for the signer's entry only (28);
  **reading:** "the canonical-key rule" of step 11 is read as the canonical-base64 rule of step 10 (69 is its vector),
  so a party's entry that is canonical base64 but not a point of prime order stays the local block (Q16).
- **S2 empty key identifiers** (104, 106; Q15). An empty signed `receipt.key_id` or an empty envelope
  `signature.key_id` names no key: `SIGNATURE_INVALID`, `signature_valid` false, not a refusal (0.6.0: refused;
  switch `--empty-key-id refuse`). `CHECKER_NOT_SIGNER` still compares the identifiers as strings: a non-empty
  checker `key_id` against an empty signed one raises it (104); both empty are equal and do not (106). An empty or
  unlisted stated checker identifier gives derived `self-checked`, `CHECKER_NOT_SIGNER` and, when the record claims
  independent, `INDEPENDENCE_INCONSISTENT` (103; already so in 0.6.0, Q14). **Reading:** an empty identifier names no
  key, so two equal empty identifiers (producer and checker, or producer and signer) are no `KEY_COLLISION`; the
  producer's empty identifier gives only `INDEPENDENCE_INCONSISTENT` ("for a stated producer identifier that is empty
  or not listed only `INDEPENDENCE_INCONSISTENT` results"; 0.6.0 also raised `KEY_COLLISION` when both were empty;
  Q17; under `--empty-key-id refuse` the 0.6.0 comparison is kept). A key-file entry with an empty `key_id` is still refused: the profile does not define the key file.
- **S3 malformed digests** (94; Q4). `criteria.sha256`, `files.remediated.sha256` and `files.original.sha256`, when a
  string that is not 64 hexadecimal digits (wrong length, other characters, non-ASCII digits), are not refused: they
  match nothing. With the criteria document `criteria_hash` is `mismatch` and `CRITERIA_HASH_MISMATCH`; with a
  criteria token `CRITERIA_TIMESTAMP_MISMATCH` and the fallback with `CRITERIA_COMMITMENT_UNVERIFIED` (94); a supplied
  delivered or original file is `mismatch` (local codes, step 3). Note `X_DIGEST_MALFORMED` (0.6.0: refused; switch
  `--digest-form refuse`). A digest member that is not a string is still a type error (R8). Upper case is R2.
- **S4 stated-time fraction** (95, 96; Q5). In `committed_at` and `issued_utc`, `.` and one to three ASCII digits:
  `.5` is readable (95); four digits or more, or a `.` with none, is `RECEIPT_TIME_UNREADABLE` (96), with the R5 rules
  for when step 5 uses `committed_at` (0.6.0: exactly three digits; switch `--stated-fraction three`). Second 60 is
  not a calendar value (97; already so, Q7).
- **S5 `CRITERIA_TIME_MISMATCH`** (99; Q9). With a usable criteria token, `committed_at` agrees only when it is
  written without a fraction and equals the `genTime` date and time to the second (the `genTime` fraction dropped,
  99); a `committed_at` with a fraction, even `.000`, always disagrees. Rounding and accuracy apply only to
  "committed before" (98). This is the new default `--time-agreement second`; 0.6.0 compared the `genTime` truncated
  to `committed_at`'s own precision (`truncate`, so `12:00:00.500Z` against `genTime` `...120000.5Z` agreed);
  `exact` is kept.
- **S6 rounding then accuracy** (98; Q8). The criteria time is rounded up to the millisecond and the reference time
  down, then the accuracy is added to the first and subtracted from the second, then strict `<` (already so in 0.6.0).
- **S7 `genTime` form and the authority check** (105, 107; Q10, Q11). `YYYYMMDDHHMMSS`, then optionally `.` and one or
  more ASCII digits whose last is not `0`, then `Z`; each field its exact number of ASCII digits; anything else (a
  sign, a separator, a blank, an empty fraction, no `Z`) is no usable time (already so: the parser accepts ASCII
  digits only). A token whose `genTime` is not usable still sets `receipt_timestamp` from its imprint (105, 107), and
  with anchors its `tsa_signature` is `failed` because validity at `genTime` cannot be established. From 0.7.0 this
  holds also for a token with no SignerInfo or no signer certificate: the `genTime` check runs first and, by the
  step 9 order, `failed` comes before `no_signer`. 0.6.0 returned `no_signer` before reaching the `genTime` check,
  against its own reading Q11 (a defect, not a reading; no switch keeps it). When the check goes on, certificate
  validity is checked at the `genTime` as written (fraction not rounded), as before.
- **S8 record token not canonical base64, and wrong-typed unsigned members** (92, 93, 101, 102; Q3, Q13).
  `tsa_signature.receipt` is `not_evaluated` without anchors and `failed` with them (already so in 0.6.0 as a
  reading). A wrong-typed `timestamp.digest_sha256` in the envelope, or a wrong-typed `receipt.payment` or member of
  it, is a note, not a refusal, and no code (already so in 0.6.0).

`--profile 1.4.2` selects the 0.6.0 readings of S1-S5 together (`--key-scope all-entries`, `--empty-key-id refuse`,
`--digest-form refuse`, `--stated-fraction three`, `--time-agreement truncate`); `--profile 1.2.1` adds them to the
1.2.1 readings, so both give what 0.6.0 gave, except S7 (`failed`, not `no_signer`, for a token without a signer and
without a usable `genTime`, with anchors), which is a correction under every profile.

## Profile 1.4.2 rules (85a310d, vectors 58-87; version 0.6.0)

Profile 1.4.2 (maximusrufus/work-acceptance-record@85a310d, README step 10 "Profile 1.4.2 rules" and its changelog
entry of 2026-10-27) was the default from 0.6.0; from 0.7.0 its rules R1-R10 stand under the 1.4.3 clarifications (S1-S8). Each rule below is written from that text and the vectors named; the
number after each rule is the vector that fixes it. Where the text leaves a case open, the reading taken here is
marked **reading** and listed in "Readings not fixed by the vectors" as a question for the profile author.
From 0.7.0 the readings of R1 (an entry named by no party), R2 (other strings), R4 (`CRITERIA_TIME_MISMATCH`), R5
(`.fff`) and R6/R7 (an empty signing identifier) below are those of `--profile 1.4.2`; the defaults follow S1-S5.

- **R1 canonical base64** (60-63, 69). A base64 value is canonical when it uses the standard alphabet, `=` padding to
  a multiple of four, no whitespace, and re-encoding the decoded bytes gives the same string (RFC 4648 4).
  - `signature.value` not canonical: `SIGNATURE_INVALID`, `signature_valid` false, no signature check; the other
    outcome members are still computed (60-63). A value that is not a string is a type error (R8).
  - a key-file `public_key_base64` not canonical: that entry is a rejected key and the problem `KEY_REJECTED` is
    raised. As the signer's key, no signature check runs; as the producer's or checker's, independence is derived
    `self-checked` and the entry is not compared with any other key (69). **Reading:** an entry named by no party
    and not the signer's also gives `KEY_REJECTED` (the R1 sentence "a non-canonical public key is `KEY_REJECTED`"
    has no restriction, unlike the step 2 point rule; no vector).
  - `criteria_file_base64` not canonical: it matches nothing, `criteria_hash` `mismatch` and
    `CRITERIA_HASH_MISMATCH` (cb7e8f1 vector 89). `criteria_tsr_base64` not canonical: a token over other bytes,
    `CRITERIA_TIMESTAMP_MISMATCH` and the fallback with `CRITERIA_COMMITMENT_UNVERIFIED` (first a **reading**, then
    cb7e8f1 vector 90); `tsa_signature.criteria` is `not_evaluated` without anchors and `failed` with them: the token
    is not decoded (the profile author's answer on x402-foundation/tsc#4, comment 6460276466 of 2026-10-28, not in
    the profile text, Q3; as first written for 85a310d the member was absent). `receipt_tsr_base64` not canonical:
    `imprint_mismatch`, and `tsa_signature.receipt` takes the same values: the answer names the criteria token, and
    "as for any malformed token" is read here as covering the record token too (**reading**). Delivered and
    original files: `mismatch` (local codes, as for a hash mismatch). `tsa_roots_base64` is not named by R1 and stays
    refused when not canonical (closed by construction). Each case is listed in `notes` (`X_BASE64_NONCANONICAL`).
- **R2 lower-case digests** (67). `criteria.sha256`, `files.*.sha256`: a string of 64 hexadecimal digits in which
  any digit is upper case matches no digest (not lower-cased): `criteria_hash` `mismatch`, and the criteria token
  over the lower-case value is `CRITERIA_TIMESTAMP_MISMATCH`. Any other string (wrong length, not hexadecimal) is
  still refused: the profile names upper case only (**reading**).
- **R3 repeated key identifier** (75, 79). A `key_id` listed more than once in the key list is `KEY_REJECTED`,
  whichever entry comes first and wherever it is (79: neither party's, signature still valid). As the signer's
  identifier no signature check runs (`signature_valid` false, 75); as a party's identifier independence is derived
  `self-checked`. Under `--key-rule refuse` (`--profile 1.2.1`) the input is refused, as before.
- **R4 form of `genTime`** (66, 68, 70-74, 78). A token `genTime` is usable only as DER GeneralizedTime in UTC:
  `YYYYMMDDHHMMSS`, optionally `.` and digits whose last is not `0`, then `Z`, with real calendar fields (second 60
  is not accepted: **reading**). Any other content is no usable time: the token gives no time, the criteria side falls
  back to `committed_at` with `CRITERIA_COMMITMENT_UNVERIFIED` and raises no problem when the imprint matches (78);
  the imprint is still checked (a mismatch is still `CRITERIA_TIMESTAMP_MISMATCH`). On the record side
  `receipt_timestamp` still reports the imprint, but the token is not a reference time (**reading**). Note
  `X_GENTIME_UNUSABLE`. A `genTime` element that is not tagged GeneralizedTime is a DER defect and stays refused.
  Until 0.5.0 every such token was refused. With anchors, the authority check of such a token cannot check validity
  at genTime and is `failed` (**reading**).
  - millisecond rule (66, 68): for "committed before", the criteria time is rounded **up** to the millisecond and the
    reference time **down**, then compared with a strict `<`. A stated `accuracy` is added after rounding
    (**reading**: the text does not order rounding and widening). `CRITERIA_TIME_MISMATCH` keeps its 1.2.1 rule
    (the token time truncated to `committed_at`'s own precision; 66 states "compared to the second").
- **R5 stated times** (76). `committed_at` and `issued_utc` must be `YYYY-MM-DDTHH:MM:SS[.fff]Z` with real calendar
  fields; **reading:** `.fff` is exactly three digits. A string in another form is no longer refused: it gives the new
  problem code `RECEIPT_TIME_UNREADABLE` and `criteria_committed_before_check` `no`, never
  `CRITERIA_COMMITTED_AFTER_CHECK`. `issued_utc` is always used by step 5; `committed_at` only when no usable
  criteria token supplies the time; with one, a `committed_at` in another form is `CRITERIA_TIME_MISMATCH` and the
  token decides "committed before" (cb7e8f1 vector 88, clarification of 2026-10-27; as first written for 85a310d,
  0.6.0 read it as `RECEIPT_TIME_UNREADABLE` also then, Q6). A value that is not a string is a type error (R8).
- **R6 independence by key** (65, 69, 80-82, 87). Keys are compared as decoded bytes: two identifiers whose entries
  decode to one public key are one key, `KEY_COLLISION` and derived `self-checked` (65, 87; already so in 0.5.0). A
  party's `key_id` that is stated (present and not null) must be non-empty and listed exactly once with a canonical
  entry, else independence is derived `self-checked`, and a stated `independent` is `INDEPENDENCE_INCONSISTENT` (80,
  81). An empty or unlisted identifier raises no other code of this rule (as the checker's it is still
  `CHECKER_NOT_SIGNER`, Q14); a repeated or non-canonical one is also `KEY_REJECTED` (R1, R3). A party's `key_id` may now be absent (82): absent and null both mean "not stated", and the producer then
  rests on the party names.
- **R7 checker is the signer** (64, 86). `CHECKER_NOT_SIGNER` compares `parties.checker.key_id` with the signed
  `receipt.key_id` as identifiers; the envelope `signature.key_id` never enters it. Until 0.5.0 the comparison was by
  public key (an identifier for the same key as the signer did not raise it); the envelope rule of step 2
  (`SIGNATURE_INVALID`) is unchanged. Under `--key-id-source envelope` (`--profile 1.2.1`) the 0.5.0 comparison is kept.
- **R8 types** (77). A member of the record or of the inputs whose type is not the one the specification gives
  (object, array, string, integer, boolean) is refused with the step 1 outcome
  `{"refused": true, "reason": "unknown schema, canonicalization or suite"}`; the path is in `reason_detail`. Other
  refusals (missing or unknown members, values outside a stated set, non-DER tokens) keep their own reason.
  **Reading:** the unsigned envelope `timestamp.digest_sha256` keeps the 0.5.0 rule even when its type is wrong (a
  note, `X_TIMESTAMP_METADATA_MALFORMED`): step 6 says it "never decides the outcome", and R8 does not say which of
  the two wins. The same holds for `receipt.payment`: the member itself, or any of its members, of another type is a
  note and `unsupported` (bc5a138 vector 55, "a member outside it changes no outcome"), not a refusal (Q13). The
  members of the envelope `timestamp` (`status`, `covers`, ...) are checked for type like the rest.
- **R9 unsigned attributes** (83). `unsignedAttrs` of a token's SignerInfo are not read and are no ground for refusal
  (already so in 0.5.0: the `[1]` member after the signature is skipped).
- **R10 vectors 84 and 85** (RFC 8785 exponent numbers, a member name outside the Basic Multilingual Plane) needed
  no change of the canonicalization. They carry two new members of `receipt.tools` whose outcome the vectors fix (no
  problems): `numbers_exponent_form`, an array of numbers (84), and `keys_utf16_order`, an object whose values are
  strings (85). As for `numbers_for_canonicalization` (52, 57) each is listed in `notes` and not interpreted; any
  other member of `receipt.tools` is still an unknown member. The vector member `test_key_seeds` (84-87) is read as
  vector metadata, not as an input.

## Usage

```
python3 war_verify.py RECORD_OR_VECTOR.json             # exit 0 only with every guard below, 1 otherwise, 2 refused
python3 war_verify.py --vector VECTOR.json              # compare with "expected": exit 0 agree, 3 disagree
python3 war_verify.py --keys fonti/issuer_274159c/checker-keys-20261018.json --tokens pkix \
        --tsa-roots roots/freetsa_cacert.pem fonti/issuer_274159c/selftest-pass.json      # exit 0 (measured)
python3 war_verify.py --keys ISSUER_KEYS.json --relying-party-keys MY_OWN_KEYS.json RECORD.json   # step 12 of 1.4.7
python3 war_verify.py --vector --profile 1.4.8 VECTOR.json   # the reading of 0.11.0
python3 war_verify.py --vector --profile 1.4.7 VECTOR.json   # the readings of 0.10.0
```

Exit 0 is stricter than "accepted as stated". It requires all of the following:
- `accepted_as_stated` is true (signature valid, no problem code, commitment order decided);
- the key file came from `--keys`, not from the record's own `inputs.keys`;
- the signing key is not a `status: test` key;
- every time-stamp token whose genTime was used was authenticated with `--tokens pkix`;
- with `--tsa-roots`, no supplied token is `failed`, `untrusted`, `unsupported` or `no_signer` (`X_TSA_UNVERIFIED`), whether its
  genTime is used or not. A response in which the authority refused holds no token: as with no token at all, it is no local
  block (`X_CRITERIA_TOKEN_NOT_GRANTED`, `X_RECORD_TOKEN_NOT_GRANTED` and the warnings of the profile). Without `--tsa-roots`, a
  supplied token whose genTime is not used because it has no usable genTime (`X_GENTIME_UNUSABLE`) is no local block, also when the
  anchors carried by the document (`inputs.tsa_roots_base64`) read it `failed`: measured, exit 0 with `tsa_signature` `failed`;
- a supplied record token covers this record (`X_RECORD_TOKEN_MISMATCH`, `receipt_timestamp` `imprint_mismatch`);
- supplied files match the record;
- no key in the key file is rejected by the key rule (`X_UNUSED_KEY_REJECTED`: a bad entry that signs nothing);
- `receipt.key_id` equals `signature.key_id` (under 1.3 a difference is already `SIGNATURE_INVALID`; under
  `--key-id-agreement require`, the 1.2.1 reading, it is only this local block; `--key-id-agreement ignore` drops
  this condition);
- a `relying_party_keys` list, when there is one, came from `--relying-party-keys`, not from the document
  (`X_RP_KEYS_FROM_INPUT`), and none of its entries is defective (`X_UNUSED_KEY_REJECTED`, U9; a repeated `key_id` is no
  defect, V1).

Each condition that is not met is listed in `local_blocks` and gives exit 1, or 74 as said in "Order of the exit codes". The profile fields are unchanged by
these guards, so `--vector` scoring is the profile's. Measured on 2026-10-18 (42b4ed0): vector 01 gives exit 1 with
`local_blocks` `X_KEY_FROM_INPUT`, `X_TEST_KEY` and `X_TSA_NOT_VERIFIED`. The live record gives exit 0 only with
the issuer's key file of 2026-10-18 and `--tokens pkix`.

The report also says where the key came from (`details.key_source`), the signer key's status
(`details.signer_key_status`), and whether each token was authenticated (`details.token_authentication`).
`--keys ""`, `--relying-party-keys ""`, repeated options, and `--tokens pkix` without `--tsa-roots` are usage errors
(exit 64). A `--keys` file that holds `null` is refused (0.7.0 and 0.8.0 fell back to `inputs.keys`, with `X_KEY_FROM_INPUT` and exit
1 and no word on the file; `--profile 1.4.4` keeps that, as it keeps every 0.8.0 answer). `--tsa-roots`
alone (version 0.3.0) supplies the anchors for `tsa_signature`; it then replaces the vector's
`inputs.tsa_roots_base64`, with a note.

### Order of the exit codes

Exit 64 is a usage error, a private key as an argument among them. Exit 74 means a check could not run, for example `cryptography` is not importable or
`--tsa-roots` holds no certificate, and nothing else was found wrong. When several things hold at once, the exit code is the
first of this list that applies (up to 0.12.2, 74 came before 1):

1. **2**, a refusal: the input is outside the grammar, or one of the files is refused. The evaluation stops there, so nothing
   else was checked.
2. **1**, a defect found by a check that ran: a problem code, or a local block other than the five of point 4.
3. **74**, no defect found, and a check could not run.
4. **1**, every check ran and a condition of exit 0 is not met: a local block that says which keys were given or what was not
   checked (`X_KEY_FROM_INPUT`, `X_RP_KEYS_FROM_INPUT`, `X_TEST_KEY`, `X_TSA_NOT_VERIFIED`, `X_TSA_UNVERIFIED`; in point 3 the
   last says only that no token was evaluated), or an order that is `undetermined`.
5. **0**, everything ran and nothing is wrong.

One problem code is not a defect found: under `--reference-time covering-token` and `--tokens pkix`, when the roots cannot be
read, `CRITERIA_COMMITTED_AFTER_CHECK` was read on `issued_utc` instead of the record token's genTime. If on that genTime the
criteria come first, the code is listed in `details.problem_codes_not_proven`, and it alone gives exit 74. A file named on the
command line that cannot be read (record, `--keys`, `--relying-party-keys`) stops the run before the evaluation: exit 74, `reason`
names every such file, and no defect was looked for; only another file that is refused as a file (not JSON, not I-JSON) comes
before it, with exit 2. `--vector` compares an outcome with `expected` and accepts no record: there
74 stays before 0 and 3, because an outcome with checks missing says nothing about the vector.

Every check that can run still runs. The report lists the others in `cannot_run`, under exit 1 too, sets `signature_valid` to `null` when the signature could not be checked, and never sets
`accepted_as_stated` to true. Measured with `cryptography` made unimportable (`tests/test_cli.py`): the live
record gives exit 74; vector 02 gives exit 1 with `CRITERIA_COMMITTED_AFTER_CHECK` (74 up to 0.12.2); both `signature_valid` `null`,
`accepted_as_stated` false and `cannot_run` filled. Dependencies: Python 3.9 or newer and
`cryptography`; the TSA checks need `cryptography` 40.0 or newer (`Certificate.verify_directly_issued_by`). With an
older version they are a check that cannot run (`tsa_signature` `not_evaluated`), not a result. Measured
before this guard with 39.0.2: the chain step failed silently and 31, 32 and 34 read `untrusted` (34/37). The
`cryptography` package is the Ed25519 arithmetic engine and the X.509 parser for the TSA checks.
Canonicalisation and the DER, CMS and TSTInfo parsers are written here.

## Switches: profile 1.4.12 by default, the 1.4.8, 1.4.7, 1.4.5, 1.4.4, 1.4.3, 1.4.2 and 1.2.1 readings kept

Defaults follow profile 1.4.12 (step 4 of 1.4.12, which changes no outcome of the 1.4.11 defaults, steps 4 and 12 of 1.4.11, step 2 of 1.4.8, step 8 of 1.4.4, the other steps of 1.3, the step 10
rules of 1.4.2 and the step 11 clarifications of 1.4.3). `--profile 1.4.8` selects the reading 0.11.0 gave to 1.4.8 where 0.12.0
reads 1.4.11 otherwise (`--criteria-noncharacters readable`, no note; README X4); with it the report is the one 0.11.0 gave, but for the member
`options` (see "Results, profile 1.4.11"). There is no `--profile 1.4.12`, `1.4.11`, `1.4.10` or `1.4.9`: the first two are the
defaults (1.4.12 states in the text what 0.12.0 read, and no code changed), the other two are errata with no requirement of their own. `--profile 1.4.7` adds to it the readings 0.10.0 gave to 1.4.7 where 1.4.8
fixes them otherwise (`--sig-r not-small`, `--criteria-unreadable mismatch`; README W1, W3); with it the report is the one 0.10.0
gave, but for the member `options` and the wording of one note (see "Results, profile 1.4.8").
`--profile 1.4.5` adds to them the readings 0.9.0 gave to 1.4.5 where 1.4.7 fixes them
otherwise (`--rp-repeated no-key`, `--rp-point off`; README V1, V3); with it every vector set gives what 0.9.0 gave
(measured below). There is no `--profile 1.4.6`: that release changed licences only. `--profile 1.4.4` adds to them the
reading 0.8.0 gave to 1.4.4 where 1.4.5 fixes it
otherwise (`--rp-input unknown`; README U1); with it every vector set gives what 0.8.0 gave (measured below).
`--profile 1.4.3` adds to it the five readings 0.7.0 gave to 1.4.3 where 1.4.4 fixes them
otherwise (`--name-compare exact`, `--undeclared no-key`, `--producer-presence required`, `--name-type refuse`,
`--key-claim always`; README T1-T5); with it every vector set gives what 0.7.0 gave (measured below).
`--profile 1.4.2` adds to them the five readings 0.6.0 gave to 1.4.2 where 1.4.3 fixes them
otherwise (`--key-scope all-entries`, `--empty-key-id refuse`, `--digest-form refuse`, `--stated-fraction three`,
`--time-agreement truncate`; README S1-S5); with it every vector set gives what 0.6.0 gave (measured below), the
correction S7 apart. The 1.4.2 rules have
no switch of their own: under `--key-rule refuse` a repeated or non-canonical key entry is refused as before, and
under `--key-id-source envelope` `CHECKER_NOT_SIGNER` keeps the 0.5.0 comparison by key (README, R7). `--profile 1.2.1` selects every reading this verifier gave to 1.2.1 (the rows marked
"1.2.1") together with those of `--profile 1.4.2`, as 0.6.0's `--profile 1.2.1` did; a switch given explicitly
overrides either profile.

| switch | default | alternative | sentence |
|---|---|---|---|
| `--key-id-source` | `receipt`: the signed `receipt.key_id` names the key | `envelope` (1.2.1) | 1.3 step 2 "verify the Ed25519 signature with the key named by the signed `receipt.key_id`" |
| `--key-id-agreement` | `signature-invalid` | `require` (1.2.1: profile fields unchanged, a local block), `ignore` | 1.3 step 2 "The envelope's `signature.key_id` must equal it, else `SIGNATURE_INVALID`" |
| `--key-rule` | `signer`: the key named by `receipt.key_id`; another bad entry is the local block `X_UNUSED_KEY_REJECTED` | `all-keys`: any bad entry is `KEY_REJECTED`; `refuse` (1.2.1: the input is refused) | 1.3 step 2 "the public key must be a canonical encoding (y < p) of a point of prime order; any other key ... is `KEY_REJECTED` and no signature check is run" |
| `--reference-time` | `earlier` | `covering-token` (1.2.1) | 1.3 step 5 "the **earlier** of `issued_utc` and the genTime of the record's own token when a token covering the record is supplied, else `issued_utc`" |
| `--accuracy` | `widen` | `ignore` (1.2.1), `interval` (RFC 3161 2.4.2 ordering rule, `undetermined` when not provable) | 1.3 step 5 "A token's stated `accuracy` widens its time against \"committed before\"; a token stating none is taken at its genTime; `ordering` is ignored" |
| `--independence-rule` | `derived` | `stated-independent` (1.2.1: only a stated `independent` with the same party) | 1.3 step 8 "a stated `independence` that differs from the derived one is also `INDEPENDENCE_INCONSISTENT`" |
| `--time-agreement` | `second`: `committed_at` agrees only without a fraction and equal to genTime to the second (1.4.3) | `truncate` (0.6.0, 1.4.2: genTime cut to `committed_at`'s own precision), `exact` | 1.4.3 step 11 "`CRITERIA_TIME_MISMATCH` is raised unless `committed_at` equals the `genTime` date and time to the second, written without a fraction" |
| `--key-scope` | `used`: a non-canonical key entry is `KEY_REJECTED` when it is the signer's or a stated party's (1.4.3) | `all-entries` (0.6.0, 1.4.2) | 1.4.3 step 11 "The canonical-key rule applies to the keys a verification uses" |
| `--empty-key-id` | `signature-invalid` (1.4.3) | `refuse` (0.6.0, 1.4.2) | 1.4.3 step 11 "An empty signed `key_id`, or an empty envelope `signature.key_id`, names no key: `SIGNATURE_INVALID`, not a refusal" |
| `--digest-form` | `mismatch`: a digest string that is not 64 hex digits matches nothing (1.4.3) | `refuse` (0.6.0, 1.4.2) | 1.4.3 step 11 "A digest member of the wrong length or with other characters is not refused; it matches nothing" |
| `--stated-fraction` | `1-3` (1.4.3) | `three` (0.6.0, 1.4.2) | 1.4.3 step 11 "A fraction in `committed_at` or `issued_utc` has one to three digits" |
| `--tokens` | `structural` (imprint and genTime) | `pkix` (the time of a token that is not `verified` is not used) | 1.4.1 step 9 "The outcome fields cover imprint and time only"; `tsa_signature` "never changes any other outcome member" (so `pkix` is a local choice) |
| `--tsa-precedence` | `failed-first` | `evaluability-first` (the order reported for 1.4 by another verifier; not 1.4.1) | 1.4.1 step 9 "When a token has more than one defect, the value is `failed` if any check that can run fails; otherwise `no_signer`, then `unsupported`, then `untrusted`" |
| `--name-compare` | `trim-lower` (1.4.4) | `exact` (0.7.0, 1.4.3), `normalized` (NFKC, casefold, collapsed spaces) | 1.4.4 step 8 "names are compared after removing leading and trailing white space and Unicode lower-casing" |
| `--undeclared` | `step8`: by the name alone (1.4.4) | `no-key` (0.7.0, 1.4.3: a null or blank name and no `key_id`) | 1.4.4 step 8 "`undeclared` when there is no `parties.producer` or its `name` is absent, null, empty, `unspecified` or `unknown`" |
| `--producer-presence` | `optional` (1.4.4) | `required` (0.7.0, 1.4.3: refused) | 1.4.4 step 8, vector 109 |
| `--name-type` | `step8`: a name that is not a string is read, with the note `X_NAME_NOT_STRING` (1.4.4) | `refuse` (0.7.0, 1.4.3; the Types rule of step 10) | 1.4.4 step 8 "any other value that is not a string counts as declared"; step 10 "Types"; reading Q19 |
| `--key-claim` | `claim`: an empty or unlisted party `key_id` counts only under an independent claim (1.4.4) | `always` (0.7.0, 1.4.3) | 1.4.4 step 8 "only when the record claims `independent`"; reading Q23 |
| `--rp-input` | `step12`: `inputs.relying_party_keys` is an input (1.4.5) | `unknown` (0.8.0, 1.4.4: an unknown member) | 1.4.5 step 12 "A relying party may also supply `relying_party_keys`" |
| `--rp-form` | `object`: the form of 110 and 111 | `bare-list`: a list of entries too | 1.4.5 step 12 "a key list"; reading Q24 |
| `--rp-empty` | `holds-nothing`: supplied, no key held | `absent`, `refuse` | 1.4.5 step 12 "holds the same decoded key"; reading Q25 |
| `--rp-repeated` | `bytes`: every entry is compared by its bytes, a repeated `key_id` is no defect (1.4.7) | `no-key` (0.9.0, 1.4.5: an entry whose `key_id` the list repeats holds no key, and is a defect of the list) | 1.4.7 step 12 "a repeated `key_id` changes nothing"; vector 113; Q26, closed |
| `--rp-entry-defect` | `note`: a local block | `key-rejected`: also `KEY_REJECTED`; **outside the profile** for a producer's entry that does not decode (112) and for an entry holding a producer's key the point rule refuses (114, 115); open for any other entry | step 10 "the key list", step 12 "a key list"; reading Q27 |
| `--rp-lookup` | `keys`: the producer's `key_id` is resolved in the key list in use | `both`: also in `relying_party_keys` | 1.4.5 step 12 "counts only when"; reading Q28 |
| `--rp-point` | `step12`: the point rule on the producer's key, under the conditions of U3 (1.4.7, 1.4.11) | `off` (0.9.0, 1.4.5); `always`: with or without a list, under either claim, **outside profile 1.4.11** for 119 and 120 | 1.4.11 step 12 "The point rule for the producer's key applies only under the conditions above"; vectors 114, 115, 119, 120; Q31, closed (X5) |
| `--unknown-fields` | `refuse` | `report` | profile silent, except where bc5a138 fixes the outcome: `receipt.tools.numbers_for_canonicalization` (vectors 52, 57), a `receipt.payment` outside its form (55) and the unsigned envelope `timestamp.digest_sha256` outside its form (step 6) are notes under both values |
| `--ed25519` | `strict` (canonical R, the rule of `--sig-r` on R, S < L) | `rfc8032` (RFC 8032 5.1.7 only; outside the profile for 116, W2) | the key itself is governed by `--key-rule` |
| `--sig-r` | `prime-order`: under `strict`, R of small or mixed order is `SIGNATURE_INVALID` (1.4.8) | `not-small` (0.10.0, 1.4.7: small order only; an R of mixed order then fails the equation) | 1.4.8 step 2 "the signature's R must be a canonical point of prime order"; README W1 |
| `--criteria-unreadable` | `step4`: `CRITERIA_UNREADABLE` (1.4.8) | `mismatch` (0.10.0, 1.4.7: `CRITERIA_RESULTS_MISMATCH`; `--criteria-read`, `--criteria-shape`, `--criteria-types`, `--criteria-limits` and `--criteria-noncharacters` then do nothing) | 1.4.8 step 4 "A criteria document that cannot be read is `CRITERIA_UNREADABLE`"; README W3 |
| `--criteria-read` | `matched`: the document is read when the hash matches | `always`: also on a mismatch, so both codes can stand | reading Q32 |
| `--criteria-shape` | `typed`: an absent member, or a document that is no object, is not unreadable | `absent`: they are | reading Q33 |
| `--criteria-types` | `read`: `criteria`, its elements, `id` and `required` have a type | `known`: also `criteria_set`, `title`, `version`, `result_vocabulary` and, in a criterion, `title` and `requirement`, when present | reading Q34 |
| `--criteria-limits` | `unreadable`: a byte order mark, an integer outside +-(2^53-1), a number that overflows, depth over 64 (1.4.11) | `readable`: read past them, up to a depth of 512 counted on the text (0.12.0: where Python's parser stopped, which depends on the Python); **outside profile 1.4.11** for 121-124 and 126 | 1.4.11 step 4 "The file must also be I-JSON (RFC 7493) and is otherwise unreadable when ..."; vectors 121-126; Q35, closed (X1) |
| `--criteria-noncharacters` | `report`: a noncharacter in a member name or a string value inside the document is read, with the note `X_CRITERIA_NOT_I_JSON` (1.4.11, X4; 1.4.12) | `unreadable` (`CRITERIA_UNREADABLE`, the other reading of Q36; **outside profile 1.4.12** for 127 and 128); `readable` (0.11.0, 1.4.8: read, no note; the same outcome as `report`) | 1.4.12 step 4 "a noncharacter in a member name or a string value does not make the file unreadable (127, 128)"; RFC 7493 2.1; Q36, closed (X4) |
| `--correspondence` | `ids-required` (same ids, same `required`) | `strict` (titles too) | step 4 "check the results correspond to the criteria" |

Other decisions taken from the text:

- A criteria token whose imprint does not match gives `CRITERIA_TIMESTAMP_MISMATCH` and the fallback
  (`CRITERIA_COMMITMENT_UNVERIFIED`, `committed_at` used): 1.3 step 5 "Without a usable token (none, or one over
  other bytes), fall back to `committed_at`".
- An imprint matches only if `hashAlgorithm` is SHA-256 (OID 2.16.840.1.101.3.4.2.1) with absent or NULL parameters
  and the 32 bytes are equal (1.3 step 5 "a same-length imprint under another algorithm is not a match"; the
  parameters rule is RFC 5754 2).
- A supplied record token is always checked and, when it covers the record, enters the reference time, whatever the
  unsigned `envelope.timestamp` says (step 6: the unsigned `timestamp.digest_sha256` "never decides the outcome").
  The envelope metadata is only compared (`X_TIMESTAMP_METADATA_DISAGREES`, `X_TOKEN_SUPPLIED_RECORD_DECLARES_NONE`).
  Under 1.3 the unsigned `signature.key_id` no longer selects the key: it can only make the record
  `SIGNATURE_INVALID`. `signature.alg` must be `Ed25519`.
- Derived independence, until 0.7.0 and under `--profile 1.4.3`: `undeclared` when the producer has neither a non-blank
  name nor a key id; otherwise `self-checked` when the producer and checker names are equal or their keys collide;
  otherwise `independent`. From 0.8.0: T2, T5.
  `INDEPENDENCE_INCONSISTENT` is raised when the stated value differs (this includes a stated `self-checked` with
  distinct parties, and vector 20: stated `independent`, no producer). `SELF_CHECKED` follows the label.
- `CHECKER_NOT_SIGNER` is raised when `parties.checker.key_id` is null, unknown, or resolves to another public key
  than the one `receipt.key_id` names. A rejected key still counts as that key, so vectors 26 and 27 (checker =
  rejected signer key) give `KEY_REJECTED` alone. `KEY_COLLISION` compares public keys, not identifiers, and treats
  keys that differ only by a small-order component as equal.
- `PRODUCER_UNDECLARED` follows the derived `undeclared` ("follows the parties block (no producer named), whatever the
  record states"): until 0.7.0, no non-blank name and no key id; from 0.8.0, T2.
- A result outside the vocabulary gives `RESULT_VOCABULARY`. In the verdict it counts as "not pass": required, and
  no required `fail`, gives `incomplete`.
- No problem code exists for a delivered file whose hash differs (step 3). This verifier reports `files` and
  `X_REMEDIATED_FILE_HASH_MISMATCH` and leaves the profile fields unchanged.
- With no required criterion, property 4 gives `pass` (vacuous). `X_NO_REQUIRED_CRITERION` is raised.
- Second 60 (`:60`, a leap second) is read as not a real calendar field in both time grammars (reading Q7): a
  token `genTime` with it gives no usable time (R4, omega-41) and a stated time with it is `RECEIPT_TIME_UNREADABLE`
  (R5). Until 0.5.0 both were refused.
- Years are read as the four digits of RFC 3339 `date-fullyear`, 0000 included (`0000-01-01T00:00:00Z` and a `genTime`
  `00000101000000Z` are real dates here); no vector or sentence of the profile fixes year 0000.

Readings of 1.3 that no published vector pins (each has its own vector in `vectors/` or a test):
- the key rule applies to the key named by `receipt.key_id`; a bad entry that signs nothing does not change the
  profile fields (`--key-rule all-keys` reads "any other key" as the whole key list): omega-28, omega-29;
- a `receipt.key_id` absent from the key file stays `SIGNATURE_INVALID` (the 1.3 text names no other code);
- a rejected key together with a differing envelope `signature.key_id` gives both `KEY_REJECTED` and
  `SIGNATURE_INVALID`;
- widening with the earlier-of rule: the commitment is taken at genTime + accuracy and the reference at
  min(`issued_utc`, covering genTime - accuracy), so "yes" needs the first strictly earlier than the second.
  With no stated accuracy this is exactly the earlier-of rule. A literal reading that first compares the covering
  genTime with `issued_utc` and then widens only a token that won gives a different answer on omega-50;
- `committed_at` (the fallback) and `issued_utc` carry no accuracy.

## What was read

Only these files; their URLs and SHA-256 values are in `SOURCES.json`, or given below for files that were read
but are not kept. The 1.2.1 sources were first fetched on
2026-10-18T06:14:50Z, the 1.3 sources at 2026-10-18T15:31Z:

- for 0.12.4: nothing of the profile was read, and `SOURCES.json` is unchanged (450 rows).
- for 0.12.3, on 2026-12-28 (the exit code, no reading changed): no file was added to `fonti/` or `roots/`, and `SOURCES.json` is
  unchanged (450 rows). The profile README at 5f7517a was read again: the only exit it states is that of its own vector
  runner (non-zero on a disagreement, as `--vector` here).
- for 0.12.2, on 2026-11-27 (a secret given by mistake does not come out, no reading changed): no file was added to `fonti/`
  or `roots/`, and `SOURCES.json` is the file of 0.12.1 (450 rows, unchanged). The files of this repository's own 0.12.1 release
  (`war-verify-0.12.1.tar.gz` and its SHA256SUMS) were used to run the new tests on 0.12.1 (see "Tests").
- for 0.12.1, on 2026-11-24 (corrections of 0.12.0, no reading changed): no file was added to `fonti/` or `roots/`; the 450 rows of
  `SOURCES.json` carry the SHA-256 values they carried at 0.12.0, and three rows changed their source (the two FreeTSA certificates,
  now from web.archive.org captures, and the issuer's key file, now rebuilt from `selftest-pass.json`). Read and not kept: vectors 129
  and 130 at b56d959 of maximusrufus/work-acceptance-record, the head of `master` when read
  (`https://raw.githubusercontent.com/maximusrufus/work-acceptance-record/b56d9598d81418c77809846a33ec4d9fc99ad798/vectors/129-criteria-file-control-character-escaped.json`,
  SHA-256 fda7253eae9865577c22e63d46954bdc97ecfc099367bcb6eb988d6ca0aa389f, and
  `.../vectors/130-criteria-file-control-character-raw.json`,
  SHA-256 cc0c84b900b756717ea6b5092aa4f1591a57c0f6cc05f2d87a874420aca63dfb), run with `--vector`; the names and blob identifiers of
  `vectors/` at b56d959 (130 entries, the first 128 equal, blob by blob, to the local files of the default set); the root `LICENSE` of
  babyblueviper1/preaction-governance-conformance at 431525f and 274159c (blob 68bea61be2fc171c9b1ed36899fb26cca74a095c at both); the
  key file served on that day at `https://api.babyblueviper.com/.well-known/invinoveritas-checker-keys.json` (SHA-256 301a3531...,
  see the licence paragraph); the site freetsa.org, for a licence of the two certificates; and `apc_siglib.json_too_deep` of agent-payment-chain
  3843b3a, by the same author, which the nesting count follows. Also read on that day: the names of the top-level entries of
  maximusrufus/work-acceptance-record at b56d959 (names only), its `LICENSE` (first lines) and `LICENSES.md` at b56d959, the
  subject lines of its last five commits (one says "war-verify 0.12.0 run here on vectors 01-130, 130/130"), the file names of
  babyblueviper1/invinoveritas at `main`, and the results of a GitHub code search for the issuer's public key, which showed a copy of
  the current key file in holistis/agent-receipt-verify and two lines of Poke-nushi/Verifiable-Agent-Trust-Envelope; and, as models
  for `release.yml` and `SECURITY.md`, the same files of agent-payment-chain at 2fdf128 (same author). The agent that
  wrote 0.12.1 opened or downloaded no file of `verifier/`, `interop/`, `composition/` or `x402_capture/` of
  maximusrufus/work-acceptance-record, at any commit, and no other implementation of the profile; it read none of
  `CONFORMANCE.md`. Its brief, from the coordinator, named the two defects of the first two points of "Version 0.12.1" with
  the two SHA-256 values of the key file and the `score.py` option, the commits of agent-payment-chain to follow for the nesting
  count, and the rules of work; later messages of the coordinator carried the results of the CI and of a separate review
  (NEMESIS), whose patch adds the first part of this paragraph (up to agent-payment-chain 3843b3a), the `RecursionError` guard of a deep caller, the
  refusal of a `tools/score.py` value starting with `-` and assertions in `tests/test_release_0121.py`.
- for the 1.4.12 set (0.12.0, no change of code), on 2026-11-10: `fonti/upstream_5f7517a/` (the README at 5f7517a, the head of
  `master` when read, and vectors 127-128; SHA-256 in `SOURCES.json`, 3 entries added, fetched with `tools/fetch_sources.py` from
  raw.githubusercontent.com at the full commit). The agent that made it the default set read, through `gh api` and raw files of
  maximusrufus/work-acceptance-record only: the message, the parent (8ce7f42) and the list of changed file names of 5f7517a
  (`CONFORMANCE.md`, `README.md` and the two vectors, no other file); the name and head of the default branch (`master`, 5f7517a) and the titles of its three latest commits; the
  differences of `README.md` and `CONFORMANCE.md` between 8ce7f42 and 5f7517a (step 4, the heading, the two vector rows, the sentence
  on the reference verifier, the implementations table, the changelog entry, and two rows of the table of `CONFORMANCE.md`); the
  members outside `inputs`, the input names and the decoded criteria file of 127 and 128; and the names and blob identifiers of
  `vectors/` at 8ce7f42 and at 5f7517a (contents API of that folder alone): 126 and 128 entries, the 126 of 8ce7f42 unchanged at
  5f7517a and equal, blob by blob, to the local files of `--set 8ce7f42`. It opened or downloaded no file of `verifier/`, `interop/`,
  `composition/` or `x402_capture/`, at any commit, nor a diff or a stat of them. These inputs were not independent of this project.
  The brief of the coordinator gave the agent, besides the paths: the title of 5f7517a and the files it changes with the blob
  identifiers and SHA-256 of the two vectors; the coordinator's measures of 0.12.0 on the 5f7517a set (129/129, 1175/1175, 127 and
  128 with each value of `--criteria-noncharacters`) and of `_criteria_unreadable` on twelve numbers of the 1.4.12 text; that the
  profile author had answered on x402-foundation/tsc#4 that Q36 is the intended reading and Q37 and Q38 hold, which this agent did
  not read (no network beyond that repository); and the row of `CONFORMANCE.md` that lists 0.12.0. This agent measured each number
  of this README again (see "Results, profile 1.4.12"); no rule here rests on the brief or on the tsc#4 comment, only on the text of
  5f7517a and its vectors.
- for 0.12.0, on 2026-11-10: `fonti/upstream_8ce7f42/` (the README at 8ce7f42, the head of `master`, and vectors 119-126; SHA-256 in
  `SOURCES.json`, 9 entries added). They were taken from a local clone of the repository, fetched by the coordinator before this
  work, with `git show 8ce7f42:PATH`. The agent that wrote 0.12.0 read: the diff 3e53aac..8ce7f42 of `README.md`, `CONFORMANCE.md` and
  `x402_capture/README.md` (step 4, step 12, the eight vector rows, the sentence on the reference verifier, the implementations table,
  the changelog entries of 1.4.9, 1.4.10 and 1.4.11), the sentence of step 4 at e4e664f (1.4.10), the titles of the commits
  3e53aac..8ce7f42, `git diff --stat` and `--name-status` of that range (which name the files of `verifier/` and `x402_capture/`
  changed, without their content), and the members outside `inputs`, the input names and the decoded criteria file of 119-126. No
  file of `vectors/` was changed or removed in 3e53aac..8ce7f42, so 01-118 are the files of `--set 3e53aac`. It also read RFC 7493
  (rfc-editor.org, SHA-256 a44ccf1451a7bf4f4bbb78b39e10ed0e9a27ff2ee5b639c6458042b5a7197062) and section 23.7 of the Unicode
  Standard 15.1 (unicode.org, chapter 23). That agent opened or downloaded no file of `verifier/`, `interop/`, `composition/` or
  `x402_capture/capture_gate.py`, at any commit. These inputs were not independent of this project. The brief of the coordinator gave
  the agent, besides the paths: a summary of 1.4.9-1.4.11 (the coordinator states it read the diff of the `.md` files
  3e53aac..8ce7f42), the coordinator's measure of 0.11.0 on the 126 vectors (126/126, 1148/1148 fields, without the live record),
  and the coordinator's runs of the function `_criteria_unreadable` of 0.11.0 on edge cases (2^53 in decimal and exponent form, an
  underflow, the depth of each kind of value), with the remark that some were fixed neither by the text nor by the vectors. This agent
  measured each again, and wrote Q37 and Q38 from them; Q36 (noncharacters) it found on RFC 7493 2.1. A second message of the
  coordinator, relaying Roberto, asked for the generative tests of `tests/test_profile1411.py` (numbers, byte order mark, depth, the
  product of step 12, the closure of the criteria file) and a positive control for each group. This agent cannot check what else that
  coordinator has seen, so the disclosures below should be read with this one. `CONFORMANCE.md` lists 0.11.0 at 7d9f528 with
  "119/119 documents, 1085/1085 fields", which this README stated; no rule here rests on it, nor on `x402_capture/README.md`.
- for 0.11.0, on 2026-11-07: `fonti/upstream_3e53aac/` (the README at 3e53aac, tag `v1.4.8`, and vectors 116-118; SHA-256 in
  `SOURCES.json`, 4 entries added). The agent that wrote 0.11.0 read: the differences between the README at 6f7a075 and at 3e53aac,
  computed on the two files kept here (steps 2, 4 and 8, the three vector rows, the sentence on the reference verifier, the
  implementations table, the changelog entry); the lines of that README that hold "criteria document", "criteria file", `criteria_set`
  or `result_vocabulary`; the members outside `inputs` of 116-118 and their decoded criteria files; and the form of the criteria file
  of every vector, printed by a script of its own. Vectors 01-115 at 3e53aac were compared blob by blob with the files of `--set
  6f7a075`, through the Git trees API (the root tree only to find `README.md` and `vectors/`, filtered before printing): 115/115
  identical, 118 files, 3 added; the API gave the commit's full identifier, its parent, date and title, the names of the tags, and
  showed it was the head of `master` on 2026-11-07. That agent opened or downloaded no file of `verifier/`, `interop/` or `composition/`, at any
  commit. These inputs were not independent of this project. The brief of the coordinator gave the agent, besides the paths: a summary
  of what changes in 1.4.8, marked as a summary to be read against the text; a list of questions, which became W2, W4, W5, W7 and
  Q32-Q35 where the text did not answer them; and the statement that 116 agreed and 117 and 118 gave `CRITERIA_RESULTS_MISMATCH`
  on 0.10.0, which this agent measured again (see "Results, profile 1.4.8"). The agent read the two reviews of 0.10.0 of 2026-11-07
  whole, with their measures of 116-118 and their findings on our text, and applied the wording of one note from them, after checking
  it. The brief states that the coordinator read the diff of the README 6f7a075..3e53aac and the titles of the commits, and not
  `verifier/`; this agent cannot check that statement, and did not establish what else that coordinator has seen, so the disclosures
  below should be read with this one. It read the sections of this README on 0.10.0, these disclosures among them. The sentence
  of the changelog that calls `CRITERIA_UNREADABLE` "already reported by the reference verifier" says something of an implementation
  that this agent did not open; it is taken as text, and no rule here rests on what that verifier does.
- for 0.10.0, on 2026-11-06: `fonti/upstream_6f7a075/` (the README at 6f7a075, tag `v1.4.7`, and vectors 112-115; SHA-256 in
  `SOURCES.json`, 5 entries added). The agent that wrote 0.10.0 read: the diff of the README c4b4bd4..6f7a075 (step 12, the
  four vector rows, the sentence on the reference verifier, the implementations table, the two changelog entries, the licence
  line), the lines of that README that hold "point", "prime order", "canonical base64" or "repeated" (steps 2, 10, 11 among
  them), the `description`, `expected`, `license` and `contributed_by` of 112-115, the two key lists of 113, 114 and 115, the
  other members outside `inputs` of 114 and 115, and `expected` of 75 and 79. Vectors 01-111 at 6f7a075 were compared blob by blob with the files of `--set c4b4bd4`, through the
  Git trees API (the root tree only to find `vectors/`, filtered before printing): 111/111 identical; `git ls-remote` gave
  the commit's full identifier and showed it was the head on 2026-11-06. That agent opened or downloaded no file of `verifier/`,
  `interop/` or `composition/`, at any commit. Five things were not independent of this project. The brief of the coordinator
  gave the agent, besides the paths: a summary of the three new sentences; the coordinator's own measures of 0.9.0 on these
  vectors; and readings to verify, not only questions: `--rp-repeated` to default to `bytes`, the point rule beside the
  check of U4 with `ed_point_class`, the chain of `--profile 1.4.5`, and what to do with `--rp-entry-defect`. The brief states that
  the coordinator read the README diff and vectors 113-115, and not `verifier/`, for this version; this agent did not
  check that statement, and did not separately establish what else that coordinator has seen, so the disclosure of 0.9.0
  below should be read with this one. The agent read the sections of this README on 0.9.0 and that disclosure. It read our
  public comment on x402-foundation/tsc#4 of the 112 run, which says what we would do with `--rp-entry-defect key-rejected`,
  and the scripts of the coordinator's measures. And vector 113 pins, as its changelog entry says, a reading raised on
  x402-foundation/tsc#4, where Q26 was ours, against the default of 0.9.0: it is not independent evidence for this
  project's reading of anything but the sentence it pins. The implementations table at 6f7a075 quotes our own 0.9.0 result;
- for 0.9.0, on 2026-11-06: `fonti/upstream_c4b4bd4/` (the README at c4b4bd4, and vectors 110-111; SHA-256 in
  `SOURCES.json`, 3 entries added). The agent that wrote 0.9.0 read: that README, the diff of the README 1b81ec9..c4b4bd4
  (step 12, the two vector rows, the sentence on the reference verifier, the changelog entry) and every member of 110-111.
  Vectors 01-109 at c4b4bd4 were compared blob by blob with the files of `--set 1b81ec9`, through the Git trees API
  filtered to `vectors/`: 109/109 identical; `git ls-remote` gave the commit's full identifier and showed it was the
  head on 2026-11-06. That agent opened or downloaded no file of `verifier/`, `interop/` or `composition/`, at any
  commit, and neither the notes of the reviews and of the audit named below nor any comment of another verifier on
  1.4.5. Three things were not independent of this project. The brief of the coordinator gave the agent the paths of
  the README and of the vectors of the diff 1b81ec9..c4b4bd4 and the points to examine, without their answers; that
  coordinator is the one of the reviews and of the audit below, and before writing the brief it had seen the names and
  line counts of the four files of the diff (`verifier/war_verify.py` among them) and had printed the first 700
  characters of each output of the audit on the reference, part of lines 385-430 included. The brief also told the
  agent to copy the disclosure below into this section and named the draft that held it: the agent read that draft,
  so it read the audit's sentence on what the reference tolerates. And profile 1.4.5 answers issue #5 of
  maximusrufus/work-acceptance-record, where a public comment of ours had already been written (the changelog names
  the issue; the issue was not read for 0.9.0);
- for 0.8.0, on 2026-11-05: `fonti/upstream_1b81ec9/` (the README at 1b81ec9, committed 2026-11-04T02:51:12Z, and
  vectors 108-109; SHA-256 in `SOURCES.json`, 3 entries added; 01-107 at 1b81ec9 compared file by file with the
  files of `--set 6bb7d0b`: 107/107 byte-identical). Read: the diff of the README 6bb7d0b..1b81ec9 (property 3, step 8,
  the two vector rows, the changelog entry, the implementations table) and every member of 108-109; `expected` and the
  `parties` block of the vectors that fix a rule (13, 20, 69, 75, 79-82, 100, 103, 106). The archive of the commit was
  unpacked for `vectors/` only; a folder `composition/` that matched the same pattern was deleted unread. `verifier/`
  and `interop/` were not opened for 0.8.0. Separately, on 2026-11-03, the review of our comment on
  ogasurfproject-jpg/horizon-shield#51 downloaded `composition/COMPOSITION.md` and `composition/NOTES.md` at `6bb7d0b`
  and printed the lines that hold `producer`, `key list`, `key file`, `relying party` or `trust`. On 2026-11-04, the review
  behind our comment on issue #5 of maximusrufus/work-acceptance-record ran the reference `verifier/war_verify.py` of
  1b81ec9 as a black box (vectors and copies of `hs51-aps-A.json`), loaded it as a module to call `vector_outcome`, `canonical_for` and `ed25519_verify`,
  read its lines 1-50 and 1622-1675 and the last 40 lines of a listing of its `def` lines and
  command-line handling, listed `verifier/`, `interop/` and `composition/` and
  searched them for `sidecar`. That review and the writing of 0.8.0 were done by separate agents under the same
  coordinator. A fleet audit under that coordinator, also on 2026-11-04, listed `verifier/` and `interop/` and read
  lines 385-430 of `verifier/war_verify.py` at `6bb7d0b`, searched that file for member names and `interop/` for optional members, and its report says the
  reference tolerates an absent `parties`, `criteria`, `results`, `human_review` and result `required`. None of this was
  in the brief for 0.8.0, and the agent that wrote it did not open those files. After T5 and Q23 were written, the comment 6646485643 of 2026-11-05 by babyblueviper1
  on x402-foundation/tsc#4 was read: it takes the same reading of vector 75 and notes that 92, 105 and 107 omit
  `signerInfos`. The rule was not changed by it; the tests of both points were added after it. Totals other verifiers
  state for 1b81ec9 are theirs and are not used here;
- for 0.7.0, on 2026-11-02: `fonti/upstream_6bb7d0b/` (the README at 6bb7d0b, committed 2026-11-02T10:55:20-08:00,
  and vectors 91-107; SHA-256 in `SOURCES.json`, 18 entries added; `tools/fetch_sources.py` fetched and verified
  423/423 on a clean copy on 2026-11-02). Read: the diff of the README cb7e8f1..6bb7d0b (step 11 "Profile 1.4.3
  clarifications", the 17 vector rows, the changelog entry, the implementations table), the profile author's comment
  6585929233 of 2026-11-02 on x402-foundation/tsc#4 (which reading each vector fixes), and every member of 91-107
  (the 0.6.0 run printed their disagreements). `verifier/` and `interop/` at 6bb7d0b were not opened (`git diff
  --stat` shows 32 changed lines in `verifier/war_verify.py`, not read); the diff of `composition/COMPOSITION.md`
  (one sentence on repeated key ids in acceptance verification, two version references) was printed together with
  the README diff and read; it is outside this verifier.
  Vectors 01-90 at 6bb7d0b were compared blob by blob with the files kept from 85a310d and cb7e8f1: identical;
- for 0.6.0, on 2026-10-28: `fonti/upstream_cb7e8f1/` (the README at cb7e8f1, committed 2026-10-27T23:42:17Z, and
  vectors 88-90; SHA-256 in `SOURCES.json`; `tools/fetch_sources.py --check` verifies 405/405 with them). Read: the
  diff of the README 85a310d..cb7e8f1 (step 10 "Canonical base64" and "Stated times", the three vector rows, the
  changelog's clarification note), and every member of 88-90 except `inputs`. `verifier/`, `interop/` and
  `composition/` at cb7e8f1 were not opened. The upstream head c3e9bf1 (2026-10-28T03:57Z, checked with a bare
  clone on 2026-10-28) changes only the implementations table of the README and `composition/`, and the next head,
  7cd4546 (2026-10-28T14:13:48Z, compared with c3e9bf1 through the GitHub API), one row of that table: the profile
  text is that of cb7e8f1. The profile author's answers on x402-foundation/tsc#4 (comment 6460276466, 2026-10-28T03:57Z;
  a non-canonical token: no bytes, `not_evaluated` without anchors, `failed` with them; a covering record token
  without a usable `genTime`: no token time, `issued_utc` is the reference) were read on the issue on 2026-10-28;
  they are answers, not the profile text, and are marked so in the readings table (Q3, Q10);
- for 0.6.0 (2026-10-27): `fonti/upstream_85a310d/` (profile 1.4.2 README and vectors 01-87,
  maximusrufus/work-acceptance-record@85a310d, committed 2026-10-27T09:47:47-07:00). The files were taken with
  `git show` from a clone of that commit made outside this repository, and are pinned in `SOURCES.json` with their
  raw.githubusercontent.com URLs; `tools/fetch_sources.py --check` verifies them (401/401 at that date; 405/405 with the cb7e8f1 files), and the README and vector 77
  were also downloaded from those URLs once and have the same SHA-256. Read: the whole README (step 10 "Profile 1.4.2
  rules", the changelog entry "Profile 1.4.2 (2026-10-27 ...)", steps 1-9, the vector table and the
  "Implementations" table); every member of vectors 58-87 except `inputs` (`description`, `expected`, `contributed_by`,
  `test_key_seeds`, `title`, `vector`, `spec`, `license`, `warning`), and the `inputs` of 84 and 85 (`receipt.tools`) where an outcome needed them; the commit subjects
  of bc5a138..85a310d (`git log`; one of them names the reference verifier's 1.4.2 rules, its diff was not read).
  **Not opened:** `verifier/` (the reference verifier and `check_payment.py` at 85a310d), `interop/` and
  `composition/`. Where step 10 leaves a case open, the reading taken here is marked **reading** in "Profile 1.4.2
  rules" and listed in "Readings not fixed by the vectors" as a question, not taken from the reference code. Also
  read: the brief of the project owner with this verifier's 0.5.0 outcomes on the 85a310d vectors (a bench outside
  this repository, run on 7c96866). RFC 4648 section 4 and 3.5 (canonical base64, pad bits) was applied from its known
  rules and not re-read;
- for 0.5.0 (2026-10-24): `fonti/upstream_bc5a138/` (profile 1.4.1 README and vectors 01-57,
  maximusrufus/work-acceptance-record@bc5a138) and `fonti/upstream_48ab8c9/` (vectors 01-59, the head of open PR #1),
  both fetched through `tools/fetch_sources.py` and checked by SHA-256; the README diff d79a737..bc5a138 was read in
  full. **Not clean-room on the payment form:** the function `_in_form` of bc5a138 `verifier/check_payment.py`
  (SHA-256 44343f91568d5be3…, lines 85-104) was opened, and the form above (byte lengths, decimal `amount` without leading zeros, either case of
  hexadecimal digits) is taken from it, beyond the README's own sentence on the form. The reference
  `verifier/war_verify.py` of bc5a138 (SHA-256 ac3ac35d9356cbb5…; the same file at 48ab8c9) was searched once with
  `grep -n -i 'unknown\|extra\|members\|set(.*) -\|keys()'` (three matching lines, none about members) and was
  otherwise not opened; it was run as a black box on this
  project's own probe documents (outcomes compared; the comparison is not reported here). The comments on x402-foundation/tsc#4 of 2026-10-24 by
  maximusrufus (vectors 58-59, the 1.4.1 clarification on unsigned attributes) and actaseal (candidate readings) were
  read, and the "Implementations" table of the README at master 8e00300; the text of the README at 48ab8c9 and the
  tsc#4 comments of 2026-10-23 were not read;
- for 0.4.1, Tetsurohhori's comment on x402-foundation/tsc#4 (issuecomment-6327691458, 2026-10-21T22:12:28Z) and, at
  aos-standard/catalog@8c210d1, `docs/runs/work-acceptance-record-cold/probe-status-imprint/README.md` (SHA-256
  6cb5120c0a9abf8a…) and the vector `probe-status-string-imprint.json` (66f9aeb761aae596…), fetched 2026-10-22 about
  02:10 CEST and run outside this repository. The probe's builder and that catalog's verifier were not opened; the
  construction in `tests/test_status_info.py` was written here from the README's description and then matched byte
  for byte to the vector's criteria response (one `UTF8String` holding the three values, `NULL` algorithm parameters);
- `fonti/upstream_d79a737/`: the profile 1.4.1 README as clarified for the anchor match (subject name and public
  key) and vectors 48-49 (maximusrufus/work-acceptance-record@d79a737, committed 2026-10-21T16:45:33Z, fetched
  2026-10-21 about 19:06 CEST). Vectors 01-47 of d79a737 have the blob ids of the 06d3b94 files (47/47, checked
  through the GitHub contents API, not re-fetched). `verifier/` was not opened; babyblueviper1's step 9 run
  (issuecomment-6321173684) and the profile author's reply (issuecomment-6321519766) were read;
- `fonti/upstream_06d3b94/`: profile 1.4.1 README with the optional `payment` member, and vectors 01-47
  (maximusrufus/work-acceptance-record@06d3b94, committed 2026-10-21T16:34:22Z, fetched 2026-10-21 about 18:45 CEST).
  Vectors 01-46 are byte-identical to 4daf721. `verifier/check_payment.py` and `verifier/war_verify.py` were not
  opened; the profile author's comment that announces the member (issuecomment-6321198568) and babyblueviper1's
  request (issuecomment-6320718286) were read;
- `fonti/upstream_4daf721/`: profile 1.4.1 README and vectors 01-46 (maximusrufus/work-acceptance-record@4daf721,
  committed 2026-10-21T14:52:14Z, fetched 2026-10-21 about 17:20 CEST). Vectors 01-36 are byte-identical to eb0f30b.
  `verifier/war_verify.py` was not opened;
- the comments on x402-foundation/tsc#4 of 2026-10-21: the profile author's announcement of 1.4.1
  (issuecomment-6319114209), magentixai (issuecomment-6316838063) and whawk46 (issuecomment-6313776392). The whawk46
  comment quotes and describes parts of the reference verifier at eb0f30b (its time-stamp imprint and genTime
  extraction, its number serialization, its independence and verdict checks, and the interface of its
  authority-signature function: its two arguments, the wrapper it skips, and that it does not bind the imprint it
  checks). It was read after 0.3.0 and before 0.4.0; the 0.4.0 changes are the step 9 rules of 1.4.1 (chain classes,
  the closed list of TSA key algorithms) and the `tsa_signature_accepted` member: the comment says nothing about how
  the reference classes chains or key types, and no quoted part was reproduced here;
- `fonti/upstream_eb0f30b/`: profile 1.4 README and vectors 01-36 (maximusrufus/work-acceptance-record@eb0f30b,
  committed 2026-10-20T16:00:02Z, fetched 2026-10-21 about 04:15 CEST). Vectors 01-27 are byte-identical to 42b4ed0
  (`tests/test_vectors.py`), and each file matches its git blob id in the commit tree. The commit also changes
  `verifier/war_verify.py`, the profile author's reference verifier: it was not opened;
- the profile author's comments on x402-foundation/tsc#4 that announce 1.4 (issuecomment-6294582057 and
  issuecomment-6295390438, 2026-10-20) and Tetsurohhori's report of a third phase-9 implementation
  (issuecomment-6303226273, 2026-10-20T22:30:33Z). That report was read before 0.3.0 was written and lists the order
  in which its checks run (no_signer, unsupported, failed, untrusted); on the order between values, this verifier
  is therefore not independent of it. Its code and addendum were not opened;
- `fonti/upstream_42b4ed0/`: profile 1.3 README and vectors 01-27 (maximusrufus/work-acceptance-record@42b4ed0,
  committed 2026-10-18T14:43:42Z). Vectors 01-11 are byte-identical to f7d8984. Vectors 12-23 have the same
  `inputs` as the copies listed below (12 is 12b); only metadata changed, and vector 20's `expected` (now with
  `INDEPENDENCE_INCONSISTENT`, the contributor's expectation stated in a `difference` member);
- the rulings comment of the profile author on x402-foundation/tsc#4 (issuecomment-6251239282, 14:44:09Z), read
  with `gh api`; the README text was checked for each ruling. A later comment of the same author
  (issuecomment-6251573298, posted 15:17:28Z, edited 15:44:33Z) is about their implementations and states no ruling;
- `fonti/upstream_f7d8984/`: profile 1.2.1 README and vectors 01-11 (maximusrufus/work-acceptance-record@f7d8984);
- `fonti/tetsurohhori_4f6cf49/`: proposed vectors 12-21 and `TEST_KEY.json`;
- `fonti/babyblueviper1_431525f/`: proposed vectors 22-23;
- `fonti/tetsurohhori_8ff69f4/`: proposed vectors `12b-signer-is-not-the-checker` and `22-criteria-token-sha1-imprint`,
  posted on 2026-10-18 at about 07:10Z;
- `fonti/issuer_274159c/`: the issuer's `selftest-pass.json`, its README and `checker-keys-20261018.json` (the key file as served at its live URL on 2026-10-18, rebuilt
  from `selftest-pass.json`: see above).
  Its `keys` equal the `keys` embedded in `selftest-pass.json`.

The following standards were fetched from rfc-editor.org on 2026-10-18 (the first 16 hex digits of each SHA-256 are
given): RFC 8785 (63d52294eb0e3f00), RFC 8032 (ed63657ff3893012), RFC 3161 (39fd17644ff2d654), RFC 5652
(dbd209ae7844031f), RFC 5280 (a2f2628c0a83b873), RFC 5816 (9a3eba6ecf14afc7), RFC 7493 (a44ccf1451a7bf4f),
RFC 3339 (9ab2b8864a85dca7) and RFC 5754 (13d095299ffec21b); RFC 4210 (64210d97dd49cf49, for `PKIFreeText`) on
2026-10-22. X.690 (DER) and the ESS attribute definitions
(RFC 2634, RFC 5035) were applied from their known rules and not re-read.

TSA certificates (in `roots/`, fetched from freetsa.org/files on 2026-10-18T06:16Z): `freetsa_cacert.pem`
(SHA-256 of the file 2151b611…, certificate fingerprint A6:37:9E:7C…) and `freetsa_tsa.crt`. No DigiCert root
was fetched: the record contains no DigiCert token.

The issuer README points to its own verifier (`war_check.py`). It was not opened, and no other verifier, builder or
runner for this profile was opened, except as stated for 0.5.0 above (the parts of the reference verifier quoted in
the whawk46 comment above were read in that comment only). For the composition section only, this project's own x402 acceptance-record
checker was read and run. The vectors' own descriptions state their contributors' readings. On the points those
descriptions decide, this verifier is not independent of them. The reading of each point is in "Switches" and in
the `reading` field of the new vectors. Vectors 24 and 25 of 1.3 are listed in the profile README as "case from
robertolocatelli81-dev", and the rulings comment says they "cover @robertolocatelli81-dev's omega-15 and omega-16",
two vectors of this project: agreement on 24 and 25 is not independent evidence.

## Readings not fixed by the vectors (`tests/test_readings_20261024.py`)

Candidate vectors listed on x402-foundation/tsc#4 on 2026-10-24, and what this verifier does with each (signed with a
test key over this verifier's canonical form; the RFC 8785 bytes are checked against Node v22.23.2 `JSON.stringify`
and the default `Array.prototype.sort`, which orders member names by UTF-16 code units):

| reading | outcome here | decided by |
|---|---|---|
| exponent forms with more than one significant digit (`1.5e-7`, `1.25e+22`) | serialized as ECMAScript does; the signed receipt passes; a signature over `1.5e-07` is `SIGNATURE_INVALID` | RFC 8785 3.2.2.3 |
| a member name outside the BMP | ordered by UTF-16 code units (`"\U0001F600"` before `"\uFF61"`), and a signature over code-point order is `SIGNATURE_INVALID`; from 0.6.0 the member `keys_utf16_order` of `receipt.tools` carries such names (85a310d vector 85, passes); elsewhere a receipt object has no such member: refused (a note under `--unknown-fields report`) | RFC 8785 3.2.3; 1.4.2 vector 85 |
| envelope `signature.key_id` other than the signed `receipt.key_id` | `SIGNATURE_INVALID` | step 2 |
| producer and checker naming the same `key_id`, or one public key listed under two ids with the producer named by the second | `KEY_COLLISION` and `INDEPENDENCE_INCONSISTENT` in both cases (the keys are compared, not the ids) | property 3, "The checker key must not equal the producer key" |
| fractional seconds in `issued_utc` | until 0.5.0 read as RFC 3339 allows; from 0.6.0 exactly three digits, any other count `RECEIPT_TIME_UNREADABLE` (**reading** of `[.fff]`) | 1.4.2 R5 (76) |
| base64 outside the alphabet, without padding, or base64url | until 0.5.0 refused; from 0.6.0 `SIGNATURE_INVALID` for the signature value, `KEY_REJECTED` for a key entry, "matches nothing" for a token or file | 1.4.2 R1 (60-63, 69) |
| upper-case hexadecimal in a hash field | until 0.5.0 refused; from 0.6.0 it matches no digest (`CRITERIA_HASH_MISMATCH`, `CRITERIA_TIMESTAMP_MISMATCH` for `criteria.sha256`) | 1.4.2 R2 (67) |
| `imprint_match` with no issue time (a receipt without `issued_utc`, record token matching) | refused: `issued_utc` is a member of every published receipt | profile silent; step 5 names `issued_utc` |

### Profile 1.4.2: readings not fixed by the text (questions for the profile author)

Each is pinned in `tests/test_profile142.py`; none was taken from the reference verifier, which was not opened.
Profile 1.4.3 (6bb7d0b, 2026-11-02) fixes all fifteen with vectors 91-107; the last column says how. It reads Q1, Q4,
Q5, Q15 and part of Q9 otherwise than 0.6.0: 0.7.0 follows 1.4.3 and keeps the 0.6.0 readings behind
`--profile 1.4.2` (see "Profile 1.4.3 rules"). 0.6.0 on 91-107: 10/17 documents agree (see "Results, profile 1.4.3").

| # | case | reading taken by 0.6.0 | why it was open | profile 1.4.3 (6bb7d0b) |
|---|---|---|---|---|
| Q1 | a non-canonical `public_key_base64` in an entry no party names and not the signer's | `KEY_REJECTED` | R1 "a non-canonical public key is `KEY_REJECTED`" has no restriction; the step 2 point rule is restricted to the signing key (28), R3 is not (79); no vector | otherwise: only the entries a verification uses (vector 91); 0.7.0 S1 |
| Q2 | `criteria_tsr_base64` not canonical | `CRITERIA_TIMESTAMP_MISMATCH` and fallback with `CRITERIA_COMMITMENT_UNVERIFIED`, no `tsa_signature.criteria` | R1 "matches nothing": a token over other bytes, or no token at all (then no problem code)? **Closed at cb7e8f1 (2026-10-27): vector 90 fixes this reading (89 for the criteria file)** | as 0.6.0 (vector 90, unchanged) |
| Q3 | `tsa_signature` for a token that is not canonical base64 | `not_evaluated` without anchors, `failed` with anchors (as first written for 85a310d: member absent even with anchors) | step 9 has no value for a token that cannot be read. **Answered by the profile author on x402-foundation/tsc#4, comment 6460276466 of 2026-10-28 ("Without anchors, `tsa_signature` is `not_evaluated`; with anchors it is `failed`, as for any malformed token"), followed here; not yet in the profile text or a vector** | as 0.6.0, now in the text (92, 93); S8 |
| Q4 | a record digest that is not upper case but still not 64 lower-case hex digits (wrong length, other characters) | refused | R2 names upper case only | otherwise: not refused, matches nothing (94); S3 |
| Q5 | `.fff` in `YYYY-MM-DDTHH:MM:SS[.fff]Z` | exactly three digits; `.5` is `RECEIPT_TIME_UNREADABLE` | RFC 3339 allows any number of digits; the pattern shows three | otherwise: one to three digits (95, 96); S4 |
| Q6 | an unreadable `committed_at` when a usable criteria token is present | `CRITERIA_TIME_MISMATCH`, the token decides "before" (as first written for 85a310d: `RECEIPT_TIME_UNREADABLE`, `no`) | R5 "a present time in another form that step 5 uses": step 5 uses `committed_at` for `CRITERIA_TIME_MISMATCH` too; 76 has no token. **Closed at cb7e8f1 (2026-10-27): vector 88 fixes the other reading ("step 5 uses `committed_at` only when no usable criteria token supplies the time"), followed here** | as 0.6.0 (vector 88, unchanged) |
| Q7 | second 60 (`...235960Z`, `T23:59:60Z`) | not a real calendar field: no usable time / unreadable | R4 and R5 say "real calendar fields"; leap seconds exist in UTC | as 0.6.0 (97) |
| Q8 | rounding and `accuracy` together | round to the millisecond first, then add (criteria) or subtract (reference) the accuracy | R4 does not order the two; equal results unless the accuracy has microseconds | as 0.6.0 (98); S6 |
| Q9 | `CRITERIA_TIME_MISMATCH` and the millisecond rule | unchanged: token time truncated to `committed_at`'s precision | R4 speaks of "before"; 66 says `committed_at` is "compared to the second" | partly otherwise: the `genTime` fraction is dropped and a `committed_at` with a fraction always raises it (99); 0.6.0 agreed on 99 but let `.500` against `.5` agree; S5 |
| Q10 | a record token whose `genTime` is not usable | `receipt_timestamp` still from the imprint (`imprint_match`), the token is no reference time | R4 "the token is treated as giving none" is about time; step 6 is about the imprint. **Confirmed by the profile author on x402-foundation/tsc#4, comment 6460276466 of 2026-10-28 ("there is no token time, and `issued_utc` is the reference time in step 5"); not yet in the profile text or a vector** | as 0.6.0, now in the text (105, 107) |
| Q11 | authority check of a token whose `genTime` is not usable, with anchors | `failed` (validity at genTime cannot be shown) | step 9 has no value for it | as 0.6.0's reading (105, 107); but 0.6.0 gave `no_signer` for a token without a signer: a defect, corrected in 0.7.0 (S7) |
| Q12 | `CHECKER_NOT_SIGNER` when the checker's `key_id` names another identifier for the signer's key | raised (identifiers compared) | R7 compares `key_id`s; property 3 compares keys for independence; until 0.5.0 not raised | as 0.6.0 (100) |
| Q13 | an envelope `timestamp.digest_sha256`, or `receipt.payment` or one of its members, of the wrong type | a note, as in 0.5.0 | step 6 "never decides the outcome" and vector 55 "changes no outcome" against R8 "refused" | as 0.6.0 (101, 102); S8 |
| Q14 | a stated checker `key_id` that is empty or not listed | derived `self-checked` (and `CHECKER_NOT_SIGNER`) | R6 says "a party's `key_id`"; 80-81 test the producer only | as 0.6.0 (103) |
| Q15 | an empty string as the signed `receipt.key_id` or the envelope `signature.key_id` | refused (`receipt.key_id is empty`, `signature.key_id is empty`), as until 0.5.0; a non-empty identifier listed by no entry stays `SIGNATURE_INVALID` | step 2 names no code for an identifier that names no key; R6 reads an empty `key_id` as a value for a party only (80); no vector | otherwise: `SIGNATURE_INVALID`, not a refusal (104, 106); S2 |

The same test file pins two rules that are not among those readings: the unsigned envelope `timestamp.digest_sha256`
(step 6, a record token whose imprint matches and a `digest_sha256` outside its form: `imprint_match`,
`X_TIMESTAMP_METADATA_MALFORMED`; refused until 0.4.1) and the member of `receipt.tools` of vectors 52 and 57.

### Profile 1.4.3: readings not fixed by the text (questions for the profile author)

Pinned in `tests/test_profile143.py`; written from the 1.4.3 text, the reference verifier not opened.

| # | case | reading taken here (0.7.0) | why it is open |
|---|---|---|---|
| Q16 | a key entry that a stated party names, canonical base64 but not a point of prime order (or not 32 bytes) | not `KEY_REJECTED`; the local block `X_UNUSED_KEY_REJECTED`, as in 0.6.0 | step 11 says "the canonical-key rule applies to the keys a verification uses" and cites 69 (base64); step 2 restricts the point rule to the signer's key (28). Vectors 114 and 115 (1.4.7) fix it for the producer's key when a `relying_party_keys` list is supplied: no `KEY_REJECTED`. With no list, or for the checker's key, no vector |
| Q17 | producer and checker (or producer and signer) both with an empty `key_id` | no `KEY_COLLISION` (an empty identifier names no key); `INDEPENDENCE_INCONSISTENT` when independent is claimed (0.6.0: also `KEY_COLLISION`) | 106 makes two empty identifiers "equal" for `CHECKER_NOT_SIGNER`; for the producer step 11 says "only `INDEPENDENCE_INCONSISTENT` results"; no vector |
| Q18 | a key-file entry whose `key_id` is empty | refused, as before | the profile does not define the key file; step 11 speaks of empty `key_id`s in the record only |

### Profile 1.4.5 and 1.4.7: readings not fixed by the text (questions for the profile author)

Pinned in `tests/test_profile145.py` and, for what 1.4.7 fixes, in `tests/test_profile147.py`; Q24-Q30 written from the 1.4.5
text and vectors 110-111, and updated from 1.4.7; the agents that wrote them did not open the reference verifier. Each row
with a switch changes an outcome on some input. On the c4b4bd4 set every value of those switches gives 112/112; on the 6f7a075 set
no vector decides Q24, Q25, Q28 or Q31 (116/116 under every value), while `--rp-repeated no-key` (Q26) and
`--rp-entry-defect key-rejected` (Q27) disagree with the vectors the rows name. `tools/readings147.py` counts, under the 0.10.0
defaults, on the 2,240 records of the table in `tests/test_profile145.py`, with a key list of two clean entries, how many
give another outcome, and for Q31 on the records of `tests/test_profile147.py` (`results/readings147.txt`). `tools/readings145.py`
gives the counts under `--profile 1.4.5` (`results/readings145.txt`, unchanged from 0.9.0). The counts follow from the table chosen: they
show that a switch changes outcomes, not how often it would in use.

| | question | this verifier | the other readings, measured |
|---|---|---|---|
| Q24 | The text says "a key list"; 110 and 111 hold an object with one member `keys`. Is a bare list of entries the same input? | No. The vectors give the form and step 10 "Types" refuses another: refused with the step 1 outcome. | `--rp-form bare-list` also reads a list of entries: all 2,240 bare lists of the table are read instead of refused |
| Q25 | An empty list: is it supplied? Step 9 reads an empty anchor list as none supplied; `keys.keys` refuses one; step 12 says "holds the same decoded key". | Supplied, and it holds no key: the rule applies, derived `self-checked`. A claim then cannot pass on a list with nothing in it. Note `X_RP_KEYS_EMPTY`. | `--rp-empty absent` (the anchors' reading): 2 of 2,240 differ; `--rp-empty refuse` (the reading of `keys.keys`): 140 of 2,240 differ |
| Q26 | An entry whose `key_id` the list repeats. Step 12 compares decoded keys, and step 10 says a repeated identifier in "the key list" is `KEY_REJECTED`. Does the entry still hold its key? | **Closed by vector 113 (1.4.7), against the reading of 0.9.0**: yes, entries are matched by key (V1). The default of `--rp-repeated` is `bytes`. | `--rp-repeated no-key` is the reading of 0.9.0, and disagrees with 113: 6 of 2,240 differ, and the 6f7a075 set gives 115/116 |
| Q27 | Is a defect of this list `KEY_REJECTED`? Step 10 says so of "the key list"; step 12 calls `keys` "the key file" and this one "a key list". | No: step 2 ties that code to the key that signs, step 11 to the entries a verification uses. A local block (U9). **Partly closed by 1.4.7**: 112 fixes that the producer's entry in non-canonical base64 is not `KEY_REJECTED`, 113 that a repeated `key_id` is no defect at all, and 114 and 115 that an entry holding the producer's key, refused by the rule of step 2, is not `KEY_REJECTED`. Still open: any other entry of the list, with a defect of its own, on a record no vector has. | `--rp-entry-defect key-rejected` adds `KEY_REJECTED` for any entry of U9. **It is outside the profile for the cases above**: it disagrees with 112, 114 and 115 (measured below); it stays for the open case only. 420 of 2,240 differ (`results/readings147.txt`; 980 under `--profile 1.4.5`, where a repeated `key_id` is a defect too), and the 6f7a075 set gives 113/116 |
| Q28 | The producer's `key_id` is not listed in `inputs.keys` and `relying_party_keys` lists it. Is the key established? | No. "Only when" is a further condition, "the same decoded key" needs a key to compare, and steps 8 and 11 keep "not listed once" under an independent claim: T5 stands, `self-checked`. | `--rp-lookup both` resolves the `key_id` in `relying_party_keys` when `inputs.keys` does not list it, and that key then enters `KEY_COLLISION`: 2 of 2,240 differ |
| Q29 | An undeclared producer (T2) with a `key_id` the list does not hold, or (1.4.7) a key that fails the point rule: "otherwise derived independence is `self-checked`", and step 8 puts `undeclared` first. | `undeclared` stays first, as with the key checks in T2. | No switch: the outcome members are the same (`INDEPENDENCE_INCONSISTENT` and `PRODUCER_UNDECLARED` either way); only `details.independence_derived` would differ. On the tables of `tools/readings147.py`, 552 such records, all 552 with both codes. |
| Q30 | A list equal to `keys.keys`, or one the issuer wrote: "obtained itself" cannot be read from the bytes. | Taken as supplied; 111 is such a list (its `relying_party_keys.keys` equals `keys.keys`). `X_RP_KEYS_FROM_INPUT` is what the verifier can say. | No alternative is computable from the input. |
| Q31 | (1.4.7) Does the point rule run outside the conditions of step 12? The sentence states none of its own, says "never establishes", and the changelog says "Step 12 now requires the producer's key to pass step 2's point rule"; the same step says "Without `relying_party_keys` the rule is not applied, and `keys` is read as the relying party's list, as before". | No: the conditions of U3 (V4), so with no list, or under a `self-checked` claim, the outcome is that of 0.9.0. **Closed by 1.4.11 (8ce7f42, step 12; vectors 119, 120), as read here (X5)**: `--rp-point always` is outside the profile for 119 and 120. | `--rp-point always` runs the rule on any record whose producer states a key the list in use resolves, with or without a list, under either claim, as long as `--independence-rule` is `derived`: 208 of 1,512 records differ: 156 have a list under a `self-checked` claim, a branch the sentence "Without `relying_party_keys`" does not reach, and 52 have no list; `always` removes `INDEPENDENCE_INCONSISTENT` on 182 of them and adds it on 26 (`results/readings147.txt`); 116/116 on the 6f7a075 set, so no vector decides it. `--rp-point off`: 104 of 1,512 differ, 114/116 (114, 115) |

### Profile 1.4.8: readings not fixed by the text (questions for the profile author)

Pinned in `tests/test_profile148.py`; Q32-Q35 written from the 1.4.8 text and vectors 116-118; the agent that wrote them did not open
the reference verifier. On the 3e53aac set every value of these switches gives 119/119, so no vector decides them.
`tools/readings148.py` counts, under the 0.11.0 defaults, how many of the 198 criteria documents of the table in
`tests/test_profile148.py` give another outcome (`results/readings148.txt`); the count follows from the table, which is built to
reach each branch, and says that a switch changes outcomes, not how often it would in use.

| # | case | reading taken here (0.11.0) | switch, and what it changes |
|---|---|---|---|
| Q32 | A document whose hash does not match and that cannot be read. "When it matches, check the results correspond" conditions the correspondence; the sentence on `CRITERIA_UNREADABLE` states no condition. | `CRITERIA_HASH_MISMATCH` alone: the document is not the committed one, so what it holds says nothing of the record. 07, 67, 89 and 94 mismatch with readable or no bytes, and do not decide it. | `--criteria-read always` reads it too, and gives both codes: 143 of the 198 documents with a hash that does not match |
| Q33 | No member `criteria`, a criterion without `id` or `required`, a document that is no object (`[]`). "A wrongly typed member" needs a member. | `CRITERIA_RESULTS_MISMATCH`, as in 0.10.0: the results correspond to nothing that was read. Our vectors omega-04 and omega-05 hold two of them. | `--criteria-shape absent` makes them `CRITERIA_UNREADABLE`: 9 of 198 |
| Q34 | A member this verifier does not read, of a type other than in the published files (`"title": 1`). The profile defines no format, and gives one example, "a criterion id that is not a string". | Not unreadable: only `criteria`, its elements, `id` and `required` have a type here, and the others stay notes. | `--criteria-types known` adds the form of every published criteria file (`tests/test_profile148.py` checks that they all have it): 7 of 198 |
| Q35 | What this parser refuses and the sentence does not list: a byte order mark (RFC 8259 8.1 lets a parser ignore it), an integer outside +-(2^53-1), a number that overflows such as `1e400`, depth over 64 (RFC 8259 9 allows limits). The title of commit 8994178, which wrote the list of step 4, says it lists "every CRITERIA_UNREADABLE trigger": these four are our addition to that list, not a reading of it. | `CRITERIA_UNREADABLE`, under "cannot be read", with the reason in `details`. Limits that this verifier keeps for the record, and one code for a document it does not read. **Closed by 1.4.11 (8ce7f42, step 4; vectors 121-126), as read here (X1)**: `--criteria-limits readable` is outside the profile for 121-124 and 126. | `--criteria-limits readable` reads past them, every integer as zero; nesting then ends at 512, counted on the text, on every Python (0.12.0: where Python's parser ended, at a depth that depends on the Python), and that is `CRITERIA_UNREADABLE`: 9 of 198 |

### Profile 1.4.11: readings not fixed by the text (questions for the profile author)

Pinned in `tests/test_profile1411.py`; Q36-Q38 written from the 1.4.11 text, RFC 7493 and vectors 119-126; the agent that wrote them
did not open the reference verifier. On the 8ce7f42 set every value of `--criteria-noncharacters` gives 127/127, so no vector decides
Q36; Q37 and Q38 have no switch. **Profile 1.4.12 (5f7517a) closes all three as read here** (step 4 and its changelog, quoted in
"Profile 1.4.12"); vectors 127 and 128 decide Q36, and `--criteria-noncharacters unreadable` disagrees with both. `tools/readings1411.py` counts, under the 0.12.0 defaults, how many of 680 criteria documents (482
of the generative tables of `tests/test_profile1411.py`, 198 of `tests/test_profile148.py`) give another outcome
(`results/readings1411.txt`); the count follows from the tables, built to reach each branch, and says that a switch changes outcomes,
not how often it would in use.

| # | case | reading taken here (0.12.0) | switch, and what it changes |
|---|---|---|---|
| Q36 | A noncharacter (U+FDD0-U+FDEF, U+xFFFE, U+xFFFF) in a member name or a string value. "The file must also be I-JSON (RFC 7493)", and RFC 7493 2.1 says such a text "MUST NOT include" one; the list after "and is otherwise unreadable when" names four cases and not this one. | Read, with the note `X_CRITERIA_NOT_I_JSON` (X4): step 4 lists what is unreadable, and its changelog names the same four cases and says the reference verifier adds "the I-JSON number and depth checks", no check of noncharacters; the four do not follow RFC 7493 clause by clause (it sets no depth and names no byte-order mark, and 2^53, which a double holds exactly, is unreadable under step 4), so "I-JSON" there names the profile's list. Against it: "must also be I-JSON" is a requirement of the file, and RFC 7493 2.1 is a "MUST NOT". No published criteria file holds one (at 8ce7f42). **Closed by 1.4.12 (5f7517a, step 4; vectors 127, 128), as read here**: "the list is closed (profile 1.4.12): a noncharacter in a member name or a string value does not make the file unreadable". | `--criteria-noncharacters unreadable` makes it `CRITERIA_UNREADABLE` (132 of 680 documents differ, the documents of the tables of 1.4.11 that hold one); `--criteria-noncharacters readable` reads it with no note, as 0.11.0 did, and `--profile 1.4.8` selects that (no outcome differs); 127/127 on the 8ce7f42 set under each value |
| Q37 | "An integer outside ±(2^53−1)": a number written with a fraction or an exponent whose value is a whole number of that size, such as `9007199254740992.0`, `9.007199254740992e15` or `1e16`. RFC 8259 6 calls `int` the part before a fraction or exponent; RFC 7493 2.2 speaks of "an integer whose absolute value is greater than 9007199254740991". 122 writes `9007199254740992`. | Readable (X2): an integer is a number written as one, as in 0.11.0. | No switch. The other reading, by value, makes every number of magnitude 2^53 or more unreadable, because every double of that magnitude is a whole number: `1.5e300` too. **Closed by 1.4.12 (5f7517a, step 4), as read here**: "An integer is a number written without fraction or exponent". |
| Q38 | A number that underflows to zero (`1e-400`, `2.4e-324`) or has more digits than a double holds (`3.141592653589793238462643383279`). RFC 7493 2.2 says such numbers "SHOULD NOT" be sent (its example of excess precision is the second), and 1.4.11 makes only the overflow unreadable. | Readable (X3), as in 0.11.0: a "SHOULD NOT" of the sender is not a "must" of the file, and the text names overflow alone. | No switch. **Closed by 1.4.12 (5f7517a, step 4), as read here**: "a number overflows only when it rounds to an infinite double, so underflow (`1e-400`) and digits beyond what a double holds are readable". |

### Profile 1.4.4: readings not fixed by the text (questions for the profile author)

Pinned in `tests/test_profile144.py`; written from the 1.4.4 text, the reference verifier not opened.

| # | case | reading taken here (0.8.0) | why it is open |
|---|---|---|---|
| Q19 | `parties.*.name` that is not a string or null | A, the default: step 8, read and noted (`X_NAME_NOT_STRING`); B, `--name-type refuse`: refused with the step 1 outcome, as in 0.7.0. Measured below | step 8 "any other value that is not a string counts as declared" against step 10 "A record or input whose objects, arrays or strings have other types than the specification gives is refused" (77). Step 11 lists two members as "an exception to the wrong-type refusal rule"; `name` is not among them, and step 8 does not call itself an exception. No vector has such a name |
| Q20 | no `parties.checker`, a checker with no `name` member, a `producer` that is `null` or not an object | refused, as before | step 8 relaxes "no `parties.producer`" and "its `name` is absent"; it says "a name ... counts as absent" of names in general, without saying a checker's `name` member may be missing. No vector |
| Q21 | two declared names that are not strings | equal when their RFC 8785 forms are equal; a string never equals another type (T7) | "names are compared after removing ... white space and Unicode lower-casing" describes strings only. No vector |
| Q22 | what is white space, and what is lower-casing; a name of white space only | the Unicode `White_Space` property; `str.lower()`, full mapping with final sigma, so the mapping follows the Unicode version of the interpreter; white space only is empty, so absent | the text names neither; `str.strip()` also removes U+001C-U+001F, and `casefold()` makes `STRASSE` and `straße` equal. No vector |
| Q23 | a record that states `self-checked`, names different parties, and has a party `key_id` that is repeated, empty or unlisted | repeated: an entry that cannot be read, `self-checked` under either claim, consistent. Empty or unlisted: derived `independent`, `INDEPENDENCE_INCONSISTENT`. `--key-claim always` gives the 0.7.0 reading | step 8 lists "not listed once" under the independent claim only, which read literally changes vector 75, against the changelog ("no outcome of vectors 01-107 changes"). For empty or unlisted, step 8 and its last sentence give `INDEPENDENCE_INCONSISTENT`, while step 11 says such a checker identifier "gives `self-checked`" and that for 106 "derived independence is still `self-checked`". No vector states `self-checked` with an empty or unlisted identifier |

Q19, both alternatives measured on the same space (`tests/test_profile144.py`, `Q19Alternatives`; 2026-11-05): the 66
values of `NAMES`, each as producer's and as checker's name, 132 records. A refuses none; B refuses 38, the 19 values
that are neither a string nor null, in both roles, with the step 1 outcome. As a producer's name, 6 of the 19 are absent
under A (`false`, `0`, `0.0`, `-0.0`, `[]`, `{}`) and 13 declared. On the published vectors the two do not differ: 110/110
and 1004/1004 under each, so no vector decides Q19. Q23, measured the same day: `--key-claim always` also gives 110/110,
so no vector decides the empty and unlisted case either; counting a repeated identifier under the independent claim
only, the literal sentence of step 8, gives 109/110: vector 75, with `INDEPENDENCE_INCONSISTENT` added.

## Results, profile 1.4.12 at 5f7517a (measured 2026-11-10, version 0.12.0)

Defaults: the 128 vectors of 5f7517a and the live record (`tools/score.py`, `results/score_default.txt`): 129/129 documents,
1175/1175 fields. The 126 files of `vectors/` at 8ce7f42 are at 5f7517a with the same blob identifiers, and the local files of `--set
8ce7f42` have the same ones (126/126, compared through the contents API of `vectors/` and `git hash-object`), so `--set 5f7517a` reads
01-126 from the folders of `--set 8ce7f42` and 127-128 from `fonti/upstream_5f7517a/` (blobs b4d5a6a4 and 0be9f40f, SHA-256 in
`SOURCES.json`). `war_verify.py` did not change, so the sentence of the changelog "vectors 01-126 and their outcomes are unchanged"
holds here by construction; measured too: in each of the 50 `results/score_*.json` on the default set, the rows of the 127 documents of the 8ce7f42
set are the same as at `ba53b5d`, and only the rows of 127 and 128 are added; the 13 on older sets are the same as at `ba53b5d`. The older sets are
unchanged: 8ce7f42 127/127 and 1157/1157 (`results/score_set_8ce7f42.txt`), 3e53aac 119/119 and 1085/1085, 6f7a075 116/116 and
1058/1058, c4b4bd4 112/112 and 1022/1022, 1b81ec9 110/110 and 1004/1004, 6bb7d0b 108/108 and 986/986, 85a310d 88/88 and 803/803,
bc5a138 58/58 and 537/537, 48ab8c9 60/60 and 557/557, 06d3b94 48/48 and 441/441, 1.4 37/37 and 332/332, 1.3 28/28 and 245/245. Our
own vectors (`vectors/`, 52): 52/52. The fuzz bench (930/930), `results/readings1411.txt` and the other files of `results/` are
unchanged when regenerated. `results/compose.txt` and the files of `compose/` are unchanged too when `tools/compose.py` finds the
acceptance checker it composes with, which it looks for under `~/progetti/` (measured with a temporary `HOME` holding a copy of that
checker); with a `HOME` that does not hold it, each of its six rows says `unparseable output`.

127 and 128, each switch of Q36 (`results/score_criteria_noncharacters_*.txt`, `tests/test_profile1412.py`):

| reading | 127 (U+FFFE in a string value) | 128 (U+FDD0 in a member name) | 5f7517a set |
|---|---|---|---|
| `--criteria-noncharacters report` (default) | agrees, 9/9; note `X_CRITERIA_NOT_I_JSON` (U+FFFE) | agrees, 9/9; note (U+FDD0) | 129/129, 1175/1175 |
| `--criteria-noncharacters readable`, `--profile 1.4.8` | agrees, 9/9; no note | agrees, 9/9; no note | 129/129, 1175/1175 |
| `--criteria-noncharacters unreadable` (positive control) | disagrees, 8/9: `CRITERIA_UNREADABLE` | disagrees, 8/9: `CRITERIA_UNREADABLE` | 127/129, 1173/1175 |

Q37 and Q38: the twelve numbers of `Step4Numbers` in `tests/test_profile1412.py`, each as the value of a member added to a criteria
file whose hash matches, through the whole verifier: under the defaults the seven the 1.4.12 sentence calls readable or that it
implies (`9007199254740992.0`, `9.007199254740992e15`, `1e16`, `1e-400`, `3.141592653589793238462643383279`,
`9007199254740991.000000000000000000001`, and `9007199254740991` as the edge) give no criteria problem, and the five step 4 keeps unreadable (122, 123:
`9007199254740992`, `-9007199254740992`, `1e400`, `-1e400`, `1.8e308`) give `CRITERIA_UNREADABLE`: 12/12 as expected; with
`--criteria-limits readable`, none of the twelve is unreadable, so the bench can fail.

Each other value of each switch on the 129 documents (`results/score_*.txt`): every one gives what it gave on the 127 documents of
8ce7f42 (see "Results, profile 1.4.11"), with 127 and 128 agreeing, except two: `--criteria-noncharacters unreadable` (127/129, above)
and `--accuracy interval`, 46/129 (46/127 on 8ce7f42), where 127 and 128 disagree on `criteria_committed_before_check`, `undetermined`
for `yes`, as on vector 01 they are copies of.

## Results, profile 1.4.11 at 8ce7f42 (measured 2026-11-10, version 0.12.0)

Defaults: the 126 vectors of 8ce7f42 and the live record (`tools/score.py`, `results/score_default.txt` at 0.12.0; since the 1.4.12 set
became the default, `results/score_set_8ce7f42.txt`): 127/127 documents, 1157/1157 fields. No file of `vectors/` was changed or removed in 3e53aac..8ce7f42 (`git diff --name-status`: 8 added), so `--set
8ce7f42` reads 01-118 from the folders of `--set 3e53aac` and 119-126 from `fonti/upstream_8ce7f42/`. The sentence of the changelog,
"Vectors 01-118 and their outcomes are unchanged", holds by measure too: on the 119 documents of `--set 3e53aac` the whole report under
the defaults equals the one under `--profile 1.4.8`, but for its member `options` (`tests/test_profile1411.py`). The older sets,
remeasured with 0.12.0, are unchanged: 3e53aac 119/119 and 1085/1085 (`results/score_set_3e53aac.txt`), 6f7a075 116/116 and
1058/1058, c4b4bd4 112/112 and 1022/1022, 1b81ec9 110/110 and 1004/1004, 6bb7d0b 108/108 and 986/986, 85a310d 88/88 and 803/803,
bc5a138 58/58 and 537/537, 48ab8c9 60/60 and 557/557, 06d3b94 48/48 and 441/441, 1.4 37/37 and 332/332, 1.3 28/28 and 245/245. Our own
vectors (`vectors/`, 52): 52/52.

Version 0.11.0 (7d9f528, the parent of this commit) on the same 127 documents: 127/127 and 1157/1157. Every outcome of 119-126 was
already the one 1.4.11 states: 119 and 120 by V4, 121-126 by the reading of Q35 that 1.4.11 adopts. `--profile 1.4.8` gives 127/127
too: no vector holds a noncharacter, so no vector decides Q36 (every criteria file of every published set and of ours scanned: none
holds one, in a name or a value, as bytes or as an escape). Two rows of the table of `tests/test_profile148.py`, labelled readable
under 1.4.8, held a noncharacter: `"\uffff"` and the pair `"\udbff\udfff"` (U+10FFFF). They now hold U+FFFD and U+10FFFD, which keep
what the rows test (no lone surrogate); the noncharacters themselves are in `tests/test_profile1411.py`.

Differential of 0.11.0 (7d9f528, from `git archive`) against 0.12.0 with `--profile 1.4.8` (`tools/differential_0110.py`,
2026-11-10): the 930 fuzz cases, every vector file in `fonti/` and `vectors/`, and 6,277 generated cases (those of the 0.11.0 bench and
the 66 noncharacters escaped in a value and as bytes in a name, their 35 neighbours and 300 generated strings), 7,687 cases under eleven
option sets (defaults against `--profile 1.4.8`, the six older profiles, `--unknown-fields report`, `--criteria-limits readable`,
`--criteria-read always`, `--rp-point always`), 84,557 runs: the whole report but its member `options` differs in 0. Positive control,
0.12.0 with its defaults on the same cases: 345 of 7,687 differ (32 fuzz cases, 132 noncharacter cases and 181 generated strings, all
holding a noncharacter), by the note `X_CRITERIA_NOT_I_JSON` (`notes`, `extension_codes`; the
eight the bench prints differ by nothing else, on the 680 documents of `tools/readings1411.py` the default and `--criteria-noncharacters
readable` give the same outcome, and 0.11.0 and 0.12.0 both meet the 930 fuzz expectations, X4). The bench calls the library; 7d9f528 is in the history of this repository, so a
reader can rerun it from `git archive 7d9f528`.

Each other value of each switch on the 127 documents (`results/score_*.txt` at 0.12.0, now regenerated on the 129 of 5f7517a; the rows not listed give what they gave on the 3e53aac
set, see "Results, profile 1.4.8", with 119-126 agreeing):

| switch | documents agreeing | disagreeing vectors |
|---|---|---|
| `--profile 1.4.8`, `--criteria-noncharacters readable`, `--criteria-noncharacters unreadable` | 127/127 each | none |
| `--criteria-limits readable` | 122/127 | 121, 122, 123, 124, 126 |
| `--rp-point always` | 125/127 | 119, 120 |
| `--rp-point off` | 125/127 | 114, 115 |
| `--profile 1.4.7`, `--criteria-unreadable mismatch` | 120/127 each | 117, 118, 121-124, 126 |
| `--profile 1.4.5` | 117/127 | 113, 114, 115, 117, 118, 121-124, 126 |
| `--profile 1.4.4` | 113/127 | 110-115, 117, 118, 120-124, 126 |
| `--rp-input unknown` | 120/127 | 110-115, 120 |
| `--profile 1.4.3` | 112/127 | 109-115, 117, 118, 120-124, 126 |
| `--profile 1.4.2` | 107/127 | 91, 94, 95, 104, 106, 109-115, 117, 118, 120-124, 126 |
| `--profile 1.2.1` | 90/127 | 20, 22, 26, 27, 28, 29, 64, 69, 75, 79, 80, 81, 86, 91, 94, 95, 100, 103, 104, 106, 108-115, 117-124, 126 |
| `--rp-entry-defect key-rejected` | 123/127 | 112, 114, 115, 120 |
| `--key-rule all-keys` | 121/127 | 28, 91, 114, 115, 119, 120 |
| `--key-rule refuse` | 116/127 | 26, 27, 28, 69, 75, 79, 91, 114, 115, 119, 120 |
| `--independence-rule stated-independent` | 115/127 | 20, 80, 81, 103, 106, 108, 109, 110, 112, 114, 115, 120 |
| `--accuracy interval` | 46/127 | 81 vectors |

## Results, profile 1.4.8 at 3e53aac (measured 2026-11-07, version 0.11.0)

Defaults: the 118 vectors of 3e53aac and the live record (`tools/score.py`, `results/score_default.txt`): 119/119
documents, 1085/1085 fields. Vectors 01-115 at 3e53aac are byte-identical to the files of `--set 6f7a075` (each blob compared on
2026-11-07: 115/115, and 3 files added), so `--set 3e53aac` reads them from those folders and 116-118 from
`fonti/upstream_3e53aac/`. The sentence of the changelog, "No outcome of vectors 01-115 changes", holds by measure too: on the 116
documents of `--set 6f7a075` the whole report under the defaults equals the one under `--profile 1.4.7`, but for its member
`options` (`tests/test_profile148.py`). The older sets, remeasured with 0.11.0, are unchanged: 6f7a075 116/116 and 1058/1058
(`results/score_set_6f7a075.txt`), c4b4bd4 112/112 and 1022/1022, 1b81ec9 110/110 and 1004/1004, 6bb7d0b 108/108 and 986/986, 85a310d
88/88 and 803/803, bc5a138 58/58 and 537/537, 48ab8c9 60/60 and 557/557, 06d3b94 48/48 and 441/441, 1.4 37/37 and 332/332, 1.3 28/28
and 245/245. Our own vectors (`vectors/`, 52): 52/52.

Version 0.10.0 (70d2df7, a local commit, never published: the parent of this commit is 20837ca) on the same 119 documents: 117/119 and 1083/1085. The two disagreements are
117 and 118, the field `problem_codes` of each (8/9 fields): `CRITERIA_RESULTS_MISMATCH` given where `CRITERIA_UNREADABLE` is
expected. Vector 116 already agreed, for the reason `R has small order (strict mode)`, the check of R that `--ed25519 strict` has held
since before 1.4.8; `--ed25519 rfc8032` gives `signature_valid` true on it, so the vector does reach the rule and the equation alone
does not refuse it. No vector reaches the part of W1 that is new here: `--sig-r not-small` gives 119/119. The 22 signatures of
`tests/test_profile148.py` (8 points of small order, 6 encodings that are not canonical, one that is no curve point, 7 of mixed order, each
with the S that meets the equation when one exists) give `SIGNATURE_INVALID` under both values; the reason differs on the 7 of mixed
order. Under `--ed25519 rfc8032` the neutral point alone of the 22 is accepted, as W1 says. With the arithmetic engine replaced in a test
by one that accepts everything, the check of mixed order is what stands: `--sig-r prime-order` gives false, `not-small` true. W2-W7 beyond
117 and 118 have no vector and are pinned only by `tests/test_profile148.py`.

The note `X_RP_PRODUCER_KEY_POINT_RULE` no longer says "derived self-checked": where the producer is undeclared the report says
`undeclared` (Q29), and the note contradicted it. Besides the member `options`, which names the new switches, it is the one difference in the report of `--profile 1.4.7` from 0.10.0 that is not an
outcome; no outcome member changes. `X_RP_PRODUCER_KEY_NOT_HELD` has the same words and keeps them: it reports under `--profile 1.4.5` too,
and changing it would touch what 0.9.0 gave. That is one defect left as it was, stated here.

Differential of 0.10.0 (70d2df7, from `git archive`) against 0.11.0 with `--profile 1.4.7` (`tools/differential_0100.py`, 2026-11-07):
the 806 fuzz cases, every vector file in `fonti/` and `vectors/`, and 5,810 generated cases, 7,088 cases under ten option sets (defaults
against `--profile 1.4.7`, the five older profiles, `--unknown-fields report`, `--ed25519 rfc8032`, `--correspondence strict`,
`--rp-point always`), 70,880 runs: the whole report but its member `options` differs in 0, once the words of the note above are taken
out of the 0.10.0 report, which happened on 4,076 runs. Positive control, 0.11.0 with its defaults on the same cases: 332 of 7,088
differ. Differential of 0.9.0 (20837ca) against `--profile 1.4.5` (`tools/differential_090.py`): 6,442 cases under ten option sets (six on `--profile 1.4.5`, four on the older profiles), 64,420 runs, 0 differ;
positive control, 1,441 of 6,442 differ; `--rp-repeated bytes`, 876 of 6,442 differ, only in `extension_codes`, `local_blocks` and
`notes` (V1). Differential of 0.8.0 (ce8de8c) against `--profile 1.4.4` (`tools/differential_080.py`): 24,290 runs, 0 differ; positive
control, 2,368 of 4,858 differ. Differential of 0.7.0 (349a041) against `--profile 1.4.3` (`tools/differential_070.py`): 11,000 runs, 0
differ; positive control, 968 of 2,750 differ. Differential of 0.6.0 (c51ff40) against `--profile 1.4.2` (`tools/differential_060.py`):
3,834 runs, 6 differ, the same six as before: `tsa_signature.receipt` of 105 and 107 (S7). These benches call the library. `tools/differential_0100.py`, `tools/mutate148_sites.py` and the positive control of the tests need the
0.10.0 code; 70d2df7 is not in the history of this repository, so these numbers are our measure, and a reader cannot rerun them from it.

Each other value of each switch on the 119 documents (`results/score_*.txt`):

| switch | documents agreeing | disagreeing vectors |
|---|---|---|
| `--profile 1.4.7` | 117/119 | 117, 118 |
| `--criteria-unreadable mismatch` | 117/119 | 117, 118 |
| `--ed25519 rfc8032` | 118/119 | 116 |
| `--sig-r not-small`, `--criteria-read always`, `--criteria-shape absent`, `--criteria-types known`, `--criteria-limits readable` | 119/119 each | none |
| `--profile 1.4.5` | 114/119 | 113, 114, 115, 117, 118 |
| `--rp-repeated no-key` | 118/119 | 113 |
| `--rp-point off` | 117/119 | 114, 115 |
| `--rp-point always` | 119/119 | none |
| `--rp-entry-defect key-rejected` | 116/119 | 112, 114, 115 |
| `--rp-form bare-list`, `--rp-empty absent`, `--rp-empty refuse`, `--rp-lookup both` | 119/119 each | none |
| `--profile 1.4.4` | 111/119 | 110-115, 117, 118 |
| `--rp-input unknown` | 113/119 | 110-115 |
| `--profile 1.4.3` | 110/119 | 109-115, 117, 118 |
| `--producer-presence required` | 118/119 | 109 |
| `--name-compare exact`, `--undeclared no-key`, `--name-type refuse`, `--key-claim always` | 119/119 each | none |
| `--profile 1.4.2` | 105/119 | 91, 94, 95, 104, 106, 109-115, 117, 118 |
| `--key-scope all-entries` | 118/119 | 91 |
| `--digest-form refuse` | 118/119 | 94 |
| `--stated-fraction three` | 118/119 | 95 |
| `--empty-key-id refuse` | 117/119 | 104, 106 |
| `--time-agreement truncate` | 119/119 | none |
| `--time-agreement exact` | 115/119 | 66, 68, 98, 99 |
| `--reference-time covering-token` | 118/119 | 22 |
| `--accuracy ignore` | 118/119 | 29 |
| `--accuracy interval` | 46/119 | 73 vectors |
| `--key-rule all-keys` | 115/119 | 28, 91, 114, 115 |
| `--key-rule refuse` | 110/119 | 26, 27, 28, 69, 75, 79, 91, 114, 115 |
| `--independence-rule stated-independent` | 108/119 | 20, 80, 81, 103, 106, 108, 109, 110, 112, 114, 115 |
| `--key-id-source envelope` | 114/119 | 75, 86, 100, 104, 106 |
| `--key-id-agreement require` and `ignore` | 117/119 each | 64, 86 |
| `--tsa-precedence evaluability-first` | 114/119 | 44, 45, 46, 105, 107 |
| `--profile 1.2.1` | 89/119 | 20, 22, 26, 27, 28, 29, 64, 69, 75, 79, 80, 81, 86, 91, 94, 95, 100, 103, 104, 106, 108-115, 117, 118 |
| `--name-compare normalized`, `--correspondence strict`, `--unknown-fields report` | 119/119 each | none |

## Results, profile 1.4.7 at 6f7a075 (measured 2026-11-06, version 0.10.0)

Defaults: the 115 vectors of 6f7a075 and the live record (`tools/score.py`, `results/score_set_6f7a075.txt`): 116/116
documents, 1058/1058 fields. Vectors 01-111 at 6f7a075 are byte-identical to the files of `--set c4b4bd4` (each blob
compared on 2026-11-06), so `--set 6f7a075` reads them from those folders and 112-115 from `fonti/upstream_6f7a075/`.
The older sets, remeasured with 0.10.0, are unchanged: c4b4bd4 112/112 and 1022/1022 (`results/score_set_c4b4bd4.txt`), 1b81ec9
110/110 and 1004/1004, 6bb7d0b 108/108 and 986/986, 85a310d 88/88 and 803/803, bc5a138 58/58 and 537/537, 48ab8c9 60/60 and
557/557, 06d3b94 48/48 and 441/441, 1.4 37/37 and 332/332, 1.3 28/28 and 245/245; the 1.2.1 round 24/26 with the defaults and
25/26 with `--profile 1.2.1`, as in 0.9.0. Our own vectors (`vectors/`, 52): 52/52.

Version 0.9.0 (20837ca, the commit this one follows) on the same 116 documents: 113/116 and 1055/1058. The three
disagreements are 113, 114 and 115, the field `problem_codes` of each (8/9 fields): `INDEPENDENCE_INCONSISTENT` given on 113 and
not given on 114 and 115. Vector 112 already agreed, with the code of 0.9.0 unchanged. V3 beyond the neutral point, V4 and Q31 have no vector and are pinned only by
`tests/test_profile147.py`.

Differential of 0.9.0 (20837ca, from `git archive`) against 0.10.0 with `--profile 1.4.5` (`tools/differential_090.py`, 2026-11-06):
the 735 fuzz cases, every vector file in `fonti/` and `vectors/`, and 5,164 generated cases, 6,368 cases under ten option
sets (defaults against `--profile 1.4.5`, the four older profiles, `--unknown-fields report`, `--rp-form bare-list`,
`--rp-empty absent`, `--rp-entry-defect key-rejected`, `--rp-lookup both`), 63,680 runs: the whole report but its member `options`
differs in 0. Positive control, 0.10.0 with its defaults on the same cases: 1,411 of 6,368 differ. `--rp-repeated bytes` is the one
value that keeps its name and not its meaning (V1): 0.9.0 against `--profile 1.4.5 --rp-repeated bytes`, 876 of 6,368 differ, and
only in `extension_codes`, `local_blocks` and `notes`. A lost block can change the exit code: the live record with `--keys`, `--tokens pkix` and a list that repeats a
`key_id` gives exit 1 on 0.9.0 with `--rp-repeated bytes` and exit 0 on 0.10.0, also with `--profile 1.4.5 --rp-repeated bytes`. Those runs do not use
`--rp-entry-defect key-rejected`; with it `problem_codes` differs too, because `KEY_REJECTED` is gone (V1).
Differential of 0.8.0 (ce8de8c) against 0.10.0 with `--profile 1.4.4` (`tools/differential_080.py`): 23,920 runs, 0 differ; positive
control, 2,338 of 4,784 differ. Differential of 0.7.0 (349a041) against `--profile 1.4.3` (`tools/differential_070.py`): 10,704
runs, 0 differ; positive control, 945 of 2,676 differ. Differential of 0.6.0 (c51ff40) against `--profile 1.4.2`
(`tools/differential_060.py`): 3,612 runs, 6 differ, the same six as before: `tsa_signature.receipt` of 105 and 107 (S7). These
benches call the library.

Each other value of each switch on the 116 documents (`results/score_*.txt` as they stood at that version; those files now hold the default set):

| switch | documents agreeing | disagreeing vectors |
|---|---|---|
| `--profile 1.4.5` | 113/116 | 113, 114, 115 |
| `--rp-repeated no-key` | 115/116 | 113 |
| `--rp-point off` | 114/116 | 114, 115 |
| `--rp-point always` | 116/116 | none |
| `--rp-entry-defect key-rejected` | 113/116 | 112, 114, 115 |
| `--rp-form bare-list`, `--rp-empty absent`, `--rp-empty refuse`, `--rp-lookup both` | 116/116 each | none |
| `--profile 1.4.4` | 110/116 | 110-115 |
| `--rp-input unknown` | 110/116 | 110-115 |
| `--profile 1.4.3` | 109/116 | 109-115 |
| `--producer-presence required` | 115/116 | 109 |
| `--name-compare exact`, `--undeclared no-key`, `--name-type refuse`, `--key-claim always` | 116/116 each | none |
| `--profile 1.4.2` | 104/116 | 91, 94, 95, 104, 106, 109-115 |
| `--key-scope all-entries` | 115/116 | 91 |
| `--digest-form refuse` | 115/116 | 94 |
| `--stated-fraction three` | 115/116 | 95 |
| `--empty-key-id refuse` | 114/116 | 104, 106 |
| `--time-agreement truncate` | 116/116 | none |
| `--time-agreement exact` | 112/116 | 66, 68, 98, 99 |
| `--reference-time covering-token` | 115/116 | 22 |
| `--accuracy ignore` | 115/116 | 29 |
| `--accuracy interval` | 46/116 | 70 vectors |
| `--key-rule all-keys` | 112/116 | 28, 91, 114, 115 |
| `--key-rule refuse` | 107/116 | 26, 27, 28, 69, 75, 79, 91, 114, 115 |
| `--independence-rule stated-independent` | 105/116 | 20, 80, 81, 103, 106, 108, 109, 110, 112, 114, 115 |
| `--key-id-source envelope` | 111/116 | 75, 86, 100, 104, 106 |
| `--key-id-agreement require` and `ignore` | 114/116 each | 64, 86 |
| `--tsa-precedence evaluability-first` | 111/116 | 44, 45, 46, 105, 107 |
| `--profile 1.2.1` | 88/116 | 20, 22, 26, 27, 28, 29, 64, 69, 75, 79, 80, 81, 86, 91, 94, 95, 100, 103, 104, 106, 108-115 |
| `--name-compare normalized`, `--correspondence strict`, `--ed25519 rfc8032`, `--unknown-fields report` | 116/116 each | none |

## Results, profile 1.4.5 at c4b4bd4 (measured 2026-11-06, version 0.9.0)

Defaults: the 111 vectors of c4b4bd4 and the live record (`tools/score.py`, then `results/score_default.txt`; from 0.10.0 `--set c4b4bd4`, `results/score_set_c4b4bd4.txt`): 112/112
documents, 1022/1022 fields. Vectors 01-109 at c4b4bd4 are byte-identical to the files of `--set 1b81ec9` (each blob
compared on 2026-11-06), so `--set c4b4bd4` reads them from those folders and 110-111 from `fonti/upstream_c4b4bd4/`.
The older sets are unchanged: 1b81ec9 110/110 and 1004/1004 (`results/score_set_1b81ec9.txt`), 6bb7d0b 108/108 and 986/986,
85a310d 88/88 and 803/803, bc5a138 58/58 and 537/537, 48ab8c9 60/60 and 557/557, 06d3b94 48/48 and 441/441, 1.4 37/37 and
332/332, 1.3 28/28 and 245/245; the 1.2.1 round 24/26 with the defaults and 25/26 with `--profile 1.2.1`, as in 0.8.0. Our
own vectors (`vectors/`, 52): 52/52.

Version 0.8.0 (ce8de8c, the commit this one follows) on the same 112 documents: 110/112 and 1004/1022. The two
disagreements are 110 and 111, refused (`unknown member(s) in inputs`: `relying_party_keys`), all 9 fields each. The
other rules of 1.4.5 had no vector at c4b4bd4: U3, U4 beyond 111, U6-U9 and Q24-Q28 were pinned only by `tests/test_profile145.py`.
Vectors added later fix two of them: 112 the producer's entry of U9 and part of Q27, against `--rp-entry-defect key-rejected`,
113 Q26, against the default of 0.9.0 (see "Results, profile 1.4.7"); 114 and 115 another part of Q27. U3, U4 beyond 111, U6-U8,
the other entries of U9 and of Q27, and Q24, Q25 and Q28 still have none.

Differential of 0.8.0 (ce8de8c, from `git archive`) against 0.9.0 with `--profile 1.4.4` (`tools/differential_080.py`,
2026-11-06): the 652 fuzz cases, every vector file in `fonti/` and `vectors/`, and 3,580 generated cases, 4,697 cases under five
option sets (defaults against `--profile 1.4.4`, `--profile 1.4.3`, `--profile 1.4.2`, `--profile 1.2.1`,
`--unknown-fields report`), 23,485 runs: the whole report but its member `options` differs in 0. Positive control, 0.9.0 with
its defaults on the same cases: 2,270 of 4,697 differ. Differential of 0.7.0 (349a041) against 0.9.0 with `--profile
1.4.3` (`tools/differential_070.py`): 10,356 runs, 0 differ; positive control, 877 of 2,589 differ. Differential of 0.6.0
(c51ff40) against 0.9.0 with `--profile 1.4.2` (`tools/differential_060.py`): 3,351 runs, 6 differ, the same six as 0.7.0:
`tsa_signature.receipt` of 105 and 107 (S7). These benches call the library. On the command line, the answer to a `--keys` file holding
`null` differs between the defaults and `--profile 1.4.4`; `tests/test_profile145.py` pins both.

Each other value of each switch on the 112 documents (`results/score_*.txt` as they stood at that version; those files now hold the default set):

| switch | documents agreeing | disagreeing vectors |
|---|---|---|
| `--profile 1.4.4` | 110/112 | 110, 111 |
| `--rp-input unknown` | 110/112 | 110, 111 |
| `--rp-form bare-list`, `--rp-empty absent`, `--rp-empty refuse`, `--rp-repeated bytes`, `--rp-entry-defect key-rejected`, `--rp-lookup both` | 112/112 each | none |
| `--profile 1.4.3` | 109/112 | 109, 110, 111 |
| `--producer-presence required` | 111/112 | 109 |
| `--name-compare exact`, `--undeclared no-key`, `--name-type refuse`, `--key-claim always` | 112/112 each | none |
| `--profile 1.4.2` | 104/112 | 91, 94, 95, 104, 106, 109, 110, 111 |
| `--key-scope all-entries` | 111/112 | 91 |
| `--digest-form refuse` | 111/112 | 94 |
| `--stated-fraction three` | 111/112 | 95 |
| `--empty-key-id refuse` | 110/112 | 104, 106 |
| `--time-agreement truncate` | 112/112 | none |
| `--time-agreement exact` | 108/112 | 66, 68, 98, 99 |
| `--reference-time covering-token` | 111/112 | 22 |
| `--accuracy ignore` | 111/112 | 29 |
| `--accuracy interval` | 46/112 | 66 vectors |
| `--key-rule all-keys` | 110/112 | 28, 91 |
| `--key-rule refuse` | 105/112 | 26, 27, 28, 69, 75, 79, 91 |
| `--independence-rule stated-independent` | 104/112 | 20, 80, 81, 103, 106, 108, 109, 110 |
| `--key-id-source envelope` | 107/112 | 75, 86, 100, 104, 106 |
| `--key-id-agreement require` and `ignore` | 110/112 each | 64, 86 |
| `--tsa-precedence evaluability-first` | 107/112 | 44, 45, 46, 105, 107 |
| `--profile 1.2.1` | 88/112 | 20, 22, 26, 27, 28, 29, 64, 69, 75, 79, 80, 81, 86, 91, 94, 95, 100, 103, 104, 106, 108, 109, 110, 111 |
| `--name-compare normalized`, `--correspondence strict`, `--ed25519 rfc8032`, `--unknown-fields report` | 112/112 each | none |

## Results, profile 1.4.4 at 1b81ec9 (measured 2026-11-05, version 0.8.0)

Defaults: the 109 vectors of 1b81ec9 and the live record (`tools/score.py`, then `results/score_default.txt`; from 0.9.0 `--set 1b81ec9`): 110/110
documents, 1004/1004 fields. Vectors 01-107 at 1b81ec9 are byte-identical to the files of `--set 6bb7d0b` (each file
compared on 2026-11-05), so `--set 1b81ec9` reads them from those folders and 108-109 from `fonti/upstream_1b81ec9/`.
The older sets are unchanged: 6bb7d0b 108/108 and 986/986 (`results/score_set_6bb7d0b.txt`), 85a310d 88/88 and 803/803,
bc5a138 58/58 and 537/537, 48ab8c9 60/60 and 557/557, 06d3b94 48/48 and 441/441, 1.4 37/37 and 332/332, 1.3 28/28 and
245/245; the 1.2.1 round 24/26 with the defaults and 25/26 with `--profile 1.2.1`, as in 0.7.0. Our own vectors
(`vectors/`, 52): 52/52.

Version 0.7.0 (349a041, as published) on the same 110 documents: 109/110 and 995/1004. The one disagreement is 109, refused
(`receipt.parties lacks required member(s)`: `producer`), all 9 fields; 13, 20 and 108 agree, 9/9 each. The other rules
of 1.4.4 have no vector: T1, T2 beyond 20 and 109, T4, T5, T7 are pinned only by `tests/test_profile144.py`.

Differential of 0.7.0 (349a041) against 0.8.0 with `--profile 1.4.3` (`tools/differential_070.py`, 2026-11-05): the 623
fuzz cases, every vector file in `fonti/` and `vectors/`, and 1,472 generated cases of names, presence and keys, 2,558
cases under four option sets (defaults against `--profile 1.4.3`, `--profile 1.4.2`, `--profile 1.2.1`, `--key-rule
all-keys`), 10,232 runs: the profile fields, refusal reason, `tsa_signature`, `files`, extension codes and the derived
value differ in 0. Positive control, 0.8.0 with its defaults on the same cases: 847 of 2,558 differ. Differential of
0.6.0 (c51ff40) against 0.8.0 with `--profile 1.4.2` (`tools/differential_060.py`): 3,258 runs, 6 differ, the same six as
0.7.0: `tsa_signature.receipt` of 105 and 107 (S7).

Each other value of each switch on the 110 documents (`results/score_*.txt` as they stood at that version; those files now hold the default set):

| switch | documents agreeing | disagreeing vectors |
|---|---|---|
| `--profile 1.4.3` | 109/110 | 109 |
| `--producer-presence required` | 109/110 | 109 |
| `--name-compare exact`, `--undeclared no-key`, `--name-type refuse`, `--key-claim always` | 110/110 each | none (the vectors do not exercise them) |
| `--profile 1.4.2` | 104/110 | 91, 94, 95, 104, 106, 109 |
| `--key-scope all-entries` | 109/110 | 91 |
| `--digest-form refuse` | 109/110 | 94 |
| `--stated-fraction three` | 109/110 | 95 |
| `--empty-key-id refuse` | 108/110 | 104, 106 |
| `--time-agreement truncate` | 110/110 | none |
| `--time-agreement exact` | 106/110 | 66, 68, 98, 99 |
| `--reference-time covering-token` | 109/110 | 22 |
| `--accuracy ignore` | 109/110 | 29 |
| `--accuracy interval` | 46/110 | 64 vectors |
| `--key-rule all-keys` | 108/110 | 28, 91 |
| `--key-rule refuse` | 103/110 | 26, 27, 28, 69, 75, 79, 91 |
| `--independence-rule stated-independent` | 103/110 | 20, 80, 81, 103, 106, 108, 109 |
| `--key-id-source envelope` | 105/110 | 75, 86, 100, 104, 106 |
| `--key-id-agreement require` and `ignore` | 108/110 each | 64, 86 |
| `--tsa-precedence evaluability-first` | 105/110 | 44, 45, 46, 105, 107 |
| `--profile 1.2.1` | 88/110 | 20, 22, 26, 27, 28, 29, 64, 69, 75, 79, 80, 81, 86, 91, 94, 95, 100, 103, 104, 106, 108, 109 |
| `--name-compare normalized`, `--correspondence strict`, `--ed25519 rfc8032`, `--unknown-fields report` | 110/110 each | none |

## Results, profile 1.4.3 at 6bb7d0b (measured 2026-11-02, version 0.7.0)

Defaults: the 107 vectors of 6bb7d0b and the live record (`tools/score.py`, then `results/score_default.txt`; from 0.8.0 `--set 6bb7d0b`): 108/108
documents, 986/986 fields. Vectors 01-90 at 6bb7d0b are byte-identical to the files of 85a310d (01-87) and cb7e8f1
(88-90) (each blob compared on 2026-11-02), so `--set 6bb7d0b` reads them from those folders and 91-107 from
`fonti/upstream_6bb7d0b/`. The older sets are unchanged: 85a310d 88/88 and 803/803 (`results/score_set_85a310d.txt`),
bc5a138 58/58 and 537/537, 48ab8c9 60/60 and 557/557, 06d3b94 48/48 and 441/441, 1.4 37/37 and 332/332, 1.3 28/28
and 245/245; the 1.2.1 round 24/26 with the defaults and 25/26 with `--profile 1.2.1`, as in 0.6.0. Our own vectors
(`vectors/`, 52): 52/52.

Version 0.6.0 (c51ff40, as published) on the same 108 documents: 101/108 and 954/986; on 01-90 90/90 and 821/821,
on 91-107 10/17 and 124/156 fields. The seven disagreements, each with its cause:

| vector | expected | 0.6.0 | cause |
|---|---|---|---|
| 91 | no problem code | `KEY_REJECTED` | reading Q1, stated in the 0.6.0 README; 1.4.3 reads it otherwise (S1) |
| 94 | `CRITERIA_HASH_MISMATCH`, `CRITERIA_TIMESTAMP_MISMATCH` | refused (`receipt.criteria.sha256 is not 64 hexadecimal digits`) | reading Q4, stated; 1.4.3 otherwise (S3) |
| 95 | readable, `yes`, no problem code | `RECEIPT_TIME_UNREADABLE`, `no` | reading Q5, stated; 1.4.3 otherwise (S4) |
| 104 | `SIGNATURE_INVALID`, `CHECKER_NOT_SIGNER` | refused (`receipt.key_id is empty`) | reading Q15, stated; 1.4.3 otherwise (S2) |
| 106 | `SIGNATURE_INVALID`, `INDEPENDENCE_INCONSISTENT` | refused (`receipt.key_id is empty`) | reading Q15, stated; 1.4.3 otherwise (S2) |
| 105 | `tsa_signature.receipt` `failed` | `no_signer` | **a defect of 0.6.0, not a reading**: its README took `failed` for a token without a usable `genTime` (Q11), but the code returned `no_signer` for a token without a SignerInfo before reaching that check (S7) |
| 107 | `tsa_signature.receipt` `failed` | `no_signer` | the same defect |

The part of Q9 that 1.4.3 reads otherwise (a `committed_at` with a fraction always disagrees) is not exercised by
91-107: 0.6.0 agrees with 99. With `--profile 1.4.2`, 0.7.0 gives 103/108 and 956/986: the five reading rows
above, while 105 and 107 agree (the correction S7 applies under every profile). Differential of 0.6.0 (c51ff40,
defaults) against 0.7.0 with `--profile 1.4.2` (`tools/differential_060.py`, 2026-11-02): the 599 fuzz cases, every
vector file in `fonti/` and `vectors/`, under three option sets (defaults, `--profile 1.2.1`, `--key-rule all-keys`),
3,180 runs: the profile fields, refusal reason, `tsa_signature`, `files` and extension codes differ in 6, all
`tsa_signature.receipt` of 105 and 107 (S7).

Each other value of each switch on the 108 documents (`results/score_*.txt` as they stood at that version; those files now hold the default set):

| switch | documents agreeing | disagreeing vectors |
|---|---|---|
| `--profile 1.4.2` | 103/108 | 91, 94, 95, 104, 106 |
| `--key-scope all-entries` | 107/108 | 91 |
| `--digest-form refuse` | 107/108 | 94 |
| `--stated-fraction three` | 107/108 | 95 |
| `--empty-key-id refuse` | 106/108 | 104, 106 |
| `--time-agreement truncate` | 108/108 | none (the difference from `second` needs a `committed_at` with a fraction and a token, not in the vectors) |
| `--time-agreement exact` | 104/108 | 66, 68, 98, 99 |
| `--reference-time covering-token` | 107/108 | 22 |
| `--accuracy ignore` | 107/108 | 29 |
| `--accuracy interval` | 46/108 | 62 vectors: `undetermined` where the tokens state no `accuracy` |
| `--key-rule all-keys` | 106/108 | 28, 91 |
| `--key-rule refuse` | 101/108 | 26, 27, 28, 69, 75, 79, 91 |
| `--independence-rule stated-independent` | 103/108 | 20, 80, 81, 103, 106 |
| `--key-id-source envelope` | 103/108 | 75, 86, 100, 104, 106 |
| `--key-id-agreement require` and `ignore` | 106/108 each | 64, 86 |
| `--tsa-precedence evaluability-first` | 103/108 | 44, 45, 46, 105, 107 |
| `--profile 1.2.1` | 88/108 | 20, 22, 26, 27, 28, 29, 64, 69, 75, 79, 80, 81, 86, 91, 94, 95, 100, 103, 104, 106 |
| `--name-compare normalized`, `--correspondence strict`, `--ed25519 rfc8032`, `--unknown-fields report` | 108/108 each | none |

## Results, profile 1.4.2 at 85a310d (measured 2026-10-27, version 0.6.0)

Defaults (0.6.0): the 87 vectors of 85a310d and the live record (`tools/score.py`, then `results/score_default.txt`; from 0.7.0 `--set 85a310d`, `results/score_set_85a310d.txt`): 88/88
documents, 803/803 fields. Vectors 88-90 of the clarification at cb7e8f1 (2026-10-27T23:42Z): 3/3 documents, 27/27
fields (`tests/test_profile142.py`, `test_cb7e8f1_88_to_90`); as first written for 85a310d, 0.6.0 refused 88 for the
vector member `proposed_by` and, with that member read as metadata, disagreed with it on two fields
(`RECEIPT_TIME_UNREADABLE` and `no`, expected `CRITERIA_TIME_MISMATCH` and `yes`: Q6). The 1.4.1 sets are unchanged: bc5a138 58/58 and 537/537 (`--set bc5a138`,
`results/score_set_bc5a138.txt`), 48ab8c9 60/60 and 557/557, 06d3b94 48/48 and 441/441, 1.4 37/37 and 332/332,
1.3 28/28 and 245/245; the 1.2.1 round gives 24/26 with the defaults (old 12 and old 20, as in 0.5.0) and 25/26 with
`--profile 1.2.1` (22, as in 0.1.0). No old set changes outcome under 1.4.2, so no old set needs an option of its own;
the inputs and `expected` objects of 01-57 at 85a310d are those of bc5a138 (`tests/test_profile142.py`). Version 0.5.0
(7c96866) on the 85a310d vectors: 63/87 documents, 609/794 fields (84-87 refused for the vector member
`test_key_seeds`, each counted 0/9, as `tools/score.py` counts a refused document whose `expected` has nine fields);
with that member read as metadata, 65/87 and 627/794 (both measured on a copy of 7c96866 with the 0.6.0
`tools/score.py`, the refusal of a vector member caught outside it).

Our own vectors (`vectors/`, 52): 52/52. One changes its expectation because of 1.4.2: `omega-41` (criteria token
`genTime` with second 60) was refused until 0.5.0 and now gives no usable time (R4; its `reading` member says so).

Each other value of each switch on the 88 documents (`results/score_*.txt` as they stood at that version; those files now hold the default set):

| switch | documents agreeing | disagreeing vectors |
|---|---|---|
| `--reference-time covering-token` | 87/88 | 22 |
| `--accuracy ignore` | 87/88 | 29 |
| `--accuracy interval` | 41/88 | 47 vectors: `undetermined` where the tokens state no `accuracy` |
| `--key-rule all-keys` | 87/88 | 28 |
| `--key-rule refuse` | 82/88 | 26, 27, 28, 69, 75, 79 |
| `--independence-rule stated-independent` | 85/88 | 20, 80, 81 |
| `--key-id-source envelope` | 86/88 | 75, 86 |
| `--key-id-agreement require` and `ignore` | 86/88 each | 64, 86 |
| `--time-agreement exact` | 86/88 | 66, 68 |
| `--tsa-precedence evaluability-first` | 85/88 | 44, 45, 46 |
| `--profile 1.2.1` | 75/88 | 20, 22, 26, 27, 28, 29, 64, 69, 75, 79, 80, 81, 86 |
| `--name-compare normalized`, `--correspondence strict`, `--ed25519 rfc8032`, `--unknown-fields report` | 88/88 each | none |

## Results, profile 1.4.1 at bc5a138 (measured 2026-10-24, version 0.5.0)

Defaults: the 57 vectors of bc5a138 and the live record (`tools/score.py`, then `results/score_default.txt`; from 0.6.0 `--set bc5a138`, `results/score_set_bc5a138.txt`): 58/58
documents, 537/537 fields. Open PR #1 at 48ab8c9 (one commit on master 8e00300, adding vectors 58 and 59; after bc5a138
master rewrote the descriptions of 13 vectors and added an implementations table to the README, inputs and `expected`
unchanged): 60/60 documents,
557/557 fields (`--set 48ab8c9`, `results/score_set_48ab8c9.txt`). The 06d3b94 set of the next section still gives
48/48 and 441/441 (`--set 1.4.1`). The inputs and `expected` objects of 01-47 in bc5a138 and 48ab8c9 are those of
06d3b94 (`tests/test_vectors.py`). Version 0.4.1 on the bc5a138 set: 51/57 vectors, 480/528 fields; the six it does
not agree with are the rules this version follows (50 and 51 refused for the `statusString`; 52 and 57 refused for
the member `numbers_for_canonicalization` of `receipt.tools`; 55 refused for the payment form; 54 `untrusted` instead
of `failed`).

Positive controls: a verifier that always answers "valid, pass, no codes" agrees only with 30, 47, 52, 55 and 57,
whose expected outcome is exactly that; a problem code added to every `expected` is caught on all 58 (and all 60 of
48ab8c9); our outcome with `tsa_signature` removed disagrees exactly on the 20 vectors with evaluated tokens (31-35,
37-42, 44-46, 48-51, 53, 54).

Each other value of each switch on the 58 documents (`results/score_*.txt` as they stood at that version; those files now hold the default set):

| switch | documents agreeing | disagreeing vectors |
|---|---|---|
| `--reference-time covering-token` | 57/58 | 22 |
| `--accuracy ignore` | 57/58 | 29 |
| `--accuracy interval` | 28/58 | 30 vectors: `undetermined` where the tokens state no `accuracy` |
| `--key-rule all-keys` | 57/58 | 28 |
| `--key-rule refuse` | 55/58 | 26, 27, 28 |
| `--independence-rule stated-independent` | 57/58 | 20 |
| `--tsa-precedence evaluability-first` | 55/58 | 44, 45, 46 |
| `--profile 1.2.1` | 52/58 | 20, 22, 26, 27, 28, 29 |
| `--key-id-source envelope`, `--time-agreement exact`, `--key-id-agreement require` and `ignore`, `--name-compare normalized`, `--correspondence strict`, `--ed25519 rfc8032`, `--unknown-fields report` | 58/58 each | none |

`--tokens pkix` is not in the table: it needs `--tsa-roots`, and by design it does not use the time of a token that is
not `verified`, so the fixture tokens of 01-30 do not give the vectors' outcomes.

## Results, profile 1.4.1 at 06d3b94 (measured 2026-10-21)

The 47 vectors of 06d3b94 and the live record (`--set 1.4.1`, `results/score_set_1_4_1_06d3b94.txt`; the default
until 0.4.1): 48/48 documents, 441/441 fields, also with 0.5.0. Vectors 01-36 are byte-identical to eb0f30b and 01-46 to 4daf721 (`tests/test_vectors.py`).
Version 0.4.1 gives the same 48/48 documents and 441/441 fields (measured 2026-10-22). Vector 47 (a passing receipt whose signed body carries `payment`) agrees on its 9 fields. Vectors 48 and 49 of
d79a737 (a signer without `id-kp-timeStamping`; an issuer without the CA flag) agree too, both `failed`, each on the
rule its name states (`tests/test_nemesis_141b.py`); they are not in the scored set, which stays at 06d3b94. Vectors
37-46, `tsa_signature` compared key by key:

| vector | expected | ours |
|---|---|---|
| 37 test PKI: root, intermediate, TSA (control) | `verified` | `verified` |
| 38 as 37, intermediate expired before genTime | `failed` | `failed` |
| 39 signed `contentType` `id-ct-authData` | `failed` | `failed` |
| 40 RSASSA-PSS | `verified`, `unsupported` accepted | `unsupported` |
| 41 ECDSA P-256 | `verified` | `verified` |
| 42 ECDSA P-521 | `unsupported` | `unsupported` |
| 43 31's tokens, `tsa_roots_base64: []` | `not_evaluated` both | `not_evaluated` both |
| 44 P-521 and a messageDigest that does not match | `failed` | `failed` |
| 45 no certificates and a messageDigest that does not match | `failed` | `failed` |
| 46 P-521 and an ESS hash that does not match | `failed` | `failed` |

Positive controls:
- version 0.3.0 run unchanged agrees on 43 of the 46 vectors: 38 `untrusted` (expected `failed`), 42 `verified`
  (expected `unsupported`), and 40 refused for the unknown vector member `tsa_signature_accepted`;
- our outcome with `tsa_signature` removed agrees on 36 and 43 (`not_evaluated`) and disagrees on the 14 others of
  31-46;
- a value accepted by `tsa_signature_accepted` for one token is not accepted for the other, and without the member
  `unsupported` disagrees with 40;
- a verifier that always answers "valid, pass, no codes" agrees only with vectors 30 and 47, whose expected outcome
  is exactly that;
- a problem code added to every `expected` is caught on all 48 documents;
- the receipt grammar without `payment` refuses vector 47, and a `payment` edited after signing is
  `SIGNATURE_INVALID` (`tests/test_payment141.py`).

Each other value of each switch on the 48 documents (`results/score_*.txt` as they stood at that version; those files now hold the default set):

| switch | documents agreeing | disagreeing vectors |
|---|---|---|
| `--reference-time covering-token` | 47/48 | 22 |
| `--accuracy ignore` | 47/48 | 29 |
| `--accuracy interval` | 22/48 | 26 vectors: `undetermined` where the tokens state no `accuracy` |
| `--key-rule all-keys` | 47/48 | 28 |
| `--key-rule refuse` | 45/48 | 26, 27, 28 |
| `--independence-rule stated-independent` | 47/48 | 20 |
| `--tsa-precedence evaluability-first` | 45/48 | 44, 45, 46 |
| `--profile 1.2.1` | 42/48 | 20, 22, 26, 27, 28, 29 |
| the switches not listed | 48/48 each | none |

Cases the published vectors do not reach (`tests/test_tsa_signature14.py`, a throw-away TEST TSA built on vector
31's record, under both precedences): ECDSA P-256 and P-384 and RSA PKCS#1 v1.5 `verified`; RSASSA-PSS, ECDSA P-521
and an Ed25519 TSA key `unsupported`; a chain through an intermediate CA `verified`; an anchor expired before genTime
`verified` (only issuers other than the anchor must be valid then); an intermediate expired at genTime or without
the CA flag, and an issuer without keyCertSign or without basicConstraints, `failed` when the chain reaches the
anchor; the expired intermediate and the issuer without keyCertSign or basicConstraints `untrusted` under another
anchor; intermediate missing from the token `untrusted`; a cross-signed copy of the anchor inside the token, or the
cross-signed copy supplied as the anchor, `verified`, the anchor's name with another key `untrusted`
(`tests/test_nemesis_141b.py`); signer certificate expired at genTime (also when it is itself the anchor), EKU serverAuth, ESS
absent or over another certificate, a message-digest over other bytes `failed`; a token without SignerInfo (the
shape of 01-30) `no_signer`. For every case, every other outcome member is the same as without anchors. Three cases
separate the precedences: RSASSA-PSS or P-521 with a wrong message-digest (`failed` / `unsupported`) and no
certificates with a wrong message-digest (`failed` / `no_signer`).

## Results, profile 1.4 (measured 2026-10-21)

Measured with 0.3.0; `results/` now holds the 1.4.1 runs. Version 0.4.0 still gives 37/37 documents and
332/332 fields on this set (`--set 1.4`, `results/score_set_1_4.txt`).

The 36 vectors of eb0f30b and the live record: 37/37
documents, 332/332 fields. 31-36 compared on `tsa_signature` key by key, an absent key read as `not_evaluated`:

| vector | `tsa_signature` (ours = expected) |
|---|---|
| 31 FreeTSA, FreeTSA root | criteria `verified`, receipt `verified` |
| 32 DigiCert, DigiCert Trusted Root G4 | `verified`, `verified` |
| 33 FreeTSA tokens, DigiCert root | `untrusted`, `untrusted` |
| 34 one bit in the criteria token's signature | `failed`, `verified` |
| 35 criteria token with certReq=false | criteria `no_signer` |
| 36 no anchors | `not_evaluated`, `not_evaluated` |

Same result with `--tsa-precedence evaluability-first`. Positive controls: version 0.2.0 run unchanged agrees on 30/36 vectors (31-35 refused for the unknown member
`inputs.tsa_roots_base64`; 36 disagrees because 0.2.0's comparison did not read an absent `tsa_signature` as
`not_evaluated`). Our outcome with `tsa_signature` removed agrees on 36 and disagrees on 31-35. Each of the 55 other
values of each key of 31-36 written into `expected` is detected (55/55, `tests/test_tsa_signature14.py`). A verifier that always answers "valid,
pass, no codes" agrees with one document of 37: vector 30, whose expected outcome is exactly that.

Each other value of each switch on the 37 documents (0.3.0):

| switch | documents agreeing | disagreeing vectors |
|---|---|---|
| `--reference-time covering-token` | 36/37 | 22 |
| `--accuracy ignore` | 36/37 | 29 |
| `--accuracy interval` | 13/37 | 24 vectors: `undetermined` where the tokens state no `accuracy` |
| `--key-rule all-keys` | 36/37 | 28 |
| `--key-rule refuse` | 34/37 | 26, 27, 28 |
| `--independence-rule stated-independent` | 36/37 | 20 |
| `--profile 1.2.1` | 31/37 | 20, 22, 26, 27, 28, 29 |
| `--tsa-precedence evaluability-first` and the switches not listed | 37/37 each | none |

## Results, profile 1.3 (measured 2026-10-18)

Profile 1.3 set (`--set 1.3`, `results/score_set_1_3.txt`): the 27 vectors of 42b4ed0 and the live record, compared field by field, with code lists
compared as sets (`tools/score.py`, then `results/score_default.txt`; now `results/score_set_1_3.txt`):

| document | fields | outcome |
|---|---|---|
| 01-20, 22-27 | 9/9 each | agree |
| 21-unknown-schema | 2/2 (`refused`, `reason`) | agree |
| selftest-pass (live record) | 9/9 | agree |

Total: 28/28 documents, 245/245 fields.

Vector 20, both readings reported. The file's `expected` (profile author) has `INDEPENDENCE_INCONSISTENT` and the
`PRODUCER_UNDECLARED` warning; this verifier agrees. Its `difference` member states the contributor's expectation,
"problem_codes [] (warning only)"; against it this verifier disagrees on `problem_codes` (ours
`INDEPENDENCE_INCONSISTENT`). The sentence that decides it is 1.3 step 8: "a stated `independence` that differs from
the derived one is also `INDEPENDENCE_INCONSISTENT`" (stated `independent`, derived `undeclared`). With
`--independence-rule stated-independent` the two results swap: the contributor's expectation agrees, the file's
does not.

Each other value of each switch, on the same 28 documents (measured 2026-10-18; `results/` now holds the 1.4 runs,
listed under "Results, profile 1.4"):

| switch | documents agreeing | what changes |
|---|---|---|
| `--reference-time covering-token` | 27/28 | 22: `yes` and no problem, expected `no` and `CRITERIA_COMMITTED_AFTER_CHECK` |
| `--key-rule refuse` | 26/28 | 26 and 27 refused, expected `KEY_REJECTED` |
| `--independence-rule stated-independent` | 27/28 | 20, as above |
| `--accuracy interval` | 12/28 | 16 "yes" become `undetermined`: no vector token states an `accuracy` |
| `--profile 1.2.1` (all six 1.2.1 readings) | 24/28 | 20, 22, 26, 27 |
| `--key-id-source envelope`, `--key-id-agreement require`, `--key-id-agreement ignore`, `--key-rule all-keys`, `--accuracy ignore`, `--time-agreement exact`, `--name-compare normalized`, `--correspondence strict`, `--ed25519 rfc8032`, `--unknown-fields report` | 28/28 each | none: no 1.3 vector separates them (own vectors and tests do) |

Version 0.1.0 of this verifier (the previous commit), run unchanged on the same 28 documents with vector 20's
`difference` member removed (0.1.0 refuses unknown vector members), also gives 24/28 with the same four
disagreements; `--profile 1.2.1` reproduces it.

The 1.2.1 round (23 vectors, 12b, 22-sha1 and the live record, `--set 1.2.1`): with `--profile 1.2.1`, 25/26
documents and 225/227 fields, as measured for 0.1.0 (only 22 disagrees). With the 1.3 defaults, 24/26 and 224/227:
22 now agrees; the old 12 (`signature.key_id` hori-cold-test-2, signed `receipt.key_id` hori-cold-test-1) gives
`SIGNATURE_INVALID` (1.3: "12b replaces 12"); the old 20 gives `INDEPENDENCE_INCONSISTENT` (1.3 amended 20).

Positive controls of the scoring bench: a verifier that always answers "valid, pass, no codes" agrees with 0/28
documents. Corrupting one expected field in every vector is detected 28/28 (`tests/test_vectors.py`).

## Beyond the profile

### RFC 3161 validation of the live record (`--tokens pkix`)

Both tokens of `selftest-pass.json` (criteria token, genTime 2026-10-18T00:52:03Z, and record token,
00:52:09Z) are checked as follows:

- one SignerInfo;
- the content-type and message-digest attributes;
- the ESS signing-certificate attribute binding the signer certificate (the live tokens use ESSCertID v1, SHA-1);
- the signature over the DER signed attributes;
- the EKU, exactly id-kp-timeStamping and critical;
- `TSTInfo.tsa` names the signer;
- every certificate valid at genTime;
- a path to the root fetched from freetsa.org (the root embedded in the token is not trusted).

Result: `valid` for both, and `openssl ts -verify` agrees. Both tokens carry `ordering` TRUE and the same TSA name,
so under RFC 3161 2.4.2 their order is provable even though neither has an `accuracy` field.

Fifteen cases from a throw-away test TSA give the positive controls, and each is compared with
`openssl ts -verify` (OpenSSL 3.0.22). Twelve cases agree with OpenSSL: the two valid tokens (ESS v1 and v2), and
ten invalid ones (signature flipped, message-digest wrong, no ESS attribute, ESS hash of another certificate, two
SignerInfos, EKU not critical, EKU serverAuth, EKU timeStamping plus codeSigning, no EKU, signed by another key).
Three cases differ:
- a token whose TSA certificate had expired at genTime, and one whose TSA certificate was not yet valid at genTime.
  `openssl ts -verify` checks certificates at the current time unless `-attime` is given (its documented default);
  with `-attime` set to genTime it rejects both (measured). This verifier checks every certificate at genTime. That
  is a choice of validation time (RFC 5280 6.1.1), not a sentence of RFC 3161 about the TSA certificate.
- a token whose content-type attribute is id-data while `eContentType` is id-ct-TSTInfo. RFC 5652 11.1 says the two
  MUST match. OpenSSL 3.0.22 accepts it; the missing check is a known open OpenSSL issue (openssl/openssl#9009,
  2019). This verifier rejects it.

OpenSSL 3.0.22 refuses to parse all 31 token occurrences (11 distinct tokens) in the 25 vectors of the 1.2.1 round
(`Field=signer_info ... field missing`; not re-run on the 1.3 vectors 24-27, whose README now calls the vector tokens
"imprint-and-time fixtures, not valid RFC 3161 tokens"). They omit
`signerInfos`, which RFC 5652 5.1 does not make optional. In `--tokens structural` mode they are accepted and
flagged `X_TOKEN_NOT_CMS_CONFORMANT`. In `--tokens pkix` mode they are refused. The same holds for the tokens of 92,
105 and 107 (five of the six; the record token of 92 is not canonical base64 and is not read). A token with an empty
`signerInfos` SET is the other form of "no signer": with anchors both give the same `tsa_signature` (`no_signer`, or
`failed` without a usable `genTime`) and the same outcome members; the note appears only on the omitted field, and
`--tokens pkix` refuses only that one (`tests/test_profile144.py`, `SignerInfosForms`).

### Ed25519 edge cases (`tools/ed25519_edges.py`, `results/ed25519_edges.txt`)

| case | `cryptography` engine alone | RFC 8032 pure | this verifier, strict |
|---|---|---|---|
| identity public key, R = identity, S = 0, any message | accepts | accepts | rejects; as the signer's key, `KEY_REJECTED` with no signature check (vector 26) |
| non-canonical public key (y = 1 + p), same signature | accepts | rejects | rejects; `KEY_REJECTED` (vector 27) |
| S + L | rejects | rejects | rejects |
| public key of order 2, R = identity, S = 0 | 29 of 64 messages | 29 of 64 | 0 |
| key A + T8, signed by A's scalar with k hashed over A + T8 | 35 of 256 messages (this seed; about 1 in 8 expected) | 35 of 256 | 0 |
| same, grinding the nonce for one chosen message | succeeds at try 2 here; about 8 tries expected | | |

The first two rows are known behaviour: an identity public key with R = identity and S = 0 verifies under RFC 8032
itself, and OpenSSL and pyca/cryptography accept a non-canonical public-key encoding (the classes of
ed25519-speccheck cases 0 and 11, published in 2020). They were measured again on 2026-10-18 with
`cryptography` 50.0.1 and 50.0.2 and with the `openssl` 3.0.22 command line. The last two rows show one private scalar producing signatures under two public keys with different
bytes. A `KEY_COLLISION` test that compares key bytes or key ids misses this; a party can also present two unrelated
keys, which no key comparison can detect. This verifier rejects keys that are not canonical or not of prime order
(`KEY_REJECTED`, profile 1.3; refused under `--profile 1.2.1`) and compares keys modulo the small-order subgroup.
The "strict" column is the signature primitive (`ed25519_verify`); the key rule runs before it, and
`tests/test_profile13.py` checks that no signature check runs for a rejected key (8 key encodings).

### Generative attack (`tools/fuzz.py`, `results/fuzz.txt`)

930 generated cases in 15 families, each with an expectation written from the text (profile 1.3; at 1.3 five
expectations and one case's `issued_utc` changed and one case was added, each with the sentence in `tools/fuzz.py`;
at 0.5.0 the 6 wrong-type cases at the unsigned envelope `timestamp.digest_sha256` expect the outcome of the
unaltered record, see "Closed by construction"; at 0.6.0 the `genTime` and stated-time expectations follow R4 and R5,
and the time family gains two cases; at 0.7.0 three cases of the time family also report `CRITERIA_TIME_MISMATCH`,
because their `committed_at` carries a fraction (S5), and their expectation names `criteria_committed_before_check`
only, which is unchanged; at 0.8.0 the 10 wrong-type cases at `parties.*.name` expect the step 8 outcome, reading Q19,
and the family `parties` is added; at 0.9.0 the family `relying party keys` is added; at 0.10.0 its case of a repeated
identifier expects the outcome of 113, and the family `relying party keys 1.4.7` is added; at 0.11.0 the case of a byte order mark
in the criteria file expects `CRITERIA_UNREADABLE`, reading Q35, and the family `1.4.8` is added; at 0.12.0 the family `1.4.11` is
added; its 32 cases of a noncharacter in a criteria file whose hash matches expect a readable document, X4 and Q36). This verifier
meets all 930, and so does 0.11.0: on those 32 the two differ only by the note `X_CRITERIA_NOT_I_JSON`. The deliberately lax verifier
`tools/lax_verify.py` is the positive control: it fails 689 (45 of them because it stops
with an exception, `lax_crashed` in `results/fuzz.json`; every family has a failure that is a verdict), and wrongly reports 529 as accepted
as stated (679 and 519 at 0.11.0; 655 and 495 at 0.10.0; 598 and 438 at 0.9.0; 573 and 413 at 0.8.0; 556 and 411 at 0.7.0; 554 and 410 at 0.5.0; 560 and 416 before the 6 envelope expectations changed).

| family | cases | lax verifier fails |
|---|---|---|
| `parties`: what may be absent, and what stays refused (T3, Q20) | 24 | 24 |
| unknown member at every object level | 21 | 21 |
| duplicate member at every object level | 21 | 21 |
| wrong type at every leaf | 418 | 399 |
| lone surrogate in every receipt string | 40 | 39 |
| numbers (1e21, 5e-324, 1.0, 2^53+1, -1, 1E2, -0, 0) | 24 | 18 |
| DER / TSTInfo (lengths, trailing bytes, all same-length hash OID swaps, params, nonce/extension smuggling, GeneralizedTime grammar, ordering FALSE, status) | 41 | 36 |
| Ed25519 | 5 | 3 |
| key_id confusion across envelope, receipt and parties | 7 | 4 |
| time ties and grammar | 12 | 7 |
| criteria file bytes (BOM, CRLF, NFC/NFD, trailing newline) | 10 | 1 |
| `relying_party_keys`: held, not held, types, members, entries (U2-U5, U9, V1) | 29 | 24 |
| 1.4.7: the 8 points of small order, 7 of mixed order, encodings that are not canonical and other lengths as the producer's key, with and without the list; a repeated `key_id` in every order (V1, V3, V4) | 83 | 58 |
| 1.4.8: R of small and of mixed order, encodings that are not canonical, a control of prime order; 26 criteria documents, with the hash of the original and with their own (W1, W3-W7) | 71 | 24 |
| 1.4.11: 8 noncharacters as bytes, escaped, in a name and 40 levels down, 7 neighbours; every kind of value at levels 64 and 65; 2^53 in three forms, the overflow and underflow edges; each with the hash of the original and with its own (X1-X4) | 124 | 10 |

### Composition with a counterparty acceptance (`tools/compose.py`, `results/compose.txt`)

`~/progetti/x402-acceptance-check-omega/acceptance_check.py` (commit 075ae1b) was run unchanged, on its own
grammar:

- a work-acceptance `receipt` passed as `accepted_record` is refused (input_error: 17 unknown members). Its
  `accepted_record` is a flat object of strings.
- a string projection (`issuer`, `issuer_kid`, `terms_sha256` = `criteria.sha256`, `outcome_sha256` =
  `files.remediated.sha256`, `outcome_at`, `record_id` = `war-sha256:` + SHA-256 of the canonical receipt) is
  `verified`.
- `outcome_at` must have exactly three fractional digits; `issued_utc` copied as is (seconds) is refused.
- the same acceptance stays `verified` when the relying party holds a different work-acceptance record. It also
  stays `verified` when the accepted record's recomputed verdict is `fail`. Only the glue check in `compose.py`
  catches these: `record_id` must equal the SHA-256 of the canonical receipt of the record held (the first case),
  and the relying party must read that record's recomputed verdict (the second case: the record verifies and is
  bound, and its verdict is `fail`).
- an acceptance signed with the checker's own key gives `acceptance_signer_is_issuer`, so the two parties stay
  separate.

Missing for an unchanged composition: a member carrying the work-acceptance digest as a checked binding, not as a
free-form `record_id`; one time format; and a rule saying that the relying party verifies the referenced record.

## Tests

```
python3 tools/fetch_sources.py                   # third-party inputs, from dated copies pinned by SHA-256 (needs network once)
python3 -B -m unittest discover -s tests          # 496 tests
sh tools/run_results.sh                           # regenerates results/ (scores, fuzz, Ed25519, live record, composition)
```

Measured on 2027-01-01 (0.12.4), with the sources checked by `tools/fetch_sources.py` (450/450), on macOS (Arm): 496/496 pass with
Python 3.9 to 3.14 and `cryptography` 51.0.1, with openssl on the PATH and without it, and on 3.11.18 with `cryptography` 40.0.0. With
39.0.2 (3.11.18) 76 of the 496 fail by design (68 failures and 8 errors, as at 0.12.3: the 7 new tests pass). Without `cryptography`, on
3.9 to 3.14, the 20 tests of the CI pass. A key made for the run, in 6 forms, in every option and place of the command line: 0.12.3
repeats it in 197 runs of 744, 0.12.4 in none. The mutant benches of the CI: 68/68, 40/40, 32/32, 54/54, 87/87, 40/40, 81/81, 44/44 and 60/60
killed. `sh tools/run_results.sh`: every file is the one of 0.12.3, but for the version in `results/selftest_pkix.json`. Linux and
Windows: by the CI.

Measured on 2026-12-28 (0.12.3), with the sources checked by `tools/fetch_sources.py` (450/450): 489/489 pass on macOS (Arm) with
Python 3.9.25, 3.10.22, 3.11.18, 3.12.16, 3.13.18 and 3.14.11, each with `cryptography` 51.0.1, on 3.9.25 and 3.14.11 with no openssl
on the PATH too, on 3.11.18 with `cryptography` 40.0.0, and on Linux with Python 3.11.2 and `cryptography` 50.0.1. With 39.0.2 (macOS,
3.11.18) 76 of the 489 fail by design (68 failures and 8 errors: the 72 of 0.12.2 and the 4 new tests that authenticate a token).
Without `cryptography`, on 3.9.25 and 3.14.11, the 19 tests of the CI pass, and the command line gives exit 74 on the live record,
1 on vector 02 and 2 on vector 21. The 5 tests of `tests/test_pairs_of_defects_20261228.py` all fail on the `war_verify.py` of 0.12.2,
where a clean record gives exit 0 and so do the same record with a forged criteria or record token, with either from another CA,
and with a record token that covers another record or has no usable genTime. Every vector file against 0.12.2: 3,912 runs of
`--vector` (489 files, the defaults and the 7 profiles) give the same exit code, the same comparison and the same bytes on standard
error; the reports differ, but for the version string, in 248 runs, by `X_RECORD_TOKEN_MISMATCH` in `extension_codes` and
`local_blocks` alone. The same 3,912 runs without `--vector`: no exit code differs; with `cryptography` made unimportable, 1,836 go
from 74 to 1, each with a defect in its report. `sh tools/run_results.sh`: every score, the fuzz bench (930/930) and the readings are
the files of 0.12.2, but for the member `lax_crashed` of `results/fuzz.json` and the version in `results/selftest_pkix.json`; `results/compose.txt` is the
same. `tools/mutate0123.py`: 60 targeted mutants of the changed lines (the two local blocks, the order of the exit codes, the code that
is not proven, the files of the command line), 60/60 killed after a control run. The older mutant benches of the CI: 68/68, 40/40,
32/32, 54/54, 87/87, 40/40, 81/81 and 44/44 (four patterns of `tools/mutate145.py` moved by this change: same mutants, new text).

Measured on 2026-11-27 (0.12.2), with the sources fetched by `tools/fetch_sources.py`
(450/450): 484/484 pass on Python 3.9.25 and 3.13.15 with `cryptography` 50.0.2, and on Python 3.11.2 with `cryptography`
40.0.0; with 39.0.2, 72 of the 484 fail by design (64 failures and 8 errors, as at 0.12.1: the 13 new tests pass). The 13
tests of `tests/test_secrets_20261127.py`, on the files of the 0.12.1 release (`war-verify-0.12.1.tar.gz`, SHA256SUMS
checked, the same 276 files as the tag): 9 of the 13 fail, on Python 3.9.25 and on 3.13.15 (61 failures and 3 errors of
subtests); the four that pass there are the positive controls of the search and checks of what did not change (no
environment variable read, the raw files). Every vector file: 3,912 runs
of `--vector` (489 files under `fonti/`, `vectors/` and `compose/`, with the defaults and with each of the 7 profiles)
give the same exit code, the same bytes on standard error and, but for the version string (`"verifier": "war_verify 0.12.2"`
where 0.12.1 writes `0.12.1`), the same bytes on standard output as 0.12.1: measured again on the release commit, the
version string is the only difference, in 3,904 of the 3,912 outputs (the other 8, `compose/RESULTS.json`, are identical)
(positive control: the same comparison found a note quoted twice in a draft of this change). Hand mutants of the new lines: 18, each killed by the new tests
under `cryptography` 50.0.2 or 39.0.2 (17 under each: the check of a private key before the version check of
`cryptography` matters only where TSA checks cannot run, the one after it only where they can). Six more on the lines added by the review (DER and PGP private keys among the roots, a short `key_id` spelled
like a shown one, the member names of the criteria document): each killed under `cryptography` 50.0.2. gitleaks 8.30.1 on the
tree: no leak; positive control, a GitHub token pattern added to a copy is found.

Measured on 2026-11-24 (0.12.1), with the sources fetched by `tools/fetch_sources.py` from the dated copies into an empty tree
(450/450): 471/471 pass on Python 3.9.25, 3.11.2, 3.12.15, 3.13.15 and 3.14.8, each with `cryptography` 50.0.2; on Python 3.11.2 with `cryptography` 40.0.0, 471/471; with 39.0.2, 72 of the 471 fail
by design (64 failures and 8 errors, as at 0.12.0: the 16 new tests need no TSA check). The 16 tests of `tests/test_release_0121.py` (the defects of
"Version 0.12.1"): on a copy of 0.12.0 (`git archive` of 6df465c) with this file added, 14 of the 16 fail, on Python 3.9.25 and on
3.14.8 (6 failures and 8 errors); the two that pass there guard what did not change (a usage error of `tools/fetch_sources.py`, and the
bound of 64 where Python parses the text). Without `cryptography` (a virtual environment of Python 3.11.2 with no package), the 16 tests
of that file and the three exit-code tests of `tests/test_cli.py` that need no `cryptography` pass (19/19), and the command line gives
exit 74 on vector 02 and exit 2 on vector 21, as the CI checks; the rest of the suite needs `cryptography`. On 0.12.0 a fresh clone
gave 449/450 sources and 4 of 455 tests failed (`test_cli`, `test_local_blocks`, `test_profile145`, `test_profile147`: 3 failures and
1 error, Python 3.11.2). A search of the entry points on 0.12.1 (`tools/search0121.py verify|inputs|argv`, each exits 0 when it finds
nothing): 61,200 runs of `war_verify.verify` (an unknown member added to each
object, and 15 values put in each member, of 23 documents, under both values of `--unknown-fields`) gave no exception other than a
refusal and accepted no unknown member; 4,348 runs of the `--keys` and relying-party inputs and of `run_vector_bytes` (whole vector
files with `expected` changed the same way) found the `compare` defect above, and none after its correction; 250 random command lines
of `war_verify.py` gave only the documented exit codes and no traceback. Run again on the final tree (2026-11-24, Python 3.11.2): the same
counts, nothing found; positive control, `inputs` on 0.12.0 finds the `compare` defect (16 of the 4,348 runs, exit 1).

CI, read from the logs of run 45386789622 (2026-11-24, commit 3d88b56 of this branch, 470 tests then): the 54 jobs of the
matrix passed. 36 ran 470 tests with none skipped: 18 with the openssl command line (3.0.13 on `ubuntu-24.04` with Python
3.9, 3.5.5 on `ubuntu-latest`, 4.1.0 on `macos-latest`, 3.5.9 on `windows-latest`) and 18 with no openssl on the PATH; the
18 without `cryptography` ran their 18 tests and gave exit 74 and 2 on vectors 02 and 21. `cryptography` 40.0.0 470/470, 39.0.2
72 of 470 (64 failures and 8 errors). Every job that fetches the sources (56 of the 57; the job of the live URLs does not) fetched 450/450. Two jobs failed, and are corrected here: the mutant
"Q35 the walk skips arrays" of `tools/mutate148.py` no longer applied, because its pattern ended at the next function and
0.12.1 puts the nesting count there (80/81; the pattern now ends at the new block, and on 2026-11-24 the bench killed 81/81 after a control run, Python 3.11.2), so the step of
`tools/mutate1411.py` did not run (locally, the same day, 44/44 after a control run); and the informative job of the live URLs was red on the real drift of the key
file, which it now reports as a warning (red only when the tool itself fails). The other mutant benches killed 68/68, 40/40,
32/32, 54/54, 87/87 and 40/40.

Measured on 2026-11-10 (0.12.0, the 1.4.12 set as default), on a clean copy of the tree (`git archive` of this commit, with `fonti/` and `roots/` copied in and checked by
`tools/fetch_sources.py`, 450/450): 455/455 pass on Python 3.9.25, 3.11.2 and 3.13.15,
each with `cryptography` 50.0.2; on Python 3.11.2 with `cryptography` 40.0.0, 455/455; with 39.0.2, 72 of the 455 fail by design (64
failures and 8 errors; the three new ones are the tests of `tests/test_profile1412.py` that run whole vector sets). The 7 tests of
`tests/test_profile1412.py` (profile 1.4.12): the 5f7517a set as the default (129/129, 1175/1175, 01-126 and the live record as `--set
8ce7f42`; the default of `score.vector_files`, of `score.score` and of the command line), each value of `--criteria-noncharacters` on 127 and 128 (outcome, note, reason), and the twelve numbers of Q37 and Q38 under
the defaults and under `--criteria-limits readable`. Positive control, each on a copy of the tree with one change: with the default of
`--criteria-noncharacters` set to `unreadable`, 3 of the 7 fail (`test_129_of_129`, `test_each_reading_alone`, `test_127_and_128`);
with the default set of `tools/score.py` back to 8ce7f42, in all three places or in any one of them, 1
(`test_the_default_set_is_5f7517a`); with the default of
`--criteria-limits` set to `readable`, 4 (`test_the_sentence`, `test_129_of_129`, `test_each_reading_alone`,
`test_the_8ce7f42_set_unchanged`). `test_under_criteria_limits_readable` fails on none of the three: it sets the switch itself; it
fails, with `test_each_reading_alone`, on a fourth copy whose `_criteria_unreadable` applies the limits under either value of
`--criteria-limits`. In
`tests/test_profile1411.py`, `test_the_default_set_is_8ce7f42` now checks that 01-126 of the default set are those of 8ce7f42, as
`tests/test_profile148.py` did for 3e53aac at 0.12.0. `war_verify.py` did not change, so its mutants and differentials were not run
again; 13 mutants of the lines changed in `tools/score.py` (5f7517a taken out of each of its six lists of sets, the branches of
8ce7f42 and 5f7517a altered four ways, each of the three defaults) each fail `tests/test_profile1412.py`, after a control run of the
unmutated copy.

Measured on 2026-11-10 UTC (0.12.0), on a clean copy of the tree (`git archive`) with the sources fetched by
`tools/fetch_sources.py` (447/447): 448/448 pass on Python 3.9.25, 3.11.2 and 3.13.15, each with `cryptography` 50.0.2; on Python
3.11.2 with `cryptography` 40.0.0, 448/448; with 39.0.2, 69 of the 448 fail by design (61 failures and 8 errors: below the 40.0 this
README declares for the TSA checks; the three new ones are tests of `tests/test_profile1411.py` that run whole vector sets). The 49 tests of `tests/test_profile1411.py` (profile 1.4.11): the vectors 119-126 and the
whole report on 01-118; each of the 66 noncharacters, escaped in a value and as bytes in a name, their 70 neighbours, 15 other places, and
2,000 generated strings against the list of Unicode 23.7 written in the test file; and the generative groups asked for this release, each
with its expectation written from the text before it was run: every integer of +-(2^53-1), +-2^53, 2^53+1, -(2^53+1) and 10^20 in five
forms at four places, negative zero, overflow and underflow (`GenerativeNumbers`); the byte order mark at the start, inside a string and
between tokens (`GenerativeByteOrderMark`); levels 63, 64, 65 and 200 for seven kinds of value, through arrays or members, under the root
or a criterion, and 100,000 levels under six option sets (`GenerativeDepth`); the product of step 12, list (absent, holding the
producer's bytes, another key) x claim x producer named or undeclared x producer's key (prime order, neutral point, order 8, y = p, no
entry) x `key_id` stated or not, 120 records (`Q31Product`); and the closure of the criteria file: new members and repeated members at
every level, every wrong type of every known member, encodings, text outside the grammar, the 198 documents of the 1.4.8 table and 400
generated ones, each under six option sets, with no exception and a reason for every code (`ClosedCriteriaFile`).
Positive control: on the 0.11.0 code (7d9f528, with the 0.12.0 tests and tools copied in and one name added for the test modules to load,
`PROFILE_1_4_8 = {}`: no behaviour), 15 of the 50 fail (13 failures and two errors, all in `Noncharacters`, `Profiles` and `CommandLine`:
0.11.0 writes no note), and so do 6 tests of other files (`test_profiles_inherit`, `test_version`, two `test_the_values`,
`test_every_older_profile_keeps_them`, `test_usage_text_names_every_flag`): 21 of 448 in all, 19 failures and two errors;
`test_ours_meets_all` passes, since the fuzz expectations of X4 are now a readable document. The groups of
X1-X3 and X5 do not fail on 0.11.0, which already gave those outcomes: they are regression tests, and each was checked against a copy of
0.12.0 that breaks its rule (these copies were made of 0.12.0 before the default of Q36 became `report`; the groups of X1-X3 and X5 did
not change). With the I-JSON rule removed (`strict_json_loads` without its limits, no noncharacter check): 23 failures and
one error, among them `GenerativeNumbers` 2 of 4, `GenerativeByteOrderMark` 1 of 3, `GenerativeDepth` 1 of 2, `Limits` 6 of 7. With
`--rp-point` defaulting to `always`, or to `off`: `Q31Product` 2 of 2 each. With the type check of `id` and `required` removed:
`ClosedCriteriaFile` 1 of 6; with the note on an unread member removed: 4 of 6; with `RecursionError` no longer caught: the test of
100,000 levels. Twelve of the 50 fail on none of these seven copies (each run on the whole of `tests/test_profile1411.py`), and so prove only what they pin: `test_negative_zero` and `test_underflow`
(readable values, Q38), `test_inside_a_string_it_is_a_character` and `test_between_tokens_it_is_not_json`, `test_the_text_without_one`,
`test_the_neighbours_are_characters`, `test_the_list` (the list itself), `test_repeated_members_at_every_level` and
`test_outside_the_grammar` (rules of 1.4.8), `test_criteria_limits_readable_is_outside_1_4_11` (it sets the switch itself),
`test_no_outcome_of_01_to_118_changes` and `test_the_default_set_is_8ce7f42` (the vector set of `tools/score.py`). No test found a
defect of 0.11.0. `tools/mutate1411.py`: 44 targeted mutants of the 0.12.0 lines (X4, the note of Q36, the document that is one string, X7, the command line, the version), 44/44 killed
after a control run of the unmutated copy (Python 3.11.2). The 0.12.0 edits moved patterns of the older batteries (the version, the
message that names the profiles, the line of the defaults, `PROFILE_1_4_7`, and the walk of `_check_strings`, whose lines the new walk
repeats): same mutants, new text. `tools/mutate148.py` 81/81 killed, `tools/mutate147.py` 40/40, `tools/mutate145.py` 87/87, each after a control run, measured before the
default of Q36 became `report` (every pattern of those batteries still applies to this version).
`tools/mutate148_sites.py`, which needs the 0.10.0 file, was not run again. The fuzz bench: 930/930.

Measured on 2026-11-07 UTC (0.11.0), on a clean copy of the tree (`git archive`) with the sources fetched by
`tools/fetch_sources.py` (438/438): 398/398 pass on Python 3.9.25, 3.11.2 and 3.13.15, each with `cryptography` 50.0.2; on Python
3.11.2 with `cryptography` 40.0.0, 398/398; with 39.0.2, 66 of the 398 fail by design (58 failures and 8 errors: below the 40.0
this README declares for the TSA checks; the four new ones are tests of `tests/test_profile148.py` that run whole vector sets). The 46 tests of `tests/test_profile148.py` (profile 1.4.8): 198 criteria documents with a hand-written label, in 13 families,
each with the hash matching and not matching and under every value of the switches; 6,000 generated documents against a JSON reader
written in the test file, which uses neither the module `json` nor a line of `war_verify.py`, and 120 of them through the whole verifier;
22 signatures with R of every class and 120 generated, with arithmetic of the test files: 29 of the 46 fail on the 0.10.0 code (70d2df7,
with the 0.11.0 tests and tools copied in and one name added for the test modules to load, `PROFILE_1_4_7 = {}`: no behaviour), 23
failures and 6 errors, and so do 4 tests of other files (`test_ours_meets_all`, by the new fuzz family, `test_profiles_inherit`,
`test_version` and `test_the_values`): 33 of 398 in all, 27 failures and 6 errors; the others pin behaviour 0.10.0 already had.
`tools/mutate148.py`: 81 targeted mutants of the 0.11.0 lines (W1-W8, Q32-Q35, the command line, the note), 81/81 killed after a
control run of the unmutated copy (Python 3.11.2). `tools/mutate148_sites.py`: the operators of `tools/mutate.py` on all 54 sites of the
lines that differ from 0.10.0, run against `tests/test_profile148.py` and `tests/test_cli.py`: 54/54 killed, after a control run of
the unmutated source through the same unparser. It runs locally, not in CI: it needs the 0.10.0 file; `tools/mutate148.py` runs in CI. The vector suites of `tools/mutate.py` kill only 13 of those 54, because they hold
no case of 1.4.8: that count says nothing of these lines. `tools/mutate147.py`: six patterns moved by the 0.11.0 edits (same mutants, new
text), 40/40 killed; `tools/mutate145.py`: one pattern moved, 87/87; `tools/mutate144.py`: 54/54; `tools/mutate143.py`: 32/32;
`tools/mutate142.py`: 40/40; each after a control run. `tools/mutate14.py`: 68/68; that script has no control run of its own, and
every test file it uses passes in the suite above. The fuzz bench: 806/806.

Measured on 2026-11-06 and 2026-11-07 UTC (0.10.0), on a clean copy of the tree (`git archive`) with the sources fetched by
`tools/fetch_sources.py` (434/434): 352/352 pass on Python 3.9.25, 3.11.2 and 3.13.15, each with `cryptography` 50.0.2; on Python
3.11.2 with `cryptography` 40.0.0, 352/352; with 39.0.2, 62 of the 352 fail by design (54 failures and 8 errors: below the 40.0
this README declares for the TSA checks; the five new ones are tests of `tests/test_profile147.py` that need anchors or run a
whole vector set). The 30 tests of `tests/test_profile147.py` (profile 1.4.7, with generated cases over 1,512 records of 36 keys
(the 8 points of small order, 6 encodings of them that are not canonical, 14 of mixed order, no curve point, four other lengths,
three of prime order as controls) against claim, producer's name and list, and 351 lists that repeat a `key_id`, every position
and order to four entries; the class of each key is a hand-written label checked by arithmetic in the test file, not by the
verifier): 19 of them fail on the 0.9.0 code (20837ca, with the 0.10.0 tests and tools copied in and one name added for the test
modules to load, `PROFILE_1_4_5 = {}`: no behaviour), and so do 5 tests of other files (`test_ours_meets_all`, by the new fuzz
family, `test_profiles_inherit`, `test_version`, `test_q26_repeated` and `test_each_switch_on_the_command_line`): 24 of 352 in
all, 23 failures and one error; the others pin behaviour 0.9.0 already had. `tests/test_profile145.py` now runs under `--profile
1.4.5` and `--set c4b4bd4`, because 113 fixes its Q26 otherwise; its one assertion on the block of `--rp-repeated bytes` now states V1.
`tools/mutate147.py`: 40 targeted mutants of the 0.10.0 lines (V1, V3-V5, Q31 and the command line), 40/40 killed after a control
run of the unmutated copy (Python 3.11.2). One first written, "V5 usage line of the profile", did not die: a hole in the test,
which looked for `--profile 1.4.5` anywhere in the usage text; the test now reads the line. `tools/mutate145.py`: five patterns
moved by the 0.10.0 edits (same mutants, new text, the default of Q26 now the other way round), 87/87 killed; `tools/mutate144.py`:
54/54; `tools/mutate143.py`: 32/32; `tools/mutate142.py`: 40/40; each after a control run. `tools/mutate14.py`: 68/68. The fuzz bench:
735/735.

Measured on 2026-11-06 (0.9.0), on a clean copy of the tree (`git archive`) with the sources fetched by `tools/fetch_sources.py`
(429/429): 322/322 pass on Python 3.9.25, 3.11.2 and 3.13.15, each with `cryptography` 50.0.2; on Python 3.11.2 with
`cryptography` 40.0.0, 322/322; with 39.0.2, 57 of the 322 fail by design (49 failures and 8 errors: below the 40.0 this
README declares for the TSA checks; the five new ones are tests of `tests/test_profile145.py` that need anchors or run the
whole vector set). The 57 tests of `tests/test_profile145.py` (profile 1.4.5, with generated cases over
2,240 records of stated independence, producer's name, stated key and list, new members at each level, every type at
each place, duplicates, order and base64 forms): 50 of them fail on the 0.8.0 code (16 failures and 34 errors, the errors mostly a refusal where the test reads a report; ce8de8c, with the 0.9.0 tests and
tools copied in and one name added for the test module to load, `PROFILE_1_4_4 = {}`: no behaviour), and so do 2
tests of other files (`test_ours_meets_all`, by the new fuzz family, and `test_profiles_inherit`; 52 of 322 in all); the others pin behaviour 0.8.0 already had. Six tests of 0.8.0 named the
default set, `--profile 1.4.4` as a value that does not exist, or the members of `PROFILE_1_4_3`: they now name `--set
1b81ec9`, `--profile 9.9.9` and `rp_input`.
`tools/mutate145.py`: 87 targeted mutants of the 0.9.0 lines (U1-U9, Q24-Q28, `--profile 1.4.4` and the command line),
87/87 killed, in three shares of the list, each after a control run of the unmutated copy (Python 3.11.2). Two mutants first written did not die: "U9 length not read" was equivalent, because `ed_decode` itself answers `not 32 bytes` (3,450 random values of other lengths, none read as a key), so the branch it changed was removed; "P version" was a hole in the tests, closed by `test_version`.
`tools/mutate144.py`: three patterns moved by the 0.9.0 edits (same mutants, new text), 54/54 killed, in three shares,
each after a control run. `tools/mutate143.py`: 32/32, `tools/mutate142.py`: 40/40, each after a control run.
`tools/mutate14.py`: 68/68. The fuzz bench: 652/652.

Measured on 2026-11-05 (0.8.0), on a clean copy of the tree (`git archive`) with the sources fetched by `tools/fetch_sources.py`
(426/426): 265/265 pass on Python 3.9.25, 3.11.2 and 3.13.15, each with `cryptography` 50.0.2; on Python 3.11.2 with
`cryptography` 40.0.0, 265/265; with 39.0.2, 52 of the 265 fail by design (44 failures and 8 errors: below the 40.0 this
README declares for the TSA checks; the five new ones are tests of `tests/test_profile144.py` that need anchors). The 36 tests
of `tests/test_profile144.py` (profile 1.4.4, with generated cases over the values of `name`, the presence of `parties.*`
and the kinds of stated key): 21 of them fail on the 0.7.0 code (349a041, with the 0.8.0 tests and tools copied in and two
names added for the test module to load, `PROFILE_1_4_3 = {}` and its entry in `PROFILES`: no behaviour), and so do 5 updated
tests of other files (26 of 265 in all); the others pin behaviour 0.7.0 already had. Six tests of 0.7.0 pinned a
reading that 1.4.4 fixes otherwise (T2, T4, T5): their rows now state the 1.4.4 outcome, or run under the switch that keeps
the 0.7.0 reading. `tools/mutate144.py`: 54 targeted mutants of the 0.8.0 lines (T1-T5, T7, `--profile 1.4.3` and the command
line), 54/54 killed, in three shares of the list, each after a control run of the unmutated copy (Python 3.11.2).
Two mutants first written, "int zero only" and "float zero only", were not killed: they were equivalent, so the
branch they changed was removed instead (`not name` already gives the sentence of step 8 for every JSON value; over a
table of 23 values, 200,000 random values and 20 number spellings run to the outcome, 0 differences, while a control
that treats every number as absent differs on 6, 48,500 and 5). Three more survived because a test accepted exit 64 from
a switch that did not exist; `test_each_switch_changes_the_outcome_on_the_command_line` closes that. `tools/mutate142.py`:
one pattern moved by the 0.8.0 edits (same mutant, new text), and "R6 key_id required again" needed a new test now that
the default takes another branch: 40/40 killed after a control run. `tools/mutate143.py`: 32/32, after a control run.
`tools/mutate14.py`: 68/68. The fuzz bench: 623/623.

Measured on 2026-11-03 (0.7.0), on a clean copy of the tree (`git archive`) with the sources fetched by `tools/fetch_sources.py`
(423/423): 228/228 pass on Python 3.9.25, 3.11.2 and 3.13.15, each with `cryptography` 50.0.2; on Python 3.11.2 with
`cryptography` 40.0.0, 228/228; with 39.0.2, 47 of the 228 fail by design (39 failures and 8 errors; the four new
ones are the tests of `tests/test_profile143.py` that need anchors: vectors 31-46, 48-54, 58, 59, 83, 92, 105 and
107, and S7). The 23 tests of `tests/test_profile143.py` (profile 1.4.3): 14 of them fail on the 0.6.0 code (c51ff40,
with the 0.7.0 tests and tools copied in and two names added for the test module to load, `PROFILE_1_4_2 = {}` and
`PROFILES`: no behaviour), and so does the reworded test of `tests/test_readings_20261024.py` (15 of 228 in all); the
other 9 pin behaviour 0.6.0 already had (entries a verification uses, repeated identifiers, wrong types, non-ASCII
digits and second 60 in stated times, the refusal kept by `--profile 1.4.2`, S8, and two controls). Five tests of 0.6.0 pinned a reading that 1.4.3 fixes otherwise (Q1, Q4, Q5, Q15 twice): they
now run under `--profile 1.4.2` and a 1.4.3 case sits beside each. `tools/mutate143.py`: 32 targeted mutants of the 0.7.0 lines (S1-S5, S7, `--profile 1.4.2` and `--profile 1.2.1` and their command line), 32/32 killed after a control run of the unmutated copy (2026-11-03, Python 3.11.2). `tools/mutate142.py`:
four patterns moved by the 0.7.0 edits (same mutants, new text): 40/40 killed after a control run (2026-11-03). `tools/mutate14.py`: 68/68 killed (2026-11-03). The fuzz bench:
599/599.

Measured on 2026-10-28 (0.6.0): 205/205 pass on Python 3.9.25, 3.11.2 and 3.13.15, each with `cryptography`
50.0.1; on Python 3.11.2 with `cryptography` 40.0.0, 205/205 pass; with 39.0.2, 43 of the 205 fail by design (35 failures and 8 errors: the check behind `cannot_run`, `Certificate.verify_directly_issued_by`, needs 40.0.0).
The 41 tests of `tests/test_profile142.py` (profile 1.4.2): 32 fail on the 0.5.0 code (7c96866, with the 0.6.0 tests
and tools copied in); the other 9 are controls or cases 0.5.0 already gave the same way (canonical signature,
canonical alias collision, `--key-rule refuse`, 01-57 unchanged, usable `genTime` forms, readable stated times,
envelope `key_id`, `--profile 1.2.1`, reading Q8 at whole milliseconds). `tools/mutate142.py`: 40 targeted mutants, 40/40 killed, of the 0.6.0 lines (R1-R10, the cb7e8f1 rule of vector 88 and its vector member `proposed_by`, the `tsa_signature` of a non-canonical token, measured 2026-10-28 on Python 3.11.2), each caught by at
least one test, after a control run of the unmutated copy through the same driver; one first written,
"R1 b64 length not checked", was removed as equivalent (`b64decode(validate=True)` and the re-encoding comparison
already refuse every other length; over 2,675,076 strings, 0 differences, while a control without the re-encoding
comparison differs on 168). `tools/mutate14.py` (the 68 mutants of 0.3.0-0.5.0) had three patterns moved by 0.6.0
edits (same mutants, new text): 68/68 killed (2026-10-27, Python 3.11.2). The fuzz bench (`tools/fuzz.py`): 599/599, with the genTime and stated-time
expectations rewritten from R4 and R5 (until 0.5.0: refused).

Measured on 2026-10-24 (0.5.0): 164/164 pass on Python 3.9.25 and 3.13.15 with `cryptography` 50.0.2, on 3.11.2 with
50.0.1, and on 3.11.2 with `cryptography` 40.0.0. With 39.0.2, 41 of 164 fail by design and the other 123 pass: each failing test
expects a TSA value or check and gets the check that cannot run instead. On the 1.4.1 set with 39.0.2, the 14
documents with anchors all report `cannot_run` (exit 74 for 31, 38 and 42, measured) and every `tsa_signature`
value is `not_evaluated`; none is an evaluated value. Every test file has its positive control:
- the scoring bench fails an accept-always verifier (0/28 on 1.3; on 1.4 only vector 30, on 1.4.1 at 06d3b94 only
  30 and 47, at bc5a138 only 30, 47, 52, 55 and 57, see above);
- 18 of the 164 tests fail on the 0.4.1 code, the ones that state a 0.5.0 rule; the other new tests pin behaviour
  0.4.1 already had and pass there (measured on a checkout of 0.4.1 with the 0.5.0 tests, tools and vectors copied in);
- 68 targeted mutants of the 0.3.0, 0.4.0, 0.4.1 and 0.5.0 changes (value classes, chain classes with and without the anchor,
  the anchor's exemption from the genTime check, the signer's own check whatever the anchors, the closed list of TSA
  key algorithms read from the certificate, precedence, anchors, `tsa_signature_accepted`, comparison, the "never
  changes another member" rule, the chain API guard, the anchor among the issuer candidates, the `payment` grammar,
  the `PKIStatusInfo` grammar; for 0.5.0 the note on a `statusString` that is not UTF-8, issuer defects without the
  anchor, the member of `receipt.tools` of vectors 52 and 57 and its type, every rule of the payment form and its note,
  the unsigned envelope `timestamp.digest_sha256` and the form of the other envelope members, the default of
  `--unknown-fields`) are each caught by at least one test (68/68, `tools/mutate14.py`, which exits
  non-zero on a survivor or on a mutant whose pattern no longer applies). Of the 62 first written for 0.5.0, one
  ("expired signer classed as issuer defect") became equivalent once issuer defects are `failed` too and was removed:
  the same call with the same message, and over 113 vector documents and 11 test-PKI tokens with expired signers the
  full `tsa_signature` details are identical, while a control without the signer's validity check differs on 6 of the
  11. For 0.3.0, a second run of 24 mutants
  on the same lines by the review of 0.3.0 left 2 equivalent ones (the `anchors is roots` reuse of the pkix result
  and the narrowed `except` behind the chain API guard: 0 differences over 235 runs, a control mutant 7) and
  the tests of `tests/test_nemesis_14.py` for the rest; 4 of its 14 tests fail on the 0.3.0 code as first written
  (three tracebacks on malformed tokens or anchors, one on the type of a replaced `inputs.tsa_roots_base64`);
- each 1.3 rule in `tests/test_profile13.py` has a control case (its 1.2.1 reading, another switch value or an
  input on the other side of the rule), and each of the 14 own vectors with an `expected_1_2_1` disagrees under
  the other reading;
- the JCS table fails a naive `repr` (10/24 rows wrong);
- each Ed25519 vector fails with one flipped byte;
- every TSA case is compared with `openssl ts -verify`;
- the generative attack catches the lax verifier in every family.

`tests/nemesis_r1_check.py` and `tests/_nemesis_forge.py` come from the first independent review of this verifier,
and `tests/test_nemesis_r2.py` (7 tests) from the second; each of its tests kills a mutant that survived the battery
below (unimplemented TSA signature algorithm, certificate validity bounds, TSTInfo.tsa name, empty signerInfos,
ordering tie, producer key in the key file, y = p).
They are kept unchanged except the subprocess flags and, for 0.3.0, check F3 (`--tsa-roots` without `--tokens pkix`
is now valid; the check now asserts exit 74 for unreadable roots) (`-I` replaced by `-B` with `PYTHONPATH` removed, because `-I`
hides a user-site `cryptography`), and are run by `tests/test_nemesis_wrapper.py`. The round-1 checks were written
for 1.2.1: the wrapper runs them with the 1.2.1 readings as defaults (all pass) and with the 1.3 defaults, where
exactly six fail, each for a 1.3 sentence: old vector 12 (12b replaces it), old vector 20 (amended), M41 (the
unsigned `signature.key_id` no longer names the signer), M59, M60 and F11 (a bad key is `KEY_REJECTED`, not refused
or accepted with a note).

## Mutation battery (`tools/mutate.py`, `tools/mutation_report.py`, `results/mutation*.json`)

### Spot-check of the profile 1.3 changes (`results/mutation13.json`)

The same operators, restricted with `--only` to the sites on lines changed for 1.3 (`check_keyfile` and `verify`;
the CLI excluded): 72 mutants. Suites: the 27 vectors of 1.3, the live record, the 52 own vectors,
`tests/test_profile13.py`, `tests/test_local_blocks.py`, and the alternative readings (`OPTION_SETS` in
`tools/mutate.py`) on the 23 vectors of the 1.2.1 round, the live record and the 52 own vectors. First pass:
67 killed, 5 survivors. One (the tie between `issued_utc` and a covering token, which changes only the label of the
reference) is killed by the unit-test suite; for the other four, three assertions were added to
`tests/test_profile13.py` (the `rejected_keys` detail, the exact 1.2.1 refusal reason for a 31-byte key, a weak key
under `--profile 1.2.1 --ed25519 rfc8032`), and all four are killed. Result: 72/72 killed.

### Full battery (version 0.1.0; not re-run since, 0.11.0 included)

Mutation operators, applied to `war_verify.py` 0.1.0 (SHA-256 560a6200…cb65, the file before the second review
changed one comment and the module docstring) at each site:
- every comparison flipped;
- every `and`/`or` swapped;
- every `not` removed;
- every `raise` and every `.add(...)` statement removed;
- every `if` test forced to False.

The module-level `__main__` guard is excluded. This gives 1073 mutants. Each runs in its own process, writes its
own result file, and has a timeout. A mutant is killed when any compared outcome differs from the original's.

| suites so far | surviving mutants |
|---|---|
| the 23 vectors | 736 |
| + the 43 new vectors | 597 |
| + the generative attack (596 cases) | 555 |
| + unit tests, the alternative readings on all vectors, the review's checks | 359 |
| + `tests/test_local_blocks.py` | 324 |

Of the kills, 23 are by exception and 1 by timeout.

42 of the 43 vectors of 0.1.0 each kill at least one mutant that passes all 23 published vectors; that mutant is a lax
verifier that the vector catches while this verifier agrees. The vector-to-mutant map is in `results/mutation.json`.
omega-08 kills none.

What the 324 survivors are:
- `verify_tsa` (44): pkix checks without a negative case;
- `main` (44): the CLI, tested only through subprocesses;
- `verify` (26): mostly extension-code bookkeeping;
- DER and JSON guards (`_der_tlv` 21, `parse_token` 19, `parse_tstinfo` 16, ...): mostly guards whose removal
  lets a later check refuse the same input with another reason.

They are not proven equivalent. In `_jcs_number`, a boundary test added afterwards (0.5, 1e20) kills 2 of the 11
survivors. From reading the code, the other 9 look unreachable from the parser, but that is not proven.

## New vectors (`vectors/`, CC0)

52 vectors. They are signed with the `omega-test-1` and `omega-test-2` TEST keys, whose private seeds are
published in every vector (never trust them), and are built by `tools/make_vectors.py`. Each `expected` object was
written from the text; the sentence used is in the vector's `reading` field. `expected_extensions` lists this
verifier's own `X_` codes and is not part of the profile. Where this verifier's 1.2.1 reading gives other profile
fields, they are in `expected_1_2_1`.

At 1.3, the `inputs` of omega-01 to omega-43 are unchanged (rebuilt byte for byte). Seven expectations changed, each
with the 1.3 sentence in `reading`:
- omega-11 (signed `receipt.key_id` names the other key): `SIGNATURE_INVALID` and `CHECKER_NOT_SIGNER` (step 2);
- omega-21, omega-24, omega-25 (`issued_utc` 12:00:00, not later than the commitment, is earlier than the covering
  token): `no` and `CRITERIA_COMMITTED_AFTER_CHECK` (step 5, earlier-of);
- omega-27 (identity key signs): `KEY_REJECTED`, `signature_valid` false;
- omega-28, omega-29 (a bad key that signs nothing): the profile fields of a valid record and the local block
  `X_UNUSED_KEY_REJECTED` (previously refused).

Nine vectors were added for the 1.3 rulings: omega-44 (envelope `key_id` differs), omega-45 (signer key of mixed
order), omega-46 to omega-49 (accuracy widening, no accuracy, `ordering` ignored, with `issued_utc` later than the
tokens), omega-50 (widening against `issued_utc`, a reading no published vector pins), omega-51 and omega-52 (stated
`self-checked` against a derived `independent` or `undeclared`).

This verifier agrees with 52/52 under the defaults, and with 52/52 under `--profile 1.2.1` against
`expected_1_2_1` (or `expected` where the readings agree). The lax verifier is wrong on 41/52.
