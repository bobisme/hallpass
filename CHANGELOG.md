# Changelog

## Unreleased

### Fixed

- A spend or `status` racing another first spend on a new pass no longer
  fails as `ledger-missing`, and a reader no longer calls a state file
  replaced mid-read a symbolic link (bn-32kx). Neither could overspend; both
  failed closed.
- `hallpass doctor`'s `next` always makes progress: a repair or adoption
  comes with the token doctor computed and `--reason <TEXT>`, and where only
  the operator can know (a copy may still be spent elsewhere, which pass file
  is in use) `next` is null and the step says what to decide. It never
  names `ledger backups` with only the ledger it diagnoses. `problem` is set
  for `needs-action` (a held lock reads `lock-held` in JSON), doctor and
  `pass lint` JSON carry `test_clock`, and doctor names temporary files left
  by writers that died (bn-29vs).
- `ledger show` labels a carry from a checkpoint as such; an empty checkpoint
  fails as `checkpoint-empty` instead of a usage error (bn-1drk).

### Added

- Audits list every adoption (`adoptions` in JSON) and report the gap
  `adoption-unwitnessed` when an adoption accepted ledger lines that the
  state directory's witness did not record: a copy adopted elsewhere is a
  second budget. Audit reports give `audited_at`, `hallpass_version` and the
  ledger `tip` (which `ledger verify` accepts as a checkpoint), and
  `audit charges` gives per-counter `totals` against ceilings (bn-1drk).
- The conformance decoder checks `spend --batch` replies
  (`inspect_batch_reply`, corpus version 5); plain `help spend` mentions
  `--batch` (bn-vh9y).
- CI runs fmt, clippy, the tests (also with TMPDIR on tmpfs) and the
  conformance corpora; `just check` runs the same gates (bn-32kx).

### Docs

- INTEGRATING.md, EVIDENCE.md, WALKTHROUGH.md, PASS-FORMAT.md, DESIGN.md,
  docs/*.toml and both callers use the current `pass`/`ledger`/`audit`/
  `archive` verbs and `--pass`. INTEGRATING's multi-charge script and the
  rustdoc examples run in tests (the crate example now compiles in a crate
  that depends on hallpass alone). README and tldr state the full JSON
  caller rule, and `evidence::ReceiptLookup` documents `found`, `absent`
  and `ambiguous` (bn-vh9y, bn-pnu0, bn-175v).
- A test parses every `hallpass` command in README.md, docs/ (except
  spec.md), this unreleased section, the docs/*.toml comments and the
  callers' messages against the real CLI, and fails with file:line on a
  removed command, an unknown flag or a positional pass; an intentional
  non-command carries a counted `not-a-command` marker (bn-2i3u).
- The ledger event names are pinned by a test. The reconciliation event
  stays `ledger references`, as 0.2.0 writes it; the CLI reshape had renamed
  it from `reconcile-references` by accident.

## 0.2.0 - 2026-11-30

First release on crates.io. Changes since commit d70c09f.

### Compatibility

- **Atomic debit batches add a ledger line shape.** A successful
  `spend_charges_batch*` writes `event: "debit-batch"`. Older Hallpass
  builds stop at that line with `ledger-corrupt`, so they fail closed. One
  physical batch line owns a contiguous logical sequence range; status and
  missing-ledger messages now describe logical entries rather than equating
  the final sequence with a physical JSON-line count.

- **Every spend reply has the same keys.** Scalar and `--charge` replies,
  allowed, `would-allow` and refused, now all have `charges`, `receipt`,
  `reference_evidence` and the scalar fields `counter`, `n`, `total`,
  `spent`, `remaining` and `projected_spent`. The scalar fields repeat the
  only charge of a one-counter unit and are null when a unit charges
  several counters. A `receipt` always has `caller_ref` and `targets`, and
  each target has `name` (null for an unnamed endpoint). A decoder copied
  from the previous `docs/conformance/check.py` stops (fails closed) on
  every `--charge` reply, because the scalar keys are now present. Update
  it from the current `check.py`, which tests the values instead.
- **`diff` values changed type.** `changes[].before` and `after` are a JSON
  string, number or null (absent), not always a string. A ceiling is a
  number. An absent ceiling, `hostname` or `revoked_reason` is null instead
  of the text `None`. Ports read `5060, 10000-10100`. A network change is
  labelled `destination[LABEL].network`. It was `.address`, which now
  remains only when both sides are single hosts.
- **Library:** `review::FieldChange.before` and `after` changed from
  `String` to `serde_json::Value`.
- **`checkpoint` has an empty result.** With no ledger and no witnessed
  spend, `checkpoint` exits 2 with `result = "empty"`, `checkpoint = null`
  and empty text output. It was an `io` error (exit 1).
- **Error text no longer doubles backslashes.** Text-mode error messages
  print the escapes they carry (`\"`, `\\`, `\u{...}`) once. JSON
  `error.message` is unchanged.
- **`witness-unavailable` errors carry `error.recording = "not-recorded"`**
  (it was null). An `adopt` whose adoption was appended before the witness
  update failed still has a null `recording`.
- **`test-pass --strength` tries more mutations.** It also widens each
  network by one bit, adds the other transport, and moves each end of the
  window by one second. A suite with no survivors before can now report
  survivors and exit 2.
- **The default output format comes from `HALLPASS_FORMAT`.** The
  unprefixed `FORMAT` variable is ignored, with a warning when
  `HALLPASS_FORMAT` is unset. An invalid `HALLPASS_FORMAT` is a usage error
  that names the variable. A caller that set `FORMAT=json` must set
  `HALLPASS_FORMAT=json`.
- **Argument parse errors have the full error shape.** In JSON mode they
  now carry `command` (when the subcommand was recognized), `file`,
  `problems`, and `error.ledger`, `error.recording` (`"not-recorded"`) and
  `error.seq`, and nothing is printed to standard error.
- **Read-only commands no longer advise `hallpass adopt`.** A missing or
  changed ledger, or a damaged witness, reported by `diff`, `ledger`,
  `receipt`, `reconcile`, `checkpoint`, the audits and the other read-only
  commands now says the command changed nothing and points to `hallpass
  status`. `spend`, `adopt` and `status` keep the advice.
- **`diff --budget-impact` reads the live ledger.** It uses the ledger
  beside NEW, or beside OLD only when NEW has none, and reports
  `budget_impact.ledger` and `budget_impact.ledger_source`.
- **Guarded spends after an adoption.** `--require-new-ref` checks new
  references again after an adoption that kept every line (for example a
  ledger moved to a new machine and adopted there). An adoption that lost
  witnessed lines or carried totals still makes new references
  `reference-inconclusive`. Both inconclusive refusals now name the next
  step.
- **Audit archives.** `audit-charges` and `audit-receipts` report a
  missing, non-directory or world-readable archive directory as an error
  (exit 1) instead of an `archive-missing` gap (exit 2).
- **Library:** `Error::Insecure` has a new `advice` field, and
  `AddressError` has a new `NonStandardIpv4` variant.
- **`ledger-elsewhere`: a second pass file for a live ledger.** A pass
  file with no ledger beside it, whose id has an intact ledger where the
  witness last saw it (an amended approval saved as a second file, or a
  pass moved without its ledger), is refused as `ledger-elsewhere` instead
  of `ledger-missing`. The message names the live ledger and its pass file
  and says to replace that file's content with the revision. `adopt` and
  `adopt --preview` refuse, because adopting would fork the history. A
  last-seen ledger that cannot be read or verified, or disagrees with the
  witness, is still `ledger-missing`. The exit code (1) is unchanged.
- **`ledger --json` times keep their fractional seconds.** Entry, debit and
  adoption `time` values are now exactly as recorded (for example
  `2026-11-23T16:36:15.36549262Z`), as `receipt` and `audit-receipts`
  already gave them, so debits within one second keep their order. Ledgers
  written with whole seconds are unchanged.
- **`unknown-counter` comes before `required-counter-missing`.** A debit
  that names a counter the pass does not have is refused as
  `unknown-counter`, even when it also misses a required counter.
- **`window.seconds_until_open` rounds up.** `seconds_remaining` and
  `seconds_since_end` still round down. No value promises more time than
  the decision allows.
- **`diff` JSON `warnings` is no longer always empty.** It repeats the
  message of each name-restriction overlap that NEW introduces.
- **The reference caller's `handoff` judges only its own journal.** Debits
  by other callers on a shared ledger are counted and never set the exit
  code. A caller that relied on `handoff` flagging every unrecorded debit
  must pass `--ref-prefix` with the references it owns.
- **Text output:** multi-counter debits in the `ledger` table print one
  row per charge. `verify-checkpoint` adds the relation when it differs
  from the result.
- **Library:** `CheckpointStatus` has new variants `Shorter` and `Foreign`
  (a ledger of another pass is now `Foreign`, not `Mismatch`).
  `Error::LedgerCorrupt` has a new field `last`. New items: `LockWait`,
  `SpendRequest::on_lock_wait`, `rfc3339`, `span_left`, `span_until` and
  `whole_seconds_up`.

- **`diff --containment` judges the whole pass.** `result` and
  `containment.result` are now an overall verdict. A revision that keeps the
  endpoints but loosens anything else returns the new value `widened`, with
  exit 2, instead of `contained` with exit 0. Loosening means a later window
  end, an earlier window start, a higher ceiling, a new ceiling on a counter
  that is not required, a dropped required counter, `require_target_v1`
  turned off, an un-revoke, or a changed owner or operator.
  `containment.endpoint_result` keeps the old endpoint-only verdict. A CI
  gate keyed on the exit code used to accept such revisions.
- **Audits need a verified signature.** `audit-receipts` and
  `audit-charges` return `incomplete` (exit 2) when any revision the ledger
  used has no signature record in the archive. This includes archives
  written only with `archive` or by older versions: run
  `verify-approval --archive` for each signed revision. The `legacy-spend`
  gap code is gone; plain spend lines count under `targets-unrecorded`.
- **Pass files.** A pass whose last line does not end with a newline is
  `invalid-pass`; add the newline. Text fields (`name`, `owner`,
  `reference`, `operator`, `revoked_reason`) refuse Unicode line or
  paragraph separators and bidirectional controls, as `--note` does. The
  first read of a pass within 250 ms of a write to it waits up to 250 ms
  (2.25 s on file systems that keep whole seconds).
- **New pass key and ledger line.** An older hallpass refuses a pass with
  `overlap_acknowledged` (unknown key), and reports `ledger-corrupt` on a
  ledger with a `reconcile-references` line. Both fail closed.
- **JSON values:** `reconcile` `differences[].expected` and `recorded` are
  numbers for `charge.<counter>` and `targets.count` (they were strings).
  `error.recording` is `not-recorded`, not null, for every `usage` error and
  for every error of a command that never appends to a ledger.
- **Usage:** `--json` together with a non-JSON `--format` is a usage error
  (exit 1); it used to output JSON silently.
- **Messages:** `ledger-elsewhere` is several short lines in text, with each
  path once; JSON `error.message` holds the same lines joined. Scripts that
  matched the old wording break.

- **Audits without `--allowed-signers` are never `complete`.** Anyone who can
  write the archive can write a signature record, so `audit-receipts` and
  `audit-charges` no longer trust one they did not check: a recorded signature
  reads as `signature-recorded` with a `signature-not-reverified` gap, and the
  audit exits 2. Run the audits with `--allowed-signers FILE`. The unreleased
  provenance value `signature-verified` now means only that this audit
  verified the signature again; `archive` and `verify-approval` report
  `signature-recorded`, and the library's `Provenance::SignatureVerified` is
  renamed `SignatureRecorded`.
- **`verify-approval`** with an ssh-keygen that prints its usage text now
  exits 1 with an error, not 2 with `untrusted-key`.
- **Shared pass directories:** `spend`, `adopt` and `reconcile-references`
  refuse with the new error `shared-directory` (nothing recorded) when the
  directory that holds the pass is writable by any user and lacks the sticky
  bit. There another user could put the operator's own older, wider revision
  back over the pass, and the owner and mode checks would accept it. Fix with
  `chmod o-w DIR`, or `chmod +t DIR` if the directory must stay shared.
- **Unicode format characters:** a pass whose `name`, `owner`, `reference`,
  `operator`, `revoked_reason` or `hostname` holds a Unicode format character
  (zero-width characters, BOM, soft hyphen, interlinear annotation, tag
  characters and the rest of category Cf) no longer loads, and the problem
  names the character. New caller references also refuse leading and trailing
  spaces. New notes, adoption and reconciliation reasons and reference lists
  refuse format characters too, also through the library. Ledgers written
  earlier still read, and `receipt` and `reconcile` still find their
  references.
- **`diff --containment`:** when NEW is revoked or its window does not cover
  the instant, the endpoint result is `contained` (reason
  `new-admits-nothing`), so a pure revocation exits 0. Other loosenings still
  make the overall verdict `widened`. The reason `both-windows-must-be-open`
  is replaced by `new-admits-nothing` and `old-closed-new-open`.

- **Invisible characters and look-alike spaces:** a pass whose text fields
  hold a default-ignorable character (for example U+034F, the Hangul fillers
  U+115F, U+1160, U+3164 and U+FFA0, variation selectors, and the reserved
  U+2065, U+FFF0–FFF8 and U+E0000–E0FFF) or a space other than U+0020 (U+00A0,
  U+1680, U+2000–200A, U+202F, U+205F, U+3000) no longer loads; `check` names
  the field and the character. New caller references, notes, adoption and
  reconciliation reasons and reference lists refuse the same characters.
  Ledgers written earlier still read, and their references can still be looked
  up.
- **`approval-id`** refuses an owner or reference that a pass could not hold:
  empty, over 200 characters, surrounding spaces, or any character a pass
  refuses. It is a usage error (exit 1) with `problems` as in `check`, and no
  id is printed. Library: `review::approval_id` returns `Result<String,
  Vec<Problem>>`.
- **Signature verification works on the bytes read:**
  `audit-receipts`/`audit-charges --allowed-signers` and `verify-approval`
  read the signature and the trusted signers file once and give `ssh-keygen`
  private copies in a new 0700 directory under `TMPDIR`, so they need a
  writable `TMPDIR`. A file that changes during verification is no longer an
  error; the result describes the bytes read, and `verify-approval --archive`
  records exactly those. `verify-approval` refuses a signature over 64 KiB.
  Library: `evidence::SignatureToCheck::signature` is the signature's bytes,
  not a path, and `Reverify::check` runs after the ledger lock is released,
  once per digest in order of first use.
- **Message quoting:** messages put caller-, pass- and archive-supplied values
  in as quoted values: the principal in `verify-approval` text, witness and
  state-directory paths, the revoked reason in the revoked-pass refusal, pass
  labels in problem messages and scenario step ids. Scripts that matched the
  old wording break; JSON keys are unchanged.

- **Audits need `--principal` to be `complete`.** With `--allowed-signers` but
  no `--principal`, an audit still verifies every signature but records a
  `signer-not-pinned` gap naming each record's principal, and exits 2: the
  signers file decides whose keys count, `--principal` decides who must have
  approved. `--principal` is repeatable. JSON `signatures.principal` is now
  `signatures.principals` (a list); library `Reverify.principals` and
  `Reverify.as_of`.
- **Audits verify signatures as of each revision's first use** in the ledger
  (`-Overify-time`), not now: a key that expired after first use still
  verifies, and one not yet valid then is rejected. A key outside its validity
  window is reported as `key-not-valid-at-time`, not `untrusted-key`. Audits
  need an ssh-keygen that accepts `-O verify-time`.
- **Hidden characters anywhere in a pass file:** comments, keys and whitespace
  refuse the characters text fields refuse, and every control character other
  than tab and a line end (LF or CRLF); a leading byte order mark too. The
  problem gives line, column and character. Delete it and get the pass
  re-approved.
- **Labels and ports:** labels that differ only in letter case are refused,
  and so is a port listed twice in one destination (`[443, 443]`, `[80,
  "1-1024"]`).
- **File inputs:** every file input (case suite, checkpoint, manifest,
  reference list, signature, allowed-signers file) is opened like a pass: a
  symbolic link is refused with `symlink`, and a FIFO, device or directory
  with `not-regular-file`. compare-backups refuses the whole command for such
  a candidate.
- **Containment counterexamples** are chosen one per widened class, so the
  list can change, and `more_counterexamples` now means some widened class has
  no counterexample listed or a limit was reached.
- **Wording and fields:** `lint`'s first line is `N advisory finding(s) and M
  warning(s) for ID`; the backwards-clock, `lock-timeout`, charge,
  adopt-preview and ledger-damage messages are reworded. Library:
  `Error::LedgerCorrupt.complete`, `LockWait.shared`,
  `review::LintReport.port_findings`.

- **Test-clock ledger lines are marked, and never mix with live lines.** A
  line written under `HALLPASS_UNSAFE_TEST_CLOCK` carries `"test_clock":true`
  in the hash chain; a hallpass from before this change refuses such a ledger
  as `ledger-corrupt`. Writing a test-clock line to a ledger with real-clock
  lines, or the reverse, is refused with the new code `ledger-clock-mix`
  (previews included). Audits report each marked line as `test-clock-entry`
  and a line dated more than 5 minutes after the audit's clock as
  `entry-in-future`, so neither is ever `complete`. `ledger` and `receipt`
  JSON gain `test_clock` fields, and `ledger` gains `test_clock_from`.
  Library: `test_clock` on `LedgerEntry`, `LedgerDebit`, `Adoption` and
  `ReferenceReconciliation`; `test_clock_from` on `LedgerView`.
- `verify-approval --archive` exits 2 with `provenance`
  `signature-not-stored` when the archive already held a record of a
  different principal, so this signature was not stored. A second signature
  by the same principal is still exit 0, `signature-recorded`.
- The reference caller's `handoff` exits 2 when the pass on disk differs from
  the last pinned digest.
- Clap value errors (for example `--n 1.5`) print in the usual
  `hallpass CMD: error:` format with "Nothing was permitted."; the exit status
  stays 1. `verify-checkpoint` text says "later entries", not "later lines".
  The batch ceiling refusal no longer repeats "Nothing was recorded".
  Library: `LockWait.give_up_in`.

- **Witness totals are checked.** A witness whose totals differ from the
  verified ledger at the witnessed sequence is damaged: `witness-unavailable`
  for spend, adopt and audits, and `not-checked` with a warning for status,
  permits and ledger. Proven damage is remembered in `<id>.witness-damage`, and
  `adopt` refuses to carry totals from that witness unless
  `--carry-noted-totals` is given. The witness format is unchanged.
- A failed ledger write that hallpass rolls back gives the new code
  `ledger-append-failed` with `recording: not-recorded` (it used to be
  `ledger-append-uncertain`); resubmitting the same unit is safe. The
  `ledger-corrupt` advice for a cut-short last line names `hallpass repair`
  instead of asking for a hand edit.
- CLI amounts and other numeric flags (`--n`, `--charge`, `--duration`,
  `--lock-timeout-ms`, `--tail`, `--since`, `--adoption`) refuse a leading
  zero. `diff --containment` calls a changed `approval.reference` `widened`.
- In a release build, an ignored `HALLPASS_UNSAFE_TEST_CLOCK` is a JSON
  `warnings` entry on every command. The reference and minimal callers under
  `--rehearsal` refuse a hallpass that ignores the test clock, and a live
  caller refuses one that reports a test clock.
- The reference caller matches journal records by pass ID, not by the path as
  typed; `reconcile-references` records carry `pass_id`.
- The `ledger-elsewhere` advice says to replace the live pass file by `mv`.
  Library: `AdoptPreview.from_note` (a new public field).

- A new caller reference must be printable ASCII. References holding any
  other character (accented letters, Cyrillic lookalikes, Unicode hyphens) are
  refused by `spend`, batches, library requests and `reconcile-references`; a
  ledger that already holds such references still reads, finds them with
  `receipt` and reconciles them.
- A repeated `--format` or `--json` is a usage error; the last one no longer
  wins silently.

- **`diff --containment` proves the endpoints for every instant.** The
  destination rules are compared whatever `--at` is, and the window and
  revocation are judged as their own loosenings. A revision whose rules widen
  is `expanded` (exit 2) even when `--at` is outside NEW's window; it used to
  be `contained`. `containment.reason` `new-admits-nothing` now means only that
  NEW is revoked, `old-closed-new-open` is no longer given, and the text line
  reads `Endpoint scope at every instant:`. New field `containment.replayed_at`.
- When hallpass cannot write its reply it exits 1 (or keeps its own status 2)
  instead of panicking with exit 101, and says on stderr whether anything was
  recorded. The reference decoder maps exit 1 with an empty stdout to
  `reconcile`. A closed pipe on a read-only command is silent.
- Archive damage (an archived entry that no longer matches its digest, or a
  damaged signature record) reports `archive-corrupt` instead of `usage`.

- A copy of a pass whose witness lags an intact ledger (after a spend killed
  between its append and its witness update, or spends from a second state
  directory) is `ledger-elsewhere`, with the live ledger's totals; it used to
  be `ledger-missing`. `adopt` and `adopt --preview` refuse it, and also refuse
  a `ledger-changed` copy while the ledger the witness last saw is intact.
  They refuse while that ledger is a link, not private or unreadable, until it
  is fixed. `ElsewhereLedger.seq` and `.totals` are the live ledger's; new
  fields `witness_seq`, `expected_exists`, `AdoptPreview.last_seen_unchecked`.
- A pass with `-0` or a quoted single port (`ports = "443"`) no longer loads.
  Write `0` or `443`; quoted strings are for ranges such as `"8000-8100"`.

- `hallpass doctor` no longer reports `healthy` when the next spend would
  fail: a ledger with entries and no witness is `needs-action` (`no-witness`,
  next `adopt --preview`); an unwritable state directory, witness lock, ledger
  or pass directory is `blocked` with the spend's error code and the `chmod`
  (or `XDG_STATE_HOME` when another user owns the directory); every ceiling
  reached is `blocked` (`ceiling-reached`). Scripts that read exit 0 as "ok"
  see exit 2 there.
- A pass whose ledger was copied and then spent from elsewhere is refused as
  `ledger-elsewhere` (with the live ledger and the diff / mv / new-id steps) on
  spend, status and permits, instead of `ledger-changed` with adopt advice.
- `hallpass repair` needs one of `--drop-torn-tail` or
  `--restore-final-newline`.

- `verify-approval`, `audit-receipts` and `audit-charges` refuse an
  `--allowed-signers` file that group or others can write
  (`insecure-permissions`) or another user owns (`untrusted-owner`), the pass
  file's rule. New signature reason `key-not-permitted-for-namespace`.
- `diff --containment` proves each NEW rule against the union of OLD's rules.
  Reason `single-rule-coverage-unproved` is now `union-coverage-unproved`, and
  `pair-limit` is now `work-limit`; `compared_pairs` counts the union check's
  pairs.
- `hallpass doctor` without `--lock-timeout-ms` waits 3 s for a lock, then
  reports `blocked` (`lock-timeout`, exit 2) instead of waiting forever.
- `caller.py reconcile-references` records nothing when the journals show
  fewer debits than the adoption carried, unless `--accept-shortfall` is given.
- A pass time with second 60 is refused in every spelling; status keeps a
  pass time's fraction of a second. `hallpass <command> --version` is gone
  (`hallpass --version` remains).

- Every text-mode error's first line is `hallpass CMD: error: CODE: HEADLINE`
  (the code is new on every error, including `usage`), then a `Next:` line
  when there is one, then the old message indented. Doctor's verdict line is
  the short headline, followed by `Next:` and a `Details:` section. JSON error
  objects gain `headline` and `next`.
- New `DIGEST.approval` records are version 2 and carry the signing `key`;
  older hallpass reads them as damaged. Audits whose trusted signers file
  gives the owner's key only through a pattern line (`*`, `?`, `!`) are
  `incomplete` (`signer-matched-by-pattern`) unless
  `--allow-pattern-principals`. Library: `Recheck` gains `Signed` and is no
  longer `Copy`; `Reverify` gains `allow_pattern_principals`.
- A witness for a ledger holding only rehearsal entries carries
  `"test_clock":true`. A real-clock `adopt` from such a witness refuses unless
  given `--drop-rehearsal REHEARSAL_LEDGER` or `--carry-rehearsal`.
- The minimal caller's refusal line is `refused: CODE: MESSAGE`.
- `reconcile --json` rows have a `reason` key.

- `diff --containment` is `widened` (exit 2) for a counter substitution (an
  OLD ceiling dropped while NEW adds one under a new name) and for a new
  ceiling only NEW requires, unless NEW also requires a counter OLD had. Both
  were `contained`. `review::Loosening` gains `code` and `replaced_by`.
- `compare-backups` JSON `advice` can hold a `last-resort` entry with an
  `argv`; its text leads with `Partial error: ...` when a candidate could not
  be read.
- A witness whose sequence alone was edited is `witness-unavailable` (move it
  aside), not a ledger that "was edited".
- Doctor's step for an unreconciled adoption is the `reconcile-references`
  command with the adoption filled in, not `help reconcile-references`.

- `checkpoint` exports `totals` (not covered by the hash); an older
  hallpass refuses such a checkpoint as an unknown field. An adoption made
  with `adopt --checkpoint` records a `checkpoint` field, which an older
  hallpass reads as `ledger-corrupt` (fails closed). Library: `Checkpoint`
  gains `totals`, `AdoptPreview` gains `checkpoint`.
- Clap usage errors use hallpass's shape: `hallpass CMD: error: usage: ...`,
  a one-line JSON `headline`, and the command's trailing line.
- `compare-backups` does not count a damaged ledger beside the pass as an
  unreadable candidate; its exit comes from the other candidates.
- The `repair` usage line names `--drop-blank-tail`.

- `checkpoint` exports `latest` and `anchors` (line hashes); an older
  hallpass refuses such a file. `adopt --checkpoint` counts every ledger line
  the checkpoint does not prove its own as new, so it may over-count; with an
  old checkpoint (no anchors) it carries the full totals. A shorter ledger
  that counts more is now `checkpoint-behind` with a carry. Library:
  `Checkpoint` gains `latest` and `anchors`, `AdoptPreview` gains
  `checkpoint_gap`.
- hallpass writes `<id>.recorded`, a copy of each witness. A missing witness
  with a valid copy is `witness-unavailable` (adopt), not an arrival; tooling
  that deletes `<id>.witness` to start fresh must delete the copy too.
- `doctor` is BLOCKED when a counter in `required_counters_v1` is at its
  ceiling.
- `compare-backups --ancestry` text changes when a shorter copy is given.
- `repair` JSON and `TornTail` gain `nul_only`.

- Text output puts long messages one step per line and shows paths under
  the current directory relative to it; scripts that grep whole text lines
  should use `--json`, which is unchanged. A preview's `Token:` is on its
  own line.
- `adopt --reason` without `--token` is refused when the adoption carries
  totals or loses lines; it names the preview command. A plain adoption
  needs no token.
- `doctor` reports `lock-held` (needs-action) while another process holds the
  writer or ledger lock.
- `diff --budget-impact` with no ledger beside either file reads the live
  ledger the witness names (`ledger_source: "live"`).
- `--allowed-signers` may name a symlink; the resolved file and its
  directories must pass the owner and mode checks.
- `adopt --checkpoint` places a ledger that reached the checkpoint's
  sequence with another line there (`CheckpointCover::Parted`).
- `archive-corrupt` has a next step; compare-backups advice can carry a
  `restore-backup` entry.

- Text errors, spend refusals and doctor are short by default: a headline,
  `Next:`, at most three bullets and a `More:` pointer. The global
  `--verbose` prints the full text; JSON is unchanged. Help lists each agent
  workflow as numbered steps.
- For `ledger-changed`, compare-backups' `last-resort` advice is an in-place
  `hallpass adopt PASS --preview`, not a move aside; every `mv` argv doctor
  or compare-backups gives starts `mv -n`.
- `verify-checkpoint`, `doctor --checkpoint` and `adopt --checkpoint` refuse
  a checkpoint file that group or others can write, or another user owns; a
  symlink to a checkpoint is followed and checked.

- `verify-approval --archive` writes version 3 signature records with
  `archived_at`; versions 1 and 2 still read. `SignedApproval` gains the
  public field `archived_at`. The audits read every revision record of the
  pass in the archive and warn about unreadable records.
- The audits can report `revision-reused` and `revoked-revision-archived`
  gaps (incomplete, exit 2).
- `verify-checkpoint` can reply `totals-mismatch`, `anchors-mismatch` or
  `latest-mismatch` (exit 2); `doctor --checkpoint` can block with
  `checkpoint-contradicted`; `adopt --checkpoint` refuses such a checkpoint.
- Short messages always keep stop conditions ("do not adopt or spend
  here") and drop a dependent sentence with the one it depends on.
- The reference caller's `pin` refuses older bytes after a later pin.

- `archive` and `verify-approval --archive` write `DIGEST.entry` (first
  entry time) beside the bytes. The audits order revisions by when their
  bytes first entered the archive and can report
  `superseded-revision-archived`.
- `permits` and `capacity` refuse `ledger-clock-mix` (exit 1) as `spend`
  does; `status` warns on such a ledger.
- doctor's `next` changed for `ledger-foreign`, a symlinked ledger
  (`rm LINK`, then `mv -n`) and a CRLF-converted ledger (`sed -i`);
  CRLF ledgers are named as such. verify-checkpoint mismatch text is
  reworded (JSON unchanged).

- An address a destination lists on its own is a host at a listed IPv4
  network's network or broadcast address only for that destination's
  protocol, ports and names; other services of the enclosing network are
  refused there (`network-or-broadcast`). Containment edge classes are an
  edge address with a NEW destination and port range. `lint` no longer
  reports a name overlap between such a host and its network.
- `DIGEST.entry` gains `seq` and a nanosecond `archived_at`; archives gain
  `archive.seq`. Audits can report `revision-order-ambiguous`.
- The reference caller's `pin --require-signature` refuses a
  pattern-principal match unless `--allow-pattern-principals`.
- doctor reports `disk-full` / `low-space` (needs-action);
  `witness-not-updated` has a next step; a symlinked witness gets
  `rm LINK` then `mv -n`.

- doctor probes the state directory (or its nearest existing parent) and,
  with no ledger yet, the pass directory with a uniquely named temporary
  file, created and removed at once; its findings and the spend/adopt next
  steps name the real cause (read-only file system, no free inodes, quota,
  full disk, permissions).
- `archive` refuses (`archive-corrupt`) when `archive.seq` is at its
  maximum instead of wrapping; an entry numbered u64::MAX is
  order-ambiguous.
- test-pass and rehearse TOML syntax errors read "the file is not valid
  TOML at line L, column C: ...".
- The reference caller's `handoff` flags every unacknowledged signing-key
  change; re-pinning does not clear it.

- Spends (guarded or not, `--dry-run`, batch and debit), `permits` and
  `capacity` on a ledger that has entries but no witness here fail with
  `ledger-unwitnessed` (exit 1, nothing recorded) until `hallpass adopt`
  records its arrival; doctor reports it as blocked. Before, a plain spend
  started a witness with a warning. A CI runner that checks out a
  committed ledger on a fresh state directory must keep XDG_STATE_HOME or
  adopt.
- The state directory remembers a revocation (`<id>.revoked`,
  `<id>.revisions`); putting a revision read before it back is refused as
  `revoked-earlier`.
- `repair --drop-torn-tail` refuses a counted cut-short line with code
  `torn-line-counted` (was `usage`). Numeric option errors name the unit
  and range; non-ASCII names show the character and code point.
- `adopt --preview` text prints at most three warning sentences and keeps
  the stop conditions (`--verbose` for all).

- Every command that reads a pass and knows its state directory, doctor
  included, records revisions and revocations; `revoked-earlier` compares
  declared fields, so a restored old revision with only comments or
  spacing changed is refused. Re-approval needs a declared change.
- Lines under a revision that is not in the archive are no longer
  `superseded-revision-archived` or `revision-order-ambiguous`.
- A counted torn last line is recovered with `repair --drop-torn-tail
  --counted` then adopt in place, which keeps the earlier receipts; doctor,
  spend and compare-backups name that path.
- `compare-backups` reports a fork as `diverged` (was `shorter`).
- `--references` takes `REFERENCES.json` (placeholder was LIST).
  `repair --drop-blank-tail` runs on an unwitnessed ledger;
  `reconcile-references` on one refuses as `ledger-unwitnessed`.

- The CLI is regrouped. `init`, `check`, `status`, `permits`, `spend` and
  `doctor` stay at the top level; everything else is a verb of `pass`
  (digest, id, lint, capacity, diff, test, rehearse, coverage, verify,
  archive), `ledger` (show, receipt, repair, adopt, backups, checkpoint,
  verify, references), `audit` (receipts, charges, manifest) or `archive`
  (get, list). Old command names are removed, with no aliases.
- Every command that works on a pass takes `--pass PASS`, never a
  positional; `pass diff --pass NEW --against OLD`; `--archive DIR`
  everywhere. JSON `command` and text headlines name the full command.
- Help pages are short (example, at most five steps, `Next:`, `More:`);
  details need `--verbose`. Messages may end with
  ``More: `hallpass help TOPIC`.``
- `status` on a revoked-earlier pass exits 2 and leads with the refusal.
  On a multi-charge spend the JSON single counter fields mirror
  `charges[0]` instead of being null.
- `receipt` text has one row per debit; "1 match".

- `hallpass --help` ends with the quick reference instead of its steps,
  topic list and exit-code block (`--help --verbose` keeps them).

- Library: one entry point, `Hallpass::open(path)` with `.state_dir`,
  `.clock`/`.at`, `.lock_timeout`, `.on_lock_wait`, then `.load`, `.permits`,
  `.capacity`, `.spend`, `.spend_batch`, `.status`, `.ledger`. The CLI uses
  the same handle. Removed: `spend`, `spend_in`, `spend_with_clock_in`,
  `spend_charges*`, `spend_charges_batch*`, `preview_spend*`, `permits_in`,
  `permits_with_clock_in`, `capacity_in`, `capacity_with_clock_in`,
  `SpendChargesRequest` and the batch request types. The crate root goes from
  189 public items to 64; CLI message text, formatting helpers and recovery
  functions are crate-private; archive functions moved to
  `hallpass::evidence`.
- The spend JSON reply drops `counter`, `n`, `spent`, `total`, `remaining`,
  `projected_spent`, `target`, `name` and `label`: read `charges[]` and
  `targets[]`. The conformance corpus is version 4; `cases-v2.json` is gone.
- `spend --charge C=N` with one charge and no reference or receipt writes
  a plain spend line.
- `hallpass -h` is a short summary; `--help` keeps the quick reference.
  Subcommand `-h` shows usage and options only. Global options sit under
  their own heading on every page.

- The `permits` JSON reply drops the top-level `target`, `name` and
  `label`: read `targets[]`, as for `spend`.

- `--pass` is optional. Without it, the one `*.pass.toml` in the current
  directory is used (no parent search, no environment variable); the
  command says so on stderr and JSON has `pass_found`. None or several is a
  usage error that lists them. `hallpass init` with no file writes
  `engagement.pass.toml`.
- The `debit-batch` ledger line is version 2 (per-unit `charges`); version
  1 batch lines are no longer read. `SpendBatchOutcome` drops `counter`,
  `total`, `spent`, `remaining` and gains `charges` and `refused_target`.
- `PermitOutcome.decision` and `CapacityOutcome.decision` are replaced by
  `refusal` (and `refused_target`); every outcome has `is_allowed()`, spend
  outcomes `is_recorded()`.
- `pass rehearse` steps use `to` (one target or an array), as `pass test`
  cases do; `targets` is gone.

- Every index in the Rust API and JSON is 0-based (`refused_unit`,
  `refused_target`, `TargetRefusal.index`, rehearse `refusal.target`), so
  `units[i]` works; text still counts from 1.
- JSON `pass_found` is renamed `pass_discovered`.
- `--record-target`, `SpendRequest::record_target` and the conformance
  `record_targets` field are removed: a spend with `--to` always records its
  checked targets, and a single-charge `spend --to` writes a debit line.
- `Hallpass::on_lock_wait` takes any `Fn(&LockWait) + Send + Sync + 'static`.
- Errors that never read the pass (missing, unreadable, invalid) say
  `recording: "not-recorded"` instead of null.
- The shared-directory advice is `chmod go-w` in check and doctor alike.
- `audit receipts` text summarises corroborated entries; `--verbose` lists
  each one. `pass rehearse` text reads `Simulation: ...`.

- One state file per pass: `<pass id>.state` holds the witness and every
  note and is replaced atomically, beside `<pass id>.lock`. The older
  `.witness`, `.recorded`, `.revisions`, `.pass-file`, `.revoked`, `.forks`
  and `.witness-damage` files are not read; `doctor` names them for removal
  (`old-state-files`), and their ledgers need `ledger adopt` once. A lost
  state file makes the ledger an arrival (`ledger-unwitnessed`).
- A damaged witness beside a verifying ledger is recovered with `ledger
  adopt`, which rewrites only the witness and keeps the revocation, revision
  and fork notes. Only a state file that does not read is moved aside, and
  the message says the revocation history goes with it.
- A spend refused before any debit leaves the disk as it was: no ledger,
  witness or notes (except the revocation note of a revoked pass), and an
  existing ledger and its notes byte-identical.
- `Target` fields are private (`ip()`, `port()`, `protocol()`);
  `StateDir::witness_path` is `state_path`.

- A path in a human message is shown in POSIX single quotes when it needs
  them (the form `Next:` already used), everywhere: prose, `Details:`,
  `--verbose` steps, tables. Paths that `display_quoted` double-quoted are
  now plain or single-quoted, in JSON message strings too.
- Human text shows a derived pass id (`hp1-` + 52 hex) as `hp1-` + 16;
  `--verbose`, JSON, the ledger, `pass id` and state file names keep it in
  full.
- `ledger receipt` matches carry `receipt: {caller_ref, targets}` instead
  of top-level `caller_ref` and `targets`; `ledger show` receipts always
  have every key. `audit manifest` text lists matching rows only with
  `--verbose`.
- The largest ceiling and charge is 2^53 (was 10^12); sums are checked.

### Added

- `audit manifest` text gives row counts by result.
- `Hallpass::receipt`, `Target::new`, `Target::tcp`, `Target::udp`,
  `SpendRequest::charges`.
- `hallpass spend --batch FILE|-`: one JSON unit per line (`charges`,
  `caller_ref`, optional `to` and `note`), recorded all or none, one reply
  with each unit's seq, charges, targets and receipt. Up to 1024 units;
  repeated keys and bad lines are refused with the line number. About 50x
  faster than one process per spend.
- `ledger adopt --preview` and `ledger repair --preview` print the
  copy-pasteable `Next:` command with its `--token`.
- `--to` accepts the protocol in any case (`/UDP`); pass files stay strict.
- `Hallpass::spend_batch` units may charge several counters and check
  several targets, with required counters per unit and running totals.
- `audit manifest` always reports ledger entries the manifest does not
  cover; `--complete` exits 2 (`manifest-incomplete`) when there are any.
- `pass lint --strict` exits 2 on any finding of severity warning; findings
  carry a severity.
- `StateDir::from_xdg_state_home`.
- `SpendRequest::new(Charge::new(..)).charge(..).to(NamedTarget::new(..).named(..))`,
  `PermitRequest`, `Status`, and a crate example run by `cargo test --doc`.
- `pass test` accepts `ADDR:PORT/PROTO@NAME` and native TOML datetimes.
- `hallpass tldr`: a one-shot quick reference, checked by a test that runs
  every command in it.
- `hallpass help TOPIC` (17 concept topics) and `hallpass help topics`; a
  noun alone lists its verbs; `--verbose` works on `--help`.
- `hallpass archive list`.
- `pass verify` help shows the `ssh-keygen -Y sign -n hallpass-approval-v1`
  command; `pass test` lists decision codes and suggests the nearest.
- `repair --drop-torn-tail --counted`; `last_resort_for`,
  `LastResort::DropCountedTail`; compare-backups `diverged_at`,
  `diverged_from`, `unwitnessed_adoption`, `ancestry.witnessed_groups`;
  `ElsewhereLedger.stale_seq`, `aside_path`.
- Codes `ledger-unwitnessed`, `revoked-earlier`, `torn-line-counted`;
  `hallpass::COPY_IN_USE`, `EarlierRevocation`,
  `LedgerView::check_witnessed`.
- doctor `no-free-inodes`; library `WriteCause`, `probe_directory`,
  `no_free_inodes`, `write_step`.
- Reference caller `pin --accept-new-key FINGERPRINT`, `key_changed` and
  `key_ack` journal records.
- `host-on-network-edge` lint finding; `revision-order-ambiguous` gap;
  doctor `disk-full` and `low-space`; caller pin journals `signing_key`
  and `handoff` flags a change.
- Audit gap `superseded-revision-archived` (`superseded_by`,
  `superseded_at`); a warning for an ignored (unsigned or unverified)
  revocation; `hallpass::CRLF_LINE`.
- `hallpass::MOVED_ON_PURPOSE`; verify-checkpoint JSON `contradiction`.
- Audit digest fields `later_revision`, `later_first_seq`, `revoked_by`,
  `revoked_at`.
- Global `--verbose`.
- `checkpoint --output FILE` (mode 0600, refuses an existing file).
- `hallpass::LastResort`, `Error::last_resort()`, `open_trusted_checkpoint`.
- docs/PASS-FORMAT.md: "Renewing or extending an approval".
- `doctor` `lock-held` and the `ledger-not-read` finding.
- compare-backups `restore-backup` advice with an `argv` for an exact copy
  when the ledger beside the pass is missing or damaged.
- `repair --drop-torn-tail` removes a last line of only NUL bytes after a
  crash, under the same witness rules.
- `compare-backups --ancestry` groups shorter and exact copies, showing the
  newest copy on each branch.
- `doctor FILE --checkpoint CP` and `adopt FILE --checkpoint CP`: after a
  whole-machine restore, carry what a retained checkpoint's totals record
  beyond the ledger; counts only rise, a fork is refused.
- `repair --drop-blank-tail` (preview and token) removes blank lines after
  the witnessed last line.
- `containment.loosenings[].code` (`counter-substitution`), `replaced_by`,
  and `budget_impact.counter_substitution` with a text warning.
- `adopt --drop-rehearsal REHEARSAL_LEDGER`: after an accidental rehearsal on
  the live pass, move the rehearsal ledger aside and adopt carrying nothing;
  hallpass first proves the moved file is the witnessed ledger and holds only
  test-clock entries. `--carry-rehearsal` keeps the units. Doctor names both
  steps.
- `verify-approval` reports `key` and `principal_match`, warns on
  pattern-only matches, and takes `--signer-key` and
  `--allow-pattern-principals`; audits report `signer_key` per revision from
  their own verification and refuse a record whose key differs
  (`recorded-key-mismatch`).
- `HALLPASS_SSH_KEYGEN`: the absolute path of the ssh-keygen that verifies
  signatures. Library `open_trusted_signers`, `check_stream_write`,
  `lock_holder_pid`.
- `caller.py reconcile-references` splits a list above 10,000 references into
  parts and records them in order.
- `hallpass repair --restore-final-newline` (with `--preview` and `--token`;
  library `preview_restore_final_newline`, `restore_final_newline`,
  `FinalNewline`) adds the missing line end to a whole last ledger line that
  chains and is the line the witness recorded, keeping every receipt. Doctor
  names it when it applies.
- `StateDir::last_seen_ledger`.
- The minimal caller takes an optional COUNTER argument (default `requests`).
- `hallpass doctor FILE [--archive DIR]`: a read-only diagnosis of a pass,
  its ledger, witness and state. It gives `healthy` / `needs-action` /
  `blocked`, the `problem` code a spend would fail with, exactly one `next`
  command with real paths, and `findings`. It never names `adopt` while the
  ledger may be intact. Library: `StateDir::read_only()`,
  `LedgerView::check_clock_kind()`.
- A pass whose modification time is in the future gives a warning in `spend`,
  `permits` and `status`.
- Library: `spend_charges_batch`, `spend_charges_batch_in`,
  `spend_charges_batch_with_clock_in`, `SpendChargesBatchRequest`,
  `SpendChargesBatchOutcome`, `SpendChargesBatchUnitOutcome` and
  `MAX_DEBIT_BATCH_UNITS`. They decide 1 to 1024 distinct guarded
  caller-reference debits of one unit each under one lock and commit them as
  one all-or-none ledger line, with one optional retained target and a unique
  logical sequence and receipt per unit.

- A warning when a debit checks no destination: an allowed or previewed
  `spend` without `--to`, on a pass without `require_target_v1`.
- A warning in `check` and `status` for each name-restriction overlap that
  `lint` reports, also listed in the new `name_restriction_overlaps` field.
  The pass stays valid and `check` still exits 0.
- `checkpoint` JSON has a `witness` object with `relation` (`matches`,
  `lags` or `absent`), `witnessed_seq` and `exported_seq`. Only `lags` and
  `absent` add a warning. Before, every export had a warning.
- `reconcile` rows have a `differences` list of `{sequence, field,
  expected, recorded}`.
- `test-pass --strength` reports ceiling changes and mutations that would
  not validate as `skipped`, with a `reason`, and counts them in
  `mutations_skipped`.
- docs/WALKTHROUGH.md, a runnable first-shift walkthrough for new
  operators, checked by `tests/walkthrough.rs`.
- docs/reference-caller/, a complete caller that journals each unit,
  gates its callback with `inspect_reply`, and reconciles interrupted
  units by reference without repeating them. `tests/reference_caller.rs`
  runs it.
- Library: `export_checkpoint_observed`, `CheckpointExport`,
  `WitnessRelation`, `review::name_overlap_warnings` and
  `review::NameOverlapWarning`.
- `diff` prints what an introduced or removed destination grants (address
  or network, protocol, ports, names or any name) with `[review required]`,
  and warns when a new destination makes another destination's `names` list
  have no effect. JSON adds `introduced_grants`, `removed_grants` and
  `name_restriction_overlaps`.
- `status` and `ledger` flag a counter spent past a lowered ceiling (`OVER
  by N`); JSON adds `over_ceiling` and `over_by`.
- A spend that waits more than about 2 s for the writer lock says so on
  stderr, naming the holder process where the system allows. stdout stays
  one JSON object.
- `verify-checkpoint` JSON has `relation`, with the words `compare-backups`
  uses; an older copy reads `shorter`.
- `verify-approval` says why a signature failed: JSON adds `reason`
  (`wrong-namespace`, `bytes-do-not-match`, `malformed-signature`,
  `untrusted-key`, `wrong-principal` or `unknown`) and `next_step`. The
  result and exit code are unchanged.
- A `ledger-corrupt` error has `error.last_line`.
- `adopt --preview` and `adopt` warn when the adoption makes later
  `--require-new-ref` spends `reference-inconclusive`. Library:
  `Error::LedgerElsewhere`, `ElsewhereLedger` and
  `makes_references_inconclusive()` on `AdoptPreview` and `Adoption`.
- A relative `XDG_STATE_HOME`, which is ignored, gives a warning that names
  the directory used instead.
- The reference caller's `handoff` takes `--ref-prefix`, `--since` and
  `--all`.
- docs/INTEGRATING.md "Cost per call and batching": when one spend per unit
  is fine, when to batch, and when to split an engagement across passes.

- `diff --containment` reports `containment.loosenings` and prints
  `Loosened:` and `Overall verdict:` lines.
- Signature provenance in the archive. `verify-approval --archive` keeps
  `DIGEST.sig` and a `DIGEST.approval` record (principal, namespace, trust
  file and signature digests) beside the bytes, after reading the signature
  and trust file before and after verification. `archive` never adds or
  upgrades a record. Both audits gain `revisions` (each digest used, its
  sequences and provenance) and an `approval-unverified` gap. Gaps gain
  `digests`, endpoint details gain `provenance`, and `archive` and
  `verify-approval` replies gain `provenance` and `approval`.
  docs/EVIDENCE.md says what an audit proves and gives the
  `ssh-keygen -Y verify` command for an independent check.
- `hallpass reconcile-references FILE --adoption SEQ --references LIST
  --reason TEXT` records the caller references that may be in lines a lossy
  adoption lost. Guarded spends then refuse those references as
  `duplicate-reference` (with `reference_evidence.reconciled_at`) and accept
  new ones. Before this step they stay `reference-inconclusive`, and a later
  lossy adoption needs its own reconciliation. `ledger` JSON gains
  `reference_reconciliations`, `unreconciled_adoption` and
  `adoptions[].may_have_lost_references`; `receipt` and `reconcile` rows gain
  `reconciled_at`. The reference caller has a matching `reconcile-references`
  subcommand, and `handoff` reports `reconciled` verdicts.
- `overlap_acknowledged = ["LABEL"]` on a destination with `names`
  acknowledges its overlap with one nameless destination. `status` then shows
  a one-line note instead of the warning, and `check`, `lint` and `diff`
  still show it in full. It never changes a decision. An acknowledgement
  that matches no overlap gives the warning
  `overlap-acknowledgement-unmatched`.
- `hallpass retrieve DIR DIGEST --output FILE` writes the file with mode
  0600, whatever the umask, and refuses an existing file or link.
- docs/minimal-caller/minimal_caller.py, a short integrator (preflight,
  spend before the work, strict reply check) that a test runs.

- `audit-receipts` and `audit-charges --allowed-signers FILE` (and optional
  `--principal`) verify each recorded signature again with `ssh-keygen -Y
  verify` over the archived bytes, once per digest. A rejection is a
  `signature-rejected` gap whose `reason` says why (`bytes-do-not-match`,
  `untrusted-key`, `wrong-principal`, `malformed-signature`,
  `wrong-namespace`). Both audits gain a top-level `signatures` object and
  `revisions.details[].reason`. docs/EVIDENCE.md shows how to move a rejected
  record aside and record a new one. Library: `audit_receipts_with`,
  `audit_charges_with` and the `Reverify` hook.
- Window warnings in `check`, `status` and `lint`: a window longer than 90
  days (`window-too-long`), one that has ended (`window-ended`) and one that
  opens more than 30 days ahead (`window-starts-far-ahead`), in
  `window_warnings` and `warnings`; exit codes are unchanged. `check` now
  reads the clock and adds `now` and `test_clock`; `diff` adds
  `new_window_warnings`.
- Warnings for a pass directory without the sticky bit: every command warns
  when it is group-writable, and the read-only commands (`check`, `status`,
  `ledger`, `permits`, `spend --dry-run`, `adopt --preview`) warn when it is
  world-writable.
- `hallpass::display_quoted`, which quotes a value for text output and escapes
  it once.
- docs/WALKTHROUGH.md step 9 hands a pass to another account: copy the
  journal, outbox, pass and archive, move the ledger, then `adopt` on the new
  account. A copy would be a second budget; the old account is refused because
  its witness remembers the ledger. INTEGRATING.md and the reference caller
  README link to it.

- `--lock-timeout-ms` on every command that takes the ledger lock, and a
  notice naming the holding process when a read waits more than 2 s. Library:
  `with_lock_wait`, `open_input`.
- Audits: `--signatures-as-of first-use|now`, per-revision `first_time`,
  `verify_time` and `verified_for`, `signatures.as_of`, and a
  `revision-unparsable` gap (with `problems` and `problem_count`) for an
  archived revision that breaks a pass rule added after it was archived.
  `verify-approval --at TIME`.
- `diff --examples` and `--containment` first try each address where a new
  nameless destination overlaps a names-restricted one, unnamed and with an
  unlisted name, marked `bypasses_names_of`. When the digests differ and no
  declared field does, `diff` says so, names the kind of change (`comments`,
  `layout`, `value-spelling`) and lists comments added and removed. Library:
  `review::text_changes`.
- `lint` gives a `wide-port-grant` finding for more than 1,024 ports or every
  port. `approval-id`, `check` and `lint` warn when the owner or reference
  holds a combining mark or a run of spaces, because the id depends on the
  exact characters.
- The reference caller's `pin --require-signature PRINCIPAL --allowed-signers
  FILE` verifies the signature itself and pins only a digest `verify-approval`
  and `archive` agree on. The minimal caller reads `HALLPASS_REVIEWED_DIGEST`.
  INTEGRATING.md shows the signed workflow end to end.
- `--json` is listed in `hallpass help` and every `<command> --help`.

- Library: `with_test_clock`, which marks the ledger lines written inside it
  as test-clock lines.

- `hallpass repair FILE --drop-torn-tail` (`--preview`, then `--token`), and in
  Rust `preview_drop_torn_tail`, `drop_torn_tail` and `TornTail`. It removes a
  cut-short last ledger line only when the witness proves the line was never
  counted, and keeps the removed bytes in `LEDGER.torn-N`.
- `adopt --carry-noted-totals`, which carries per counter the higher of the
  witness total and the verified total noted when the witness was found
  damaged; `preview_adopt_with`, `adopt_guarded_with`, and `from_note` in adopt
  results.
- A warning when a pass file is changed in place since the last `spend`,
  `permits` or `status` (`StateDir::observe_pass_file`, note `<id>.pass-file`).
- Spend and `capacity` warn when the ledger has spend on a counter the pass no
  longer has. `check` and `lint` warn when a destination repeats another.
- `adopt --preview` warns that carried totals come from the witness alone;
  `compare-backups` warns about a witness whose totals differ from a
  candidate.

### Changed

- `check` text names the counters required on every debit, or says none are
  required. Its JSON includes `required_counters` as a sorted array.
- An atomic batch ceiling refusal distinguishes the durable balance from its
  prospective units: it reports the actual pre-batch spend, full-batch
  projection, first refused unit and that zero batch units committed.
- Reconcile manifest errors name the row, `caller_ref`, field and escaped
  value, and the canonical form where one exists.
- The `lock-timeout` message says what to do next and that a crashed
  holder releases the lock on its own.
- A `ledger-corrupt` chain break names both lines. The advice to remove a
  cut-short final line appears only for the last line; damage before the
  end of the file gets advice to restore a backup found with
  `compare-backups`.
- Time left reads "less than 1 s" for a part second in an open window, and
  time until the window opens rounds up.
- The no-witness warning no longer says that the next spend records a
  witness: only an allowed spend does.
- Address and file error messages end with a next step.
- docs/spec.md describes parser failures as they behave, PASS-FORMAT.md
  says `hostname` must be a DNS name, `required_counters_v1` is explained
  as applying to every debit, and playpen is introduced where it is first
  mentioned.
- `ledger` takes `--tail N` and `--since SEQ` to show only recent
  entries, with a `shown` marker in text and JSON. The whole chain is still
  verified, and totals cover the whole ledger.
- `diff --containment` reports up to 8 counterexamples
  (`containment.counterexamples`, `more_counterexamples`);
  `containment.example` is kept. `diff --examples` lists newly allowed
  changes first, tags each row with `change`, and counts refusal-code-only
  changes (`refusal_code_changes`); `--refusal-changes` lists them.
- The reference caller takes each target's canonical spelling from
  `hallpass permits` before it journals an intent. An upper-case or
  uncompressed IPv6 target, or a name with a trailing dot, no longer ends in
  an unknown outcome and a failed handoff.
- The `window-too-short` refusal says the work would end at or after the
  window closes, matching the exclusive `valid_until`.
- A numeric IPv4 spelling with a `0x` part is named as non-standard IPv4,
  not as a host name. A ledger mode error gives ledger advice. Error
  messages end with a full stop.
- `audit-receipts`, `audit-charges`, `reconcile`, `compare-backups`, the
  `test-pass --strength` report and the receipt line of `spend` print
  readable text instead of JSON fragments. `receipt` prints times as
  `YYYY-MM-DDTHH:MM:SSZ`.
- A text-mode error ends with "Nothing was permitted." only for `spend`,
  `permits`, `check`, `rehearse`, `capacity` and `status`.
- A host name in `--to` gets advice for a query: resolve it, ask about the
  literal address, and give the name with `--name`. A host name in a pass
  gets advice for the file. The `Display` text of `AddressError::Hostname`
  no longer carries advice.
- A duplicate destination label is reported even when either destination
  has other problems.
- `diff --at now` is refused with a message that asks for an RFC 3339
  timestamp.
- Each call still verifies every ledger line, but about 3x faster: at
  10,000 lines a `permits` or `spend` call takes about 5 ms instead of
  about 16 ms. docs/DESIGN.md ("Cost per call") gives the measured costs,
  a practical ledger size and when to batch with `--n`.
  `tests/ledger_scale.rs` (ignored by default) measures them.
- Ledger lines whose notes or caller references hold non-ASCII text,
  quotation marks or backslashes are read directly instead of through
  `serde_json`, and every line reads faster. Each call still verifies every
  line. A call on receipt-bearing debits costs about 40% less: about 60 ms
  instead of 100 ms at 100,000 lines (49 MB). docs/DESIGN.md ("Cost per
  call") now gives the cost as about 1.2 ms per MB of ledger.
- docs/spec.md and docs/INTEGRATING.md are reorganized, and the spec's
  lists of refusal codes, error codes, commands and JSON fields are
  current.
- A pass that changed while hallpass read it is refused as `invalid-pass`,
  so a save in progress (truncate, then write in pieces) can no longer be
  read as a valid but wider prefix. A file modified in the last 250 ms is
  read again once 250 ms have passed and must be unchanged. In the
  evaluator's scenario, unnamed spends allowed fell from 72 of 278 to 0. A
  writer that pauses longer than 250 ms in the middle of a save is still a
  risk; pinning the digest closes it. The docs now say to replace a pass by
  writing `pass.toml.new`, running `chmod 600` and moving it over the old
  file, and the walkthrough does so.
- With no `--lock-timeout-ms`, waiting for the writer lock uses the
  blocking lock again, and the wait notice comes from a timer thread.
  Polling every 20 ms had made waits unfair: with 8 writers at 100,000
  lines, p99 falls from 3.7 s to 0.6 s at the same throughput.
  docs/DESIGN.md gives the numbers and advice on choosing
  `--lock-timeout-ms`.
- Recovery messages. Each cause of `witness-unavailable` gets only its own
  next step. The no-witness warning says correctly which spends record a
  witness. `adopt --token` says whether the token is malformed or stale,
  and to run `--preview` again.
- A negative or malformed `--n` says "N must be a positive integer".
  `capacity` refusals no longer say "Nothing was recorded". `audit-receipts`
  text times are whole seconds. The `ledger` text's last column is
  `details`, with labelled `receipt:` and `note:` parts.
- docs/WALKTHROUGH.md says which build it needs and how to run it live with
  a release binary. The docs show `--record-target` wherever audit evidence
  is wanted. `spend --to` still records no target by default, because a
  conforming wrapper refuses a reply that has a receipt it did not request.
- **Fixed:** `spend` and `ledger` text escaped a caller reference twice, so a
  crafted reference could read as an extra, out-of-scope receipt target;
  `receipt`, `archive` and the audits doubled backslashes. Text output now
  quotes each value once (`\"`, `\\`, `\u{…}`) and escapes every Unicode
  format character. Refusals name the character, for example U+200B.
- `status` on an over-ceiling ledger says more is spent than the ceiling
  allows and gives a lowered ceiling only as one possible cause. A pass or
  ledger path that is not a regular file gets advice for both. Evidence
  reports print each warning once. The missing-ledger refusal tells an account
  whose ledger was moved away on purpose not to adopt or spend. An empty name
  after `@` in `--to` says how to fix it. `docs/conformance/check.py` prints
  one line, "N cases passed". The minimal caller and the tests no longer write
  Python bytecode into the docs tree.
- The cost-per-call figures in INTEGRATING.md and DESIGN.md are measured on an
  ext4 NVMe disk: a spend takes about 15 ms, mostly fsync, so one process does
  about 60 a second; 8 writers do 62–71 a second on a small ledger and 12–13
  at 100,000 lines. The tmpfs figures are labelled as such, and the batching
  advice matches.
- **Fixed:** warnings, `REFUSED:` lines and `verify-approval` text no longer
  double backslashes that are already escapes (a principal `ops\lead` showed
  as `"ops\\\\lead"`). Messages are printed with control, separator, bidi,
  format and invisible characters escaped and their own backslashes left
  alone; spec.md states the rule.
- **Fixed:** a signature or trusted signers file swapped out and back during
  verification could make `ssh-keygen` check other bytes than the record
  names. Verification now uses private copies of the bytes read.
- With `--allowed-signers`, the audits run `ssh-keygen` after they release the
  shared ledger lock, so `spend` and `adopt` no longer wait for one
  `ssh-keygen` per digest.
- Text output escapes default-ignorable characters and non-ASCII spaces as
  `\u{…}`, messages included. A caller reference that starts or ends with a
  non-ASCII space is refused as containing "a look-alike space (U+…)".
- spec.md's library table lists the audit API (`audit_*_with`, `Reverify`,
  `SignatureToCheck`, `Recheck`, `SignatureCheck`), and its test-clock list
  includes `check`; tests/doc_lists.rs keeps that list in step with the code.
- **Fixed:** the documented audit CI gate accepted a widening that the
  operator signed with their own trusted key; audits broke once the owner's
  key expired and called it untrusted; an archived revision that broke a newer
  pass rule stopped an audit with advice to edit archived bytes.
- **Fixed:** read-only commands waited silently, without limit, on a held
  ledger lock; a FIFO argument hung `test-pass` and `verify-checkpoint`; the
  backwards-clock warning stopped after one spend (it now compares with the
  latest recorded time, and `permits` warns too).
- **Fixed:** a bidi override or zero-width character in a pass comment passed
  `check`; review examples never showed the address where a new destination
  bypasses a names list; `lint` said "0 advisory finding(s)" while printing a
  window warning; a doubled full stop in symlink, witness and `REFUSED:`
  messages.
- Charge errors name the charge and give the range (1 to 1000000000000);
  `adopt --preview` says why there is nothing to adopt; a complete but invalid
  ledger line names the field and advises a restore from backup, never
  removal.
- The lock-wait line says when it will give up when `--lock-timeout-ms` is
  set, instead of suggesting the flag; spec.md shows both lines.
- The clock-precedes warning shows sub-second times and the gap when the two
  times differ by under a second, and points callers who sampled `now` before
  the lock to `spend_charges_batch_with_clock_in`. INTEGRATING.md recommends
  that function for concurrent batch callers.
- A known top-level key written under a table says that top-level keys must
  come before the first `[table]` header.
- The `wrong-principal` audit advice and the reference caller's "no signature
  record" refusal say how to recover: move the archive's `DIGEST.sig` and
  `DIGEST.approval` aside, then run `verify-approval --archive` again.
- A debug build under `HALLPASS_UNSAFE_TEST_CLOCK` no longer adds unmarked
  debits to a live ledger, and audits no longer call such debits `complete`
  (bn-2mm).
- `verify-approval --archive` no longer says it retained a signature record
  for a signature it did not store (bn-1re).
- The reference caller's `handoff` no longer says "Nothing needs attention"
  when the pass on disk is not the pinned revision (bn-37z).
- `diff` marks a changed `approval.reference` `[review required]`.
- An integer too large for the TOML reader gets the field's own rule
  (`ceilings.*`, `destination[N].ports`, `format`) instead of "not valid TOML".
- A ledger from before an adoption is called "a different history from
  sequence N", not "an older copy"; `compare-backups --ancestry` leads with its
  conclusion; the adoption reference warning ends with a full stop.
- A one-digit witness edit followed by an adoption could allow an overspend
  (bn-2pm).
- A short write during an append no longer leaves a torn line that blocks
  every later command: the ledger is cut back and synced under the lock
  (bn-2pi).
- The reference caller no longer appends onto a torn journal record, and a
  damaged journal line is refused with its number instead of a traceback
  (bn-ykr). `handoff` no longer says "Nothing needs attention" when the pass
  path is spelled differently (bn-yi9). Rehearsal mode against a release build
  no longer debits live and runs the callback (bn-2kr).
- A file size limit (`ulimit -f`, RLIMIT_FSIZE) no longer kills hallpass with
  SIGXFSZ partway through a ledger line. Before each write, hallpass checks
  that the file stays within the limit and otherwise writes nothing, so a
  spend fails `ledger-append-failed` / `not-recorded` with a reply and an
  unchanged ledger. The check covers new ledgers, the witness and its notes,
  the repair copy, `init` / `retrieve --output`, archive files and the
  signature verifier's scratch files (bn-gr5).
- The reference caller's `handoff` flags a last pin without a signature that
  follows a signed pin for the same pass (bn-1kc).
- README, DESIGN, EVIDENCE and INTEGRATING name whole-machine restores (ledger
  and state directory rolled back together) as a residual risk, and show a
  periodic `checkpoint` kept off the machine plus `verify-checkpoint` after a
  restore (bn-2r2).
- Caller references that look alike are no longer accepted as distinct new
  references (bn-s33).
- An oversized `--n` states the limit (1 to 1000000000000) (bn-27g).
- `diff --containment` no longer certifies a widening revision as `contained`
  when `--at` falls outside the window (bn-3js).
- A recorded debit, adoption, reconciliation, repair or archive whose reply
  cannot be written says on stderr that it IS recorded, with its ledger entry
  and caller reference (bn-1yo).
- The moved-or-copied warning no longer promises that the other copy will be
  refused: a copy with its own witness (another machine, account or state
  directory) stays live until its ledger is moved away. PASS-FORMAT says
  "move" for a machine move. When a counted last line is damaged, the repair
  refusal, the `ledger-corrupt` advice and EVIDENCE name the last resort (move
  the ledger aside and adopt) (bn-2bg).
- Archive damage has its own error code (bn-3jb).
- A lagging witness no longer lets a copy of the pass adopt and spend the
  ceiling a second time (bn-37e).
- A future-dated pass is settled once, before the locks, instead of a second
  time under the writer lock: 8 concurrent spenders went from 10.8 s to 1.4 s
  (bn-134).
- `-0` was accepted although `+0` was refused; a quoted single port was
  accepted though not documented (bn-2ew).
- Doctor said HEALTHY in states where the next spend failed, and its
  damaged-witness advice led into one of them (bn-x9yr).
- A changed copy's spend error suggested `adopt` while `adopt` refused it as
  a fork. Creating the ledger in an unwritable directory blamed the missing
  ledger file; it now names the directory and the `chmod` (bn-1gvw).
- A counted last line that lost only its newline can be repaired without
  dropping receipts (bn-ulz6).
- INTEGRATING says that a closed stdout loses the reply undetectably: the
  runtime reopens it on `/dev/null` before hallpass runs (bn-2i6n).
- A local user who could write the trusted signers file could add a key for
  the owner's principal and make an audit `complete` on a widened pass
  (bn-11g7).
- A reply written to a regular file past `ulimit -f` killed hallpass with
  SIGXFSZ after it recorded a debit; it now exits 1 and says the debit IS
  recorded (bn-bei5).
- Doctor's loop now finishes when a damaged ledger has no backup, and doctor
  names the lock holder instead of waiting forever (bn-875w).
- Merged port ranges, merged networks and names spread over several rules are
  `contained`, not `inconclusive`; a near miss is `expanded` with the exact
  request (bn-1ixb).
- The 10,000-reference error says how to split; the minimal caller's
  rehearsal message names the unset variable (bn-239c).
- `repair`'s usage line shows its real required arguments (bn-3lic).
- The minimal caller reported every preflight error as a test-clock problem;
  both callers now print hallpass's own code and message (bn-kbt6).
- A signature by another person's key on a wildcard trusted signers line
  passed silently as the owner's (bn-2xsn).
- An accidental rehearsal on the live pass had no way back, and the natural
  workaround carried rehearsal units into the live budget (bn-3ei2).
- An incomplete reconcile row gave no reason (bn-9hcp).
- Long error and doctor messages open with a short headline and one next step
  (bn-jyl7).
- A renamed counter started a fresh count while the containment gate said
  `contained`: 6 units against an approval of 3 (bn-398h).
- Following doctor's named commands now ends for a changed or damaged ledger
  with no backup; an edited witness sequence blames the witness (bn-u4fy).
- `diff --budget-impact` repeated its witness error; compare-backups' text
  hid a partial error; an empty ledger got a machine-move warning (bn-3bk7).
- `check` reports an integer too large for 64 bits as one problem and still
  reports every other problem (bn-2tyx).
- A ledger restored together with its state directory could not be
  brought up to a retained checkpoint (bn-tia9).
- `echo >> ledger` had no repair; doctor's `compare-backups` step exited 1
  with an exact backup; doctor contradicted itself after the ledger was
  moved aside (bn-1otp).
- The reference caller's `handoff` called a possibly-debited unit "not
  debited" after a lossy adoption; its shortfall check tripped on unknown
  outcomes; concurrent runs of one reference wrote several intents (bn-3vgl).
- `--duration -5` leaked clap's raw error; the future-mtime warning appeared
  twice (bn-akq0).
- `adopt --checkpoint` undercounted when a spend happened after a restore:
  6 units on a ceiling of 5 (bn-3vei).
- Deleting the witness and restoring an older ledger reset the count
  (bn-15w3).
- `doctor` said HEALTHY while a required counter blocked every spend; a NUL
  tail had no repair (bn-2m96).
- `caller.py handoff` failed past 1,024 units (bn-3cie).
- After a restore with 2+ spends since, checkpoint adoption had no way
  forward (bn-1e7w).
- `doctor` said HEALTHY while a hung writer held the lock; budget impact
  could not be reviewed before a change went live (bn-22sm).
- A ledger given as a pass was called bad TOML; a failed first header was
  `io`; options after `--` got no hint (bn-22ra).
- Signers through a symlink were refused; a lossy adopt skipped the
  reviewed token (bn-37q2).
- Text messages ran to 900-1,450 characters on one line (bn-2va1).
- Doctor named a move-aside recovery that dropped every receipt where the
  error named an in-place adoption that keeps them; doctor's rehearsal step
  dropped `mv -n`; rehearsal lines raised a clock warning (bn-aao7).
- Text messages ran to 1,000-2,550 characters and repeated their advice
  (bn-u8fo).
- A checkpoint file anyone could write was trusted (bn-9qrd).
- Restoring older signed bytes after a narrowing or a signed revocation
  gave a `complete` audit (bn-35tm).
- Default doctor and spend output dropped "moved on purpose: do not adopt",
  leading to two budgets; short messages referred to steps they no longer
  showed; the README sample was the old long form (bn-1ad9).
- A checkpoint whose totals contradicted its ledger verified `exact`;
  swapped FILE COUNTER arguments gave a misleading error (bn-2nj5).
- Recording an old signature after a signed revocation turned the audit
  `complete`; an archived but uninstalled signed narrowing was invisible;
  an unsigned revocation was ignored silently (bn-3uhh).
- `status`, `permits` and `capacity` looked healthy on a rehearsal ledger
  that `spend` refused (bn-3q0k).
- Default doctor hid its advice when Next named no command; a path `.`
  split sentences; `ledger --counter` showed other counters (bn-aoj3).
- Adding a host on a network's broadcast address opened that network's
  other services there, and containment hid it (bn-1s36).
- A narrowing archived in the same second as the original was invisible;
  the reference caller pinned pattern-principal signatures (bn-77ok).
- doctor said HEALTHY on a full disk (bn-1kh2).
- Message nits from evaluation 22 (bn-1fcv).
- doctor advised `chmod` on a read-only file system and said HEALTHY with
  no free inodes (bn-1gvf).
- A later pin with a new key hid a key change from `handoff` (bn-2rim).
- `archive.seq` wrapped at u64::MAX; suite and scenario syntax errors
  printed escapes; the ancestry text overstated what it compared
  (bn-3cm0).
- One plain spend on a copied ledger silently started a witness and let a
  guarded spend accept a reference already debited elsewhere (bn-2t02).
- Restoring revoked bytes was caught only by the audit (bn-vyk8).
- A counted torn line returned `usage`; raw Rust parse errors; escaped
  non-ASCII names (bn-1mls).
- doctor and other read commands did not arm the revocation memory, and a
  comment-only restore evaded it (bn-3hq5).
- The supersession gap misfired for an unarchived revision; a counted torn
  tail had no prefix-keeping recovery (bn-r5m6).
- Forks were labelled `shorter`; ledger-elsewhere ignored a stale copy
  beside the pass (bn-3pzp).
- Short doctor hid the reused-id stop; spec omitted approval.reference
  from the loosenings (bn-1oh4).
- An external evaluation scored simplicity 6/10: 30 top-level commands,
  help pages of 4-5 KB, and docs that users were expected to read
  (bn-1fkw, bn-390w).
- `status` said `Window: VALID` on a revoked-earlier pass; spend JSON
  single counter fields were null on multi-charge spends (bn-2cj4).
- `diff` printed warnings twice; `test-pass` gave no valid codes; the
  signing namespace was undocumented in help (bn-217b).
- Second external evaluation (Gemini, 8/10; library ergonomics 6.5): a
  sprawling crate root and function variants (bn-13bf); `pass test` refused
  `@NAME`; `pass capacity` needed write access; the exists error named
  `retrieve --output`; "1 later entries" (bn-27fd); `-h` printed 104 lines
  and global options were mixed into each command's (bn-2kj1).
- `spend --dry-run` help now says it checks that the ledger and state
  directory are writable; unit tests cover the private file-safety checks
  that lost integration tests in bn-13bf (bn-szc7).
- Third external evaluation (Gemini, 8.5/10): `spend_batch` could not
  batch a pass with required counters (bn-3kji); the tldr said errors go
  to stderr and missed `would-allow`; `pass test` and `pass rehearse` named
  the target field differently; lint had no strict mode (bn-13ea); a
  partial manifest passed silently; outcome types were inconsistent
  (bn-tf5x); `--pass` had to be typed on every command (bn-3b3i).
- Fourth external evaluation (Gemini, 8.8/10, "9/10 integer"): 1-based
  Rust indices, a backwards `pass_found`, and opt-in target recording
  (bn-3dlj); no CLI batching (bn-sm8y); null `recording`, fn-only lock hook,
  check and doctor chmod advice disagreeing, doctor duplicates, adopt
  preview without its token command, "Simulation simulated", uppercase
  protocol refused, noisy receipts (bn-2896).
- Fifth external evaluation (Gemini, 8.5/10; simplicity 7): a refused
  spend created a ledger and five state files; `--dry-run` called a
  read-only filesystem a permission problem; no receipt lookup on the
  handle; `Target` allowed port 0; `audit manifest --complete` led with
  "match"; `check` repeated its count; `permits` on link-local advised adding
  it to the pass; rehearse help said `at` must be quoted (bn-3nyo); five to
  seven state files per pass (bn-3808). `src/ledger.rs` and `src/cli.rs`
  are split into modules (bn-36cv).
- Sixth external evaluation (Gemini, 9/10): raw paths in prose bullets
  and `--verbose` doctor steps (a copied command broke on `bob's
  test.pass.toml`); wide `hp1-` ids (bn-152y); `audit manifest` listed every
  match; three receipt layouts; a 10^12 ceiling (bn-aaw4).
