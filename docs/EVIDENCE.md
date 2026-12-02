# Reading accounting evidence

> **Implementer reference.** You do not need this page to use hallpass:
> run `hallpass help`. It is for people who work on hallpass itself or
> build on its library.

Before any recovery below, run `hallpass doctor --pass PASS`. It changes nothing in the pass, the ledger or the
witness (it may note in the state file which pass revisions it read, and it
creates and removes one temporary file to learn whether a spend can write). It
says whether anything blocks a spend, names the one next command (for
example `hallpass ledger repair --pass PASS --drop-torn-tail --token TOKEN`,
`mv -n LEDGER LEDGER.damaged` or `hallpass ledger adopt --pass PASS --reason <TEXT> --token TOKEN`)
with the real paths, and lists other findings. In JSON, read `result`,
`problem`, `next` (an argv array) and `findings`. It never names `ledger adopt`
while the ledger may be intact elsewhere. Run the `next` command, then
doctor again, until `result` is `healthy`. Each `next` changes something,
so none comes back: a repair or an adoption carries the token doctor
computed, and you replace `<TEXT>` with your reason. When `next` is null
and `result` is not `healthy`, `next_step` says what only you can decide,
such as whether a backup copy exists or a copy is still spent elsewhere,
and names the command for each answer. When `ledger backups` finds no
copy that holds the line the witness recorded, a spend fails with
`ledger-changed` or `ledger-corrupt`, every other candidate was read and no
other ledger for the pass id is in sight, its `advice` has an entry of type
`last-resort` with the first command of the recovery that loses least, in
`argv`. Run it only when no other backup copy exists. For `ledger-changed`
the ledger verifies as a chain, so the command is `hallpass ledger adopt --pass PASS
--preview`: the adoption keeps its verified entries as receipts. For
`ledger-corrupt` it moves the ledger aside (`mv -n LEDGER
LEDGER.damaged`), and doctor then names the adoption, with its token: the receipts
in the moved ledger are not in the new chain.

These commands read local files under shared ledger locks. They produce historical evidence. Sending a unit of work still requires the caller's normal authorization and accounting decision. The audits release the lock before they verify signatures, so a spend never waits for `ssh-keygen`.

## Reconcile a lost spend response

Before submitting a counted unit, persist its unique reference, reviewed pass digest, expected charges and endpoint list in your own durable run record. For example, suppose run `batch-42` records one request and four bytes to `192.0.2.10:443/tcp@app.example.com`. Its state is `debit-submitted`, and the caller has no spend response. The original spend used `--caller-ref batch-42`. Find the debit using the current revision of the same pass.

```sh
hallpass --json ledger receipt --pass engagement.toml --caller-ref batch-42
```

If the result is `found`, compare the receipt's digest, charge names and amounts, and retained targets against that run record. Record the ledger sequence alongside the original request. Keep the external action's completion as a separate field and reconcile it against the caller's own execution record. Hallpass cannot determine whether the action ran. An empty target list means the debit retained no endpoint evidence.

| Result | Exit | Meaning |
| --- | --- | --- |
| `found` | 0 | Exactly one matching debit in this pass's available history. |
| `absent` | 2 | No exact match in the available history. |
| `ambiguous` | 2 | Multiple debits shared the reference. Preserve all candidate sequences for reconciliation. |
| `error` | 1 | The reference, pass, ledger or witness could not be checked. |

A reference is case-sensitive. A spend recorded without `--caller-ref` supplies no match. The command counts all matches and returns the first 64 in sequence order, setting `truncated` when more exist. Review `witness`, `warnings` and `adoption_count`. Adoption can carry spent totals after the original receipts were lost. `reconciled_at` lists the first 64 sequences of the reference reconciliations that name the reference: the operator recorded that its debit may be in lines an adoption lost, so `absent` does not show that it was never debited, and a warning says so. A fresh pass returns `absent` with a `fresh` witness. A missing ledger with witnessed spending returns an error. Each match has `receipt` (`{caller_ref, targets: [{target, name, label}]}`, the same object `spend` and `ledger show` give), `test_clock`, true for a debit written under the test clock; such a match is a rehearsal, text marks it `TEST CLOCK`, and a warning says so. A matching receipt alone cannot authorize another send, retry a debit or refund budget.

The Rust `spend_charges_batch*` API gives every member of a committed atomic
batch its own logical sequence and ordinary receipt, even though all members
occupy one physical ledger line. Look up and compare each caller reference
exactly as above. All receipts are present or none is a valid debit prefix;
after any API error the caller still sends nothing and reconciles the whole
saved reference set.

Use `--require-new-ref` with `--caller-ref` so cooperating workers on the same
local history submit a given reference at most once. Record the intended unit
and reference before submitting the guarded spend.

```sh
hallpass --format json spend --pass engagement.toml \
  --charge requests=1 --charge bytes=4 \
  --to 192.0.2.10:443/tcp@app.example.com \
  --digest "$digest" --caller-ref batch-42 --require-new-ref
```

After a lost reply, use `ledger receipt` and reconcile the debit with the saved unit
and your execution record. If another worker submits the same guarded
reference, the repeat exits 2 with `refusal.code=duplicate-reference` and
`seq: null`. Read `reference_evidence.sequences` for up to 64 historical
matches and use `ledger receipt` to compare the recorded charges and targets. The
repeat provides no permission to send. A history with events but no local witness is refused before the guard,
as `ledger-unwitnessed` (an error, exit 1), for every reference. An absent
reference returns `reference-inconclusive` after an adoption that may have
lost lines (it records a previous witness of at least one line, or carries
totals) and no reference reconciliation after it. For a complete ledger
without a witness, `hallpass ledger adopt` records its arrival and a witness, and
the guard checks references again. After an adoption that lost lines,
list every reference your run records used on the pass and record the list
with `hallpass ledger references --pass FILE --adoption SEQ --references REFERENCES.json
--reason TEXT`: a listed reference is then a duplicate, with
`reference_evidence.reconciled_at`, and any other is checked against the
ledger again. A list holds at most 10,000 references: record a longer one in
parts, back to back, before any spend. Until then, spend without the guard only when your run record
shows the unit was never submitted. See [the
rule](spec.md#caller-references-and-receipts) and
[`ledger references`](spec.md#reconcile-referencespass-adoption-references-reason-now). A dry run reports the
history it observes and reserves nothing. Retain your own execution record
to decide whether the external action occurred. Calls that omit the guard
can reuse references for correlation.

## Recover from a failed write

`hallpass doctor --pass PASS` tells the cases below apart and names the step.

A spend whose ledger write fails (a full disk, a file size limit) is rolled
back under the lock: the ledger is cut back to its length before the write.
The reply is then `error.code = "ledger-append-failed"` with
`error.recording = "not-recorded"`: nothing was debited or permitted, and the
same unit can be spent again once the cause is fixed. With
`ledger-append-uncertain`, stop and reconcile as above; `ledger receipt` shows
whether the debit is in the ledger.

If the rollback failed too, or an older hallpass wrote the ledger, the
ledger can end with a line cut short, and every command then fails
`ledger-corrupt` at that line with `error.last_line` true. Do not edit the
ledger by hand. Preview the repair, review it, and apply it with its token:

```sh
hallpass ledger repair --pass engagement.toml --drop-torn-tail --preview
token=$(hallpass --json ledger repair --pass engagement.toml --drop-torn-tail --preview | jq -er .token)
hallpass --json ledger repair --pass engagement.toml --drop-torn-tail --token "$token"
```

A preview changes nothing. Its JSON reply gives the token in `token`, and
each `--token "$token"` below takes it from its own preview in the same way.
The step runs only if nothing changed since that preview.

The repair removes only a last line with no line end, and only when the
witness recorded one of the complete lines before it, so the witness
proves the cut-short line was never counted. It keeps the removed bytes in
`engagement.toml.ledger.torn-N` (named in `copy`). It refuses anything else,
such as a complete last line that is invalid, damage before the last line or
a missing witness: restore the ledger from a backup instead, as below.

A last line that is whole (it parses and follows the line before it) and
that the witness recorded as its last line, but that has no line end, is
the one case where the witness counted the line. Dropping it would lower
the count, so `--drop-torn-tail` refuses. Add the line end instead:

```sh
hallpass --json ledger repair --pass engagement.toml --restore-final-newline --preview
hallpass --json ledger repair --pass engagement.toml --restore-final-newline --token "$token"
```

This appends one `\n` byte. No line is changed or removed, and no receipt is
lost. It refuses, and changes nothing, when the last line does not parse or
chain, when the witness is missing, or when the hash of that line is not the
tail the witness recorded.
If the witness counted the damaged last line, `--drop-torn-tail` refuses
(`torn-line-counted`), because removing the line would lower the count.
Restore the ledger from a backup if one holds that line. With no backup,
the last resort keeps the complete lines. Remove the cut-short line with
`--counted` (it keeps a copy, `engagement.toml.ledger.torn-N`), then adopt
the ledger in place:

```sh
hallpass --json ledger repair --pass engagement.toml --drop-torn-tail --counted --preview
hallpass --json ledger repair --pass engagement.toml --drop-torn-tail --counted --token "$token"
hallpass --json ledger adopt --pass engagement.toml --preview
hallpass --json ledger adopt --pass engagement.toml --reason "counted last line cut short; no backup" --token "$token"
```

Between the two steps every command fails `ledger-changed`, so nothing is
spent while the ledger is behind its witness. The adoption keeps the
complete lines as receipts and carries the counted line from the witness,
so no total goes down. Then record the references that may be in the
removed line with `ledger references`, as doctor names it.

When the complete lines do not verify either, the last resort is to move
the ledger aside (keep it, it holds the receipts) and run
`hallpass ledger adopt --pass engagement.toml --preview`, then `hallpass ledger adopt --pass
engagement.toml --reason "..." --token TOKEN`. The pass is then
`ledger-missing`, and the adoption starts a new ledger that carries the
witness totals. The receipts in the moved ledger are not in the new chain. See
[Dropping a cut-short last line](spec.md#dropping-a-cut-short-last-line).

### A lost witness

The witness and its notes are one file, `<pass id>.state`, in the state
directory, replaced as a whole. They cannot be lost apart. A state
directory without that file shows nothing about the pass, as if it never
saw it, so a ledger with entries there is an arrival: every spend on it is
refused as `ledger-unwitnessed` until `hallpass ledger adopt` records the
arrival as an adoption line. If a backup of the state directory holds the
state file, put it back first: the adoption cannot know what a lost
witness recorded beyond the ledger. A state directory where the pass was
only checked (`permits`, `status`) may hold a state file with notes and
no witness; a ledger there is an arrival too.

## Replay historical endpoint decisions

Retain each revision the owner approves together with the signature that
approves it, and keep the checked target with each debit. Audit with your own
trusted signers file and the owner's principal, so that the audit verifies
each signature again and requires the owner's:

```sh
mkdir -m 700 approval-archive
hallpass --json pass verify --pass engagement.toml --signature engagement.toml.sig \
  --allowed-signers trusted_signers --principal owner@example.org --archive approval-archive
hallpass --json spend --pass engagement.toml --charge requests=1 \
  --to 192.0.2.10:443/tcp@app.example.com
hallpass --json audit receipts --pass engagement.toml --archive approval-archive \
  --allowed-signers trusted_signers --principal owner@example.org
```

Every `spend --to` keeps the targets it checked, so the audit can replay them.
A spend without `--to` keeps none, and the audit can only count it as a
`targets-unrecorded` gap. The kept endpoints and request names can be read by
anyone who can read the ledger and its copies, and a debit line with targets is
longer than a line without them.

For each debit that retained targets, the audit reads the archived bytes for its digest, checks the pass ID and evaluates each ordered literal endpoint and optional request name at the stored instant with zero duration. Corroboration requires an allowed decision with the same destination label. Each detail has a ledger sequence, a one-based endpoint index and the `provenance` of the revision it was replayed against. The current revision can have different labels, windows or revocation status.

| Result | Exit | Meaning |
| --- | --- | --- |
| `complete` | 0 | At least one endpoint was corroborated, all available evidence was replayable without mismatch, and this audit verified again, with `--allowed-signers`, a signature over every revision the ledger used, for a principal named with `--principal`, by a key that the trusted signers file names for that principal or a certificate (not only through a pattern, unless `--allow-pattern-principals`). |
| `incomplete` | 2 | No corroborated endpoints, or evidence gaps and no policy mismatch. A revision without a signature this audit verified is a gap, and so is a line written under the test clock. |
| `mismatch` | 2 | At least one refusal or changed matched label. Other gaps are still listed. |
| `error` | 1 | Unusable input, such as a corrupt ledger, a digest-invalid archive entry, a damaged signature record or an unreadable `--allowed-signers` file, or an `ssh-keygen` that cannot run when a recorded signature needs verifying. |

A CI gate should run the audit with `--allowed-signers`, a trusted signers
file the auditor controls, and `--principal` with the owner's principal, and
require exit 0 and `result = "complete"`:

```sh
hallpass --json audit receipts --pass engagement.toml --archive approval-archive \
  --allowed-signers trusted_signers --principal owner@example.org > audit.json
jq -e '.result == "complete"' audit.json
```

A gate that also runs `hallpass pass diff --containment` on each proposed pass
fails every renewal under the same id, because a later `valid_until` is
`widened`. See [Renewing or extending an approval](PASS-FORMAT.md#renewing-or-extending-an-approval)
for what a reviewer does, and for how the audits treat the renewed revision.

`--allowed-signers` may name a symbolic link, such as a Kubernetes
`ConfigMap` or `Secret` mount or a link under `/etc`. hallpass resolves the
link and checks the file it reaches (owned by you or root, not writable by
group or others) and each directory above that file (owned by you or root,
not writable by group or others unless it is sticky). A message names the
resolved path, and a target that fails a check is refused.

The two options answer different questions. The trusted signers file decides
*whose* keys count. `--principal` decides *who* must have approved. A signers
file for a whole organization trusts many people, for example the owner and
the consultant who runs the work. Without `--principal`, each signature is
verified for the principal its record names, and whoever writes the archive
picks that principal. A consultant who widens the pass, signs it with their
own trusted key and records it would then pass. So an audit without
`--principal` still verifies every signature, but is never `complete`: a
revision whose signature verifies is a `signer-not-pinned` gap, which names
the principal each record chose. Repeat `--principal` for an owner with
several principals, for example after a key change: each revision must then
verify for one of them.

`complete` cannot be reached without `--allowed-signers`. A signature record
in the archive is only a file: anyone who can write the archive can copy
another revision's `.sig` and write a record that names any digest, with no
key. So an audit that only reads the records reports each one as
`signature-recorded`, with a `signature-not-reverified` gap, and is
`incomplete`. A gate keyed on exit 0 or on `complete` alone therefore fails
when the flag is missing, instead of accepting records that anyone could have
written. The reply's `signatures.reverified` says which mode ran. An
engagement whose revisions were stored by `pass archive` alone is never `complete`
either: it is `incomplete` with an `approval-unverified` gap, because the
archive holds no signature for those bytes.

The `gaps` object groups affected lines by reason. Counts include every endpoint or affected record. The report retains the first 64 endpoint details per outcome and the first 64 sequences per gap reason. Each group marks its own truncation.

| Gap | Lines | To close it next time |
| --- | --- | --- |
| `targets-unrecorded` | A spend or debit line that kept no target: a scalar spend line, which has no field for one, or a debit without `--to`. | Spend with `--to`. |
| `archive-missing` | A debit with targets whose revision is not in the archive. | Archive each revision before spending under it. |
| `revision-unparsable` | A debit with targets (`audit receipts`), or a spend or debit line (`audit charges`), whose archived revision matches its digest but breaks a pass rule that this hallpass has and the one that recorded the work did not. The audit cannot replay it. | Nothing in the archive: never edit archived bytes. Run the audit with the hallpass version that recorded the work, or accept the gap. |
| `approval-unverified` | A spend or debit line decided under a revision with no signature record in the archive (`unsigned` or `missing`). | Have the owner sign that revision, and record it with `pass verify --archive`. |
| `signature-not-reverified` | A spend or debit line decided under a revision with a signature record that this audit did not verify, because it ran without `--allowed-signers`. | Run the audit with `--allowed-signers` and your own trusted signers file. |
| `signature-rejected` | A spend or debit line decided under a revision whose recorded signature `ssh-keygen -Y verify` rejected with the `--allowed-signers` file, for every `--principal` given. | Check the `reason`. Supply the right trusted signers file or principal. If the archived signature is wrong, or the record names another principal (`wrong-principal`), move `DIGEST.sig` and `DIGEST.approval` aside (a record is never replaced), have the owner sign that revision, and record it with `pass verify --archive`. |
| `signer-not-pinned` | A spend or debit line decided under a revision whose recorded signature verified, but for the principal its record names, because the audit ran without `--principal`. | Run the audit with `--principal` and the owner's principal. |
| `signer-matched-by-pattern` | A spend or debit line decided under a revision whose recorded signature verified for a principal named with `--principal`, but the trusted signers file holds its key for that principal only on a line whose principals use a pattern (`*`, `?` or `!`). | Give each owner key a line that names its principal. If pattern lines are what you intend, run the audit with `--allow-pattern-principals`. |
| `revision-reused` | A spend or debit line decided under a revision after a later revision of the same pass had been used: A, then B, then A again. Older approved bytes were put back over newer ones, as when an operator restores the old signed file after the owner narrowed it. Each signature can verify, so only the order shows it. | Do not put older bytes back. If the owner means to return to them, have the owner sign a new revision (with a new `reference`, for example) and record it with `pass verify --archive`. |
| `revoked-revision-archived` | A spend or debit line recorded at or after the time a signed revision of the same pass with `revoked = true` first entered the archive, decided under a revision that the archive does not show the owner signed after it: its bytes entered the archive before it, or after it with no signature record, or are not in the archive. Recording the signature of older bytes after the revocation does not change that. See [Revocations in the archive](#revocations-in-the-archive). | Stop work under that pass. If the owner approves again, have the owner sign a new revision and record it with `pass verify --archive`. |
| `superseded-revision-archived` | A spend or debit line recorded after the time another signed revision of the same pass first entered the archive (and its `valid_from` had come), decided under a revision whose bytes entered the archive before it. The owner signed newer bytes, and work went on under the older ones. A revision that is not in the archive has no place in its order, so its lines are `archive-missing`, never this gap. See [Revocations in the archive](#revocations-in-the-archive). | Install the newest revision before you archive it, or archive it when you install it, as `caller.py pin` does. |
| `revision-order-ambiguous` | A spend or debit line recorded after another signed revision of the same pass first entered the archive, where the archive cannot say which of that revision and the one the line used entered first: both entered in the same second, and an older hallpass wrote their entry records without a `seq`, or their `seq` numbers contradict their times. Both revisions are in the archive. | Ask the owner which revision was meant. Archive each revision when you install it, with a current hallpass. |
| `adoption-carry` | An adoption that carried totals, from the witness or from a checkpoint. Carried totals are not original debits. | Nothing: restore the original ledger if you have it. |
| `adoption-unwitnessed` | An adoption that accepted ledger lines this state directory's witness did not record: no witness was recorded before it (the ledger arrived from another state directory), or the witness recorded a line that the ledger before the adoption does not hold (the ledger was missing, replaced or rolled back). The audit cannot show that the lines before it are the whole history. A copy of the ledger may have been spent elsewhere: a copy adopted on a second state directory is a second budget for one approval. | Nothing clears it: the adoption stays in the ledger. Adopt a ledger only when no other copy of it is spent. Ask whoever held the ledger whether another copy was spent, and compare the copies with `ledger backups --ancestry`. |
| `test-clock-entry` | Any line written under the test clock (`HALLPASS_UNSAFE_TEST_CLOCK` in a debug build): it carries `"test_clock":true`. It is a rehearsal, and its time is not the real time. | Record live work with a release build, in a ledger of its own. |
| `entry-in-future` | Any line whose time is more than 5 minutes later than the audit's own clock (the real time where the audit runs); smaller skew between hosts is allowed. The clock that recorded it was set ahead, or the audit's clock is behind. | Check both clocks. Do not take the recorded time as when the work happened. |

`targets-unrecorded` replaces the `legacy-spend` reason that earlier versions
gave a scalar spend line. The seven gaps about a revision, `archive-missing`,
`revision-unparsable`, `approval-unverified`, `signature-not-reverified`,
`signature-rejected`, `signer-not-pinned` and `signer-matched-by-pattern`,
also name the revision:
`digests` lists each digest with its own `count`, first 64 `sequences` and
`truncated`, in order of first use, up to 64 digests (`digests_truncated`
marks more). A `signature-rejected` entry also has `reason`, the code
`pass verify` uses: `wrong-namespace`,
`bytes-do-not-match`, `malformed-signature`, `untrusted-key`,
`wrong-principal`, `key-not-valid-at-time`, `key-not-permitted-for-namespace`
or `unknown`, read from `ssh-keygen`'s output, or `recorded-key-mismatch`:
the signature verified, but the record names another key than the one that
made it, so `pass verify` did not write that record.
`key-not-permitted-for-namespace` means that the key is in the trusted
signers file for that principal, but its `namespaces=` option leaves out
`hallpass-approval-v1`. `key-not-valid-at-time` means that the key is in the
trusted signers file for that principal, but its `valid-after` or
`valid-before` window does not hold the time the signature was verified as
of. It is never reported as `untrusted-key`. With several `--principal`
values, the reason is that of the first one tried: the record's principal
when it is among them. A `signer-not-pinned` entry also has `principal`, the
principal its record names, which the signature verified for. A
`signer-matched-by-pattern` entry has `principal`, the principal it verified
for, and `signer_key`, the key that made the signature. A
`revision-unparsable` entry also has `problems`, the first 4 problems that
this hallpass finds in the archived bytes, each `{field, message}` as `check`
gives them but without the advice to edit the file, and `problem_count`, how
many there are in all. `revision-reused`, `revoked-revision-archived` and
`superseded-revision-archived` (and `revision-order-ambiguous`) name their revisions in `digests` too. A `revision-reused` entry also has
`later_revision`, the first revision of the pass first used after this one,
and `later_first_seq`, the sequence of that first use. A
`revoked-revision-archived` entry also has `revoked_by`, the digest of the
signed revocation, and `revoked_at`, when it first entered the archive. A
`superseded-revision-archived` entry also has `superseded_by`, the digest of
the newer signed revision, and `superseded_at`, when it first entered the
archive. Text output prints the digests under the gap, with the reason and
what it means, the principal, the problems, the later revision, the
revocation or the newer revision. For the
other reasons `digests` is empty.

`adoption-unwitnessed` keeps the audit from `complete` because an adoption
is where a second budget starts: copy the pass and its ledger, use them
with another state directory, and adopt there. Each copy then spends up to
the ceiling, and each ledger alone looks whole. An adoption is tied to the
ledger before it only when that ledger holds, at its sequence and with its
hash, the line the witness recorded before the adoption. The header does
not count, because every ledger of the pass starts with the same one. The
audit reads the line hashes again after the scan, and only from a ledger
that still ends with the line the scan ended with. So the gap is about the
ledger's own lines, not about what the adoption line says. Creating a
witness first (a spend on a new ledger in the second state directory)
and then putting the copy in its place does not clear it: that witness
recorded a line the copy does not hold. A state directory whose state file
was copied or written by hand needs no adoption at all, and no audit of
one ledger can see that; compare the copies with `ledger backups`, and keep
checkpoints where the operator cannot reach them.

Both audits list every adoption in `adoptions`: `count`, the first 64 in
`details` and `truncated`. Each has `seq`, `time`, `reason`, `digest`,
`carried` (per counter, empty when nothing), `carried_from` (`witness`,
`checkpoint`, or null when it carried nothing), `checkpoint_seq` (for an
adoption that acted on a checkpoint), `witnessed_seq` (the sequence the
witness had recorded, or null when there was no witness),
`witnessed_line_held` (false for an `adoption-unwitnessed` gap) and
`test_clock`. Text output prints one line for each after the gaps.

Each audit report also says which ledger state it describes: `audited_at`
(when the audit ran, by the system clock, to the second),
`hallpass_version`, and `tip`, the ledger's last line as the audit read it
(`seq` and `hash`, with `version` and `pass_id`; null when there is no
ledger). Text output gives them, with the pass ID and file, on the line
after the result. `tip` has the shape of a checkpoint, so to show later
that a ledger still holds the line the audit read, save it to a file of
mode 0600 (`jq .tip audit.json`) and give it to
`hallpass ledger verify --checkpoint`.

### Revocations in the archive

A refused spend records nothing, so no ledger line uses a revision with
`revoked = true`. The revocation is evidence only because the archive holds
it: the owner signed it and `pass verify --archive` recorded it. Before
they read the ledger, both audits read every revision in the archive, and
keep those of the audited pass (the same `id`). With `--allowed-signers`, a
revocation counts only when its signature verifies again, as of when it
first entered the archive, for a principal you named (or for the one its
record names, without `--principal`). A revision that cannot be read is
named in `warnings`, because the audit cannot tell whether it revokes the
pass.

A revocation that does not count is named in `warnings` with the lines
recorded at or after it: one without a signature record (anyone who can
write the archive can archive one, so it is not a gap), and one whose
signature does not verify again. Ask the owner whether the pass is revoked.

Revisions are ordered by when their bytes first entered the archive. Both
`pass archive` and `pass verify --archive` write `DIGEST.entry` beside the
bytes, once: one JSON line with `version` (1), `digest`, `archived_at`, an
RFC 3339 UTC time to the nanosecond, and `seq`, the entry's place in the
archive's order of entry. `seq` comes from `archive.seq` in the archive
directory, a counter that `pass archive` and `pass verify --archive` take
under a lock, so two entries in one instant still have an order. An archive
that an older hallpass wrote has `archived_at` to the second and no `seq`.
Revisions with a `seq` are ordered by it, unless it contradicts their times by
more than one second, when the pair is `revision-order-ambiguous`. A counter
that was rolled back never hands out a number an entry already has. Entries are
compared with ledger lines at full precision. A revision first entered at the
earliest of that time, the modification time of the bytes file, and the
`archived_at` of its signature record (or the modification time of
`DIGEST.approval` for an older record without one). An archive that an older
hallpass wrote has no `DIGEST.entry`; archiving the same bytes again writes
it with the time of the bytes file. An entry record that cannot be read is
named in `warnings`, and the file times order the revision.

The archive finds this afterwards. A state directory also remembers a
revocation it read (the `revoked` note of `<pass id>.state`, see [Changing a
pass](PASS-FORMAT.md#revoking-a-pass-and-putting-old-bytes-back)) and refuses
the old bytes at spend as `revoked-earlier`, so such a line is not recorded
by that state directory. A line recorded elsewhere or before is still found
here.

A line is a `revoked-revision-archived` gap when its time is at or after the
time the revocation first entered the archive, and the revision it used did
not first enter the archive after the revocation. Ledger lines carry
nanoseconds, and an entry record with a `seq` does too, so those are compared
exactly. An entry record to the second only (from an older hallpass) is
compared with the line's second: a line recorded in the same second as such a
revocation counts as after it. A revision with a signature record whose bytes first entered the
archive after the revocation is the owner's approval again, and lines under
it are not this gap. Recording a signature late does not make older bytes
new: bytes archived with `pass archive` before the revocation, and given a
signature record after it, still entered before it. A revision without a
record of its own (`unsigned` or `missing`) is never taken as a later
approval.

A revocation is the strongest case of a newer revision. A line is a
`superseded-revision-archived` gap when it was recorded after another signed
revision of the pass (one that does not revoke it) first entered the
archive, the revision it used first entered the archive before that one, and
the newer revision's `valid_from` had come. A revision that is not in the
archive has no place in its order: the archive cannot show that the newer
revision replaced it, because it may be newer still. Its lines are
`archive-missing` gaps, and never `superseded-revision-archived` or
`revision-order-ambiguous`. They can still be `revoked-revision-archived`,
because the archive does not show that the owner signed them after the
revocation. With `--allowed-signers`, the
newer revision counts only when its signature verifies again, as of when it
first entered the archive. A line that is already a
`revoked-revision-archived` or `revision-reused` gap is not this gap too. A
line in the same second as a newer revision's entry that has no `seq` is not
after it, because an honest switch-over can fall in one second. When the
order of the revision a line used and the newer revision is not known, because
both entered in the same second and neither has a `seq`, the line is a
`revision-order-ambiguous` gap, not silence. Its entry in `digests` has
`superseded_by` and `superseded_at` as for `superseded-revision-archived`.
Archive each revision with a current hallpass, or ask the owner which
revision was meant.

So an honest upgrade from A to B is not a gap when B is archived when it is
installed: archive B, put it in place, and spend under it. When B is
archived first and installed later, the lines under A in between are
`superseded-revision-archived`. That is correct, because the owner replaced
A. Archive a revision when you install it, not when it arrives. A revision
the owner signs ahead for a later window does not supersede until its
`valid_from`.

The rule rests on the archive, which the operator can write. It catches
older bytes put back while the archive is intact. It cannot catch a
revocation that was never archived, or one removed from the archive. Copy an
archive with its times kept (`cp -p` or `rsync -a`): an archive without
`DIGEST.entry`, and an older record without `archived_at`, take their times
from the files.

Pass rules get stricter, and archived bytes are never edited. So a revision
that an older hallpass archived and spent under can break a rule of this one,
for example with a hidden character in a comment. Its bytes still match their
digest, so the archive is not damaged. The audit records a
`revision-unparsable` gap for the lines decided under it, goes on, and is not
`complete` (exit 2). To replay those lines, run the audit with the hallpass
version that recorded the work. Bytes that do not match their digest are
still an error (exit 1), and so is a revision whose `id`, when its TOML can
be read, names another pass.
The audit still verifies the signature of such a revision: a signature over
the exact bytes still shows who approved them. So the revision has its
provenance and its approval gap as any other does. When its signature
verified for a principal you named, `revision-unparsable` is its only gap.

The reader caches one parsed revision at a time. Review the independently reported witness status and warnings when interpreting the history. Replay establishes only the scope of recorded endpoints at the recorded instant. The requested duration, unrecorded endpoints, actual traffic and execution outcomes require other evidence.

### What an audit proves

An audit has two modes, and they prove different things.

- **Without `--allowed-signers`** the audit replays the ledger against the
  archived bytes and reports which revisions have a signature record. It
  shows whether the recorded endpoints (`audit receipts`) or charges
  (`audit charges`) fit those exact bytes. It proves nothing about who
  approved them: a record is a file that anyone who can write the archive
  can write. Text says "signature record present (not re-verified)", JSON
  says `signature-recorded`, and the audit is never `complete`.
- **With `--allowed-signers FILE` and `--principal`** the audit also runs
  `ssh-keygen -Y verify` again for each revision that has a record: over the
  archived bytes, with the archived signature, in the `hallpass-approval-v1`
  namespace, for a principal you named, against FILE, as of the time the
  revision was first used. A revision it accepts is `signature-verified`: a
  key that FILE trusted at that time for that principal signed those exact
  bytes. The proof is only as good as FILE and the principals you name, so
  keep them under your own control. The reply gives FILE's digest in
  `signatures.allowed_signers` and the principals in
  `signatures.principals`. A revision it rejects is `signature-rejected`,
  with a `reason`.
- **Which key signed.** A line of FILE can give its key to principals by a
  pattern, such as `*@example.org`, so a signature can verify for the owner's
  principal with another person's key. Each `signature-verified` revision
  therefore reports `signer_key`, the fingerprint of the key that made the
  signature, as `ssh-keygen` printed it when it verified the signature in
  this audit, and `principal_match`, how FILE matched the principal:
  `named` when a line that holds the key names the principal without a
  pattern (alone, or in a list of names), `pattern` when only a line whose
  principals use `*`, `?` or `!` does, and `certificate` when the key is a
  certificate trusted through a `cert-authority` line. A `pattern` revision
  is a `signer-matched-by-pattern` gap, because such a line does not say
  that the key is the owner's, so the audit is not `complete`; with
  `--allow-pattern-principals` it is accepted. A `certificate` is accepted:
  `ssh-keygen` checked that the certificate names the principal, so the
  authority vouched for the key. To tell `named` from `pattern`, the audit
  verifies a plain key again with only the lines of FILE that name their
  principals, when FILE has a pattern line. The key in the record is not
  trusted: anyone who can write the archive can write it. A record that
  names another key than the one that made the signature is
  `signature-rejected` with reason `recorded-key-mismatch`.
- **With `--allowed-signers FILE` alone** the audit verifies each signature
  for the principal its record names. A revision it accepts is
  `signature-verified`, which shows whose key signed it. But whoever wrote
  the archive chose that principal, so each such revision is a
  `signer-not-pinned` gap, and the audit is never `complete`.

Text output says an endpoint is `confirmed` when the revision its debit was
decided under allows it at the recorded instant, by the destination label the
debit recorded, and that revision is `signature-verified` for a principal you
named with `--principal`, and not only through a pattern principal (a
`signer-matched-by-pattern` gap). Confirmed proves that the recorded endpoint was in
the scope of exact pass bytes that a key in your trusted signers file signed
for that principal. It does not prove that traffic went there or only there,
or that the work ran. An endpoint under any other revision is never
confirmed, and text says why: the revision matches but no verified signature
approved it (`unsigned`), it has a signature record that was not re-verified
(`signature-recorded`), its recorded signature failed re-verification
(`signature-rejected`), or its signature verified only for the principal its
record names, because no `--principal` was given. `corroborated` counts every
kind; read each detail's `provenance`. Text output prints the count of
corroborated endpoints and lists each one only with `--verbose`; every other
endpoint is listed by default. JSON always has the full list.

#### The time a signature is verified as of

A trusted signers file can limit a key to a window with `valid-after` and
`valid-before`, for example when the owner changes keys. The audits verify
each signature as of the time the revision was first used: the time of the
first ledger line decided under it, which is its `first_time`. They give
`ssh-keygen` that time with `-O verify-time`, to the second. So a key that
has expired since still approves the revisions first used before it expired,
and a past audit keeps its result. A key outside its window at that time does
not approve the revision, and the reason is `key-not-valid-at-time`: a key
that had already expired, or one that was not yet valid. So a key added
later cannot approve work done before.
Keep a retired key's line in the file, with `valid-before` set, so that the
revisions it signed still verify. An `ssh-keygen` that does not accept
`-O verify-time` is an error (exit 1), not a rejected signature.

`--signatures-as-of now` verifies every signature as of the current time
instead, by the system clock (the test clock does not apply). Use it to ask
whether every key is still valid today. It is not the default, because a key
that expired after an approval does not undo that approval. Each revision
reports the time used as `verify_time`, and `signatures.as_of` is
`first-use` or the instant used. Text output gives the time in each
revision's line.

With `--allowed-signers`, each digest is verified once, however many lines
used it. The audit reads the ledger under the shared ledger lock, and with it
the archived bytes of each revision used, its record and the `.sig` file the
record names, checked against each other. It keeps these bytes in memory and
releases the lock. Then it runs `ssh-keygen`, so spends on the pass do not
wait for it. The audit reads FILE once, before it reads the ledger.
`ssh-keygen` reads the archived bytes on standard input, and copies of the
signature and of FILE from a private (0700) temporary directory, which the
audit writes from the bytes it read and removes afterwards. So `ssh-keygen`
verifies exactly the bytes that the audit reports, against the FILE whose
digest `signatures.allowed_signers` gives, even if a file changes on disk
meanwhile. The result describes the archive and FILE as the audit read them.
A missing or unreadable FILE is an error (exit 1). So is a FILE that
another user could change: FILE follows the pass file's rule, owned by you
or root and writable by neither group nor others, because whoever can write
it can add a key for the owner's principal (`insecure-permissions` or
`untrusted-owner`, with the `chmod 600` to run). So is a temporary
directory that cannot be created (set `TMPDIR` to a directory you can
write), and an `ssh-keygen` that cannot run, or that prints its usage instead
of verifying, when a revision has a record to verify: an unusable verifier
is never a pass.

The audits trust what `ssh-keygen` says. They run the one that
`HALLPASS_SSH_KEYGEN` names when it is set (an absolute path), else the one
on `PATH`. Set the variable, for example to `/usr/bin/ssh-keygen`, when not
every directory on `PATH` is yours.

### Revisions and their provenance

`pass archive` stores the exact pass bytes and `DIGEST.entry`, when they first
entered the archive (see
[Revocations in the archive](#revocations-in-the-archive)).
`pass verify --archive` stores them only after `ssh-keygen -Y verify`
accepted the owner's signature over exactly those bytes. It reads the
signature and the trusted signers file once, and `ssh-keygen` verifies
private copies of those bytes, so what it records is what was verified. It
keeps two files beside the bytes: `DIGEST.sig`, the signature, and
`DIGEST.approval`, one JSON line with `version`, `digest`, `namespace`,
`principal`, `allowed_signers` (the digest of the trusted signers file it
verified against), `signature` (the digest of `DIGEST.sig`) and `key` (the
fingerprint of the key that made the signature, such as `SHA256:...`, as
`ssh-keygen` printed it) and `archived_at` (when the record was written, an
RFC 3339 UTC time to the second, from the archiving host's clock). That is
`version` 3. A `version` 2 record has no `archived_at`: an older hallpass
wrote it. A `version` 1 record has neither `key` nor `archived_at`: an older
hallpass wrote it, or `ssh-keygen` did not name the key. Both still read;
their key or time is unknown (null in `approval`). Every
archive file is created once and never replaced. Each digest has one provenance:

| `provenance` | Meaning |
| --- | --- |
| `signature-recorded` | The archive holds a signature record and the signature it names, as `pass verify --archive` writes them after the signature verified. Reading the record does not verify the signature again, and anyone who can write the archive can write a record. |
| `unsigned` | The bytes are archived without a signature record: `pass archive` stored them, or an older version wrote the archive. |
| `missing` | The archive does not hold these bytes. |

The audits report the same words, except for a revision with a record when
they run with `--allowed-signers`: it is `signature-verified` when
`ssh-keygen` accepted its signature again, and `signature-rejected` when it
did not. Only an audit with `--allowed-signers` reports `signature-verified`.

`pass archive` never upgrades a digest. Archiving bytes that already have a record
keeps the record, and `pass archive` then reports `signature-recorded` with the
record as `approval`. Only `pass verify --archive` adds a record, so
running it later over the bytes of an `unsigned` digest upgrades that digest.
A record is never replaced: a second, different verified signature over the
same bytes is not stored (for the same principal this is still exit 0, with
`signature-recorded`). `pass verify` then says so in `warnings`, reports
`provenance` `signature-not-stored` and exits 2 when the kept record names a
DIFFERENT principal, so a step that archives
approvals fails. To record the new signature, move `DIGEST.sig` and
`DIGEST.approval` aside and run `pass verify --archive` again.
Archives written by earlier versions hold no records, so every digest in them
reads `unsigned` until `pass verify --archive` records its signature. A
record that does not parse, names another digest, or does not match its
`.sig` file is an error (exit 1), and so is a version 2 or 3 record without
a `key`, a version 3 record without `archived_at`, or a version 1 or 2
record with a field of a later version. An older hallpass reads a version 3
record as damaged.

Both audits list the digests the ledger's spend and debit lines used in
`revisions`, an object with `count`, `details`, `truncated` and
`unverified`. `revisions.details` holds one entry per digest, in order of
first use. Each entry has `digest`, `first_seq` and
`last_seq`, `first_time` (the time of its first line), `lines` (how many
lines used it), `provenance`, `approval` (the record, or null), `reason` (for
`signature-rejected`, else null), `verify_time` (the instant its signature
was verified as of, or null when this audit did not verify it) and
`verified_for` (the principal it verified for, for `signature-verified`,
else null), `signer_key` (the key that made the signature, from this audit's
verification, for `signature-verified`, else null) and `principal_match`
(`named`, `pattern` or `certificate`, for `signature-verified`, else null).
`count` is the number of distinct digests and `unverified` how many are not
`signature-verified`. `details` lists the first 64 and `truncated` marks
more. Text output prints them after the gaps. Its first line counts
the revisions without a verified signature. Without `--principal` but with
`--allowed-signers`, it also counts the revisions not verified for a
principal named with `--principal`, which is all of them. To list only the
revisions:

```sh
hallpass --json audit charges --pass engagement.toml --archive approval-archive \
  --allowed-signers trusted_signers --principal owner@example.org | jq '.revisions.details'
```

Both audits also report `signatures`: `reverified` (true when the audit ran
with `--allowed-signers`, so `ssh-keygen` checked every record it read),
`allowed_signers` (the digest of that file, or null), `principals` (the
`--principal` values, each once; empty when none was given, so that each
signature was verified for the principal its record names) and `as_of`
(`first-use`, the instant `--signatures-as-of now` used, or null without
`--allowed-signers`). With `--allowed-signers`, text output ends the
revisions with a line that names the file's digest, the time and the
principals.

`--allowed-signers` runs, for each recorded revision, the check you can also
make by hand with a trusted signers file you hold. Here `$first_used` is the
revision's `first_time` written as `YYYYMMDDHHMMSSZ`:

```sh
ssh-keygen -Y verify -n hallpass-approval-v1 -I owner@example.org -f trusted_signers \
  -O verify-time="$first_used" -s "approval-archive/$digest.sig" < "approval-archive/$digest"
```

## Compare ledger backups before restoring one

```sh
hallpass --json ledger backups --pass engagement.toml copies/friday.ledger copies/saturday.ledger
```

Supply one to 32 explicit paths. The command captures the local witness once, then checks every candidate through its final line. The live ledger can be missing. A verified tip identifies the pass ID, sequence and hash. Candidates appear in input order. Equal `tip_group` values identify copies with the same verified tip.

| Relation | Meaning |
| --- | --- |
| `exact` | Tip equals the captured witness. |
| `extended` | The candidate contains the witnessed line at the witnessed sequence and additional valid lines. |
| `shorter` | The same pass ID has fewer lines than the anchor. Historical ancestry is unconfirmed. |
| `diverged` | Behind the witness, and it shares its first lines with another candidate and then differs: a fork, not an older copy. The row gives `diverged_at` (the first sequence that differs) and `diverged_from` (the one-based candidate it was compared with). The comparison is with a candidate that holds the witnessed line (`exact` or `extended`) when there is one. With none, it is with every other candidate, so two forks of an older copy are both marked: nothing says which holds the line the witness recorded. |
| `mismatch` | Same pass ID, but the candidate disagrees at the witnessed sequence. |
| `foreign` | A verified candidate belongs to another pass ID. |
| `unanchored` | The same pass ID has a verified tip, but the witness is missing or unreadable. |
| `error` | This file could not be verified. It supplies no tip. |
| `changed` | With `--ancestry`, an extended candidate changed between verification scans or failed the second full verification. Its `error.code` is `candidate-changed` or the verification error. |

`preserved` exits 0 when an exact copy or one distinct extension preserves the witnessed prefix. Multiple distinct extension tips yield `ambiguous` even if one is longer. An independently verified prefix relationship or external records are needed to resolve their order. `no-match`, `ambiguous` and `inconclusive` exit 2. An unavailable witness yields `inconclusive`. Per-file failures yield `partial-error` and exit 1, retaining the assessment of valid files and the error code for each damaged or unreadable candidate. The other candidates are still compared in full, and the first line of the text says how many were: a damaged copy never stops the rest being labelled. The exit status stays 1 so that a script notices a damaged copy; read `assessment` and each row for the result of the readable ones. A candidate that is not a regular file (a FIFO, a device or a directory) is a wrong argument, not a damaged copy: the whole command fails with `not-regular-file` before it reads any candidate. A lock that is still held when `--lock-timeout-ms` runs out fails the whole command with `lock-timeout`; run it again.

After choosing and restoring a file by your normal recovery procedure, compare the restored path again and match its verified tip to the reviewed candidate. A different captured anchor requires another review. Then inspect the live ledger before resuming work.

```sh
hallpass --json ledger backups --pass engagement.toml engagement.toml.ledger
hallpass --json ledger show --pass engagement.toml
```

The comparison performs no file discovery, restoration, adoption or witness update.

A candidate that holds the line the witness names, but at another sequence
than the witness records, proves the witness damaged (its sequence was
changed): the warning says so, as for a candidate that holds the witnessed
line with other totals.

### Comparing successive backups

By default distinct witnessed extensions are ambiguous, even when one extends
another. Opt in to full-file ancestry verification:

```sh
hallpass ledger backups --pass engagement.toml --ancestry copies/friday.ledger copies/saturday.ledger
hallpass --json ledger backups --pass engagement.toml --ancestry copies/friday.ledger copies/saturday.ledger
```

`ancestry.prefix_links` lists pairs of one-based tip groups where the first is
a verified prefix of the second; `maximal_groups` identifies the remaining
branch tips. Duplicate tips share a group. Every candidate is fully verified
again before its hashes are trusted; changed or corrupt candidates produce a
partial error. An absent witness remains inconclusive. This comparison does not
restore a backup or prove any external work.

Candidates that extend the witness, equal it or lie behind it (`shorter`) are
compared. This is sound for a copy behind the witness too: each line holds the
hash of the line before it, so a verified copy whose tip hash is found at the
same sequence in another verified copy is a prefix of it. With the ledger lost
and every backup older than the last spend, the copies still show which lie on
one line and which is a fork, and the newest copy on each branch. This only
reads: the assessment and the adoption advice do not change. A copy behind
the witness that is a prefix of no other copy may still be an older copy of
the ledger hallpass wrote; the copies given are all that is compared. A candidate that `mismatch`es, is foreign or is unreadable never
appears in `ancestry`. Empty `prefix_links` therefore means that no tip group
is a prefix of another. It does not mean that the backups are unrelated. Text
output leads with the conclusion: "Nothing to compare" when only one tip group
is compared, and that the groups split when two or more are compared and none
is a prefix of another.

`witnessed_groups` lists the branch tips that hold the line the witness
recorded: an exact or extended copy, or a branch that extends one. The text
says "Holds the line the witness recorded: group N". When no candidate
reaches the witness it is absent, and the text says that which branch holds
the line is not known. `unwitnessed_adoption` on a row (with `--ancestry`)
is the sequence of the first adoption in that copy that was recorded with no
witness: the copy was adopted on a state directory that had never seen the
pass, which is how a fork usually starts.

A candidate that holds the witnessed line but has other totals there than
the witness records shows that the witness is damaged; `warnings` says so.
Adoption from a missing ledger carries the witness's totals, which then
come from the witness alone: check them against your run records.

Before you adopt, make sure the ledger is really lost. When the witness
last saw the ledger at another path and the ledger there is intact,
hallpass refuses the pass as `ledger-elsewhere` and refuses to adopt. This
holds also when that ledger has entries after the witness (a spend that
stopped before its witness update, or spends from another state
directory); the message then gives that ledger's current totals. If the file
there is a link, not private, or not readable, hallpass does not read it,
and it refuses to adopt until you fix it (the message gives the `chmod` to
run). If it read the file and found it damaged or for another pass,
`ledger adopt --preview` names it in `warnings`: the witness may be behind it, so
check it before you adopt.

When the ledger beside the pass is itself an older copy of that intact
ledger (it verifies, and the intact ledger holds its last line at its
sequence), the refusal says so: "the ledger beside this pass is an older copy
(sequence N) of the live one, intact elsewhere". `doctor` then gives the step to
retire the pass file beside the live ledger: `mv -n` the older copy to the
same name ending `.older-seqN`, then move the live ledger there. The JSON
`ledger-elsewhere` detail is unchanged apart from the text; a library
`ElsewhereLedger` has a new `stale_seq` field.

### Audit historical charges

```sh
hallpass audit charges --pass engagement.toml --archive approval-archive \
  --allowed-signers trusted_signers --principal owner@example.org
hallpass --json audit charges --pass engagement.toml --archive approval-archive \
  --allowed-signers trusted_signers --principal owner@example.org
```

Each scalar or atomic debit is checked against the exact archived revision and
pre-debit totals. Missing revisions leave `archive-missing` gaps, which name
each missing digest with its sequences, and revisions that break a newer pass
rule leave `revision-unparsable` gaps, while recorded arithmetic still
advances. A report may contain both gaps and found `mismatches`; mismatches
take precedence in the result. Adoption carry advances totals but is not a
verified original debit. Like `audit receipts`, the charge audit takes
`--allowed-signers`, `--principal` and `--signatures-as-of`, and reports
`revisions`, `signatures` and a gap for every debit decided under a revision
that is not `signature-verified` for a principal you named. `complete` (exit
0) means every debit was checked without a mismatch and this audit verified
again a signature over every revision used, for a principal you named. `empty` means no debit or carry was available; `incomplete`
means evidence is missing, approval evidence included. The witness is reported
separately. This numerical audit does not establish endpoints or external work.

`totals` lists, per counter, `spent` (what the ledger counts through its
last line, carried amounts included) and `ceiling`, from the archived
revision that `ceilings_from` names: the last one the audit replayed. A
counter that revision does not name has a null `ceiling`, and so does every
counter when no revision was replayed (`ceilings_from` null). Text output
prints them on the third line, as `requests 7 of 10`. A ledger can be within
its ceiling while another copy of it spent more: see `adoption-unwitnessed`.

### Reconcile a run manifest

Create a JSON manifest with the pass ID and the reviewed digest returned by
`hallpass pass digest --pass engagement.toml`. For example, save the following as
`manifest.json`, replacing the digest with the actual full digest:

```json
{
  "version": 1,
  "pass_id": "review-example",
  "units": [{
    "caller_ref": "run-42",
    "digest": "sha256:3ed8bc0c2b5ad53b4f397e4848a5a0beb05cb5557383d8c12883a5d678ed9542",
    "charges": [{"counter": "requests", "n": 1}],
    "targets": [{"target": "192.0.2.10:443/tcp", "name": "app.example.com"}]
  }]
}
```

```sh
hallpass spend --pass engagement.toml --charge requests=1 --to 192.0.2.10:443/tcp@app.example.com --caller-ref run-42
hallpass audit manifest --pass engagement.toml manifest.json
hallpass --json audit manifest --pass engagement.toml manifest.json
hallpass audit manifest --pass engagement.toml --complete manifest.json
```

The manifest need not name every ledger entry, because several tools may
share one pass. The report always says how many it left out: the text has an
`Uncovered:` line, and the JSON has `uncovered` (a count of recorded debits
that no manifest unit names, including debits with no caller reference),
`uncovered_sequences` (the first 64) and `uncovered_truncated`. A manifest
that names 2 of 33 entries still matches and exits 0, with `uncovered: 31`.
Add `--complete` to exit 2 when any entry is uncovered: the JSON `result` is
`discrepancy` and `refusal.code` is `manifest-incomplete`.

The text report gives the row counts by result and lists every row that does
not match; it lists each matching row only with `--verbose`, as `audit
receipts` does for corroborated endpoints. JSON always has every row.

Rows preserve manifest order. References must be distinct, charges positive and
unique by counter, and optional targets canonical and ordered. Omit `targets`
to avoid requiring endpoint evidence; supply it to require recorded targets.
The manifest is limited to 1,048,576 bytes and 1,024 rows. Candidate sequence
samples are capped at 64 while counts remain complete. `absent` means absent
from available history, and adoption can preserve totals without receipts.
Each row has `reconciled_at`, the first 64 sequences of the reference
reconciliations that name its reference: its debit may be in lines an
adoption lost, so an `absent` row may still have been debited, and a warning
counts such rows.
The report has `adoptions`, `audited_at`, `hallpass_version` and `tip`, as
the other audits do (see
[Replay historical endpoint decisions](#replay-historical-endpoint-decisions)),
and the text lists each adoption. A manifest has no gaps, so an adoption
the witness did not tie to the ledger before it (an `adoption-unwitnessed`
adoption there) does not change `result`; a warning names it.
A different digest, charge, target or name is a mismatch. Each row has a
`differences` list. Each entry has `sequence` (the candidate debit it
describes), `field`, `expected` (manifest) and `recorded` (ledger). A null
value means that side has none. Each value has the natural JSON type of its
field: a number for `charge.<counter>` and `targets.count`, a string for
`digest`, `target[n]` and `name[n]`. (Before this change every value was a
string, such as `"5"`.) Fields are `digest`, `charge.<counter>`,
`targets.count`, `target[n]` and `name[n]`. With several candidates, the list
holds the differences of each candidate within the sample cap, and `sequence`
tells them apart. Missing retained targets
are incomplete, with `reason` `targets-unrecorded` (null on every other row),
and duplicate references are ambiguous. The result only
reconciles recorded accounting; it does not establish external actions, retries
or refunds. Verification failures and malformed manifests exit 1, discrepancies
exit 2 (with `--complete`, so does any uncovered ledger entry), and a complete match exits 0.

## Export and verify a checkpoint

```sh
hallpass --json ledger checkpoint --pass engagement.toml --output checkpoint.json
hallpass --json ledger verify --pass engagement.toml --checkpoint checkpoint.json
```

`--output FILE` creates the file with mode 0600, whatever the umask, and
refuses an existing file or a link; give each export a new name, such as one
with the date. A `>` redirect uses the umask instead, and under `umask 002`
the file is 0664. `ledger verify`, `doctor --checkpoint` and
`ledger adopt --checkpoint` apply the `--allowed-signers` rule to the checkpoint
file: it must be owned by you or root, and not writable by group or others,
or the command refuses it (`insecure-permissions`, exit 1) and says to run
`chmod 600`. They refuse rather than warn because the checkpoint is the
trust input against a rollback: whoever can write it can swap in an older one
so that the check says `exact`. A symbolic link is allowed (a mount from
another host, say); hallpass checks the file it reaches and each directory
above it.

`ledger checkpoint` commits to the last verified line of the ledger. Its
`checkpoint` object holds `version`, `pass_id`, `seq`, `hash`, `totals`
(per counter, what the ledger counted through that line, carried amounts
included), `latest` (the latest time on any line through it) and `anchors`
(the hashes of some earlier lines, by sequence: the 16 just before it and
those a power of two after the header or before it). The hash covers the
line, and so the history before it; it does not cover `totals`, `latest` or
`anchors`, which are what the exporter wrote. For `exact` and `extended`,
hallpass checks them against the ledger's own lines: the totals the ledger
counts through the checkpointed line, the latest time through it, and the
hash of each anchor line. Any one that differs is a contradiction. The
result is `totals-mismatch`, `anchors-mismatch` or `latest-mismatch` (exit 2,
relation `mismatch`), and the JSON reply's `contradiction` names the part.
`doctor --checkpoint` blocks on it and `ledger adopt --checkpoint` refuses it. A
checkpoint without one of these parts is checked only for the parts it has.
`latest` and `anchors` let a later shorter ledger
be placed against the checkpointed history (see
[After a restore](#after-a-restore)). A checkpoint from a hallpass before
`totals`, `latest` or `anchors` were exported has none, and still verifies. Retain it
outside the administrative control of the ledger. `ledger verify` reads
only the ledger and the supplied checkpoint, and never reads or creates a
witness. `exact` means the ledger ends at the checkpoint line and
`extended` means `added` entries follow it (a `debit-batch` line counts once per unit); both exit 0. `mismatch` exits 2.
A malformed checkpoint or a missing or damaged ledger exits 1.

The `witness` object tells how the local witness relates to the exported
line. It is observed under the same lock as the export.

| `witness.relation` | Meaning |
| --- | --- |
| `matches` | The witness records the exported line. `witnessed_seq` equals `exported_seq`. |
| `lags` | The witness records an older line of the same verified ledger. `witnessed_seq` is lower than `exported_seq`, and a warning says so. |
| `absent` | There is no witness for this pass. `witnessed_seq` is null, and a warning says so. |

`local_corroboration` is true for `matches` and `lags`. A lagging witness
corroborates the history only up to `witnessed_seq`.

Before anything has been recorded there is no ledger and no witnessed
spend, so there is no line to commit to. `ledger checkpoint` then exits 2 with
`result = "empty"`, `checkpoint = null`, `witness.relation = "absent"` and
both sequences null. In text mode stdout is empty. In JSON mode the object
holds no checkpoint. With `--output`, as above, no file is written. A `>`
redirect leaves a file with no checkpoint in it, and `ledger verify` rejects
that file with exit 1. Check the exit code before you retain the output. A
missing ledger after a witnessed spend is an error (exit 1), not an empty
result.

### After a restore

A restore of the whole machine (a VM snapshot rolled back, a home-directory
backup put back) restores the ledger and the witness together. They agree
with each other, so `status` says "the witness matches" and `spend` goes on
without a warning, while every spend made since the snapshot is gone. With a
ceiling of 3, five units can be spent across the two histories. hallpass
cannot see this from this machine's files. A checkpoint kept elsewhere can.

Export a checkpoint now and then, and keep it where a snapshot or backup of
this machine does not reach (another host, a password manager, a ticket):

```sh
hallpass --json ledger checkpoint --pass engagement.toml --output checkpoint.json
```

A checkpoint stored inside the snapshot is rolled back with everything else
and proves nothing. After any restore, before the next spend:

1. Fetch the newest checkpoint from the outside copy.
2. Run `hallpass --json ledger verify --pass engagement.toml --checkpoint checkpoint.json`.
   `exact` or `extended` (exit 0): the ledger still holds the exported line.
   `mismatch` (exit 2): the ledger was rolled back or replaced, and spends
   after the checkpoint may be lost.
   `hallpass doctor --pass engagement.toml --checkpoint checkpoint.json` makes the
   same comparison, read only, and names the next step.
3. On `mismatch`, do not spend. If a newer copy of the ledger exists, check
   it with `hallpass ledger verify --pass engagement.toml --checkpoint
   checkpoint.json --ledger COPY`. If it says `exact` or `extended`, put it
   back: it keeps the receipts. Otherwise follow what doctor names, as below.

What doctor does with each relation:

| `ledger verify` relation | `doctor --checkpoint` | Next step |
| --- | --- | --- |
| `exact`, `extended` | finding `checkpoint-holds` | Nothing: the ledger holds the line. |
| `shorter` or `mismatch` | **blocked** `checkpoint-behind` | `ledger adopt --checkpoint --preview`, below. |
| `shorter` or `mismatch`, checkpoint without `totals` | **blocked** `checkpoint-behind` | Put back a copy that holds the line, or have the owner decide. |
| `shorter` or `mismatch`, the lines the checkpoint proves its own count more than it records | **blocked** `checkpoint-fork` | Put back a copy that holds the line, or stop and have the owner decide: hallpass does not merge two histories. |
| `exact`, `extended`, but `totals`, `anchors` or `latest` contradict the ledger (`totals-mismatch` and so on) | **blocked** `checkpoint-contradicted` | Give the checkpoint exported from this ledger; hallpass does not carry from it. |
| `foreign` | **blocked** `checkpoint-foreign` | Give the checkpoint of this pass. |
| `shorter` or `mismatch`, already adopted | finding `checkpoint-adopted` | Nothing more for the checkpoint. |

When the ledger is behind the checkpoint and no copy is left, record the
loss with the checkpoint:

```sh
hallpass --json ledger adopt --pass engagement.toml --checkpoint checkpoint.json --preview
hallpass --json ledger adopt --pass engagement.toml --checkpoint checkpoint.json \
  --reason 'whole-machine restore; checkpoint from the ticket' --token "$token"
```

A shorter ledger is not always an older copy of the checkpointed history.
An automated worker may spend after the restore and before anyone runs
doctor; its spend takes the sequence a lost entry had. After more spends
than the restore lost, the ledger reaches the checkpoint's sequence with a
new line there, and `ledger verify` says `mismatch`; doctor and the
adoption treat it the same way. hallpass places the
ledger by the checkpoint's `anchors`: the ledger lines through the last
anchor it holds (taken in order, up to the first it does not hold) are
shared, the checkpointed history's own. A line at an anchor the ledger
does not hold, a line with a time later than `latest`, and every line after
either are new; for a ledger that reaches the checkpoint's sequence, so is
its line there and every later one. Other lines are not placed. Doctor and the preview say
which lines are which, and doctor's headline names missing entries by
number only when every ledger line is shared.

The adoption (case `checkpoint-behind`) carries, per counter, what the
checkpoint's `totals` record beyond what the shared lines count. Every
other ledger line counts as new on top, so every count rises to at least
the checkpoint's totals plus every spend since the restore; nothing is ever
lowered. A line that is not placed but was an older copy of a checkpointed
one counts twice, which is on the safe side. With a checkpoint from a
hallpass before `anchors`, or one whose anchors the ledger holds none of,
no line is shared, and every ledger line counts so: the count may be too
high, never too low. Export checkpoints with this hallpass. Times never prove a line shared,
because a restored clock may run behind; a later time proves a line new
whatever any clock did. The adoption line records the checkpoint, so
doctor then says `checkpoint-adopted`, and a second `ledger adopt --checkpoint`
with it is refused. `ledger verify` still says `mismatch`: the lost
lines are not back.

For example: two spends, a snapshot, two more spends, a checkpoint at
sequence 4 with `totals` 4, then the snapshot put back and one more spend.
The ledger has 3 lines and counts 3. The checkpoint's anchors prove lines 1
and 2 shared and line 3 new, so the adoption carries 4 - 2 = 2, and the
count is 5: the four before the restore and the one after. With three
spends after the restore instead, the ledger has 5 lines and its line 4 is
not the checkpointed one (`mismatch`); the anchors still prove lines 1 and
2 shared, the adoption still carries 2, and the count is 7.

Know what the checkpoint proves. It proves that a ledger of this pass once
reached the checkpointed sequence with the line it commits to, and which ledger lines are its own as far as its
anchors reach. It does not show what the missing entries were. The totals are what the checkpoint
file says, and nothing authenticates them beyond the place you kept it. A
total raised by mistake only spends budget; one lowered would carry too
little, so keep the checkpoint where it cannot be edited. Compare the
preview's carry with your run records before you adopt. hallpass refuses
the adoption when the shared lines count more of a counter than the
checkpoint records (counts only grow, so its totals do not belong to its
line hashes), when the checkpoint
records no totals, when its totals, line hashes or latest time contradict
the ledger's lines (`checkpoint-contradicted`), and for `exact` and
`extended`.

The receipts of the lost entries are gone, so the adoption may have lost
caller references: from it on, a spend with `--require-new-ref` is refused
as `reference-inconclusive` until `ledger references` records the
references your run records show for the lost entries. Doctor names that
command next, and is healthy after it.

A restore older than your newest checkpoint is caught. One newer than it is
not, so export often enough that the gap is a loss you accept.
