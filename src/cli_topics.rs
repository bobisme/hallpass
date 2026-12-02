//! Concept topics: `hallpass help TOPIC`, one screen each, for an operator.
//! Messages end with `More: hallpass help TOPIC` for the topic of their code.

/// One concept topic.
pub struct Topic {
    /// The word after `hallpass help`.
    pub name: &'static str,
    /// One line for the topic list.
    pub summary: &'static str,
    /// About one screen: what it is, what to do, the commands to run.
    pub body: &'static str,
}

/// Every topic, in the order `hallpass help` lists them.
pub const TOPICS: &[Topic] = &[
    Topic {
        name: "pass-file",
        summary: "what a pass holds and how to fill one in or change it",
        body: "\
A pass is one TOML file, written from the owner's written approval. It holds
an id, the approval (owner, reference, operator, window, revoked), one
[[destination]] per literal address or network, and [ceilings].

  1. Write a commented template (mode 0600) as engagement.pass.toml:
     hallpass init
  2. Copy in the approval. Every key in the template says what it takes.
  3. Fix each problem, with its field and what to do, until none is left:
     hallpass check
  4. See what it grants: hallpass status

Finding the pass: leave out --pass FILE and the one *.pass.toml in the
current directory is used (no parent search), and the command says so. With
none, or several, it stops and asks for --pass FILE.

Rules: times are RFC 3339 with an offset (Z or +01:00). An address is a
literal IP; a hostname grants nothing. A network wider than /24 (IPv4) or
/64 (IPv6) needs whole_network_approved = true. The pass must be yours and
not writable by group or others (chmod 600). Unknown keys are errors.

To change a pass in use, write the new version beside it, check it, then
replace it in one step, so that no command reads it half-saved:
  cp engagement.pass.toml new.toml; $EDITOR new.toml; chmod 600 new.toml
  hallpass check --pass new.toml && mv new.toml engagement.pass.toml
hallpass notes the pass file it read in <id>.state (see witness) and
warns when the same file was rewritten in place.
A new id starts a new ledger at zero; the same id keeps the count.
See also: targets, windows, counters, digest.",
    },
    Topic {
        name: "targets",
        summary: "how to name a destination with --to, and what names do",
        body: "\
A target is one literal endpoint: ADDR:PORT/PROTO, with an optional @NAME.
  192.0.2.10:5060/udp
  [2001:db8::10]:443/tcp@app.example.org
hallpass never resolves a name. Resolve it yourself, ask about the address
you will connect to, and connect to exactly that address.

A destination's names list narrows and never grants: on an address shared
with other parties, only those host names are allowed, and the request
must carry one (name-required, name-not-listed).

  hallpass permits --pass PASS --to 192.0.2.10:5060/udp   (asks, records nothing)
  hallpass spend --pass PASS calls --to 192.0.2.10:5060/udp   (asks and counts)

Repeat --to for every address one unit sends to. With require_target_v1 =
true in the pass, a debit without --to is refused as target-required.
Without it, a debit without --to checks no destination and warns.
The ledger keeps every checked target; audit receipts replay them. A
debit without --to keeps none.
Refusals: address-not-listed, port-not-listed, embedded-ipv4 (an IPv4
address hidden in IPv6) and network-or-broadcast. Do not touch the target.
See also: pass-file, archive.",
    },
    Topic {
        name: "windows",
        summary: "the approval window: when a pass permits anything",
        body: "\
approval.valid_from is the first instant allowed; approval.valid_until is
the first instant no longer allowed. Outside the window every permits and
spend is refused: not-yet-valid before it, expired after it.

  hallpass status --pass PASS    (the window and the time left)
  hallpass spend --pass PASS calls --to TARGET --duration 30

--duration SECONDS refuses (window-too-short) unless the window stays open
that long: give it the longest time the work can still send.

check and status warn, without refusing, about a window longer than 90
days, one that has ended, or one that opens more than 30 days ahead: each
may be a typo. To extend a window, the owner approves a later valid_until
in writing; replace the pass as `hallpass help pass-file` says. The same
id keeps the budget already spent: a later window adds time, not budget.
A wrong system clock gives wrong answers. hallpass warns when the clock is
earlier than the latest time in the ledger.
See also: revocation, rehearsal.",
    },
    Topic {
        name: "revocation",
        summary: "stopping a pass, and why the old approval cannot come back",
        body: "\
When the owner withdraws the approval, set revoked = true in the pass (and
revoked_reason, if you like). Every later permits and spend is refused as
revoked: a spend reads the pass again under its lock, so running tools stop
at their next question.

hallpass remembers the revocation in its state directory. A later pass that
is a revision read before (the same bytes, or the same declared fields with
a comment or spacing changed, or revoked set back to false) is refused as
revoked-earlier. --digest does not help.

To approve again, the owner signs a new revision with a declared change,
such as a new approval.reference or window. Then replace the pass with it:
  hallpass check --pass new.toml && mv new.toml engagement.pass.toml
  hallpass status
The note covers only the revisions this state directory has read; another
machine or a cleaned state directory does not have it.
See also: windows, signatures.",
    },
    Topic {
        name: "counters",
        summary: "ceilings, charges, and how a spend counts",
        body: "\
[ceilings] names each counter with the total the owner approved, such as
calls = 6. Each tool defines its own units. The ledger beside the pass
counts every spend, across processes; a spend that would pass a ceiling
is refused (ceiling-reached) and records nothing.
A ceiling, an amount and every total are whole numbers up to 2^53
(9007199254740992), the largest that every JSON parser keeps exact; a sum
beyond it is refused.

  hallpass spend --pass PASS calls --to TARGET            (1 calls)
  hallpass spend --pass PASS --charge requests=1 --charge bytes=24 --to TARGET
  hallpass status --pass PASS                             (spent and left)
  hallpass pass capacity --pass PASS --charge calls=1 --to TARGET
  hallpass pass rehearse --pass PASS scenario.toml        (simulate a run)

Spend at the first send of each unit, not for a whole plan: a spend cannot
be given back. required_counters_v1 = [\"requests\", \"bytes\"] in the pass
makes every debit charge each of them a positive amount
(required-counter-missing). A counter not under [ceilings] is
unknown-counter. To raise a ceiling, the owner approves it in writing and
you replace the pass; the same id keeps what was spent.
See also: references, rehearsal, json.",
    },
    Topic {
        name: "digest",
        summary: "pinning the exact pass you reviewed",
        body: "\
The digest is sha256: and the SHA-256 of the pass file's exact bytes. Any
edit changes it, a comment included.

  1. Review the pass, then run hallpass pass digest --pass PASS.
  2. Save the digest at the start of the run.
  3. Give it to every spend and permits: --digest \"$digest\".

A pinned spend is refused as pass-changed when the pass differs from the
pinned bytes, so an edit during a run stops it rather than changing what
it may do. Stop, review the new pass, and start again under its digest.
Pin the digest whenever the owner may change the pass during a run.
hallpass pass verify prints the digest of a signed pass; pin that one.
See also: signatures, archive, containment.",
    },
    Topic {
        name: "witness",
        summary: "the record that notices a lost, replaced or rewound ledger",
        body: "\
The ledger beside the pass is the count. The witness is the ledger's last
sequence, hash and totals, kept in one small file per pass, <id>.state, in
~/.local/state/hallpass (or $XDG_STATE_HOME/hallpass), with notes such as
the revisions read. Each change replaces the whole file. <id>.lock beside
it is never replaced. Both are outside the engagement directory, so
whatever removes or replaces that directory leaves the witness.

It catches: a ledger lost (ledger-missing), an older copy put back or an
edited last line (ledger-changed), a ledger without a witness here
(ledger-unwitnessed), and a second pass file with the same id while the
first ledger is intact (ledger-elsewhere: replace that pass file's content
with mv instead).

  1. For the one safe next step: hallpass doctor --pass PASS
  2. Put the ledger back if a copy exists.
  3. Only if it is really lost: hallpass ledger adopt --pass PASS --preview.
Keep HOME and XDG_STATE_HOME stable: a new state directory has no witness.
To hand a pass to another account, move the ledger there (do not copy it)
and adopt it there. The witness cannot see a restore of the whole machine;
a checkpoint kept elsewhere can.
See also: adoption, checkpoint, repair.",
    },
    Topic {
        name: "adoption",
        summary: "recording a recovered or arrived ledger so spending can go on",
        body: "\
An adoption records in the ledger that you accept it as it stands, and
updates the witness. It never lowers a count: what the witness counted and
the ledger lost is carried forward.

  1. hallpass doctor --pass PASS        (is adoption the safe step?)
  2. hallpass ledger adopt --pass PASS --preview
     Review case, carry and totals. The preview records nothing.
  3. hallpass ledger adopt --pass PASS --reason 'restored from backup' \\
       --token \"$token\"                 (the token of that preview)

A stale token means something changed: preview and review again. Do not
adopt while the ledger may still be in use elsewhere (ledger-elsewhere),
or a copy you could put back exists.
After an adoption that may have lost lines, --require-new-ref spends are
reference-inconclusive until ledger references records your references.
A rehearsal ledger needs --drop-rehearsal FILE or --carry-rehearsal.
After a restore of the whole machine, --checkpoint FILE carries what a
retained checkpoint records beyond the ledger.
See also: witness, references, rehearsal, checkpoint.",
    },
    Topic {
        name: "repair",
        summary: "a ledger whose last line was cut short or padded",
        body: "\
A command fails ledger-corrupt when the ledger's last line is cut short (a
full disk or crash during a spend), holds only NUL bytes, or has blank lines
after it. repair removes only bytes that are not an entry, and keeps them in
a copy. Any other damage is refused: restore the ledger from a backup.

  1. hallpass doctor --pass PASS      (names the repair that applies)
  2. hallpass ledger repair --pass PASS --drop-torn-tail --preview
  3. Review seq, witness_seq and removed_bytes, then run it again with
     --token \"$token\" in place of --preview.

Other repairs, same preview and token steps: --restore-final-newline (the
last line is whole but has no line end), --drop-blank-tail (empty lines
after the last line). When the witness counted the cut-short line
(torn-line-counted) and no backup exists, --drop-torn-tail --counted
removes it, and an adoption in place then carries the count.
See also: witness, adoption.",
    },
    Topic {
        name: "references",
        summary: "caller references, receipts and a lost spend reply",
        body: "\
A caller reference names one unit of your work in the ledger, so you can
find its debit later and refuse to count it twice.

  1. Save the unit, its reference and the digest in your run record first.
  2. hallpass spend --pass PASS calls --to TARGET --caller-ref run-42 \\
       --require-new-ref --digest \"$digest\"
  3. After a lost reply: hallpass ledger receipt --pass PASS --caller-ref run-42
     found (exit 0): it was counted; compare charges and targets.
     absent or ambiguous (exit 2): reconcile with your run record.

A repeat of a guarded reference is refused as duplicate-reference and
records nothing. After an adoption that may have lost lines, an absent
reference is reference-inconclusive until you list every reference your
run records used, in {\"version\": 1, \"pass_id\": ID, \"references\": [...]}:
  hallpass ledger references --pass PASS --adoption SEQ \\
    --references lost.json --reason 'run journals of shift 17'
A receipt shows a debit, not that the external action happened.
See also: adoption, json.",
    },
    Topic {
        name: "checkpoint",
        summary: "a copy kept elsewhere that catches a restored or rolled-back ledger",
        body: "\
A restore of the whole machine (a VM snapshot, a home backup) puts back the
ledger and the witness together. They agree, so nothing looks wrong, and the
spends since the snapshot are forgotten. A checkpoint kept where that
restore does not reach catches it.

  1. hallpass ledger checkpoint --pass PASS --output checkpoint-2026-11-20.json
     Keep it off this machine (another host, a ticket). It must be private.
  2. After any restore, before the next spend:
     hallpass ledger verify --pass PASS --checkpoint checkpoint.json
     exact or extended (exit 0): the ledger still holds that line.
     mismatch (exit 2): do not spend.
  3. For the next step (put back a newer copy, or adopt with --checkpoint
     to carry the loss):
     hallpass doctor --pass PASS --checkpoint checkpoint.json

Before the first spend there is nothing to checkpoint: it exits 2 (empty).
--output creates a new 0600 file and never overwrites one.
See also: witness, adoption.",
    },
    Topic {
        name: "archive",
        summary: "keeping the exact bytes of each reviewed pass",
        body: "\
An archive is a private directory holding the exact bytes of each pass
revision you reviewed, by digest, so an audit can replay each debit against
the revision that decided it.

  1. mkdir -m 700 approval-archive          (once)
  2. hallpass pass verify --pass PASS --signature PASS.sig \\
       --allowed-signers trusted_signers --principal owner@example.org \\
       --archive approval-archive           (signed: the usual way)
     or hallpass pass archive --pass PASS --archive approval-archive
  3. hallpass archive list --archive approval-archive
  4. hallpass archive get --archive approval-archive \"$digest\" --output old.toml

pass archive stores bytes only (provenance unsigned); an audit then reports
an approval-unverified gap for the debits under them. Never edit archived
bytes. Spends do not need an archive. A damaged archive is archive-corrupt.
See also: signatures, digest, targets.",
    },
    Topic {
        name: "signatures",
        summary: "the owner's SSH signature over the exact pass, and who to trust",
        body: "\
The owner signs the exact pass bytes with an SSH key:
  ssh-keygen -Y sign -n hallpass-approval-v1 -f KEY engagement.pass.toml
That writes engagement.pass.toml.sig.

  1. Keep your own trusted signers file (ssh-keygen's allowed signers
     format): it decides whose keys count. --principal decides who must
     have approved.
  2. hallpass pass verify --pass PASS --signature PASS.sig \\
       --allowed-signers trusted_signers --principal owner@example.org \\
       --archive approval-archive
  3. On result verified, pin the printed digest with spend --digest.
  4. After the run: hallpass audit receipts --pass PASS \\
       --archive approval-archive --allowed-signers trusted_signers \\
       --principal owner@example.org

A signature made with another namespace is wrong-namespace. A key outside
its valid-after/valid-before window is key-not-valid-at-time; --at TIME
checks as of the time the approval was first used. A trust line with *, ?
or ! matches by pattern and warns. An audit is complete only with
--allowed-signers and --principal.
See also: archive, digest, containment.",
    },
    Topic {
        name: "containment",
        summary: "reviewing a new revision: does it only narrow the old one?",
        body: "\
When a new revision of a pass arrives, compare it with the one you reviewed
before. pass diff reads both and authorizes neither.

  hallpass pass diff --pass new.toml --against reviewed.toml
  hallpass pass diff --pass new.toml --against reviewed.toml --containment \\
    --at 2026-11-20T09:00:00Z
  hallpass pass diff --pass new.toml --against reviewed.toml --budget-impact

--containment gives one verdict for the whole pass, at every instant:
contained (exit 0) means the new revision allows nothing the old one did not.
widened (exit 2) lists counterexamples (new endpoints) and loosenings: a
later window end, a higher ceiling, a dropped requirement, an un-revoke, a
changed owner, operator or reference. A renewal is always widened: a person
decides, and the owner's signature is the evidence.
--budget-impact compares the new ceilings with what the ledger has spent.
To get the old revision back: hallpass archive get --archive DIR \"$digest\".
See also: signatures, archive, revocation.",
    },
    Topic {
        name: "rehearsal",
        summary: "practice runs under a test clock, and going live after one",
        body: "\
A debug build honours HALLPASS_UNSAFE_TEST_CLOCK=RFC3339 as now, warns on
every command, and replies test_clock: true. A release build ignores it.
Every ledger line written under the test clock is marked a rehearsal, and
one ledger never mixes rehearsal and live lines (ledger-clock-mix).

To go live with a pass that was rehearsed:
  1. mv -n PASS.ledger PASS.ledger.rehearsal   (keep it)
  2. hallpass ledger adopt --pass PASS --preview \\
       --drop-rehearsal PASS.ledger.rehearsal
  3. Adopt with that preview's token: the live ledger carries nothing.
If it refuses, use a pass with a new id. --carry-rehearsal counts the
rehearsal units on purpose.

A caller must refuse test_clock: true for live work. To simulate a run
without any ledger write, use a scenario file instead:
  hallpass pass rehearse --pass PASS scenario.toml
Each [[step]] has an id, at and charges, and optional to and duration; the simulation reserves nothing.
See also: adoption, counters.",
    },
    Topic {
        name: "locks",
        summary: "waiting for another process that holds the ledger lock",
        body: "\
A command that writes the ledger takes the writer locks, and a read waits
while a writer holds the ledger lock. A command waits while another process
holds them, and after two seconds says which lock and which process.

  hallpass spend --pass PASS calls --to TARGET --lock-timeout-ms 5000
  hallpass doctor --pass PASS        (shows lock-held, with the holder)

With --lock-timeout-ms, a command that cannot get the locks in time fails
as lock-timeout and records nothing: do not send, and try again later. Give
a preflight (permits) a limit too, so a hung writer cannot stop every
worker. A writer that stopped while holding the lock (SIGSTOP, a hung disk,
a debugger) can be stopped to free it. Network file systems where flock is
unreliable are not supported.
See also: json.",
    },
    Topic {
        name: "json",
        summary: "calling hallpass from another tool: replies and exit codes",
        body: "\
Every command takes --json and writes one JSON object to stdout, with
command, result and warnings. Exit 0 is success, 2 a policy refusal or a
verification gap, 1 a usage, file or accounting error.

  hallpass --json help spend          (arguments, examples, workflow)
  hallpass --json spend --pass PASS calls --to TARGET --digest \"$digest\" \\
    --caller-ref run-42 --require-new-ref

  1. For a debit, require exit 0, result allowed, a positive seq, test_clock
     false. Read each cost in charges[] and each target in
     targets[], even when there is one.
  2. Refused: read refusal.code; nothing was recorded. Do not send.
  3. Error with error.recording recorded or uncertain, or no reply:
     do not retry; reconcile with ledger receipt and your run log.
  4. Show warnings to the operator; run doctor on trouble.
  5. spend --batch - answers once: send unit i only when the exit is 0 and
     units[i].seq is set. On exit 1, look up each caller_ref with ledger
     receipt before retrying.
A recorded debit is one object in spend, ledger show and ledger receipt:
receipt {caller_ref, targets[{target, name, label}]}, or null. targets[] in
spend and permits are the targets checked; receipt.targets, those kept.
Indices in a reply (refused_target, refused_unit) are zero-based; text
replies count from 1. pass_discovered: it found the pass itself.
Give literal addresses, write --pass=FILE, put -- before COUNTER, build no
command line through a shell, keep XDG_STATE_HOME stable.
See also: references, counters, locks.",
    },
];

/// The topic named `name`.
pub fn find(name: &str) -> Option<&'static Topic> {
    TOPICS.iter().find(|t| t.name == name)
}

/// The topic that explains an error or refusal code, if one does.
pub fn for_code(code: &str) -> Option<&'static str> {
    Some(match code {
        "not-yet-valid" | "expired" | "window-too-short" => "windows",
        "revoked" | "revoked-earlier" => "revocation",
        "embedded-ipv4"
        | "network-or-broadcast"
        | "address-not-listed"
        | "port-not-listed"
        | "name-required"
        | "name-not-listed"
        | "target-required" => "targets",
        "unknown-counter" | "required-counter-missing" | "ceiling-reached" => "counters",
        "duplicate-reference" | "reference-inconclusive" | "ledger-append-uncertain" => {
            "references"
        }
        "pass-changed" => "digest",
        "invalid-pass" => "pass-file",
        "lock-timeout" | "lock-held" => "locks",
        "ledger-corrupt" | "torn-line-counted" => "repair",
        "ledger-clock-mix" => "rehearsal",
        // A read-only command never names adopt: the witness topic says
        // when an adoption is the safe step.
        "ledger-missing"
        | "ledger-changed"
        | "ledger-unwitnessed"
        | "ledger-elsewhere"
        | "witness-unavailable"
        | "witness-not-updated" => "witness",
        "archive-corrupt" => "archive",
        "checkpoint-behind"
        | "checkpoint-empty"
        | "checkpoint-fork"
        | "checkpoint-contradicted"
        | "checkpoint-foreign" => "checkpoint",
        _ => return None,
    })
}

/// The `More:` line of a message: where the full text is (`how`, such as
/// "add --verbose for the full text"), and the topic of its code.
pub fn more(how: Option<&str>, code: Option<&str>) -> String {
    let topic = code.and_then(for_code);
    match (how, topic) {
        (Some(how), Some(topic)) => format!("More: {how}; `hallpass help {topic}`.\n"),
        (None, Some(topic)) => format!("More: `hallpass help {topic}`.\n"),
        (Some(how), None) => format!("More: {how}.\n"),
        (None, None) => String::new(),
    }
}

/// The most characters a default (short) message has.
pub const SHORT_LIMIT: usize = 600;

/// The `More:` line of a message whose text is not finished yet.
pub struct Later {
    /// Where the full text is, if anything was left out.
    pub how: Option<String>,
    /// The code whose topic to name.
    pub code: Option<&'static str>,
}

impl Later {
    /// Ends the finished `text` with the line, as [`end_with_more`] does.
    pub fn end(&self, text: &mut String) {
        end_with_more(text, self.how.as_deref(), self.code);
    }
}

/// Ends `text` with its `More:` line. Without --verbose the topic is left
/// out when it would make the message longer than [`SHORT_LIMIT`].
pub fn end_with_more(text: &mut String, how: Option<&str>, code: Option<&str>) {
    let line = more(how, code);
    if super::readable::verbose() || text.len() + line.len() <= SHORT_LIMIT {
        text.push_str(&line);
    } else {
        text.push_str(&more(how, None));
    }
}

/// The topic list for `hallpass help`: one line each.
pub fn list() -> String {
    let width = TOPICS.iter().map(|t| t.name.len()).max().unwrap_or(0);
    TOPICS
        .iter()
        .map(|t| format!("  {:<width$}  {}", t.name, t.summary))
        .collect::<Vec<_>>()
        .join("\n")
}
