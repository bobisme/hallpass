//! Discovery information shared by terminal help and machine-readable help.
use std::fmt::Write as _;

use clap::{CommandFactory as _, builder::ArgAction};
use serde_json::{Value, json};

use super::{Cli, Error, Format, OK, Output, cli_topics, error_output};

/// The quick reference: `hallpass tldr`, and the end of `hallpass --help`.
pub const TLDR: &str = include_str!("tldr.txt");

/// The last line of `hallpass -h`.
const SUMMARY_POINTER: &str = "Quick reference: hallpass tldr. Everything: hallpass --help.";

/// Where the global options sit in every page: after the command's own.
const GLOBAL_OPTIONS: &str = "Global options";

const EXITS: &str = "Exit codes\n  0  success\n  1  usage, file or accounting error (stderr says what was recorded)\n  2  refusal, verification mismatch, coverage gap or inconclusive evidence";

struct Guide {
    /// The first is shown by default; all with --verbose and in JSON.
    examples: &'static [&'static str],
    /// At most five steps, one per line, shown by default.
    steps: &'static str,
    /// The usual next command or step.
    next: &'static str,
    /// The concept topics behind this command.
    topics: &'static [&'static str],
    /// Every other detail, one per line: shown with --verbose and in JSON.
    detail: &'static str,
}

const fn g(
    examples: &'static [&'static str],
    steps: &'static str,
    next: &'static str,
    topics: &'static [&'static str],
    detail: &'static str,
) -> Guide {
    Guide {
        examples,
        steps,
        next,
        topics,
        detail,
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one declarative help entry per CLI command"
)]
fn guide(name: &str) -> Guide {
    match name {
        "hallpass" => g(
            &[
                "hallpass init engagement.pass.toml",
                "hallpass --format json help spend",
                "hallpass --format json check",
                "hallpass --format json status",
            ],
            "Write a template, then copy in the owner's written approval: hallpass init FILE\nFix each problem it lists, until none is left: hallpass check --pass FILE\nSee what the pass grants, and its digest: hallpass status --pass FILE\nBefore each unit of work: hallpass spend --pass FILE COUNTER --to ADDR:PORT/PROTO\nWhen anything is wrong, for the one next step: hallpass doctor --pass FILE",
            "hallpass help COMMAND, or hallpass help TOPIC",
            &[],
            "Use permits for a read-only decision, or spend --to to check and debit together.\nIn JSON, inspect command, result and the exit code.",
        ),
        "pass" => g(
            &[
                "hallpass pass digest",
                "hallpass pass diff --pass proposed.pass.toml --against reviewed.pass.toml",
            ],
            "Use these verbs on the approval itself, before and after the owner signs it.\nEach verb takes --pass PASS, or finds the one *.pass.toml in this directory.",
            "one verb's arguments and example, such as hallpass pass diff --help",
            &["pass-file", "signatures", "containment"],
            "",
        ),
        "ledger" => g(
            &["hallpass ledger show", "hallpass ledger adopt --preview"],
            "Use these verbs on the spend record beside a pass: to read it, and to recover it.\nWhen something is wrong, run hallpass doctor --pass PASS first: it names the one verb to run, with the real paths.",
            "one verb's arguments and example, such as hallpass ledger adopt --help",
            &["witness", "adoption", "references"],
            "Each verb takes --pass PASS, or finds the one *.pass.toml in this directory.",
        ),
        "audit" => g(
            &[
                "hallpass audit receipts --archive approval-archive --allowed-signers trusted_signers --principal owner@example.org",
                "hallpass audit manifest manifest.json",
            ],
            "Use these verbs after a run, to check what the ledger recorded against the archived passes and your own records.\nThe audits are accounting evidence, not proof of external work.",
            "one verb's arguments and example, such as hallpass audit receipts --help",
            &["archive", "signatures"],
            "Each verb takes --pass PASS, or finds the one *.pass.toml in this directory; the archive verbs also take --archive DIR.",
        ),
        "archive" => g(
            &[
                "hallpass archive list --archive approval-archive",
                "hallpass archive get --archive approval-archive \"$digest\"",
            ],
            "Use these verbs on an archive directory that hallpass pass archive or hallpass pass verify --archive filled.\nlist shows each retained revision; get prints one by its full digest.",
            "one verb's arguments and example, such as hallpass archive get --help",
            &["archive"],
            "",
        ),
        "archive list" => g(
            &[
                "hallpass archive list --archive approval-archive",
                "hallpass --format json archive list --archive approval-archive --pass-id example-2026-11",
            ],
            "Read each digest, its pass_id and its provenance (unsigned or signature-recorded).\nWith --pass-id, only that pass's revisions are listed.",
            "one revision's bytes: hallpass archive get --archive DIR DIGEST",
            &["archive"],
            "pass_id is null when the bytes are not a valid pass; a signature record names its principal.\nIt reads only: it verifies each revision's bytes against its digest, not its signature (the audits do that).\nA damaged archive exits 1.",
        ),
        "help" => g(
            &[
                "hallpass help spend",
                "hallpass help witness",
                "hallpass help permits --format json",
            ],
            "The commands, the topics and the exit codes: hallpass help\nOne command, such as ledger adopt: hallpass help ledger adopt\nOne idea, such as the witness: hallpass help witness",
            "add --verbose to any help for every option and detail",
            &[],
            "Help reads no engagement files.\nJSON help has the full text of every page.",
        ),
        "tldr" => g(
            &["hallpass tldr"],
            "Print the commands to copy, the rule for callers and the values.\nIn JSON, read text.",
            "hallpass help COMMAND, or hallpass help topics",
            &[],
            "",
        ),
        "version" => g(
            &["hallpass version --format json"],
            "Record the version with integration diagnostics.",
            "to see the installed interface: hallpass help",
            &[],
            "",
        ),
        "init" => g(
            &["hallpass init engagement.pass.toml"],
            "Choose a new file; init never overwrites one.\nFill in the owner's written approval: every key in the template says what it takes.\nSet the approved totals under [ceilings].",
            "hallpass check",
            &["pass-file"],
            "If each debit must include a destination or specific counters, uncomment require_target_v1 or required_counters_v1 in the template.\nThe template has no destination, so it permits nothing until it is filled in.",
        ),
        "check" => g(
            &["hallpass check"],
            "Correct each problem's field from the owner's approval, then run check again.\nRead the warnings: they do not make the pass invalid, but may point at a typo.",
            "hallpass status",
            &["pass-file", "windows"],
            "A window-too-long, window-ended or window-starts-far-ahead warning means the window may be a typo (check judges it by the clock, or the test clock in a debug build).\nA name-restriction-overlap warning means another destination allows the same addresses without names, so run pass lint for details.\nThe pass stays valid and check exits 0.\nAfter validation, use status to inspect the live window, balances and witness.",
        ),
        "pass rehearse" => g(
            &[
                "# scenario.toml, then: hallpass pass rehearse scenario.toml\nversion = 1\n[[step]]\nid = \"first\"\nat = \"2026-11-20T09:00:00Z\"\nduration = 20\nto = \"192.0.2.10:5060/udp\"\ncharges = [{ counter = \"calls\", n = 1 }]\n[[step]]\nid = \"second\"\nat = \"2026-11-20T09:01:00Z\"\nto = [\"192.0.2.10:5060/udp\", \"192.0.2.10:10000/udp\"]\ncharges = [{ counter = \"calls\", n = 1 }]",
                "hallpass --format json pass rehearse scenario.toml",
            ],
            "Write a version 1 TOML scenario: each [[step]] has a unique id, an RFC 3339 at (a TOML datetime, or quoted) and charges = [{counter = 'calls', n = 1}].\nAdd to for the targets: one ADDR:PORT/PROTO[@NAME] string or an array, checked in order, as in pass test.\nRead starting_spent, steps[].balances and stopped_at; exit 2 marks the first simulated refusal.\nA simulation reserves nothing.",
            "for each actual unit: hallpass spend --pass PASS COUNTER --to ADDR:PORT/PROTO",
            &["counters", "rehearsal"],
            "Optional duration is in seconds. name sets the host name for a single to target; with several, write @NAME after each address.\nAn unknown key is refused, and the message lists the allowed keys: id, at, to, name, duration, charges.",
        ),
        "pass capacity" => g(
            &[
                "hallpass pass capacity --charge calls=1 --to 192.0.2.10:5060/udp",
                "hallpass --format json pass capacity --charge requests=1 --charge bytes=24 --to 192.0.2.10:443/tcp@app.example.org",
            ],
            "Supply the same costs, ordered targets, duration and digest as one spend.\nOn exit 0 read units, limiting_counters and counters[].remaining_after.",
            "for each live unit: hallpass spend --pass PASS COUNTER --to ADDR:PORT/PROTO",
            &["counters"],
            "A valid unit can have units=0 with a budget unit_refusal.\nExit 2 reports invalid policy with no usable count.\nThe result is a budget snapshot. Each live unit still needs a successful spend.",
        ),
        "status" => g(
            &["hallpass status"],
            "Review the owner, literal destinations, window, ceilings and warnings.\nSave the digest it prints: give it to permits --digest and spend --digest.",
            "hallpass spend COUNTER --to ADDR:PORT/PROTO --digest DIGEST",
            &["windows", "digest", "witness"],
            "A valid window alone grants no target or debit.\nA pass id made by pass id is shown as hp1- and its first 16 digits; add --verbose, or use --format json, for the whole id.",
        ),
        "doctor" => g(
            &[
                "hallpass doctor",
                "hallpass --format json doctor --archive approvals",
            ],
            "Run this first when anything goes wrong, and before recovering.\nRead the verdict (healthy, needs-action or blocked) and the one Next command.\nRun Next, then doctor again, until the verdict is healthy, or Next is no command: then decide what doctor asks.",
            "the command doctor names, with the real paths",
            &["witness", "adoption", "repair"],
            "Read problem: the error or refusal code a spend would fail with, or null.\nRead next (the one command to run, as an argv array with real paths, or null) and next_step (what to do, in words).\nRead findings: other {code, message} rows.\nDoctor changes nothing in the pass, the ledger or the witness: next can be a chmod, an mv, a repair or an adoption, which carries the token doctor computed; an adoption also needs your --reason.\nIt never names adopt while the ledger may be intact elsewhere.\nWith --checkpoint CHECKPOINT it also compares the ledger with a retained checkpoint, as ledger verify does: a ledger behind it (checkpoint-behind), another history (checkpoint-fork) or a checkpoint whose totals, line hashes or latest time its lines contradict (checkpoint-contradicted) blocks.\nA lock another process holds now is needs-action, shown as `lock-held` in the text, with the holder when known; a hung writer can be stopped to free it.\nThe text is short; add --verbose for the details and the other findings.\nHealthy exits 0, needs-action and blocked exit 2, and a pass path, archive directory or checkpoint it cannot read exits 1.",
        ),
        "permits" => g(
            &[
                "hallpass permits --to 192.0.2.10:5060/udp",
                "hallpass --format json permits --to 192.0.2.10:5060/udp --duration 30",
                "hallpass --format json permits --pass web.pass.toml --to '[2001:db8::10]:443/tcp@app.example.org' --digest \"$digest\"",
            ],
            "Ask about every literal endpoint the work sends to; repeat --to for each endpoint of one unit.\nGive the digest from the reviewed pass with --digest.\nRead result and refusal.code. permits records nothing.",
            "at the first send of a counted unit: hallpass spend --pass PASS COUNTER --to ADDR:PORT/PROTO",
            &["targets", "windows"],
            "",
        ),
        "spend" => g(
            &[
                "hallpass spend calls --to 192.0.2.10:5060/udp",
                "hallpass --format json spend calls --to 192.0.2.10:5060/udp --dry-run",
                "hallpass --format json spend --charge calls=1 --charge bytes=100 --to 192.0.2.10:5060/udp --duration 30 --digest \"$digest\"",
                "hallpass --format json spend --charge requests=1 --charge bytes=24 --to 192.0.2.10:443/tcp@app.example.org --dry-run",
                "hallpass --format json spend calls --to 192.0.2.10:5060/udp --caller-ref batch-42 --require-new-ref --digest \"$digest\"",
                "hallpass --format json spend --batch - --digest \"$digest\" <<'EOF'\n{\"charges\":[{\"counter\":\"calls\",\"n\":1}],\"to\":\"192.0.2.10:5060/udp\",\"caller_ref\":\"run-7/unit-1\"}\n{\"charges\":[{\"counter\":\"calls\",\"n\":2}],\"to\":[\"192.0.2.10:5060/udp\"],\"caller_ref\":\"run-7/unit-2\",\"note\":\"retry of unit 2\"}\nEOF",
            ],
            "Spend at the first send of each unit: give COUNTER (with --n) or repeat --charge COUNTER=N, and --to for each endpoint.\nPin the reviewed pass with --digest; preview with --dry-run, which reserves nothing.\nRequire exit 0 and RECORDED (in JSON, result=allowed and a positive seq). A refusal records nothing: do not send.\nFor many units, --batch FILE (or - for standard input) reads one JSON unit per line and records all or none; send unit i only when units[i].seq is set.",
            "hallpass ledger show",
            &["counters", "targets", "references"],
            "Read require_target from check or status. When true, supply --to for every debit: a targetless request returns refusal.code=target-required.\nWhen false, a debit without --to checks no destination and has a warning that says so.\nThe ledger keeps every checked target; audit receipts replay them. A debit without --to keeps none.\nUse --caller-ref with --require-new-ref to deny duplicates under the writer locks.\nIn JSON, require exit 0, command=spend, result=allowed, a positive seq, test_clock=false and a reply matching the request.\nOn duplicate-reference, reconcile reference_evidence.sequences (and reconciled_at, the reference reconciliations that list it) with your run record and receipt.\nAfter an adoption that may have lost lines, reference-inconclusive lasts until ledger references records the references from your run records.\nAfter a lost reply, uncertain error or reference-inconclusive refusal, reconcile with the ledger and your run record before retrying.\nMany units at once: --batch FILE, or --batch - for standard input, reads one JSON object per line. Each unit has \"charges\" (a list of {\"counter\", \"n\"}) and its own \"caller_ref\"; \"to\" (one ADDR:PORT/PROTO[@NAME] or a list) and \"note\" are optional. Blank lines are skipped; an unknown key is refused with the allowed keys, and an error names the line. At most 1024 units, 16 KiB a line, 4 MiB in all.\nThe whole batch is all or none, in one ledger line. --pass, --digest, --duration and --lock-timeout-ms apply to every unit; --batch cannot be combined with COUNTER, --n, --charge, --to, --name, --caller-ref, --require-new-ref, --dry-run or --note. Every unit's new reference is required, and its targets are kept in its receipt.\nOne reply: RECORDED with the ledger entries and per-counter totals, or REFUSED naming the first refused unit (refused_unit; nothing is recorded). In JSON, read units[] (caller_ref, seq, charges, targets, receipt) and charges[] (the totals).\nSend unit i only when the exit is 0 and units[i].seq is set. On exit 1, send nothing and look up each caller_ref with ledger receipt before retrying.",
        ),
        "pass digest" => g(
            &["hallpass pass digest"],
            "Read the digest of the reviewed bytes and give that exact value to permits --digest or spend --digest.\nA changed pass requires fresh review.",
            "hallpass spend COUNTER --digest DIGEST",
            &["digest"],
            "",
        ),
        "ledger show" => g(
            &[
                "hallpass ledger show",
                "hallpass --format json ledger show --counter calls",
                "hallpass --format json ledger show --tail 20",
            ],
            "Read the verified entries, totals and witness status.\n--tail N shows the last N entries and --since SEQ the entries from SEQ; totals stay for the whole ledger.",
            "after a lost reply: hallpass ledger receipt --pass PASS --caller-ref REF",
            &["witness", "references"],
            "--tail and --since together give the intersection (since first, then the last N of those), and both apply after --counter.\nThe whole chain is verified first, a tampered earlier line still fails, and totals stay for the whole ledger.\nA slice sets shown to {from, to, of} (null when unsliced); --tail 0 and a --since past the end show no entries.\nReconcile an uncertain spend with your run record before considering a retry.",
        ),
        "pass archive" => g(
            &[
                "hallpass pass archive --archive approval-archive",
                "mkdir -m 700 approval-archive",
            ],
            "Create a private directory once (mkdir -m 700 approval-archive).\nArchive each reviewed revision there and save its digest.",
            "to recover the exact approved text: hallpass archive get --archive approval-archive DIGEST",
            &["archive", "signatures"],
            "pass archive stores bytes only and reports provenance: unsigned, or signature-recorded when pass verify --archive already recorded a signature for these bytes (that record is kept).\nThe audits are complete only when run with --allowed-signers and --principal, and every revision's recorded signature verifies again for a principal named.",
        ),
        "archive get" => g(
            &[
                "hallpass archive get --archive approval-archive \"$digest\" --output reviewed.toml",
                "hallpass --format json archive get --archive approval-archive \"$digest\"",
            ],
            "Give the full digest from pass archive or a ledger entry.\nTo keep the bytes as a file, use --output FILE: a new file with mode 0600.",
            "hallpass pass diff --against reviewed.toml",
            &["archive"],
            "Read bytes for the exact pass text.\n--output refuses an existing file or a link.\nRedirecting --format text output makes a file with your umask's mode, which pass diff and pass archive refuse when group or others can write it.",
        ),
        "pass verify" => g(
            &[
                "hallpass pass verify --signature engagement.pass.toml.sig --allowed-signers trusted_signers --principal owner@example.org --archive approval-archive",
                "hallpass --format json pass verify --signature engagement.pass.toml.sig --allowed-signers trusted_signers --principal owner@example.org",
                "hallpass --format json pass verify --signature engagement.pass.toml.sig --allowed-signers trusted_signers --principal owner@example.org --at 2026-11-20T09:00:00Z",
            ],
            "The owner signs the exact pass bytes: ssh-keygen -Y sign -n hallpass-approval-v1 -f KEY PASS writes PASS.sig.\nGive your own trusted signers file and the owner's principal, chosen independently.\nWith --archive, the verified bytes and the signature record are kept.\nOn exit 0 and result=verified, pin the returned digest.",
            "hallpass spend COUNTER --digest DIGEST",
            &["signatures", "archive"],
            "A signature made with another namespace is refused as wrong-namespace.\nThe signer key's valid-after and valid-before window in the trusted signers file is checked as of now; --at TIME checks as of the time the approval was first used.\nA key outside its window is unverified with reason key-not-valid-at-time.\nWith --archive, the verified bytes, the signature and a record of the principal and trust file digest are kept after success, and provenance is signature-recorded.\nAn earlier, different record for the same bytes is kept, with a warning; when it names another principal, provenance is signature-not-stored and the exit status is 2, because this signature was not stored.\nThe reply names the signing key's fingerprint as key.\nprincipal_match says how the trust file matched the principal: named, certificate, or pattern for a line whose principals use *, ? or ! (a warning unless --allow-pattern-principals).\n--signer-key FINGERPRINT requires that key, else the reason is signer-key-mismatch.\nKeep the trust file and expected principal separately: the audits verify the signatures again only with --allowed-signers and --principal.\nThose live operations check current policy.",
        ),
        "pass diff" => g(
            &[
                "hallpass pass diff --pass proposed.pass.toml --against reviewed.pass.toml",
                "hallpass --format json pass diff --pass proposed.toml --against current.toml --budget-impact",
                "hallpass --format json pass diff --pass proposed.toml --against current.toml --containment --at 2026-11-20T09:00:00Z",
                "hallpass --format json pass diff --pass proposed.pass.toml --against reviewed.pass.toml --examples --at 2026-11-20T09:00:00Z",
            ],
            "Read review_required, the changes and the destination order.\nFor one verdict, add --containment --at TIME: only contained (nothing new allowed, at any instant) exits 0.\nTo see newly allowed and newly refused requests, add --examples --at TIME.\nTo compare the ceilings with what the live ledger has spent, add --budget-impact.",
            "the owner signs the reviewed revision, then hallpass pass verify",
            &["containment", "archive"],
            "When the digests differ and same_declared_fields is true, text_changes says what differs (comments, layout or value-spelling).\ncomment_changes lists each comment only one file has; comments are signed and digested like every other byte.\nFor replayable decision changes, supply --examples with an explicit offset timestamp.\nInspect examples.rows (newly allowed first) and truncated; refusal-code-only changes are counted, and listed with --refusal-changes.\nRows with bypasses_names_of come first: NEW allows them, without a name or with an unlisted one, through a nameless destination it adds or changes, although the named destination restricts that address and port to names.\nFor a containment verdict, use --containment --at: the verdict holds at every instant, and --at only chooses where counterexamples are replayed.\nThe verdict covers the whole pass; containment.endpoint_result is the endpoint proof alone.\ncontainment.loosenings lists each later window end, earlier window start, higher or newly spendable ceiling, ceiling replaced under a new name (counter-substitution), dropped required counter or require_target, un-revoke, and changed approver, operator or approval reference.\nOnly contained exits 0 in this mode.\nThe endpoint proof compares the destination rules without a window; the window and revocation are loosenings of their own.\nA revoked NEW admits nothing at any instant and is contained (new-admits-nothing).\nCounterexamples are replayed at --at when NEW's window holds it, otherwise at its start (containment.replayed_at), with OLD under NEW's window.\nwidened means something other than the endpoints loosens.\nAn expansion lists up to eight counterexamples, each in a widened class no earlier one is in: a NEW destination and port range no single OLD destination covers, an IPv4 network or broadcast address of OLD with each NEW destination and port range that opens it there, or a bypassed names list (unnamed and with an unlisted name, listed first).\nmore_counterexamples is true when the list is not empty and a widened class has no counterexample in it (a class may hold no new allowance), the eight are not enough, or a work limit leaves the classes unknown.\nmore_counterexamples false with a non-empty list means every widened class has one. An empty sample cannot establish policy equivalence.\n--budget-impact compares both ceilings against the live ledger: the one beside NEW, else the one beside OLD, else the intact live ledger the witness names (ledger_source live).\nIf that ledger has no pass file beside it, give the live pass as OLD.\nInspect budget_impact.ledger, ledger_source, over_proposed and counter_substitution, even on exit 0.\nA different approval ID makes the projection inapplicable (exit 2).",
        ),
        "pass coverage" => g(
            &["hallpass pass coverage --can endpoints --can live-window --can charge:calls"],
            "Declare each feature your consumer implements with --can.\nExit 0 (covered) or exit 2 with findings (gaps).",
            "for each live request: hallpass spend --pass PASS COUNTER --to ADDR:PORT/PROTO",
            &["targets", "counters"],
            "Supply --can names when it checks the application name.\nSupply --can target-on-every-debit when it sends a checked target on every debit and repeat --can charge:COUNTER for every budget it charges.\nUse --can none for an empty profile.\nExit 0 (covered) describes declared features.",
        ),
        "pass lint" => g(
            &["hallpass pass lint", "hallpass pass lint --strict"],
            "Read the findings: overlapping destination names and ports, destinations that grant more than 1024 ports (wide-port-grant), and hosts on a network's edge.\nEach finding has a severity: warning or note.\nWithout --strict, lint is advisory and exits 0 with findings. With --strict it exits 2 when any finding is a warning; notes never fail.",
            "ask the owner about each finding, then hallpass check",
            &["targets"],
            "truncated is true when overlaps were omitted. Read the warnings too. JSON: strict, failing_findings and result (findings when --strict fails).\nwarning: name-restriction-overlap that admits a request without a name, and not acknowledged by the owner; host-on-network-edge.\nnote: name-restriction-overlap that is inactive or acknowledged, and wide-port-grant.",
        ),
        "pass test" => g(
            &[
                "# owner-suite.toml, then: hallpass pass test owner-suite.toml\nversion = 1\n[[case]]\nid = \"udp-allowed\"\nat = 2026-11-20T09:00:00Z\nto = \"192.0.2.10:5060/udp\"\nduration = 60\nexpected = \"allowed\"\n[[case]]\nid = \"other-address\"\nat = 2026-11-20T09:00:00Z\nto = [\"192.0.2.10:5060/udp\", \"192.0.2.11:5060/udp\"]\nexpected = \"address-not-listed\"",
                "hallpass --format json pass test owner-suite.toml --strength",
            ],
            "Write a suite: each [[case]] has id, at, to and expected, with optional name and duration.\nto is one ADDR:PORT/PROTO[@NAME] string or an array checked in order; the first refusal is the actual code.\nexpected is allowed or a refusal code, such as address-not-listed or expired.\nAll evaluations are offline; a failed case exits 2.",
            "add --strength to find restrictions the suite does not protect",
            &["targets", "windows"],
            "The refusal codes a case can expect: not-yet-valid, expired, revoked, window-too-short, embedded-ipv4, network-or-broadcast, address-not-listed, port-not-listed, name-required, name-not-listed, unknown-counter, ceiling-reached or pass-changed. Any other value is refused, with the nearest code as a suggestion.\n--strength evaluates the baseline, then bounded in-memory copies with destination names removed, an adjacent valid port added, a network widened by one bit, the other transport added, or the window moved one second wider.\nMutations that cannot be observed or would not validate, such as ceilings, are reported as skipped.\nInspect mutation_strength.mutations and first_distinguishing_case.\nSurvivors and partial analysis exit 2; survivors are review prompts.",
        ),
        "pass id" => g(
            &["hallpass pass id --owner 'Example Corp' --reference 'approval-42'"],
            "Use the id in every revision of the same written approval.\nPreserve the owner and reference strings exactly.",
            "put the id in the pass, then hallpass check",
            &["pass-file"],
            "They follow the rules of approval.owner and approval.reference: an owner or reference a pass could not hold, such as one with a zero-width or no-break space, is a usage error that names the field and the character, and no id is printed.\nDistinct approvals need distinct identities and budgets.",
        ),
        _ => history_guide(name),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one declarative help entry per CLI command"
)]
fn history_guide(name: &str) -> Guide {
    match name {
        "ledger receipt" => g(
            &["hallpass ledger receipt --caller-ref run-42"],
            "After a lost spend reply, give the exact reference from your durable run record.\nfound exits 0: compare the sequences, digests, charges and retained targets.\nabsent or ambiguous exits 2: reconcile with your run record before retrying.",
            "record the ledger sequence in your run record",
            &["references"],
            "A receipt records a debit and cannot establish that the external action occurred.",
        ),
        "audit receipts" => g(
            &[
                "hallpass audit receipts --archive approval-archive --allowed-signers trusted_signers --principal owner@example.org",
                "hallpass --format json audit receipts --archive approval-archive --allowed-signers trusted_signers --principal owner@example.org --principal owner@example.net",
            ],
            "Before the run, archive each revision with pass verify --archive and spend with --to.\nGive your own trusted signers file (whose keys count) and the owner's principal (who must have approved).\nRead mismatches, gaps, revisions and signatures: complete exits 0; incomplete or mismatch exits 2.",
            "with the same arguments: hallpass audit charges",
            &["signatures", "archive", "targets"],
            "The audit runs ssh-keygen -Y verify again for each recorded signature over the archived bytes, once per digest and principal until one verifies; repeat --principal for an owner with several.\nSignatures are checked as of the time the revision was first used (--signatures-as-of now for the current time).\nReplay retained endpoints at their recorded instant, then inspect mismatches, gaps, revisions, signatures and the independent witness status.\nComplete exits 0 only when every revision used is signature-verified for a principal named, so never without --allowed-signers and --principal.\nA signature record alone is signature-recorded with a signature-not-reverified gap; one verified only for the principal its record names is a signer-not-pinned gap.\nEach verified revision names its signer_key from this audit's own verification.\nA key the trust file holds for the principal only on a pattern line (*, ? or !) is a signer-matched-by-pattern gap unless --allow-pattern-principals.\nA rejected signature is a signature-rejected gap with a reason, such as key-not-valid-at-time for a key outside its valid-after or valid-before window.\nA revision without a record is an approval-unverified gap.\nA revision archived before a pass rule it breaks is a revision-unparsable gap, and its signature is still verified.\nNever edit archived bytes: re-run the audit with the hallpass version that recorded the work, or accept the gap.\nA damaged input, an unreadable trusted signers file, or an ssh-keygen that cannot run when a recorded signature needs verifying exits 1.",
        ),
        "audit charges" => g(
            &[
                "hallpass audit charges --archive approval-archive --allowed-signers trusted_signers --principal owner@example.org",
                "hallpass --format json audit charges --archive approval-archive --allowed-signers trusted_signers --principal owner@example.org",
            ],
            "Replay each recorded charge against its archived revision and earlier totals.\nGive your own trusted signers file and the owner's principal, as for audit receipts.\nRead mismatches, gaps and revisions: complete exits 0.",
            "to compare with your own run records: hallpass audit manifest",
            &["signatures", "archive", "counters"],
            "Mismatches and gaps can coexist; carry is not an original debit.\nInspect revisions for each digest used, with its first and last sequence, first use, verification time and provenance; complete needs every one signature-verified for a principal named, so never without --allowed-signers and --principal.\nThe witness is reported separately.\nThis checks accounting, not external work or endpoints.",
        ),
        "audit manifest" => g(
            &[
                "hallpass audit manifest manifest.json",
                "hallpass --format json audit manifest manifest.json",
                "hallpass audit manifest --complete manifest.json",
            ],
            "Write a manifest of the units you expected: {\"version\": 1, \"pass_id\": ID, \"units\": [{\"caller_ref\": REF, \"digest\": DIGEST, \"charges\": [{\"counter\": \"requests\", \"n\": 1}]}]}.\nAdd \"targets\": [{\"target\": \"192.0.2.10:443/tcp\", \"name\": \"app.example.com\"}] to a unit to require recorded targets.\nRead rows[].differences; a complete match exits 0, a discrepancy exits 2.\nThe report always says how many ledger entries the manifest does not cover (uncovered); add --complete to exit 2 when there are any.",
            "reconcile each row that differs with your run record, and each uncovered entry",
            &["references"],
            "Rows keep manifest order. References must be distinct, charges positive and unique by counter, and optional targets canonical and ordered.\nThe manifest is limited to 1,048,576 bytes and 1,024 rows.\nEach entry of rows[].differences names a field that differs (digest, charge.COUNTER, targets.count, target[n] or name[n]), the candidate sequence, the manifest value (expected) and the ledger value (recorded); null means that side has none.\nMissing or duplicate references and mismatched or unrecorded details exit 2; invalid input or history exits 1.\nThis is accounting evidence, not proof of external work.",
        ),
        "ledger backups" => g(
            &[
                "hallpass ledger backups backup-a.ledger backup-b.ledger",
                "hallpass --format json ledger backups --ancestry backup-a.ledger backup-b.ledger",
            ],
            "Give up to 32 candidate ledger files and the pass whose witness to compare with.\nRead each verified tip, relation and tip_group, then the assessment.\nWith --ancestry, successive backups are told apart from competing branches.",
            "put the chosen copy back beside the pass, then hallpass doctor",
            &["witness", "checkpoint"],
            "By default distinct extensions are ambiguous.\nWith --ancestry, verified prefix links and maximal groups distinguish successive backups from competing branches.\nCandidates that extend, equal or lie behind the witness are compared (read-only; the assessment does not change), so empty prefix_links does not mean the backups are unrelated.\nRecheck the chosen file after restoration.\nPer-file input failures exit 1, preserving other rows.",
        ),
        "ledger checkpoint" => g(
            &["hallpass ledger checkpoint --output checkpoint-2026-11-20.json"],
            "After a ledger exists, export a checkpoint and keep it apart from this machine.\n--output creates a new 0600 file and never overwrites one.",
            "after any restore: hallpass ledger verify --pass PASS --checkpoint FILE",
            &["checkpoint"],
            "Before the first spend it exits 2 with result empty and exports nothing.\nJSON witness.relation says matches, lags or absent.",
        ),
        "ledger verify" => g(
            &[
                "hallpass ledger verify --checkpoint checkpoint.json",
                "hallpass --format json ledger verify --checkpoint checkpoint.json --ledger backup.ledger",
            ],
            "Give the pass and a checkpoint you kept apart; --ledger FILE checks another copy, such as a backup.\nexact or extended exits 0; mismatch exits 2: do not spend.",
            "on mismatch: hallpass doctor --pass PASS --checkpoint FILE",
            &["checkpoint"],
            "Missing or damaged input exits 1.",
        ),
        "ledger adopt" => g(
            &[
                "hallpass ledger adopt --preview",
                "hallpass ledger adopt --reason 'restored from backup' --token \"$token\"",
            ],
            "Run hallpass doctor first: adopt only when it names this step.\nPreview: read case, present, carry, totals and warnings.\nRecord it with the preview's token and a reason; a stale token needs a new preview.",
            "hallpass status",
            &["adoption", "witness", "rehearsal"],
            "An adoption that carries totals leaves later --require-new-ref spends reference-inconclusive until ledger references records the references that may be in the lost lines.\nAn appended adoption still counts after a witness update failure.\nA ledger intact where the witness last saw it is not adopted (ledger-elsewhere): replace that pass file's content instead.\nWhen the witness shows a rehearsal (every entry it counts was recorded under a test clock), an adoption on the real clock is refused until you choose:\n--drop-rehearsal FILE carries nothing once FILE, the rehearsal ledger moved aside, proves the rehearsal; --carry-rehearsal carries the rehearsal units.\nAfter the ledger and the state directory were both restored from an older copy, --checkpoint CHECKPOINT carries, per counter, what a retained checkpoint records beyond the ledger, when it shows the ledger is behind it.\nIt never lowers a count, and its totals are only as trustworthy as the place you kept it.",
        ),
        "ledger repair" => g(
            &[
                "hallpass ledger repair --drop-torn-tail --preview",
                "hallpass --format json ledger repair --drop-torn-tail --token \"$token\"",
                "hallpass --format json ledger repair --restore-final-newline --preview",
                "hallpass --format json ledger repair --drop-blank-tail --preview",
            ],
            "Use this when a command fails ledger-corrupt because the last line is cut short, holds only NUL bytes, or has blank lines after it.\nPreview: review seq, witness_seq and removed_bytes.\nRun it again with the preview's token; the removed bytes are kept in the file named by copy.",
            "hallpass doctor",
            &["repair", "witness"],
            "The preview checks that every complete line verifies, that the witness recorded one of them, and that the cut-short bytes start the next line hallpass would write.\nIf the cut-short last line is whole and the witness recorded it, --drop-torn-tail refuses; --restore-final-newline (same preview and --token flow) adds the missing line end and drops nothing.\nIf the witness counted a cut-short line that is not whole, --drop-torn-tail refuses as torn-line-counted. With no backup, --drop-torn-tail --counted (same flow) removes it, and an adoption in place (hallpass ledger adopt --pass PASS --preview) then keeps the complete lines as receipts and carries the counted line from the witness.\nIf empty lines were added after the last line (for example by `echo >> ledger`) and the witness recorded that last line, --drop-blank-tail (same flow) removes them.\nAny other damage is refused: restore the ledger from a backup instead.",
        ),
        "ledger references" => g(
            &[
                "hallpass ledger references --adoption 1 --references lost-references.json --reason 'every reference in the run journals of shift 17'",
                "hallpass --format json ledger show",
            ],
            "Use this after an adoption that may have lost lines, when guarded spends are refused as reference-inconclusive.\nRead unreconciled_adoption from ledger show.\nList every caller reference your run records used on this pass in {\"version\": 1, \"pass_id\": ID, \"references\": [...]}, and give a reason.",
            "spend again with --require-new-ref",
            &["references", "adoption"],
            "A listed reference is then refused as duplicate-reference; any other is checked against the ledger.\nA reference left off the list is accepted as new, so list every reference your run records used on this pass.\nAnother adoption that may lose lines needs its own reconciliation.\nA reconciliation permits nothing and changes no count.",
        ),
        _ => unreachable!("missing help for {name}"),
    }
}

/// The lines of a step list or detail text.
fn lines(text: &str) -> Vec<&str> {
    text.lines().filter(|l| !l.is_empty()).collect()
}

/// The workflow as one paragraph, for JSON: the steps and every detail,
/// joined by spaces.
fn paragraph(info: &Guide) -> String {
    lines(info.steps)
        .into_iter()
        .chain(lines(info.detail))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The steps as a numbered list, one step per line.
fn numbered(steps: &str) -> String {
    lines(steps)
        .iter()
        .enumerate()
        .map(|(n, step)| format!("  {}. {step}", n + 1))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Each example with its later lines indented to sit under the first, so a
/// multi-line example (a TOML file) reads as one block.
fn indented(examples: &[&str]) -> Vec<String> {
    examples
        .iter()
        .map(|example| example.replace('\n', "\n  "))
        .collect()
}

/// The text after the options: an example, the steps, the next step and
/// the topics; with --verbose, every example and detail too.
fn after_help(path: &str, info: &Guide, verbose: bool) -> String {
    let root = path == "hallpass";
    let mut out = if verbose {
        format!("Examples\n  {}\n\n", indented(info.examples).join("\n  "))
    } else if root {
        // The steps name the commands; an example would repeat one.
        String::new()
    } else {
        format!(
            "Example\n  {}\n\n",
            indented(&info.examples[..info.examples.len().min(1)]).join("")
        )
    };
    if root {
        // The quick reference replaces the steps, the topic names and the exit codes.
        out.push_str(TLDR.trim_end());
    } else {
        let _ = write!(out, "Steps\n{}", numbered(info.steps));
    }
    if verbose && !info.detail.is_empty() {
        out.push_str("\n\nDetails");
        for line in lines(info.detail) {
            let _ = write!(out, "\n  - {line}");
        }
    }
    if root {
        if verbose {
            let _ = write!(
                out,
                "\n\nTopics (hallpass help TOPIC)\n{}",
                cli_topics::list()
            );
        }
        out.push_str(
            "\n\nMore: hallpass help COMMAND for one command; hallpass help topics lists the concepts.",
        );
        if !verbose {
            out.push_str(" Add --verbose for every detail.");
        }
        return out;
    }
    let _ = write!(out, "\n\nNext: {}", info.next);
    let topics = info
        .topics
        .iter()
        .map(|t| format!("hallpass help {t}"))
        .collect::<Vec<_>>()
        .join(", ");
    match (topics.is_empty(), verbose) {
        (false, false) => {
            let _ = write!(out, "\nMore: {topics}; add --verbose for every detail.");
        }
        (false, true) => {
            let _ = write!(out, "\nMore: {topics}.");
        }
        (true, false) => out.push_str("\nMore: add --verbose for every detail."),
        (true, true) => {}
    }
    if verbose {
        let _ = write!(out, "\n\n{EXITS}");
    }
    out
}

/// The first sentence of a help text, without its full stop.
fn first_sentence(text: &str) -> Option<String> {
    let steps = super::readable::steps(text);
    (steps.len() > 1).then(|| steps[0].trim_end_matches('.').to_owned())
}

/// An argument's help without --verbose: its first sentence.
fn short_arg(arg: clap::Arg) -> clap::Arg {
    let help = arg.get_help().map(ToString::to_string);
    let arg = arg.long_help(None::<&str>);
    match help.as_deref().and_then(first_sentence) {
        Some(first) => arg.help(first),
        None => arg,
    }
}

fn guided(command: clap::Command, path: &str, verbose: bool, summary: bool) -> clap::Command {
    let info = guide(path);
    // `-h` is the summary: usage and options. `--help` and `hallpass help`
    // add the guide. (Clap's own long form spaces every option out, so the
    // two pages are two definitions.)
    let mut command = if summary {
        command.after_help((path == "hallpass").then_some(SUMMARY_POINTER))
    } else {
        command.after_help(after_help(path, &info, verbose))
    };
    if !verbose {
        command = command.long_about(None::<&str>).mut_args(short_arg);
    }
    let prefix = if path == "hallpass" {
        String::new()
    } else {
        format!("{path} ")
    };
    command.mut_subcommands(|sub| {
        let name = format!("{prefix}{}", sub.get_name());
        guided(sub, &name, verbose, summary)
    })
}

/// The command tree with its help: short, or in full with --verbose.
pub fn definition_with(verbose: bool) -> clap::Command {
    build(verbose, false)
}

/// The command tree for these arguments: with a `-h` and no `--help`, the
/// summary pages; otherwise the pages with the guide.
pub fn definition_for(args: &[std::ffi::OsString]) -> clap::Command {
    let words = || args.iter().take_while(|arg| *arg != "--");
    let short = words().any(|arg| arg == "-h") && !words().any(|arg| arg == "--help");
    build(super::readable::verbose(), short)
}

fn build(verbose: bool, summary: bool) -> clap::Command {
    let mut root = Cli::command()
        // The hot path first, then the nouns; help and version last.
        .mut_subcommand("help", |c| c.display_order(1000))
        .mut_subcommand("tldr", |c| c.display_order(999))
        .mut_subcommand("version", |c| c.display_order(1001));
    root = root
        .mut_arg("format", |a| {
            a.help_heading(GLOBAL_OPTIONS).display_order(10_000)
        })
        .mut_arg("json", |a| {
            a.help_heading(GLOBAL_OPTIONS).display_order(10_001)
        })
        .mut_arg("verbose", |a| {
            a.help_heading(GLOBAL_OPTIONS).display_order(10_002)
        });
    if !verbose {
        root = root
            .mut_arg("format", |a| {
                a.help("Output format: text, pretty or json (or set HALLPASS_FORMAT)")
                    .hide_possible_values(true)
            })
            .mut_arg("verbose", |a| a.help("Print messages and help in full"));
    }
    guided(root, "hallpass", verbose, summary)
}

/// The command at `path`, such as `spend` or `ledger adopt`, under `root`.
pub fn find<'a>(root: &'a clap::Command, path: &str) -> Option<&'a clap::Command> {
    path.split(' ')
        .try_fold(root, |command, word| command.find_subcommand(word))
}

/// [`find`], for a mutable command.
fn find_mut<'a>(root: &'a mut clap::Command, path: &str) -> Option<&'a mut clap::Command> {
    path.split(' ')
        .try_fold(root, |command, word| command.find_subcommand_mut(word))
}

/// `hallpass tldr`: the quick reference.
pub fn tldr() -> Output {
    Output {
        code: OK,
        text: TLDR.to_owned(),
        json: json!({"command":"tldr", "result":"ok", "kind":"tldr", "text":TLDR}),
    }
}

pub fn version() -> Output {
    let version = env!("CARGO_PKG_VERSION");
    Output {
        code: OK,
        text: format!("hallpass {version}\n"),
        json: json!({"command":"version", "result":"ok", "version":version}),
    }
}

fn arguments(command: &clap::Command) -> Vec<Value> {
    command.get_arguments().filter(|arg| !arg.is_hide_set()).map(|arg| {
        let names = arg.get_value_names().unwrap_or_default();
        let values = arg.get_possible_values();
        let conflicts = command.get_arg_conflicts_with(arg);
        json!({
            "name": arg.get_id().as_str(),
            "long": arg.get_long(),
            "short": arg.get_short(),
            "positional": arg.is_positional(),
            "required": arg.is_required_set(),
            "value_names": names.iter().map(clap::builder::Str::as_str).collect::<Vec<_>>(),
            "values": values.iter().filter(|v| !v.is_hide_set()).map(clap::builder::PossibleValue::get_name).collect::<Vec<_>>(),
            "defaults": arg.get_default_values().iter().filter(|v| *v != super::cli_discover::OMITTED).map(|v| v.to_string_lossy()).collect::<Vec<_>>(),
            "conflicts_with": conflicts.iter().map(|a| a.get_id().as_str()).collect::<Vec<_>>(),
            "repeatable": matches!(arg.get_action(), ArgAction::Append | ArgAction::Count),
            "help": arg.get_long_help().or_else(|| arg.get_help()).map(ToString::to_string),
        })
    }).collect()
}

/// The subcommands as help lists them: in display order.
fn shown(command: &clap::Command) -> impl Iterator<Item = &clap::Command> {
    let mut subs: Vec<&clap::Command> = command
        .get_subcommands()
        .filter(|c| !c.is_hide_set())
        .collect();
    subs.sort_by_key(|c| c.get_display_order());
    subs.into_iter()
}

/// `hallpass help TOPIC` for a concept topic.
fn topic_page(topic: &cli_topics::Topic) -> Output {
    Output {
        code: OK,
        text: format!("{}: {}\n\n{}\n", topic.name, topic.summary, topic.body),
        json: json!({
            "command":"help", "result":"ok", "topic":topic.name, "kind":"topic",
            "description":topic.summary, "text":topic.body,
        }),
    }
}

/// `hallpass help topics`: every topic with one line.
fn topic_list() -> Output {
    Output {
        code: OK,
        text: format!(
            "Topics: run hallpass help TOPIC for one.\n\n{}\n",
            cli_topics::list()
        ),
        json: json!({
            "command":"help", "result":"ok", "topic":"topics", "kind":"topics",
            "topics":cli_topics::TOPICS.iter().map(|t| json!({"name":t.name,"description":t.summary})).collect::<Vec<_>>(),
        }),
    }
}

pub fn help(topic: Option<&str>, format: Format) -> Output {
    // JSON always has the full text.
    let verbose = format == Format::Json || super::readable::verbose();
    let mut root = definition_with(verbose);
    root.build();
    let command = if let Some(topic) = topic {
        let Some(sub) = find_mut(&mut root, topic) else {
            if topic == "topics" {
                return topic_list();
            }
            if let Some(page) = cli_topics::find(topic) {
                return topic_page(page);
            }
            return error_output(
                "help",
                None,
                &Error::Usage(format!(
                    "unknown help topic `{topic}`; run hallpass help to list the commands and topics"
                )),
            );
        };
        sub
    } else {
        &mut root
    };
    let name = topic.unwrap_or("hallpass");
    let info = guide(name);
    let usage = command.render_usage().to_string();
    let text = match format {
        Format::Pretty => command.render_long_help().to_string(),
        Format::Text => command.render_help().to_string(),
        Format::Json => String::new(),
    };
    Output {
        code: OK,
        json: json!({
            "command":"help", "result":"ok", "topic":topic, "kind":"command",
            "description": command.get_long_about().or_else(|| command.get_about()).map(ToString::to_string),
            "usage":usage, "arguments":arguments(command),
            "commands":shown(command).map(|c| json!({"name":c.get_name(),"description":c.get_about().map(ToString::to_string)})).collect::<Vec<_>>(),
            "topics": if topic.is_none() { cli_topics::TOPICS.iter().map(|t| json!({"name":t.name,"description":t.summary})).collect::<Vec<_>>() } else { Vec::new() },
            "examples":info.examples, "steps":lines(info.steps), "next":info.next,
            "workflow":paragraph(&info), "see_also":info.topics,
            "exit_codes":{"0":"success; inspect command and result","1":"usage, file or accounting error","2":"policy refusal, verification mismatch, coverage gaps or inconclusive evidence"}
        }),
        text: format!("{text}\n"),
    }
}
