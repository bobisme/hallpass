//! The `hallpass` command line, built into the library so that it uses
//! the crate-private helpers without exporting them.
//!
//! Exit codes: 0 ok or allowed, 2 refused by the pass, 1 any other error.
//! Every command accepts `--format json` and then prints one JSON object on
//! standard output.

#[path = "cli_batch.rs"]
mod cli_batch;
#[path = "cli_debit.rs"]
mod cli_debit;
#[path = "cli_discover.rs"]
mod cli_discover;
#[path = "cli_doctor.rs"]
mod cli_doctor;
#[path = "cli_evidence.rs"]
mod cli_evidence;
#[path = "cli_help.rs"]
mod cli_help;
#[path = "cli_repair.rs"]
mod cli_repair;
#[path = "cli_short.rs"]
mod cli_short;
#[path = "cli_topics.rs"]
mod cli_topics;
#[cfg(test)]
#[path = "command_mentions.rs"]
mod command_mentions;
#[path = "readable.rs"]
mod readable;

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::io::{IsTerminal as _, Read as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::time::{Duration, OffsetDateTime};
use crate::{
    Digest, Error, LoadedPass, NamedTarget, Pass, Problem, Refusal, StateDir, WindowState, span,
    span_left, span_until, stamp, stamp_with_fraction,
};
use clap::{
    FromArgMatches, Parser, Subcommand, ValueEnum,
    error::{ContextKind, ContextValue, ErrorKind},
};
use serde_json::{Value, json};

/// The environment variable that sets the default output format.
const FORMAT_VAR: &str = "HALLPASS_FORMAT";

/// The environment variable that sets the clock in tests. Honoured only by
/// debug builds and builds with the `test-clock` feature.
const TEST_CLOCK_VAR: &str = "HALLPASS_UNSAFE_TEST_CLOCK";

#[derive(Parser)]
#[command(
    name = "hallpass",
    version,
    disable_help_subcommand = true,
    about = "Check written approval for literal network destinations and record usage against shared limits"
)]
struct Cli {
    /// Output format (flag overrides `HALLPASS_FORMAT`; default is pretty on a terminal, text in a pipe).
    #[arg(long, value_enum, global = true, overrides_with = "format")]
    format: Option<Format>,
    // Listed for help only: `Invocation::read` rewrites `--json` before clap parses.
    #[arg(long, global = true, help = "Same as `--format json`")]
    #[expect(
        dead_code,
        reason = "Invocation::read turns --json into --format=json before clap sees it"
    )]
    json: bool,
    /// Print errors, refusals and doctor's report in full (JSON always has the full text).
    #[arg(long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Pretty,
    Json,
}

#[derive(Subcommand)]
enum Command {
    /// Show the help of a command, or explain a topic such as `witness`.
    Help {
        /// Command to inspect, such as `spend` or `ledger adopt` (omit for the command directory).
        topic: Vec<String>,
    },
    /// Print a one-screen quick reference: the commands to copy, and the caller rule.
    Tldr,
    /// Report the installed CLI version.
    Version,
    /// Write a commented template with nothing approved (never overwrites).
    Init {
        /// The new pass file (default: engagement.pass.toml).
        #[arg(default_value = cli_discover::DEFAULT_PASS_NAME)]
        file: PathBuf,
    },
    /// Validate a pass and list every problem.
    Check {
        #[command(flatten)]
        pass: PassArg,
    },
    /// Show who approved, the window, destinations and ceilings.
    Status {
        #[command(flatten)]
        pass: PassArg,
        #[command(flatten)]
        lock: LockArgs,
    },
    /// Say whether a destination is permitted right now.
    Permits {
        #[command(flatten)]
        pass: PassArg,
        /// Repeat for each endpoint (up to 64). For example `192.0.2.10:5060/udp` or `[2001:db8::1]:443/tcp`.
        #[arg(long, required = true, value_name = "ADDR:PORT/PROTO[@NAME]")]
        to: Vec<String>,
        /// Require this exact pass revision.
        #[arg(long)]
        digest: Option<String>,
        /// The host name the request will carry (TLS server name, `Host` header). Needed when the destination lists `names`; it never grants anything.
        #[arg(long, value_name = "HOSTNAME")]
        name: Option<String>,
        /// Refuse unless the window stays open this many seconds more.
        #[arg(long, value_name = "SECONDS", default_value_t = 0, value_parser = cli_debit::seconds)]
        duration: u32,
        #[command(flatten)]
        lock: LockArgs,
    },
    /// Record a spend against a ceiling, atomically, or refuse and record nothing.
    ///
    /// With --to, one command answers "may I send N of COUNTER to this
    /// destination now, and count it": the destination, the window and the
    /// ceiling are decided together, and a refusal records nothing.
    #[command(
        mut_arg("counter", |arg| arg.required_unless_present("batch")),
        override_usage = "hallpass spend [OPTIONS] [--pass <PASS>] <COUNTER> [--n N]\n       hallpass spend [OPTIONS] [--pass <PASS>] --charge COUNTER=N [--charge COUNTER=N ...]\n       hallpass spend [OPTIONS] [--pass <PASS>] --batch <FILE|->"
    )]
    Spend {
        #[command(flatten)]
        unit: cli_debit::DebitUnit,
        /// Stop waiting for the locks after this many milliseconds. The limit is in total for both writer locks (with --dry-run, for the ledger lock) while another process holds them. Zero tries each lock once; without it, the spend waits as long as it takes.
        #[arg(long, value_name = "MILLISECONDS", value_parser = cli_debit::milliseconds)]
        lock_timeout_ms: Option<u64>,
        /// Retain this caller/run reference with the debit.
        #[arg(long, value_name = "TEXT")]
        caller_ref: Option<String>,
        /// Refuse a caller reference the ledger already holds. It also refuses one whose absence is inconclusive.
        #[arg(long, requires = "caller_ref")]
        require_new_ref: bool,
        /// Assess what would fit without recording anything or reserving budget, and check that the ledger and state directory are writable.
        #[arg(long)]
        dry_run: bool,
        /// A note recorded with the entry.
        #[arg(long)]
        note: Option<String>,
        /// Spend many units at once, all or none: read one JSON object per line from FILE, or from standard input with `-`. Each line needs `charges` and `caller_ref`; `to` and `note` are optional. See `hallpass help spend`.
        #[arg(
            long,
            value_name = "FILE|-",
            allow_hyphen_values = true,
            conflicts_with_all = ["counter", "amount", "charges", "to", "name", "caller_ref", "require_new_ref", "dry_run", "note"]
        )]
        batch: Option<String>,
    },
    /// Diagnose a pass, its ledger and its witness, and name the one next step. Reads only.
    ///
    /// Runs the checks the other commands run and prints a verdict
    /// (healthy, needs action or blocked), exactly one next command with
    /// the real paths, or nothing to do, and other findings. It never
    /// writes or creates anything.
    Doctor {
        #[command(flatten)]
        pass: PassArg,
        /// Also check that this archive directory holds this revision of the pass.
        #[arg(long, value_name = "DIR")]
        archive: Option<PathBuf>,
        /// Also compare the ledger with this retained checkpoint JSON file, as `ledger verify` does; a ledger behind it, or another history, blocks.
        #[arg(long, value_name = "CHECKPOINT")]
        checkpoint: Option<PathBuf>,
        #[command(flatten)]
        lock: LockArgs,
    },
    /// The approval itself: digest, review, test, sign-off and archive a pass.
    #[command(subcommand_value_name = "VERB", subcommand_help_heading = "Verbs")]
    Pass {
        #[command(subcommand)]
        verb: Option<PassVerb>,
    },
    /// The spend record: show it, find receipts, and recover a damaged or lost ledger.
    #[command(subcommand_value_name = "VERB", subcommand_help_heading = "Verbs")]
    Ledger {
        #[command(subcommand)]
        verb: Option<LedgerVerb>,
    },
    /// Evidence: replay recorded spends against archived passes and your own records.
    #[command(subcommand_value_name = "VERB", subcommand_help_heading = "Verbs")]
    Audit {
        #[command(subcommand)]
        verb: Option<AuditVerb>,
    },
    /// Retained pass bytes: get one revision back, or list what an archive holds.
    #[command(subcommand_value_name = "VERB", subcommand_help_heading = "Verbs")]
    Archive {
        #[command(subcommand)]
        verb: Option<ArchiveVerb>,
    },
}

/// `--pass PASS`: the pass file a command works on.
#[derive(clap::Args)]
struct PassArg {
    /// The pass file. Omit it to use the one *.pass.toml in the current directory.
    #[arg(long = "pass", value_name = "PASS", value_parser = cli_discover::PassPath::parse, default_value = cli_discover::OMITTED, hide_default_value = true)]
    file: cli_discover::PassPath,
}

#[derive(Subcommand)]
enum PassVerb {
    /// Print the digest (SHA-256 of the bytes) to pin with --digest after review.
    Digest {
        #[command(flatten)]
        pass: PassArg,
    },
    /// Derive the pass id from the owner and reference, before you write the pass.
    Id {
        /// Owner identity from the written approval.
        #[arg(long)]
        owner: String,
        /// Stable written approval reference.
        #[arg(long)]
        reference: String,
    },
    /// Before approval: report name overlaps, wide port grants and hosts on network edges.
    Lint {
        #[command(flatten)]
        pass: PassArg,
        /// Exit 2 when a finding has severity warning. Notes never fail.
        #[arg(long)]
        strict: bool,
    },
    /// Before a run: count identical debit units that fit the current budgets.
    #[command(
        override_usage = "hallpass pass capacity [OPTIONS] [--pass <PASS>] <COUNTER> [--n N]\n       hallpass pass capacity [OPTIONS] [--pass <PASS>] --charge COUNTER=N [--charge COUNTER=N ...]"
    )]
    Capacity {
        #[command(flatten)]
        unit: cli_debit::DebitUnit,
        #[command(flatten)]
        lock: LockArgs,
    },
    /// When a new revision arrives: compare it with the one reviewed before, without authorizing either.
    Diff(DiffArgs),
    /// Before approval: replay a bounded, offline TOML case suite.
    Test {
        #[command(flatten)]
        pass: PassArg,
        /// TOML suite with version = 1 and dated `[[case]]` examples.
        suite: PathBuf,
        /// Replay the suite against bounded in-memory loosened-rule mutations.
        #[arg(long)]
        strength: bool,
    },
    /// Before a run: simulate ordered debits against one verified accounting snapshot.
    Rehearse {
        #[command(flatten)]
        pass: PassArg,
        /// Local version 1 TOML scenario with ordered steps, explicit instants and charge lists.
        scenario: PathBuf,
        #[command(flatten)]
        lock: LockArgs,
    },
    /// When you build a consumer: compare the whole approval with the features it declares.
    Coverage {
        #[command(flatten)]
        pass: PassArg,
        /// Repeat for endpoints, names, live-window, target-on-every-debit and charge:COUNTER, or use none alone.
        #[arg(long, required = true, value_name = "CAPABILITY")]
        can: Vec<String>,
    },
    /// After the owner signs: verify the detached SSH signature over the exact pass.
    Verify {
        #[command(flatten)]
        pass: PassArg,
        /// Detached signature produced by the owner.
        #[arg(long)]
        signature: PathBuf,
        /// Trusted OpenSSH allowed-signers file supplied independently by the verifier.
        #[arg(long)]
        allowed_signers: PathBuf,
        /// Expected signer identity selected by the verifier.
        #[arg(long)]
        principal: String,
        /// Retain the exact verified pass bytes in this private archive.
        #[arg(long, value_name = "DIR")]
        archive: Option<PathBuf>,
        /// Verify as of this RFC 3339 instant instead of now, such as the time a revision was first used. A key the trusted signers file limits with valid-after or valid-before counts only inside that window.
        #[arg(long, value_name = "TIME")]
        at: Option<String>,
        #[command(flatten)]
        key: cli_verify::SignerKeyArgs,
    },
    /// After review: retain the exact pass bytes in a private archive directory.
    Archive {
        #[command(flatten)]
        pass: PassArg,
        /// Existing private archive directory (mode 0700).
        #[arg(long, value_name = "DIR")]
        archive: PathBuf,
    },
}

#[derive(Subcommand)]
enum LedgerVerb {
    /// Any time: list every spend, the totals, and whether the chain verified.
    Show {
        #[command(flatten)]
        pass: PassArg,
        /// Show only this counter.
        #[arg(long, value_name = "NAME")]
        counter: Option<String>,
        /// Show only the last N entries (after --counter and --since). The whole chain is still verified.
        #[arg(long, value_name = "N", value_parser = cli_debit::entries)]
        tail: Option<usize>,
        /// Show only entries with sequence number >= SEQ (before --tail). The whole chain is still verified.
        #[arg(long, value_name = "SEQ", value_parser = cli_debit::sequence)]
        since: Option<u64>,
        #[command(flatten)]
        lock: LockArgs,
    },
    /// After a lost spend reply: find the debits recorded for one exact caller reference.
    Receipt {
        #[command(flatten)]
        pass: PassArg,
        /// Exact, case-sensitive opaque reference supplied at debit time.
        #[arg(long, value_name = "TEXT")]
        caller_ref: String,
        #[command(flatten)]
        lock: LockArgs,
    },
    /// When the last ledger line is damaged: remove it, or add its missing line end.
    ///
    /// --drop-torn-tail removes a last line that is cut short, when the
    /// witness proves it was never counted; the removed bytes are kept in a
    /// new file beside the ledger (LEDGER.torn-N). --restore-final-newline
    /// adds the missing line end to a last line that is whole, chains, and is
    /// the line the witness recorded. --drop-blank-tail removes empty lines
    /// (or white space) after the last line, when the witness recorded that
    /// last line. --drop-torn-tail --counted removes a cut-short last line
    /// that the witness counted, when no backup holds it: the ledger is then
    /// one line behind its witness until `hallpass ledger adopt` adopts it in
    /// place, which keeps the complete lines as receipts and carries the
    /// counted line from the witness. Anything else is refused and nothing
    /// is changed.
    #[command(
        group(clap::ArgGroup::new("repair_check").required(true).args(["preview", "token"])),
        group(clap::ArgGroup::new("repair_kind").required(true).args(["drop_torn_tail", "restore_final_newline", "drop_blank_tail"]))
    )]
    Repair {
        #[command(flatten)]
        pass: PassArg,
        /// Remove the cut-short last line.
        #[arg(long)]
        drop_torn_tail: bool,
        /// With --drop-torn-tail: the witness counted the cut-short line; remove it anyway, then adopt the ledger in place.
        #[arg(long, requires = "drop_torn_tail")]
        counted: bool,
        /// Add the missing line end to a whole last line that the witness recorded.
        #[arg(long)]
        restore_final_newline: bool,
        /// Remove empty lines or white space after the last line, which the witness recorded.
        #[arg(long)]
        drop_blank_tail: bool,
        /// Show what would be removed, and the token, without changing anything.
        #[arg(long)]
        preview: bool,
        /// The token the preview printed; the repair runs only if nothing changed since.
        #[arg(long, value_name = "TOKEN", conflicts_with = "preview")]
        token: Option<String>,
        #[command(flatten)]
        lock: LockArgs,
    },
    /// When the ledger was lost, changed outside hallpass, or has no witness: accept it and record why.
    ///
    /// The adoption is written into the ledger. A lost or rewound ledger
    /// keeps the count its witness recorded: adoption never lowers a count.
    Adopt {
        #[command(flatten)]
        pass: PassArg,
        /// Why (one line; it is recorded in the ledger).
        #[arg(long, value_name = "TEXT", required_unless_present = "preview")]
        reason: Option<String>,
        /// Inspect without recording anything.
        #[arg(long)]
        preview: bool,
        /// Require the exact reviewed preview token.
        #[arg(long, value_name = "TOKEN", conflicts_with = "preview")]
        token: Option<String>,
        /// When a command proved the witness damaged before the ledger was
        /// lost, carry per counter the higher of the witness's total and the
        /// verified total it noted (without this, such an adoption is
        /// refused).
        #[arg(long)]
        carry_noted_totals: bool,
        /// Carry nothing from the witness, after `REHEARSAL_LEDGER` (the
        /// rehearsal ledger moved aside from beside the pass) proves that
        /// every entry the witness counts was recorded under a test clock:
        /// the rehearsal spent nothing real. Without this or
        /// --carry-rehearsal, an adoption on the real clock from a witness
        /// marked as a rehearsal's is refused.
        #[arg(
            long,
            value_name = "REHEARSAL_LEDGER",
            conflicts_with = "carry_rehearsal"
        )]
        drop_rehearsal: Option<PathBuf>,
        /// When the witness shows a rehearsal, carry its totals anyway, so
        /// the rehearsal units count against the ceilings.
        #[arg(long)]
        carry_rehearsal: bool,
        /// After the ledger and its witness were both restored from an older
        /// copy: carry, per counter, what this retained checkpoint JSON file
        /// records beyond the ledger, when it shows the ledger is behind it.
        #[arg(long, value_name = "CHECKPOINT", conflicts_with = "drop_rehearsal")]
        checkpoint: Option<PathBuf>,
        #[command(flatten)]
        lock: LockArgs,
    },
    /// Before restoring a ledger: compare backup copies against the local witness.
    Backups {
        #[command(flatten)]
        pass: PassArg,
        /// One to 32 ledger files, in the order to report.
        #[arg(required = true, num_args = 1.., value_name = "CANDIDATE")]
        candidates: Vec<PathBuf>,
        /// Verify prefix relationships between witnessed extensions.
        #[arg(long)]
        ancestry: bool,
        #[command(flatten)]
        lock: LockArgs,
    },
    /// After spends: export a checkpoint to keep apart from the ledger.
    Checkpoint {
        #[command(flatten)]
        pass: PassArg,
        /// Write the checkpoint to this new file (mode 0600) instead of
        /// printing it. Refuses an existing file or a link. Checkpoint inputs
        /// refuse a file that group or others can write.
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,
        #[command(flatten)]
        lock: LockArgs,
    },
    /// Later: check the ledger against a checkpoint you kept.
    Verify {
        #[command(flatten)]
        pass: PassArg,
        /// Retained JSON from `hallpass ledger checkpoint`.
        #[arg(long, value_name = "CHECKPOINT")]
        checkpoint: PathBuf,
        /// Check this ledger file (such as a backup copy) instead of the one beside the pass.
        #[arg(long, value_name = "FILE")]
        ledger: Option<PathBuf>,
        #[command(flatten)]
        lock: LockArgs,
    },
    /// After an adoption that may have lost lines: record which caller references may be in them, so guarded spends resume.
    ///
    /// The reconciliation is written into the ledger. From it on, a spend
    /// with --require-new-ref refuses a listed reference as a duplicate and
    /// checks any other reference against the ledger, until another
    /// adoption may lose lines.
    References {
        #[command(flatten)]
        pass: PassArg,
        /// The sequence number of the latest adoption that may have lost lines (`unreconciled_adoption` in `hallpass ledger show`).
        #[arg(long, value_name = "SEQ", value_parser = cli_debit::sequence)]
        adoption: u64,
        /// JSON file with `version` 1, the `pass_id` and the `references`: every caller reference that may be in the lost lines.
        #[arg(long, value_name = "REFERENCES.json")]
        references: PathBuf,
        /// Why the list is complete (one line; it is recorded in the ledger).
        #[arg(long, value_name = "TEXT")]
        reason: String,
        #[command(flatten)]
        lock: LockArgs,
    },
}

#[derive(Subcommand)]
enum AuditVerb {
    /// After a run: replay recorded endpoint decisions against their exact archived passes.
    Receipts {
        #[command(flatten)]
        pass: PassArg,
        /// Private directory populated by `hallpass pass archive`.
        #[arg(long, value_name = "DIR")]
        archive: PathBuf,
        #[command(flatten)]
        signatures: cli_verify::SignatureArgs,
        #[command(flatten)]
        lock: LockArgs,
    },
    /// After a run: replay recorded charges against their archived pass revisions.
    Charges {
        #[command(flatten)]
        pass: PassArg,
        /// Private directory populated by `hallpass pass archive`.
        #[arg(long, value_name = "DIR")]
        archive: PathBuf,
        #[command(flatten)]
        signatures: cli_verify::SignatureArgs,
        #[command(flatten)]
        lock: LockArgs,
    },
    /// After a run: reconcile the debits you expected, from a local JSON manifest, with the ledger.
    Manifest {
        #[command(flatten)]
        pass: PassArg,
        /// Versioned JSON manifest.
        manifest: PathBuf,
        /// Exit 2 when any ledger entry is not covered by the manifest (code
        /// manifest-incomplete). Without it the uncovered count is reported
        /// but does not change the exit code.
        #[arg(long)]
        complete: bool,
        #[command(flatten)]
        lock: LockArgs,
    },
}

#[derive(Subcommand)]
enum ArchiveVerb {
    /// When you need an approved text again: print an archived pass byte for byte by its digest.
    Get {
        /// Private directory populated by `hallpass pass archive`.
        #[arg(long, value_name = "DIR")]
        archive: PathBuf,
        /// Full sha256 digest from `hallpass pass archive` or a ledger entry.
        digest: String,
        /// Write the bytes to this new file (mode 0600) instead of printing
        /// them. Refuses an existing file or a link.
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// To see what an archive holds: list each retained revision, its pass id and provenance.
    List {
        /// Private directory populated by `hallpass pass archive`.
        #[arg(long, value_name = "DIR")]
        archive: PathBuf,
        /// List only revisions of the pass with this id.
        #[arg(long, value_name = "ID")]
        pass_id: Option<String>,
    },
}

// Each flag selects one independent review report.
#[allow(clippy::struct_excessive_bools)]
#[derive(clap::Args)]
struct DiffArgs {
    /// Proposed replacement pass. Omit it to use the one *.pass.toml in the current directory.
    #[arg(long = "pass", value_name = "PASS", value_parser = cli_discover::PassPath::parse, default_value = cli_discover::OMITTED, hide_default_value = true)]
    new: cli_discover::PassPath,
    /// Previously reviewed pass to compare it with.
    #[arg(long = "against", value_name = "OLD")]
    old: PathBuf,
    /// Project balances under both revisions using the live ledger: the one beside PASS, else the one beside OLD.
    #[arg(long)]
    budget_impact: bool,
    /// Sample changed destination decisions at the supplied review instant.
    #[arg(long, requires = "at")]
    examples: bool,
    /// List refused-to-refused changes in --examples where only the refusal code changed.
    #[arg(long, requires = "examples")]
    refusal_changes: bool,
    /// Prove that every proposed endpoint allowance was already in scope.
    #[arg(long, requires = "at")]
    containment: bool,
    /// RFC 3339 instant for --examples or --containment.
    #[arg(long, value_name = "TIMESTAMP")]
    at: Option<String>,
    /// With --budget-impact, maximum milliseconds to wait for the ledger lock while another process holds it. Zero tries once; without it, `pass diff` waits as long as it takes.
    #[arg(long, value_name = "MILLISECONDS", requires = "budget_impact", value_parser = cli_debit::milliseconds)]
    lock_timeout_ms: Option<u64>,
}

/// `--lock-timeout-ms` for a command that takes the ledger lock.
#[derive(clap::Args)]
struct LockArgs {
    /// Stop waiting for the locks after this many milliseconds. The limit is in total for the locks this command takes, while another process holds them. Zero tries each lock once; without it, the command waits as long as it takes.
    #[arg(long, value_name = "MILLISECONDS", value_parser = cli_debit::milliseconds)]
    lock_timeout_ms: Option<u64>,
}

/// The nouns, which group the commands off the hot path.
const NOUNS: &[&str] = &["pass", "ledger", "audit", "archive"];

impl Command {
    /// The command's name as it is typed after `hallpass`, such as `spend`
    /// or `ledger adopt`; a noun alone is its own name.
    const fn name(&self) -> &'static str {
        match self {
            Self::Help { .. } => "help",
            Self::Tldr => "tldr",
            Self::Version => "version",
            Self::Init { .. } => "init",
            Self::Check { .. } => "check",
            Self::Status { .. } => "status",
            Self::Permits { .. } => "permits",
            Self::Spend { .. } => "spend",
            Self::Doctor { .. } => "doctor",
            Self::Pass { verb } => match verb {
                None => "pass",
                Some(PassVerb::Digest { .. }) => "pass digest",
                Some(PassVerb::Id { .. }) => "pass id",
                Some(PassVerb::Lint { .. }) => "pass lint",
                Some(PassVerb::Capacity { .. }) => "pass capacity",
                Some(PassVerb::Diff(_)) => "pass diff",
                Some(PassVerb::Test { .. }) => "pass test",
                Some(PassVerb::Rehearse { .. }) => "pass rehearse",
                Some(PassVerb::Coverage { .. }) => "pass coverage",
                Some(PassVerb::Verify { .. }) => "pass verify",
                Some(PassVerb::Archive { .. }) => "pass archive",
            },
            Self::Ledger { verb } => match verb {
                None => "ledger",
                Some(LedgerVerb::Show { .. }) => "ledger show",
                Some(LedgerVerb::Receipt { .. }) => "ledger receipt",
                Some(LedgerVerb::Repair { .. }) => "ledger repair",
                Some(LedgerVerb::Adopt { .. }) => "ledger adopt",
                Some(LedgerVerb::Backups { .. }) => "ledger backups",
                Some(LedgerVerb::Checkpoint { .. }) => "ledger checkpoint",
                Some(LedgerVerb::Verify { .. }) => "ledger verify",
                Some(LedgerVerb::References { .. }) => "ledger references",
            },
            Self::Audit { verb } => match verb {
                None => "audit",
                Some(AuditVerb::Receipts { .. }) => "audit receipts",
                Some(AuditVerb::Charges { .. }) => "audit charges",
                Some(AuditVerb::Manifest { .. }) => "audit manifest",
            },
            Self::Archive { verb } => match verb {
                None => "archive",
                Some(ArchiveVerb::Get { .. }) => "archive get",
                Some(ArchiveVerb::List { .. }) => "archive list",
            },
        }
    }

    /// Fill in an omitted `--pass` from the current directory, and say where
    /// the pass came from.
    fn resolve_pass(&mut self) -> Result<PassOrigin, Error> {
        let slot: &mut cli_discover::PassPath = match self {
            Self::Check { pass }
            | Self::Status { pass, .. }
            | Self::Permits { pass, .. }
            | Self::Doctor { pass, .. }
            | Self::Pass {
                verb:
                    Some(
                        PassVerb::Digest { pass }
                        | PassVerb::Lint { pass, .. }
                        | PassVerb::Test { pass, .. }
                        | PassVerb::Rehearse { pass, .. }
                        | PassVerb::Coverage { pass, .. }
                        | PassVerb::Verify { pass, .. }
                        | PassVerb::Archive { pass, .. },
                    ),
            }
            | Self::Ledger {
                verb:
                    Some(
                        LedgerVerb::Show { pass, .. }
                        | LedgerVerb::Receipt { pass, .. }
                        | LedgerVerb::Repair { pass, .. }
                        | LedgerVerb::Adopt { pass, .. }
                        | LedgerVerb::Backups { pass, .. }
                        | LedgerVerb::Checkpoint { pass, .. }
                        | LedgerVerb::Verify { pass, .. }
                        | LedgerVerb::References { pass, .. },
                    ),
            }
            | Self::Audit {
                verb:
                    Some(
                        AuditVerb::Receipts { pass, .. }
                        | AuditVerb::Charges { pass, .. }
                        | AuditVerb::Manifest { pass, .. },
                    ),
            } => &mut pass.file,
            Self::Spend { unit, .. }
            | Self::Pass {
                verb: Some(PassVerb::Capacity { unit, .. }),
            } => &mut unit.file,
            Self::Pass {
                verb: Some(PassVerb::Diff(args)),
            } => &mut args.new,
            _ => return Ok(PassOrigin::NoPass),
        };
        slot.resolve()?;
        Ok(if slot.was_found() {
            PassOrigin::Found(slot.to_path_buf())
        } else {
            PassOrigin::Given
        })
    }

    /// The `--lock-timeout-ms` of a command that takes the ledger lock.
    const fn lock_timeout_ms(&self) -> Option<u64> {
        let lock = match self {
            Self::Status { lock, .. }
            | Self::Doctor { lock, .. }
            | Self::Permits { lock, .. }
            | Self::Pass {
                verb: Some(PassVerb::Rehearse { lock, .. } | PassVerb::Capacity { lock, .. }),
            }
            | Self::Ledger {
                verb:
                    Some(
                        LedgerVerb::Show { lock, .. }
                        | LedgerVerb::Receipt { lock, .. }
                        | LedgerVerb::Repair { lock, .. }
                        | LedgerVerb::Adopt { lock, .. }
                        | LedgerVerb::Backups { lock, .. }
                        | LedgerVerb::Checkpoint { lock, .. }
                        | LedgerVerb::Verify { lock, .. }
                        | LedgerVerb::References { lock, .. },
                    ),
            }
            | Self::Audit {
                verb:
                    Some(
                        AuditVerb::Receipts { lock, .. }
                        | AuditVerb::Charges { lock, .. }
                        | AuditVerb::Manifest { lock, .. },
                    ),
            } => lock,
            Self::Spend {
                lock_timeout_ms, ..
            } => return *lock_timeout_ms,
            Self::Pass {
                verb: Some(PassVerb::Diff(args)),
            } => return args.lock_timeout_ms,
            // These never take a ledger or witness lock.
            Self::Help { .. }
            | Self::Tldr
            | Self::Version
            | Self::Init { .. }
            | Self::Check { .. }
            | Self::Pass { .. }
            | Self::Ledger { verb: None }
            | Self::Audit { verb: None }
            | Self::Archive { .. } => return None,
        };
        lock.lock_timeout_ms
    }
}

/// Where a command's pass file came from.
enum PassOrigin {
    /// The command takes no pass.
    NoPass,
    /// `--pass` was given.
    Given,
    /// `--pass` was omitted and this file was found in the current directory.
    Found(PathBuf),
}

/// What a command produced: an exit code, a JSON object, and text.
struct Output {
    code: u8,
    json: Value,
    text: String,
}

const OK: u8 = 0;
const ERROR: u8 = 1;
const REFUSED: u8 = 2;

/// The clock: the real one, or the test clock where it is honoured.
#[derive(Clone, Copy)]
struct Clock {
    now: OffsetDateTime,
    test: bool,
}

impl Clock {
    /// The library handle on `file` that decides with this clock. Every
    /// command that decides goes through it, as a Rust caller does.
    fn hallpass(self, file: &Path) -> crate::Hallpass {
        crate::Hallpass::open(file).clock(move || self.sample())
    }

    fn sample(&self) -> OffsetDateTime {
        if self.test {
            self.now
        } else {
            OffsetDateTime::now_utc()
        }
    }
}

/// Set when the test clock variable is present in a build that ignores it.
/// A caller in rehearsal mode reads this in `warnings`, as well as on stderr.
fn ignored_clock_warning() -> Option<String> {
    (!cfg!(any(debug_assertions, feature = "test-clock"))
        && std::env::var_os(TEST_CLOCK_VAR).is_some())
    .then(|| {
        format!(
            "{TEST_CLOCK_VAR} is set but ignored: this build uses the real clock only, so its decisions and debits are live, not rehearsed; use a debug build or one with the test-clock feature to rehearse, or unset it"
        )
    })
}

fn clock() -> Result<Clock, Error> {
    let real = Clock {
        now: OffsetDateTime::now_utc(),
        test: false,
    };
    let Some(value) = std::env::var_os(TEST_CLOCK_VAR) else {
        return Ok(real);
    };
    if !cfg!(any(debug_assertions, feature = "test-clock")) {
        // The notice is a warning on every command: see `ignored_clock_warning`.
        return Ok(real);
    }
    let text = value.to_string_lossy();
    let now = OffsetDateTime::parse(&text, &crate::time::format_description::well_known::Rfc3339)
        .map_err(|_| {
            Error::Usage(format!(
                "{TEST_CLOCK_VAR} is `{text}`, not an RFC 3339 timestamp; unset it to use the real clock"
            ))
        })?;
    stderr_line(&format!(
        "hallpass: WARNING: test clock in use ({TEST_CLOCK_VAR}={text}); decisions are NOT about the real time"
    ));
    Ok(Clock { now, test: true })
}

fn refusal_json(refusal: &Refusal) -> Value {
    json!({ "code": refusal.code.as_str(), "message": refusal.message })
}

fn problems_json(problems: &[Problem]) -> Value {
    json!(problems)
}

/// Commands that never append to a ledger, so any failure of one left it as
/// it was.
const READ_ONLY_COMMANDS: &[&str] = &[
    "help",
    "tldr",
    "version",
    "init",
    "check",
    "status",
    "pass rehearse",
    "pass capacity",
    "permits",
    "pass digest",
    "doctor",
    "ledger show",
    "pass archive",
    "archive get",
    "archive list",
    "ledger receipt",
    "audit receipts",
    "audit charges",
    "audit manifest",
    "ledger backups",
    "ledger checkpoint",
    "ledger verify",
    "pass verify",
    "pass diff",
    "pass coverage",
];

/// What a failed command left in the ledger, as `error.recording`: `recorded`
/// or `uncertain` where the error says so, and `not-recorded` where hallpass
/// knows nothing was appended: a usage error (arguments are checked before any
/// write), a lock timeout, any error of a command that never appends, and any
/// error that stopped the pass from being read (a missing, unreadable or
/// invalid pass, which every append reads before it takes a lock). It is null
/// for another error of a command that can append, such as an `io` error on
/// the ledger from `spend`, because the write may or may not have happened.
fn recording(command: &str, file: Option<&Path>, error: &Error) -> Option<&'static str> {
    match error {
        Error::WitnessNotUpdated { .. } => Some("recorded"),
        Error::AppendUncertain { .. } => Some("uncertain"),
        Error::LockTimeout { .. }
        | Error::AppendRolledBack { .. }
        | Error::Usage(_)
        | Error::ArchiveCorrupt(_)
        | Error::SharedDirectory { .. }
        | Error::LedgerClockMix { .. }
        | Error::LedgerUnwitnessed { .. } => Some("not-recorded"),
        Error::WitnessUnavailable { detail, .. }
            if !detail.contains("was recorded in the ledger") =>
        {
            Some("not-recorded")
        }
        // `repair` removes only bytes that are not an entry: it never records.
        _ if READ_ONLY_COMMANDS.contains(&command) || command == "ledger repair" => {
            Some("not-recorded")
        }
        _ if pass_unread(file, error) => Some("not-recorded"),
        _ => None,
    }
}

/// True when `error` says the pass itself could not be read or used, so the
/// command stopped before it took a lock or appended anything.
fn pass_unread(file: Option<&Path>, error: &Error) -> bool {
    let Some(file) = file else {
        return false;
    };
    match error {
        Error::Io { path, .. }
        | Error::Symlink { path }
        | Error::NotRegular { path }
        | Error::TooLarge { path, .. }
        | Error::Insecure { path, .. }
        | Error::UntrustedOwner { path, .. }
        | Error::Invalid { path, .. } => path == file,
        _ => false,
    }
}

/// Where the full text of a short error is. A command that can write is
/// never run again for it: doctor, which only reads, explains the error.
fn more_how(command: &str, file: Option<&Path>) -> String {
    match file {
        Some(file)
            if matches!(
                command,
                "spend" | "ledger adopt" | "ledger references" | "ledger repair"
            ) =>
        {
            format!(
                "`hallpass --verbose doctor --pass {}`",
                cli_short::shell_word(&file.display().to_string())
            )
        }
        _ => "add --verbose for the full text".to_owned(),
    }
}

/// The next step for a witness that is a symbolic link: doctor names the
/// steps that fix it. A spend cannot, so it points there.
fn witness_link_next(command: &str, file: Option<&Path>, error: &Error) -> Option<String> {
    match (error, file) {
        (Error::WitnessUnavailable { detail, .. }, Some(file))
            if command != "doctor"
                && detail.contains("is a symbolic link; hallpass does not follow") =>
        {
            Some(format!(
                "run `hallpass doctor --pass {}` for the steps that fix the link",
                cli_short::shell_word(&file.display().to_string())
            ))
        }
        (Error::WitnessUnavailable { detail, dir, .. }, Some(file)) if command != "doctor" => {
            let doctor = format!(
                "run `hallpass doctor --pass {}`",
                cli_short::shell_word(&file.display().to_string())
            );
            let dir = dir.as_deref().unwrap_or_else(|| Path::new("."));
            match crate::WriteCause::of_text(detail, dir)? {
                crate::WriteCause::NoSpace => {
                    Some(format!("the disk is full: free space, then {doctor}"))
                }
                cause if cause.is_space() => {
                    crate::write_step(cause, dir, crate::MOVE_STATE, &doctor)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// The last resort that keeps the most, when it depends on the witness (a
/// cut-short last line it counted): doctor and ledger backups name the
/// same one.
fn witnessed_resort(file: Option<&Path>, error: &Error) -> Option<crate::LastResort> {
    match (error, file) {
        (Error::LedgerCorrupt { .. }, Some(file)) => {
            crate::last_resort_for(error, file, &StateDir::from_env().read_only())
        }
        _ => None,
    }
}

/// Ends a short error with where the rest is and the topic that explains
/// it. When the next step or the rest is doctor's report, that report names
/// the topic.
fn end_error_text(
    text: &mut String,
    (command, file, error): (&str, Option<&Path>, &Error),
    dropped: bool,
    to_doctor: bool,
) {
    let how = (dropped && !to_doctor).then(|| more_how(command, file));
    let to_doctor = to_doctor || how.as_deref().is_some_and(|h| h.contains(" doctor "));
    let topic = (!to_doctor).then(|| error.code());
    cli_topics::end_with_more(text, how.as_deref(), topic);
}

fn error_output(command: &str, file: Option<&Path>, error: &Error) -> Output {
    error_output_with(command, file, error, None)
}

/// [`error_output`] with the next step replaced by `next` when it is given.
fn error_output_with(
    command: &str,
    file: Option<&Path>,
    error: &Error,
    next: Option<String>,
) -> Output {
    let problems: &[Problem] = match error {
        Error::Invalid { problems, .. } => problems,
        _ => &[],
    };
    // Only the commands that write may advise a recovery that writes.
    let message = if matches!(
        command,
        "spend" | "ledger adopt" | "ledger references" | "status"
    ) {
        error.to_string()
    } else {
        error.read_only_message()
    };
    // The code and a short headline after the prefix, the next step, then
    // the full message indented; each line is made safe on its own, so
    // nothing in a path can add a line.
    let read_only = !matches!(command, "spend" | "ledger adopt" | "status");
    let summary = error.summary(read_only);
    let next = next
        .or_else(|| witness_link_next(command, file, error))
        .or_else(|| summary.next.clone());
    let mut text = format!(
        "hallpass {command}: error: {}: {}\n",
        error.code(),
        safe_message(&summary.headline)
    );
    // A short reply whose next step is doctor says there to add --verbose.
    let to_doctor = !readable::verbose()
        && next
            .as_deref()
            .is_some_and(|n| n.starts_with("run `hallpass doctor "));
    if let Some(next) = &next {
        let _ = writeln!(
            text,
            "Next: {}{}",
            safe_message(next),
            if to_doctor {
                " (add --verbose for the full text)"
            } else {
                ""
            }
        );
    }
    // Without --verbose: at most three bullets (a pass's problems are the
    // reply's data and are all listed), then where the full text is.
    let short = (!readable::verbose()).then(|| {
        let resort = witnessed_resort(file, error);
        cli_short::error(error, read_only, next.as_deref(), &summary.detail, resort)
    });
    // A pass's problems are listed below, one each: the count is in the
    // headline, and the step in Next, so the message that repeats both is
    // not printed again.
    let problems_follow = matches!(error, Error::Invalid { .. }) && !problems.is_empty();
    if let Some(short) = short.as_ref().filter(|_| !problems_follow) {
        for line in &short.bullets {
            text.push_str(&readable::prose(&safe_message(line), "  - ", "    "));
        }
    } else if short.is_none() && !problems_follow {
        for line in &summary.detail {
            text.push_str(&readable::prose(&safe_message(line), "  ", "    "));
        }
    }
    for p in problems {
        let _ = writeln!(text, "  - {}", safe_message(&p.to_string()));
    }
    text.push_str(match error {
        Error::WitnessNotUpdated { .. } => {
            "Nothing was permitted. The spend was recorded and counts against the ceiling.\n"
        }
        Error::AppendUncertain { .. } => {
            "Do not proceed or retry automatically. Inspect the ledger.\n"
        }
        // Only commands that decide whether something is permitted say so.
        _ if matches!(
            command,
            "spend" | "permits" | "check" | "pass rehearse" | "pass capacity" | "status"
        ) =>
        {
            "Nothing was permitted.\n"
        }
        _ => "",
    });
    let dropped = short.is_some_and(|s| s.dropped);
    end_error_text(&mut text, (command, file, error), dropped, to_doctor);
    Output {
        code: ERROR,
        json: json!({
            "command": command,
            "result": "error",
            "file": file.map(|f| f.display().to_string()),
            "error": {
                "code": error.code(),
                "recording": recording(command, file, error),
                "seq": match error { Error::WitnessNotUpdated{seq,..}=>Some(seq), _=>None },
                "ledger": match error { Error::WitnessNotUpdated{path,..}|Error::AppendUncertain{path,..}|Error::AppendRolledBack{path,..}=>Some(path), _=>None },
                "message": message,
                "headline": summary.headline,
                "next": next,
                "line": match error {
                    Error::LedgerCorrupt { line, .. } => Some(*line),
                    _ => None,
                },
                "last_line": match error {
                    Error::LedgerCorrupt { last, .. } => Some(*last),
                    _ => None,
                },
            },
            "problems": problems_json(problems),
        }),
        text,
    }
}

fn window_json(pass: &Pass, state: &WindowState) -> Value {
    let seconds = |d: &Duration| d.whole_seconds().max(0);
    // Time left rounds down, so it never promises more than the decision
    // allows; time until opening rounds up, so nobody starts early.
    let up = |d: &Duration| crate::whole_seconds_up(*d);
    let (remaining, opens, ended, reason) = match state {
        WindowState::Valid { remaining } => (Some(seconds(remaining)), None, None, None),
        WindowState::NotYetValid { opens_in } => (None, Some(up(opens_in)), None, None),
        WindowState::Expired { ended_ago } => (None, None, Some(seconds(ended_ago)), None),
        WindowState::Revoked { reason } => (None, None, None, reason.clone()),
    };
    json!({
        "state": state.as_str(),
        "valid_from": stamp_with_fraction(pass.approval.valid_from),
        "valid_until": stamp_with_fraction(pass.approval.valid_until),
        "seconds_remaining": remaining,
        "seconds_until_open": opens,
        "seconds_since_end": ended,
        "revoked_reason": reason,
    })
}

fn window_text(pass: &Pass, state: &WindowState) -> String {
    let range = format!(
        "{} to {}",
        stamp_with_fraction(pass.approval.valid_from),
        stamp_with_fraction(pass.approval.valid_until)
    );
    match state {
        WindowState::Valid { remaining } => {
            format!("VALID, {} left ({range})", span_left(*remaining))
        }
        WindowState::NotYetValid { opens_in } => {
            format!(
                "NOT YET VALID, opens in {} ({range})",
                span_until(*opens_in)
            )
        }
        WindowState::Expired { ended_ago } => {
            format!("EXPIRED {} ago ({range})", span(*ended_ago))
        }
        WindowState::Revoked { reason } => format!(
            "REVOKED{} ({range})",
            reason
                .as_ref()
                .map_or_else(String::new, |r| format!(": {}", safe(r)))
        ),
    }
}

fn init(file: &Path) -> Output {
    match crate::write_template(file) {
        Ok(()) => Output {
            code: OK,
            json: json!({ "command": "init", "result": "ok", "file": file.display().to_string() }),
            text: format!(
                "Wrote {} (mode 0600). It approves nothing: fill it in from the owner's written approval, then run `hallpass check --pass {}`.\n",
                file.display(),
                file.display()
            ),
        },
        Err(e) => error_output("init", Some(file), &e),
    }
}

fn check(file: &Path, clock: &Clock) -> Output {
    match crate::load(file) {
        Ok(loaded) => {
            StateDir::from_env().note_revision(&loaded);
            let breadth = crate::review::breadth(&loaded.pass);
            let required_term = if loaded.pass.required_counters.is_empty() {
                "Required on every debit: none\n".to_owned()
            } else {
                format!(
                    "Required on every debit: {}\n",
                    loaded.pass.required_counters.join(", ")
                )
            };
            let target_term = if loaded.pass.require_target {
                "Every debit requires a checked destination.\n"
            } else {
                ""
            };
            let overlaps = crate::review::name_overlap_warnings(&loaded.pass);
            let mut warnings = crate::review::breadth_warnings(&breadth);
            warnings.extend(overlaps.iter().map(|w| w.message.clone()));
            warnings.extend(crate::review::duplicate_destination_warnings(&loaded.pass));
            let window = crate::review::window_warnings(&loaded.pass, Some(clock.now));
            warnings.extend(window.iter().map(|w| w.message.clone()));
            warnings.extend(approval_text_warnings(&loaded.pass));
            warnings.extend(crate::shared_directory_warning(file));
            Output {
                code: OK,
                json: json!({
                    "command": "check",
                    "now": stamp(clock.now),
                    "test_clock": clock.test,
                    "window_warnings": window,
                    "result": "ok",
                    "file": file.display().to_string(),
                    "digest": loaded.digest.to_string(),
                    "pass_id": loaded.pass.id,
                    "require_target": loaded.pass.require_target,
                    "required_counters": loaded.pass.required_counters,
                    "problems": [],
                    "breadth": breadth,
                    "warnings": warnings,
                    "name_restriction_overlaps": overlaps,
                }),
                text: format!(
                    "{}: OK, pass {} with {} destination(s) and {} ceiling(s). Declared breadth: IPv4 {}, IPv6 {}. The window is checked by `hallpass status`.\nDigest: {}\n{required_term}{target_term}",
                    file.display(),
                    loaded.pass.id,
                    loaded.pass.destinations.len(),
                    loaded.pass.ceilings.len(),
                    breadth.ipv4,
                    breadth.ipv6,
                    loaded.digest
                ),
            }
        }
        Err(e) => error_output("check", Some(file), &e),
    }
}

#[path = "cli_diff.rs"]
mod cli_diff;
#[path = "cli_verify.rs"]
mod cli_verify;

fn consumer_coverage(file: &Path, tokens: &[String]) -> Output {
    use crate::review::{Capabilities, consumer_coverage as coverage};
    let caps = match Capabilities::parse(tokens) {
        Ok(caps) => caps,
        Err(e) => return error_output("pass coverage", Some(file), &Error::Usage(e)),
    };
    let loaded = match crate::load(file) {
        Ok(p) => p,
        Err(e) => return error_output("pass coverage", Some(file), &e),
    };
    StateDir::from_env().note_revision(&loaded);
    let report = coverage(&loaded, &caps);
    let (code, result) = if report.findings.is_empty() {
        (OK, "covered")
    } else {
        (REFUSED, "gaps")
    };
    let mut text = format!(
        "Declared consumer coverage for {} ({}): {result}.\n",
        report.pass_id, report.digest
    );
    for f in &report.findings {
        let _ = writeln!(text, "{f}");
    }
    text.push_str("Each live operation still requires a policy decision.\n");
    Output {
        code,
        text,
        json: json!({"command":"pass coverage","result":result,"pass_id":report.pass_id,"digest":report.digest,"declared":caps,"require_target":report.require_target,"findings":report.findings,"file":file.display().to_string()}),
    }
}

/// The advice of [`crate::review::approval_identity_warnings`] for the
/// owner and reference of `pass`, each message after its field, as `check`
/// and `lint` give it.
fn approval_text_warnings(pass: &crate::Pass) -> Vec<String> {
    crate::review::approval_identity_warnings(&pass.approval.owner, &pass.approval.reference)
        .into_iter()
        .map(|p| format!("{} {}", p.field, p.message))
        .collect()
}

/// The lint report. Its first line counts every finding it lists and every
/// warning `emit` prints for it, so a report with only a warning does not
/// read as clean.
fn review_lint(file: &Path, clock: &Clock, strict: bool) -> Output {
    let loaded = match crate::load(file) {
        Ok(v) => v,
        Err(e) => return error_output("pass lint", Some(file), &e),
    };
    StateDir::from_env().note_revision(&loaded);
    let report = crate::review::lint(&loaded.pass, clock.now);
    let findings = report.findings;
    let ports = report.port_findings;
    let edges = report.edge_findings;
    let truncated = report.truncated;
    let stale: Vec<String> = crate::review::name_overlap_warnings(&loaded.pass)
        .into_iter()
        .filter(|w| w.code == "overlap-acknowledgement-unmatched")
        .map(|w| w.message)
        .collect();
    let window = crate::review::window_warnings(&loaded.pass, Some(clock.now));
    let mut warnings = stale;
    warnings.extend(crate::review::duplicate_destination_warnings(&loaded.pass));
    warnings.extend(window.iter().map(|w| w.message.clone()));
    warnings.extend(approval_text_warnings(&loaded.pass));
    let mut text = format!(
        "{} advisory finding(s) and {} warning(s) for {}\n",
        findings.len() + ports.len() + edges.len(),
        warnings.len(),
        loaded.pass.id
    );
    if truncated {
        text.push_str("Additional overlaps omitted after 256 findings.\n");
    }
    for f in &findings {
        let _ = writeln!(
            text,
            "{}: {} overlaps {} in {} on {}-{} / {} (example {}, effective unnamed permission: {}){}{}",
            f.code,
            f.named_label,
            f.unnamed_label,
            f.network,
            f.port,
            f.port_end,
            f.protocol,
            f.address,
            f.effective,
            f.inactive_reason
                .as_ref()
                .map_or(String::new(), |r| format!(" ({r})")),
            if f.acknowledged {
                " [acknowledged by the owner in the pass; still applies]"
            } else {
                ""
            }
        );
    }
    for f in &ports {
        let _ = writeln!(text, "{}: {}", f.code, f.message);
    }
    for f in &edges {
        let _ = writeln!(text, "{}: {}", f.code, f.message);
    }
    let mut listed = json!(findings);
    if let Some(list) = listed.as_array_mut() {
        list.extend(ports.iter().map(|f| json!(f)));
        list.extend(edges.iter().map(|f| json!(f)));
    }
    // Only findings decide --strict; the warnings list is advice about the
    // window, the names and the approval text.
    let failing = listed
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| f["severity"] == "warning")
        .count();
    let failed = strict && failing > 0;
    if failed {
        let _ = writeln!(
            text,
            "--strict: {failing} finding(s) at severity warning. Ask the owner about each one, or fix the destinations, then run pass lint --strict again."
        );
    }
    Output {
        code: if failed { REFUSED } else { OK },
        json: json!({"command":"pass lint","result":if failed {"findings"} else {"ok"},"strict":strict,"failing_findings":failing,"file":file.display().to_string(),"digest":loaded.digest.to_string(),"findings":listed,"truncated":truncated,"warnings":warnings,"window_warnings":window}),
        text,
    }
}

/// One summary line, then one line per mutation.
fn strength_text(report: &Value, out: &mut String) {
    let count = |key: &str| report[key].as_u64().unwrap_or(0);
    let _ = writeln!(
        out,
        "{} mutation(s) tested, {} survived, {} skipped.",
        count("mutations_tested"),
        count("mutations_survived"),
        count("mutations_skipped")
    );
    let field = |v: &Value| {
        v.as_str()
            .map_or_else(String::new, |t| safe(t).into_owned())
    };
    for mutation in report["mutations"].as_array().into_iter().flatten() {
        let _ = write!(
            out,
            "  {:<14} {}",
            field(&mutation["status"]),
            field(&mutation["changed_term"])
        );
        if let Some(first) = mutation["first_distinguishing_case"].as_object() {
            let _ = write!(
                out,
                " (case {}: {} -> {})",
                field(&first["id"]),
                field(&first["baseline"]),
                field(&first["mutated"])
            );
        }
        if let Some(reason) = mutation["reason"].as_str() {
            let _ = write!(out, " ({})", safe(reason));
        }
        out.push('\n');
    }
}

fn review_cases(file: &Path, cases_file: &Path, strength: bool) -> Output {
    let loaded = match crate::load(file) {
        Ok(v) => v,
        Err(e) => return error_output("pass test", Some(file), &e),
    };
    StateDir::from_env().note_revision(&loaded);
    let mut file_handle = match crate::open_input(cases_file) {
        Ok(v) => v,
        Err(e) => return error_output("pass test", Some(cases_file), &e),
    };
    let mut bytes = Vec::new();
    if let Err(e) = file_handle
        .by_ref()
        .take(256 * 1024 + 1)
        .read_to_end(&mut bytes)
    {
        return error_output("pass test", Some(cases_file), &Error::Usage(e.to_string()));
    }
    if bytes.len() > 256 * 1024 {
        return error_output(
            "pass test",
            Some(cases_file),
            &Error::Usage("case suite exceeds 256 KiB".to_owned()),
        );
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return error_output(
            "pass test",
            Some(cases_file),
            &Error::Usage("case suite is not UTF-8".to_owned()),
        );
    };
    let reviewed = if strength {
        crate::review::cases_with_strength(&loaded.pass, &text)
            .map(|(rows, report)| (rows, Some(report)))
    } else {
        crate::review::cases(&loaded.pass, &text).map(|rows| (rows, None))
    };
    let (results, strength_report) = match reviewed {
        Ok(v) => v,
        Err(e) => return error_output("pass test", Some(cases_file), &Error::Usage(e)),
    };
    let mismatches = results.iter().filter(|v| v["match"] == false).count();
    let mut output = Output {
        code: if mismatches == 0 { OK } else { REFUSED },
        json: json!({"command":"pass test","result":if mismatches==0{"ok"}else{"mismatch"},"file":file.display().to_string(),"cases":cases_file.display().to_string(),"digest":loaded.digest.to_string(),"results":results,"mismatches":mismatches,"warnings":[]}),
        text: {
            let mut text = format!(
                "{} case(s), {} mismatch(es), digest {}\n",
                results.len(),
                mismatches,
                loaded.digest
            );
            for result in &results {
                if result["match"] == false {
                    let _ = writeln!(
                        text,
                        "MISMATCH {}: expected {}, actual {}",
                        result["id"], result["expected"], result["actual"]
                    );
                }
            }
            text
        },
    };
    if let Some(report) = strength_report {
        let status = report["result"].as_str().unwrap_or("error");
        let _ = writeln!(output.text, "Mutation-strength result: {status}.");
        strength_text(&report, &mut output.text);
        if report["truncated"] == true {
            output.text.push_str(
                "Mutation analysis was truncated; it does not establish full suite strength.\n",
            );
        }
        output.code = if status == "complete" { OK } else { REFUSED };
        output.json["result"] = status.into();
        output.json["mutation_strength"] = report;
    }
    output
}

/// The id for an owner and reference, or a usage error when a pass could not
/// hold them: each problem names the option, its pass field and what is
/// wrong, as `check` does, and JSON lists them under `problems`. An id that
/// depends on how the text was typed comes with a warning for each field
/// that makes it so.
fn approval_id(owner: &str, reference: &str) -> Output {
    let flag = |field: &str| {
        let name = field.strip_prefix("approval.").unwrap_or(field);
        format!("--{name} ({field})")
    };
    match crate::review::approval_id(owner, reference) {
        Ok(id) => {
            let warnings: Vec<String> = crate::review::approval_identity_warnings(owner, reference)
                .into_iter()
                .map(|p| format!("{} {}", flag(&p.field), p.message))
                .collect();
            Output {
                code: OK,
                json: json!({"command":"pass id","result":"ok","id":id,"owner":owner,"reference":reference,"warnings":warnings}),
                text: format!("{id}\n"),
            }
        }
        Err(problems) => {
            let mut message = String::new();
            for p in &problems {
                let _ = write!(message, "{} {}. ", flag(&p.field), p.message);
            }
            message.push_str(
                "A pass with this owner and reference would not load, so no id was printed",
            );
            let mut output = error_output("pass id", None, &Error::Usage(message));
            output.json["problems"] = problems_json(&problems);
            output
        }
    }
}

/// The `Window:` line. A pass put back after a revocation is refused whatever
/// its dates say, so the refusal leads and the dates follow.
fn window_line(pass: &Pass, state: &WindowState, refusal: Option<&Refusal>) -> String {
    match refusal {
        Some(r) if r.code == crate::RefusalCode::RevokedEarlier => format!(
            "REFUSED: {} (by its dates alone: {})",
            r.code.as_str(),
            window_text(pass, state)
        ),
        _ => window_text(pass, state),
    }
}

fn status_text(
    file: &Path,
    loaded: &LoadedPass,
    tally: &crate::Tally,
    state: &WindowState,
    refusal: Option<&Refusal>,
) -> String {
    let pass = &loaded.pass;
    let mut text = format!(
        "Pass {} {} ({})\nApproved by: {} (reference: {})\nOperator: {}\nWindow: {}\n",
        pass.id,
        quoted(&pass.name),
        safe(&file.display().to_string()),
        safe(&pass.approval.owner),
        safe(&pass.approval.reference),
        safe(&pass.approval.operator),
        window_line(pass, state, refusal)
    );
    text.push_str("Destinations:\n");
    for d in &pass.destinations {
        let _ = writeln!(
            text,
            "  {:<16} {:<24} {} {}{}{}{}",
            d.label,
            d.network.to_string(),
            d.protocol,
            d.ports,
            d.hostname.as_ref().map_or_else(String::new, |h| format!(
                "  (owner calls it {}; grants nothing)",
                safe(h)
            )),
            if d.names.is_empty() {
                String::new()
            } else {
                format!(
                    "  [only as: {}]",
                    d.names
                        .iter()
                        .map(crate::HostName::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            },
            if d.whole_network_approved {
                "  [whole network approved]"
            } else {
                ""
            }
        );
    }
    if !pass.required_counters.is_empty() {
        let _ = writeln!(
            text,
            "Required on every debit: {}",
            pass.required_counters.join(", ")
        );
    }
    if pass.require_target {
        text.push_str("Every debit requires a checked destination.\n");
    }
    text.push_str("Ceilings:\n");
    if pass.ceilings.is_empty() {
        text.push_str("  none\n");
    }
    for (name, total) in &pass.ceilings {
        let spent = tally.spent(name);
        let _ = if spent > *total {
            writeln!(
                text,
                "  {name:<16} {total} total, {spent} spent, 0 left: OVER by {} (more is spent than the ceiling allows, for example because the ceiling was lowered after spending; nothing more can be spent)",
                spent - total
            )
        } else {
            writeln!(
                text,
                "  {name:<16} {total} total, {spent} spent, {} left",
                total - spent
            )
        };
    }
    for (name, spent) in tally
        .spent
        .iter()
        .filter(|(n, _)| !pass.ceilings.contains_key(*n))
    {
        let _ = writeln!(
            text,
            "  {name:<16} no ceiling in this pass any more, {spent} spent earlier"
        );
    }
    let _ = writeln!(text, "Digest: {}", loaded.digest);
    if let Some(r) = refusal {
        let _ = writeln!(
            text,
            "This pass permits NOTHING now: {}.",
            safe_message(&r.message)
        );
    }
    text
}

fn rehearse(file: &Path, scenario: &Path) -> Output {
    note_revision_of(file);
    let report = match crate::scenario::rehearse(file, scenario, &StateDir::from_env()) {
        Ok(report) => report,
        Err(error) => return error_output("pass rehearse", Some(file), &error),
    };
    let (code, result, outcome) = if report.stopped_at.is_some() {
        (REFUSED, "simulation-refused", "stopped at a refused step")
    } else {
        (OK, "simulated", "every step fits")
    };
    let mut text = format!(
        "Simulation: {outcome} for {} ({})\n",
        report.pass_id, report.digest
    );
    for step in &report.steps {
        let _ = writeln!(text, "  {} at {}: {}", step.id, step.at, step.status);
        for balance in &step.balances {
            let _ = writeln!(
                text,
                "    {}: {} -> {}",
                balance.counter, balance.before, balance.after
            );
        }
        if let Some(reason) = &step.refusal {
            let _ = writeln!(text, "    {}: {}", reason.code, reason.message);
        }
    }
    let mut json = json!(report);
    json["command"] = json!("pass rehearse");
    json["result"] = json!(result);
    Output { code, json, text }
}

fn status(file: &Path, clock: &Clock) -> Output {
    status_with_clock(file, clock, &StateDir::from_env(), || clock.sample())
}

/// An overlap the owner acknowledged is one line of text, not a warning on
/// every call; `check` and `lint` still show it in full.
fn status_overlaps(
    overlaps: &[crate::review::NameOverlapWarning],
    warnings: &mut Vec<String>,
    text: &mut String,
) {
    warnings.extend(
        overlaps
            .iter()
            .filter(|w| !w.acknowledged)
            .map(|w| w.message.clone()),
    );
    let acknowledged = overlaps.iter().filter(|w| w.acknowledged).count();
    if acknowledged > 0 {
        let _ = writeln!(
            text,
            "Note: {acknowledged} name-restriction overlap(s) acknowledged by the owner in the pass; they still apply. `hallpass check` and `hallpass pass lint` list them."
        );
    }
}

/// The clock-rollback warning and the clock-mix warning, if any.
fn clock_warnings(view: &crate::LedgerView, file: &Path, now: OffsetDateTime) -> Vec<String> {
    let mut warnings: Vec<String> = view.clock_warning(now).into_iter().collect();
    warnings.extend(view.clock_mix_warning(file));
    warnings
}

#[allow(clippy::too_many_lines)]
fn status_with_clock(
    file: &Path,
    clock: &Clock,
    state_dir: &StateDir,
    sample: impl FnOnce() -> OffsetDateTime,
) -> Output {
    let mut loaded = match crate::load(file) {
        Ok(l) => l,
        Err(e) => return error_output("status", Some(file), &e),
    };
    let mut view = match crate::read_summary(&loaded, state_dir) {
        Ok(v) => v,
        Err(e) => return error_output("status", Some(file), &e),
    };
    // An old revision put back is a refusal (below), not only a warning.
    let _ = state_dir.observe_revision_warning(&mut loaded);
    view.warnings.extend(state_dir.observe_pass_file(&loaded));
    view.warnings.extend(crate::future_mtime_warning(file));
    let now = sample();
    view.warnings.extend(clock_warnings(&view, file, now));
    let tally = &view.tally;
    let pass = &loaded.pass;
    let state = pass.window_at(now);
    let refusal = loaded
        .earlier_revocation
        .as_ref()
        .map(crate::EarlierRevocation::refusal)
        .or_else(|| pass.check_window(now, Duration::ZERO).err());
    let destinations: Vec<Value> = pass
        .destinations
        .iter()
        .map(|d| {
            json!({
                "label": d.label,
                "kind": if d.network.is_host() { "address" } else { "network" },
                "destination": d.network.to_string(),
                "protocol": d.protocol.as_str(),
                "ports": d.ports.ranges().iter().map(|(s, e)| json!({"start": s, "end": e})).collect::<Vec<_>>(),
                "ports_text": d.ports.to_string(),
                "hostname": d.hostname,
                "names": d.names.iter().map(crate::HostName::as_str).collect::<Vec<_>>(),
                "whole_network_approved": d.whole_network_approved,
                "overlap_acknowledged": d.overlap_acknowledged,
            })
        })
        .collect();
    let counters: Vec<Value> = pass
        .ceilings
        .iter()
        .map(|(name, total)| {
            let spent = tally.spent(name);
            json!({
                "name": name,
                "total": total,
                "spent": spent,
                "remaining": total.saturating_sub(spent),
                "over_ceiling": spent > *total,
                "over_by": spent.saturating_sub(*total),
            })
        })
        .collect();
    let unlisted: Vec<Value> = tally
        .spent
        .iter()
        .filter(|(name, _)| !pass.ceilings.contains_key(*name))
        .map(|(name, spent)| json!({ "name": name, "spent": spent }))
        .collect();

    let breadth = crate::review::breadth(pass);
    let mut warnings = view.warnings.clone();
    warnings.extend(crate::review::breadth_warnings(&breadth));
    let window_warnings = crate::review::window_warnings(pass, Some(now));
    warnings.extend(window_warnings.iter().map(|w| w.message.clone()));
    let overlaps = crate::review::name_overlap_warnings(pass);
    let mut text = status_text(file, &loaded, tally, &state, refusal.as_ref());
    status_overlaps(&overlaps, &mut warnings, &mut text);
    let _ = writeln!(
        text,
        "Declared breadth: IPv4 {}, IPv6 {}.",
        breadth.ipv4, breadth.ipv6
    );
    let _ = writeln!(text, "Ledger: {}", ledger_state_text(&view));
    Output {
        code: if refusal.is_some() { REFUSED } else { OK },
        json: json!({
            "command": "status",
            "result": if refusal.is_some() { "refused" } else { "ok" },
            "file": file.display().to_string(),
            "digest": loaded.digest.to_string(),
            "now": stamp(now),
            "test_clock": clock.test,
            "pass": {
                "id": pass.id,
                "name": pass.name,
                "owner": pass.approval.owner,
                "reference": pass.approval.reference,
                "operator": pass.approval.operator,
            },
            "window": window_json(pass, &state),
            "destinations": destinations,
            "breadth": breadth,
            "counters": counters,
            "required_counters": pass.required_counters,
            "require_target": pass.require_target,
            "unlisted_spends": unlisted,
            "ledger": ledger_json(&view),
            "warnings": warnings,
            "window_warnings": window_warnings,
            "name_restriction_overlaps": overlaps,
            "refusal": refusal.as_ref().map(refusal_json),
        }),
        text,
    }
}

fn parse_targets(values: &[String], name: Option<&str>) -> Result<Vec<NamedTarget>, Error> {
    if values.len() > crate::MAX_TARGETS {
        return Err(Error::Usage(format!(
            "at most {} targets can be checked per question",
            crate::MAX_TARGETS
        )));
    }
    let mut targets = values
        .iter()
        .map(|v| {
            v.parse::<NamedTarget>()
                .map_err(|e| Error::Usage(format!("--to: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(name) = name {
        let [target] = targets.as_mut_slice() else {
            return Err(Error::Usage("--name requires exactly one --to; use --to ADDRESS:PORT/PROTO@NAME for per-target names".into()));
        };
        if target.name.is_some() {
            return Err(Error::Usage("supply the name once per target".into()));
        }
        target.name = Some(name.parse().map_err(Error::Usage)?);
    }
    Ok(targets)
}

fn targets_json(targets: &[NamedTarget], labels: &[String]) -> Value {
    json!(targets.iter().enumerate().map(|(i,t)|json!({"target": t.target.to_string(),"name": t.name.as_ref().map(crate::HostName::as_str),"label":labels.get(i)})).collect::<Vec<_>>())
}

fn permits(
    file: &Path,
    to: &[String],
    name: Option<&str>,
    digest: Option<&str>,
    duration: u32,
    clock: &Clock,
) -> Output {
    let call = || {
        let targets = parse_targets(to, name)?;
        let expected = digest
            .map(str::parse::<Digest>)
            .transpose()
            .map_err(Error::Usage)?;
        let mut request = crate::PermitRequest::targets(targets);
        request.digest = expected;
        request.duration = Duration::seconds(i64::from(duration));
        let result = clock.hallpass(file).permits(&request)?;
        Ok::<_, Error>((request.targets, result))
    };
    let (targets, outcome) = match call() {
        Ok(value) => value,
        Err(e) => return error_output("permits", Some(file), &e),
    };
    let asked = targets
        .iter()
        .map(|t| {
            t.name
                .as_ref()
                .map_or_else(|| t.target.to_string(), |n| format!("{} as {n}", t.target))
        })
        .collect::<Vec<_>>()
        .join(", ");
    let now = outcome.now;
    let loaded = outcome.loaded;
    let state = loaded.pass.window_at(now);
    let labels = outcome.labels.as_slice();
    let refused = outcome.refusal.as_ref();
    let text = refused.map_or_else(
        || {
            format!(
                "ALLOWED: {asked} by destination {} of pass {} (window: {})\n",
                labels.join(", "),
                loaded.pass.id,
                window_text(&loaded.pass, &state)
            )
        },
        |r| {
            readable::prose(
                &format!("REFUSED: {asked}: {}", sentence(&r.message)),
                "",
                "  ",
            ) + &cli_topics::more(None, Some(r.code.as_str()))
        },
    );
    Output {
        code: if refused.is_some() { REFUSED } else { OK },
        text,
        json: json!({
            "command":"permits","result":if refused.is_some(){"refused"}else{"allowed"},"file":file.display().to_string(),"digest":loaded.digest.to_string(),"pass_id":loaded.pass.id,
            "now":stamp(now),"test_clock":clock.test,"refusal":refused.map(refusal_json),"refused_target":outcome.refused_target,"targets":targets_json(&targets,labels),"window":window_json(&loaded.pass,&state),"warnings":outcome.warnings
        }),
    }
}

struct SpendArgs<'a> {
    batch: Option<&'a str>,
    unit: &'a cli_debit::DebitUnit,
    lock_timeout_ms: Option<u64>,
    caller_ref: Option<&'a str>,
    require_new_ref: bool,
    dry_run: bool,
    note: Option<&'a str>,
}

/// Tell the user, on stderr only (so JSON stdout stays one object), that the
/// command is still waiting for a lock: the writer lock of a spend, adoption
/// or reconciliation, or the ledger lock of a read.
fn announce_lock_wait(wait: &crate::LockWait) {
    let path = wait.path.display().to_string();
    let path = safe(&path);
    let who = wait.holder_pid.map_or_else(
        || format!("held by another process; find it with `fuser {path}`"),
        |pid| format!("held by process {pid}"),
    );
    let lock = if wait.shared { "ledger" } else { "writer" };
    let end = wait.give_up_in.map_or_else(
        || "press Ctrl-C to give up, or use --lock-timeout-ms to stop waiting".to_owned(),
        |left| {
            format!(
                "giving up in {} ms (--lock-timeout-ms); press Ctrl-C to stop sooner",
                left.as_millis()
            )
        },
    );
    stderr_line(&readable::paths(&format!(
        "hallpass: waiting for the {lock} lock on {path}, {who}. Nothing is recorded yet; {end}."
    )));
}

fn spend(args: &SpendArgs<'_>, clock: &Clock) -> Output {
    let file = &args.unit.file;
    if let Some(source) = args.batch {
        return cli_batch::run(source, args.unit, args.lock_timeout_ms, clock);
    }
    let mut request = match args.unit.request() {
        Ok(request) => request,
        Err(e) => return error_output("spend", Some(file), &e),
    };
    request.note = args.note.map(str::to_owned);
    request.caller_ref = args.caller_ref.map(str::to_owned);
    request.require_new_ref = args.require_new_ref;
    request.dry_run = args.dry_run;
    let mut pass = clock.hallpass(file).on_lock_wait(announce_lock_wait);
    if let Some(ms) = args.lock_timeout_ms {
        pass = pass.lock_timeout(std::time::Duration::from_millis(ms));
    }
    let outcome = match pass.spend(&request) {
        Ok(o) => o,
        Err(e) => {
            let hint = cli_debit::order_hint("spend", args.unit);
            return error_output_with("spend", Some(file), &e, hint);
        }
    };
    // `spend COUNTER` reads as one sentence; `--charge` lists each charge.
    let one_line = args.unit.counter.is_some() && args.caller_ref.is_none();
    let mut more = None;
    let (result, code, mut text) = match (&outcome.refusal, outcome.seq) {
        (Some(r), _) => {
            let (text, rest) = refusal_text(&r.message, r.code.as_str(), file);
            more = Some(rest);
            ("refused", REFUSED, text)
        }
        (None, Some(seq)) if one_line => (
            "allowed",
            OK,
            recorded_text(&outcome, &request.targets, seq),
        ),
        (None, Some(seq)) => ("allowed", OK, format!("RECORDED: ledger entry {seq}\n")),
        (None, None) if one_line => (
            "would-allow",
            OK,
            outcome.charges.first().map_or_else(String::new, |c| {
                format!(
                    "WOULD ALLOW: {} {}; no debit recorded.\n",
                    c.amount, c.counter
                )
            }),
        ),
        (None, None) => (
            "would-allow",
            OK,
            "WOULD ALLOW: no debit recorded\n".to_owned(),
        ),
    };
    if !one_line {
        for charge in &outcome.charges {
            let remaining = charge
                .remaining
                .map_or_else(|| "unknown".to_owned(), |n| n.to_string());
            let _ = writeln!(
                text,
                "  {} {} ({} spent, {remaining} left)",
                charge.amount, charge.counter, charge.spent
            );
        }
    }
    // The one-sentence form already names the checked target and its label.
    if let Some(receipt) = outcome.receipt.as_ref().filter(|_| !one_line) {
        let _ = writeln!(text, "  receipt {}", debit_receipt_text(receipt));
    }
    if let Some(more) = &more {
        more.end(&mut text);
    }
    let json = cli_debit::SpendReply {
        result,
        file,
        digest: outcome.digest,
        pass_id: &outcome.pass_id,
        now: outcome.now,
        test_clock: clock.test,
        charges: outcome.charges.iter().map(Into::into).collect(),
        seq: outcome.seq,
        note: args.note,
        targets: &request.targets,
        labels: &outcome.labels,
        refused_target: outcome.refused_target,
        receipt: outcome.receipt.as_ref(),
        refusal: outcome.refusal.as_ref(),
        reference_evidence: outcome.reference_evidence.as_ref(),
        warnings: &outcome.warnings,
    }
    .json();
    Output { code, json, text }
}

/// `RECORDED:` for a one-counter spend, in one sentence.
fn recorded_text(outcome: &crate::SpendOutcome, targets: &[NamedTarget], seq: u64) -> String {
    let Some(charge) = outcome.charges.first() else {
        return format!("RECORDED: ledger entry {seq}\n");
    };
    let asked = targets.first().map(|t| {
        t.name
            .as_ref()
            .map_or_else(|| t.target.to_string(), |n| format!("{} as {n}", t.target))
    });
    format!(
        "RECORDED: {} {}{} ({} of {} spent, {} left; ledger entry {seq})\n",
        charge.amount,
        charge.counter,
        match (&asked, outcome.labels.first()) {
            (Some(asked), Some(label)) => format!(" for {asked} by destination {label}"),
            _ => String::new(),
        },
        charge.spent,
        charge
            .total
            .map_or_else(|| "unknown".to_owned(), |t| t.to_string()),
        charge.remaining.unwrap_or(0)
    )
}

/// A receipt in `spend` and `ledger` text: every value quoted once.
fn debit_receipt_text(receipt: &crate::DebitReceipt) -> String {
    let mut parts = Vec::new();
    if let Some(reference) = &receipt.caller_ref {
        parts.push(format!("ref {}", quoted(reference)));
    }
    if !receipt.targets.is_empty() {
        let targets = receipt
            .targets
            .iter()
            .map(|t| {
                let name = t
                    .name
                    .as_deref()
                    .map_or_else(String::new, |n| format!(" name {}", quoted(n)));
                format!("{}{name} label {}", quoted(&t.target), quoted(&t.label))
            })
            .collect::<Vec<_>>()
            .join("; ");
        parts.push(format!("targets {targets}"));
    }
    parts.join(", ")
}

/// Note the revision of a pass that a command reads by path (the state
/// directory remembers a revocation: `<pass id>.revoked`). Best effort.
fn note_revision_of(file: &Path) {
    if let Ok(loaded) = crate::load(file) {
        StateDir::from_env().note_revision(&loaded);
    }
}

fn digest(file: &Path) -> Output {
    match crate::load(file) {
        Ok(loaded) => {
            StateDir::from_env().note_revision(&loaded);
            Output {
                code: OK,
                json: json!({
                    "command": "pass digest",
                    "result": "ok",
                    "file": file.display().to_string(),
                    "digest": loaded.digest.to_string(),
                    "pass_id": loaded.pass.id,
                }),
                text: format!("{}\n", loaded.digest),
            }
        }
        Err(e) => error_output("pass digest", Some(file), &e),
    }
}

/// The short form of a digest for a table column: `sha256:` and 12 hex digits.
fn short_digest(digest: &Digest) -> String {
    digest.to_string().chars().take(19).collect()
}

/// Counter name, amount spent, and the pass's total for it.
type Total<'a> = (&'a str, u64, Option<u64>);

/// What `--tail` and `--since` left of the ledger.
struct Slice {
    tail: Option<usize>,
    since: Option<u64>,
    from: Option<u64>,
    to: Option<u64>,
    of: usize,
}

impl Slice {
    fn json(&self) -> Value {
        json!({"from": self.from, "to": self.to, "of": self.of})
    }

    fn text(&self) -> String {
        let mut by = Vec::new();
        if let Some(since) = self.since {
            by.push(format!("--since {since}"));
        }
        if let Some(tail) = self.tail {
            by.push(format!("--tail {tail}"));
        }
        let which = match (self.from, self.to) {
            (Some(from), Some(to)) => format!("entries {from} to {to}"),
            _ => "no entries".to_owned(),
        };
        format!(
            "Showing {which} of {} in the ledger ({}); totals cover the whole ledger.",
            self.of,
            by.join(", ")
        )
    }
}

/// The ledger events to print, after `--counter`, `--since` and `--tail`.
struct Selected<'a> {
    entries: Vec<&'a crate::LedgerEntry>,
    debits: Vec<&'a crate::LedgerDebit>,
    adoptions: Vec<&'a crate::Adoption>,
    reconciliations: Vec<&'a crate::ReferenceReconciliation>,
    slice: Option<Slice>,
}

fn select_rows<'a>(
    view: &'a crate::LedgerView,
    counter: Option<&str>,
    tail: Option<usize>,
    since: Option<u64>,
) -> Selected<'a> {
    let wanted = |name: &str| counter.is_none_or(|c| c == name);
    let mut entries: Vec<&crate::LedgerEntry> =
        view.entries.iter().filter(|e| wanted(&e.counter)).collect();
    let mut debits: Vec<&crate::LedgerDebit> = view
        .debits
        .iter()
        .filter(|e| e.charges.iter().any(|charge| wanted(&charge.counter)))
        .collect();
    let mut adoptions: Vec<&crate::Adoption> = view.adoptions.iter().collect();
    let mut reconciliations: Vec<&crate::ReferenceReconciliation> =
        view.reconciliations.iter().collect();
    let slice = if tail.is_some() || since.is_some() {
        let mut seqs: Vec<u64> = entries
            .iter()
            .map(|e| e.seq)
            .chain(debits.iter().map(|e| e.seq))
            .chain(adoptions.iter().map(|a| a.seq))
            .chain(reconciliations.iter().map(|r| r.seq))
            .filter(|seq| since.is_none_or(|s| *seq >= s))
            .collect();
        seqs.sort_unstable();
        if let Some(n) = tail {
            seqs.drain(..seqs.len().saturating_sub(n));
        }
        let keep: std::collections::HashSet<u64> = seqs.iter().copied().collect();
        entries.retain(|e| keep.contains(&e.seq));
        debits.retain(|e| keep.contains(&e.seq));
        adoptions.retain(|a| keep.contains(&a.seq));
        reconciliations.retain(|r| keep.contains(&r.seq));
        Some(Slice {
            tail,
            since,
            from: seqs.first().copied(),
            to: seqs.last().copied(),
            of: view.entries.len()
                + view.debits.len()
                + view.adoptions.len()
                + view.reconciliations.len(),
        })
    } else {
        None
    };
    Selected {
        entries,
        debits,
        adoptions,
        reconciliations,
        slice,
    }
}

/// The last `ledger` column. A receipt and a note each carry their own label.
/// The receipt comes first, with every value in it quoted, and the note comes
/// last and runs to the end of the line, so a note cannot pass for a receipt.
fn details_text(note: Option<&str>, receipt: Option<&str>) -> String {
    let mut parts = Vec::new();
    if let Some(receipt) = receipt {
        parts.push(format!("receipt: {receipt}"));
    }
    if let Some(note) = note {
        parts.push(format!("note: {}", safe(note)));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" {}", parts.join("  "))
    }
}

/// How many references of a reconciliation `ledger` text names.
const SHOWN_REFERENCES: usize = 10;

/// A reference reconciliation as one row of `ledger` text: the adoption it
/// reconciles and the number of references, then, as in the details column,
/// the first few references, each quoted, and the reason last, so the
/// reason runs to the end of the line and cannot pass for a reference.
fn reconciliation_row_text(r: &crate::ReferenceReconciliation) -> String {
    let mut shown: Vec<String> = r
        .references
        .iter()
        .take(SHOWN_REFERENCES)
        .map(|reference| quoted(reference))
        .collect();
    if r.references.len() > SHOWN_REFERENCES {
        shown.push(format!(
            "and {} more (see --format json)",
            r.references.len() - SHOWN_REFERENCES
        ));
    }
    let listed = if shown.is_empty() {
        String::new()
    } else {
        format!("  references: {}", shown.join(", "))
    };
    format!(
        "  {:>5}  {:<20}  REFERENCES RECONCILED for the adoption at {}: {} reference(s){listed}  reason: {}",
        r.seq,
        stamp(r.time),
        r.adoption,
        r.references.len(),
        safe(&r.reason)
    )
}

/// One line per charge of a debit unit, in the columns of a plain spend; the
/// first line carries the sequence, time, digest and details.
fn debit_rows_text(e: &crate::LedgerDebit, counter: Option<&str>) -> String {
    let details = details_text(
        e.note.as_deref(),
        e.receipt.as_ref().map(debit_receipt_text).as_deref(),
    );
    // One line per charge, in the same columns as a plain spend; the
    // first line carries the sequence, time, digest and note. With
    // --counter, only that counter's charge is a row.
    let mut lines = Vec::new();
    let charges = e
        .charges
        .iter()
        .filter(|charge| counter.is_none_or(|c| c == charge.counter));
    for (i, charge) in charges.enumerate() {
        let (seq, time, digest, tail) = if i == 0 {
            (
                e.seq.to_string(),
                stamp(e.time),
                short_digest(&e.digest),
                format!("DEBIT of {} counter(s){details}", e.charges.len()),
            )
        } else {
            (String::new(), String::new(), String::new(), String::new())
        };
        lines.push(
            format!(
                "  {seq:>5}  {time:<20}  {:<16} {:>8}  {digest:<19}  {tail}",
                charge.counter, charge.amount
            )
            .trim_end()
            .to_owned(),
        );
    }
    lines.join("\n")
}

fn ledger_text(
    loaded: &LoadedPass,
    view: &crate::LedgerView,
    selected: &Selected<'_>,
    totals: &[Total<'_>],
    counter: Option<&str>,
) -> String {
    let (entries, debits, adoptions) = (&selected.entries, &selected.debits, &selected.adoptions);
    let pass = &loaded.pass;
    let mut text = String::new();
    let ledger_shown = safe(&view.path.display().to_string()).into_owned();
    if view.exists {
        let _ = writeln!(text, "Ledger of pass {} ({ledger_shown})", pass.id);
        text.push_str(&rehearsal_text(view));
        if let Some(c) = counter {
            let _ = writeln!(
                text,
                "Only counter {c} (adoptions and reference reconciliations are always shown)."
            );
        }
        if let Some(slice) = &selected.slice {
            let _ = writeln!(text, "{}", slice.text());
        }
        let mut rows: Vec<(u64, String)> = entries
            .iter()
            .map(|e| {
                (
                    e.seq,
                    format!(
                        "  {:>5}  {:<20}  {:<16} {:>8}  {:<19} {}",
                        e.seq,
                        stamp(e.time),
                        e.counter,
                        e.amount,
                        short_digest(&e.digest),
                        details_text(e.note.as_deref(), None)
                    ),
                )
            })
            .collect();
        rows.extend(debits.iter().map(|e| (e.seq, debit_rows_text(e, counter))));
        rows.extend(adoptions.iter().map(|a| {
            (
                a.seq,
                format!(
                    "  {:>5}  {:<20}  ADOPTED, carried from the witness: {}; reason: {}",
                    a.seq,
                    stamp(a.time),
                    crate::totals_text(&a.carried),
                    safe(&a.reason)
                ),
            )
        }));
        rows.extend(
            selected
                .reconciliations
                .iter()
                .map(|r| (r.seq, reconciliation_row_text(r))),
        );
        rows.sort_by_key(|(seq, _)| *seq);
        if rows.is_empty() {
            text.push_str("  no entries\n");
        } else {
            let _ = writeln!(
                text,
                "  {:>5}  {:<20}  {:<16} {:>8}  {:<19}  details",
                "seq", "time", "counter", "n", "digest"
            );
        }
        for (_, row) in rows {
            let _ = writeln!(text, "{}", row.trim_end());
        }
    } else {
        let _ = writeln!(
            text,
            "No ledger yet for pass {} ({ledger_shown} does not exist): nothing has been spent.",
            pass.id
        );
    }
    text.push_str("Totals:\n");
    if totals.is_empty() {
        text.push_str("  none\n");
    }
    for (name, spent, total) in totals {
        let _ = match total {
            Some(t) if spent > t => writeln!(
                text,
                "  {name:<16} {spent} spent of {t}: OVER by {}",
                spent - t
            ),
            Some(t) => writeln!(text, "  {name:<16} {spent} spent of {t}"),
            None => writeln!(text, "  {name:<16} {spent} spent (no ceiling in this pass)"),
        };
    }
    let _ = writeln!(text, "Ledger: {}", ledger_state_text(view));
    if let Some(seq) = view.unreconciled_adoption {
        let _ = writeln!(
            text,
            "References: the adoption at {seq} may have lost lines and is not reconciled, so guarded spends (--require-new-ref) are refused as reference-inconclusive (see hallpass help ledger references)."
        );
    }
    let _ = writeln!(text, "Current pass digest: {}", loaded.digest);
    text
}

/// The line that says a ledger holds test-clock lines, or nothing.
fn rehearsal_text(view: &crate::LedgerView) -> String {
    view.test_clock_from.map_or_else(String::new, |seq| {
        format!(
            "REHEARSAL: from entry {seq}, this ledger was recorded under a test clock (HALLPASS_UNSAFE_TEST_CLOCK). Those times are not the real time, and an audit of this ledger is never complete.\n"
        )
    })
}

/// One line on the ledger and its witness, for `status` and `ledger`.
fn ledger_state_text(view: &crate::LedgerView) -> String {
    use crate::WitnessStatus as W;
    if !view.exists {
        return "none yet (nothing spent)".to_owned();
    }
    let entries = view.tip.as_ref().map_or(0, |tip| tip.seq);
    let witness = match &view.witness {
        W::Matches => "the witness matches",
        W::Extended { .. } => "the witness is behind (see the warning)",
        W::Missing if entries > 0 => "NO WITNESS here, so spends are refused (see the warning)",
        W::Missing => "NO WITNESS yet (see the warning)",
        W::NotChecked { .. } => "the witness was NOT CHECKED (see the warning)",
        _ => "",
    };
    format!(
        "logical entries after the header: {entries}; chain verified, {witness}{}",
        if view.moved_from.is_some() {
            "; it was moved or copied (see the warning)"
        } else {
            ""
        }
    )
}

/// The `ledger` object in `status` output.
fn ledger_json(view: &crate::LedgerView) -> Value {
    json!({
        "path": view.path.display().to_string(),
        "exists": view.exists,
        "entries": view.tally.entries,
        "adoptions": view.adoption_count,
        "witness": view.witness.as_str(),
        "moved_from": view.moved_from,
    })
}

fn witnessed_json(w: &crate::Witnessed) -> Value {
    json!({
        "ledger": w.ledger,
        "seq": w.seq,
        "totals": w.totals,
        "updated": w.updated,
        "test_clock": w.test_clock,
    })
}

fn spend_events_json(
    entries: &[&crate::LedgerEntry],
    debits: &[&crate::LedgerDebit],
) -> Vec<Value> {
    let mut events: Vec<_> = entries
        .iter()
        .map(|e| {
            (
                e.seq,
                json!({
                    "seq": e.seq,
                    "time": crate::rfc3339(e.time),
                    "counter": e.counter,
                    "n": e.amount,
                    "digest": e.digest.to_string(),
                    "note": e.note,
                    "test_clock": e.test_clock,
                }),
            )
        })
        .chain(debits.iter().map(|e| {
            (
                e.seq,
                json!({
                    "seq": e.seq,
                    "time": crate::rfc3339(e.time),
                    "event": "debit",
                    "version": 1,
                    "charges": e.charges,
                    "digest": e.digest.to_string(),
                    "note": e.note,
                    "receipt": e.receipt,
                    "test_clock": e.test_clock,
                }),
            )
        }))
        .collect();
    events.sort_by_key(|(seq, _)| *seq);

    events.into_iter().map(|(_, entry)| entry).collect()
}

fn ledger(file: &Path, counter: Option<&str>, tail: Option<usize>, since: Option<u64>) -> Output {
    if let Some(name) = counter
        && !crate::is_counter_name(name)
    {
        return error_output(
            "ledger show",
            Some(file),
            &Error::Usage(format!(
                "--counter: `{}` is not a counter name (lower-case letters, digits, `_` and `-`, starting with a letter)",
                safe(name)
            )),
        );
    }
    let loaded = match crate::load(file) {
        Ok(l) => l,
        Err(e) => return error_output("ledger show", Some(file), &e),
    };
    StateDir::from_env().note_revision(&loaded);
    let view = match crate::read_ledger(&loaded, &StateDir::from_env()) {
        Ok(v) => v,
        Err(e) => return error_output("ledger show", Some(file), &e),
    };
    let pass = &loaded.pass;
    let wanted = |name: &str| counter.is_none_or(|c| c == name);
    let selected = select_rows(&view, counter, tail, since);
    let mut names: Vec<&str> = pass
        .ceilings
        .keys()
        .chain(view.tally.spent.keys())
        .map(String::as_str)
        .filter(|n| wanted(n))
        .collect();
    if let Some(c) = counter {
        names.push(c);
    }
    names.sort_unstable();
    names.dedup();
    let totals: Vec<Total<'_>> = names
        .iter()
        .map(|n| (*n, view.tally.spent(n), pass.ceilings.get(*n).copied()))
        .collect();

    let text = ledger_text(&loaded, &view, &selected, &totals, counter);

    Output {
        code: OK,
        json: json!({
            "command": "ledger show",
            "result": "ok",
            "file": file.display().to_string(),
            "ledger": view.path.display().to_string(),
            "exists": view.exists,
            "pass_id": pass.id,
            "digest": loaded.digest.to_string(),
            "counter": counter,
            "shown": selected.slice.as_ref().map(Slice::json),
            "verified": true,
            "witness": view.witness.as_str(),
            "moved_from": view.moved_from,
            "entries": spend_events_json(&selected.entries, &selected.debits),
            "adoptions": selected.adoptions.iter().map(|a| json!({
                "seq": a.seq,
                "time": crate::rfc3339(a.time),
                "reason": a.reason,
                "digest": a.digest.to_string(),
                "carried": a.carried,
                "previous": a.previous.as_ref().map(witnessed_json),
                "may_have_lost_references": a.makes_references_inconclusive(),
                "checkpoint": a.checkpoint,
                "test_clock": a.test_clock,
            })).collect::<Vec<_>>(),
            "reference_reconciliations": selected.reconciliations.iter().map(|r| json!({
                "seq": r.seq,
                "time": crate::rfc3339(r.time),
                "adoption": r.adoption,
                "reason": r.reason,
                "digest": r.digest.to_string(),
                "references": r.references,
                "test_clock": r.test_clock,
            })).collect::<Vec<_>>(),
            "unreconciled_adoption": view.unreconciled_adoption,
            "test_clock_from": view.test_clock_from,
            "totals": totals.iter().map(|(name, spent, total)| json!({
                "name": name,
                "spent": spent,
                "total": total,
                "remaining": total.map(|t| t.saturating_sub(*spent)),
                "over_ceiling": total.is_some_and(|t| *spent > t),
                "over_by": total.map(|t| spent.saturating_sub(t)),
            })).collect::<Vec<_>>(),
            "warnings": view.warnings,
        }),
        text,
    }
}

/// The `Next:` line of an adoption preview: the same adoption, with its
/// token, as one command. `flags` are the options that shape the preview
/// (the token depends on them); without a reason, `<TEXT>` stands for the
/// reason that the operator writes, as in the usage line.
fn adopt_next(flags: &str, reason: Option<&str>, token: &str) -> String {
    let reason = reason.map_or_else(|| "<TEXT>".to_owned(), cli_short::shell_word);
    format!("hallpass ledger adopt {flags} --reason {reason} --token {token}")
}

fn preview_adopt(
    file: &Path,
    carry_noted: bool,
    rehearsal: crate::RehearsalTotals,
    checkpoint: Option<&Path>,
    (flags, reason): (&str, Option<&str>),
) -> Output {
    let state = StateDir::from_env();
    let preview = match checkpoint {
        Some(cp) => crate::preview_adopt_checkpoint(file, &state, carry_noted, rehearsal, cp),
        None => crate::preview_adopt_rehearsal(file, &state, carry_noted, rehearsal),
    };
    match preview {
        Ok(p) => Output {
            code: 0,
            text: readable::prose(
                &format!(
                    "ADOPTION PREVIEW: {} for {} at sequence {}. Present: {}. Carry: {}{}{}{}. Projected: {}. Token: {}",
                    p.case.as_str(),
                    p.pass_id,
                    p.seq,
                    crate::totals_text(&p.present),
                    crate::totals_text(&p.carried),
                    rehearsal_units_text(p.rehearsal.as_ref(), p.previous.as_ref()),
                    p.checkpoint
                        .as_ref()
                        .map_or_else(String::new, |cp| checkpoint_carry_text(
                            cp,
                            p.checkpoint_gap.as_ref()
                        )),
                    if p.from_note.is_empty() {
                        String::new()
                    } else {
                        format!(
                            " (the higher of the witness's and the noted verified totals; from the note: {})",
                            crate::totals_text(&p.from_note)
                        )
                    },
                    crate::totals_text(&p.totals),
                    p.token
                ),
                "",
                "  ",
            ) + &format!("Next: {}\n", adopt_next(flags, reason, &p.token)),
            json: json!({"command":"ledger adopt", "result":"preview", "case":p.case.as_str(), "pass_id":p.pass_id, "seq":p.seq, "present":p.present, "carried":p.carried, "totals":p.totals, "from_note":p.from_note, "previous":p.previous.as_ref().map(witnessed_json), "rehearsal":rehearsal_json(p.rehearsal.as_ref(), p.previous.as_ref()), "checkpoint":p.checkpoint, "token":p.token, "next": adopt_next(flags, reason, &p.token), "warnings": inconclusive_references(p.makes_references_inconclusive(), "after this adoption,").into_iter().chain(carried_from_witness(&p)).chain(arrival_warning(&p)).chain(p.checkpoint.as_ref().map(|cp| checkpoint_warning(cp, p.checkpoint_gap.as_ref()))).chain(p.checkpoint_gap.as_ref().filter(|g| !g.exact()).map(placement_warning)).chain(crate::shared_directory_warning(file)).collect::<Vec<_>>()}),
        },
        Err(e) => error_output("ledger adopt", Some(file), &e),
    }
}

/// What an adoption carries from a retained checkpoint, after the
/// carried totals; with what the checkpoint shows about the ledger, the
/// ledger entries that count as new on top.
fn checkpoint_carry_text(cp: &crate::Checkpoint, gap: Option<&crate::CheckpointGap>) -> String {
    format!(
        " (so that each count reaches at least what the checkpoint at sequence {} records: {}{})",
        cp.seq,
        cp.totals
            .as_ref()
            .map_or_else(|| "nothing".to_owned(), crate::totals_text),
        gap.filter(|g| !g.exact())
            .map_or_else(String::new, |g| format!(
                ", plus what the ledger counts after sequence {}, all of it as new",
                g.shared
            ))
    )
}

/// The warning for a preview whose checkpoint does not prove every ledger
/// line its own: which lines count as new, and why.
fn placement_warning(gap: &crate::CheckpointGap) -> String {
    let text = gap.placement();
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_lowercase().chain(chars).collect()
    })
}

/// What an adoption from a retained checkpoint relies on: what the
/// checkpoint proves, and what it cannot.
fn checkpoint_warning(cp: &crate::Checkpoint, gap: Option<&crate::CheckpointGap>) -> String {
    format!(
        "the checkpoint shows only that this ledger once reached sequence {}{}: it cannot show what the missing entries were, and its hash does not cover its totals. The carried totals are what the checkpoint file says, so they are only as trustworthy as the place you kept it. Carrying them can only raise a count, never lower one. Compare them with your run records before you adopt, and put back a copy of the ledger that holds sequence {} instead if you have one: it keeps the receipts.",
        cp.seq,
        if gap.is_some_and(crate::CheckpointGap::reaches) {
            " with another line there than it holds now"
        } else {
            ""
        },
        cp.seq
    )
}

/// The stop condition for a missing ledger: a move to another account.
use crate::MOVED_ON_PURPOSE;

/// The warning for an adoption that carries totals the ledger cannot
/// confirm: they come from the witness alone.
fn carried_from_witness(p: &crate::AdoptPreview) -> Option<String> {
    let why = match p.case {
        crate::AdoptCase::LedgerMissing => "the ledger is missing",
        crate::AdoptCase::LedgerChanged => "the ledger does not hold the line the witness recorded",
        _ => return None,
    };
    let behind = p.last_seen_unchecked.as_ref().map(|(at, why)| format!(
        " The witness last saw the ledger at {}, and a file is there that hallpass could not check ({why}): the witness may be behind that ledger, so the count there may be higher. Check that file, and put it back if it is the ledger, before you adopt.",
        at.display()
    ));
    if p.carried.is_empty() {
        return behind.map(|b| b.trim_start().to_owned());
    }
    let source = if p.from_note.is_empty() {
        "come from the witness alone".to_owned()
    } else {
        format!(
            "are, per counter, the higher of the witness's total and the verified total noted when the witness was found damaged (from the note: {})",
            crate::totals_text(&p.from_note)
        )
    };
    Some(format!(
        "the carried totals ({}) {source}: {why}, so hallpass cannot check them. Compare them with your run records before you adopt. If the ledger hallpass last wrote can be found, put it back instead.{}{}",
        crate::totals_text(&p.carried),
        if p.case == crate::AdoptCase::LedgerMissing {
            format!(" {MOVED_ON_PURPOSE}")
        } else {
            String::new()
        },
        behind.unwrap_or_default()
    ))
}

/// The warning for an adoption of a ledger that has entries and no witness
/// (`no-witness`): it records the ledger's arrival and trusts it as the
/// whole history, so a copy still in use elsewhere would be a second budget.
fn arrival_warning(p: &crate::AdoptPreview) -> Option<String> {
    (p.case == crate::AdoptCase::NoWitness && p.seq > 0).then(|| {
        format!(
            "{} {MOVED_ON_PURPOSE} This adoption records the ledger's arrival here, and trusts it (last logical sequence {}) as the whole history of the pass.",
            crate::COPY_IN_USE,
            p.seq
        )
    })
}

/// What an adoption does with the rehearsal units of a witness that shows
/// a rehearsal, after the carried totals; empty when it shows none.
fn rehearsal_units_text(
    rehearsal: Option<&crate::RehearsalTotals>,
    previous: Option<&crate::Witnessed>,
) -> String {
    let units = previous.map_or_else(String::new, |w| crate::totals_text(&w.totals));
    match rehearsal {
        Some(crate::RehearsalTotals::Drop(file)) => format!(
            " (the witness's {units} are rehearsal units: {} proves that every entry was recorded under a test clock, so --drop-rehearsal carries none of them)",
            quoted(&file.display().to_string())
        ),
        Some(crate::RehearsalTotals::Carry) => format!(
            " (rehearsal units: the witness's {units} were recorded under a test clock, and they count against the ceilings)"
        ),
        _ => String::new(),
    }
}

/// `rehearsal` in the adoption replies: null when the witness shows no
/// rehearsal, else its units and whether they were carried.
fn rehearsal_json(
    rehearsal: Option<&crate::RehearsalTotals>,
    previous: Option<&crate::Witnessed>,
) -> Value {
    match (rehearsal, previous) {
        (Some(choice), Some(w)) => json!({
            "units": w.totals,
            "carried": *choice == crate::RehearsalTotals::Carry,
            "proof": match choice {
                crate::RehearsalTotals::Drop(file) => Some(file.display().to_string()),
                _ => None,
            },
        }),
        _ => Value::Null,
    }
}

/// Where carried totals came from, for the adoption lines.
fn carried_source(from_note: &std::collections::BTreeMap<String, u64>) -> String {
    if from_note.is_empty() {
        "Carried from the witness".to_owned()
    } else {
        format!(
            "Carried, per counter, the higher of the witness's total and the verified total noted when the witness was found damaged (from the note: {})",
            crate::totals_text(from_note)
        )
    }
}

/// The warning for an adoption after which guarded spends cannot show that
/// a reference is new (see `reference-inconclusive`), or none.
fn inconclusive_references(applies: bool, when: &str) -> Vec<String> {
    applies
        .then(|| format!(
            "{when} guarded spends (--require-new-ref) on this ledger are refused as reference-inconclusive until the references that may be in lost lines are reconciled. The adopted ledger may lack lines hallpass had recorded, so a guarded spend cannot show that a caller reference is new. List those references from your run records and record them with `hallpass ledger references` (see hallpass help ledger references). Check each reference against your run record."
        ))
        .into_iter()
        .collect()
}

/// An adoption that carries an amount or may lose lines (the kind that makes
/// guarded spends `reference-inconclusive`) is recorded only with the token
/// of a preview the caller reviewed. A plain adoption, with nothing carried
/// and nothing lost, needs none. `None` when no token is needed or the
/// preview itself fails (the adoption then reports that same error).
fn lossy_without_token(
    file: &Path,
    state: &StateDir,
    (carry_noted, rehearsal, checkpoint): (bool, &crate::RehearsalTotals, Option<&Path>),
) -> Option<Error> {
    let preview = checkpoint
        .map_or_else(
            || crate::preview_adopt_rehearsal(file, state, carry_noted, rehearsal.clone()),
            |cp| crate::preview_adopt_checkpoint(file, state, carry_noted, rehearsal.clone(), cp),
        )
        .ok()?;
    if !preview.makes_references_inconclusive() {
        return None;
    }
    let mut command = format!(
        "hallpass ledger adopt --pass {} --preview",
        shell_arg(&file.display().to_string())
    );
    if carry_noted {
        command.push_str(" --carry-noted-totals");
    }
    match rehearsal {
        crate::RehearsalTotals::Carry => command.push_str(" --carry-rehearsal"),
        crate::RehearsalTotals::Drop(proof) => {
            command.push_str(" --drop-rehearsal ");
            command.push_str(&shell_arg(&proof.display().to_string()));
        }
        _ => {}
    }
    if let Some(cp) = checkpoint {
        command.push_str(" --checkpoint ");
        command.push_str(&shell_arg(&cp.display().to_string()));
    }
    let what = if preview.carried.is_empty() {
        "may lose ledger lines that hallpass recorded"
    } else {
        "carries totals from the witness and may lose ledger lines that hallpass recorded"
    };
    Some(Error::Usage(format!(
        "this adoption {what}, so it needs the token of a preview you reviewed (carry: {}); nothing was recorded. Run `{command}`, check what it carries, then run this command again with `--token` and the token it prints",
        crate::totals_text(&preview.carried)
    )))
}

/// A shell-safe spelling of one argument, in single quotes when needed.
fn shell_arg(word: &str) -> String {
    if !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./=:@%+,".contains(&b))
    {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

fn adopt(
    file: &Path,
    reason: &str,
    token: Option<&str>,
    (carry_noted, rehearsal, checkpoint): (bool, crate::RehearsalTotals, Option<&Path>),
    clock: &Clock,
) -> Output {
    let state = StateDir::from_env();
    if token.is_none()
        && crate::check_adoption_reason(reason).is_ok()
        && let Some(refusal) =
            lossy_without_token(file, &state, (carry_noted, &rehearsal, checkpoint))
    {
        return error_output("ledger adopt", Some(file), &refusal);
    }
    let adopted = match checkpoint {
        Some(cp) => crate::adopt_guarded_checkpoint(
            file,
            reason,
            clock.now,
            &state,
            token,
            carry_noted,
            rehearsal,
            cp,
        ),
        None => crate::adopt_guarded_rehearsal(
            file,
            reason,
            clock.now,
            &state,
            token,
            carry_noted,
            rehearsal,
        ),
    };
    let outcome = match adopted {
        Ok(o) => o,
        Err(e) => return error_output("ledger adopt", Some(file), &e),
    };
    let what = match outcome.case {
        crate::AdoptCase::LedgerMissing => "the ledger was missing; a new one was started",
        crate::AdoptCase::LedgerChanged => "the ledger did not match its witness",
        crate::AdoptCase::NoWitness => "the ledger had no witness",
        crate::AdoptCase::CheckpointBehind => {
            "the ledger did not hold the line a retained checkpoint commits to"
        }
    };
    let a = &outcome.adoption;
    let text = readable::prose(
        &format!(
            "ADOPTED: {} for pass {} ({what}). Recorded as ledger entry {} with the reason {}. {}: {}{}{}. Spent now: {}.",
            safe(&outcome.ledger.display().to_string()),
            outcome.pass_id,
            a.seq,
            quoted(&a.reason),
            if a.checkpoint.is_some() && outcome.case == crate::AdoptCase::CheckpointBehind {
                "Carried".to_owned()
            } else {
                carried_source(&outcome.from_note)
            },
            crate::totals_text(&a.carried),
            rehearsal_units_text(outcome.rehearsal.as_ref(), a.previous.as_ref()),
            a.checkpoint
                .as_ref()
                .map_or_else(String::new, |cp| checkpoint_carry_text(cp, None)),
            crate::totals_text(&outcome.totals),
        ),
        "",
        "  ",
    );
    Output {
        code: OK,
        json: json!({
            "command": "ledger adopt",
            "result": "ok",
            "file": file.display().to_string(),
            "ledger": outcome.ledger.display().to_string(),
            "pass_id": outcome.pass_id,
            "digest": a.digest.to_string(),
            "now": stamp(clock.now),
            "test_clock": clock.test,
            "case": outcome.case.as_str(),
            "created": outcome.created,
            "seq": a.seq,
            "reason": a.reason,
            "carried": a.carried,
            "from_note": outcome.from_note,
            "previous": a.previous.as_ref().map(witnessed_json),
            "rehearsal": rehearsal_json(outcome.rehearsal.as_ref(), a.previous.as_ref()),
            "checkpoint": a.checkpoint,
            "totals": outcome.totals,
            "warnings": inconclusive_references(a.makes_references_inconclusive(), "from this adoption on,").into_iter().chain(crate::shared_directory_warning(file)).collect::<Vec<_>>(),
        }),
        text,
    }
}

fn reconcile_references(
    file: &Path,
    adoption: u64,
    list: &Path,
    reason: &str,
    clock: &Clock,
) -> Output {
    let state = StateDir::from_env();
    let outcome = match crate::load(file)
        .and_then(|loaded| crate::read_reference_list(list, &loaded.pass.id))
        .and_then(|references| {
            crate::reconcile_references(file, adoption, &references, reason, clock.now, &state)
        }) {
        Ok(o) => o,
        Err(e) => return error_output("ledger references", Some(file), &e),
    };
    let r = &outcome.reconciliation;
    let text = readable::prose(
        &format!(
            "RECONCILED: {} caller reference(s) for the adoption at sequence {} of pass {}, recorded in {} as entry {} with the reason {}. From here on a guarded spend (--require-new-ref) refuses a listed reference as duplicate-reference, and the adoption at sequence {} no longer makes other references inconclusive.",
            r.references.len(),
            r.adoption,
            outcome.pass_id,
            safe(&outcome.ledger.display().to_string()),
            r.seq,
            quoted(&r.reason),
            r.adoption,
        ),
        "",
        "  ",
    );
    Output {
        code: OK,
        json: json!({
            "command": "ledger references",
            "result": "ok",
            "file": file.display().to_string(),
            "ledger": outcome.ledger.display().to_string(),
            "pass_id": outcome.pass_id,
            "digest": r.digest.to_string(),
            "now": stamp(clock.now),
            "test_clock": clock.test,
            "seq": r.seq,
            "adoption": r.adoption,
            "reason": r.reason,
            "references": r.references,
            "warnings": outcome.warnings,
        }),
        text,
    }
}

/// Operator-supplied text, escaped for a terminal.
fn safe(text: &str) -> std::borrow::Cow<'_, str> {
    crate::display_safe(text)
}

/// Caller- or pass-supplied text as one quoted value in text output, escaped
/// once (`\"`, `\\` and `\u{...}`), so it cannot end its quotes early and
/// read as more fields.
fn quoted(text: &str) -> String {
    crate::display_quoted(text)
}

/// An error message made safe for a terminal, with its backslashes left as
/// written. The messages already carry their own escapes (`\"`, `\\`, and
/// `\u{...}` from `escape_default`), so escaping each backslash again would
/// show every one doubled. Every other unsafe character is still escaped.
/// A refusal message as one sentence: it gets a full stop unless it already
/// ends with one, so the text never shows a doubled stop.
/// A spend refusal as text: in full with --verbose, else its first
/// sentence, a `Next:` command and at most three bullets; and, apart, the
/// line that says where the rest is, for the end of the reply.
fn refusal_text(message: &str, code: &'static str, file: &Path) -> (String, cli_topics::Later) {
    let message = sentence(message);
    if readable::verbose() {
        return (
            readable::prose(&format!("REFUSED: {message}"), "", "  "),
            cli_topics::Later {
                how: None,
                code: Some(code),
            },
        );
    }
    let (first, next, short) = cli_short::refusal(&message);
    let mut text = readable::prose(&format!("REFUSED: {first}"), "", "  ");
    if let Some(next) = next {
        let _ = writeln!(text, "Next: {next}");
    }
    for line in &short.bullets {
        text.push_str(&readable::prose(line, "  - ", "    "));
    }
    // Doctor's report, when it holds the rest, names the topic.
    let how = short.dropped.then(|| more_how("spend", Some(file)));
    let code = how.is_none().then_some(code);
    (text, cli_topics::Later { how, code })
}

fn sentence(message: &str) -> String {
    let shown = safe_message(message);
    if shown.ends_with('.') {
        shown
    } else {
        format!("{shown}.")
    }
}

fn safe_message(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c == '\\' {
                c.to_string()
            } else {
                safe(&c.to_string()).into_owned()
            }
        })
        .collect()
}

/// `archive` stores bytes only. It never writes a signature record, so it
/// cannot upgrade a digest's provenance, and a record already there stays.
fn archive(file: &Path, directory: &Path) -> Output {
    note_revision_of(file);
    let archived = crate::archive_pass(file, directory).and_then(|digest| {
        crate::archive_provenance(directory, digest).map(|provenance| (digest, provenance))
    });
    match archived {
        Ok((digest, provenance)) => {
            let how = provenance.approval().map_or_else(
                || " without a signature record (pass verify --archive records one)".to_owned(),
                |approval| {
                    format!(
                        "; its signature record for principal {} is kept",
                        quoted(&approval.principal)
                    )
                },
            );
            Output {
                code: 0,
                text: format!("Archived: {digest}{how}\n"),
                json: json!({"command": "pass archive", "result": "ok", "digest": digest.to_string(), "provenance": provenance.as_str(), "approval": provenance.approval()}),
            }
        }
        Err(e) => error_output("pass archive", Some(file), &e),
    }
}

/// `archive list`: each revision the archive holds, with its pass id (null
/// when the bytes no longer parse as a pass) and provenance. It reads only.
fn archive_list(directory: &Path, pass_id: Option<&str>) -> Output {
    const NAME: &str = "archive list";
    let digests = match crate::archived_digests(directory) {
        Ok(digests) => digests,
        Err(e) => return error_output(NAME, None, &e),
    };
    let mut rows = Vec::new();
    let mut text = String::new();
    for digest in digests {
        let revision = match crate::read_revision(directory, digest) {
            Ok(Some(revision)) => revision,
            Ok(None) => continue,
            Err(e) => return error_output(NAME, None, &e),
        };
        let id = std::str::from_utf8(&revision.bytes)
            .ok()
            .and_then(|text| Pass::parse(text).ok())
            .map(|pass| pass.id);
        if pass_id.is_some_and(|wanted| id.as_deref() != Some(wanted)) {
            continue;
        }
        let principal = revision.signed.as_ref().map(|(a, _)| a.principal.clone());
        let provenance = if principal.is_some() {
            "signature-recorded"
        } else {
            "unsigned"
        };
        let _ = writeln!(
            text,
            "{digest}  {}  {provenance}{}",
            id.as_deref()
                .map_or_else(|| "(not a valid pass)".to_owned(), quoted),
            principal
                .as_deref()
                .map_or_else(String::new, |p| format!(" by {}", quoted(p)))
        );
        rows.push(json!({"digest": digest.to_string(), "pass_id": id, "provenance": provenance, "principal": principal}));
    }
    if rows.is_empty() {
        text.push_str(if pass_id.is_some() {
            "The archive holds no revision of that pass id.\n"
        } else {
            "The archive holds no revision.\n"
        });
    }
    Output {
        code: OK,
        json: json!({"command": NAME, "result": "ok", "archive": directory.display().to_string(), "pass_id": pass_id, "revisions": rows}),
        text,
    }
}

fn retrieve(directory: &Path, digest: &str, output: Option<&Path>) -> Output {
    let result = digest
        .parse::<crate::Digest>()
        .map_err(Error::Usage)
        .and_then(|digest| crate::retrieve_pass(directory, digest));
    match result {
        Ok(bytes) => {
            if let Some(path) = output {
                if let Err(e) = crate::write_new_private(path, &bytes) {
                    return error_output("archive get", Some(path), &e);
                }
                return Output {
                    code: 0,
                    json: json!({"command": "archive get", "result": "ok", "digest": digest, "output": path.display().to_string(), "mode": "0600", "length": bytes.len()}),
                    text: format!(
                        "Retrieved {digest} to {} (mode 0600, {} bytes)\n",
                        safe(&path.display().to_string()),
                        bytes.len()
                    ),
                };
            }
            let Ok(text) = String::from_utf8(bytes) else {
                return error_output(
                    "archive get",
                    None,
                    &Error::Usage("archived pass is not UTF-8".into()),
                );
            };
            Output {
                code: 0,
                json: json!({"command": "archive get", "result": "ok", "digest": digest, "bytes": text}),
                text,
            }
        }
        Err(e) => error_output("archive get", None, &e),
    }
}

fn checkpoint(file: &Path, output: Option<&Path>) -> Output {
    note_revision_of(file);
    let result = crate::load(file)
        .and_then(|loaded| crate::export_checkpoint_observed(&loaded, &StateDir::from_env()));
    match result {
        Ok(crate::CheckpointExport::Exported(checkpoint, relation)) => {
            let mut value = json!({"version": checkpoint.version, "pass_id": checkpoint.pass_id, "seq": checkpoint.seq, "hash": checkpoint.hash, "totals": checkpoint.totals});
            if let Some(map) = value.as_object_mut() {
                if let Some(latest) = &checkpoint.latest {
                    map.insert("latest".to_owned(), json!(latest));
                }
                map.insert("anchors".to_owned(), json!(checkpoint.anchors));
            }
            let (corroboration, warning) = match relation {
                crate::WitnessRelation::Matches => (
                    json!({"relation": "matches", "witnessed_seq": checkpoint.seq, "exported_seq": checkpoint.seq}),
                    None,
                ),
                crate::WitnessRelation::Lags {
                    witnessed,
                    exported,
                } => (
                    json!({"relation": "lags", "witnessed_seq": witnessed, "exported_seq": exported}),
                    Some(format!(
                        "The witness corroborates only through sequence {witnessed}; the exported checkpoint is at sequence {exported}."
                    )),
                ),
                crate::WitnessRelation::Absent => (
                    json!({"relation": "absent", "witnessed_seq": null, "exported_seq": checkpoint.seq}),
                    Some("There is no local witness corroboration.".to_owned()),
                ),
            };
            let mut text = format!("{value}\n");
            let mut written = None;
            if let Some(path) = output {
                if let Err(e) = crate::write_new_private(path, text.as_bytes()) {
                    return error_output("ledger checkpoint", Some(path), &e);
                }
                written = Some(path.display().to_string());
                text = format!(
                    "Checkpoint at sequence {} written to {} (mode 0600, {} bytes)\n",
                    checkpoint.seq,
                    safe(&path.display().to_string()),
                    text.len()
                );
            }
            let mut json = json!({"command": "ledger checkpoint", "result": "ok", "checkpoint": value, "local_corroboration": relation != crate::WitnessRelation::Absent, "witness": corroboration, "warnings": warning.into_iter().collect::<Vec<_>>()});
            if let (Some(path), Some(map)) = (written, json.as_object_mut()) {
                map.insert("output".to_owned(), json!(path));
                map.insert("mode".to_owned(), json!("0600"));
            }
            Output {
                code: 0,
                text,
                json,
            }
        }
        // Nothing is recorded, so there is no line to commit to. Exit 2 and an
        // empty stdout keep a redirected checkpoint file from looking valid.
        Ok(crate::CheckpointExport::Empty) => Output {
            code: REFUSED,
            text: String::new(),
            json: json!({"command": "ledger checkpoint", "result": "empty", "checkpoint": null, "local_corroboration": false, "witness": {"relation": "absent", "witnessed_seq": null, "exported_seq": null}, "warnings": ["Nothing has been recorded yet: no ledger exists, so there is no checkpoint to export."]}),
        },
        Err(e) => error_output("ledger checkpoint", Some(file), &e),
    }
}

fn verify_checkpoint(ledger: &Path, checkpoint: &Path) -> Output {
    let result = crate::read_checkpoint(checkpoint)
        .and_then(|checkpoint| crate::verify_checkpoint(ledger, &checkpoint));
    match result {
        Ok(status) => {
            let (name, added, code) = match &status {
                crate::CheckpointStatus::Exact => ("exact".to_owned(), 0, 0),
                crate::CheckpointStatus::Extended(n) => ("extended".to_owned(), *n, 0),
                crate::CheckpointStatus::Contradicted(c) => {
                    (format!("{}-mismatch", c.part.name()), 0, 2)
                }
                _ => ("mismatch".to_owned(), 0, 2),
            };
            let relation = status.relation();
            let mut value = json!({"command": "ledger verify", "result": name, "relation": relation, "added": added, "trust_input": "supplied-checkpoint"});
            // A mismatch that is not a contradiction says why, in words; the
            // count of later entries means nothing for it.
            let why = match &status {
                crate::CheckpointStatus::Shorter => Some(
                    "The ledger is shorter than the checkpoint: it ends before the checkpoint's last entry, as an older copy does",
                ),
                crate::CheckpointStatus::Foreign => Some("The ledger belongs to another pass"),
                crate::CheckpointStatus::Mismatch => {
                    Some("The ledger does not match the checkpoint")
                }
                _ => None,
            };
            let count_line = || {
                let detail = if relation == name {
                    String::new()
                } else {
                    format!(", relation {relation}")
                };
                let noun = if added == 1 { "entry" } else { "entries" };
                format!(
                    "Checkpoint verification: {name}{detail} ({added} later {noun}). Trust input: supplied checkpoint.\n"
                )
            };
            let mut text = why.map_or_else(count_line, |why| {
                format!(
                    "Checkpoint verification: mismatch. {why}. Trust input: supplied checkpoint.\n"
                )
            });
            if let crate::CheckpointStatus::Contradicted(c) = &status {
                let _ = writeln!(
                    text,
                    "The ledger contradicts the checkpoint: {}. Give the checkpoint exported from this ledger.",
                    c.detail
                );
                value["contradiction"] = json!({"part": c.part.name(), "detail": c.detail});
            }
            Output {
                code,
                text,
                json: value,
            }
        }
        Err(e) => error_output("ledger verify", Some(ledger), &e),
    }
}

/// The commands that read the clock, and so honour the test clock. The
/// "Test clock" section of `docs/spec.md` lists the same names, which
/// `tests/doc_lists.rs` checks: keep each name on a line of its own.
const CLOCK_COMMANDS: &[&str] = &[
    "status",
    "doctor",
    "check",
    "permits",
    "spend",
    "pass capacity",
    "ledger adopt",
    "ledger references",
    "pass lint",
];

fn command_clock(command: &Command) -> Result<Clock, Error> {
    if CLOCK_COMMANDS.contains(&command.name()) {
        clock()
    } else {
        Ok(Clock {
            now: OffsetDateTime::now_utc(),
            test: false,
        })
    }
}

/// How long `doctor` waits for a lock when no `--lock-timeout-ms` is given.
const DOCTOR_LOCK_WAIT_MS: u64 = 3000;

/// Run the command. A command that takes the ledger lock waits for it as long
/// as its `--lock-timeout-ms` allows, and says on stderr when it has waited a
/// while.
fn run(cli: &Cli, format: Format) -> Output {
    // Doctor is the command to run first, so it never waits without end.
    let default_ms = matches!(cli.command, Command::Doctor { .. }).then_some(DOCTOR_LOCK_WAIT_MS);
    let limit = cli
        .command
        .lock_timeout_ms()
        .or(default_ms)
        .map(std::time::Duration::from_millis);
    crate::with_lock_wait(limit, Some(announce_lock_wait), || dispatch(cli, format))
}

#[allow(clippy::too_many_lines)] // One exhaustive dispatch keeps the command mapping reviewable.
fn dispatch(cli: &Cli, format: Format) -> Output {
    let name = cli.command.name();
    let clock = match command_clock(&cli.command) {
        Ok(clock) => clock,
        Err(e) => return error_output(name, None, &e),
    };
    // Under the test clock, every ledger line the command writes is marked.
    let run = || match &cli.command {
        Command::Help { topic } => {
            let topic = topic.join(" ");
            cli_help::help((!topic.is_empty()).then_some(topic.as_str()), format)
        }
        Command::Tldr => cli_help::tldr(),
        Command::Version => cli_help::version(),
        Command::Init { file } => init(file),
        Command::Check { pass } => check(&pass.file, &clock),
        Command::Status { pass, .. } => status(&pass.file, &clock),
        Command::Permits {
            pass,
            to,
            name,
            duration,
            digest,
            ..
        } => permits(
            &pass.file,
            to,
            name.as_deref(),
            digest.as_deref(),
            *duration,
            &clock,
        ),
        Command::Spend {
            unit,
            lock_timeout_ms,
            caller_ref,
            require_new_ref,
            dry_run,
            note,
            batch,
        } => spend(
            &SpendArgs {
                batch: batch.as_deref(),
                unit,
                lock_timeout_ms: *lock_timeout_ms,
                caller_ref: caller_ref.as_deref(),
                require_new_ref: *require_new_ref,
                dry_run: *dry_run,
                note: note.as_deref(),
            },
            &clock,
        ),
        Command::Doctor {
            pass,
            archive,
            checkpoint,
            ..
        } => cli_doctor::doctor(
            &pass.file,
            archive.as_deref(),
            checkpoint.as_deref(),
            &clock,
        ),
        Command::Pass { verb: Some(verb) } => dispatch_pass(verb, &clock),
        Command::Ledger { verb: Some(verb) } => dispatch_ledger(verb, &clock),
        Command::Audit { verb: Some(verb) } => match verb {
            AuditVerb::Receipts {
                pass,
                archive,
                signatures,
                ..
            } => cli_evidence::audit(&pass.file, archive, signatures),
            AuditVerb::Charges {
                pass,
                archive,
                signatures,
                ..
            } => cli_evidence::audit_charges(&pass.file, archive, signatures),
            AuditVerb::Manifest {
                pass,
                manifest,
                complete,
                ..
            } => cli_evidence::reconcile(&pass.file, manifest, *complete),
        },
        Command::Archive { verb: Some(verb) } => match verb {
            ArchiveVerb::Get {
                archive,
                digest,
                output,
            } => retrieve(archive, digest, output.as_deref()),
            ArchiveVerb::List { archive, pass_id } => archive_list(archive, pass_id.as_deref()),
        },
        // A noun alone lists its verbs.
        Command::Pass { verb: None }
        | Command::Ledger { verb: None }
        | Command::Audit { verb: None }
        | Command::Archive { verb: None } => cli_help::help(Some(name), format),
    };
    if clock.test {
        crate::with_test_clock(run)
    } else {
        run()
    }
}

fn dispatch_pass(verb: &PassVerb, clock: &Clock) -> Output {
    match verb {
        PassVerb::Digest { pass } => digest(&pass.file),
        PassVerb::Id { owner, reference } => approval_id(owner, reference),
        PassVerb::Lint { pass, strict } => review_lint(&pass.file, clock, *strict),
        PassVerb::Capacity { unit, .. } => cli_debit::run_capacity(unit, clock),
        PassVerb::Diff(args) => cli_diff::review_diff(args),
        PassVerb::Test {
            pass,
            suite,
            strength,
        } => review_cases(&pass.file, suite, *strength),
        PassVerb::Rehearse { pass, scenario, .. } => rehearse(&pass.file, scenario),
        PassVerb::Coverage { pass, can } => consumer_coverage(&pass.file, can),
        PassVerb::Verify {
            pass,
            signature,
            allowed_signers,
            principal,
            archive,
            at,
            key,
        } => cli_verify::verify_approval(
            &pass.file,
            signature,
            allowed_signers,
            principal,
            archive.as_deref(),
            at.as_deref(),
            key,
        ),
        PassVerb::Archive { pass, archive: dir } => archive(&pass.file, dir),
    }
}

/// The options that shape an adoption preview, as the words of its `Next:`
/// command (the token depends on them).
fn adopt_preview_flags(
    file: &Path,
    carry_noted: bool,
    drop_rehearsal: Option<&Path>,
    carry_rehearsal: bool,
    checkpoint: Option<&Path>,
) -> String {
    let word = |p: &Path| cli_short::shell_word(&p.display().to_string());
    let mut flags = format!("--pass {}", word(file));
    if carry_noted {
        flags.push_str(" --carry-noted-totals");
    }
    if let Some(proof) = drop_rehearsal {
        let _ = write!(flags, " --drop-rehearsal {}", word(proof));
    }
    if carry_rehearsal {
        flags.push_str(" --carry-rehearsal");
    }
    if let Some(cp) = checkpoint {
        let _ = write!(flags, " --checkpoint {}", word(cp));
    }
    flags
}

fn dispatch_ledger(verb: &LedgerVerb, clock: &Clock) -> Output {
    match verb {
        LedgerVerb::Show {
            pass,
            counter,
            tail,
            since,
            ..
        } => ledger(&pass.file, counter.as_deref(), *tail, *since),
        LedgerVerb::Receipt {
            pass, caller_ref, ..
        } => cli_evidence::receipt(&pass.file, caller_ref),
        LedgerVerb::Backups {
            pass,
            candidates,
            ancestry,
            ..
        } => cli_evidence::backups(&pass.file, candidates, *ancestry),
        LedgerVerb::Checkpoint { pass, output, .. } => checkpoint(&pass.file, output.as_deref()),
        LedgerVerb::Verify {
            pass,
            checkpoint,
            ledger,
            ..
        } => {
            let beside = crate::ledger_path(&pass.file);
            verify_checkpoint(ledger.as_deref().unwrap_or(&beside), checkpoint)
        }
        LedgerVerb::Adopt {
            pass,
            reason,
            preview,
            token,
            carry_noted_totals,
            drop_rehearsal,
            carry_rehearsal,
            checkpoint,
            ..
        } => {
            let file = &pass.file;
            let rehearsal = drop_rehearsal.as_ref().map_or(
                if *carry_rehearsal {
                    crate::RehearsalTotals::Carry
                } else {
                    crate::RehearsalTotals::Refuse
                },
                |proof| crate::RehearsalTotals::Drop(proof.clone()),
            );
            if *preview {
                let flags = adopt_preview_flags(
                    file,
                    *carry_noted_totals,
                    drop_rehearsal.as_deref(),
                    *carry_rehearsal,
                    checkpoint.as_deref(),
                );
                preview_adopt(
                    file,
                    *carry_noted_totals,
                    rehearsal,
                    checkpoint.as_deref(),
                    (&flags, reason.as_deref()),
                )
            } else {
                adopt(
                    file,
                    reason.as_deref().unwrap_or_default(),
                    token.as_deref(),
                    (*carry_noted_totals, rehearsal, checkpoint.as_deref()),
                    clock,
                )
            }
        }
        LedgerVerb::Repair {
            pass,
            restore_final_newline,
            drop_blank_tail,
            counted,
            preview,
            token,
            ..
        } => cli_repair::repair(
            &pass.file,
            (*restore_final_newline, *drop_blank_tail, *counted),
            *preview,
            token.as_deref(),
        ),
        LedgerVerb::References {
            pass,
            adoption,
            references,
            reason,
            ..
        } => reconcile_references(&pass.file, *adoption, references, reason, clock),
    }
}

/// Help, version and usage errors can exit clap before it returns parsed
/// options. Remember the requested output and the top-level command for those
/// paths. Leave argument order, non-UTF-8 paths and everything after -- intact.
struct Invocation {
    args: Vec<OsString>,
    json: bool,
    topic: Option<OsString>,
    /// A `HALLPASS_FORMAT` value that is not a format.
    env_error: Option<String>,
    /// Set when the ignored `FORMAT` variable is present.
    env_warning: Vec<String>,
    /// `--json` together with `--format` set to something else.
    flag_conflict: Option<String>,
}

impl Invocation {
    fn read() -> Self {
        let mut args: Vec<_> = std::env::args_os().collect();
        let mut requested_format = None;
        let mut expects_format = false;
        let mut topic = None;
        let mut looking_for_command = true;
        let mut looking_for_verb = false;
        let mut json_flag = false;
        let mut json_count = 0;
        let mut format_count = 0;
        let mut other_format: Option<String> = None;
        for arg in args.iter_mut().skip(1).take_while(|arg| *arg != "--") {
            if arg == "--format" || arg.to_str().is_some_and(|s| s.starts_with("--format=")) {
                format_count += 1;
            }
            if arg == "--json" {
                json_count += 1;
                json_flag = true;
                *arg = "--format=json".into();
            } else if let Some(value) = arg.to_str().and_then(|s| s.strip_prefix("--format=")) {
                if value != "json" {
                    other_format.get_or_insert_with(|| format!("--format={value}"));
                }
            } else if expects_format && arg != "json" {
                other_format.get_or_insert_with(|| format!("--format {}", arg.to_string_lossy()));
            }
            if let Some(value) = arg.to_str().and_then(|s| s.strip_prefix("--format=")) {
                requested_format = Some(OsString::from(value));
                expects_format = false;
            } else if arg == "--format" {
                requested_format = Some(OsString::new());
                expects_format = true;
            } else if expects_format {
                requested_format = Some(arg.clone());
                expects_format = false;
            } else if looking_for_command {
                looking_for_command = false;
                if !arg.as_encoded_bytes().starts_with(b"-") {
                    looking_for_verb = arg.to_str().is_some_and(|word| NOUNS.contains(&word));
                    topic = Some(arg.clone());
                }
            } else if looking_for_verb {
                looking_for_verb = false;
                if let (Some(noun), Some(verb)) =
                    (topic.as_ref().and_then(|t| t.to_str()), arg.to_str())
                    && !verb.starts_with('-')
                {
                    topic = Some(format!("{noun} {verb}").into());
                }
            }
        }
        // Feed the environment default to the same value parser as an explicit
        // flag, only when neither spelling appeared on the command line.
        let mut env_error = None;
        let mut env_warning = Vec::new();
        if requested_format.is_none()
            && let Some(value) = std::env::var_os(FORMAT_VAR)
        {
            match value
                .to_str()
                .filter(|v| Format::from_str(v, false).is_ok())
            {
                Some(valid) => {
                    args.insert(1, format!("--format={valid}").into());
                    requested_format = Some(value);
                }
                None => {
                    env_error = Some(format!(
                        "{FORMAT_VAR}: invalid value `{}`; use text, pretty or json",
                        safe_message(&value.to_string_lossy())
                    ));
                }
            }
        }
        if std::env::var_os("FORMAT").is_some() && std::env::var_os(FORMAT_VAR).is_none() {
            env_warning.push(format!(
                "the FORMAT environment variable is ignored; set {FORMAT_VAR} to choose the output format"
            ));
        }
        env_warning.extend(ignored_clock_warning());
        let flag_conflict = if json_count > 1 {
            Some("`--json` is given more than once; give it once".to_string())
        } else if format_count > 1 {
            Some(
                "`--format` is given more than once; give one format, for example `--format json`"
                    .to_string(),
            )
        } else {
            other_format.filter(|_| json_flag).map(|format| {
                format!(
                    "`{format}` conflicts with `--json`, which means `--format json`; use one of them"
                )
            })
        };
        let json = json_flag || requested_format.as_deref() == Some(OsStr::new("json"));
        Self {
            args,
            json,
            topic,
            env_error,
            env_warning,
            flag_conflict,
        }
    }
}

/// The commands whose text output is messages about files, where a path
/// under the current directory is shown relative to it.
const SHORT_PATHS: &[&str] = &[
    "spend",
    "permits",
    "check",
    "pass capacity",
    "pass rehearse",
    "status",
    "doctor",
    "ledger adopt",
    "ledger references",
    "ledger repair",
    "ledger backups",
    "pass archive",
    "ledger checkpoint",
    "ledger verify",
    "init",
];

fn emit(mut output: Output, format: Format) -> ExitCode {
    if output.json.get("warnings").is_none() {
        output.json["warnings"] = json!([]);
    }
    dedupe_warnings(&mut output.json);
    let mut stdout_text = String::new();
    match format {
        Format::Json => {
            let mut advice = output.json["advice"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            for warning in output.json["warnings"].as_array().into_iter().flatten() {
                advice.push(json!({"level":"warn","type":"warning","message":warning}));
            }
            if matches!(
                output.json["error"]["recording"].as_str(),
                Some("recorded" | "uncertain")
            ) {
                advice.push(json!({"level":"warn","type":"reconcile-ledger","message":"Inspect the ledger and reconcile this operation before considering a retry."}));
            } else if output.json["error"]["code"] == "usage" && advice.is_empty() {
                advice.push(help_advice(output.json["command"].as_str()));
            } else if output.json["command"] == "init" && output.code == OK {
                advice.push(json!({"level":"info","type":"check-pass","message":"Fill in the owner's written approval, then run hallpass check on the new file."}));
            }
            output.json["advice"] = Value::Array(advice);
            stdout_text = format!("{}\n", output.json);
        }
        Format::Text | Format::Pretty => {
            // An adoption preview is short by default: the preview, and at
            // most three warning sentences that keep every stop condition.
            let short_warnings = !readable::verbose()
                && output.json["command"] == "ledger adopt"
                && output.json["result"] == "preview";
            if short_warnings {
                let all: Vec<String> = output.json["warnings"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|w| safe_message(w.as_str().unwrap_or_default()))
                    .collect();
                let short = cli_short::warnings(&all);
                for w in &short.bullets {
                    stderr_text(&readable::prose(w, "hallpass: warning: ", "  "));
                }
                if short.dropped {
                    stderr_text(&readable::more("add --verbose for the full warnings"));
                }
            }
            for w in output.json["warnings"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|_| !short_warnings)
            {
                let w = safe_message(w.as_str().unwrap_or_default());
                // A reply that already prints a warning in its own text
                // (an evidence report, or diff's name-restriction overlaps)
                // does not print it again on stderr.
                if output.text.lines().any(|l| {
                    l.strip_prefix("Warning: ")
                        .or_else(|| l.strip_prefix("WARNING: "))
                        == Some(w.as_str())
                }) {
                    continue;
                }
                stderr_text(&readable::prose(&w, "hallpass: warning: ", "  "));
            }
            // Paths under the current directory are shown relative to it,
            // except in a reply whose text is data (pass bytes, a diff, a
            // listing of ledger entries), which is shown as it is.
            let text = if output.json["result"] == "error"
                || output.json["command"]
                    .as_str()
                    .is_some_and(|c| SHORT_PATHS.contains(&c))
            {
                readable::paths(&output.text)
            } else {
                std::mem::take(&mut output.text)
            };
            if output.code == ERROR {
                stderr_text(&text);
            } else {
                stdout_text = text;
            }
        }
    }
    if let Err(error) = write_stdout(&stdout_text) {
        return unwritten_reply(&output, &error);
    }
    ExitCode::from(output.code)
}

fn stderr_text(text: &str) {
    use std::io::Write as _;
    // There is nowhere left to report a failure to write the error stream.
    // A file past `ulimit -f` would kill the process, so skip that write.
    if crate::check_stream_write(std::io::stderr(), text.as_bytes()).is_ok() {
        let _ = std::io::stderr().write_all(text.as_bytes());
    }
}

fn stderr_line(line: &str) {
    stderr_text(&format!("{line}\n"));
}

fn write_stdout(text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    crate::check_stream_write(std::io::stdout(), text.as_bytes())?;
    out.write_all(text.as_bytes())?;
    out.flush()
}

/// What a command that finished leaves behind that the caller must know of,
/// phrased for "... IS recorded". `None` when the reply held nothing durable.
fn durable_effect(json: &Value) -> Option<String> {
    let seq = json["seq"].as_u64();
    let reference = json["receipt"]["caller_ref"]
        .as_str()
        .map(|r| format!(" (caller reference {})", crate::display_quoted(r)));
    let command = json["command"].as_str()?;
    if json["result"] == "error" {
        let seq = json["error"]["seq"].as_u64();
        return match json["error"]["recording"].as_str()? {
            "recorded" => Some(format!(
                "the {command} IS recorded{}",
                seq.map_or_else(String::new, |n| format!(" as ledger entry {n}"))
            )),
            "uncertain" => Some(format!("the {command} MAY be recorded; inspect the ledger")),
            _ => None,
        };
    }
    let entry = |what: &str| {
        Some(format!(
            "the {what} IS recorded{}{}",
            seq.map_or_else(String::new, |n| format!(" as ledger entry {n}")),
            reference.clone().unwrap_or_default()
        ))
    };
    match (command, json["result"].as_str()?) {
        ("spend", "allowed") => entry("debit"),
        ("ledger adopt", "ok") => entry("adoption"),
        ("ledger references", "ok") => entry("reference reconciliation"),
        ("ledger repair", "repaired") => Some("the repair IS done".to_string()),
        ("pass archive", "ok") => Some("the pass IS archived".to_string()),
        ("pass verify", "verified") if !json["archive"].is_null() => {
            Some("the signature record IS archived".to_string())
        }
        ("archive get" | "ledger checkpoint", "ok") if json.get("output").is_some() => {
            Some("the output file IS written".to_string())
        }
        ("init", "ok") => Some("the pass file IS created".to_string()),
        _ => None,
    }
}

/// The reply could not be written to standard output. Nothing is lost for a
/// command that only reads: a closed pipe is quiet, and any other failure is
/// said on standard error. After a command recorded something, standard error
/// says what is recorded and the status is 1, so a caller reconciles instead
/// of reading the empty reply as "nothing happened". A reply that said an
/// error (1) or a refusal (2) keeps that status; a success becomes 1.
fn unwritten_reply(output: &Output, error: &std::io::Error) -> ExitCode {
    let effect = durable_effect(&output.json);
    let broken_pipe = error.kind() == std::io::ErrorKind::BrokenPipe;
    if let Some(effect) = &effect {
        stderr_line(&format!(
            "hallpass {}: error: the reply could not be written ({error}); {effect}: reconcile before retrying.",
            output.json["command"].as_str().unwrap_or("hallpass")
        ));
        return ExitCode::from(ERROR);
    }
    if broken_pipe {
        return ExitCode::from(output.code);
    }
    stderr_line(&format!(
        "hallpass {}: error: the reply could not be written ({error}); nothing was recorded.",
        output.json["command"].as_str().unwrap_or("hallpass")
    ));
    ExitCode::from(if output.code == OK {
        ERROR
    } else {
        output.code
    })
}

/// Only a command name from clap's definition is passed here.
fn help_advice(topic: Option<&str>) -> Value {
    let mut argv = vec!["hallpass", "help"];
    argv.extend(topic.into_iter().flat_map(|t| t.split(' ')));
    argv.extend(["--format", "json"]);
    json!({"level":"info","type":"command-help","message":format!("Run {} for usage and examples.", argv.join(" ")), "argv":argv})
}

/// A usage error that happened before any command ran. `command` is null when
/// the subcommand was not recognized.
fn parse_error(command: Option<&str>, message: &str) -> Output {
    let mut output = error_output(
        command.unwrap_or("hallpass"),
        None,
        &Error::Usage(message.to_string()),
    );
    if command.is_none() {
        output.text = output.text.replacen("hallpass hallpass: ", "hallpass: ", 1);
    }
    output.json["command"] = command.map_or(Value::Null, Value::from);
    output.json["error"]["recording"] = json!("not-recorded");
    output
}

/// The lines of a clap error in hallpass's usage shape: the first line is the
/// headline (clap's `error: ` prefix dropped), and clap's other lines follow as
/// detail, without blank lines or its help pointer. A value that starts with
/// `-` is clap's unknown argument; it gets a sentence of its own, because clap's
/// tip for it would make the value a file.
fn clap_usage_lines(
    error: &clap::Error,
    definition: &clap::Command,
    topic: Option<&str>,
    args: &[OsString],
) -> Vec<String> {
    let command = topic
        .and_then(|name| cli_help::find(definition, name))
        .unwrap_or(definition);
    if error.kind() == ErrorKind::UnknownArgument
        && let Some(sentence) = leading_dash_value_sentence(error, command, args)
    {
        return vec![sentence];
    }
    if error.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        return vec!["no command was given; run `hallpass help` for the commands".to_owned()];
    }
    let rendered = error.render().to_string();
    let mut lines = rendered
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("For more information"));
    let first = lines.next().unwrap_or_default();
    let headline = first
        .strip_prefix("error: ")
        .unwrap_or(first)
        .trim_end_matches(':');
    let hint = (error.kind() == ErrorKind::UnknownArgument)
        .then(|| {
            option_after_double_dash_hint(error, args).or_else(|| pass_option_hint(command, args))
        })
        .flatten()
        .or_else(|| {
            (error.kind() == ErrorKind::MissingRequiredArgument)
                .then(|| pass_option_hint(command, args))
                .flatten()
        });
    std::iter::once(headline.to_owned())
        .chain(hint)
        .chain(lines.map(str::to_owned))
        .collect()
}

/// The hint for a pass file given as a plain argument, as before the pass
/// was named with `--pass`: the first plain argument after the command.
fn pass_option_hint(command: &clap::Command, args: &[OsString]) -> Option<String> {
    let words: Vec<&str> = args.iter().skip(1).filter_map(|a| a.to_str()).collect();
    if words
        .iter()
        .any(|a| *a == "--pass" || a.starts_with("--pass="))
        || !command
            .get_arguments()
            .any(|a| a.get_long() == Some("pass"))
    {
        return None;
    }
    let takes_value = |word: &str| {
        word.strip_prefix("--").is_some_and(|long| {
            !long.contains('=')
                && (long == "format"
                    || command
                        .get_arguments()
                        .any(|a| a.get_long() == Some(long) && a.get_action().takes_values()))
        })
    };
    let name = command.get_name();
    let mut after = words.iter().skip_while(|w| **w != name).skip(1);
    let mut plain = None;
    while let Some(word) = after.next() {
        if *word == "--" {
            plain = after.next();
            break;
        }
        if takes_value(word) {
            after.next();
        } else if !word.starts_with('-') {
            plain = Some(word);
            break;
        }
    }
    plain.map(|file| {
        format!(
            "give the pass file with `--pass {}`",
            cli_short::shell_word(file)
        )
    })
}

/// The hint for an unexpected argument that starts with `-` and stands after
/// a `--`: from there on every word is a FILE, so an option must go before it.
fn option_after_double_dash_hint(error: &clap::Error, args: &[OsString]) -> Option<String> {
    let ContextValue::String(value) = error.get(ContextKind::InvalidArg)? else {
        return None;
    };
    let name = value.split('=').next().unwrap_or(value);
    let stop = args.iter().position(|a| a.to_str() == Some("--"))?;
    (name.starts_with('-')
        && args[stop + 1..].iter().any(|a| {
            a.to_str()
                .is_some_and(|a| a.split('=').next() == Some(name))
        }))
    .then(|| {
        "options go before `--`; everything after `--` is a FILE, so move the option in front of it"
            .to_owned()
    })
}

/// The sentence for an option whose value starts with `-`, when that option
/// takes a value and the value came straight after it.
fn leading_dash_value_sentence(
    error: &clap::Error,
    command: &clap::Command,
    args: &[OsString],
) -> Option<String> {
    let ContextValue::String(value) = error.get(ContextKind::InvalidArg)? else {
        return None;
    };
    let previous = args
        .windows(2)
        .find(|pair| pair[1].to_str() == Some(value.as_str()))?[0]
        .to_str()?;
    let option = command.get_arguments().find(|arg| {
        previous.strip_prefix("--").map_or_else(
            || arg.get_short().is_some_and(|c| previous == format!("-{c}")),
            |long| arg.get_long() == Some(long),
        )
    })?;
    if !option.get_action().takes_values() {
        return None;
    }
    let number = value.strip_prefix('-').is_some_and(|digits| {
        digits.chars().any(|c| c.is_ascii_digit())
            && digits.chars().all(|c| c.is_ascii_digit() || c == '.')
    });
    Some(if number {
        format!("`{previous}` needs a value; a negative value is not allowed")
    } else {
        format!(
            "`{previous}` needs a value; a value that starts with `-` must be written as `{previous}=VALUE`"
        )
    })
}

/// A clap error as a usage error: its first line is the headline, and the
/// other lines are indented detail after it.
fn clap_error_output(topic: Option<&str>, lines: &[String]) -> Output {
    let headline = lines.first().map_or("", String::as_str);
    let mut output = parse_error(topic, headline);
    let mut detail = String::new();
    for line in lines.iter().skip(1) {
        let _ = writeln!(detail, "  {}", safe_message(line));
    }
    if let Some(end) = output.text.find('\n') {
        output.text.insert_str(end + 1, &detail);
    }
    output.json["error"]["message"] = json!(lines.join("\n"));
    output
}

/// Drops exact repeats of a warning, keeping the first of each. Two sources
/// can report the same condition; it is said once on stderr and listed once.
fn dedupe_warnings(json: &mut Value) {
    let mut seen = std::collections::BTreeSet::new();
    if let Some(list) = json["warnings"].as_array_mut() {
        list.retain(|warning| seen.insert(warning.to_string()));
    }
}

fn add_warning(output: &mut Output, warning: &str) {
    if output.json.get("warnings").is_none() {
        output.json["warnings"] = json!([]);
    }
    if let Some(list) = output.json["warnings"].as_array_mut() {
        list.push(json!(warning));
    }
}

/// Find an omitted `--pass`, run the command, and say whether the pass was
/// found: `pass_discovered` in the reply, and a note on standard error in text.
fn run_with_pass(cli: &mut Cli, format: Format) -> Output {
    let origin = match cli.command.resolve_pass() {
        Ok(origin) => origin,
        Err(Error::Usage(message)) => return parse_error(Some(cli.command.name()), &message),
        Err(e) => return error_output(cli.command.name(), None, &e),
    };
    let mut output = run(cli, format);
    match origin {
        PassOrigin::NoPass => {}
        PassOrigin::Given => output.json["pass_discovered"] = json!(false),
        PassOrigin::Found(file) => {
            output.json["pass_discovered"] = json!(true);
            if format != Format::Json {
                stderr_line(&readable::paths(&format!(
                    "hallpass: using {} (found in this directory)",
                    safe_message(&file.display().to_string())
                )));
            }
        }
    }
    output
}

/// Run the command line: parse the arguments, run the command, print the
/// reply and return the exit code.
pub fn main() -> ExitCode {
    let input = Invocation::read();
    // `--help` is rendered while parsing: help is in full with --verbose.
    readable::set_verbose(
        input
            .args
            .iter()
            .take_while(|arg| *arg != "--")
            .any(|arg| arg == "--verbose"),
    );
    let mut definition = cli_help::definition_for(&input.args);
    let topic = input
        .topic
        .as_deref()
        .and_then(OsStr::to_str)
        .and_then(|s| {
            // The longest known part of the path: `ledger nope` is `ledger`.
            cli_help::find(&definition, s)
                .map(|_| s.to_owned())
                .or_else(|| {
                    let noun = s.split(' ').next()?;
                    cli_help::find(&definition, noun).map(|_| noun.to_owned())
                })
        });
    if let Some(message) = &input.flag_conflict {
        return emit(parse_error(topic.as_deref(), message), Format::Json);
    }
    if let Some(message) = &input.env_error {
        let mut output = parse_error(topic.as_deref(), message);
        output.text = format!("hallpass: error: {message}\n");
        return emit(output, Format::Text);
    }
    let raw_args = input.args.clone();
    let cli = definition
        .try_get_matches_from_mut(input.args)
        .and_then(|matches| Cli::from_arg_matches(&matches));
    match cli {
        Ok(mut cli) => {
            readable::set_verbose(cli.verbose);
            let format = cli.format.unwrap_or_else(|| {
                if std::io::stdout().is_terminal() {
                    Format::Pretty
                } else {
                    Format::Text
                }
            });
            let mut output = run_with_pass(&mut cli, format);
            for warning in &input.env_warning {
                add_warning(&mut output, warning);
            }
            if let Some(warning) = StateDir::ignored_env_warning() {
                add_warning(&mut output, &warning);
            }
            emit(output, format)
        }
        Err(e)
            if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion)
                || (e.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
                    && !input.json) =>
        {
            // Help and version are printed as clap writes them. With no
            // command, the text output still lists the commands on stderr.
            if input.json {
                let out = match e.kind() {
                    ErrorKind::DisplayHelp => {
                        cli_help::help(input.topic.as_deref().and_then(OsStr::to_str), Format::Json)
                    }
                    _ => cli_help::version(),
                };
                emit(out, Format::Json)
            } else {
                for warning in &input.env_warning {
                    stderr_line(&format!("hallpass: warning: {}", safe_message(warning)));
                }
                let code = if e.use_stderr() { ERROR } else { OK };
                let _ = e.print();
                ExitCode::from(code)
            }
        }
        Err(e) => {
            // Every other parse error is a usage error like any other: the
            // usual error format, with clap's own prefix and tips replaced.
            let lines = clap_usage_lines(&e, &definition, topic.as_deref(), &raw_args);
            let mut out = clap_error_output(topic.as_deref(), &lines);
            for warning in &input.env_warning {
                add_warning(&mut out, warning);
            }
            emit(
                out,
                if input.json {
                    Format::Json
                } else {
                    Format::Text
                },
            )
        }
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};
    use time::macros::datetime;

    #[test]
    fn status_samples_after_ledger_verification() {
        let dir = tempfile::tempdir().expect("directory");
        let path = dir.path().join("pass");
        let docs = include_str!("../docs/INTEGRATING.md");
        let pass = docs
            .split("```toml\n")
            .nth(1)
            .expect("pass block")
            .split("```")
            .next()
            .expect("pass");
        fs::write(&path, pass).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("mode");
        let clock = Clock {
            now: datetime!(2026-11-20 09:00 UTC),
            test: true,
        };
        let output = status_with_clock(
            &path,
            &clock,
            &StateDir::new(dir.path().join("state")),
            || {
                fs::write(crate::ledger_path(&path), b"corrupt\n").expect("change after snapshot");
                datetime!(2026-11-20 17:00 UTC)
            },
        );
        assert_eq!(output.code, REFUSED);
        assert_eq!(output.json["now"], "2026-11-20T17:00:00Z");
        assert_eq!(output.json["refusal"]["code"], "expired");
    }
}

#[cfg(test)]
mod caller_errors {
    use super::*;
    #[test]
    fn failures_after_the_append_starts_have_explicit_reconciliation_state() {
        let path = PathBuf::from("approval.pass.ledger");
        for (err, recording, seq) in [
            (
                Error::WitnessNotUpdated {
                    path: path.clone(),
                    seq: 3,
                    detail: "fixture".into(),
                },
                "recorded",
                Some(3),
            ),
            (
                Error::AppendUncertain {
                    path: path.clone(),
                    event: "spend".into(),
                    detail: "fixture".into(),
                },
                "uncertain",
                None,
            ),
        ] {
            let out = error_output("spend", None, &err);
            assert_eq!(out.code, 1);
            assert_eq!(out.json["result"], "error");
            assert_eq!(out.json["error"]["recording"], recording);
            assert_eq!(out.json["error"]["seq"], json!(seq));
            assert_eq!(out.json["error"]["ledger"], json!(path));
        }
    }
}
