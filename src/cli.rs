//! The `hallpass` command line, built into the library so that it uses
//! the crate-private helpers without exporting them.
//!
//! Exit codes: 0 ok or allowed, 2 refused by the pass, 1 any other error.
//! Every command accepts `--format json` and then prints one JSON object on
//! standard output.

#[path = "cli_adopt.rs"]
mod cli_adopt;
#[path = "cli_archive.rs"]
mod cli_archive;
#[path = "cli_batch.rs"]
mod cli_batch;
#[path = "cli_debit.rs"]
mod cli_debit;
#[path = "cli_diff.rs"]
mod cli_diff;
#[path = "cli_discover.rs"]
mod cli_discover;
#[path = "cli_dispatch.rs"]
mod cli_dispatch;
#[path = "cli_doctor.rs"]
mod cli_doctor;
#[path = "cli_emit.rs"]
mod cli_emit;
#[path = "cli_errors.rs"]
mod cli_errors;
#[path = "cli_evidence.rs"]
mod cli_evidence;
#[path = "cli_help.rs"]
mod cli_help;
#[path = "cli_ledger.rs"]
mod cli_ledger;
#[path = "cli_pass.rs"]
mod cli_pass;
#[path = "cli_repair.rs"]
mod cli_repair;
#[path = "cli_short.rs"]
mod cli_short;
#[path = "cli_spend.rs"]
mod cli_spend;
#[path = "cli_topics.rs"]
mod cli_topics;
#[path = "cli_verify.rs"]
mod cli_verify;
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

#[allow(clippy::wildcard_imports)]
use cli_adopt::*;
#[allow(clippy::wildcard_imports)]
use cli_archive::*;
#[allow(clippy::wildcard_imports)]
use cli_dispatch::*;
#[allow(clippy::wildcard_imports)]
use cli_emit::*;
#[allow(clippy::wildcard_imports)]
use cli_errors::*;
#[allow(clippy::wildcard_imports)]
use cli_ledger::*;
#[allow(clippy::wildcard_imports)]
use cli_pass::*;
#[allow(clippy::wildcard_imports)]
use cli_spend::*;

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
    /// Diagnose a pass, its ledger and its witness, and name the one next step. Records nothing.
    ///
    /// Runs the checks the other commands run and prints a verdict
    /// (healthy, needs action or blocked), at most one next command with
    /// the real paths (or, when only you can decide, none and what to
    /// decide), and other findings. It changes nothing in the pass, the
    /// ledger or the witness.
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
                    crate::error::shell_path(&file)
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
            // Human text shows a derived pass id short; JSON and --verbose show it in full.
            crate::error::set_short_ids(!cli.verbose && format != Format::Json);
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
