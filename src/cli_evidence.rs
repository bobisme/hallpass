//! Read-only evidence commands.
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::{StateDir, evidence};
use serde_json::{Value, json};

use super::cli_verify::{SignatureArgs, audit_advice};
use super::{ERROR, OK, Output, REFUSED, error_output, quoted, safe};

fn output(cmd: &str, file: &Path, code: u8, mut value: Value, text: String) -> Output {
    value["command"] = json!(cmd);
    value["file"] = json!(file.display().to_string());
    Output {
        code,
        json: value,
        text,
    }
}

pub fn receipt(file: &Path, reference: &str) -> Output {
    let report = match crate::load(file)
        .and_then(|p| evidence::lookup_receipt(&p, &StateDir::from_env(), reference))
    {
        Ok(report) => report,
        Err(e) => return error_output("ledger receipt", Some(file), &e),
    };
    let noun = if report.match_count == 1 {
        "match"
    } else {
        "matches"
    };
    let mut text = format!(
        "Receipt {} for {}. {} {noun}. Witness {}. Adoptions {}.\n",
        report.result,
        quoted(reference),
        report.match_count,
        report.witness,
        report.adoption_count
    );
    if !report.reconciled_at.is_empty() {
        let _ = writeln!(
            text,
            "  Listed in the reference reconciliation(s) at sequence {}.",
            report
                .reconciled_at
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    for row in &report.matches {
        let _ = writeln!(text, "{}", receipt_row_text(row));
    }
    if report.truncated {
        text.push_str("  Additional matches omitted.\n");
    }
    output(
        "ledger receipt",
        file,
        if report.result == "found" {
            OK
        } else {
            REFUSED
        },
        json!(report),
        text,
    )
}

/// One line per debit, in the columns of `ledger`: sequence, time, digest,
/// the charges as `counter amount`, and the retained targets.
fn receipt_row_text(row: &evidence::FoundReceipt) -> String {
    let charges = row
        .charges
        .iter()
        .map(|charge| format!("{} {}", safe(&charge.counter), charge.amount))
        .collect::<Vec<_>>()
        .join(", ");
    let targets = row
        .receipt
        .targets
        .iter()
        .map(recorded_target_text)
        .collect::<Vec<_>>()
        .join("; ");
    let to = if targets.is_empty() {
        String::new()
    } else {
        format!("  to {targets}")
    };
    let rehearsal = if row.test_clock { "  TEST CLOCK" } else { "" };
    format!(
        "  {:>5}  {:<20}  {}  {charges}{to}{rehearsal}",
        row.seq,
        text_time(&row.time),
        row.digest,
    )
}

/// A retained target as `ADDR:PORT/PROTO`, with the request name and the
/// pass label that matched, each quoted when present.
fn recorded_target_text(target: &evidence::TargetView) -> String {
    let mut text = safe(&target.target).into_owned();
    if let Some(name) = &target.name {
        let _ = write!(text, " as {}", quoted(name));
    }
    let _ = write!(text, " (label {})", quoted(&target.label));
    text
}

/// Text shows times to the whole second, as `ledger` does; JSON keeps the
/// exact recorded instant. A value that is not RFC 3339 is shown as recorded.
fn text_time(recorded: &str) -> String {
    crate::time::OffsetDateTime::parse(
        recorded,
        &crate::time::format_description::well_known::Rfc3339,
    )
    .map_or_else(|_| recorded.to_owned(), crate::stamp)
}

/// `pinned` when the auditor named the principals that may approve.
fn endpoint_text(row: &evidence::AuditEndpoint, pinned: bool) -> String {
    let name = row
        .recorded
        .name
        .as_deref()
        .map_or_else(String::new, |n| format!(" name {}", safe(n)));
    let verdict = match (&row.matched_label, row.refusal_code) {
        // Only a revision that a signature verified for a principal the
        // auditor named approved can confirm.
        (Some(label), _)
            if *label == row.recorded.label
                && row.provenance == SIGNED
                && pinned
                && !row.signer_matched_by_pattern =>
        {
            format!("recorded label {} confirmed", safe(label))
        }
        (Some(label), _) if *label == row.recorded.label && row.provenance == SIGNED && pinned => {
            format!(
                "recorded label {} matches the archived revision, whose signature verified only through a pattern principal in the trusted signers file",
                safe(label)
            )
        }
        (Some(label), _) if *label == row.recorded.label => format!(
            "recorded label {} matches the archived revision, {}",
            safe(label),
            match row.provenance {
                SIGNED => {
                    "whose signature verified for the principal its record names, not for one named with --principal"
                }
                "signature-recorded" => "which has a signature record (not re-verified)",
                "signature-rejected" => "whose recorded signature failed re-verification",
                _ => "which no verified signature approved",
            }
        ),
        (Some(label), _) => format!(
            "recorded label {} but the revision matches label {}",
            safe(&row.recorded.label),
            safe(label)
        ),
        (None, Some(code)) => format!(
            "recorded label {} but the revision refuses it ({code})",
            safe(&row.recorded.label)
        ),
        (None, None) => format!("recorded label {}", safe(&row.recorded.label)),
    };
    format!(
        "#{} target {} at {} {}{name}: {verdict}",
        row.seq,
        row.index,
        text_time(&row.time),
        safe(&row.recorded.target)
    )
}

/// Only a signature this audit verified again (with `--allowed-signers`).
const SIGNED: &str = "signature-verified";

/// What a gap reason means, and what would close it next time.
fn gap_meaning(reason: &str) -> &'static str {
    match reason {
        "adoption-carry" => "an adoption carried totals, which are not original debits",
        "adoption-unwitnessed" => {
            "an adoption accepted ledger lines that this state directory's witness did not record: no witness was recorded, or it recorded a line the ledger before the adoption does not hold. Nothing shows that those lines are the whole history: a copy of the ledger may have been spent elsewhere, a second budget for one approval. Nothing clears it in this ledger; ask whoever held the ledger before whether another copy was spent, and compare the copies with hallpass ledger backups --ancestry"
        }
        "approval-unverified" => {
            "decided under a revision that no verified signature approved in this archive; if the owner signed it, record the signature with pass verify --archive"
        }
        "signature-not-reverified" => {
            "decided under a revision with a signature record that this audit did not check; anyone who can write the archive can write a record, so run the audit with --allowed-signers and your own trusted signers file"
        }
        "signature-rejected" => {
            "decided under a revision whose recorded signature failed re-verification with the trusted signers file you supplied, so the archive does not show that the owner approved those bytes"
        }
        "signer-not-pinned" => {
            "decided under a revision whose signature verified for the principal its record names, and whoever writes the archive chose that principal; the trusted signers file decides whose keys count, and --principal decides who must have approved, so name the owner with --principal"
        }
        "signer-matched-by-pattern" => {
            "decided under a revision whose signature verified for a principal named with --principal, but the trusted signers file holds its key for that principal only on a line whose principals use a pattern (`*`, `?` or `!`), so it does not say that the key is theirs; give each owner key a line that names its principal, or pass --allow-pattern-principals to accept pattern lines"
        }
        "archive-missing" => {
            "the revision is not in the archive; archive each revision before spending under it"
        }
        "revision-unparsable" => {
            "decided under a revision that was archived before a pass rule it breaks, so this hallpass cannot replay it; never edit archived bytes, which record what the work was decided under: re-run the audit with the hallpass version that recorded the work, or accept the gap"
        }
        "revision-reused" => {
            "decided under a revision after a later revision of this pass had been used, so older approved bytes were put back over newer ones; if the owner meant to return to them, have the owner sign a new revision (with a new reference, for example) and record it with pass verify --archive"
        }
        "revoked-revision-archived" => {
            "recorded at or after the time a signed revision of this pass with revoked = true first entered the archive, under a revision that the archive does not show the owner signed after it (its bytes entered the archive before it or with no signature record, or are not in the archive), so work went on after the owner withdrew the pass; stop work under it, and if the owner approves again, have the owner sign a new revision and record it with pass verify --archive"
        }
        "superseded-revision-archived" => {
            "recorded after the time another revision of this pass that the owner signed first entered the archive, under a revision that entered it before, so work went on under bytes the owner had replaced; install the newest revision before you archive it, or archive it when you install it"
        }
        "revision-order-ambiguous" => {
            "recorded after another revision of this pass that the owner signed entered the archive, but the archive cannot say which of that revision and the one the line used entered first, because both entered in the same second and their entry records keep no finer order, or their entry numbers contradict their times; ask the owner which revision was meant, and archive each revision when you install it"
        }
        "targets-unrecorded" => {
            "the line keeps no target; spend with --to to keep endpoint evidence"
        }
        "test-clock-entry" => {
            "the line was recorded under a test clock (HALLPASS_UNSAFE_TEST_CLOCK), so it is a rehearsal and its time is not the real time; record live work with a release build, in a ledger of its own"
        }
        "entry-in-future" => {
            "the line records a time later than this audit's clock, so the clock that recorded it was set ahead (or this one is behind); check both clocks, and do not take the time as when the work happened"
        }
        _ => "",
    }
}

fn omitted(truncated: bool, what: &str) -> String {
    if truncated {
        format!(" (additional {what} omitted)")
    } else {
        String::new()
    }
}

fn gaps_text(
    text: &mut String,
    gaps: &std::collections::BTreeMap<&'static str, evidence::EvidenceGap>,
) {
    for (reason, gap) in gaps {
        let _ = writeln!(
            text,
            "Gap {reason} {}: {}. Sequences {:?}{}",
            gap.count,
            gap_meaning(reason),
            gap.sequences,
            omitted(gap.truncated, "sequences")
        );
        for row in &gap.digests {
            let why = row.reason.map_or_else(String::new, |code| {
                format!(". Reason {code}: {}", audit_advice(code))
            });
            let why = row.principal.as_ref().map_or(why, |principal| {
                format!(". Verified for principal {}", quoted(principal))
            });
            let why = match &row.signer_key {
                Some(key) => format!("{why} by key {key}"),
                None => why,
            };
            let why = match (&row.later_revision, row.later_first_seq) {
                (Some(later), Some(seq)) => {
                    format!("{why}. Used again after {later}, first used at sequence {seq}")
                }
                _ => why,
            };
            let why = match (&row.revoked_by, &row.revoked_at) {
                (Some(revocation), Some(at)) => {
                    format!("{why}. Revoked by {revocation}, archived at {at}")
                }
                _ => why,
            };
            let why = match (&row.superseded_by, &row.superseded_at) {
                (Some(newer), Some(at)) => {
                    format!("{why}. Superseded by {newer}, archived at {at}")
                }
                _ => why,
            };
            let _ = writeln!(
                text,
                "  {} {} line(s). Sequences {:?}{}{why}",
                row.digest,
                row.count,
                row.sequences,
                omitted(row.truncated, "sequences")
            );
            problems_text(text, row);
        }
        if gap.digests_truncated {
            text.push_str("  Additional digests omitted.\n");
        }
    }
}

/// The pass rules of this version that a `revision-unparsable` digest breaks.
fn problems_text(text: &mut String, row: &evidence::GapDigest) {
    let (Some(problems), Some(count)) = (&row.problems, row.problem_count) else {
        return;
    };
    let _ = writeln!(text, "    This hallpass finds {count} problem(s) in it:");
    for problem in problems {
        let _ = writeln!(text, "    - {}", super::safe_message(&problem.to_string()));
    }
    if count > problems.len() {
        text.push_str("    Additional problems omitted.\n");
    }
}

/// The principals a signature had to verify for: those the auditor named,
/// else the one its record names.
fn checked_for(signatures: &evidence::SignatureCheck, record: &str) -> String {
    match signatures.principals.as_slice() {
        [] => format!("principal {}", quoted(record)),
        [one] => format!("principal {}", quoted(one)),
        many => format!("principals {}", quoted_list(many)),
    }
}

fn quoted_list(principals: &[String]) -> String {
    principals
        .iter()
        .map(|p| quoted(p))
        .collect::<Vec<_>>()
        .join(", ")
}

fn revisions_text(
    text: &mut String,
    revisions: &evidence::RevisionGroup,
    signatures: &evidence::SignatureCheck,
) {
    // Without --principal, a verified signature is still not pinned.
    let unpinned = if signatures.principals.is_empty() {
        revisions.count
    } else {
        revisions.unverified
    };
    let _ = writeln!(
        text,
        "Revisions used {}, {} without a verified signature{}",
        revisions.count,
        revisions.unverified,
        if unpinned == revisions.unverified {
            String::new()
        } else {
            format!(", {unpinned} not verified for a principal named with --principal")
        }
    );
    for row in &revisions.details {
        let how = row.approval.as_ref().map_or_else(
            || match row.provenance {
                "unsigned" => "archived with no signature record".to_owned(),
                _ => "not in the archive".to_owned(),
            },
            |a| {
                let at = row
                    .verify_time
                    .as_deref()
                    .map_or_else(String::new, |t| format!(" as of {}", text_time(t)));
                match (row.provenance, row.reason) {
                    (SIGNED, _) => format!(
                        "signature re-verified for principal {}{at} with the trusted signers you supplied, by {}{}",
                        quoted(row.verified_for.as_ref().unwrap_or(&a.principal)),
                        match (&row.signer_key, row.principal_match) {
                            (Some(key), Some("certificate")) => format!("certificate key {key}"),
                            (Some(key), _) => format!("key {key}"),
                            (None, _) => "a key that ssh-keygen did not name".to_owned(),
                        },
                        if row.principal_match == Some("pattern") {
                            ", only through a pattern principal"
                        } else {
                            ""
                        }
                    ),
                    ("signature-rejected", Some(code)) => format!(
                        "recorded signature failed re-verification for {}{at} ({code}): {}",
                        checked_for(signatures, &a.principal),
                        audit_advice(code)
                    ),
                    _ => format!(
                        "signature record present (not re-verified) for principal {}, recorded with trusted signers {} and {}",
                        quoted(&a.principal),
                        a.allowed_signers,
                        a.key.as_ref().map_or_else(
                            || "an unknown key".to_owned(),
                            |key| format!("key {}", safe(key))
                        )
                    ),
                }
            },
        );
        let _ = writeln!(
            text,
            "  {} sequences {} to {}, {} line(s): {how}",
            row.digest, row.first_seq, row.last_seq, row.lines
        );
    }
    if revisions.truncated {
        text.push_str("  Additional revisions omitted.\n");
    }
    if let Some(trust) = &signatures.allowed_signers {
        let as_of = match signatures.as_of.as_deref() {
            None | Some("first-use") => "as of each revision's first use".to_owned(),
            Some(instant) => format!("as of {}", text_time(instant)),
        };
        let _ = writeln!(
            text,
            "Recorded signatures checked with ssh-keygen against trusted signers {trust}, {as_of}, {}.",
            match signatures.principals.as_slice() {
                [] => "each for the principal its record names, as no --principal named the owner"
                    .to_owned(),
                [one] => format!("for principal {}", quoted(one)),
                many => format!("each for any of principals {}", quoted_list(many)),
            }
        );
    }
}

/// The line under an audit's headline that ties the report to one ledger
/// state: the pass and file, the ledger's last line, and when and by which
/// hallpass the audit ran.
fn stamp_text(file: &Path, pass_id: &str, stamp: &evidence::AuditStamp) -> String {
    let tip = stamp.tip.as_ref().map_or_else(
        || "no ledger".to_owned(),
        |tip| format!("ledger tip sequence {} hash {}", tip.seq, safe(&tip.hash)),
    );
    format!(
        "Pass {} ({}); {tip}; audited at {} by hallpass {}.\n",
        safe(&crate::error::short_id(pass_id)),
        crate::error::shell_word(&file.display().to_string()),
        stamp.audited_at,
        stamp.hallpass_version
    )
}

/// Every adoption the audit read, one line each, when there is one.
fn adoptions_text(text: &mut String, adoptions: &evidence::AdoptionGroup) {
    if adoptions.count == 0 {
        return;
    }
    let _ = writeln!(text, "Adoptions {}", adoptions.count);
    for row in &adoptions.details {
        let carried = match (row.carried_from, row.checkpoint_seq) {
            (None, _) => "carried nothing".to_owned(),
            (Some("checkpoint"), Some(seq)) => format!(
                "carried {} from the checkpoint of sequence {seq}",
                crate::totals_text(&row.carried)
            ),
            (Some(from), _) => format!(
                "carried {} from the {from}",
                crate::totals_text(&row.carried)
            ),
        };
        let witness = match (row.witnessed_seq, row.witnessed_line_held) {
            (None, _) => "no witness was recorded before it, so the ledger arrived from another state directory".to_owned(),
            (Some(seq), true) => {
                format!("the witness had recorded sequence {seq}, which the ledger before it holds")
            }
            (Some(seq), false) => format!(
                "the witness had recorded sequence {seq}, which the ledger before it does not hold"
            ),
        };
        let rehearsal = if row.test_clock { " TEST CLOCK." } else { "" };
        let _ = writeln!(
            text,
            "  #{} at {}: {carried}; {witness}. Reason {}.{rehearsal}",
            row.seq,
            text_time(&row.time),
            quoted(&row.reason)
        );
    }
    if adoptions.truncated {
        text.push_str("  Additional adoptions omitted.\n");
    }
}

fn tip_text(tip: &crate::Checkpoint) -> String {
    format!(
        "sequence {} hash {} (pass {})",
        tip.seq,
        safe(&tip.hash),
        safe(&crate::error::short_id(&tip.pass_id))
    )
}

pub fn audit(file: &Path, directory: &Path, signatures: &SignatureArgs) -> Output {
    let report = match crate::load(file).and_then(|p| {
        signatures.reverifying(|reverify| {
            evidence::audit_receipts_with(&p, &StateDir::from_env(), directory, reverify)
        })
    }) {
        Ok(report) => report,
        Err(e) => return error_output("audit receipts", Some(file), &e),
    };
    let mut text = format!(
        "Receipt audit {}. Witness {}.\n",
        report.result, report.witness
    );
    text.push_str(&stamp_text(file, &report.pass_id, &report.stamp));
    for (name, group) in [
        ("corroborated", &report.corroborated),
        ("mismatches", &report.mismatches),
    ] {
        let _ = writeln!(text, "{name} {}", group.count);
        let pinned = !report.signatures.principals.is_empty();
        // A confirmed entry is listed only with --verbose; the summary says so.
        if name == "corroborated" && !super::readable::verbose() {
            if group.count > 0 {
                let _ = writeln!(
                    text,
                    "  {} {}; add --verbose to list each one.",
                    group.count,
                    if group.count == 1 {
                        "corroborated entry"
                    } else {
                        "corroborated entries"
                    }
                );
            }
            continue;
        }
        for row in &group.details {
            let _ = writeln!(text, "  {}", endpoint_text(row, pinned));
        }
        if group.truncated {
            text.push_str("  Additional endpoint details omitted.\n");
        }
    }
    gaps_text(&mut text, &report.gaps);
    adoptions_text(&mut text, &report.adoptions);
    revisions_text(&mut text, &report.revisions, &report.signatures);
    output(
        "audit receipts",
        file,
        if report.result == "complete" {
            OK
        } else {
            REFUSED
        },
        json!(report),
        text,
    )
}

pub fn backups(file: &Path, candidates: &[PathBuf], ancestry: bool) -> Output {
    let report = match crate::load(file).and_then(|p| {
        evidence::compare_backups_with_ancestry(&p, &StateDir::from_env(), candidates, ancestry)
    }) {
        Ok(report) => report,
        Err(e) => return error_output("ledger backups", Some(file), &e),
    };
    let mut text = if report.errors > 0 {
        // The result is `partial-error` and the exit status 1, so say so
        // first; the assessment covers only the candidates that could be read.
        let usable = report.candidates.iter().filter(|c| c.tip.is_some()).count();
        let unreadable = if report.errors == 1 {
            "1 candidate".to_owned()
        } else {
            format!("{} candidates", report.errors)
        };
        if usable == 0 {
            format!(
                "Partial error: {unreadable} unreadable; assessment of the rest: {}.\n",
                report.assessment
            )
        } else {
            format!(
                "Partial error: {unreadable} unreadable; the {usable} {} compared; assessment of the rest: {}.\n",
                if usable == 1 {
                    "other was"
                } else {
                    "others were"
                },
                report.assessment
            )
        }
    } else {
        format!("Backup assessment {}.\n", report.assessment)
    };
    match &report.anchor {
        Some(anchor) => {
            let _ = writeln!(text, "Captured witness: {}", tip_text(anchor));
        }
        None => text.push_str("Captured witness: none\n"),
    }
    if let Some(ancestry) = &report.ancestry {
        ancestry_text(
            &mut text,
            ancestry,
            &report.candidates,
            report.anchor.is_some(),
        );
    }
    for (i, row) in report.candidates.iter().enumerate() {
        let detail = match (&row.tip, &row.error) {
            (Some(tip), _) => format!(
                "{} (tip group {}){}",
                tip_text(tip),
                row.tip_group.unwrap_or(i + 1),
                match (row.diverged_at, row.diverged_from) {
                    (Some(at), Some(from)) => format!(
                        "; shares every line before sequence {at} with candidate {from}, then differs"
                    ),
                    _ => String::new(),
                }
            ),
            (None, Some(e)) => format!("error {}: {}", e.code, super::safe_message(&e.message)),
            (None, None) => String::new(),
        };
        // An error's later sentences go on their own lines under the row.
        let row = format!(
            "  {:>2}  {:<10} {}  ",
            i + 1,
            row.relation,
            crate::error::shell_word(&row.path)
        );
        text.push_str(&super::readable::prose(&detail, &row, "      "));
    }
    for warning in &report.warnings {
        let _ = writeln!(text, "Warning: {}", super::safe_message(warning));
    }
    let mut value = json!(report);
    if let Some(advice) = super::cli_doctor::last_resort(file, &report)
        .or_else(|| super::cli_doctor::restore_exact(file, &report))
    {
        let message = super::safe_message(advice["message"].as_str().unwrap_or_default());
        text.push_str(&super::readable::prose(&message, "", "  "));
        value["advice"] = json!([advice]);
    }
    let (result, code) = if report.errors > 0 {
        ("partial-error", ERROR)
    } else if report.assessment == "preserved" {
        (report.assessment, OK)
    } else {
        (report.assessment, REFUSED)
    };
    value["result"] = json!(result);
    output("ledger backups", file, code, value, text)
}

fn ancestry_text(
    text: &mut String,
    ancestry: &evidence::BackupAncestry,
    candidates: &[evidence::BackupCandidate],
    has_witness: bool,
) {
    let behind = candidates
        .iter()
        .any(|c| matches!(c.relation, "shorter" | "diverged"));
    if behind {
        text.push_str(
            "Ancestry of the candidates at, ahead of or behind the witness (by tip group):\n",
        );
    } else {
        text.push_str("Ancestry of the extended candidates (by tip group):\n");
    }
    let groups = ancestry
        .maximal_groups
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    // Lead with the conclusion. Only candidates that extend the witness are
    // compared here; one at or behind the witness (exact or shorter) is
    // judged by its own row.
    if ancestry.prefix_links.is_empty() && behind {
        match ancestry.maximal_groups.len() {
            0 => {}
            1 => {
                let _ = writeln!(
                    text,
                    "  Nothing to compare: only tip group {groups} is at, ahead of or behind the witness."
                );
            }
            _ => {
                let _ = writeln!(
                    text,
                    "  The tip groups {groups} are on separate branches: none is a prefix of\n  another, so at most one of them lies on the line hallpass wrote."
                );
            }
        }
    } else if ancestry.prefix_links.is_empty() {
        match ancestry.maximal_groups.len() {
            0 => text.push_str(
                "  Nothing to compare: no candidate extends the witness. Candidates at or\n  behind the witness (exact or shorter) are not compared here; see their rows.\n",
            ),
            1 => {
                let _ = writeln!(
                    text,
                    "  Nothing to compare: only tip group {groups} extends the witness."
                );
            }
            _ => {
                let _ = writeln!(
                    text,
                    "  The extended tip groups {groups} split after the witness: none is a\n  prefix of another, so at most one of them is the ledger hallpass wrote."
                );
            }
        }
    }
    for (from, to) in &ancestry.prefix_links {
        let _ = writeln!(text, "  group {from} is a prefix of group {to}");
    }
    if !ancestry.witnessed_groups.is_empty() {
        let held = ancestry
            .witnessed_groups
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            text,
            "  Holds the line the witness recorded: group {held}. Any other branch forked from it."
        );
    } else if ancestry.maximal_groups.len() > 1 && has_witness {
        text.push_str("  No candidate reaches the witness, so which branch holds the line it recorded is not known.\n");
    }
    for (i, row) in candidates.iter().enumerate() {
        if let Some(seq) = row.unwitnessed_adoption {
            let _ = writeln!(
                text,
                "  Candidate {} holds an adoption at sequence {seq} recorded with no witness: it was adopted on another state directory.",
                i + 1
            );
        }
    }
    if !ancestry.maximal_groups.is_empty() {
        let label = if behind {
            "Newest copy on each branch among the candidates compared (not a prefix of any other compared; mismatch copies are left out)"
        } else {
            "Maximal groups (not a prefix of any other)"
        };
        let _ = writeln!(text, "  {label}: {groups}");
    }
}

pub fn audit_charges(file: &Path, directory: &Path, signatures: &SignatureArgs) -> Output {
    let report = match crate::load(file).and_then(|p| {
        signatures.reverifying(|reverify| {
            evidence::audit_charges_with(&p, &StateDir::from_env(), directory, reverify)
        })
    }) {
        Ok(report) => report,
        Err(e) => return error_output("audit charges", Some(file), &e),
    };
    let mut text = format!(
        "Charge audit {}. Witness {}. Checked debits {}.\n",
        report.result, report.witness, report.checked_debits
    );
    text.push_str(&stamp_text(file, &report.pass_id, &report.stamp));
    text.push_str(&totals_line(&report));
    let _ = writeln!(text, "Mismatches {}", report.mismatches.count);
    for row in &report.mismatches.details {
        let _ = writeln!(
            text,
            "  #{} counter {}: {}",
            row.seq,
            safe(&row.counter),
            row.reason
        );
    }
    if report.mismatches.truncated {
        text.push_str("  Additional mismatches omitted.\n");
    }
    if report.gaps.is_empty() {
        text.push_str("Gaps none\n");
    }
    gaps_text(&mut text, &report.gaps);
    adoptions_text(&mut text, &report.adoptions);
    revisions_text(&mut text, &report.revisions, &report.signatures);
    for warning in &report.warnings {
        let _ = writeln!(text, "Warning: {}", super::safe_message(warning));
    }
    output(
        "audit charges",
        file,
        if report.result == "complete" {
            OK
        } else {
            REFUSED
        },
        json!(report),
        text,
    )
}

/// Each counter's total (carried amounts included) against the ceiling of
/// the last revision the audit replayed.
fn totals_line(report: &evidence::ChargeAudit) -> String {
    if report.totals.is_empty() {
        return "Totals: nothing counted.\n".to_owned();
    }
    let counts = report
        .totals
        .iter()
        .map(|t| match t.ceiling {
            Some(ceiling) if t.spent > ceiling => format!(
                "{} {} of {ceiling} (over by {})",
                safe(&t.counter),
                t.spent,
                t.spent - ceiling
            ),
            Some(ceiling) => format!("{} {} of {ceiling}", safe(&t.counter), t.spent),
            None if report.ceilings_from.is_none() => format!("{} {}", safe(&t.counter), t.spent),
            None => format!(
                "{} {} (that revision has no ceiling for it)",
                safe(&t.counter),
                t.spent
            ),
        })
        .collect::<Vec<_>>()
        .join(", ");
    report.ceilings_from.as_ref().map_or_else(
        || {
            format!(
                "Totals, carried amounts included: {counts}. No archived revision was replayed, so no ceiling is shown.\n"
            )
        },
        |digest| {
            format!(
                "Totals, carried amounts included, against the ceilings of revision {digest}: {counts}.\n"
            )
        },
    )
}

/// The always-printed line about ledger entries the manifest does not cover.
fn uncovered_line(report: &evidence::Reconciliation) -> String {
    if report.uncovered == 0 {
        return "Uncovered: 0. Every ledger entry is in the manifest.".to_owned();
    }
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for &seq in &report.uncovered_sequences {
        match runs.last_mut() {
            Some((_, end)) if *end + 1 == seq => *end = seq,
            _ => runs.push((seq, seq)),
        }
    }
    let shown = runs
        .iter()
        .map(|&(a, b)| {
            if a == b {
                a.to_string()
            } else {
                format!("{a}-{b}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let (entries, are, sequences) = if report.uncovered == 1 {
        ("entry", "is", "sequence")
    } else {
        ("entries", "are", "sequences")
    };
    format!(
        "Uncovered: {} ledger {entries} {are} not in the manifest ({sequences} {shown}{}).",
        report.uncovered,
        if report.uncovered_truncated {
            ", more omitted"
        } else {
            ""
        }
    )
}

#[allow(clippy::too_many_lines)]
pub fn reconcile(file: &Path, manifest: &Path, complete: bool) -> Output {
    let report = match crate::load(file)
        .and_then(|p| evidence::reconcile(&p, &StateDir::from_env(), manifest))
    {
        Ok(report) => report,
        Err(e) => return error_output("audit manifest", Some(file), &e),
    };
    let incomplete = complete && report.uncovered > 0;
    let mut text = String::new();
    // The refusal leads; the reconciliation it rests on follows.
    if incomplete {
        let _ = writeln!(
            text,
            "REFUSED: manifest-incomplete: --complete asks for every ledger entry to be in the manifest, and {} ledger {} not; add the missing units to the manifest, or run without --complete if other tools share this pass",
            report.uncovered,
            if report.uncovered == 1 {
                "entry is"
            } else {
                "entries are"
            }
        );
    }
    let _ = writeln!(
        text,
        "Reconciliation {}. Witness {}.",
        report.result, report.witness
    );
    text.push_str(&stamp_text(file, &report.pass_id, &report.stamp));
    let mut counts: std::collections::BTreeMap<&str, u64> = std::collections::BTreeMap::new();
    for row in &report.rows {
        *counts.entry(row.result).or_insert(0) += 1;
    }
    let verbose = super::readable::verbose();
    let counted = counts
        .iter()
        .map(|(result, n)| format!("{n} {result}"))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(
        text,
        "Rows: {}{}.",
        report.rows.len(),
        if counted.is_empty() {
            String::new()
        } else {
            format!(" ({counted})")
        }
    );
    // A matching row is listed only with --verbose; the summary says so.
    let matched = counts.get("match").copied().unwrap_or(0);
    if matched > 0 && !verbose {
        let _ = writeln!(
            text,
            "  {matched} matching {}; add --verbose to list each one.",
            if matched == 1 { "row" } else { "rows" }
        );
    }
    for row in report
        .rows
        .iter()
        .filter(|r| verbose || r.result != "match")
    {
        let _ = writeln!(
            text,
            "  {:<12} {}{}",
            row.result,
            quoted(&row.caller_ref),
            match row.candidate_count {
                0 => String::new(),
                1 => format!(
                    " (ledger sequence {})",
                    row.sequences.first().copied().unwrap_or(0)
                ),
                n => format!(
                    " ({n} candidates, sequences {:?}{})",
                    row.sequences,
                    if row.truncated { ", more omitted" } else { "" }
                ),
            }
        );
        if let Some(reason) = row.reason {
            let _ = writeln!(
                text,
                "      reason {reason}: the manifest lists targets, but the debit was spent without --to, so the ledger keeps no target for it; remove the targets from the unit to skip endpoint evidence"
            );
        }
        if !row.reconciled_at.is_empty() {
            let _ = writeln!(
                text,
                "      listed in the reference reconciliation(s) at sequence {}",
                row.reconciled_at
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        for d in &row.differences {
            let show = |v: &Option<serde_json::Value>| match v {
                None => "absent".to_owned(),
                Some(serde_json::Value::String(v)) => quoted(v),
                Some(other) => other.to_string(),
            };
            let _ = writeln!(
                text,
                "      sequence {}: {} differs: expected {}, recorded {}",
                d.sequence,
                d.field,
                show(&d.expected),
                show(&d.recorded)
            );
        }
    }
    let _ = writeln!(text, "{}", uncovered_line(&report));
    adoptions_text(&mut text, &report.adoptions);
    for warning in &report.warnings {
        let _ = writeln!(text, "Warning: {}", super::safe_message(warning));
    }
    let mut json = json!(report);
    if incomplete {
        json["result"] = json!("discrepancy");
        json["refusal"] = json!({
            "code": "manifest-incomplete",
            "message": if report.uncovered == 1 {
                "1 ledger entry is not covered by the manifest; add it to the manifest, or run without --complete".to_owned()
            } else {
                format!(
                    "{} ledger entries are not covered by the manifest; add them to the manifest, or run without --complete",
                    report.uncovered
                )
            },
        });
    }
    output(
        "audit manifest",
        file,
        if report.result == "match" && !incomplete {
            OK
        } else {
            REFUSED
        },
        json,
        text,
    )
}
