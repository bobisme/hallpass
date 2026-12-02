use super::*;
use crate::error::shell_path;

pub(super) fn window_json(pass: &Pass, state: &WindowState) -> Value {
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

pub(super) fn window_text(pass: &Pass, state: &WindowState) -> String {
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

pub(super) fn init(file: &Path) -> Output {
    match crate::write_template(file) {
        Ok(()) => Output {
            code: OK,
            json: json!({ "command": "init", "result": "ok", "file": file.display().to_string() }),
            text: format!(
                "Wrote {} (mode 0600). It approves nothing: fill it in from the owner's written approval, then run `hallpass check --pass {}`.\n",
                shell_path(file),
                shell_path(file)
            ),
        },
        Err(e) => error_output("init", Some(file), &e),
    }
}

pub(super) fn check(file: &Path, clock: &Clock) -> Output {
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
                    shell_path(file),
                    crate::error::short_id(&loaded.pass.id),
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

pub(super) fn consumer_coverage(file: &Path, tokens: &[String]) -> Output {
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
        crate::error::short_id(&report.pass_id),
        report.digest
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
pub(super) fn approval_text_warnings(pass: &crate::Pass) -> Vec<String> {
    crate::review::approval_identity_warnings(&pass.approval.owner, &pass.approval.reference)
        .into_iter()
        .map(|p| format!("{} {}", p.field, p.message))
        .collect()
}

/// The lint report. Its first line counts every finding it lists and every
/// warning `emit` prints for it, so a report with only a warning does not
/// read as clean.
pub(super) fn review_lint(file: &Path, clock: &Clock, strict: bool) -> Output {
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
        crate::error::short_id(&loaded.pass.id)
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
        json: json!({"command":"pass lint","test_clock":clock.test,"result":if failed {"findings"} else {"ok"},"strict":strict,"failing_findings":failing,"file":file.display().to_string(),"digest":loaded.digest.to_string(),"findings":listed,"truncated":truncated,"warnings":warnings,"window_warnings":window}),
        text,
    }
}

/// One summary line, then one line per mutation.
pub(super) fn strength_text(report: &Value, out: &mut String) {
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

pub(super) fn review_cases(file: &Path, cases_file: &Path, strength: bool) -> Output {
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
pub(super) fn approval_id(owner: &str, reference: &str) -> Output {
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
pub(super) fn window_line(pass: &Pass, state: &WindowState, refusal: Option<&Refusal>) -> String {
    match refusal {
        Some(r) if r.code == crate::RefusalCode::RevokedEarlier => format!(
            "REFUSED: {} (by its dates alone: {})",
            r.code.as_str(),
            window_text(pass, state)
        ),
        _ => window_text(pass, state),
    }
}

pub(super) fn status_text(
    file: &Path,
    loaded: &LoadedPass,
    tally: &crate::Tally,
    state: &WindowState,
    refusal: Option<&Refusal>,
) -> String {
    let pass = &loaded.pass;
    let mut text = format!(
        "Pass {} {} ({})\nApproved by: {} (reference: {})\nOperator: {}\nWindow: {}\n",
        crate::error::short_id(&pass.id),
        quoted(&pass.name),
        shell_path(file),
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

pub(super) fn rehearse(file: &Path, scenario: &Path) -> Output {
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
        crate::error::short_id(&report.pass_id),
        report.digest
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

pub(super) fn status(file: &Path, clock: &Clock) -> Output {
    status_with_clock(file, clock, &StateDir::from_env(), || clock.sample())
}

/// An overlap the owner acknowledged is one line of text, not a warning on
/// every call; `check` and `lint` still show it in full.
pub(super) fn status_overlaps(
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
pub(super) fn clock_warnings(
    view: &crate::LedgerView,
    file: &Path,
    now: OffsetDateTime,
) -> Vec<String> {
    let mut warnings: Vec<String> = view.clock_warning(now).into_iter().collect();
    warnings.extend(view.clock_mix_warning(file));
    warnings
}

#[allow(clippy::too_many_lines)]
pub(super) fn status_with_clock(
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
