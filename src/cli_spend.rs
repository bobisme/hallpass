use super::*;

pub(super) fn parse_targets(
    values: &[String],
    name: Option<&str>,
) -> Result<Vec<NamedTarget>, Error> {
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

pub(super) fn targets_json(targets: &[NamedTarget], labels: &[String]) -> Value {
    json!(targets.iter().enumerate().map(|(i,t)|json!({"target": t.target.to_string(),"name": t.name.as_ref().map(crate::HostName::as_str),"label":labels.get(i)})).collect::<Vec<_>>())
}

pub(super) fn permits(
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
                crate::error::short_id(&loaded.pass.id),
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

pub(super) struct SpendArgs<'a> {
    pub(super) batch: Option<&'a str>,
    pub(super) unit: &'a cli_debit::DebitUnit,
    pub(super) lock_timeout_ms: Option<u64>,
    pub(super) caller_ref: Option<&'a str>,
    pub(super) require_new_ref: bool,
    pub(super) dry_run: bool,
    pub(super) note: Option<&'a str>,
}

/// Tell the user, on stderr only (so JSON stdout stays one object), that the
/// command is still waiting for a lock: the writer lock of a spend, adoption
/// or reconciliation, or the ledger lock of a read.
pub(super) fn announce_lock_wait(wait: &crate::LockWait) {
    let path = crate::error::shell_path(&wait.path);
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

pub(super) fn spend(args: &SpendArgs<'_>, clock: &Clock) -> Output {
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
pub(super) fn recorded_text(
    outcome: &crate::SpendOutcome,
    targets: &[NamedTarget],
    seq: u64,
) -> String {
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
pub(super) fn debit_receipt_text(receipt: &crate::DebitReceipt) -> String {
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
pub(super) fn note_revision_of(file: &Path) {
    if let Ok(loaded) = crate::load(file) {
        StateDir::from_env().note_revision(&loaded);
    }
}

pub(super) fn digest(file: &Path) -> Output {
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
pub(super) fn short_digest(digest: &Digest) -> String {
    digest.to_string().chars().take(19).collect()
}
