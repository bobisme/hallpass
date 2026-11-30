//! Shared spend unit syntax, the spend reply and rendering for the
//! read-only capacity query.

use std::{fmt::Write as _, path::Path};

use crate::{
    Charge, ChargeOutcome, DebitReceipt, Digest, Error, NamedTarget, ReferenceEvidence, Refusal,
    SpendRequest, stamp,
    time::{Duration, OffsetDateTime},
};
use clap::Args;
use serde::Serialize;
use serde_json::{Value, json};

use super::{
    Clock, OK, Output, REFUSED, error_output_with, parse_targets, refusal_json, safe, targets_json,
};

/// The warning on an allowed or previewed debit that checked no destination.
/// A pass with `require_target_v1 = true` refuses such a debit, so a reply
/// with this warning always comes from a pass without that term.
pub const NO_TARGET_CHECKED: &str = "no destination was checked: this spend has no --to target, and the pass does not set require_target_v1. Supply --to for each debit. The owner can add require_target_v1 = true to the pass to refuse debits without a target";

/// One charge of a spend reply. Every key is always present.
#[derive(Serialize)]
pub struct ChargeReply<'a> {
    counter: &'a str,
    n: u64,
    total: Option<u64>,
    spent: u64,
    remaining: Option<u64>,
    projected_spent: Option<u64>,
}

impl<'a> From<&'a ChargeOutcome> for ChargeReply<'a> {
    fn from(charge: &'a ChargeOutcome) -> Self {
        Self {
            counter: &charge.counter,
            n: charge.amount,
            total: charge.total,
            spent: charge.spent,
            remaining: charge.remaining,
            projected_spent: charge.projected_spent,
        }
    }
}

/// A retained receipt in a spend reply. The ledger line omits an absent
/// reference, an empty target list and an absent name; this view keeps
/// every key, so the reply shape does not depend on the flags. It is
/// never written to the ledger.
#[derive(Serialize)]
pub struct ReceiptReply<'a> {
    caller_ref: Option<&'a str>,
    targets: Vec<RecordedTargetReply<'a>>,
}

#[derive(Serialize)]
struct RecordedTargetReply<'a> {
    target: &'a str,
    name: Option<&'a str>,
    label: &'a str,
}

impl<'a> From<&'a DebitReceipt> for ReceiptReply<'a> {
    fn from(receipt: &'a DebitReceipt) -> Self {
        Self {
            caller_ref: receipt.caller_ref.as_deref(),
            targets: receipt
                .targets
                .iter()
                .map(|t| RecordedTargetReply {
                    target: &t.target,
                    name: t.name.as_deref(),
                    label: &t.label,
                })
                .collect(),
        }
    }
}

/// The decision behind one spend reply: allowed, refused or previewed,
/// scalar or charged.
pub struct SpendReply<'a> {
    pub result: &'static str,
    pub file: &'a Path,
    pub digest: Digest,
    pub pass_id: &'a str,
    pub now: OffsetDateTime,
    pub test_clock: bool,
    pub charges: Vec<ChargeReply<'a>>,
    pub seq: Option<u64>,
    pub note: Option<&'a str>,
    pub targets: &'a [NamedTarget],
    pub labels: &'a [String],
    pub refused_target: Option<usize>,
    pub receipt: Option<&'a DebitReceipt>,
    pub refusal: Option<&'a Refusal>,
    pub reference_evidence: Option<&'a ReferenceEvidence>,
    pub warnings: &'a [String],
}

impl SpendReply<'_> {
    /// The JSON reply. Every spend reply has the same keys: each charge is
    /// in `charges` and each target in `targets`, even for one of each.
    pub fn json(&self) -> Value {
        let mut warnings = self.warnings.to_vec();
        if self.refusal.is_none() && self.targets.is_empty() {
            warnings.push(NO_TARGET_CHECKED.to_owned());
        }
        json!({
            "command": "spend",
            "result": self.result,
            "file": self.file.display().to_string(),
            "digest": self.digest.to_string(),
            "pass_id": self.pass_id,
            "now": stamp(self.now),
            "test_clock": self.test_clock,
            "charges": self.charges,
            "seq": self.seq,
            "note": self.note,
            "targets": targets_json(self.targets, self.labels),
            "refused_target": self.refused_target,
            "receipt": self.receipt.map(ReceiptReply::from),
            "refusal": self.refusal.map(refusal_json),
            "reference_evidence": self.reference_evidence,
            "warnings": warnings,
        })
    }
}

/// `--duration`: a whole number of seconds.
pub fn seconds(text: &str) -> Result<u32, String> {
    whole_in(text, "seconds", u64::from(u32::MAX))
}

/// A whole number of milliseconds, as `--lock-timeout-ms` takes.
pub fn milliseconds(text: &str) -> Result<u64, String> {
    whole_in(text, "milliseconds", u64::MAX)
}

/// `--tail`: a whole number of entries.
pub fn entries(text: &str) -> Result<usize, String> {
    whole_in(
        text,
        "entries",
        u64::try_from(usize::MAX).unwrap_or(u64::MAX),
    )
}

/// `--since` and `--adoption`: a sequence number.
pub fn sequence(text: &str) -> Result<u64, String> {
    whole_in(text, "sequence numbers", u64::MAX)
}

/// A whole-number flag value: digits only, without a leading zero (some
/// tools read that as octal), and at most `max`. Each message names the
/// unit and the range, and never shows the parser's own words.
fn whole_in<T>(text: &str, unit: &str, max: u64) -> Result<T, String>
where
    T: TryFrom<u64>,
{
    if has_leading_zero(text) {
        return Err(leading_zero(text));
    }
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "{} is not a whole number of {unit}: write digits only, with no unit letters, a number from 0 to {max}",
            crate::display_quoted(text)
        ));
    }
    let over = || {
        format!(
            "{} is over the limit: a whole number of {unit} from 0 to {max}; write a smaller number",
            crate::display_quoted(text)
        )
    };
    let value = text.parse::<u64>().map_err(|_| over())?;
    if value > max {
        return Err(over());
    }
    T::try_from(value).map_err(|_| over())
}

fn leading_zero(text: &str) -> String {
    format!(
        "`{text}` has a leading zero, which some tools read as octal; write the number without leading zeros (for example {})",
        if text.trim_start_matches('0').is_empty() {
            "0"
        } else {
            text.trim_start_matches('0')
        }
    )
}

fn has_leading_zero(text: &str) -> bool {
    text.len() > 1 && text.starts_with('0') && text.bytes().all(|b| b.is_ascii_digit())
}

/// Parse `--n`. Negative numbers reach this parser, so they get a clear error
/// instead of clap's advice to pass them after `--`, which does not work.
fn parse_amount(text: &str) -> Result<u64, String> {
    if has_leading_zero(text) {
        return Err(leading_zero(text));
    }
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        text.parse::<u64>().map_err(|_| {
            format!(
                "N must be a whole number from 1 to {}, not {}. Write an amount in that range",
                crate::MAX_CEILING,
                crate::display_quoted(text)
            )
        })
    } else {
        Err(format!("N must be a positive integer, not `{text}`"))
    }
}

#[derive(Args)]
pub struct DebitUnit {
    /// Validated TOML pass supplying the window, scope and ceilings. Omit it to use the one *.pass.toml in the current directory.
    #[arg(long = "pass", value_name = "PASS", value_parser = super::cli_discover::PassPath::parse, default_value = super::cli_discover::OMITTED, hide_default_value = true)]
    pub file: super::cli_discover::PassPath,
    /// The counter name, one of the pass's ceilings.
    #[arg(required_unless_present = "charges", conflicts_with = "charges")]
    pub counter: Option<String>,
    /// The amount to spend (default 1 with a positional counter).
    #[arg(
        long = "n",
        value_name = "N",
        requires = "counter",
        allow_negative_numbers = true,
        value_parser = parse_amount
    )]
    amount: Option<u64>,
    /// One named cost of this unit. Repeat for each counter.
    #[arg(long = "charge", value_name = "COUNTER=N", conflicts_with_all = ["counter", "amount"])]
    charges: Vec<String>,
    /// Literal endpoint to check with the debit. Supply at least one when the owner requires a target.
    #[arg(long, value_name = "ADDR:PORT/PROTO[@NAME]")]
    to: Vec<String>,
    /// The host name the request will carry, as for `permits --name`. Only with --to.
    #[arg(long, value_name = "HOSTNAME", requires = "to")]
    name: Option<String>,
    /// Refuse unless the pass still has this digest (from `hallpass pass digest`).
    #[arg(long, value_name = "DIGEST")]
    digest: Option<String>,
    /// Refuse unless the window stays open this many seconds more.
    #[arg(long, value_name = "SECONDS", default_value_t = 0, value_parser = seconds)]
    duration: u32,
}

impl DebitUnit {
    /// `--duration` as the library takes it.
    pub fn duration(&self) -> Duration {
        Duration::seconds(i64::from(self.duration))
    }

    pub fn policy_inputs(&self) -> Result<(Option<Digest>, Vec<NamedTarget>), Error> {
        let digest = self
            .digest
            .as_deref()
            .map(str::parse::<Digest>)
            .transpose()
            .map_err(|message| Error::Usage(format!("--digest: {message}")))?;
        let targets = parse_targets(&self.to, self.name.as_deref())?;
        Ok((digest, targets))
    }

    /// The unit as a library request: its charges, targets, digest and
    /// duration.
    pub fn request(&self) -> Result<SpendRequest, Error> {
        let (digest, targets) = self.policy_inputs()?;
        let mut charges = self.charges()?.into_iter();
        let Some(first) = charges.next() else {
            return Err(Error::Usage(
                "supply COUNTER or at least one --charge COUNTER=N".to_owned(),
            ));
        };
        let mut request = SpendRequest::new(first);
        request.charges.extend(charges);
        request.targets = targets;
        request.digest = digest;
        request.duration = Duration::seconds(i64::from(self.duration));
        Ok(request)
    }

    fn charges(&self) -> Result<Vec<Charge>, Error> {
        if let Some(counter) = &self.counter {
            return Ok(vec![Charge::new(counter, self.amount.unwrap_or(1))]);
        }
        self.charges
            .iter()
            .map(|charge| {
                let (counter, n) = charge.split_once('=').ok_or_else(|| {
                    Error::Usage(format!(
                        "--charge expects COUNTER=N (got {}). Write the counter, `=`, then a whole amount, for example --charge bytes=100",
                        safe(charge)
                    ))
                })?;
                if has_leading_zero(n) {
                    return Err(Error::Usage(format!(
                        "--charge {} has an amount with a leading zero, which some tools read as octal: write the amount without leading zeros, for example {}={}",
                        safe(charge),
                        safe(counter),
                        n.trim_start_matches('0')
                    )));
                }
                if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Error::Usage(format!(
                        "--charge {} has an amount that is not a whole number: an amount is digits only, from 1 to {}. Write for example {}=100",
                        safe(charge),
                        crate::MAX_CEILING,
                        safe(counter)
                    )));
                }
                let amount = n.parse::<u64>().map_err(|_| {
                    Error::Usage(format!(
                        "--charge {} has an amount over the limit: an amount is a whole number from 1 to {}. Charge an amount in that range",
                        safe(charge),
                        crate::MAX_CEILING
                    ))
                })?;
                Ok(Charge::new(counter, amount))
            })
            .collect()
    }
}

/// The shared decision code ends a refusal with "Nothing was recorded", which
/// is noise for `capacity`: it never records anything.
fn without_recording_note(mut refusal: Refusal) -> Refusal {
    if let Some(shorter) = refusal.message.strip_suffix(". Nothing was recorded") {
        refusal.message.truncate(shorter.len());
    }
    refusal
}

/// The next step for a `--pass PASS COUNTER` command whose PASS does not
/// exist while COUNTER names an existing file and PASS is a counter name: the
/// two values are swapped. `command` is the command's name. A
/// caller that has an error for the command says it with this step.
pub fn order_hint(command: &str, unit: &DebitUnit) -> Option<String> {
    let counter = unit.counter.as_deref()?;
    let file = unit.file.to_str()?;
    if unit.file.exists() || !Path::new(counter).is_file() || !crate::is_counter_name(file) {
        return None;
    }
    Some(format!(
        "--pass names the pass file and COUNTER the counter: try `hallpass {command} --pass {} {}`",
        super::cli_short::shell_word(counter),
        super::cli_short::shell_word(file)
    ))
}

pub fn run_capacity(unit: &DebitUnit, clock: &Clock) -> Output {
    let file = &unit.file;
    let evaluate = || {
        let request = unit.request()?;
        let decision = clock.hallpass(file).capacity(&request)?;
        Ok::<_, Error>((decision, request.targets))
    };
    let (outcome, targets) = match evaluate() {
        Ok(answer) => answer,
        Err(e) => {
            let hint = order_hint("pass capacity", unit);
            return error_output_with("pass capacity", Some(file), &e, hint);
        }
    };
    let mut json = json!({
        "command": "pass capacity",
        "file": file.display().to_string(),
        "pass_id": outcome.pass_id,
        "digest": outcome.digest.to_string(),
        "now": stamp(outcome.now),
        "test_clock": clock.test,
        "warnings": outcome.warnings,
    });
    if let Some(budget) = outcome.capacity {
        json["result"] = json!("capacity");
        json["units"] = json!(budget.units);
        json["limiting_counters"] = json!(budget.limiting_counters);
        json["counters"] = json!(budget.counters);
        json["targets"] = targets_json(&targets, &budget.labels);
        let unit_refusal = budget.unit_refusal.clone().map(without_recording_note);
        json["unit_refusal"] = json!(unit_refusal.as_ref().map(refusal_json));
        let mut text = format!(
            "{}  {} unit(s)  limited by {}\n",
            crate::error::short_id(&outcome.pass_id),
            budget.units,
            budget.limiting_counters.join(", ")
        );
        for c in &budget.counters {
            let _ = writeln!(
                text,
                "{}  {} per unit  {} left  {} left after {} unit(s)",
                c.counter, c.cost, c.remaining, c.remaining_after, budget.units
            );
        }
        Output {
            code: OK,
            text,
            json,
        }
    } else {
        let reason = without_recording_note(
            outcome
                .refusal
                .expect("a capacity outcome without a count has a refusal"),
        );
        json["result"] = json!("refused");
        json["refusal"] = refusal_json(&reason);
        json["refused_target"] = json!(outcome.refused_target);
        json["targets"] = targets_json(&targets, &[]);
        json["units"] = Value::Null;
        Output {
            code: REFUSED,
            text: super::readable::prose(
                &format!("REFUSED: {}", super::safe_message(&reason.message)),
                "",
                "  ",
            ) + &super::cli_topics::more(None, Some(reason.code.as_str())),
            json,
        }
    }
}
