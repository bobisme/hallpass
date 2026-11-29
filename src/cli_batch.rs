//! `hallpass spend --batch`: many units from JSON lines, all or none, through
//! [`crate::Hallpass::spend_batch`], with one reply.

use std::{fmt::Write as _, io::Read as _};

use serde_json::{Value, json};

use super::{
    Clock, OK, Output, REFUSED, announce_lock_wait, cli_debit, debit_receipt_text,
    error_output_with, quoted, refusal_json, refusal_text, targets_json,
};
use crate::{Charge, Error, SpendRequest, request::TargetList, stamp};

/// The most bytes read from the input; more is refused, not cut.
const MAX_INPUT_BYTES: u64 = 4 * 1024 * 1024;
/// The longest line, in bytes.
const MAX_LINE_BYTES: usize = 16 * 1024;
/// The keys of a unit line.
const UNIT_KEYS: &str = "charges, to, caller_ref, note";
/// The keys of a charge.
const CHARGE_KEYS: &str = "counter, n";

/// Read the input: the file, or standard input for `-`. At most
/// [`MAX_INPUT_BYTES`].
fn read_input(source: &str) -> Result<String, Error> {
    let limit = MAX_INPUT_BYTES + 1;
    let mut bytes = Vec::new();
    if source == "-" {
        std::io::stdin()
            .lock()
            .take(limit)
            .read_to_end(&mut bytes)
            .map_err(|e| Error::Usage(format!("--batch -: cannot read standard input: {e}")))?;
    } else {
        let path = std::path::Path::new(source);
        let file = crate::files::open_input(path)?;
        (&file)
            .take(limit)
            .read_to_end(&mut bytes)
            .map_err(|e| Error::io(path, &e))?;
    }
    if bytes.len() as u64 > MAX_INPUT_BYTES {
        return Err(Error::Usage(format!(
            "--batch input is over {MAX_INPUT_BYTES} bytes. Split it into several batches"
        )));
    }
    String::from_utf8(bytes).map_err(|_| {
        Error::Usage(
            "--batch input is not UTF-8. Write each unit as one JSON object per line".to_owned(),
        )
    })
}

/// A usage error that names the line.
fn line_error(number: usize, what: &str) -> Error {
    Error::Usage(format!("--batch line {number}: {what}"))
}

/// The units of `text`, one per nonblank line, each with a new reference.
fn parse_units(
    text: &str,
    unit: &cli_debit::DebitUnit,
) -> Result<(Vec<SpendRequest>, Vec<usize>), Error> {
    let (digest, _) = unit.policy_inputs()?;
    let mut units: Vec<SpendRequest> = Vec::new();
    let mut lines: Vec<usize> = Vec::new();
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        if line.trim().is_empty() {
            continue;
        }
        if line.len() > MAX_LINE_BYTES {
            return Err(line_error(
                number,
                &format!(
                    "is longer than {MAX_LINE_BYTES} bytes. Write each unit as a shorter object"
                ),
            ));
        }
        if units.len() == crate::MAX_DEBIT_BATCH_UNITS {
            return Err(line_error(
                number,
                &format!(
                    "is unit {}, over the limit of {} units in a batch. Split the input into several batches",
                    units.len() + 1,
                    crate::MAX_DEBIT_BATCH_UNITS
                ),
            ));
        }
        let mut request = parse_line(number, line)?;
        let reference = request.caller_ref.clone().unwrap_or_default();
        if let Some(earlier) = seen.insert(reference.clone(), number) {
            return Err(line_error(
                number,
                &format!(
                    "repeats the caller_ref {} of line {earlier}. Give every unit its own caller_ref",
                    quoted(&reference)
                ),
            ));
        }
        request.digest = digest;
        request.duration = unit.duration();
        units.push(request);
        lines.push(number);
    }
    if units.is_empty() {
        return Err(Error::Usage(
            "--batch input has no units. Write one JSON object per line, for example {\"charges\":[{\"counter\":\"calls\",\"n\":1}],\"caller_ref\":\"run-1/unit-1\"}".to_owned(),
        ));
    }
    Ok((units, lines))
}

/// A JSON value that refuses a repeated key in any object: a silently kept
/// last value is the wrong default here.
struct Strict(Value);

impl<'de> serde::Deserialize<'de> for Strict {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visit;
        impl<'de> serde::de::Visitor<'de> for Visit {
            type Value = Value;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
                Ok(Value::Bool(v))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
                Ok(Value::from(v))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
                Ok(Value::from(v))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
                serde_json::Number::from_f64(v)
                    .map(Value::Number)
                    .ok_or_else(|| E::custom("a number JSON cannot hold"))
            }
            fn visit_str<E>(self, v: &str) -> Result<Value, E> {
                Ok(Value::String(v.to_owned()))
            }
            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Value, A::Error> {
                let mut items = Vec::new();
                while let Some(Strict(item)) = seq.next_element()? {
                    items.push(item);
                }
                Ok(Value::Array(items))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Value, A::Error> {
                let mut object = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    let Strict(value) = map.next_value()?;
                    if object.insert(key.clone(), value).is_some() {
                        return Err(serde::de::Error::custom(format!(
                            "{DUPLICATE_KEY}{}",
                            quoted(&key)
                        )));
                    }
                }
                Ok(Value::Object(object))
            }
        }
        deserializer.deserialize_any(Visit).map(Self)
    }
}

/// How the repeated-key error starts.
const DUPLICATE_KEY: &str = "duplicate key ";

fn parse_line(number: usize, line: &str) -> Result<SpendRequest, Error> {
    let value: Value = serde_json::from_str::<Strict>(line)
        .map(|Strict(value)| value)
        .map_err(|e| {
            let text = e.to_string();
            if let Some(rest) = text.strip_prefix(DUPLICATE_KEY) {
                let key = rest.split(" at line ").next().unwrap_or(rest);
                return line_error(
                    number,
                    &format!("repeats the key {key}. Write each key once"),
                );
            }
            line_error(
                number,
                &format!(
                    "is not one JSON object ({e}). Write each unit as one JSON object on one line"
                ),
            )
        })?;
    let Value::Object(object) = value else {
        return Err(line_error(
            number,
            &format!(
                "is not a JSON object. Write each unit as an object with the keys {UNIT_KEYS}"
            ),
        ));
    };
    if let Some(key) = object
        .keys()
        .find(|key| !matches!(key.as_str(), "charges" | "to" | "caller_ref" | "note"))
    {
        return Err(line_error(
            number,
            &format!(
                "has the unknown key {}. The keys are {UNIT_KEYS}",
                quoted(key)
            ),
        ));
    }
    let charges = parse_charges(number, object.get("charges"))?;
    let mut charges = charges.into_iter();
    let first = charges.next().ok_or_else(|| {
        line_error(
            number,
            "has no charges. Give \"charges\" at least one {\"counter\":\"NAME\",\"n\":1}",
        )
    })?;
    let mut request = SpendRequest::new(first);
    request.charges.extend(charges);
    request.caller_ref = Some(string_key(number, &object, "caller_ref", true)?.unwrap_or_default());
    request.note = string_key(number, &object, "note", false)?;
    request.require_new_ref = true;
    if let Some(to) = object.get("to") {
        let list: TargetList = serde_json::from_value(to.clone()).map_err(|_| {
            line_error(
                number,
                "has a \"to\" that is not a string or a list of strings. Write \"ADDR:PORT/PROTO[@NAME]\" or a list of them",
            )
        })?;
        request.targets = list
            .named("\"to\"", None)
            .map_err(|e| line_error(number, &format!("has a bad target: {e}")))?;
    }
    Ok(request)
}

fn parse_charges(number: usize, value: Option<&Value>) -> Result<Vec<Charge>, Error> {
    let Some(Value::Array(rows)) = value else {
        return Err(line_error(
            number,
            "needs \"charges\", a list such as [{\"counter\":\"calls\",\"n\":1}]. Add it",
        ));
    };
    rows.iter()
        .map(|row| {
            let Value::Object(row) = row else {
                return Err(line_error(
                    number,
                    "has a charge that is not an object. Write {\"counter\":\"NAME\",\"n\":1}",
                ));
            };
            if let Some(key) = row.keys().find(|k| !matches!(k.as_str(), "counter" | "n")) {
                return Err(line_error(
                    number,
                    &format!(
                        "has a charge with the unknown key {}. The keys are {CHARGE_KEYS}",
                        quoted(key)
                    ),
                ));
            }
            let Some(Value::String(counter)) = row.get("counter") else {
                return Err(line_error(
                    number,
                    "has a charge without a \"counter\" string. Name one of the pass's ceilings",
                ));
            };
            let amount = row
                .get("n")
                .and_then(Value::as_u64)
                .filter(|n| (1..=crate::MAX_CEILING).contains(n));
            let Some(amount) = amount else {
                return Err(line_error(
                    number,
                    &format!(
                        "has a charge with no valid \"n\": a whole number from 1 to {}. Write one",
                        crate::MAX_CEILING
                    ),
                ));
            };
            Ok(Charge::new(counter, amount))
        })
        .collect()
}

/// The string at `key`; `required` names the key when it is missing.
fn string_key(
    number: usize,
    object: &serde_json::Map<String, Value>,
    key: &str,
    required: bool,
) -> Result<Option<String>, Error> {
    match object.get(key) {
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(line_error(
            number,
            &format!("has a \"{key}\" that is not a string. Write it as text"),
        )),
        None if required => Err(line_error(
            number,
            &format!(
                "has no \"{key}\". Every unit needs its own, such as \"run-1/unit-{number}\": it keeps a retry safe"
            ),
        )),
        None => Ok(None),
    }
}

/// After a usage error from the library, find the first unit it refuses on
/// its own (a dry run records nothing) and say which line that is.
fn name_the_line(pass: &crate::Hallpass, units: &[SpendRequest], lines: &[usize]) -> Option<Error> {
    for (unit, number) in units.iter().zip(lines) {
        let mut probe = unit.clone();
        probe.dry_run = true;
        probe.require_new_ref = false;
        if let Err(Error::Usage(message)) = pass.spend(&probe) {
            return Some(line_error(*number, &format!("is refused: {message}")));
        }
    }
    None
}

/// The number a person reads for unit index `i` of the reply.
const fn unit_number(i: usize) -> usize {
    i + 1
}

pub fn run(
    source: &str,
    unit: &cli_debit::DebitUnit,
    lock_timeout_ms: Option<u64>,
    clock: &Clock,
) -> Output {
    let file = &unit.file;
    let (units, lines) = match read_input(source).and_then(|text| parse_units(&text, unit)) {
        Ok(parsed) => parsed,
        Err(e) => return error_output_with("spend", Some(file), &e, None),
    };
    let mut pass = clock.hallpass(file).on_lock_wait(announce_lock_wait);
    if let Some(ms) = lock_timeout_ms {
        pass = pass.lock_timeout(std::time::Duration::from_millis(ms));
    }
    let outcome = match pass.spend_batch(&units) {
        Ok(o) => o,
        Err(e) => {
            let e = if matches!(e, Error::Usage(_)) {
                name_the_line(&pass, &units, &lines).unwrap_or(e)
            } else {
                e
            };
            return error_output_with("spend", Some(file), &e, None);
        }
    };
    let refused_ref = outcome
        .refused_unit
        .and_then(|n| units.get(n))
        .and_then(|u| u.caller_ref.as_deref());
    let (result, code, mut text) = match &outcome.refusal {
        Some(r) => {
            let (text, rest) = refusal_text(&r.message, r.code.as_str(), file);
            let mut shown = text;
            if let Some(n) = outcome.refused_unit {
                let at = format!(
                    "REFUSED: unit {} ({}): ",
                    unit_number(n),
                    refused_ref.map_or_else(String::new, quoted)
                );
                shown = shown.replacen("REFUSED: ", &at, 1);
            }
            let mut text = shown;
            rest.end(&mut text);
            ("refused", REFUSED, text)
        }
        None => ("allowed", OK, recorded_text(&outcome)),
    };
    if outcome.refusal.is_some() && !text.ends_with('\n') {
        text.push('\n');
    }
    let mut warnings = outcome.warnings.clone();
    if outcome.refusal.is_none() {
        let bare: Vec<String> = units
            .iter()
            .enumerate()
            .filter(|(_, u)| u.targets.is_empty())
            .map(|(i, _)| (i + 1).to_string())
            .collect();
        if !bare.is_empty() {
            let shown = bare.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
            warnings.push(format!(
                "no destination was checked for {} unit(s) (units {shown}{}): they have no \"to\", and the pass does not set require_target_v1. Give each unit a \"to\"",
                bare.len(),
                if bare.len() > 5 { ", ..." } else { "" }
            ));
        }
    }
    let rows: Vec<Value> = outcome
        .units
        .iter()
        .zip(&units)
        .map(|(done, asked)| {
            json!({
                "caller_ref": done.caller_ref,
                "seq": done.seq,
                "charges": done.charges.iter().map(|c| json!({"counter": c.counter, "n": c.amount})).collect::<Vec<_>>(),
                "note": asked.note,
                "targets": targets_json(&asked.targets, &done.labels),
                "receipt": cli_debit::ReceiptReply::from(&done.receipt),
            })
        })
        .collect();
    let totals: Vec<cli_debit::ChargeReply<'_>> = outcome.charges.iter().map(Into::into).collect();
    let json = json!({
        "command": "spend",
        "result": result,
        "file": file.display().to_string(),
        "digest": outcome.digest.to_string(),
        "pass_id": outcome.pass_id,
        "now": stamp(outcome.now),
        "test_clock": clock.test,
        "units": rows,
        "charges": totals,
        "refused_unit": outcome.refused_unit,
        "refused_target": outcome.refused_target,
        "refusal": outcome.refusal.as_ref().map(refusal_json),
        "reference_evidence": outcome.reference_evidence,
        "warnings": warnings,
    });
    Output { code, json, text }
}

/// `RECORDED: N units (ledger entries a to b)`, the totals, then one line a
/// unit.
fn recorded_text(outcome: &crate::SpendBatchOutcome) -> String {
    let first = outcome.units.first().map_or(0, |u| u.seq);
    let last = outcome.units.last().map_or(0, |u| u.seq);
    let mut text = format!(
        "RECORDED: {} units (ledger entries {first} to {last})\n",
        outcome.units.len()
    );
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
    for done in &outcome.units {
        let _ = writeln!(
            text,
            "  entry {}: {}",
            done.seq,
            debit_receipt_text(&done.receipt)
        );
    }
    text
}
