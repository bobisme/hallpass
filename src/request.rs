//! File-backed decisions for an ordered group of literal targets.
use std::path::Path;
use time::{Duration, OffsetDateTime};

use crate::{
    Decision, Digest, Error, HostName, LoadedPass, Refusal, RefusalCode, StateDir, Target, load,
    read_summary,
};

/// Maximum number of destinations in one question.
pub const MAX_TARGETS: usize = 64;

/// A literal endpoint and the host name the request to it will carry, if
/// any. A destination that lists `names` permits only those names.
///
/// It parses from `ADDRESS:PORT/PROTO` or `ADDRESS:PORT/PROTO@NAME`, as the
/// command line's `--to` does, and a [`Target`] converts into one without a
/// name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedTarget {
    /// The literal address, port and protocol.
    pub target: Target,
    /// The host name the request will carry.
    pub name: Option<HostName>,
}

impl NamedTarget {
    /// `target`, with no host name.
    #[must_use]
    pub const fn new(target: Target) -> Self {
        Self { target, name: None }
    }

    /// The same target, with the request carrying `name`.
    #[must_use]
    pub fn named(mut self, name: HostName) -> Self {
        self.name = Some(name);
        self
    }
}

impl From<Target> for NamedTarget {
    fn from(target: Target) -> Self {
        Self::new(target)
    }
}

impl std::str::FromStr for NamedTarget {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        let (literal, name) = text
            .split_once('@')
            .map_or((text, None), |(addr, name)| (addr, Some(name)));
        let target = literal.parse()?;
        if name == Some("") {
            return Err(format!(
                "the name after `@` is empty; drop the `@`, or write the name after it, for example `{literal}@app.example.com`"
            ));
        }
        Ok(Self {
            target,
            name: name.map(str::parse).transpose()?,
        })
    }
}

/// The `to` key of a suite case or a scenario step: one target string, or an
/// array of them checked in order. Shared by `pass test` and `pass rehearse`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(untagged)]
pub enum TargetList {
    One(String),
    Many(Vec<String>),
}

impl TargetList {
    /// The targets as written, in order.
    #[must_use]
    pub fn texts(&self) -> Vec<&str> {
        match self {
            Self::One(text) => vec![text.as_str()],
            Self::Many(texts) => texts.iter().map(String::as_str).collect(),
        }
    }

    /// The parsed targets. `name` is the case's or step's `name` key: it
    /// applies only to a single target, and only when no target names a host
    /// with `@`. `owner` (`case` or `step`) names the key in each message.
    ///
    /// # Errors
    ///
    /// Returns the message for an empty list, too many targets, a bad target,
    /// or a name that conflicts with the target.
    pub fn named(&self, owner: &str, name: Option<&str>) -> Result<Vec<NamedTarget>, String> {
        let texts = self.texts();
        if texts.is_empty() {
            return Err(format!("{owner}.to must name one target or more"));
        }
        if texts.len() > MAX_TARGETS {
            return Err(format!(
                "{owner}.to takes at most {MAX_TARGETS} targets; split the {owner}"
            ));
        }
        let mut out = texts
            .iter()
            .map(|text| text.parse::<NamedTarget>())
            .collect::<Result<Vec<_>, _>>()?;
        match (name, out.as_mut_slice()) {
            (None, _) => {}
            (Some(_), [only]) if only.name.is_some() => {
                return Err(format!(
                    "{owner}.to already names a host with `@`, and {owner}.name is also set; keep one of them"
                ));
            }
            (Some(text), [only]) => only.name = Some(text.parse()?),
            (Some(_), _) => {
                return Err(format!(
                    "{owner}.name applies to one target; with several targets, put @NAME after each address in {owner}.to"
                ));
            }
        }
        Ok(out)
    }
}

/// A policy refusal and, for a target-specific decision, its zero-based position.
#[derive(Clone, Debug)]
pub struct TargetRefusal {
    /// Why.
    pub reason: Refusal,
    /// The zero-based position of the refused target (so `targets[i]` is the refused one), when one target was
    /// refused; `None` when the refusal is about the whole request (the
    /// window, the digest, a revocation, a ceiling).
    pub index: Option<usize>,
}

/// The answer to [`crate::Hallpass::permits`]: the pass read, and either
/// the matching destination label of each target, in order, or the first
/// refusal.
#[derive(Clone, Debug)]
pub struct PermitOutcome {
    /// Time at which the policy decision was made.
    pub now: OffsetDateTime,
    /// The pass the decision was made against.
    pub loaded: LoadedPass,
    /// `None` when every target may be touched now; otherwise the first
    /// refusal.
    pub refusal: Option<Refusal>,
    /// The zero-based position of the refused target (so `targets[i]` is the refused one), when one target was
    /// refused; `None` when allowed or when the refusal is about the whole
    /// request (the window, the digest, a revocation).
    pub refused_target: Option<usize>,
    /// The matching destination label of each target, in target order,
    /// when every target is allowed; empty on a refusal.
    pub labels: Vec<String>,
    /// Things the operator should know about the ledger and its witness.
    pub warnings: Vec<String>,
}

impl PermitOutcome {
    /// True when there is no refusal: every target may be touched now, under
    /// this reading of the pass. Nothing was counted, so this allows the
    /// work only for this moment and only if the pass has not changed since.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        self.refusal.is_none()
    }
}

pub fn decide_targets<'a>(
    loaded: &LoadedPass,
    targets: impl Iterator<Item = (Target, Option<&'a HostName>)>,
    expected: Option<Digest>,
    now: OffsetDateTime,
    needed: Duration,
) -> Result<Vec<String>, TargetRefusal> {
    check_revision_window(loaded, expected, now, needed)?;
    targets
        .enumerate()
        .map(
            |(i, (target, name))| match loaded.pass.permits_named(&target, name, now, needed) {
                Decision::Allowed { label } => Ok(label),
                Decision::Refused(reason) => Err(TargetRefusal {
                    reason,
                    index: Some(i),
                }),
            },
        )
        .collect()
}

pub fn check_revision_window(
    loaded: &LoadedPass,
    expected: Option<Digest>,
    now: OffsetDateTime,
    needed: Duration,
) -> Result<(), TargetRefusal> {
    if let Some(expected) = expected
        && expected != loaded.digest
    {
        return Err(TargetRefusal {
            reason: Refusal {
                code: RefusalCode::PassChanged,
                message: format!(
                    "the pass has changed since this run started (expected {}, now {}); stop, review the pass, and start again under the new one",
                    expected, loaded.digest
                ),
            },
            index: None,
        });
    }
    if let Some(earlier) = &loaded.earlier_revocation {
        return Err(TargetRefusal {
            reason: earlier.refusal(),
            index: None,
        });
    }
    loaded
        .pass
        .check_window(now, needed)
        .map_err(|reason| TargetRefusal {
            reason,
            index: None,
        })
}

/// Check targets with a clock sampled after verifying the ledger.
///
/// # Errors
/// An invalid request, unreadable pass, or inconsistent ledger.
pub fn permits_with_clock_in(
    path: &Path,
    targets: &[NamedTarget],
    expected: Option<Digest>,
    needed: Duration,
    state: &StateDir,
    clock: impl FnOnce() -> OffsetDateTime,
) -> Result<PermitOutcome, Error> {
    if targets.is_empty() || targets.len() > MAX_TARGETS || needed.is_negative() {
        return Err(Error::Usage(format!(
            "provide 1 to {MAX_TARGETS} targets and a nonnegative duration"
        )));
    }
    let mut loaded = load(path)?;
    let mut view = read_summary(&loaded, state)?;
    view.check_clock_kind()?;
    state.observe_revision(&mut loaded);
    view.warnings.extend(state.observe_pass_file(&loaded));
    view.check_witnessed(path, &loaded.pass.id)?;
    view.warnings
        .extend(crate::files::future_mtime_warning(path));
    let now = clock();
    view.warnings.extend(view.clock_warning(now));
    let decision = decide_targets(
        &loaded,
        targets.iter().map(|t| (t.target, t.name.as_ref())),
        expected,
        now,
        needed,
    );
    let (labels, refusal, refused_target) = match decision {
        Ok(labels) => (labels, None, None),
        Err(refused) => (Vec::new(), Some(refused.reason), refused.index),
    };
    Ok(PermitOutcome {
        now,
        loaded,
        refusal,
        refused_target,
        labels,
        warnings: view.warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, fs, os::unix::fs::PermissionsExt};
    use time::macros::datetime;

    #[test]
    fn clock_is_sampled_only_after_evidence_is_verified() {
        let dir = tempfile::tempdir().expect("directory");
        let path = dir.path().join("pass");
        fs::write(&path, crate::pass::tests::GOOD).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("mode");
        let ledger = crate::ledger_path(&path);
        fs::write(&ledger, b"broken\n").expect("ledger");
        fs::set_permissions(&ledger, fs::Permissions::from_mode(0o600)).expect("mode");
        let state = StateDir::new(dir.path().join("state"));
        let targets = ["192.0.2.10:5060/udp".parse().expect("target")];
        let called = Cell::new(false);
        let clock = || {
            called.set(true);
            datetime!(2026-11-20 17:00 UTC)
        };
        assert!(
            permits_with_clock_in(&path, &targets, None, Duration::ZERO, &state, clock).is_err()
        );
        assert!(!called.get());
        fs::remove_file(ledger).expect("remove");
        let outcome = permits_with_clock_in(&path, &targets, None, Duration::ZERO, &state, clock)
            .expect("decision");
        assert!(called.get());
        assert_eq!(outcome.now, datetime!(2026-11-20 17:00 UTC));
        assert_eq!(outcome.refusal.expect("expired").code, RefusalCode::Expired);
    }
}
