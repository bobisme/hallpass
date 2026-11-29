//! Read-only budget capacity for identical debits at one decision instant.

use std::path::Path;

use serde::Serialize;
use time::OffsetDateTime;

use super::{
    check_clock,
    debit::{decide_debit_policy, validate_unit},
    decide_ceiling, declared_ceiling, read_preflight_snapshot, warn_clock_rollback,
    warn_left_counters,
};
use crate::{Digest, Error, Refusal, SpendPolicy, StateDir, TargetRefusal, UnitCharge};

/// One budget's capacity at the snapshot, in request order.
#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct CounterCapacity {
    /// The counter.
    pub counter: String,
    /// What one unit charges it.
    #[serde(rename = "n")]
    pub cost: u64,
    /// Its ceiling in the pass.
    pub total: u64,
    /// What the ledger has recorded on it.
    pub spent: u64,
    /// What is left of the ceiling.
    pub remaining: u64,
    /// Units this counter can pay for on its own.
    pub units: u64,
    /// Budget left here after charging the overall number of units.
    pub remaining_after: u64,
}

/// Capacity of a valid unit across every one of its counters.
#[derive(Debug)]
#[non_exhaustive]
pub struct BudgetCapacity {
    /// How many whole units fit every counter.
    pub units: u64,
    /// The counters that allow no more than `units`.
    pub limiting_counters: Vec<String>,
    /// Each counter of the unit, in request order.
    pub counters: Vec<CounterCapacity>,
    /// Matched destinations in request order.
    pub labels: Vec<String>,
    /// The first budget refusal a single debit would encounter, present at zero capacity.
    pub unit_refusal: Option<Refusal>,
}

/// Read-only decision from one verified snapshot.
#[derive(Debug)]
#[non_exhaustive]
pub struct CapacityOutcome {
    /// The pass id.
    pub pass_id: String,
    /// The digest of the pass the count was made against.
    pub digest: Digest,
    /// The instant of the count.
    pub now: OffsetDateTime,
    /// An invalid unit yields a policy refusal instead of a budget count.
    pub decision: Result<BudgetCapacity, TargetRefusal>,
    /// Things the operator should know about the ledger and its witness.
    pub warnings: Vec<String>,
}

/// Count identical units that fit the budgets, sampling the clock after verifying the snapshot.
///
/// # Errors
///
/// Invalid input or an unavailable or inconsistent snapshot.
pub fn capacity_with_clock_in(
    path: &Path,
    charges: &[UnitCharge<'_>],
    policy: &SpendPolicy<'_>,
    state: &StateDir,
    clock: impl FnOnce() -> OffsetDateTime,
) -> Result<CapacityOutcome, Error> {
    validate_unit(charges, policy)?;
    let (loaded, mut view) =
        crate::files::with_requested_wait(policy.lock_timeout, policy.on_lock_wait, || {
            read_preflight_snapshot(path, state)
        })?;
    view.check_clock_kind()?;
    let now = clock();
    check_clock(now)?;
    warn_clock_rollback(now, view.rollback_latest(), &mut view.warnings);
    warn_left_counters(&loaded.pass, &view.tally, &mut view.warnings);
    let decision = decide_debit_policy(&loaded, policy, charges, now).and_then(|labels| {
        let mut counters = Vec::with_capacity(charges.len());
        for charge in charges {
            let total =
                declared_ceiling(&loaded.pass, charge.counter).map_err(|reason| TargetRefusal {
                    reason,
                    index: None,
                })?;
            let spent = view.tally.spent(charge.counter);
            let remaining = total.saturating_sub(spent);
            counters.push(CounterCapacity {
                counter: charge.counter.to_owned(),
                cost: charge.amount,
                total,
                spent,
                remaining,
                units: remaining / charge.amount,
                remaining_after: remaining,
            });
        }

        let units = counters.iter().map(|c| c.units).min().unwrap_or_default();
        let unit_refusal = counters
            .iter()
            .find(|c| c.units == 0)
            .and_then(|c| decide_ceiling(&loaded.pass, &c.counter, c.cost, c.spent).err());
        let mut limiting_counters = Vec::new();
        for counter in &mut counters {
            if counter.units == units {
                limiting_counters.push(counter.counter.clone());
            }
            // The minimum ensures the product fits each remaining budget.
            counter.remaining_after -= units * counter.cost;
        }
        Ok(BudgetCapacity {
            units,
            limiting_counters,
            counters,
            labels,
            unit_refusal,
        })
    });
    Ok(CapacityOutcome {
        pass_id: loaded.pass.id,
        digest: loaded.digest,
        now,
        decision,
        warnings: view.warnings,
    })
}
