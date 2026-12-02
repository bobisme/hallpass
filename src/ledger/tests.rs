use super::*;
use crate::pass::tests::GOOD;
use std::os::unix::fs::PermissionsExt;
use time::macros::datetime;

const NOW: OffsetDateTime = datetime!(2026-11-20 09:00 UTC);

#[test]
fn a_sub_second_clock_skew_shows_both_times_and_the_better_advice() {
    let latest = NOW + time::Duration::milliseconds(7);
    let warning = clock_rollback_warning(NOW, Some((latest, 4))).expect("warning");
    assert_eq!(
        warning,
        "the decision clock (2026-11-20T09:00:00.000Z) precedes 2026-11-20T09:00:00.007Z, the latest time recorded in the ledger (sequence 4), by 7 ms; if the caller took `now` before taking the ledger lock (for example several batch writers at once), sample the clock after the lock instead: give `Hallpass::clock` a clock function, not `Hallpass::at` with an instant taken earlier; otherwise check the system clock before continuing"
    );
    let finer = NOW + time::Duration::microseconds(250);
    let warning = clock_rollback_warning(NOW, Some((finer, 4))).expect("warning");
    assert!(
        warning.contains("(2026-11-20T09:00:00.000000Z) precedes 2026-11-20T09:00:00.000250Z")
            && warning.contains("by 250 us"),
        "{warning}"
    );
    // A gap of a second or more keeps the plain advice.
    let hour = NOW + time::Duration::HOUR;
    let warning = clock_rollback_warning(NOW, Some((hour, 4))).expect("warning");
    assert!(warning.ends_with("(sequence 4); check the system clock before continuing"));
    assert!(clock_rollback_warning(NOW, Some((NOW, 4))).is_none());
}

/// A pass in a fresh directory, and a state directory of its own (never
/// the real one).
fn setup() -> (tempfile::TempDir, PathBuf, StateDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("test.pass.toml");
    fs::write(&path, GOOD).expect("write");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    let state = StateDir::new(dir.path().join("state").join("hallpass"));
    (dir, path, state)
}

#[test]
fn live_clock_is_sampled_with_writer_locks_held() {
    let (_dir, path, state) = setup();
    let req = request("calls", 1);
    // With no ledger the first sample is the pre-lock check of a
    // refusal; the one under the locks is the second.
    let mut samples = 0;
    let out = spend_with_clock_in(&path, &req, &state, || {
        samples += 1;
        if samples == 1 {
            return NOW;
        }
        assert!(
            state.state_path("acme-2026-11").expect("path").exists() || ledger_path(&path).exists()
        );
        let held = fs::File::open(ledger_path(&path)).expect("created");
        assert!(matches!(
            held.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        datetime!(2026-11-20 17:00 UTC)
    })
    .expect("decision");
    assert_eq!(samples, 2);
    assert_eq!(out.refusal.expect("expired").code, RefusalCode::Expired);
    let mut boundary = req.clone();
    boundary.needed = Duration::hours(8);
    assert_eq!(
        spend_with_clock_in(&path, &boundary, &state, || NOW)
            .expect("decision")
            .refusal
            .expect("duration")
            .code,
        RefusalCode::WindowTooShort
    );
    let first = spend_with_clock_in(&path, &req, &state, || NOW).expect("spend");
    assert_eq!((first.seq, first.now), (Some(1), NOW));
    assert_eq!(
        read_ledger(&load(&path).expect("pass"), &state)
            .expect("ledger")
            .entries[0]
            .time,
        NOW
    );
}

#[test]
fn preview_clock_is_sampled_after_verified_snapshot() {
    let (_dir, path, state) = setup();
    let req = request("calls", 1);
    let result = preview_spend_with_clock_in(&path, &req, &state, || {
        assert!(!ledger_path(&path).exists());
        datetime!(2026-11-20 17:00 UTC)
    })
    .expect("preview");
    assert_eq!(result.refusal.expect("expired").code, RefusalCode::Expired);
    assert!(!ledger_path(&path).exists());
}

#[test]
fn rollback_warns_only_before_the_latest_entry() {
    let (_dir, path, state) = setup();
    let req = request("calls", 1);
    for (time, warn) in [
        (NOW, false),
        (NOW, false),
        (NOW - Duration::nanoseconds(1), true),
        (NOW, false),
    ] {
        let out = spend_in(&path, &req, time, &state).expect("record");
        assert!(out.seq.is_some());
        assert_eq!(
            out.warnings
                .iter()
                .any(|s| s.contains("the latest time recorded in the ledger")),
            warn
        );
    }
}

#[test]
fn debit_survives_failure_between_append_and_witness_update() {
    let (_dir, path, state) = setup();
    let req = request("calls", 1);
    spend_in(&path, &req, NOW, &state).expect("baseline");
    let witness = state.state_path("acme-2026-11").expect("witness");
    let saved = witness.with_extension("saved");
    let result = spend_with_clock_in(&path, &req, &state, || {
        fs::rename(&witness, &saved).expect("save witness");
        fs::create_dir(&witness).expect("make rename fail");
        NOW
    });
    assert!(matches!(
        result,
        Err(Error::WitnessNotUpdated { seq: 2, .. })
    ));
    fs::remove_dir(&witness).expect("remove fixture");
    fs::rename(&saved, &witness).expect("restore prior evidence");
    let loaded = load(&path).expect("pass");
    let view = read_ledger(&loaded, &state).expect("extended");
    assert_eq!(view.witness, WitnessStatus::Extended { added: 1 });
    assert_eq!(view.tally.spent("calls"), 2);
    assert_eq!(
        spend_in(&path, &req, NOW, &state)
            .expect("next independent spend")
            .seq,
        Some(3)
    );
    assert_eq!(
        read_ledger(&loaded, &state).expect("read").witness,
        WitnessStatus::Matches
    );
}

#[test]
fn historical_counter_witness_round_trips_past_legacy_limit_and_adopts() {
    let (_dir, path, state) = setup();
    let approval = GOOD.split_once("[ceilings]").expect("ceilings").0;
    let id = load(&path).expect("pass").pass.id;
    let ledger = ledger_path(&path);
    let witness_path = state.state_path(&id).expect("witness");
    let mut older_ledger = Vec::new();
    for revision in 0..22 {
        let mut pass = format!("{approval}[ceilings]\n");
        let names: Vec<_> = (0..crate::MAX_COUNTERS)
            .map(|counter| format!("c{:031}", revision * crate::MAX_COUNTERS + counter))
            .collect();
        for name in &names {
            writeln!(pass, "{name} = {MAX_CEILING}").expect("ceiling");
        }
        fs::write(&path, pass).expect("edited pass");
        let charges: Vec<_> = names
            .iter()
            .map(|counter| UnitCharge {
                counter,
                amount: MAX_CEILING,
            })
            .collect();
        let spent = spend_charges_in(&path, &DebitRequest::new(&charges), NOW, &state)
            .expect("spend across revisions");
        assert_eq!(spent.seq, Some(revision as u64 + 1));
        if revision == 0 {
            older_ledger = fs::read(&ledger).expect("initial ledger");
        }
    }
    // The version 1 state file holds a witness above the old 64 KiB
    // read limit, with a terminal newline.
    let version_one = fs::read(&witness_path).expect("old encoding");
    assert!(version_one.len() > 64 * 1024);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&version_one).expect("JSON")["hallpass_state"],
        1
    );
    assert_eq!(
        state
            .read(&id)
            .expect("above old cap")
            .expect("witness")
            .totals
            .len(),
        22 * crate::MAX_COUNTERS
    );
    assert_eq!(
        read_summary(&load(&path).expect("pass"), &state)
            .expect("summary")
            .witness,
        WitnessStatus::Matches
    );
    fs::write(&ledger, older_ledger).expect("restore");
    let preview = preview_adopt(&path, &state).expect("preview");
    let adopted = adopt_guarded(
        &path,
        "restored first revision",
        NOW,
        &state,
        Some(&preview.token),
    )
    .expect("adopt");
    assert_eq!(adopted.adoption.carried.len(), 21 * crate::MAX_COUNTERS);
    assert_eq!(adopted.totals, preview.totals);
    assert_eq!(
        state.read(&id).expect("read back").expect("witness").totals,
        adopted.totals
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn witness_size_refusal_leaves_accounting_records_untouched() {
    const CAP: usize = 1024 * 1024;
    const NEXT_COUNTER: &str = "abcdefghijklmnopqrstuvwxyzabcdef";
    let (_dir, path, state) = setup();
    let pass = format!("{GOOD}\n{NEXT_COUNTER} = {MAX_CEILING}\n");
    fs::write(&path, pass).expect("pass");
    let loaded = load(&path).expect("pass");
    let id = &loaded.pass.id;
    let ledger = ledger_path(&path);
    let witness_path = state.state_path(id).expect("witness");
    let fixture_lock = state.lock(id, LockBudget::default()).expect("lock");
    let mut witness = Witnessed {
        ledger: ledger_identity(&ledger),
        seq: 1,
        tail: Digest::of(b"placeholder"),
        totals: BTreeMap::new(),
        updated: stamp(NOW),
        test_clock: false,
    };
    state.write(id, &witness).expect("empty test witness");
    let overhead = fs::read(&witness_path).expect("sample").len();
    let entry_size = format!(r#""{NEXT_COUNTER}":{MAX_CEILING},"#).len();
    for i in 0..((CAP - overhead + 1) / entry_size) {
        witness.totals.insert(format!("c{i:031}"), MAX_CEILING);
    }
    create_ledger(&ledger, id).expect("header");
    let header = fs::read_to_string(&ledger).expect("header");
    let mut record = AdoptLine {
        seq: 1,
        time: rfc3339(NOW),
        event: "adopt".to_owned(),
        reason: "simulated historical carry-forward".to_owned(),
        digest: loaded.digest.to_string(),
        carried: witness.totals.clone(),
        witness: None,
        checkpoint: None,
        test_clock: None,
        prev: Digest::of(header.trim_end().as_bytes()).to_string(),
    };
    let baseline = serde_json::to_string(&record).expect("ledger line");
    witness.tail = Digest::of(baseline.as_bytes());
    state
        .write(id, &witness)
        .expect("witness just below the limit");
    let witness_before = state.read(id).expect("witness");
    drop(fixture_lock);

    let bytes = format!("{header}{baseline}\n");
    fs::write(&ledger, &bytes).expect("ledger");
    let charges = [UnitCharge {
        counter: NEXT_COUNTER,
        amount: MAX_CEILING,
    }];
    let mut preview = DebitRequest::new(&charges);
    preview.dry_run = true;
    for result in [
        preview_spend_in(
            &path,
            &SpendPolicy::new(NEXT_COUNTER, MAX_CEILING),
            NOW,
            &state,
        )
        .map(|_| ()),
        spend_charges_in(&path, &preview, NOW, &state).map(|_| ()),
        spend_in(
            &path,
            &SpendPolicy::new(NEXT_COUNTER, MAX_CEILING),
            NOW,
            &state,
        )
        .map(|_| ()),
        spend_charges_in(&path, &DebitRequest::new(&charges), NOW, &state).map(|_| ()),
    ] {
        let error = result.expect_err("witness size refusal");
        assert!(error.to_string().contains("size limit"), "{error}");
        assert_eq!(
            fs::read(&ledger).expect("unchanged ledger"),
            bytes.as_bytes()
        );
        assert_eq!(state.read(id).expect("unchanged witness"), witness_before);
    }

    record.carried.clear();
    record.carried.insert(NEXT_COUNTER.to_owned(), MAX_CEILING);
    let divergent = format!(
        "{header}{}\n",
        serde_json::to_string(&record).expect("line")
    );
    fs::write(&ledger, &divergent).expect("divergent ledger");
    let error = preview_adopt(&path, &state).expect_err("oversized adoption preview");
    assert!(error.to_string().contains("size limit"), "{error}");
    let error =
        adopt(&path, "reconcile divergent totals", NOW, &state).expect_err("oversized adoption");
    assert!(error.to_string().contains("size limit"), "{error}");
    assert_eq!(
        fs::read(&ledger).expect("unchanged ledger"),
        divergent.as_bytes()
    );
    assert_eq!(state.read(id).expect("unchanged witness"), witness_before);
}

fn request(counter: &str, amount: u64) -> SpendPolicy<'_> {
    SpendPolicy::new(counter, amount)
}

fn synthetic_history(count: u64) -> Vec<u8> {
    let header = r#"{"hallpass_ledger":1,"pass_id":"test"}"#;
    let mut bytes = format!("{header}\n").into_bytes();
    let mut tail = Digest::of(header.as_bytes());
    for seq in 1..=count {
        let line = serde_json::json!({"seq":seq,"time":"2026-11-20T09:00:00Z","counter":"calls","n":1,"digest":Digest::of(b"pass").to_string(),"note":null,"prev":tail.to_string()}).to_string();
        tail = Digest::of(line.as_bytes());
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\n');
    }
    bytes
}

proptest::proptest! {
    #[test]
    fn streaming_summary_matches_collected_history(count in 0u64..50) {
        let bytes = synthetic_history(count);
        let path = Path::new("synthetic");
        let full = parse_ledger(path, bytes.as_slice(), "test", true, Some(count / 2)).expect("full");
        let summary = parse_ledger(path, bytes.as_slice(), "test", false, Some(count / 2)).expect("summary");
        proptest::prop_assert_eq!(full.tally, summary.tally);
        proptest::prop_assert_eq!(full.tail, summary.tail);
        proptest::prop_assert_eq!(full.prefix, summary.prefix);
        proptest::prop_assert_eq!(summary.entries.len(), 0);
    }
}

#[test]
fn summary_retains_no_per_event_storage_at_scale() {
    for count in [10_000, 100_000] {
        let bytes = synthetic_history(count);
        let summary = parse_ledger(
            Path::new("synthetic"),
            bytes.as_slice(),
            "test",
            false,
            Some(count / 2),
        )
        .expect("summary");
        assert_eq!(summary.entries.capacity(), 0);
        assert_eq!(summary.adoptions.capacity(), 0);
        assert_eq!(summary.tally.spent.len(), 1);
        let largest_line = bytes
            .split(|b| *b == b'\n')
            .map(<[u8]>::len)
            .max()
            .unwrap_or(0);
        eprintln!(
            "events={count} input_bytes={} largest_line={} old_input_plus_hash_bytes={} retained_entry_capacity={} retained_adoption_capacity={} counters={}",
            bytes.len(),
            largest_line,
            bytes.len()
                + (usize::try_from(count).expect("bounded count") + 1)
                    * std::mem::size_of::<Digest>(),
            summary.entries.capacity(),
            summary.adoptions.capacity(),
            summary.tally.spent.len()
        );
    }
}

#[test]
fn archive_checkpoint_and_recovery_walkthrough() {
    let (dir, path, state) = setup();
    let archive = dir.path().join("archive");
    fs::create_dir(&archive).expect("archive");
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o700)).expect("private");
    let original = fs::read(&path).expect("pass");
    let digest = crate::archive_pass(&path, &archive).expect("archive pass");
    ok(&path, &state, "calls", 4);
    let ledger = ledger_path(&path);
    let older = fs::read(&ledger).expect("ledger");
    let (checkpoint, _) =
        export_checkpoint(&load(&path).expect("load"), &state).expect("checkpoint");
    fs::write(
        &path,
        format!(
            "{}\n# changed\n",
            String::from_utf8(original.clone()).expect("utf8")
        ),
    )
    .expect("edit");
    ok(&path, &state, "calls", 2);
    let witness_path = state.state_path(&checkpoint.pass_id).expect("witness path");
    let before = fs::read(&witness_path).expect("witness");
    assert_eq!(
        verify_checkpoint(&ledger, &checkpoint).expect("verify"),
        CheckpointStatus::Extended(1)
    );
    assert_eq!(fs::read(&witness_path).expect("witness"), before);
    assert_eq!(
        crate::retrieve_pass(&archive, digest).expect("retrieve"),
        original
    );
    fs::write(&ledger, older).expect("restore");
    let preview = preview_adopt(&path, &state).expect("preview");
    assert_eq!(preview.carried["calls"], 2);
    let outcome =
        adopt_guarded(&path, "restored backup", NOW, &state, Some(&preview.token)).expect("adopt");
    assert_eq!(outcome.totals["calls"], 6);
    assert_eq!(
        verify_checkpoint(&ledger, &checkpoint).expect("verify"),
        CheckpointStatus::Extended(1)
    );
}

#[test]
fn guarded_preview_carries_and_rejects_stale_state() {
    let (_dir, path, state) = setup();
    ok(&path, &state, "calls", 4);
    let ledger = ledger_path(&path);
    let old = fs::read(&ledger).expect("older ledger");
    ok(&path, &state, "calls", 2);
    fs::write(&ledger, old).expect("restore");
    let preview = preview_adopt(&path, &state).expect("preview");
    assert_eq!(preview.present["calls"], 4);
    assert_eq!(preview.carried["calls"], 2);
    assert_eq!(preview.totals["calls"], 6);
    let applied = adopt_guarded(
        &path,
        "restore old ledger",
        NOW,
        &state,
        Some(&preview.token),
    )
    .expect("adopt");
    assert_eq!(applied.totals, preview.totals);
    let before = fs::read(&ledger).expect("ledger");
    assert!(adopt_guarded(&path, "again", NOW, &state, Some(&preview.token)).is_err());
    assert_eq!(fs::read(&ledger).expect("ledger"), before);
}

#[test]
fn concurrent_summary_reader_and_writer_agree_after_completion() {
    let (_dir, path, state) = setup();
    ok(&path, &state, "calls", 1);
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            for _ in 0..5 {
                ok(&path, &state, "calls", 1);
            }
        });
        let reader = scope.spawn(|| {
            for _ in 0..50 {
                let loaded = load(&path).expect("pass");
                let summary = read_summary(&loaded, &state).expect("summary");
                assert!(summary.tally.spent("calls") >= 1);
            }
        });
        writer.join().expect("writer");
        reader.join().expect("reader");
    });
    let loaded = load(&path).expect("pass");
    assert_eq!(
        read_summary(&loaded, &state).expect("summary").tally,
        read_ledger(&loaded, &state).expect("full").tally
    );
}

#[test]
fn preview_cases_are_read_only_and_reject_bad_evidence() {
    let (dir, path, state) = setup();
    let ledger = ledger_path(&path);
    assert!(preview_adopt(&path, &state).is_err());
    assert!(!ledger.exists());
    assert!(!state.path().expect("path").exists());
    ok(&path, &state, "calls", 1);
    assert!(preview_adopt(&path, &state).is_err());
    let id = load(&path).expect("pass").pass.id;
    let witness_path = state.state_path(&id).expect("witness");
    let earlier_witness = fs::read(&witness_path).expect("witness");
    let earlier_ledger = fs::read(&ledger).expect("ledger");
    ok(&path, &state, "calls", 1);
    let latest_witness = fs::read(&witness_path).expect("witness");
    fs::write(&witness_path, &earlier_witness).expect("rewind witness");
    assert!(
        preview_adopt(&path, &state).is_err(),
        "valid extension is not adoptable"
    );
    fs::write(&witness_path, &latest_witness).expect("restore witness");
    let fresh = StateDir::new(dir.path().join("fresh"));
    let no_witness = preview_adopt(&path, &fresh).expect("no witness");
    assert_eq!(no_witness.case, AdoptCase::NoWitness);
    assert!(!fresh.path().expect("path").exists());
    fs::write(&ledger, &earlier_ledger).expect("restore ledger");
    let changed = preview_adopt(&path, &state).expect("changed");
    assert_eq!(changed.case, AdoptCase::LedgerChanged);
    assert_eq!(changed.carried["calls"], 1);
    fs::remove_file(&ledger).expect("remove");
    let missing = preview_adopt(&path, &state).expect("missing");
    assert_eq!(missing.case, AdoptCase::LedgerMissing);
    assert!(!ledger.exists());
    fs::write(&ledger, b"corrupt\n").expect("corrupt");
    assert!(preview_adopt(&path, &state).is_err());
    fs::write(&ledger, &earlier_ledger).expect("restore");
    fs::write(&witness_path, b"broken").expect("bad witness");
    assert!(preview_adopt(&path, &state).is_err());
    assert_eq!(fs::read(&ledger).expect("ledger"), earlier_ledger);
    assert_eq!(fs::read(&witness_path).expect("witness"), b"broken");
}

#[test]
fn both_modes_find_middle_damage_before_matching_tail() {
    let bytes = synthetic_history(3);
    let mut lines: Vec<Vec<u8>> = bytes
        .split_inclusive(|b| *b == b'\n')
        .map(<[u8]>::to_vec)
        .collect();
    let tail = Digest::of(lines[3].strip_suffix(b"\n").expect("newline"));
    let middle = String::from_utf8(lines[1].clone())
        .expect("utf8")
        .replace("2026-11-20", "2026-11-21");
    lines[1] = middle.into_bytes();
    let corrupt = lines.concat();
    for collect in [false, true] {
        let result = parse_ledger(
            Path::new("synthetic"),
            corrupt.as_slice(),
            "test",
            collect,
            Some(3),
        );
        assert!(matches!(result, Err(Error::LedgerCorrupt { line: 3, .. })));
    }
    assert_eq!(
        tail,
        Digest::of(lines[3].strip_suffix(b"\n").expect("newline"))
    );
}

#[test]
fn adoption_preview_rejects_unwritable_evidence_without_mutation() {
    let (dir, path, state) = setup();
    ok(&path, &state, "calls", 1);
    let ledger = ledger_path(&path);
    let ledger_bytes = fs::read(&ledger).expect("ledger");
    let fresh = StateDir::new(dir.path().join("fresh"));
    fs::set_permissions(&ledger, fs::Permissions::from_mode(0o400)).expect("mode");
    assert!(preview_adopt(&path, &fresh).is_err());
    assert!(!fresh.path().expect("state").exists());
    assert_eq!(fs::read(&ledger).expect("ledger"), ledger_bytes);
    fs::set_permissions(&ledger, fs::Permissions::from_mode(0o600)).expect("mode");
    let old = fs::read(&ledger).expect("ledger");
    ok(&path, &state, "calls", 1);
    fs::write(&ledger, &old).expect("restore");
    let witness = state.state_path("acme-2026-11").expect("witness");
    let witness_bytes = fs::read(&witness).expect("witness");
    let state_path = state.path().expect("path");
    fs::set_permissions(state_path, fs::Permissions::from_mode(0o500)).expect("mode");
    let result = preview_adopt(&path, &state);
    fs::set_permissions(state_path, fs::Permissions::from_mode(0o700)).expect("mode");
    assert!(result.is_err());
    assert_eq!(fs::read(&ledger).expect("ledger"), old);
    assert_eq!(fs::read(&witness).expect("witness"), witness_bytes);
    fs::remove_file(&ledger).expect("remove");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).expect("mode");
    let result = preview_adopt(&path, &state);
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("mode");
    assert!(result.is_err());
    assert!(!ledger.exists());
    assert_eq!(fs::read(&witness).expect("witness"), witness_bytes);
}

#[test]
fn missing_ledger_guard_rejects_changed_pass_without_creation() {
    let (_dir, path, state) = setup();
    ok(&path, &state, "calls", 1);
    let ledger = ledger_path(&path);
    fs::remove_file(&ledger).expect("remove");
    let preview = preview_adopt(&path, &state).expect("preview");
    let mut bytes = fs::read(&path).expect("pass");
    bytes.extend_from_slice(b"\n# changed\n");
    fs::write(&path, bytes).expect("edit");
    assert!(adopt_guarded(&path, "restore", NOW, &state, Some(&preview.token)).is_err());
    assert!(!ledger.exists());
}

#[test]
fn checkpoint_verifies_exact_extended_and_corrupt_suffix() {
    let (_dir, path, state) = setup();
    ok(&path, &state, "calls", 1);
    ok(&path, &state, "calls", 1);
    let loaded = load(&path).expect("pass");
    let (checkpoint, corroborated) = export_checkpoint(&loaded, &state).expect("checkpoint");
    assert!(corroborated);
    let ledger = ledger_path(&path);
    let old = fs::read(&ledger).expect("read");
    assert_eq!(
        verify_checkpoint(&ledger, &checkpoint).expect("verify"),
        CheckpointStatus::Exact
    );
    ok(&path, &state, "calls", 1);
    assert_eq!(
        verify_checkpoint(&ledger, &checkpoint).expect("verify"),
        CheckpointStatus::Extended(1)
    );
    let mut corrupt = fs::read(&ledger).expect("read");
    corrupt.pop();
    fs::write(&ledger, corrupt).expect("write");
    assert!(verify_checkpoint(&ledger, &checkpoint).is_err());
    fs::write(&ledger, &old).expect("restore");
    let mut foreign = checkpoint.clone();
    foreign.pass_id = "another-id".to_owned();
    assert_eq!(
        verify_checkpoint(&ledger, &foreign).expect("valid foreign ledger"),
        CheckpointStatus::Foreign
    );
    let mut bad_suffix = fs::read(&ledger).expect("read");
    bad_suffix.extend_from_slice(b"{broken}\n");
    fs::write(&ledger, bad_suffix).expect("damage");
    assert!(matches!(
        verify_checkpoint(&ledger, &foreign),
        Err(Error::LedgerCorrupt { line: 4, .. })
    ));
    fs::write(&ledger, old).expect("restore");
    let mut wrong = checkpoint;
    wrong.hash = Digest::of(b"different").to_string();
    assert_eq!(
        verify_checkpoint(&ledger, &wrong).expect("verify"),
        CheckpointStatus::Mismatch
    );
}

#[test]
fn summary_matches_full_history_and_rejects_damage() {
    let (_dir, path, state) = setup();
    ok(&path, &state, "calls", 1);
    ok(&path, &state, "calls", 2);
    let loaded = load(&path).expect("load");
    let full = read_ledger(&loaded, &state).expect("full");
    let summary = read_summary(&loaded, &state).expect("summary");
    assert_eq!(summary.tally, full.tally);
    assert_eq!(summary.witness, full.witness);
    assert_eq!(summary.last_time, full.last_time);
    assert_eq!(summary.entries.len(), 0);
    let ledger = ledger_path(&path);
    let mut bytes = fs::read(&ledger).expect("read bytes");
    bytes.pop();
    fs::write(&ledger, bytes).expect("damage");
    assert!(read_summary(&loaded, &state).is_err());
    assert!(read_ledger(&loaded, &state).is_err());
}

#[test]
fn spends_up_to_the_ceiling() {
    let (_dir, path, state) = setup();
    for i in 1..=6 {
        let out = spend_in(&path, &request("calls", 1), NOW, &state).expect("spend");
        assert_eq!(out.refusal, None);
        assert_eq!(out.spent, i);
        assert_eq!(out.seq, Some(i));
    }
    let out = spend_in(&path, &request("calls", 1), NOW, &state).expect("spend");
    assert_eq!(
        out.refusal.map(|r| r.code),
        Some(RefusalCode::CeilingReached)
    );
    assert_eq!(out.spent, 6);
    let meta = fs::metadata(ledger_path(&path)).expect("ledger");
    assert_eq!(meta.mode() & 0o777, 0o600);
    let loaded = load(&path).expect("load");
    assert_eq!(tally(&loaded).expect("tally").spent("calls"), 6);
}

#[test]
fn the_first_spend_of_a_new_pass_has_nothing_to_warn_about() {
    // A new ledger has no witness yet because it is new, not because it
    // was "brought from another machine".
    let (_dir, path, state) = setup();
    let out = ok(&path, &state, "calls", 1);
    assert_eq!(out.warnings, Vec::<String>::new());
    assert_eq!(ok(&path, &state, "calls", 1).warnings, Vec::<String>::new());
    // The same when the first spend is refused.
    let (_dir, path, state) = setup();
    let out = spend_in(&path, &request("calls", 7), NOW, &state).expect("spend");
    assert!(out.refusal.is_some());
    assert_eq!(out.warnings, Vec::<String>::new());
    // Refused before anything is decided: no ledger was started.
    assert!(!ledger_path(&path).exists());
    assert_eq!(
        view(&path, &state).expect("read").witness,
        WitnessStatus::Fresh
    );
}

#[test]
fn a_spend_with_a_target_decides_the_destination_too() {
    let (_dir, path, state) = setup();
    let to = |text: &str| -> Target { text.parse().expect("target") };
    let mut call = request("calls", 1);
    call.target = Some(to("192.0.2.10:5060/udp"));
    let out = spend_in(&path, &call, NOW, &state).expect("spend");
    assert_eq!(out.refusal, None);
    assert_eq!(out.label.as_deref(), Some("sip-edge"));
    assert_eq!((out.spent, out.seq), (1, Some(1)));
    // Without a target there is no label: only the window and the
    // ceiling were checked.
    assert_eq!(ok(&path, &state, "calls", 1).label, None);

    // Every destination refusal refuses the spend and records nothing.
    for (target, want) in [
        ("192.0.2.11:5060/udp", RefusalCode::AddressNotListed),
        ("192.0.2.10:5060/tcp", RefusalCode::PortNotListed),
        ("[::ffff:192.0.2.10]:5060/udp", RefusalCode::EmbeddedIpv4),
    ] {
        let mut call = request("calls", 1);
        call.target = Some(to(target));
        let out = spend_in(&path, &call, NOW, &state).expect("spend");
        let refusal = out.refusal.expect(target);
        assert_eq!(refusal.code, want, "{target}");
        assert!(
            refusal.message.ends_with("Nothing was recorded"),
            "{}",
            refusal.message
        );
        assert_eq!((out.spent, out.seq, out.label), (2, None, None), "{target}");
    }
    // The window is asked for the duration of the work, as in permits.
    let mut late = request("calls", 1);
    late.target = Some(to("192.0.2.10:5060/udp"));
    late.needed = Duration::minutes(10);
    let out = spend_in(&path, &late, datetime!(2026-11-20 16:55 UTC), &state).expect("spend");
    assert_eq!(
        out.refusal.map(|r| r.code),
        Some(RefusalCode::WindowTooShort)
    );
    // The destination is refused before the counter is looked at.
    let mut both = request("bogus", 1);
    both.target = Some(to("192.0.2.11:5060/udp"));
    let out = spend_in(&path, &both, NOW, &state).expect("spend");
    assert_eq!(
        out.refusal.map(|r| r.code),
        Some(RefusalCode::AddressNotListed)
    );
    // A listed target does not get past the ceiling.
    let mut big = request("calls", 5);
    big.target = Some(to("192.0.2.10:5060/udp"));
    let out = spend_in(&path, &big, NOW, &state).expect("spend");
    assert_eq!(
        out.refusal.map(|r| r.code),
        Some(RefusalCode::CeilingReached)
    );
    assert_eq!(view(&path, &state).expect("read").tally.spent("calls"), 2);
}

#[test]
fn a_spend_with_a_target_keeps_to_the_names() {
    let (_dir, path, state) = setup();
    let named = GOOD.replacen(
        "[ceilings]",
        "[[destination]]\nlabel = \"shared\"\naddress = \"198.51.100.7\"\nprotocol = \"tcp\"\nports = 443\nnames = [\"app.example.com\"]\n\n[ceilings]",
        1,
    );
    fs::write(&path, named).expect("write");
    let target: Target = "198.51.100.7:443/tcp".parse().expect("target");
    let app: HostName = "App.Example.com.".parse().expect("name");
    let other: HostName = "other.example.org".parse().expect("name");
    for (name, want) in [
        (None, Some(RefusalCode::NameRequired)),
        (Some(&other), Some(RefusalCode::NameNotListed)),
        (Some(&app), None),
    ] {
        let mut call = request("requests", 1);
        call.target = Some(target);
        call.name = name;
        let out = spend_in(&path, &call, NOW, &state).expect("spend");
        assert_eq!(out.refusal.map(|r| r.code), want, "{name:?}");
    }
    assert_eq!(
        view(&path, &state).expect("read").tally.spent("requests"),
        1
    );
    // A name without a target is a mistake in the request.
    let mut lone = request("requests", 1);
    lone.name = Some(&app);
    assert!(matches!(
        spend_in(&path, &lone, NOW, &state),
        Err(Error::Usage(_))
    ));
}

#[test]
fn a_destination_removed_from_the_pass_stops_the_next_spend() {
    // The pass is read again under the lock: an edit takes effect for
    // the very next spend, with no second question in between.
    let (_dir, path, state) = setup();
    let mut call = request("calls", 1);
    call.target = Some("192.0.2.10:5060/udp".parse().expect("target"));
    assert_eq!(
        spend_in(&path, &call, NOW, &state).expect("spend").refusal,
        None
    );
    fs::write(&path, GOOD.replace("192.0.2.10", "192.0.2.20")).expect("edit");
    let out = spend_in(&path, &call, NOW, &state).expect("spend");
    assert_eq!(
        out.refusal.map(|r| r.code),
        Some(RefusalCode::AddressNotListed)
    );
    assert_eq!(out.spent, 1);
}

#[test]
fn edits_keep_the_count() {
    let (_dir, path, state) = setup();
    for _ in 0..6 {
        spend_in(&path, &request("calls", 1), NOW, &state).expect("spend");
    }
    fs::write(&path, GOOD.replace("calls = 6", "calls = 8\n# raised")).expect("edit");
    let out = spend_in(&path, &request("calls", 2), NOW, &state).expect("spend");
    assert_eq!(out.refusal, None);
    assert_eq!(out.spent, 8);
    fs::write(&path, GOOD.replace("calls = 6", "calls = 4")).expect("edit");
    let out = spend_in(&path, &request("calls", 1), NOW, &state).expect("spend");
    assert_eq!(out.remaining(), Some(0));
    assert_eq!(
        out.refusal.map(|r| r.code),
        Some(RefusalCode::CeilingReached)
    );
    fs::write(&path, GOOD.replace("acme-2026-11", "other")).expect("edit");
    assert!(matches!(
        spend_in(&path, &request("calls", 1), NOW, &state),
        Err(Error::LedgerForeign { .. })
    ));
}

#[test]
fn refusals_record_nothing() {
    let (_dir, path, state) = setup();
    let out = spend_in(&path, &request("bogus", 1), NOW, &state).expect("spend");
    assert_eq!(
        out.refusal.map(|r| r.code),
        Some(RefusalCode::UnknownCounter)
    );
    let late = spend_in(
        &path,
        &request("calls", 1),
        datetime!(2026-12-01 00:00 UTC),
        &state,
    )
    .expect("spend");
    assert_eq!(late.refusal.map(|r| r.code), Some(RefusalCode::Expired));
    // A negative duration is a caller's mistake, not "right now".
    let mut negative = request("calls", 1);
    negative.needed = Duration::seconds(-1);
    match spend_in(&path, &negative, NOW, &state) {
        Err(Error::Usage(message)) => assert!(message.contains("negative"), "{message}"),
        other => panic!("{other:?}"),
    }
    let out = spend_in(&path, &request("bogus", 1), NOW, &state).expect("spend");
    let message = out.refusal.expect("refused").message;
    assert!(message.contains("ask the owner"), "{message}");
    let mut changed = request("calls", 1);
    changed.expect_digest = Some(Digest::of(b"something else"));
    let out = spend_in(&path, &changed, NOW, &state).expect("spend");
    assert_eq!(out.refusal.map(|r| r.code), Some(RefusalCode::PassChanged));
    let loaded = load(&path).expect("load");
    assert_eq!(tally(&loaded).expect("tally").entries, 0);
    assert!(matches!(
        spend_in(&path, &request("calls", 0), NOW, &state),
        Err(Error::Usage(_))
    ));
    let mut noted = request("calls", 1);
    noted.note = Some("two\nlines");
    assert!(matches!(
        spend_in(&path, &noted, NOW, &state),
        Err(Error::Usage(_))
    ));
}

#[test]
fn damaged_ledgers_fail_closed() {
    let (_dir, path, state) = setup();
    let mut noted = request("calls", 1);
    noted.note = Some("first call");
    spend_in(&path, &noted, NOW, &state).expect("spend");
    spend_in(&path, &request("calls", 1), NOW, &state).expect("spend");
    let ledger = ledger_path(&path);
    let good = fs::read(&ledger).expect("read");
    let damage = |bytes: &[u8]| {
        fs::write(&ledger, bytes).expect("write");
        match spend_in(&path, &request("calls", 1), NOW, &state) {
            Err(Error::LedgerCorrupt { line, .. }) => line,
            other => panic!("not refused as corrupt: {other:?}"),
        }
    };
    assert_eq!(damage(&good[..good.len() - 5]), 3);
    assert_eq!(damage(b""), 1);
    let text = String::from_utf8(good.clone()).expect("utf8");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        damage(format!("{}\n{}\n", lines[0], lines[2]).as_bytes()),
        2
    );
    assert_eq!(damage(text.replace("\"n\":1", "\"n\":0").as_bytes()), 2);
    assert_eq!(
        damage(text.replace("first call", "first cal").as_bytes()),
        3
    );
    assert_eq!(damage(format!("{text}{{}}\n").as_bytes()), 4);
    fs::write(&ledger, &good).expect("restore");
    assert!(
        spend_in(&path, &request("calls", 1), NOW, &state)
            .expect("spend")
            .refusal
            .is_none()
    );
}

#[test]
fn notes_that_could_disguise_themselves_are_refused() {
    let (_dir, path, state) = setup();
    for bad in [
        "a\nb",
        "a\rb",
        "tab\there",
        "esc\u{1b}[31m",
        "csi\u{9b}31m",
        "del\u{7f}",
        "line\u{2028}sep",
        "para\u{2029}sep",
        "rlo\u{202e}txt",
        "isolate\u{2066}x\u{2069}",
        "mark\u{200f}",
    ] {
        let mut noted = request("calls", 1);
        noted.note = Some(bad);
        assert!(
            matches!(spend_in(&path, &noted, NOW, &state), Err(Error::Usage(_))),
            "{bad:?}"
        );
    }
    let mut noted = request("calls", 1);
    noted.note = Some("plain note, with \"quotes\" and ünïcode");
    assert!(
        spend_in(&path, &noted, NOW, &state)
            .expect("spend")
            .refusal
            .is_none()
    );
    let long = "x".repeat(MAX_NOTE + 1);
    noted.note = Some(&long);
    assert!(matches!(
        spend_in(&path, &noted, NOW, &state),
        Err(Error::Usage(_))
    ));
}

#[test]
fn display_safe_escapes_everything_that_moves_the_cursor() {
    assert_eq!(display_safe("plain ünïcode"), "plain ünïcode");
    assert_eq!(display_safe("a\nb"), "a\\u{000a}b");
    assert_eq!(display_safe("\u{1b}[2J"), "\\u{001b}[2J");
    assert_eq!(display_safe("\u{9b}"), "\\u{009b}");
    assert_eq!(display_safe("x\u{202e}y"), "x\\u{202e}y");
    assert_eq!(display_safe("x\u{2028}y"), "x\\u{2028}y");
    // An escaped-looking note cannot pass for an escape.
    assert_eq!(display_safe("\\u{000a}"), "\\\\u{000a}");
    // Invisible format characters show.
    assert_eq!(display_safe("a\u{200b}b"), "a\\u{200b}b");
    assert_eq!(display_safe("\u{feff}a\u{ad}"), "\\u{feff}a\\u{00ad}");
    assert_eq!(display_safe("t\u{e0065}"), "t\\u{e0065}");
    // So do the other invisible characters and the look-alike spaces;
    // the ASCII space stays a space.
    assert_eq!(display_safe("a\u{34f}b\u{fe0f}"), "a\\u{034f}b\\u{fe0f}");
    assert_eq!(display_safe("\u{3164}x\u{e0100}"), "\\u{3164}x\\u{e0100}");
    assert_eq!(display_safe("a\u{a0}b c\u{2003}"), "a\\u{00a0}b c\\u{2003}");
    // A quote needs no escape outside quotes.
    assert_eq!(display_safe("a\"b"), "a\"b");
}

#[test]
fn describe_disguising_names_the_kind_of_character() {
    for (c, shown) in [
        ('\u{2028}', "a line separator (U+2028)"),
        ('\u{202e}', "a bidirectional text control (U+202E)"),
        ('\u{200b}', "a Unicode format character (U+200B)"),
        ('\u{e0001}', "a Unicode format character (U+E0001)"),
        ('\u{a0}', "a look-alike space (U+00A0)"),
        ('\u{3000}', "a look-alike space (U+3000)"),
        ('\u{34f}', "an invisible character (U+034F)"),
        ('\u{fe0f}', "an invisible character (U+FE0F)"),
        ('\u{e0000}', "an invisible character (U+E0000)"),
    ] {
        assert!(is_disguising(c), "{shown}");
        assert_eq!(describe_disguising(c), shown);
    }
}

#[test]
fn display_quoted_escapes_each_character_once() {
    assert_eq!(display_quoted("plain"), "\"plain\"");
    assert_eq!(display_quoted("q\"uote"), "\"q\\\"uote\"");
    assert_eq!(display_quoted("back\\slash"), "\"back\\\\slash\"");
    assert_eq!(display_quoted("a\u{200b}\n"), "\"a\\u{200b}\\u{000a}\"");
    assert_eq!(display_quoted(""), "\"\"");
}

/// Undo [`display_quoted`]: the text between the quotes, with `\"`,
/// `\\` and `\u{…}` decoded; `None` for anything else.
fn unquote(shown: &str) -> Option<String> {
    let inner = shown.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return None,
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'u' => {
                    let rest = chars.as_str().strip_prefix('{')?;
                    let end = rest.find('}')?;
                    out.push(char::from_u32(u32::from_str_radix(&rest[..end], 16).ok()?)?);
                    chars = rest[end + 1..].chars();
                }
                _ => return None,
            },
            c => out.push(c),
        }
    }
    Some(out)
}

proptest::proptest! {
    #[test]
    fn display_safe_is_one_plain_line(text in ".*") {
        let shown = display_safe(&text);
        proptest::prop_assert!(!shown.chars().any(|c| c.is_control() || is_disguising(c)));
    }

    #[test]
    fn display_quoted_is_one_value_that_decodes_back(text in ".*") {
        let shown = display_quoted(&text);
        proptest::prop_assert!(!shown.chars().any(|c| c.is_control() || is_disguising(c)));
        proptest::prop_assert_eq!(unquote(&shown), Some(text));
    }
}

#[test]
fn read_ledger_lists_entries() {
    let (dir, path, state) = setup();
    let loaded = load(&path).expect("load");
    let view = read_ledger(&loaded, &state).expect("read");
    assert!(!view.exists);
    assert_eq!(view.entries, Vec::new());
    let mut noted = request("calls", 2);
    noted.note = Some("first");
    spend_in(&path, &noted, NOW, &state).expect("spend");
    spend_in(&path, &request("requests", 5), NOW, &state).expect("spend");
    let view = read_ledger(&loaded, &state).expect("read");
    assert!(view.exists);
    assert_eq!(view.entries.len(), 2);
    let first = &view.entries[0];
    assert_eq!(
        (first.seq, first.counter.as_str(), first.amount),
        (1, "calls", 2)
    );
    assert_eq!(first.note.as_deref(), Some("first"));
    assert_eq!(first.digest, loaded.digest);
    assert_eq!(first.time, NOW);
    assert_eq!(view.entries[1].note, None);
    assert_eq!(view.tally.spent("requests"), 5);
    // A ledger written by an older hallpass may hold a line separator in
    // a note; it stays readable.
    let ledger = ledger_path(&path);
    let text = fs::read_to_string(&ledger).expect("read");
    let lines: Vec<&str> = text.lines().collect();
    let entry = lines[1].replace("\"first\"", "\"fir\\u2028st\"");
    let second = lines[2].replace(
        &Digest::of(lines[1].as_bytes()).to_string(),
        &Digest::of(entry.as_bytes()).to_string(),
    );
    fs::write(&ledger, format!("{}\n{entry}\n{second}\n", lines[0])).expect("write");
    // This witness notices the rewrite...
    assert!(matches!(
        read_ledger(&loaded, &state),
        Err(Error::LedgerChanged { .. })
    ));
    // ...but a 0.1 ledger has no witness at all.
    let fresh = StateDir::new(dir.path().join("other-state"));
    let view = read_ledger(&loaded, &fresh).expect("read");
    assert_eq!(view.entries[0].note.as_deref(), Some("fir\u{2028}st"));
    assert_eq!(view.witness, WitnessStatus::Missing);
    assert_eq!(view.warnings.len(), 1);
}

#[test]
fn threads_never_overspend() {
    let (_dir, path, state) = setup();
    #[allow(clippy::needless_collect)] // all threads must start before any join
    let handles: Vec<_> = (0..16)
        .map(|_| {
            let path = path.clone();
            let state = state.clone();
            std::thread::spawn(move || {
                spend_in(&path, &request("calls", 1), NOW, &state)
                    .expect("spend")
                    .refusal
                    .is_none()
            })
        })
        .collect();
    let recorded = handles
        .into_iter()
        .map(|h| h.join().expect("join"))
        .filter(|ok| *ok)
        .count();
    assert_eq!(recorded, 6);
    let loaded = load(&path).expect("load");
    let view = read_ledger(&loaded, &state).expect("read");
    assert_eq!(view.tally.spent("calls"), 6);
    assert_eq!(view.witness, WitnessStatus::Matches);
}

#[test]
fn links_and_modes_refused() {
    let (dir, path, state) = setup();
    spend_in(&path, &request("calls", 1), NOW, &state).expect("spend");
    let ledger = ledger_path(&path);
    fs::set_permissions(&ledger, fs::Permissions::from_mode(0o644)).expect("chmod");
    assert!(matches!(
        spend_in(&path, &request("calls", 1), NOW, &state),
        Err(Error::Insecure { .. })
    ));
    fs::set_permissions(&ledger, fs::Permissions::from_mode(0o600)).expect("chmod");
    let link = dir.path().join("link.pass.toml");
    std::os::unix::fs::symlink(&path, &link).expect("symlink");
    assert!(matches!(
        spend_in(&link, &request("calls", 1), NOW, &state),
        Err(Error::Symlink { .. })
    ));
    let other = dir.path().join("other.pass.toml");
    fs::copy(&path, &other).expect("copy");
    std::os::unix::fs::symlink(&ledger, ledger_path(&other)).expect("symlink");
    assert!(matches!(
        spend_in(&other, &request("calls", 1), NOW, &state),
        Err(Error::Symlink { .. })
    ));
}

// ---- the witness ---------------------------------------------------

fn ok(path: &Path, state: &StateDir, counter: &str, n: u64) -> ScalarOutcome {
    let out = spend_in(path, &request(counter, n), NOW, state).expect("spend");
    assert_eq!(out.refusal, None, "{out:?}");
    out
}

fn view(path: &Path, state: &StateDir) -> Result<LedgerView, Error> {
    read_ledger(&load(path).expect("load"), state)
}

#[test]
fn a_lost_ledger_is_noticed_and_adoption_keeps_the_count() {
    let (_dir, path, state) = setup();
    ok(&path, &state, "calls", 3);
    ok(&path, &state, "requests", 7);
    fs::remove_file(ledger_path(&path)).expect("lose the ledger");
    for result in [
        spend_in(&path, &request("calls", 1), NOW, &state).map(|_| ()),
        view(&path, &state).map(|_| ()),
    ] {
        match result {
            Err(e @ Error::LedgerMissing(_)) => {
                let text = e.to_string();
                assert!(text.contains("calls 3, requests 7"), "{text}");
                assert!(text.contains("hallpass ledger adopt"), "{text}");
            }
            other => panic!("not refused as missing: {other:?}"),
        }
    }
    assert!(!ledger_path(&path).exists(), "nothing was created");
    assert!(matches!(
        adopt(&path, "  ", NOW, &state),
        Err(Error::Usage(_))
    ));
    assert!(matches!(
        adopt(&path, "two\nlines", NOW, &state),
        Err(Error::Usage(_))
    ));
    let adopted = adopt(&path, "ledger lost in a copy", NOW, &state).expect("adopt");
    assert_eq!(adopted.case, AdoptCase::LedgerMissing);
    assert!(adopted.created);
    assert_eq!(adopted.adoption.seq, 1);
    assert_eq!(adopted.adoption.carried.get("calls"), Some(&3));
    assert_eq!(adopted.adoption.previous.as_ref().map(|w| w.seq), Some(2));
    let v = view(&path, &state).expect("read");
    assert_eq!(v.witness, WitnessStatus::Matches);
    assert_eq!((v.tally.spent("calls"), v.tally.spent("requests")), (3, 7));
    assert_eq!(v.adoptions[0].reason, "ledger lost in a copy");
    // The count goes on from 3, not from 0.
    ok(&path, &state, "calls", 3);
    let out = spend_in(&path, &request("calls", 1), NOW, &state).expect("spend");
    assert_eq!(
        out.refusal.map(|r| r.code),
        Some(RefusalCode::CeilingReached)
    );
    // Nothing left to adopt.
    assert!(matches!(
        adopt(&path, "again", NOW, &state),
        Err(Error::Usage(_))
    ));
}

#[test]
fn an_edited_last_line_is_noticed() {
    let (_dir, path, state) = setup();
    ok(&path, &state, "calls", 1);
    let mut noted = request("calls", 2);
    noted.note = Some("last one");
    spend_in(&path, &noted, NOW, &state).expect("spend");
    let ledger = ledger_path(&path);
    let good = fs::read_to_string(&ledger).expect("read");
    // The chain cannot see this: nothing follows the last line.
    let edited = good.replace("\"n\":2", "\"n\":1");
    fs::write(&ledger, &edited).expect("edit");
    assert_eq!(
        tally(&load(&path).expect("load"))
            .expect("tally")
            .spent("calls"),
        2
    );
    for result in [
        spend_in(&path, &request("calls", 1), NOW, &state).map(|_| ()),
        view(&path, &state).map(|_| ()),
    ] {
        match result {
            Err(e @ Error::LedgerChanged { .. }) => {
                assert!(e.to_string().contains("entry 2 is not the line"), "{e}");
            }
            other => panic!("not refused as changed: {other:?}"),
        }
    }
    fs::write(&ledger, &good).expect("restore");
    assert_eq!(
        view(&path, &state).expect("read").witness,
        WitnessStatus::Matches
    );
}

#[test]
fn an_older_copy_is_noticed_and_adoption_carries_the_difference() {
    let (_dir, path, state) = setup();
    ok(&path, &state, "calls", 2);
    let ledger = ledger_path(&path);
    let older = fs::read(&ledger).expect("read");
    ok(&path, &state, "calls", 3);
    fs::write(&ledger, &older).expect("rewind");
    match spend_in(&path, &request("calls", 1), NOW, &state) {
        Err(e @ Error::LedgerChanged { .. }) => {
            assert!(e.to_string().contains("ends at sequence 1"), "{e}");
        }
        other => panic!("{other:?}"),
    }
    let adopted = adopt(&path, "restored from backup", NOW, &state).expect("adopt");
    assert_eq!(adopted.case, AdoptCase::LedgerChanged);
    assert_eq!(adopted.adoption.carried.get("calls"), Some(&3));
    assert_eq!(adopted.totals.get("calls"), Some(&5));
    let out = ok(&path, &state, "calls", 1);
    assert_eq!(out.spent, 6);
}

#[test]
fn two_passes_with_one_id_are_not_merged() {
    let (dir, path, state) = setup();
    ok(&path, &state, "calls", 2);
    let other_dir = dir.path().join("elsewhere");
    fs::create_dir(&other_dir).expect("mkdir");
    let other = other_dir.join("test.pass.toml");
    fs::copy(&path, &other).expect("copy");
    // A second pass with the same id and no ledger: refused, naming
    // where the intact ledger of that id is.
    match spend_in(&other, &request("calls", 1), NOW, &state) {
        Err(e @ Error::LedgerElsewhere(_)) => {
            assert!(
                e.to_string()
                    .contains(&ledger_identity(&ledger_path(&path)))
            );
        }
        other => panic!("{other:?}"),
    }
    // The pass moved with its ledger: accepted, with a warning.
    fs::copy(ledger_path(&path), ledger_path(&other)).expect("copy ledger");
    let out = ok(&other, &state, "calls", 1);
    assert_eq!(out.spent, 3);
    assert!(
        out.warnings[0].contains("moved or copied"),
        "{:?}",
        out.warnings
    );
    // The copy left behind is now stale and refused.
    match spend_in(&path, &request("calls", 1), NOW, &state) {
        Err(e @ Error::LedgerElsewhere(_)) => {
            assert!(
                e.to_string()
                    .contains(&ledger_identity(&ledger_path(&other))),
                "{e}"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn concurrent_spends_on_two_copies_never_both_count() {
    let (dir, path, state) = setup();
    ok(&path, &state, "requests", 1);
    let copy_dir = dir.path().join("copy");
    fs::create_dir(&copy_dir).expect("mkdir");
    let copy = copy_dir.join("test.pass.toml");
    fs::copy(&path, &copy).expect("copy");
    fs::copy(ledger_path(&path), ledger_path(&copy)).expect("copy ledger");
    #[allow(clippy::needless_collect)] // all threads must start before any join
    let handles: Vec<_> = (0..16)
        .map(|i| {
            let target = if i % 2 == 0 {
                path.clone()
            } else {
                copy.clone()
            };
            let state = state.clone();
            std::thread::spawn(move || {
                let result = spend_in(&target, &request("requests", 1), NOW, &state);
                (target, result)
            })
        })
        .collect();
    let mut winners = std::collections::BTreeSet::new();
    let mut recorded = 0;
    for h in handles {
        let (target, result) = h.join().expect("join");
        match result {
            Ok(out) if out.refusal.is_none() => {
                winners.insert(target);
                recorded += 1;
            }
            Err(Error::LedgerChanged { .. } | Error::LedgerElsewhere(_)) => {}
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(winners.len(), 1, "both copies were spent from");
    assert_eq!(recorded, 8);
    let winner = winners.first().expect("winner");
    assert_eq!(
        view(winner, &state).expect("read").tally.spent("requests"),
        9
    );
}

#[test]
fn a_crash_between_ledger_and_witness_neither_locks_out_nor_loses_a_spend() {
    let (_dir, path, state) = setup();
    ok(&path, &state, "calls", 1);
    let witness = state.state_path("acme-2026-11").expect("path");
    let before = fs::read(&witness).expect("read");
    ok(&path, &state, "calls", 1);
    // As if the process died after syncing the ledger line and before
    // replacing the witness.
    fs::write(&witness, &before).expect("rewind witness");
    let v = view(&path, &state).expect("read");
    assert_eq!(v.witness, WitnessStatus::Extended { added: 1 });
    assert_eq!(v.tally.spent("calls"), 2, "the spend still counts");
    assert_eq!(v.warnings.len(), 1);
    let out = ok(&path, &state, "calls", 1);
    assert_eq!(out.spent, 3);
    assert_eq!(out.warnings.len(), 1);
    assert_eq!(
        view(&path, &state).expect("read").witness,
        WitnessStatus::Matches
    );
}

#[test]
fn a_ledger_without_witness_is_refused_until_it_is_adopted() {
    let (dir, path, state) = setup();
    ok(&path, &state, "calls", 2);
    let elsewhere = StateDir::new(dir.path().join("other-machine"));
    let v = view(&path, &elsewhere).expect("read");
    assert_eq!(v.witness, WitnessStatus::Missing);
    assert!(v.warnings[0].contains("refuse it as ledger-unwitnessed"));
    assert!(
        !dir.path().join("other-machine").exists(),
        "reading wrote nothing"
    );
    // A spend, even one the pass would refuse, records nothing.
    let before = fs::read(ledger_path(&path)).expect("read ledger");
    for n in [1, 9] {
        assert!(matches!(
            spend_in(&path, &request("calls", n), NOW, &elsewhere),
            Err(Error::LedgerUnwitnessed { seq: 1, .. })
        ));
    }
    assert_eq!(fs::read(ledger_path(&path)).expect("read ledger"), before);
    assert_eq!(
        view(&path, &elsewhere).expect("read").witness,
        WitnessStatus::Missing
    );
    // An explicit adoption is possible too, and carries nothing.
    let third = StateDir::new(dir.path().join("third"));
    let adopted = adopt(&path, "brought from the lab machine", NOW, &third).expect("adopt");
    assert_eq!(adopted.case, AdoptCase::NoWitness);
    assert!(adopted.adoption.carried.is_empty());
    assert_eq!(adopted.adoption.previous, None);
    assert_eq!(view(&path, &third).expect("read").tally.spent("calls"), 2);
    // With no ledger and no witness there is nothing to adopt.
    let (_d2, fresh, s2) = setup();
    assert!(matches!(
        adopt(&fresh, "why", NOW, &s2),
        Err(Error::Usage(_))
    ));
    assert!(!ledger_path(&fresh).exists());
}

#[test]
fn an_unusable_state_directory_fails_closed_for_spends_only() {
    let (dir, path, _) = setup();
    let blocker = dir.path().join("a-file");
    fs::write(&blocker, "").expect("write");
    let broken = StateDir::new(blocker.join("hallpass"));
    assert!(matches!(
        spend_in(&path, &request("calls", 1), NOW, &broken),
        Err(Error::WitnessUnavailable { .. })
    ));
    assert!(!ledger_path(&path).exists(), "nothing was recorded");
    let v = view(&path, &broken).expect("read-only commands still work");
    assert!(matches!(
        v.witness,
        WitnessStatus::Fresh | WitnessStatus::NotChecked { .. }
    ));

    let state = StateDir::new(dir.path().join("state"));
    ok(&path, &state, "calls", 1);
    let state_dir = dir.path().join("state");
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o500)).expect("chmod");
    let result = spend_in(&path, &request("calls", 1), NOW, &state);
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    match result {
        Err(e @ Error::WitnessUnavailable { .. }) => {
            assert!(e.to_string().contains("not writable"), "{e}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(view(&path, &state).expect("read").tally.entries, 1);

    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o755)).expect("chmod");
    assert!(matches!(
        spend_in(&path, &request("calls", 1), NOW, &state),
        Err(Error::WitnessUnavailable { .. })
    ));
    let v = view(&path, &state).expect("read");
    assert!(matches!(v.witness, WitnessStatus::NotChecked { .. }));
    assert!(v.warnings[0].contains("chmod 700"), "{:?}", v.warnings);
}

#[test]
fn a_clock_outside_the_calendar_is_refused_not_a_panic() {
    let (_dir, path, state) = setup();
    ok(&path, &state, "calls", 1);
    fs::remove_file(ledger_path(&path)).expect("lose");
    // Year 10000 in UTC: it cannot be written into the ledger.
    let edge = datetime!(9999-12-31 23:59:59 -1);
    for result in [
        adopt(&path, "lost", edge, &state).map(|_| ()),
        spend_in(&path, &request("calls", 1), edge, &state).map(|_| ()),
    ] {
        match result {
            Err(Error::Usage(message)) => {
                assert!(message.contains("clock"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(!ledger_path(&path).exists(), "nothing was recorded");
}

#[test]
fn adoption_records_survive_parsing_and_damage_is_caught() {
    let (dir, path, state) = setup();
    ok(&path, &state, "calls", 2);
    fs::remove_file(ledger_path(&path)).expect("lose");
    adopt(&path, "lost", NOW, &state).expect("adopt");
    let ledger = ledger_path(&path);
    let text = fs::read_to_string(&ledger).expect("read");
    assert!(text.contains("\"event\":\"adopt\""), "{text}");
    let fresh = StateDir::new(dir.path().join("fresh"));
    for (from, to) in [
        ("\"calls\":2", "\"calls\":0"),
        ("\"event\":\"adopt\"", "\"event\":\"reset\""),
        ("\"reason\":\"lost\"", "\"reason\":\"\""),
    ] {
        fs::write(&ledger, text.replace(from, to)).expect("damage");
        assert!(
            matches!(
                view(&path, &fresh),
                Err(Error::LedgerCorrupt { line: 2, .. })
            ),
            "{to}"
        );
    }
}

/// The `event` names are ledger bytes, not command names: a command rename
/// must not change them (see `scan::KNOWN_EVENTS`).
#[test]
fn the_ledger_event_names_are_pinned() {
    assert_eq!(
        scan::KNOWN_EVENTS,
        ["debit", "debit-batch", "adopt", "ledger references"]
    );
}
