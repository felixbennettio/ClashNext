use super::*;
use cn_ir::model::OutboundSettings;
use std::fs::FileTimes;
use tempfile::TempDir;

fn seeded() -> (TempDir, ManagedConfigStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = ManagedConfigStore::open_or_initialize(dir.path()).unwrap();
    (dir, store)
}

#[test]
fn bundled_dummy_imports_and_rejects_traffic_offline() {
    let (dir, store) = seeded();
    let snapshot = store.snapshot();
    let settings = snapshot.settings();
    assert_eq!(settings.schema_version, 1);
    assert_eq!(settings.appearance, Appearance::System);
    assert!(!settings.desired_tunnel_running);
    assert_eq!(settings.profile.format, ProfileFormat::Clash);
    assert_eq!(settings.profile.source_utf8, DUMMY_PROFILE);
    let profile = snapshot.effective_profile();
    assert_eq!(profile.mode, RoutingMode::Rule);
    assert!(!profile.allow_lan && !profile.dns.enable && !profile.tun.enable);
    assert!(profile.external_controller.is_empty());
    assert!(profile.controller_secret.is_none());
    assert!(profile.rule_providers.is_empty());
    assert_eq!(profile.groups.len(), 1);
    assert_eq!(profile.groups[0].kind, GroupKind::Select);
    let node = profile.find_node("Documentation-only SOCKS").unwrap();
    assert_eq!(node.server, "192.0.2.10");
    assert!(matches!(
        &node.settings,
        OutboundSettings::Socks {
            username: None,
            password: None,
            ..
        }
    ));
    let trace = crate::trace_offline(
        "clash",
        DUMMY_PROFILE.as_bytes(),
        &cn_rules::Query {
            domain: Some("example.test"),
            ..Default::default()
        },
    );
    assert_eq!(trace["status"], "ok");
    assert_eq!(trace["final_action"], "reject");
    assert_eq!(
        ManagedConfigStore::open(dir.path())
            .unwrap()
            .snapshot()
            .revision(),
        snapshot.revision()
    );
}

#[test]
fn initialization_never_overwrites_existing_valid_or_invalid_bytes() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        ManagedConfigStore::open(dir.path()),
        Err(ManagedConfigError::Missing)
    ));
    let path = dir.path().join(SETTINGS_FILE);
    let original = b"  {\n\"schema_version\":1,\"profile\":{\"format\":\"clash\",\"source_utf8\":\"mode: direct\"}}\n ";
    fs::write(&path, original).unwrap();
    let store = ManagedConfigStore::open_or_initialize(dir.path()).unwrap();
    assert_eq!(
        store.snapshot().effective_profile().mode,
        RoutingMode::Direct
    );
    assert_eq!(store.snapshot().settings().appearance, Appearance::System);
    assert!(!store.snapshot().settings().desired_tunnel_running);
    assert_eq!(fs::read(&path).unwrap().as_slice(), original);
    assert!(!dir.path().join(LOCK_FILE).exists());

    let half_edit = b"{\"schema_version\":1,";
    fs::write(&path, half_edit).unwrap();
    assert!(matches!(
        ManagedConfigStore::open_or_initialize(dir.path()),
        Err(ManagedConfigError::InvalidEnvelope { .. })
    ));
    assert_eq!(fs::read(&path).unwrap().as_slice(), half_edit);
}

#[test]
fn same_mtime_and_size_changes_are_observed_by_digest() {
    let (_dir, mut store) = seeded();
    let original_revision = store.snapshot().revision().to_owned();
    let path = store.path();
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    let mut same_size = fs::read(&path).unwrap();
    *same_size.last_mut().unwrap() = b' ';
    fs::write(&path, &same_size).unwrap();
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(FileTimes::new().set_modified(modified))
        .unwrap();
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
    assert_eq!(store.observe().unwrap(), Observation::Updated);
    assert_ne!(store.snapshot().revision(), original_revision);
    assert_eq!(store.snapshot().revision(), revision(&same_size));
    assert_eq!(store.observe().unwrap(), Observation::Unchanged);
}

#[test]
fn retains_snapshot_through_partial_invalid_and_missing_external_edits() {
    let (_dir, mut store) = seeded();
    let path = store.path();
    let original = store.snapshot().revision().to_owned();
    let mut edit = store.snapshot().settings().clone();
    let half_edit = b"{\"schema_version\":1,\"profile\":";
    fs::write(&path, half_edit).unwrap();
    assert!(matches!(
        store.observe(),
        Err(ManagedConfigError::InvalidEnvelope { .. })
    ));
    assert!(matches!(
        store.save(&original, edit.clone()),
        Err(ManagedConfigError::Conflict)
    ));
    assert_eq!(fs::read(&path).unwrap().as_slice(), half_edit);
    assert_eq!(store.snapshot().revision(), original);

    edit.profile.source_utf8 = "not a valid Clash profile".into();
    fs::write(&path, encode(&edit).unwrap()).unwrap();
    assert!(matches!(
        store.observe(),
        Err(ManagedConfigError::InvalidProfile)
    ));
    fs::write(&path, br#"{"schema_version":2,"future":true}"#).unwrap();
    assert!(matches!(
        store.observe(),
        Err(ManagedConfigError::UnsupportedVersion(2))
    ));
    fs::remove_file(&path).unwrap();
    assert!(matches!(store.observe(), Err(ManagedConfigError::Missing)));
    assert_eq!(store.snapshot().revision(), original);
    assert_eq!(
        store.snapshot().settings().profile.source_utf8,
        DUMMY_PROFILE
    );

    edit.profile.source_utf8 = DUMMY_PROFILE.into();
    edit.appearance = Appearance::Dark;
    edit.desired_tunnel_running = true;
    fs::write(&path, encode(&edit).unwrap()).unwrap();
    assert_eq!(store.observe().unwrap(), Observation::Updated);
    assert_eq!(store.snapshot().settings().appearance, Appearance::Dark);
    assert!(store.snapshot().settings().desired_tunnel_running);
}

#[test]
fn gui_save_updates_other_store_and_refuses_stale_revision() {
    let (dir, mut first) = seeded();
    let mut second = ManagedConfigStore::open(dir.path()).unwrap();
    let base = first.snapshot().revision().to_owned();
    let mut change = first.snapshot().settings().clone();
    change.appearance = Appearance::Light;
    let saved_revision = first.save(&base, change).unwrap().revision().to_owned();
    let saved_bytes = fs::read(first.path()).unwrap();
    assert_ne!(saved_revision, base);
    assert_eq!(saved_revision, revision(&saved_bytes));

    let mut stale = second.snapshot().settings().clone();
    stale.appearance = Appearance::Dark;
    assert!(matches!(
        second.save(&base, stale),
        Err(ManagedConfigError::Conflict)
    ));
    assert_eq!(second.snapshot().revision(), base);
    assert_eq!(fs::read(first.path()).unwrap(), saved_bytes);
    assert_eq!(second.observe().unwrap(), Observation::Updated);
    assert_eq!(second.snapshot().revision(), saved_revision);
    assert_eq!(second.snapshot().settings().appearance, Appearance::Light);
    assert_eq!(first.observe().unwrap(), Observation::Unchanged);
}

#[test]
fn round_trips_exact_imported_source_and_applies_only_typed_overrides() {
    let (dir, mut store) = seeded();
    for (format, text) in [
        (ProfileFormat::Clash, "# Demo\r\nmode: direct\r\n"),
        (
            ProfileFormat::SingBox,
            " {\n  \"outbounds\":[{\"type\":\"direct\",\"tag\":\"DIRECT\"}]} \n",
        ),
        (ProfileFormat::Surge, "; Demo\r\n[Rule]\r\nMATCH,DIRECT\r\n"),
    ] {
        let edit = ManagedConfig::new(ManagedProfile {
            format,
            source_utf8: text.into(),
        });
        let base = store.snapshot().revision().to_owned();
        store.save(&base, edit).unwrap();
        let reopened = ManagedConfigStore::open(dir.path()).unwrap();
        let profile = &reopened.snapshot().settings().profile;
        assert_eq!(profile.format, format);
        assert_eq!(profile.source_utf8.as_bytes(), text.as_bytes());
        if format == ProfileFormat::Clash {
            assert_eq!(
                reopened.snapshot().effective_profile().mode,
                RoutingMode::Direct
            );
        }
    }
    let base = store.snapshot().revision().to_owned();
    let mut edit = ManagedConfig::default();
    edit.routing_mode = Some(RoutingMode::Global);
    edit.manual_group_picks
        .insert("Demo".into(), "Documentation-only SOCKS".into());
    let updated = store.save(&base, edit).unwrap();
    assert_eq!(updated.settings().profile.source_utf8, DUMMY_PROFILE);
    assert_eq!(updated.effective_profile().mode, RoutingMode::Global);
    assert_eq!(
        updated.effective_profile().groups[0].selected.as_deref(),
        Some("Documentation-only SOCKS")
    );
}

#[test]
fn invalid_candidate_and_busy_writer_leave_original_untouched() {
    let (dir, mut store) = seeded();
    let path = store.path();
    let original = fs::read(&path).unwrap();
    let base = store.snapshot().revision().to_owned();
    for (group, node, group_kind) in [
        ("Demo", "missing", "select"),
        ("missing", "REJECT", "select"),
        ("Demo", "REJECT", "url-test"),
    ] {
        let mut change = store.snapshot().settings().clone();
        change.profile.source_utf8 =
            DUMMY_PROFILE.replace("type: select", &format!("type: {group_kind}"));
        change.manual_group_picks.insert(group.into(), node.into());
        assert!(matches!(
            store.save(&base, change),
            Err(ManagedConfigError::InvalidGroupPick)
        ));
    }
    let lock = writer_lock(dir.path()).unwrap();
    let mut change = store.snapshot().settings().clone();
    change.appearance = Appearance::Dark;
    assert!(matches!(
        store.save(&base, change.clone()),
        Err(ManagedConfigError::Busy)
    ));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(store.snapshot().revision(), base);
    drop(lock);
    store.save(&base, change).unwrap();
}

#[test]
fn bounds_file_reads_and_gui_encoding() {
    let (_dir, mut store) = seeded();
    let path = store.path();
    let base = store.snapshot().revision().to_owned();
    let original = fs::read(&path).unwrap();
    let mut oversized = ManagedConfig::default();
    oversized.profile.source_utf8 = "x".repeat(MAX_PROFILE_BYTES + 1);
    assert!(matches!(
        store.save(&base, oversized),
        Err(ManagedConfigError::ProfileTooLarge)
    ));
    let mut large_when_escaped = ManagedConfig::default();
    large_when_escaped.profile.source_utf8 = "\0".repeat(MAX_PROFILE_BYTES / 2 + 1);
    assert!(matches!(
        store.save(&base, large_when_escaped),
        Err(ManagedConfigError::TooLarge)
    ));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(store.snapshot().revision(), base);

    let mut exact_limit = original;
    exact_limit.resize(MAX_MANAGED_CONFIG_BYTES, b' ');
    fs::write(&path, &exact_limit).unwrap();
    assert_eq!(store.observe().unwrap(), Observation::Updated);
    let at_limit = store.snapshot().revision().to_owned();
    File::options()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b" ")
        .unwrap();
    assert!(matches!(store.observe(), Err(ManagedConfigError::TooLarge)));
    assert_eq!(store.snapshot().revision(), at_limit);

    // An unbounded stream simulates a file that can grow after stat.
    assert!(matches!(
        read_bounded(io::repeat(b' ')),
        Err(ManagedConfigError::TooLarge)
    ));
}

#[cfg(unix)]
#[test]
fn dangling_settings_symlink_is_not_treated_as_absence() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("absent");
    let path = dir.path().join(SETTINGS_FILE);
    std::os::unix::fs::symlink(&target, &path).unwrap();
    assert!(matches!(
        ManagedConfigStore::open_or_initialize(dir.path()),
        Err(ManagedConfigError::NotRegularFile)
    ));
    assert_eq!(fs::read_link(path).unwrap(), target);
    assert!(!target.exists());
}

#[cfg(windows)]
#[test]
fn windows_replacement_failure_preserves_destination_and_snapshot() {
    use std::os::windows::fs::OpenOptionsExt;

    let (_dir, mut store) = seeded();
    let path = store.path();
    let base = store.snapshot().revision().to_owned();
    let original = fs::read(&path).unwrap();
    let permit_read_deny_delete = OpenOptions::new()
        .read(true)
        .share_mode(1) // FILE_SHARE_READ only
        .open(&path)
        .unwrap();
    assert_eq!(read_config(&path).unwrap().unwrap(), original);
    let mut change = store.snapshot().settings().clone();
    change.appearance = Appearance::Dark;
    assert!(matches!(
        store.save(&base, change.clone()),
        Err(ManagedConfigError::Io(_))
    ));
    drop(permit_read_deny_delete);
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(store.snapshot().revision(), base);
    store.save(&base, change).unwrap();
}
