use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    os::unix::fs::PermissionsExt as _,
    sync::{Barrier, Mutex},
    thread,
};

use obsr_scratch::{
    admission::KATA_RUNTIME,
    kata::{Process, Session},
    ledger::{Allocation, Device, Ledger, Phase, Target},
    protocol::{Bytes, Error, Id, Release, Reserve, Role},
    volume::Geometry,
};

const FIRST: &str = include_str!("vectors/v1/reserve-1g.json");
const SECOND: &str = include_str!("vectors/v1/reserve-2g.json");
const UNALIGNED: &str = include_str!("vectors/v1/reserve-unaligned.json");
const RELEASE: &str = include_str!("vectors/v1/release.json");
const VG_UUID: &str = "000000-0000-0000-0000-0000-0000-000000";
const EXTENT: u64 = 4 << 20;

fn geometry(bytes: u64) -> Geometry {
    Geometry {
        length: bytes + 3 * EXTENT,
        advertised_blocks: bytes / 4096,
        free_blocks: bytes / 4096 - 64,
        inodes: 65_536,
        journal_blocks: 1024,
    }
}

fn allocation(request: &Reserve) -> Result<Allocation, Error> {
    Allocation::new(
        VG_UUID,
        EXTENT,
        Role::ALL.map(|role| geometry(request.bytes(role))),
    )
}

fn state_dir() -> io::Result<tempfile::TempDir> {
    let temp = tempfile::tempdir()?;
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(temp)
}

#[test]
fn canonical_wire_types_reject_invalid_and_duplicate_fields() -> anyhow::Result<()> {
    for (wire, expected) in [
        (FIRST, 1 << 30),
        (SECOND, 2 << 30),
        (UNALIGNED, (1 << 30) + 1),
    ] {
        let reserve: Reserve = serde_json::from_str(wire)?;
        assert_eq!(reserve.d, Bytes(expected));
        assert_eq!(
            serde_json::to_value(reserve)?,
            serde_json::from_str::<serde_json::Value>(wire)?
        );
    }
    for replacement in [
        r#""D":1073741824"#,
        r#""D":"01073741824""#,
        r#""D":"-1""#,
        r#""D":"18446744073709551616""#,
        r#""D":"1073741824","D":"1073741824""#,
        r#""D":"1073741824","path":"/dev/mapper/untrusted""#,
    ] {
        assert!(
            serde_json::from_str::<Reserve>(&FIRST.replace(r#""D":"1073741824""#, replacement))
                .is_err(),
            "accepted malformed replacement {replacement}"
        );
    }
    assert!(serde_json::from_str::<Reserve>(&FIRST.replace("0f\"", "0F\"")).is_err());
    Ok(())
}

#[test]
fn two_concurrent_reservations_cannot_each_take_the_last_capacity() -> anyhow::Result<()> {
    let temp = state_dir()?;
    let ledger = Mutex::new(Ledger::open(temp.path())?);
    let race = Barrier::new(2);
    let first: Reserve = serde_json::from_str(FIRST)?;
    let second: Reserve = serde_json::from_str(SECOND)?;
    let first_allocation = allocation(&first)?;
    let second_allocation = allocation(&second)?;
    let capacity = second_allocation.charge()?;
    thread::scope(|scope| -> anyhow::Result<()> {
        let reserve = |request, allocation| {
            race.wait();
            ledger
                .lock()
                .map_err(|_| Error::Unavailable)?
                .reserve(request, "boot", 1, allocation, capacity)
        };
        let one = scope.spawn(move || reserve(first, first_allocation));
        let two = reserve(second, second_allocation);
        let one = one
            .join()
            .map_err(|_| io::Error::other("reservation thread panicked"))?;
        assert!(matches!(
            (one, two),
            (Ok(_), Err(Error::Capacity)) | (Err(Error::Capacity), Ok(_))
        ));
        Ok(())
    })
}

#[test]
fn durable_evidence_permits_one_start_and_capacity_stays_charged_until_erased() -> anyhow::Result<()>
{
    let temp = state_dir()?;
    let request: Reserve = serde_json::from_str(FIRST)?;
    let second: Reserve = serde_json::from_str(SECOND)?;
    let release: Release = serde_json::from_str(RELEASE)?;
    let mut db = Ledger::open(temp.path())?;
    let capacity = allocation(&second)?.charge()?;
    let id = db.reserve(request.clone(), "boot", 1, allocation(&request)?, capacity)?;
    assert_eq!(
        db.reserve(request.clone(), "boot", 1, allocation(&request)?, capacity),
        Ok(id)
    );
    assert_eq!(
        db.reserve(second.clone(), "boot", 1, allocation(&second)?, capacity),
        Err(Error::Capacity)
    );
    assert_eq!(
        db.change(id, |r| r.release(&release, 1, "boot")),
        Err(Error::Conflict)
    );
    db.change(id, |r| {
        r.job_uid = Some(release.job_uid.clone());
        r.pod = Some((release.pod_uid.clone(), "rpm-example-xyz".into()));
        r.revision = Some(release.evidence_revision);
        r.phase = Phase::Published;
        Ok(())
    })?;
    let mut wrong = release.clone();
    wrong.pod_uid.push('x');
    assert_eq!(
        db.change(id, |r| r.release(&wrong, 1, "boot")),
        Err(Error::Conflict)
    );
    wrong = release.clone();
    wrong.evidence_revision = Id::new_random();
    assert_eq!(
        db.change(id, |r| r.release(&wrong, 1, "boot")),
        Err(Error::Conflict)
    );
    assert_eq!(
        db.change(id, |r| r.release(&release, request.expiry.0, "boot")),
        Err(Error::Expired)
    );
    assert_eq!(
        db.change(id, |r| r.release(&release, 1, "new-boot")),
        Err(Error::Conflict)
    );
    db.change(id, |r| r.release(&release, 1, "boot"))?;
    db.change(id, |r| r.consume(release.evidence_revision, 1, "boot"))?;
    drop(db);
    let mut db = Ledger::open(temp.path())?;
    db.change(id, |r| r.release(&release, 1, "boot"))?;
    assert_eq!(
        db.change(id, |r| r.consume(release.evidence_revision, 1, "boot")),
        Err(Error::Conflict)
    );
    db.change(id, |r| {
        r.phase = Phase::Revoking;
        Ok(())
    })?;
    assert_eq!(
        db.change(id, |r| r.release(&release, 1, "boot")),
        Err(Error::Conflict)
    );
    assert_eq!(
        db.reserve(second.clone(), "boot", 1, allocation(&second)?, capacity),
        Err(Error::Capacity)
    );
    db.change(id, |r| {
        r.phase = Phase::Erased;
        Ok(())
    })?;
    assert_eq!(
        db.reserve(
            request.clone(),
            "new-boot",
            request.expiry.0,
            allocation(&request)?,
            capacity,
        ),
        Ok(id)
    );
    let mut changed = request;
    changed.d = Bytes(2 << 30);
    assert_eq!(
        db.reserve(changed.clone(), "boot", 1, allocation(&changed)?, capacity),
        Err(Error::Conflict)
    );
    let second_allocation = allocation(&second)?;
    assert_ne!(
        db.reserve(second, "boot", 1, second_allocation, capacity)?,
        id
    );
    Ok(())
}

#[test]
fn partial_publish_recovery_keeps_the_first_pod_across_all_roles() -> anyhow::Result<()> {
    let temp = state_dir()?;
    let mut db = Ledger::open(temp.path())?;
    let request = serde_json::from_str(FIRST)?;
    let allocation = allocation(&request)?;
    let capacity = allocation.charge()?;
    let id = db.reserve(request, "boot", 1, allocation, capacity)?;
    let target = |name: &str| Target {
        volume_id: name.into(),
        path: format!("/kubelet/pod/volumes/{name}/mount").into(),
    };
    let first = ("pod-first".into(), "rpm-example-first".into());
    db.change(id, |a| {
        a.job_uid = Some("job-uid".into());
        a.bind(Role::I, first.clone(), target("fetch"))
    })?;
    drop(db);
    let mut db = Ledger::open(temp.path())?;
    let replacement = ("pod-replaced".into(), "rpm-example-replaced".into());
    assert_eq!(
        db.change(id, |a| a.bind(Role::D, replacement, target("work"))),
        Err(Error::Conflict)
    );
    assert_eq!(
        db.change(id, |a| a.bind(Role::I, first.clone(), target("other"))),
        Err(Error::Conflict)
    );
    db.change(id, |a| a.bind(Role::I, first.clone(), target("fetch")))?;
    db.change(id, |a| a.bind(Role::D, first, target("work")))?;
    assert_eq!(db.get(id)?.targets.get(&Role::I), Some(&target("fetch")));
    Ok(())
}

#[test]
fn kata_attachment_and_start_deadline_survive_node_restart() -> anyhow::Result<()> {
    let temp = state_dir()?;
    let mut request: Reserve = serde_json::from_str(FIRST)?;
    request.runtime = KATA_RUNTIME.into();
    let release: Release = serde_json::from_str(RELEASE)?;
    let alloc = allocation(&request)?;
    let capacity = alloc.charge()?;
    let mut db = Ledger::open(temp.path())?;
    let id = db.reserve(request, "boot", 1, alloc, capacity)?;
    let process = Process::identify(std::process::id())?;
    db.change(id, |a| {
        a.job_uid = Some(release.job_uid.clone());
        a.pod = Some((release.pod_uid.clone(), "rpm-example-kata".into()));
        a.revision = Some(release.evidence_revision);
        a.phase = Phase::Published;
        a.kata = Some(Session {
            sandbox_id: "b".repeat(64),
            vm: process,
            shim: process,
            claims: BTreeSet::from(Role::ALL),
            start_deadline: Some(10),
        });
        Ok(())
    })?;
    db.change(id, |a| a.release(&release, 9, "boot"))?;
    drop(db);

    let mut db = Ledger::open(temp.path())?;
    let session = db.get(id)?.kata.as_ref().ok_or(Error::Conflict)?;
    assert_eq!(session.vm, process);
    assert_eq!(session.claims, BTreeSet::from(Role::ALL));
    assert_eq!(
        db.change(id, |a| a.consume(release.evidence_revision, 10, "boot")),
        Err(Error::Expired)
    );
    assert!(!db.get(id)?.consumed);
    db.change(id, |a| {
        a.phase = Phase::Revoking;
        Ok(())
    })?;
    assert_eq!(
        db.change(id, |a| a.consume(release.evidence_revision, 9, "boot")),
        Err(Error::Conflict)
    );
    Ok(())
}

#[test]
fn restart_reconciles_pinned_layout_before_and_after_partial_provision() -> anyhow::Result<()> {
    let temp = state_dir()?;
    let request: Reserve = serde_json::from_str(SECOND)?;
    let next: Reserve = serde_json::from_str(FIRST)?;
    let intended = allocation(&request)?;
    let capacity = intended.charge()?;
    let configured: BTreeMap<_, _> = Role::ALL
        .map(|role| (request.bytes(role), intended.geometry(role)))
        .into_iter()
        .collect();
    let mut db = Ledger::open(temp.path())?;
    let id = db.reserve(request.clone(), "boot", 1, intended.clone(), capacity)?;
    drop(db);

    let mut db = Ledger::open(temp.path())?;
    db.validate_storage(VG_UUID, EXTENT, &configured, &[])?;
    assert_eq!(
        db.reserve(next.clone(), "boot", 1, allocation(&next)?, capacity),
        Err(Error::Capacity)
    );

    let altered = Geometry {
        free_blocks: intended.geometry(Role::D).free_blocks - 1,
        ..intended.geometry(Role::D)
    };
    let mut changed = configured.clone();
    changed.insert(request.d.0, altered);
    assert_eq!(
        db.validate_storage(VG_UUID, EXTENT, &changed, &[]),
        Err(Error::Unavailable),
        "same charge with a different filesystem layout"
    );
    let grown = Geometry {
        length: intended.geometry(Role::D).length + EXTENT,
        ..intended.geometry(Role::D)
    };
    let mut grown_config = configured.clone();
    grown_config.insert(request.d.0, grown);
    assert_eq!(
        db.validate_storage(VG_UUID, EXTENT, &grown_config, &[]),
        Err(Error::Unavailable),
        "a longer calibration cannot spend more extents than the reservation"
    );
    assert_eq!(
        db.validate_storage(VG_UUID, EXTENT / 2, &configured, &[]),
        Err(Error::Unavailable),
        "different extent size even though all role lengths are aligned to both"
    );
    assert_eq!(
        db.validate_storage("different-vg", EXTENT, &configured, &[]),
        Err(Error::Unavailable)
    );

    let d = intended.geometry(Role::D);
    let d_bytes = intended.role_charge(Role::D)?;
    let realized = [(id, Role::D, d_bytes, d)];
    assert_eq!(
        db.validate_storage(VG_UUID, EXTENT, &configured, &realized),
        Err(Error::Unavailable),
        "LV without a write-ahead target"
    );
    db.change(id, |record| {
        record.job_uid = Some("job-uid".into());
        record.bind(
            Role::D,
            ("pod-uid".into(), "build-pod".into()),
            Target {
                volume_id: "work".into(),
                path: "/kubelet/pod/volumes/work/mount".into(),
            },
        )
    })?;
    drop(db);

    let mut db = Ledger::open(temp.path())?;
    db.validate_storage(VG_UUID, EXTENT, &configured, &[])?;
    db.validate_storage(VG_UUID, EXTENT, &configured, &realized)?;
    assert_eq!(
        db.validate_storage(VG_UUID, EXTENT, &grown_config, &realized),
        Err(Error::Unavailable),
        "a partially fulfilled reservation cannot switch calibrations"
    );
    assert_eq!(
        db.validate_storage(
            VG_UUID,
            EXTENT,
            &configured,
            &[(id, Role::D, d_bytes, altered)],
        ),
        Err(Error::Unavailable)
    );
    assert_eq!(
        db.validate_storage(
            VG_UUID,
            EXTENT,
            &configured,
            &[(id, Role::D, d_bytes + EXTENT, d)],
        ),
        Err(Error::Unavailable)
    );
    assert_eq!(
        db.reserve(next.clone(), "boot", 1, allocation(&next)?, capacity),
        Err(Error::Capacity),
        "partial provisioning must not release any reserved bytes"
    );

    db.change(id, |record| {
        record.devices.insert(
            Role::D,
            Device {
                lv_uuid: "lv-uuid".into(),
                fs_uuid: "fs-uuid".into(),
                major: 1,
                minor: 2,
                length: d.length,
                free_blocks: d.free_blocks,
            },
        );
        Ok(())
    })?;
    drop(db);

    let mut db = Ledger::open(temp.path())?;
    db.validate_storage(VG_UUID, EXTENT, &configured, &realized)?;
    assert_eq!(
        db.validate_storage(VG_UUID, EXTENT, &configured, &[]),
        Err(Error::Unavailable),
        "a previously published LV cannot disappear before revocation"
    );
    db.change(id, |record| {
        record.phase = Phase::Revoking;
        Ok(())
    })?;
    db.validate_storage(VG_UUID, EXTENT, &configured, &[])?;
    Ok(())
}

#[test]
fn ledgers_without_durable_allocations_fail_closed_on_restart() -> anyhow::Result<()> {
    let temp = state_dir()?;
    let request: Reserve = serde_json::from_str(FIRST)?;
    let mut db = Ledger::open(temp.path())?;
    let allocation = allocation(&request)?;
    let charge = allocation.charge()?;
    let id = db.reserve(request, "boot", 1, allocation, charge)?;
    drop(db);

    let path = temp.path().join(format!("{id}.json"));
    let mut record: serde_json::Value = serde_json::from_reader(std::fs::File::open(&path)?)?;
    let fields = record
        .as_object_mut()
        .expect("durable record is a JSON object");
    fields.remove("allocation");
    fields.insert("charge".into(), charge.into());
    serde_json::to_writer(std::fs::File::create(&path)?, &record)?;
    assert!(Ledger::open(temp.path()).is_err());
    Ok(())
}
