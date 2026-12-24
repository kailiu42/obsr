use std::{
    io,
    sync::{Barrier, Mutex},
    thread,
};

use obsr_scratch::{
    ledger::{Ledger, Phase, Target},
    protocol::{Bytes, Error, Id, Release, Reserve, Role},
};

const FIRST: &str = include_str!("vectors/v1/reserve-1g.json");
const SECOND: &str = include_str!("vectors/v1/reserve-2g.json");
const UNALIGNED: &str = include_str!("vectors/v1/reserve-unaligned.json");
const RELEASE: &str = include_str!("vectors/v1/release.json");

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
    let temp = tempfile::tempdir()?;
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))?;
    let ledger = Mutex::new(Ledger::open(temp.path())?);
    let race = Barrier::new(2);
    let first = serde_json::from_str(FIRST)?;
    let second = serde_json::from_str(SECOND)?;
    thread::scope(|scope| -> anyhow::Result<()> {
        let reserve = |request| {
            race.wait();
            ledger
                .lock()
                .map_err(|_| Error::Unavailable)?
                .reserve(request, "boot", 1, 80, 100)
        };
        let one = scope.spawn(move || reserve(first));
        let two = reserve(second);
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
    let temp = tempfile::tempdir()?;
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))?;
    let request: Reserve = serde_json::from_str(FIRST)?;
    let second: Reserve = serde_json::from_str(SECOND)?;
    let release: Release = serde_json::from_str(RELEASE)?;
    let mut db = Ledger::open(temp.path())?;
    let id = db.reserve(request.clone(), "boot", 1, 90, 100)?;
    assert_eq!(db.reserve(request.clone(), "boot", 1, 90, 100), Ok(id));
    assert_eq!(
        db.reserve(second.clone(), "boot", 1, 90, 100),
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
        db.reserve(second.clone(), "boot", 1, 90, 100),
        Err(Error::Capacity)
    );
    db.change(id, |r| {
        r.phase = Phase::Erased;
        Ok(())
    })?;
    assert_eq!(
        db.reserve(request.clone(), "new-boot", request.expiry.0, 90, 100),
        Ok(id)
    );
    let mut changed = request;
    changed.d = Bytes(2 << 30);
    assert_eq!(
        db.reserve(changed, "boot", 1, 90, 100),
        Err(Error::Conflict)
    );
    assert_ne!(db.reserve(second, "boot", 1, 90, 100)?, id);
    Ok(())
}

#[test]
fn partial_publish_recovery_keeps_the_first_pod_across_all_roles() -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let temp = tempfile::tempdir()?;
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))?;
    let mut db = Ledger::open(temp.path())?;
    let id = db.reserve(serde_json::from_str(FIRST)?, "boot", 1, 90, 100)?;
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
