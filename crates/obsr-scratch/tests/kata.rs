use std::{collections::BTreeSet, path::Path};

use anyhow::{Result, bail};
use obsr_scratch::{
    kata::{Disk, Mount, Process, Request, valid_sandbox},
    protocol::Error,
};
use serde_json::{Value, json};

const GATE: &str = include_str!("vectors/v1/kata-gate.json");

#[test]
fn requires_a_complete_fixed_width_observation() -> Result<()> {
    let Request::Gate(valid) = serde_json::from_str(GATE)? else {
        bail!("expected gate observation");
    };
    assert!(valid_sandbox(&valid.sandbox_id));
    assert!(!valid_sandbox(&valid.sandbox_id.to_uppercase()));

    let mut request: Value = serde_json::from_str(GATE)?;
    request["op"] = json!("start");
    assert!(matches!(
        serde_json::from_value(request.clone())?,
        Request::Start(_)
    ));
    request["device"] = json!("/dev/dm-1");
    assert!(serde_json::from_value::<Request>(request.clone()).is_err());
    request.as_object_mut().unwrap().remove("device");
    request["mounts"].as_array_mut().unwrap().pop();
    assert!(serde_json::from_value::<Request>(request).is_err());
    Ok(())
}

#[test]
fn qmp_and_guest_must_match_the_same_bounded_role() -> Result<()> {
    let request: Value = serde_json::from_str(GATE)?;
    let input = &request["mounts"][1];
    let disk = Disk {
        device: "/dev/dm-12".into(),
        serial: "d7a52d064c47714d66ae".into(),
        fs_uuid: "bed1c6ea-2880-4717-baff-8274ec54bfb6".into(),
        device_bytes: 1_107_296_256,
        usable_bytes: 1_073_741_824,
    };
    let target = Path::new(
        "/var/lib/kubelet/pods/4fb9ae6b-cd6b-4b4e-865f-b2fff276ba60/volumes/kubernetes.io~csi/input/mount",
    );
    let mount: Mount = serde_json::from_value(input.clone())?;
    assert_eq!(mount.verify(&disk, target, true), Ok(()));
    for (field, wrong) in [
        ("target", json!("/foreign/pod/input")),
        ("role", json!("work")),
        ("device", json!("/dev/dm-11")),
        ("serial", json!("wrong-host-serial")),
        ("guest_serial", json!("wrong-guest-serial")),
        ("guest_fs_uuid", json!("foreign-ext4")),
        ("device_bytes", json!(0)),
        ("guest_device_bytes", json!(0)),
        ("guest_usable_bytes", json!(0)),
        ("guest_mount_id", json!(0)),
        ("guest_path", json!("/work")),
        ("guest_read_only", json!(false)),
    ] {
        let mut request = input.clone();
        request[field] = wrong;
        let mount: Mount = serde_json::from_value(request)?;
        assert_eq!(
            mount.verify(&disk, target, true),
            Err(Error::Conflict),
            "{field}"
        );
    }
    Ok(())
}

#[test]
fn a_live_process_does_not_prove_qemu_or_an_open_mapping() -> Result<()> {
    let pid = std::process::id();
    let process = Process::identify(pid)?;
    assert!(process.is_alive()?);
    assert_eq!(Process::qemu(pid, process), Err(Error::Conflict));
    assert_eq!(
        process.holds(BTreeSet::from([(u32::MAX, u32::MAX)])),
        Err(Error::Conflict)
    );
    Ok(())
}
