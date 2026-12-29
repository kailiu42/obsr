use std::collections::BTreeMap;

use obsr_db::build::{
    jobs::{CheckFormat, FrozenCheck},
    scheduling::WaitDiagnostic,
    workers::{WorkerHardware, WorkerHello},
};
use obsr_model::types::{
    EffectivePolicy, ExecutionClass, IsolationPolicy, ResourceVector, WaitReason,
};
use obsr_model::xml::BuildInfo;
use obsr_proto::worker::v1::{self as wire, Hello};
use obsr_proto::{
    PROJECT_BOOT_PROTOCOL_REVISION, RESOURCE_PROTOCOL_REVISION, YOCTO_CAPABILITY,
    YOCTO_PROTOCOL_REVISION,
};
use proptest::prelude::*;

use super::policy::{admit, classify_wait};
use super::{JobLane, PackageRoute, RouteError, execution_class, profile, supports_yocto};

fn worker() -> Hello {
    Hello {
        worker_id: "pool/host:1".into(),
        pool: "pool".into(),
        hostarch: "aarch64".into(),
        buildarch: vec!["aarch64".into(), "aarch64_ilp32".into()],
        protocol_revision: 1,
        slots: 1,
        ..Hello::default()
    }
}

#[test]
fn yocto_label_selects_exclusive_lane_but_dispatch_requires_revision_three() {
    let policy = EffectivePolicy {
        capabilities: [YOCTO_CAPABILITY.into()].into(),
        ..EffectivePolicy::default()
    };
    for (revision, typed_supported) in [
        (RESOURCE_PROTOCOL_REVISION, false),
        (YOCTO_PROTOCOL_REVISION, true),
    ] {
        let worker = profile(&Hello {
            protocol_revision: revision,
            execution_class: wire::ExecutionClass::Kvm.into(),
            capabilities: vec![YOCTO_CAPABILITY.into()],
            ..worker()
        })
        .expect("valid worker");
        assert_eq!(
            JobLane::Package.admit(&policy, &worker),
            Err(WaitReason::Capabilities)
        );
        assert_eq!(
            JobLane::Yocto.admit(&policy, &worker).is_ok(),
            typed_supported
        );
        assert_eq!(supports_yocto(&worker), typed_supported);
    }
}

#[test]
fn disabled_checks_explain_why_otherwise_eligible_workers_cannot_claim() {
    let target = "aarch64".parse().expect("valid target arch");
    for (lane, format, capability) in [
        (JobLane::Package, CheckFormat::Rpm, "recipe-check-v1:rpm"),
        (
            JobLane::Package,
            CheckFormat::Debian,
            "recipe-check-v1:debian",
        ),
        (JobLane::Package, CheckFormat::Arch, "recipe-check-v1:arch"),
        (
            JobLane::Package,
            CheckFormat::Alpine,
            "recipe-check-v1:alpine",
        ),
        (JobLane::Yocto, CheckFormat::Yocto, "recipe-check-v1:yocto"),
    ] {
        let mut hello = worker();
        hello.protocol_revision = YOCTO_PROTOCOL_REVISION;
        hello.execution_class = wire::ExecutionClass::Kvm.into();
        if lane == JobLane::Yocto {
            hello.capabilities.push(YOCTO_CAPABILITY.into());
        }
        let classify = |check, hello: &Hello| {
            let worker = profile(hello).expect("valid worker");
            classify_wait(
                (lane, check),
                &target,
                &EffectivePolicy::default(),
                false,
                &BTreeMap::new(),
                &[worker],
                (|_: &WorkerHello| true, |_: &WorkerHello| true),
            )
        };
        assert_eq!(classify(FrozenCheck::Enabled, &hello), None);
        assert_eq!(
            classify(FrozenCheck::Disabled(format), &hello),
            Some(WaitReason::Capabilities.into())
        );
        hello.capabilities.push(capability.into());
        assert_eq!(classify(FrozenCheck::Disabled(format), &hello), None);
    }
}

#[test]
fn native_non_rpm_requires_the_exact_format_and_frozen_bootstrap() {
    let target = "x86_64".parse().expect("valid target arch");
    for (file, kind, binary, repo, suffix, label) in [
        ("sample.dsc", "dsc", "deb", "debian", "deb", "deb"),
        ("PKGBUILD", "arch", "arch", "arch", "pkg.tar.zst", "arch"),
        ("APKBUILD", "apk", "apk", "apk", "apk", "apk"),
    ] {
        let digest = "a".repeat(64);
        let pin = format!(r#"annotation="obsr-bootstrap-sha256:{digest}""#);
        let binary_arch = if binary == "deb" { "amd64" } else { "x86_64" };
        let info = |file: &str, binary: &str, pin: &str| {
            BuildInfo::from_job_xml(&format!(
                r#"<buildinfo><arch>x86_64</arch><file>{file}</file><config>Type: {kind}
Binarytype: {binary}
Repotype: {repo}
</config><path project="Toolchain" repository="standard"/>
<bdep name="kernel-obs-build" vminstall="1" arch="{binary_arch}" repoarch="x86_64" version="1"
 project="Toolchain" repository="standard" package="kernel-obs-build"
 binary="kernel-obs-build-1.{suffix}" hdrmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {pin}/>
</buildinfo>"#,
            ))
            .expect("valid buildinfo")
        };
        let cap = format!("native-kvm-{label}-v1");
        let mut hello = Hello {
            hostarch: "x86_64".into(),
            buildarch: vec!["x86_64".into()],
            execution_class: wire::ExecutionClass::Kvm.into(),
            protocol_revision: PROJECT_BOOT_PROTOCOL_REVISION,
            capabilities: vec![cap.clone()],
            ..worker()
        };
        let valid = PackageRoute::from_info(&info(file, binary, &pin), &target);
        let route = |payload: &PackageRoute, hello: &Hello, requires_kvm| {
            payload.native_boot(
                &target,
                requires_kvm,
                &profile(hello).expect("valid worker"),
            )
        };
        assert_eq!(route(&valid, &hello, true), Ok(true), "{label}");
        assert_eq!(
            route(
                &PackageRoute::from_info(&info(file, binary, ""), &target),
                &hello,
                true,
            ),
            Err(RouteError::UnfrozenBootstrap),
            "{label}",
        );
        for malformed in [info("other.spec", binary, &pin), info(file, "rpm", &pin)] {
            assert_eq!(
                route(&PackageRoute::from_info(&malformed, &target), &hello, true),
                Err(RouteError::Unsupported),
                "{label}",
            );
        }
        hello.capabilities = vec!["native-kvm-rpm-v1".into()];
        assert_eq!(route(&valid, &hello, false), Err(RouteError::Unsupported));
        hello.capabilities = vec![cap];
        hello.protocol_revision = RESOURCE_PROTOCOL_REVISION;
        assert_eq!(route(&valid, &hello, false), Err(RouteError::Unsupported));
        hello.protocol_revision = PROJECT_BOOT_PROTOCOL_REVISION;
        hello.hostarch = "aarch64".into();
        assert_eq!(route(&valid, &hello, false), Err(RouteError::Unsupported));
        hello.hostarch = "x86_64".into();
        hello.execution_class = wire::ExecutionClass::Container.into();
        assert_eq!(route(&valid, &hello, true), Err(RouteError::Unsupported));
        assert_eq!(route(&valid, &hello, false), Ok(false));
    }
}

#[test]
fn hello_orders_distinct_advertised_build_arches() {
    let mut hello = worker();
    hello.buildarch = ["aarch64_ilp32", "aarch64", "aarch64_ilp32", "armv7l"]
        .map(str::to_owned)
        .into();
    let worker = profile(&hello).expect("valid worker hello");
    let arches: Vec<_> = worker
        .build_arches
        .iter()
        .map(|arch| arch.as_str())
        .collect();
    assert_eq!(arches, ["aarch64", "aarch64_ilp32", "armv7l"]);
}

#[test]
fn hello_treats_oversized_resource_bytes_as_unknown() {
    const LIMIT: u64 = 1 << 50;

    let mut hello = Hello {
        protocol_revision: 2,
        execution_class: wire::ExecutionClass::Kvm as i32,
        hardware: Some(wire::Hardware {
            cpu_flags: vec!["aes".into()],
            processors: 8,
            jobs: 4,
            nativeonly: true,
            ..wire::Hardware::default()
        }),
        capacity: Some(wire::ResourceVector {
            cpu_millis: 6_000,
            ..wire::ResourceVector::default()
        }),
        ..worker()
    };
    for (bytes, expected) in [(LIMIT, LIMIT), (LIMIT + 1, 0), (u64::MAX, 0)] {
        let hardware = hello.hardware.as_mut().expect("fixture hardware");
        hardware.memory = bytes;
        hardware.swap = bytes;
        hardware.disk = bytes;
        let capacity = hello.capacity.as_mut().expect("fixture capacity");
        capacity.memory_bytes = bytes;
        capacity.disk_bytes = bytes;

        let actual = profile(&hello).expect("worker remains eligible");
        assert_eq!(
            actual.hardware,
            Some(WorkerHardware {
                cpu_flags: vec!["aes".into()],
                processors: 8,
                jobs: 4,
                memory: expected,
                swap: expected,
                disk: expected,
                nativeonly: true,
            }),
            "hardware bytes {bytes}"
        );
        assert_eq!(
            actual.capacity,
            Some(ResourceVector {
                cpu_millis: 6_000,
                memory_bytes: expected,
                disk_bytes: expected,
            }),
            "capacity bytes {bytes}"
        );
        assert_eq!(actual.execution_class, Some(ExecutionClass::Kvm));
    }
}

#[test]
fn hello_treats_oversized_hardware_jobs_as_unknown() {
    const LIMIT: u32 = 65_536;

    let mut hello = Hello {
        slots: 2,
        hardware: Some(wire::Hardware {
            cpu_flags: vec!["aes".into()],
            processors: 8,
            memory: 8 << 30,
            swap: 2 << 30,
            disk: 32 << 30,
            nativeonly: true,
            ..wire::Hardware::default()
        }),
        ..worker()
    };
    for (jobs, expected) in [(LIMIT, LIMIT), (LIMIT + 1, 0), (u32::MAX, 0)] {
        hello.hardware.as_mut().expect("fixture hardware").jobs = jobs;
        let actual = profile(&hello).expect("worker remains eligible");
        assert_eq!(
            actual.hardware,
            Some(WorkerHardware {
                cpu_flags: vec!["aes".into()],
                processors: 8,
                jobs: expected,
                memory: 8 << 30,
                swap: 2 << 30,
                disk: 32 << 30,
                nativeonly: true,
            }),
            "hardware jobs {jobs}"
        );
        assert_eq!(actual.slots, 2);
    }
}

#[test]
fn invalid_worker_identity_capacity_architecture_and_revision_are_ineligible() {
    for value in ["/host".to_owned(), "wörker".to_owned(), "a".repeat(129)] {
        assert!(
            profile(&Hello {
                worker_id: value,
                ..worker()
            })
            .is_none()
        );
    }
    for hello in [
        Hello {
            buildarch: Vec::new(),
            ..worker()
        },
        Hello {
            buildarch: vec![".".into()],
            ..worker()
        },
        Hello {
            slots: 0,
            ..worker()
        },
        Hello {
            protocol_revision: 0,
            ..worker()
        },
    ] {
        assert!(profile(&hello).is_none());
    }
}

#[test]
fn only_legacy_workers_can_use_sandbox_as_isolation_evidence() {
    let mut hello = worker();
    hello.sandbox = "kvm".into();
    hello.execution_class = wire::ExecutionClass::Container as i32;
    hello.capabilities = vec!["gpu".into()];
    let legacy = profile(&hello).expect("legacy worker");
    assert_eq!(execution_class(&legacy), ExecutionClass::Kvm);
    assert!(legacy.capabilities.is_empty());
    hello.protocol_revision = 2;
    for class in [0, wire::ExecutionClass::Container as i32, i32::MAX] {
        hello.execution_class = class;
        let worker = profile(&hello).expect("rev 2 worker");
        assert_eq!(
            admit(&EffectivePolicy::default(), &worker),
            Err(WaitReason::Isolation)
        );
        assert!(worker.capabilities.contains("gpu"));
    }
    hello.execution_class = wire::ExecutionClass::Kata as i32;
    let kata = profile(&hello).expect("Kata worker");
    assert!(admit(&EffectivePolicy::default(), &kata).is_ok());
    assert_eq!(
        admit(
            &EffectivePolicy {
                isolation_policy: IsolationPolicy::Kvm,
                ..EffectivePolicy::default()
            },
            &kata
        ),
        Err(WaitReason::Isolation)
    );
}

proptest! {
    #[test]
    fn badhost_requires_a_nonempty_set_of_eligible_workers_all_excluded(
        candidates in prop::collection::vec(
            (any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>()),
            0..32,
        ),
        yocto in any::<bool>(),
        domain_full in any::<bool>(),
    ) {
        let lane = if yocto { JobLane::Yocto } else { JobLane::Package };
        let target = "aarch64".parse().expect("valid arch");
        let policy = EffectivePolicy {
            isolation_policy: IsolationPolicy::Kvm,
            worker_pool: Some("pool".into()),
            ..EffectivePolicy::default()
        };
        let mut workers = Vec::new();
        let mut exclusions = BTreeMap::new();
        let mut eligible = BTreeMap::new();
        let mut found_available = false;
        for (index, (arch, pool, kvm, yocto_worker, fits, blocked)) in candidates.into_iter().enumerate() {
            let worker_id = format!("worker-{index}");
            let generation = index as i64 + 1;
            workers.push(profile(&Hello {
                worker_id: worker_id.clone(),
                buildarch: vec![if arch { "aarch64" } else { "x86_64" }.into()],
                pool: if pool { "pool" } else { "other" }.into(),
                protocol_revision: YOCTO_PROTOCOL_REVISION,
                execution_class: if kvm { wire::ExecutionClass::Kvm } else { wire::ExecutionClass::Container }.into(),
                capabilities: if yocto_worker { vec![YOCTO_CAPABILITY.into()] } else { Vec::new() },
                slots: if fits { 2 } else { 1 },
                ..worker()
            }).expect("valid worker"));
            if blocked {
                exclusions.insert(worker_id.clone(), generation);
            }
            if arch && pool && kvm && yocto_worker == yocto && fits {
                eligible.insert(worker_id, generation);
                found_available |= !blocked;
            }
        }
        // Durable exclusions may also belong to workers absent from the online snapshot.
        exclusions.insert("offline".into(), 7);
        let result = classify_wait(
            (lane, FrozenCheck::Enabled),
            &target,
            &policy,
            yocto && domain_full,
            &exclusions,
            &workers,
            (|_: &WorkerHello| true, |worker: &WorkerHello| worker.slots == 2),
        );
        if !eligible.is_empty() && !(yocto && domain_full) {
            let expected = (!found_available).then_some(WaitDiagnostic::Badhost(eligible));
            prop_assert_eq!(result, expected);
        } else {
            prop_assert!(matches!(result, Some(WaitDiagnostic::Other(_))));
        }
    }

    #[test]
    fn tightening_policy_cannot_admit_new_workers(
        wire_class in 0..5i32,
        worker_caps in prop::collection::btree_set("[a-d]", 0..5),
        loose_caps in prop::collection::btree_set("[a-d]", 0..5),
        added_caps in prop::collection::btree_set("[a-d]", 0..5),
        loose_pool in prop::option::of(prop::sample::select(vec!["pool", "other"])),
        added_pool in prop::option::of(prop::sample::select(vec!["pool", "other"])),
        a in 0..3usize,
        b in 0..3usize,
    ) {
        let levels = [IsolationPolicy::Any, IsolationPolicy::Vm, IsolationPolicy::Kvm];
        let worker = profile(&Hello {
            protocol_revision: 2,
            execution_class: wire_class,
            capabilities: worker_caps.into_iter().collect(),
            ..worker()
        }).expect("valid worker");
        let loose = EffectivePolicy {
            isolation_policy: levels[a.min(b)],
            worker_pool: loose_pool.map(str::to_owned),
            capabilities: loose_caps,
            ..EffectivePolicy::default()
        };
        let tight = EffectivePolicy {
            isolation_policy: levels[a.max(b)],
            worker_pool: loose_pool.or(added_pool).map(str::to_owned),
            capabilities: loose.capabilities.union(&added_caps).cloned().collect(),
            ..EffectivePolicy::default()
        };
        prop_assert!(admit(&tight, &worker).is_err() || admit(&loose, &worker).is_ok());
    }
}
