use obsr_db::build::workers::WorkerHardware;
use obsr_model::types::{
    EffectivePolicy, ExecutionClass, IsolationPolicy, ResourceVector, WaitReason,
};
use obsr_proto::worker::v1::{self as wire, Hello};
use obsr_proto::{RESOURCE_PROTOCOL_REVISION, YOCTO_CAPABILITY, YOCTO_PROTOCOL_REVISION};
use proptest::prelude::*;

use super::policy::admit;
use super::{JobLane, execution_class, profile, supports_yocto};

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
