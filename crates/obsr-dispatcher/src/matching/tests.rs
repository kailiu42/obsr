use obsr_db::build::jobs::Candidate;
use obsr_model::{
    types::JobId,
    xml::constraints::{ConstraintSize, ConstraintSizeUnit},
};
use obsr_proto::worker::v1::{Hardware, Hello};
use proptest::prelude::*;

use super::{Matcher, profile, size::minimum_bytes};

fn worker() -> Hello {
    Hello {
        worker_id: "pool/host:1".into(),
        hostarch: "aarch64".into(),
        buildarch: vec!["aarch64".into(), "aarch64_ilp32".into()],
        protocol_revision: 1,
        slots: 1,
        ..Hello::default()
    }
}

fn candidate(package: &str, xml: String) -> Candidate {
    Candidate {
        id: JobId::new(1),
        repository_id: 1,
        package_name: package.parse().expect("valid test package"),
        constraints: Some(xml),
    }
}

#[test]
fn hello_orders_distinct_advertised_build_arches() {
    let mut hello = worker();
    hello.buildarch = ["aarch64_ilp32", "aarch64", "aarch64_ilp32", "armv7l"]
        .map(str::to_owned)
        .into();
    let profile = profile(&hello).expect("valid worker hello");
    let arches: Vec<_> = profile
        .build_arches
        .iter()
        .map(|arch| arch.as_str())
        .collect();
    assert_eq!(arches, ["aarch64", "aarch64_ilp32", "armv7l"]);
}

#[test]
fn native_only_keeps_advertised_helper_free_alternative() {
    let mut hello = worker();
    hello.hardware = Some(Hardware {
        nativeonly: true,
        ..Hardware::default()
    });
    let worker = profile(&hello).expect("valid native-only worker");
    let ilp32 = "aarch64_ilp32".parse().expect("valid arch");
    let mut candidate = candidate("package", String::new());
    candidate.constraints = None;
    assert!(Matcher::new(&worker, &ilp32, &[]).matches(&candidate));
    let not_advertised = "armv7l".parse().expect("valid arch");
    assert!(!Matcher::new(&worker, &not_advertised, &[]).matches(&candidate));
}

#[test]
fn invalid_worker_identity_capacity_architecture_and_revision_are_ineligible() {
    let worker = worker();
    for (field, hello) in [
        (
            "leading slash",
            Hello {
                worker_id: "/host".into(),
                ..worker.clone()
            },
        ),
        (
            "non-ASCII",
            Hello {
                worker_id: "wörker".into(),
                ..worker.clone()
            },
        ),
        (
            "oversize ID",
            Hello {
                worker_id: "a".repeat(129),
                ..worker.clone()
            },
        ),
        (
            "no build architecture",
            Hello {
                buildarch: Vec::new(),
                ..worker.clone()
            },
        ),
        (
            "invalid build architecture",
            Hello {
                buildarch: vec![".".into()],
                ..worker.clone()
            },
        ),
        (
            "no slots",
            Hello {
                slots: 0,
                ..worker.clone()
            },
        ),
        (
            "obsolete revision",
            Hello {
                protocol_revision: 0,
                ..worker
            },
        ),
    ] {
        assert!(profile(&hello).is_none(), "accepted {field}");
    }
}

#[test]
fn sizes_round_up_after_scaling_and_saturate() {
    for (text, jobs, expected) in [
        ("+1.5", 1, Some(1_536)),
        ("1.25e+1", 1, Some(12_800)),
        ("001.25E-1", 1, Some(128)),
        (".0005", 2, Some(2)),
        (".0004", 2, Some(1)),
        ("0.000", u32::MAX, Some(0)),
        ("-2.25", 2, Some(0)),
        ("18014398509481983.5", 1, Some(u64::MAX - 511)),
        ("18014398509481984", 1, Some(u64::MAX)),
        ("18446744073709551616", 1, Some(u64::MAX)),
        ("1e999999999999999999999", 1, Some(u64::MAX)),
        ("1e-999999999999999999999", 1, Some(1)),
        ("0e999999999999999999999", 1, Some(0)),
        ("1e", 1, None),
        ("1.2.3", 1, None),
        ("NaN", 1, None),
    ] {
        let size = ConstraintSize::new(ConstraintSizeUnit::KiB, text.into());
        assert_eq!(
            minimum_bytes(&size, jobs),
            expected,
            "{text} with {jobs} jobs"
        );
    }
}

proptest! {
    #[test]
    fn tightening_a_hardware_minimum_cannot_admit_new_workers(
        a in 0u32..32,
        b in 0u32..32,
        capacity in 0u32..32,
        metric in prop::sample::select(&["processors", "jobs", "disk", "memory", "physicalmemory"]),
    ) {
        let mut hello = worker();
        hello.hardware = Some(Hardware {
            processors: capacity,
            jobs: capacity,
            disk: u64::from(capacity) * 1024,
            memory: u64::from(capacity) * 1024,
            ..Hardware::default()
        });
        let worker = profile(&hello).expect("valid worker");
        let mut matcher = Matcher::new(&worker, &worker.host_arch, &[]);
        let rule = |count| {
            let value = if matches!(metric, "processors" | "jobs") {
                format!("{count}")
            } else {
                format!("<size unit=\"K\">{count}</size>")
            };
            candidate("fixture", format!("<constraints><hardware><{metric}>{value}</{metric}></hardware></constraints>"))
        };
        let loose = matcher.matches(&rule(a.min(b)));
        let tight = matcher.matches(&rule(a.max(b)));
        prop_assert!(!tight || loose);
        prop_assert_eq!(loose, capacity >= a.min(b));
        prop_assert_eq!(tight, capacity >= a.max(b));
    }

    #[test]
    fn secure_is_membership_in_the_configured_sandbox_set(
        sandbox in "[a-z]{1,8}",
        mut trusted in prop::collection::vec("[a-z]{1,8}", 0..4),
        allowed in any::<bool>(),
    ) {
        trusted.retain(|item| item != &sandbox);
        if allowed {
            trusted.push(sandbox.clone());
        }
        let mut hello = worker();
        hello.sandbox = sandbox;
        let worker = profile(&hello).expect("valid worker");
        let mut matcher = Matcher::new(&worker, &worker.host_arch, &trusted);
        let secure = candidate("fixture", "<constraints><sandbox>secure</sandbox></constraints>".into());
        prop_assert_eq!(matcher.matches(&secure), allowed);
    }

    #[test]
    fn overwrite_only_applies_when_each_specified_dimension_matches(
        arch_matches in any::<bool>(),
        package_kind in 0u8..3,
        capacity in 2u32..8,
    ) {
        let mut hello = worker();
        hello.hardware = Some(Hardware { jobs: capacity, ..Hardware::default() });
        let worker = profile(&hello).expect("valid worker");
        let arch = if arch_matches { "aarch64" } else { "aarch64_ilp32" };
        let arch = arch.parse().expect("valid architecture");
        let package = ["fixture", "fixture.second", "other"][usize::from(package_kind)];
        let mut matcher = Matcher::new(&worker, &arch, &[]);
        let rules = candidate(package, "<constraints><hardware><jobs>8</jobs></hardware>\
            <overwrite><conditions><arch>aarch64</arch><package>fixture</package></conditions>\
            <hardware><jobs>2</jobs></hardware></overwrite></constraints>".into());
        prop_assert_eq!(matcher.matches(&rules), arch_matches && package_kind != 2);
    }

    #[test]
    fn decimal_bytes_agree_with_rational_arithmetic(
        numerator in any::<u64>(),
        places in 1u32..20,
        jobs in any::<u32>(),
        (unit, shift) in prop::sample::select(&[
            (ConstraintSizeUnit::KiB, 10),
            (ConstraintSizeUnit::MiB, 20),
            (ConstraintSizeUnit::GiB, 30),
            (ConstraintSizeUnit::TiB, 40),
        ]),
    ) {
        // Keep intermediate products representable in the independent rational oracle.
        let numerator = numerator >> 8;
        let size = ConstraintSize::new(unit, format!("{numerator}e-{places}"));
        let bytes = (u128::from(numerator) << shift) * u128::from(jobs.max(1));
        let expected = bytes.div_ceil(10u128.pow(places));
        prop_assert_eq!(minimum_bytes(&size, jobs), Some(u64::try_from(expected).unwrap_or(u64::MAX)));
    }
}
