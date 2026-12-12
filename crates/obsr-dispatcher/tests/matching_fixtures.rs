use obsr_config::components::DispatcherSettings;
use obsr_db::build::jobs::Candidate;
use obsr_dispatcher::matching::{Matcher, profile};
use obsr_model::types::JobId;
use obsr_proto::worker::v1::{Hardware, Hello, Linux};

const GIB: u64 = 1 << 30;

// Compatibility goldens from openSUSE/open-build-service@d0db5019b2
// src/backend/BSDispatcher/Constraints.pm (oracle and overwriteconstraints).
// OBS supplies sizes to the oracle in MiB, whereas the gateway reports bytes.
const ORACLE: &str = r#"<constraints>
    <hostlabel>fast</hostlabel>
    <hostlabel exclude="true">spot</hostlabel>
    <sandbox>secure</sandbox>
    <sandbox exclude="true">xen</sandbox>
    <linux><flavor>default</flavor><version><min>6.9</min><max>6.10.0</max></version></linux>
    <hardware>
        <processors>8</processors><jobs>4</jobs>
        <disk><size unit="G">2</size></disk>
        <memory><size unit="G">4</size></memory>
        <memoryperjob><size unit="G">1</size></memoryperjob>
        <physicalmemory><size unit="G">3</size></physicalmemory>
        <cpu><flag>avx2</flag><flag exclude="true">tsx</flag></cpu>
    </hardware>
</constraints>"#;

fn hello() -> Hello {
    Hello {
        worker_id: "builder-1".into(),
        hostarch: "x86_64".into(),
        buildarch: vec!["x86_64".into(), "aarch64".into()],
        hostlabels: vec!["fast".into()],
        sandbox: "kvm".into(),
        linux: Some(Linux {
            version: "6.10.0".into(),
            flavor: "default".into(),
        }),
        hardware: Some(Hardware {
            cpu_flags: vec!["avx2".into()],
            processors: 8,
            jobs: 4,
            disk: 2 * GIB,
            memory: 3 * GIB,
            swap: GIB,
            nativeonly: false,
        }),
        slots: 2,
        protocol_revision: 1,
        ..Hello::default()
    }
}

fn candidate(id: i64, package: &str, xml: &str) -> Candidate {
    Candidate {
        id: JobId::new(id),
        repository_id: 1,
        package_name: package.parse().expect("valid fixture package"),
        constraints: Some(xml.to_owned()),
    }
}

fn expected(hello: &Hello, xml: &str) -> bool {
    let worker = profile(hello).expect("valid worker fixture");
    let secure = DispatcherSettings::DEFAULT_SECURE_SANDBOXES.map(str::to_owned);
    Matcher::new(&worker, &worker.host_arch, &secure).matches(&candidate(1, "pkg", xml))
}

#[test]
fn oracle_accepts_exact_capacity_and_rejects_each_violation() {
    type Change = fn(&mut Hello);
    let rejects: [(&str, Change); 15] = [
        ("missing label", |hello| hello.hostlabels.clear()),
        ("excluded label", |hello| {
            hello.hostlabels.push("spot".into())
        }),
        ("insecure sandbox", |hello| hello.sandbox = "lxc".into()),
        ("excluded sandbox", |hello| hello.sandbox = "xen".into()),
        ("absent Linux", |hello| hello.linux = None),
        ("wrong flavor", |hello| {
            hello.linux.as_mut().expect("Linux").flavor = "debug".into()
        }),
        ("below inclusive version floor", |hello| {
            hello.linux.as_mut().expect("Linux").version = "6.8".into()
        }),
        ("above inclusive version ceiling", |hello| {
            hello.linux.as_mut().expect("Linux").version = "6.10.1".into()
        }),
        ("absent hardware", |hello| hello.hardware = None),
        ("too few processors", |hello| {
            hello.hardware.as_mut().expect("hardware").processors -= 1
        }),
        ("too few jobs", |hello| {
            hello.hardware.as_mut().expect("hardware").jobs -= 1
        }),
        ("low disk space", |hello| {
            hello.hardware.as_mut().expect("hardware").disk -= 1
        }),
        ("insufficient memory plus swap", |hello| {
            hello.hardware.as_mut().expect("hardware").swap -= 1
        }),
        ("insufficient memory per job", |hello| {
            hello.hardware.as_mut().expect("hardware").jobs += 1
        }),
        ("insufficient physical RAM", |hello| {
            let hardware = hello.hardware.as_mut().expect("hardware");
            hardware.memory -= 1;
            hardware.swap += 1;
        }),
    ];
    assert!(
        expected(&hello(), ORACLE),
        "all capacity minima are inclusive"
    );
    for (name, change) in rejects {
        let mut worker = hello();
        change(&mut worker);
        assert!(!expected(&worker, ORACLE), "{name}");
    }

    let mut worker = hello();
    worker.linux.as_mut().expect("Linux").version = "6.9".into();
    assert!(expected(&worker, ORACLE), "the version floor is inclusive");
    let flags = &mut worker.hardware.as_mut().expect("hardware").cpu_flags;
    flags.push("tsx".into());
    assert!(!expected(&worker, ORACLE), "reject an excluded CPU flag");
    worker
        .hardware
        .as_mut()
        .expect("hardware")
        .cpu_flags
        .clear();
    assert!(
        !expected(&worker, ORACLE),
        "reject an absent required CPU flag"
    );
}

#[test]
fn matching_overwrites_replace_lists_and_merge_nested_fields() {
    let xml = r#"<constraints>
        <hostlabel>retired</hostlabel><hostlabel>obsolete</hostlabel>
        <sandbox>lxc</sandbox>
        <linux><flavor>default</flavor><version><min>6.9</min><max>6.9</max></version></linux>
        <hardware><jobs>4</jobs><processors>16</processors><cpu><flag>old</flag></cpu></hardware>
        <overwrite>
            <conditions><arch>x86_64</arch><package>pkg</package><package>pkg:flavor</package></conditions>
            <hostlabel>fast</hostlabel><sandbox>secure</sandbox>
            <hardware><processors>8</processors><cpu><flag>avx2</flag></cpu></hardware>
        </overwrite>
        <overwrite>
            <conditions><package>pkg.special</package><package>pkg:flavor</package></conditions>
            <linux><version><max>6.10.0</max></version></linux>
        </overwrite>
        <overwrite>
            <conditions><package>pkg:flavor</package></conditions>
            <sandbox>lxc</sandbox>
        </overwrite>
    </constraints>"#;
    let worker = profile(&hello()).expect("valid worker");
    let secure = DispatcherSettings::DEFAULT_SECURE_SANDBOXES.map(str::to_owned);
    let mut matcher = Matcher::new(&worker, &worker.host_arch, &secure);
    // All candidates share the cache key; only the parsed XML, not the decision,
    // can be cached across package-specific overwrites.
    for (id, package, accepted) in [
        (1, "pkg.special", true),
        (2, "pkg.other", false),
        (3, "pkg:flavor", false),
        (4, "pkg.special:flavor", false),
        (5, "not-pkg", false),
        (6, "pkg.special", true),
    ] {
        assert_eq!(
            matcher.matches(&candidate(id, package, xml)),
            accepted,
            "{package}"
        );
    }

    let foreign = "aarch64".parse().expect("valid foreign arch");
    assert!(!Matcher::new(&worker, &foreign, &secure).matches(&candidate(7, "pkg.special", xml)));
    let mut lxc = worker.clone();
    lxc.sandbox = "lxc".into();
    assert!(
        Matcher::new(&lxc, &lxc.host_arch, &secure).matches(&candidate(8, "pkg:flavor", xml)),
        "the last matching overwrite replaces the earlier secure sandbox",
    );
    let mut worker = worker;
    worker.hardware.as_mut().expect("hardware").jobs = 3;
    assert!(
        !Matcher::new(&worker, &worker.host_arch, &secure).matches(&candidate(
            1,
            "pkg.special",
            xml
        )),
        "a partial hardware overwrite preserves the job floor",
    );
    worker.hardware.as_mut().expect("hardware").jobs = 4;
    worker.linux.as_mut().expect("Linux").version = "6.8".into();
    assert!(
        !Matcher::new(&worker, &worker.host_arch, &secure).matches(&candidate(
            1,
            "pkg.special",
            xml
        )),
        "overwriting the maximum preserves the minimum",
    );
}

#[test]
fn secure_uses_positive_alias_only_and_configuration_replaces_defaults() {
    let secure = "<constraints><sandbox>secure</sandbox></constraints>";
    let exclude = "<constraints><sandbox exclude=\"true\">secure</sandbox></constraints>";
    let grant = candidate(1, "pkg", secure);
    let mut hello = hello();
    let worker = profile(&hello).expect("valid KVM worker");
    assert!(!Matcher::new(&worker, &worker.host_arch, &[]).matches(&grant));
    assert!(!Matcher::new(&worker, &worker.host_arch, &["custom".into()]).matches(&grant));
    for (sandbox, allowed) in [
        ("kvm", true),
        ("xen", true),
        ("zvm", true),
        ("lxc", false),
        ("KVM", false),
    ] {
        hello.sandbox = sandbox.into();
        assert_eq!(expected(&hello, secure), allowed, "{sandbox}");
        assert!(
            expected(&hello, exclude),
            "'secure' exclusions are literal: {sandbox}"
        );
    }
    hello.sandbox = "secure".into();
    assert!(
        !expected(&hello, exclude),
        "a literal secure worker is excluded"
    );
    hello.sandbox = "custom".into();
    let worker = profile(&hello).expect("valid worker");
    assert!(!Matcher::new(&worker, &worker.host_arch, &[]).matches(&grant));
    assert!(Matcher::new(&worker, &worker.host_arch, &["custom".into()]).matches(&grant));
}

#[test]
fn zero_jobs_has_a_single_job_memory_floor() {
    let mut hello = hello();
    hello.hardware.as_mut().expect("hardware").jobs = 0;
    let xml = "<constraints><hardware><memoryperjob><size unit=\"G\">4</size>\
        </memoryperjob></hardware></constraints>";
    assert!(expected(&hello, xml));
    hello.hardware.as_mut().expect("hardware").swap -= 1;
    assert!(!expected(&hello, xml));
}

#[test]
fn unreadable_or_unknown_constraints_cannot_disappear_from_a_candidate() {
    let worker = profile(&hello()).expect("valid worker");
    let mut matcher = Matcher::new(&worker, &worker.host_arch, &[]);
    for (id, contents) in [
        (1, "<constraints>"),
        (2, "<not-constraints/>"),
        (
            3,
            "<constraints><hardware><jobs>invalid</jobs></hardware></constraints>",
        ),
        (4, "<constraints><unspecified-rule/></constraints>"),
        (5, "<constraints>"),
    ] {
        assert!(
            !matcher.matches(&candidate(id, "pkg", contents)),
            "{contents}"
        );
    }
    assert!(matcher.matches(&candidate(6, "pkg", "<constraints/>")));
}
