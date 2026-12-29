// SPDX-License-Identifier: GPL-2.0-or-later

#![allow(clippy::unwrap_used)]

use obsr_proto::{
    MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES,
    builder::{CodecError, MAX_CHUNK_BYTES, MAX_FRAME_BYTES, v1},
};
use proptest::prelude::*;
use prost::Message;
use sha2::{Digest, Sha256};

use super::*;

pub(crate) const RUN: &str = "run-native-rpm";
const BOOTSTRAP_HASH: [u8; 32] = [7; 32];

pub(crate) fn profile() -> TrustedProfile {
    TrustedProfile {
        id: "native".into(),
        bootstrap_id: "leap".into(),
        bootstrap_sha256: BOOTSTRAP_HASH,
        isolation: v1::IsolationClass::Container,
        architecture: "x86_64".into(),
    }
}

fn local_origin() -> v1::InputOrigin {
    v1::InputOrigin {
        kind: v1::InputOriginKind::Local as i32,
        ..Default::default()
    }
}

fn object(id: u64) -> v1::Blob {
    v1::Blob {
        id,
        disk_offset: id - 1,
        size_bytes: 1,
        sha256: vec![2; 32],
    }
}

pub(crate) fn spec() -> v1::BuildSpec {
    v1::BuildSpec {
        run_id: RUN.into(),
        identity: Some(v1::build_spec::Identity::Local(v1::LocalIdentity {
            local_id: "local-build-1".into(),
        })),
        target: Some(v1::BuildTarget {
            project: "Base:Development".into(),
            repository: "leap".into(),
            package: "demo".into(),
            flavor: Some(String::new()),
        }),
        build_arch: "x86_64".into(),
        target_arch: "x86_64".into(),
        format: v1::RecipeFormat::Rpm as i32,
        recipe: "demo.spec".into(),
        inputs: Some(v1::BuildInputs {
            source_origin: Some(local_origin()),
            sources: Some(v1::SourceList {
                entries: vec![v1::Source {
                    object_id: 1,
                    name: "demo.spec".into(),
                    ..Default::default()
                }],
            }),
            install: Some(v1::InstallPlan {
                order_basis: v1::InstallOrderBasis::PackageMetadata as i32,
                bootstrap_profile: Some(v1::BootstrapProfile {
                    profile_id: "leap".into(),
                    sha256: BOOTSTRAP_HASH.to_vec(),
                }),
                ..Default::default()
            }),
            objects: vec![object(1)],
            ..Default::default()
        }),
        profile: Some(v1::ExecutionProfile {
            profile_id: "native".into(),
            isolation: v1::IsolationClass::Container as i32,
        }),
        limits: Some(v1::BuildLimits {
            budget: Some(v1::build_limits::Budget::StaticBudget(v1::StaticBudget {
                cpu_limit_millis: 3_500,
                memory_bytes: 4 << 30,
                disk_bytes: 8 << 30,
                jobs: 4,
            })),
            handshake_timeout_ms: 10,
            heartbeat_timeout_ms: 10,
            wall_timeout_ms: 1_000,
            log_idle_timeout_ms: 500,
            max_log_bytes: 4_096,
            max_output_bytes: 8_192,
            max_output_files: 10,
        }),
        options: Some(v1::BuildOptions {
            tools: Some(v1::BuildToolConfig {
                max_jobs: Some(2),
                debian: None,
            }),
            ..Default::default()
        }),
        required_features: vec!["input-v1".into()],
        ..Default::default()
    }
}

pub(crate) fn start(bytes: Vec<u8>) -> v1::Start {
    v1::Start {
        spec_sha256: Sha256::digest(&bytes).to_vec(),
        spec: bytes,
    }
}

fn validate_spec(spec: &v1::BuildSpec) -> Result<ValidatedSpec, ValidationError> {
    validate(&start(spec.encode_to_vec()), RUN, &profile(), 32)
}

fn add_dep(spec: &mut v1::BuildSpec, name: &str, flags: v1::DependencyFlags) -> u64 {
    let inputs = spec.inputs.as_mut().unwrap();
    let id = inputs.objects.len() as u64 + 1;
    inputs.objects.push(object(id));
    inputs
        .dependencies
        .get_or_insert_with(v1::DependencyList::default)
        .entries
        .push(v1::Dependency {
            object_id: id,
            nevra: Some(v1::Nevra {
                name: name.into(),
                version: Some("2.1^git".into()),
                arch: Some("x86_64".into()),
                ..Default::default()
            }),
            flags: Some(flags),
            origin: Some(local_origin()),
            ..Default::default()
        });
    id
}

#[test]
fn exact_bytes_are_checked_before_decoding() {
    let mut raw = spec().encode_to_vec();
    raw.extend([0xf8, 0x07, 0x01]); // Optional unknown varint field.
    let validated = validate(&start(raw), RUN, &profile(), 32).unwrap();
    assert_eq!(validated.spec().recipe, "demo.spec");

    let undecodable = start(vec![0x80]);
    assert!(matches!(
        validate(&undecodable, RUN, &profile(), 32),
        Err(ValidationError::Wire(CodecError::Decode(_)))
    ));
    let mut wrong_digest = undecodable;
    wrong_digest.spec_sha256[0] ^= 1;
    assert!(matches!(
        validate(&wrong_digest, RUN, &profile(), 32),
        Err(ValidationError::SpecDigest)
    ));
    assert!(matches!(
        validate(&start(vec![0; MAX_FRAME_BYTES + 1]), RUN, &profile(), 32,),
        Err(ValidationError::SpecTooLarge)
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn dependency_only_start_cannot_be_used_as_a_service_start() {
    let mut install = spec();
    install.recipe.clear();
    let inputs = install.inputs.as_mut().unwrap();
    inputs.sources = None;
    inputs.objects.clear();
    let install_start = start(install.encode_to_vec());
    assert!(validate_install_start(&install_start, RUN, &profile(), 0).is_ok());
    assert!(validate(&install_start, RUN, &profile(), 0).is_err());
    let build_start = start(spec().encode_to_vec());
    assert!(validate_install_start(&build_start, RUN, &profile(), 32).is_err());
}

#[test]
fn required_feature_and_profile_cannot_be_spoofed() {
    let mut spec = spec();
    spec.required_features.push("input-v2".into());
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Wire(CodecError::UnknownRequiredFeature(_)))
    ));
    spec.required_features.pop();

    spec.profile.as_mut().unwrap().isolation = v1::IsolationClass::Kvm as i32;
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Profile)
    ));
    spec.profile.as_mut().unwrap().isolation = v1::IsolationClass::Container as i32;
    spec.inputs
        .as_mut()
        .unwrap()
        .install
        .as_mut()
        .unwrap()
        .bootstrap_profile
        .as_mut()
        .unwrap()
        .sha256[0] ^= 1;
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Profile)
    ));
}

#[test]
fn local_build_cannot_claim_internal_provenance() {
    let mut spec = spec();
    spec.inputs
        .as_mut()
        .unwrap()
        .source_origin
        .as_mut()
        .unwrap()
        .kind = v1::InputOriginKind::InternalObs as i32;
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Invalid(_))
    ));
    spec.identity = Some(v1::build_spec::Identity::Server(v1::ServerIdentity {
        job_id: 7,
        attempt: 1,
        lease_generation: 1,
        lane: v1::BuildLane::Shadow as i32,
    }));
    assert!(validate_spec(&spec).is_ok());
    let Some(v1::build_spec::Identity::Server(identity)) = spec.identity.as_mut() else {
        panic!("expected server identity");
    };
    identity.lease_generation = 0;
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Invalid(_))
    ));
}

pub(crate) fn project_material_spec(names: &[&str]) -> (v1::BuildSpec, TrustedProfile) {
    use md5::Md5;

    let mut spec = spec();
    let mut profile = profile();
    profile.isolation = v1::IsolationClass::Kvm;
    spec.profile.as_mut().unwrap().isolation = profile.isolation.into();
    spec.identity = Some(v1::build_spec::Identity::Server(v1::ServerIdentity {
        job_id: 7,
        attempt: 1,
        lease_generation: 1,
        lane: v1::BuildLane::Primary as i32,
    }));
    let inputs = spec.inputs.as_mut().unwrap();
    let files = &mut inputs.sources.as_mut().unwrap().entries;
    files[0].md5 = Some(vec![0; 16]);
    inputs.verifymd5 = Some(hex::encode(Md5::digest(
        b"00000000000000000000000000000000  demo.spec\n",
    )));
    for name in names {
        let object_id = inputs.objects.len() as u64 + 1;
        files.push(v1::Source {
            object_id,
            name: (*name).into(),
            md5: Some(vec![1; 16]),
            origin: Some(v1::InputOrigin {
                kind: v1::InputOriginKind::InternalObs as i32,
                ..Default::default()
            }),
        });
        inputs.objects.push(object(object_id));
    }
    (spec, profile)
}

#[test]
fn only_exact_worker_project_material_is_excluded_from_the_pinned_source_manifest() {
    use md5::Md5;

    let names = ["_projectcert.crt", "_pubkey"];
    let (spec, profile) = project_material_spec(&names);
    let validate_material =
        |spec: &v1::BuildSpec| validate(&start(spec.encode_to_vec()), RUN, &profile, 32);
    let validated = validate_material(&spec).unwrap();
    for (source, name) in validated.sources()[1..].iter().zip(names) {
        assert_eq!(source.name, name);
        assert_eq!(source.md5, Some([1; 16]));
    }

    let mut local = spec.clone();
    local.identity = Some(v1::build_spec::Identity::Local(v1::LocalIdentity {
        local_id: "local-build-1".into(),
    }));
    assert!(matches!(
        validate_material(&local),
        Err(ValidationError::Invalid(
            "local input claims internal OBS origin"
        ))
    ));

    for (index, name) in names.into_iter().enumerate() {
        for origin in [
            None,
            Some(v1::InputOrigin {
                kind: v1::InputOriginKind::InternalObs.into(),
                project: Some("tracked".into()),
                ..Default::default()
            }),
        ] {
            let mut tracked = spec.clone();
            tracked
                .inputs
                .as_mut()
                .unwrap()
                .sources
                .as_mut()
                .unwrap()
                .entries[index + 1]
                .origin = origin;
            assert!(matches!(
                validate_material(&tracked),
                Err(ValidationError::SourceManifest)
            ));
            let listing = format!(
                "01010101010101010101010101010101  {name}\n00000000000000000000000000000000  demo.spec\n"
            );
            tracked.inputs.as_mut().unwrap().verifymd5 = Some(hex::encode(Md5::digest(listing)));
            assert!(validate_material(&tracked).is_ok());
        }
    }
}

#[test]
fn pesign_requires_primary_kvm_and_the_handoff_certificate_is_worker_material() {
    let (mut spec, profile) = project_material_spec(&["_projectcert.crt"]);
    spec.required_features.push(PESIGN_HANDOFF_FEATURE.into());
    let validate_spec = |spec: &v1::BuildSpec, profile: &TrustedProfile| {
        validate(&start(spec.encode_to_vec()), RUN, profile, 32)
    };
    assert!(validate_spec(&spec, &profile).is_ok());

    let mut container = profile.clone();
    container.isolation = v1::IsolationClass::Container;
    let mut wrong_isolation = spec.clone();
    wrong_isolation.profile.as_mut().unwrap().isolation = container.isolation.into();
    assert!(validate_spec(&wrong_isolation, &container).is_err());

    let mut shadow = spec.clone();
    let Some(v1::build_spec::Identity::Server(identity)) = &mut shadow.identity else {
        panic!("test needs server identity");
    };
    identity.lane = v1::BuildLane::Shadow as i32;
    assert!(validate_spec(&shadow, &profile).is_err());

    let inputs = spec.inputs.as_mut().unwrap();
    inputs.verifymd5 = None;
    inputs.sources.as_mut().unwrap().entries[1].origin = None;
    assert!(validate_spec(&spec, &profile).is_err());
    spec.required_features.pop();
    assert!(validate_spec(&spec, &profile).is_ok());
}

pub(crate) fn pesign_repackage_spec() -> (v1::BuildSpec, TrustedProfile) {
    let (mut spec, profile) = project_material_spec(&[]);
    spec.recipe = super::validate::PESIGN_RECIPE.into();
    spec.required_features.push(PESIGN_REPACKAGE_FEATURE.into());
    let inputs = spec.inputs.as_mut().unwrap();
    inputs.verifymd5 = None;
    let entries = &mut inputs.sources.as_mut().unwrap().entries;
    entries[0].name.clone_from(&spec.recipe);
    for (object_id, name) in [
        (2, "demo-1-1.x86_64.rpm"),
        (3, "demo.cpio.rsasign"),
        (4, "demo.cpio.rsasign.sig"),
    ] {
        inputs.objects.push(object(object_id));
        entries.push(v1::Source {
            object_id,
            name: name.into(),
            ..Default::default()
        });
    }
    (spec, profile)
}

#[test]
fn pesign_repackage_admits_only_paired_pinned_signing_sources() {
    let (mut spec, profile) = pesign_repackage_spec();
    let validate_spec =
        |spec: &v1::BuildSpec| validate(&start(spec.encode_to_vec()), RUN, &profile, 32);
    assert!(validate_spec(&spec).is_ok());
    for bad in [
        "different.cpio.rsasign.sig",
        "_service:input:demo.cpio.rsasign.sig",
        "demo.p12",
        "unexpected.spec",
    ] {
        let mut bad_spec = spec.clone();
        bad_spec
            .inputs
            .as_mut()
            .unwrap()
            .sources
            .as_mut()
            .unwrap()
            .entries[3]
            .name = bad.into();
        assert!(validate_spec(&bad_spec).is_err(), "accepted {bad}");
    }
    spec.required_features.push(PESIGN_HANDOFF_FEATURE.into());
    assert!(validate_spec(&spec).is_err());
}

#[test]
fn worker_key_requires_an_exact_noncolliding_name_and_a_pinned_bounded_kvm_rpm_object() {
    let (mut spec, mut profile) = project_material_spec(&["_pubkey"]);
    let validate_key = |spec: &v1::BuildSpec, profile: &TrustedProfile| {
        validate(
            &start(spec.encode_to_vec()),
            RUN,
            profile,
            MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES as u64 + 2,
        )
    };
    let inputs = spec.inputs.as_mut().unwrap();
    let key = &mut inputs.sources.as_mut().unwrap().entries[1];
    key.name = "_service:gen:_pubkey".into();
    assert!(matches!(
        validate_key(&spec, &profile),
        Err(ValidationError::Invalid("project material filename alias"))
    ));
    let sources = &mut spec
        .inputs
        .as_mut()
        .unwrap()
        .sources
        .as_mut()
        .unwrap()
        .entries;
    sources[1].name = "_pubkey".into();
    sources.push(v1::Source {
        object_id: 3,
        name: "_service:gen:_pubkey".into(),
        ..Default::default()
    });
    spec.inputs.as_mut().unwrap().objects.push(object(3));
    assert!(matches!(
        validate_key(&spec, &profile),
        Err(ValidationError::Duplicate("materialized source name"))
    ));
    let inputs = spec.inputs.as_mut().unwrap();
    inputs.sources.as_mut().unwrap().entries.pop();
    inputs.objects.pop();
    let key = &mut inputs.sources.as_mut().unwrap().entries[1];
    key.md5 = None;
    assert!(matches!(
        validate_key(&spec, &profile),
        Err(ValidationError::Invalid("project public key object"))
    ));
    let inputs = spec.inputs.as_mut().unwrap();
    inputs.sources.as_mut().unwrap().entries[1].md5 = Some(vec![1; 16]);
    inputs.objects.pop();
    assert!(matches!(
        validate_key(&spec, &profile),
        Err(ValidationError::Reference("source"))
    ));
    spec.inputs.as_mut().unwrap().objects.push(object(2));
    let max = MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES as u64;
    for (size, accepted) in [(0, false), (max + 1, false), (max, true)] {
        spec.inputs.as_mut().unwrap().objects[1].size_bytes = size;
        let result = validate_key(&spec, &profile);
        if accepted {
            assert!(result.is_ok(), "{result:?}");
        } else {
            assert!(matches!(
                result,
                Err(ValidationError::Invalid("project public key object"))
            ));
        }
    }

    spec.format = v1::RecipeFormat::Debian.into();
    spec.recipe = "demo.dsc".into();
    let inputs = spec.inputs.as_mut().unwrap();
    inputs.verifymd5 = None;
    inputs.sources.as_mut().unwrap().entries[0]
        .name
        .clone_from(&spec.recipe);
    assert!(matches!(
        validate_key(&spec, &profile),
        Err(ValidationError::Unsupported(
            "non-KVM RPM project public key"
        ))
    ));

    spec.format = v1::RecipeFormat::Rpm.into();
    spec.recipe = "demo.spec".into();
    spec.inputs
        .as_mut()
        .unwrap()
        .sources
        .as_mut()
        .unwrap()
        .entries[0]
        .name
        .clone_from(&spec.recipe);
    profile.isolation = v1::IsolationClass::Container;
    spec.profile.as_mut().unwrap().isolation = profile.isolation.into();
    assert!(matches!(
        validate_key(&spec, &profile),
        Err(ValidationError::Unsupported(
            "non-KVM RPM project public key"
        ))
    ));
}

#[test]
fn grant_charge_and_project_jobs_are_distinct_from_ceiling() {
    let mut spec = spec();
    let make_grant = |charge| {
        Some(v1::build_limits::Budget::Grant(v1::ResourceGrant {
            charged: Some(v1::ResourceVector {
                cpu_millis: charge,
                memory_bytes: 2 << 30,
                disk_bytes: 4 << 30,
            }),
            cpu_limit_millis: 3_500,
            jobs: 4,
        }))
    };
    spec.limits.as_mut().unwrap().budget = make_grant(2_000);
    let budget = validate_spec(&spec).unwrap().budget();
    assert_eq!(budget.jobs, 2);
    assert_eq!(budget.cpu_limit_millis, 3_500);
    spec.limits.as_mut().unwrap().budget = make_grant(3_501);
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Limit("CPU charge"))
    ));
}

#[test]
fn raw_source_names_are_used_for_md5_but_materialization_uses_stripped_names() {
    let mut spec = spec();
    spec.recipe = "_service:gen:demo.spec".into();
    let inputs = spec.inputs.as_mut().unwrap();
    inputs.srcmd5 = Some("00000000000000000000000000000000".into());
    inputs.verifymd5 = Some("9A6C7F1B41D87C76F767F33429010E12".into());
    let sources = &mut inputs.sources.as_mut().unwrap().entries;
    sources[0].name.clone_from(&spec.recipe);
    sources[0].md5 = Some(vec![0; 16]);
    sources.push(v1::Source {
        object_id: 1,
        name: "_service:fetch:base.patch".into(),
        md5: Some(vec![255; 16]),
        origin: None,
    });
    let validated = validate_spec(&spec).unwrap();
    assert_eq!(validated.recipe(), "demo.spec");
    assert_eq!(validated.sources()[1].name, "base.patch");
    let inputs = spec.inputs.as_mut().unwrap();
    inputs.verifymd5 = None;
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::SourceManifest)
    ));
}

#[test]
fn object_reference_cannot_escape_length_or_alias_duplicate_ids() {
    let mut spec = spec();
    let inputs = spec.inputs.as_mut().unwrap();
    inputs.objects[0].disk_offset = 32;
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::ObjectRange)
    ));
    let inputs = spec.inputs.as_mut().unwrap();
    inputs.objects[0].disk_offset = 31;
    assert!(validate_spec(&spec).is_ok());
    spec.inputs.as_mut().unwrap().objects.push(object(1));
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Duplicate("object ID"))
    ));
}

#[test]
fn bootstrap_distinguishes_omitted_and_empty_directives() {
    let mut spec = spec();
    let id = add_dep(
        &mut spec,
        "libdemo",
        v1::DependencyFlags {
            preinstall: Some(true),
            vminstall: Some(true),
            ..Default::default()
        },
    );
    assert_eq!(
        validate_spec(&spec).unwrap().bootstrap(),
        &Bootstrap {
            preinstall: vec![id],
            vminstall: vec![id],
            runscripts: vec![id]
        },
    );
    let install = spec.inputs.as_mut().unwrap().install.as_mut().unwrap();
    install.runscripts = Some(v1::BootstrapList::default());
    install.vminstall = Some(v1::BootstrapList::default());
    assert_eq!(
        validate_spec(&spec).unwrap().bootstrap(),
        &Bootstrap {
            preinstall: vec![id],
            vminstall: vec![],
            runscripts: vec![]
        },
    );
    spec.inputs
        .as_mut()
        .unwrap()
        .install
        .as_mut()
        .unwrap()
        .preinstall = Some(v1::BootstrapList::default());
    assert_eq!(
        validate_spec(&spec).unwrap().bootstrap(),
        &Bootstrap::default()
    );
}

#[test]
fn only_project_boot_objects_can_repeat_in_kvm_vminstall() {
    let mut spec = spec();
    let mut trusted = profile();
    trusted.isolation = v1::IsolationClass::Kvm;
    spec.profile.as_mut().unwrap().isolation = trusted.isolation.into();
    let validate = |spec: &v1::BuildSpec| validate(&start(spec.encode_to_vec()), RUN, &trusted, 32);
    let kernel = add_dep(
        &mut spec,
        "kernel-obs-build",
        v1::DependencyFlags::default(),
    );
    let ordinary = add_dep(&mut spec, "libdemo", v1::DependencyFlags::default());
    let set_vminstall = |spec: &mut v1::BuildSpec, ids| {
        spec.inputs
            .as_mut()
            .unwrap()
            .install
            .as_mut()
            .unwrap()
            .vminstall = Some(v1::BootstrapList { object_ids: ids });
    };
    set_vminstall(&mut spec, vec![kernel, ordinary, kernel]);
    assert_eq!(
        validate(&spec).unwrap().bootstrap().vminstall,
        [kernel, ordinary]
    );
    set_vminstall(&mut spec, vec![kernel, ordinary, ordinary]);
    assert!(matches!(
        validate(&spec),
        Err(ValidationError::Duplicate("bootstrap directive"))
    ));
}

#[test]
fn install_exposure_and_metadata_flags_are_independent() {
    let mut spec = spec();
    for (name, flags) in [
        (
            "noinstall",
            v1::DependencyFlags {
                noinstall: Some(true),
                preinstall: Some(true),
                ..Default::default()
            },
        ),
        (
            "installonly",
            v1::DependencyFlags {
                installonly: Some(true),
                ..Default::default()
            },
        ),
        (
            "notmeta",
            v1::DependencyFlags {
                notmeta: Some(true),
                ..Default::default()
            },
        ),
    ] {
        add_dep(&mut spec, name, flags);
    }
    let spec = validate_spec(&spec).unwrap();
    assert_eq!(spec.order(&[vec![], vec![0], vec![1]]).unwrap(), [1, 2]);
    assert_eq!(
        spec.recipe_dependencies()
            .map(|(i, _)| i)
            .collect::<Vec<_>>(),
        [2]
    );
    assert_eq!(
        spec.metadata_dependencies()
            .map(|(i, _)| i)
            .collect::<Vec<_>>(),
        [0, 1]
    );
    assert!(spec.bootstrap().preinstall.is_empty());
}

#[test]
fn cycles_are_left_for_the_native_transaction() {
    let mut spec = spec();
    for name in ["cycle-first", "cycle-second", "dependent", "independent"] {
        add_dep(&mut spec, name, v1::DependencyFlags::default());
    }
    let spec = validate_spec(&spec).unwrap();
    assert_eq!(
        spec.order(&[vec![1], vec![0], vec![1], vec![]]).unwrap(),
        [3, 0, 1, 2]
    );
    assert!(matches!(
        spec.order(&[vec![], vec![], vec![4], vec![]]),
        Err(ValidationError::DependencyGraph)
    ));
}

#[test]
fn cross_build_and_enabled_cross_build_flags_are_rejected() {
    for flags in [
        v1::DependencyFlags {
            cbpreinstall: Some(true),
            ..Default::default()
        },
        v1::DependencyFlags {
            cbinstall: Some(true),
            ..Default::default()
        },
        v1::DependencyFlags {
            sysroot: Some(true),
            ..Default::default()
        },
    ] {
        let mut spec = spec();
        add_dep(&mut spec, "dependency", flags);
        assert!(matches!(
            validate_spec(&spec),
            Err(ValidationError::Unsupported(_))
        ));
    }
    let mut spec = spec();
    spec.target_arch = "aarch64".into();
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Unsupported(_))
    ));
}

fn debian_spec() -> v1::BuildSpec {
    let mut spec = spec();
    spec.format = v1::RecipeFormat::Debian.into();
    spec.recipe = "_service:source:fetch:demo.dsc".into();
    spec.inputs
        .as_mut()
        .unwrap()
        .sources
        .as_mut()
        .unwrap()
        .entries[0]
        .name = spec.recipe.clone();
    spec
}

fn debian_dependency(spec: &mut v1::BuildSpec) -> &mut v1::Dependency {
    &mut spec
        .inputs
        .as_mut()
        .unwrap()
        .dependencies
        .as_mut()
        .unwrap()
        .entries[0]
}

#[test]
fn debian_recipe_and_dependency_pins_match_the_native_format() {
    let mut spec = debian_spec();
    add_dep(&mut spec, "libdemo1", v1::DependencyFlags::default());
    let dep = debian_dependency(&mut spec);
    dep.binary = Some("libdemo1_2.1-rc1-3+deb12u1_amd64.deb".into());
    let nevra = dep.nevra.as_mut().unwrap();
    nevra.epoch = Some("2".into());
    nevra.version = Some("2.1-rc1".into());
    nevra.release = Some("3+deb12u1".into());
    assert_eq!(validate_spec(&spec).unwrap().recipe(), "demo.dsc");

    debian_dependency(&mut spec).nevra.as_mut().unwrap().arch = Some("all".into());
    assert!(validate_spec(&spec).is_ok());
    debian_dependency(&mut spec).nevra.as_mut().unwrap().arch = Some("arm64".into());
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Unsupported("non-native Debian dependency"))
    ));
    debian_dependency(&mut spec).nevra.as_mut().unwrap().arch = None;
    debian_dependency(&mut spec).binary = Some("libdemo1.rpm".into());
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Invalid("dependency filename extension"))
    ));
    spec.format = v1::RecipeFormat::Rpm.into();
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Invalid("recipe filename or format"))
    ));
}

#[test]
fn debian_options_cannot_inject_environment_or_select_rpm_behavior() {
    let mut spec = debian_spec();
    let tools = spec.options.as_mut().unwrap().tools.as_mut().unwrap();
    tools.debian = Some(v1::DebianToolConfig {
        build_profiles: vec!["pkg.demo.nodoc".into()],
        build_options: vec![v1::DebianBuildOption::Noopt.into()],
    });
    spec.checks = Some(v1::CheckPolicy {
        recipe_checks: Some(false),
        ..Default::default()
    });
    assert!(validate_spec(&spec).is_ok());

    let options = spec.options.as_mut().unwrap();
    let tools = options.tools.as_mut().unwrap().debian.as_mut().unwrap();
    tools.build_profiles.push("stage1 nocheck".into());
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Invalid("Debian build profile"))
    ));
    let options = spec.options.as_mut().unwrap();
    let tools = options.tools.as_mut().unwrap().debian.as_mut().unwrap();
    tools.build_profiles.pop();
    tools.build_options.push(99);
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Unsupported("Debian build option"))
    ));
    let options = spec.options.as_mut().unwrap();
    options.tools.as_mut().unwrap().debian = None;
    options.baselibs = Some(true);
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Unsupported(
            "RPM options for a non-RPM build"
        ))
    ));
}

#[test]
fn arch_requires_a_pkgbuild_and_native_arch_or_any_dependency() {
    let mut spec = debian_spec();
    spec.format = v1::RecipeFormat::Arch.into();
    "_service:source:fetch:PKGBUILD".clone_into(&mut spec.recipe);
    spec.inputs
        .as_mut()
        .unwrap()
        .sources
        .as_mut()
        .unwrap()
        .entries[0]
        .name
        .clone_from(&spec.recipe);
    add_dep(&mut spec, "libdemo", v1::DependencyFlags::default());
    let dep = debian_dependency(&mut spec);
    dep.binary = Some("libdemo-2.1-3-any.pkg.tar.zst".into());
    dep.nevra.as_mut().unwrap().arch = Some("any".into());
    let validated = validate_spec(&spec).unwrap();
    assert_eq!(validated.recipe(), "PKGBUILD");
    assert_eq!(validated.budget().jobs, 2);
    let wrong = debian_dependency(&mut spec).nevra.as_mut().unwrap();
    wrong.arch = Some("aarch64".into());
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Unsupported("non-native Arch dependency"))
    ));
    let dep = debian_dependency(&mut spec);
    dep.nevra.as_mut().unwrap().arch = Some("x86_64".into());
    dep.binary = Some("libdemo-2.1-3.src.tar.gz".into());
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Invalid("dependency filename extension"))
    ));
    let dep = debian_dependency(&mut spec);
    dep.binary = Some("libdemo-2.1-3-x86_64.pkg.tar.xz".into());
    let mut duplicate = spec
        .inputs
        .as_ref()
        .unwrap()
        .sources
        .as_ref()
        .unwrap()
        .entries[0]
        .clone();
    duplicate.name = "PKGBUILD".into();
    spec.inputs
        .as_mut()
        .unwrap()
        .sources
        .as_mut()
        .unwrap()
        .entries
        .push(duplicate);
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Duplicate("materialized source name"))
    ));
}

#[test]
fn alpine_accepts_service_apkbuild_but_rejects_non_native_or_non_apk_deps() {
    let mut spec = debian_spec();
    spec.format = v1::RecipeFormat::Alpine.into();
    "_service:source:fetch:APKBUILD".clone_into(&mut spec.recipe);
    spec.inputs
        .as_mut()
        .unwrap()
        .sources
        .as_mut()
        .unwrap()
        .entries[0]
        .name
        .clone_from(&spec.recipe);
    add_dep(&mut spec, "libdemo", v1::DependencyFlags::default());
    let dep = debian_dependency(&mut spec);
    dep.binary = Some("libdemo-2.1-r3.apk".into());
    dep.nevra.as_mut().unwrap().arch = Some("noarch".into());
    assert_eq!(validate_spec(&spec).unwrap().recipe(), "APKBUILD");

    debian_dependency(&mut spec).nevra.as_mut().unwrap().arch = Some("aarch64".into());
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Unsupported("non-native Alpine dependency"))
    ));
    let dep = debian_dependency(&mut spec);
    dep.nevra.as_mut().unwrap().arch = Some("x86_64".into());
    dep.binary = Some("libdemo-2.1-3.x86_64.rpm".into());
    assert!(matches!(
        validate_spec(&spec),
        Err(ValidationError::Invalid("dependency filename extension"))
    ));
}

fn file(id: u64, name: &str, size_bytes: u64, role: v1::FileRole) -> v1::FileEntry {
    v1::FileEntry {
        id,
        relative_name: name.into(),
        size_bytes,
        sha256: vec![0; 32],
        md5: vec![0; 16],
        role: role as i32,
    }
}

#[test]
fn output_manifest_requires_main_package_and_checks_total_before_staging() {
    let mut manifest = v1::Manifest {
        files: vec![file(1, "demo.src.rpm", 2, v1::FileRole::SourcePackage)],
    };
    assert!(matches!(
        validate_manifest(&manifest, 3, 2),
        Err(ValidationError::Manifest("missing main package"))
    ));
    manifest
        .files
        .push(file(2, "demo.rpm", 1, v1::FileRole::MainPackage));
    assert!(validate_manifest(&manifest, 3, 2).is_ok());
    assert!(validate_manifest(&manifest, 3, 1).is_err());
    assert!(validate_manifest(&manifest, 2, 2).is_err());
    manifest.files[1].size_bytes = u64::MAX;
    assert!(matches!(
        validate_manifest(&manifest, u64::MAX, 2),
        Err(ValidationError::Limit("output bytes"))
    ));
    for reserved in [
        "/absolute",
        "../parent",
        "sub/nested",
        "_buildenv",
        "_statistics",
        "p.rpm.sig",
        "p.rpm.asc",
        "p_1.debian.tar.xz.asc",
        "p_1.orig-.tar.xz.asc",
        "p_1.orig.tar.zip.asc",
    ] {
        assert!(
            validate_output_name(reserved).is_err(),
            "accepted {reserved}"
        );
    }
    for upstream_signature in ["p_1.orig.tar.xz.asc", "p_1.orig-docs.tar.gz.asc"] {
        assert!(validate_output_name(upstream_signature).is_ok());
    }
}

#[test]
fn changed_start_and_cancellation_cannot_be_overridden_by_success() {
    let mut canceled = SessionState::default();
    let digest = [1; 32];
    assert_eq!(canceled.start(digest), Ok(StartDisposition::Started));
    assert_eq!(canceled.start(digest), Ok(StartDisposition::Duplicate));
    assert_eq!(
        canceled.finish(v1::Outcome::Success),
        Err(SessionError::UnverifiedSuccess)
    );
    canceled.verified().unwrap();
    assert!(canceled.cancel(v1::StopReason::LeaseExpired));
    assert_eq!(
        canceled.finish(v1::Outcome::Success),
        Err(SessionError::Phase)
    );
    assert_eq!(canceled.outcome(), Some(v1::Outcome::Canceled));

    let mut mismatch = SessionState::default();
    mismatch.start(digest).unwrap();
    assert_eq!(mismatch.start([2; 32]), Err(SessionError::StartMismatch));
    assert_eq!(mismatch.verified(), Err(SessionError::Phase));
    assert_eq!(mismatch.outcome(), Some(v1::Outcome::InfrastructureFailure));
}

proptest! {
    #[test]
    fn ranges_are_contiguous_bounded_and_overflow_safe(
        offset in any::<u64>(),
        bytes in any::<u64>(),
        limit in any::<u64>(),
        len in 0..=(MAX_CHUNK_BYTES + 1),
        continuous in any::<bool>(),
    ) {
        let sum = u128::from(offset) + u128::from(bytes);
        let expected = (sum <= u128::from(limit)).then_some(sum as u64);
        prop_assert_eq!(checked_span(offset, bytes, limit), expected);
        let next = if continuous { offset } else { offset ^ 1 };
        let end = u128::from(offset) + len as u128;
        let expected =
            (continuous && len <= MAX_CHUNK_BYTES && end <= u128::from(limit)).then_some(end as u64);
        prop_assert_eq!(checked_chunk_end(next, offset, len, limit), expected);
    }

    #[test]
    fn stripped_source_collisions_are_rejected(basename in "[A-Za-z][A-Za-z0-9]{0,32}") {
        let mut spec = spec();
        let entries = spec.inputs.as_mut().unwrap().sources.as_mut().unwrap();
        for name in [basename.clone(), format!("_service:gen:{basename}")] {
            entries.entries.push(v1::Source { object_id: 1, name, ..Default::default() });
        }
        let collision = matches!(
            validate_spec(&spec),
            Err(ValidationError::Duplicate("materialized source name"))
        );
        prop_assert!(collision);
    }

    #[test]
    fn stable_order_always_chooses_the_first_available_original_index(
        keys in proptest::collection::vec(0u8..32, 1..12),
        edges in any::<[u16; 12]>(),
    ) {
        let deps = vec![v1::Dependency::default(); keys.len()];
        let graph: Vec<Vec<_>> = keys.iter().enumerate().map(|(index, key)| {
            keys.iter().enumerate().filter_map(|(candidate, prior)| {
                (prior < key && (edges[index] & (1 << candidate)) != 0).then_some(candidate)
            }).collect()
        }).collect();
        let order = super::order::stable_order(&deps, &graph).unwrap();
        let mut emitted = vec![false; keys.len()];
        for index in order {
            let expected = graph.iter().enumerate().position(|(node, prereqs)| {
                !emitted[node] && prereqs.iter().all(|&prereq| emitted[prereq])
            });
            prop_assert_eq!(Some(index), expected);
            emitted[index] = true;
        }
        prop_assert!(emitted.into_iter().all(|seen| seen));
    }

    #[test]
    fn duplicate_manifest_id_is_rejected(id in 1u64..=u64::MAX) {
        let mut manifest = v1::Manifest {
            files: vec![
                file(id, "demo.rpm", 2, v1::FileRole::MainPackage),
                file(id ^ 1, "sub.rpm", 1, v1::FileRole::Package),
            ],
        };
        if manifest.files[1].id == 0 {
            manifest.files[1].id = 2;
        }
        prop_assert!(validate_manifest(&manifest, 3, 2).is_ok());
        manifest.files[1].id = id;
        prop_assert!(validate_manifest(&manifest, 3, 2).is_err());
    }

    #[test]
    fn cancellation_race_preserves_first_terminal_decision(
        cancel_index in 0usize..32,
        success_index in 0usize..32,
    ) {
        let mut session = SessionState::default();
        let digest = [1; 32];
        prop_assert_eq!(session.start(digest), Ok(StartDisposition::Started));
        session.verified().unwrap();
        for index in 0..32 {
            if index == cancel_index {
                prop_assert_eq!(
                    session.cancel(v1::StopReason::LeaseExpired),
                    cancel_index <= success_index,
                );
            }
            if index == success_index {
                prop_assert_eq!(
                    session.finish(v1::Outcome::Success).is_ok(),
                    success_index < cancel_index,
                );
            }
            prop_assert_eq!(session.start(digest), Ok(StartDisposition::Duplicate));
        }
        let winner = if cancel_index <= success_index {
            v1::Outcome::Canceled
        } else {
            v1::Outcome::Success
        };
        prop_assert_eq!(session.outcome(), Some(winner));
    }

    #[test]
    fn disconnect_cancel_and_success_preserve_the_first_terminal_decision(
        actions in proptest::collection::vec(0u8..4, 1..16),
        verified in any::<bool>(),
    ) {
        let mut session = SessionState::default();
        session.start([1; 32]).unwrap();
        if verified {
            session.verified().unwrap();
        }
        let expected = actions.iter().find_map(|action| match action {
            0 => Some(v1::Outcome::InfrastructureFailure),
            1 | 2 => Some(v1::Outcome::Canceled),
            3 if verified => Some(v1::Outcome::Success),
            _ => None,
        });
        for action in actions {
            match action {
                0 => { session.disconnect(); }
                1 => { session.cancel(v1::StopReason::Canceled); }
                2 => { session.cancel(v1::StopReason::LeaseExpired); }
                _ => { let _ = session.finish(v1::Outcome::Success); }
            }
        }
        prop_assert_eq!(session.outcome(), expected);
    }
}
