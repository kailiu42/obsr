use std::fmt::Debug;

use obsr_proto::recipe_check::{
    AssignmentPayload, AssignmentPayloadError, RecipeCheckFormat, assignment_payload,
    supports_ordinary, supports_yocto,
};
use obsr_proto::worker::v1::{
    AssignJob, BeginUploadRequest, BeginUploadResponse, BinaryInput, BootFailure, CancelJob,
    CancelMode, CommitResultRequest, CommitResultResponse, CommitResultStatus, CrateVersion, Drain,
    ExecutionClass, Hardware, Heartbeat, Hello, JobFinished, JobOutcome, JobProgress, JobStarted,
    LeaseRenewed, Linux, LogSignal, ProjectCertificateGetRequest, ProjectCertificateGetResponse,
    ProjectPublicKeyGetRequest, ProjectPublicKeyGetResponse, Ready, RejectJob, RejectReason,
    ResolveInputsRequest, ResolveInputsResponse, ResourceGrant, ResourceTelemetry, ResourceVector,
    ResultFile, ResumeJob, SessionRequest, SessionResponse, SlotState, SlotStatus, SourceInput,
    StreamLogRequest, StreamLogResponse, Sysrq, UpgradeRequired, Welcome, YoctoBitbakeSnapshot,
    YoctoBlocked, YoctoBuildArtifact, YoctoBuildOutput, YoctoExecution, YoctoFailed,
    YoctoInputKind, YoctoInputRef, YoctoLayerSnapshot, YoctoMode, YoctoRelease, YoctoSucceeded,
    YoctoTask, YoctoUnitResult, session_request::Message as RequestMessage,
    session_response::Message as ResponseMessage, yocto_unit_result::Status as UnitStatus,
};
use obsr_proto::yocto::{YoctoTaskError, validate_task, validate_task_for_session};
use prost::Message;

const JOB_ID: u64 = 1 << 40;
const ATTEMPT: u32 = 2;
const LEASE_ID: u64 = 1 << 48;
const EXPIRES_AT: u64 = 1_800_000_000;
const MD5: &str = "5d41402abc4b2a76b9719d911017c592";
const SHA256: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
const ASSIGN_BEARER: &str = "opaque-assignment-token";
const RENEWAL_BEARER: &str = "opaque-renewal-token";

fn round_trip<T: Debug + Default + Message + PartialEq>(value: T) {
    let bytes = value.encode_to_vec();
    let decoded = T::decode(bytes.as_slice()).expect("decode the encoded fixture");
    assert_eq!(decoded, value);
}

fn assert_additive_wire_fields<T, Legacy>(value: &T, legacy_bytes: &[u8], added_fields: &[u8])
where
    T: Debug + Default + Message + PartialEq,
    Legacy: Debug + Default + Message + PartialEq,
{
    // Decode the literal tags independently of the current encoder's field order.
    let extended = [legacy_bytes, added_fields].concat();
    assert_eq!(
        &T::decode(extended.as_slice()).expect("decode the extended wire fixture"),
        value
    );

    let encoded = value.encode_to_vec();
    assert_eq!(
        Legacy::decode(encoded.as_slice()).expect("legacy reader skips the new fields"),
        Legacy::decode(legacy_bytes).expect("legacy reader accepts the original fixture")
    );
}

fn telemetry_fixture() -> ResourceTelemetry {
    ResourceTelemetry {
        setup_wall_ms: Some(1),
        setup_cpu_ms: Some(2),
        main_wall_ms: Some(3),
        main_cpu_ms: Some(4),
        post_wall_ms: Some(5),
        post_cpu_ms: Some(6),
        working_set_peak_bytes: Some(7),
        memory_peak_bytes: Some(8),
        disk_peak_bytes: Some(9),
        oom_kills: Some(10),
        disk_evictions: Some(11),
        cpu_pressure_us: Some(12),
        memory_pressure_us: Some(13),
        io_pressure_us: Some(14),
        sample_interval_ms: Some(15),
        sample_count: Some(16),
        log_signals: vec![
            LogSignal::KernelOom as i32,
            LogSignal::NoSpace as i32,
            LogSignal::ParallelRace as i32,
        ],
        evidence: "oom".into(),
    }
}

#[test]
fn worker_session_messages_round_trip() {
    for message in [
        RequestMessage::Hello(Hello {
            worker_id: "worker-1".into(),
            pool: "linux".into(),
            hostarch: "x86_64".into(),
            buildarch: vec!["x86_64".into(), "i586".into()],
            hardware: Some(Hardware {
                cpu_flags: vec!["sse2".into(), "avx".into()],
                processors: 12,
                jobs: 8,
                memory: 16 << 30,
                swap: 4 << 30,
                disk: 100 << 30,
                nativeonly: true,
            }),
            sandbox: "kvm".into(),
            hostlabels: vec!["fast-ssd".into()],
            linux: Some(Linux {
                version: "6.12.0".into(),
                flavor: "default".into(),
            }),
            worker_version: "1.2.3".into(),
            protocol_revision: 1,
            slots: 2,
            resume: vec![ResumeJob {
                job_id: JOB_ID,
                attempt: ATTEMPT,
                lease_id: LEASE_ID,
            }],
            git_commit: "012345abcdef".into(),
            crates: vec![
                CrateVersion {
                    name: "obsr-model".into(),
                    version: "1.1.0".into(),
                },
                CrateVersion {
                    name: "obsr-proto".into(),
                    version: "1.2.3".into(),
                },
            ],
            capacity: Some(ResourceVector {
                cpu_millis: 12_000,
                memory_bytes: 16 << 30,
                disk_bytes: 100 << 30,
            }),
            execution_class: ExecutionClass::Kvm as i32,
            capabilities: vec!["network".into(), "nested-virt".into()],
            incarnation: Some("process-1".into()),
        }),
        RequestMessage::Heartbeat(Heartbeat {
            slots: vec![
                SlotStatus {
                    slot: 0,
                    state: SlotState::Idle as i32,
                    job_id: 0,
                    attempt: 0,
                },
                SlotStatus {
                    slot: 1,
                    state: SlotState::Busy as i32,
                    job_id: JOB_ID,
                    attempt: ATTEMPT,
                },
            ],
        }),
        RequestMessage::Ready(Ready {
            free_slots: 1,
            free: Some(ResourceVector {
                cpu_millis: 6_000,
                memory_bytes: 8 << 30,
                disk_bytes: 50 << 30,
            }),
        }),
        RequestMessage::JobStarted(JobStarted {
            job_id: JOB_ID,
            attempt: ATTEMPT,
            slot: 1,
        }),
        RequestMessage::JobFinished(JobFinished {
            job_id: JOB_ID,
            attempt: ATTEMPT,
            outcome: JobOutcome::Succeeded as i32,
            committed: true,
        }),
        RequestMessage::RejectJob(RejectJob {
            job_id: JOB_ID,
            attempt: ATTEMPT,
            lease_id: LEASE_ID,
            reason: RejectReason::InsufficientResources as i32,
        }),
    ] {
        round_trip(SessionRequest {
            message: Some(message),
        });
    }
}

#[test]
fn hello_build_metadata_preserves_v1_wire_tags() {
    // Hello from a v1 worker before build metadata was added: fields 1, 9, 10, 11.
    let legacy = b"\x0a\x01w\x4a\x051.2.3\x50\x01\x58\x01";
    let mut hello = Hello::decode(&legacy[..]).expect("decode legacy Hello");
    assert_eq!(hello.worker_version, "1.2.3");
    assert!(hello.git_commit.is_empty());
    assert!(hello.crates.is_empty());

    // Fields 13 and 14, with name (1) and version (2) within the crate entry.
    let extended_fields = b"\x6a\x03git\x72\x0e\x0a\x05crate\x12\x051.0.0";
    let extended = [legacy.as_slice(), extended_fields.as_slice()].concat();
    hello.git_commit = "git".into();
    hello.crates.push(CrateVersion {
        name: "crate".into(),
        version: "1.0.0".into(),
    });
    assert_eq!(
        Hello::decode(extended.as_slice()).expect("decode extended Hello"),
        hello
    );
}

#[test]
fn hello_capacity_and_incarnation_fields_preserve_v1_wire_compatibility() {
    let legacy = b"\x0a\x01w\x12\x01p\x1a\x03x86\x22\x03x86\x22\x03arm\
                   \x2a\x11\x0a\x03avx\x10\x08\x18\x04\x20\x10\x28\x20\x30\x40\x38\x01\
                   \x32\x03kvm\x3a\x03ssd\x42\x06\x0a\x01v\x12\x01f\
                   \x4a\x051.2.3\x50\x01\x58\x02\x62\x06\x08\x13\x10\x02\x18\x14\
                   \x6a\x0c012345abcdef\x72\x06\x0a\x01n\x12\x01v";
    let mut hello = Hello {
        worker_id: "w".into(),
        pool: "p".into(),
        hostarch: "x86".into(),
        buildarch: vec!["x86".into(), "arm".into()],
        hardware: Some(Hardware {
            cpu_flags: vec!["avx".into()],
            processors: 8,
            jobs: 4,
            memory: 16,
            swap: 32,
            disk: 64,
            nativeonly: true,
        }),
        sandbox: "kvm".into(),
        hostlabels: vec!["ssd".into()],
        linux: Some(Linux {
            version: "v".into(),
            flavor: "f".into(),
        }),
        worker_version: "1.2.3".into(),
        protocol_revision: 1,
        slots: 2,
        resume: vec![ResumeJob {
            job_id: 19,
            attempt: 2,
            lease_id: 20,
        }],
        git_commit: "012345abcdef".into(),
        crates: vec![CrateVersion {
            name: "n".into(),
            version: "v".into(),
        }],
        capacity: None,
        execution_class: ExecutionClass::Unspecified as i32,
        capabilities: Vec::new(),
        incarnation: None,
    };
    assert_eq!(
        Hello::decode(&legacy[..]).expect("decode legacy Hello"),
        hello
    );

    hello.capacity = Some(ResourceVector {
        cpu_millis: 1,
        memory_bytes: 2,
        disk_bytes: 3,
    });
    hello.execution_class = ExecutionClass::Kvm as i32;
    hello.capabilities = vec!["foo".into(), "bar".into()];
    hello.incarnation = Some("process-1".into());
    assert_additive_wire_fields::<_, legacy::Hello>(
        &hello,
        legacy,
        b"\x7a\x06\x08\x01\x10\x02\x18\x03\x80\x01\x01\x8a\x01\x03foo\x8a\x01\x03bar\
          \x92\x01\x09process-1",
    );
}

#[test]
fn ready_free_field_preserves_v1_wire_compatibility() {
    let legacy = b"\x08\x02";
    let mut ready = Ready {
        free_slots: 2,
        free: None,
    };
    assert_eq!(
        Ready::decode(&legacy[..]).expect("decode legacy Ready"),
        ready
    );

    ready.free = Some(ResourceVector {
        cpu_millis: 4,
        memory_bytes: 5,
        disk_bytes: 6,
    });
    assert_additive_wire_fields::<_, legacy::Ready>(
        &ready,
        legacy,
        b"\x12\x06\x08\x04\x10\x05\x18\x06",
    );
}

#[test]
fn reject_job_wire_branch_is_unknown_to_legacy_readers() {
    let bytes = b"\x32\x08\x08\x13\x10\x02\x18\x14\x20\x03";
    let request = SessionRequest {
        message: Some(RequestMessage::RejectJob(RejectJob {
            job_id: 19,
            attempt: 2,
            lease_id: 20,
            reason: RejectReason::InvalidGrant as i32,
        })),
    };
    assert_eq!(
        SessionRequest::decode(&bytes[..]).expect("decode the RejectJob wire fixture"),
        request
    );
    let encoded = request.encode_to_vec();
    let legacy = legacy::SessionRequest::decode(encoded.as_slice())
        .expect("legacy reader skips the RejectJob branch");
    assert_eq!(legacy.message, None);
}

#[test]
fn job_progress_wire_branch_is_unknown_to_legacy_readers() {
    let bytes = b"\x3a\x0f\x08\x13\x10\x02\x18\x14\x22\x01f\x28\x03\x30\x05\x38\x08";
    let request = SessionRequest {
        message: Some(RequestMessage::JobProgress(JobProgress {
            job_id: 19,
            attempt: 2,
            lease_id: 20,
            unit: "f".into(),
            sequence: 3,
            completed: 5,
            total: 8,
            sstate_hits: None,
            sstate_queries: None,
        })),
    };
    assert_eq!(
        SessionRequest::decode(&bytes[..]).expect("decode the JobProgress wire fixture"),
        request
    );
    let encoded = request.encode_to_vec();
    assert_eq!(encoded.as_slice(), bytes);
    let legacy = legacy::SessionRequest::decode(encoded.as_slice())
        .expect("legacy reader skips the JobProgress branch");
    assert_eq!(legacy.message, None);
}

#[test]
fn job_progress_sstate_fields_preserve_revision_three_wire_compatibility() {
    let legacy = b"\x08\x13\x10\x02\x18\x14\x22\x01f\x28\x03\x30\x05\x38\x08";
    let mut progress = JobProgress::decode(&legacy[..]).expect("decode revision 3 JobProgress");
    assert_eq!(
        (progress.sstate_hits, progress.sstate_queries),
        (None, None)
    );

    for (hits, queries, wire_fields) in [(3, 5, b"\x40\x03\x48\x05"), (0, 0, b"\x40\x00\x48\x00")] {
        progress.sstate_hits = Some(hits);
        progress.sstate_queries = Some(queries);
        assert_additive_wire_fields::<_, legacy::JobProgressRev3>(&progress, legacy, wire_fields);
    }
    // In particular, the current encoder must not drop explicit zeros.
    round_trip(progress);
}

#[test]
fn gateway_session_messages_round_trip() {
    for message in [
        ResponseMessage::Welcome(Welcome {
            session_id: "session-1".into(),
            protocol_revision: 1,
            heartbeat_interval: 30,
        }),
        ResponseMessage::AssignJob(AssignJob {
            job_id: JOB_ID,
            attempt: ATTEMPT,
            lease_id: LEASE_ID,
            lease_expires_at: EXPIRES_AT,
            job_name: "project::package".into(),
            buildinfo: b"<buildinfo/>".to_vec(),
            capability_token: ASSIGN_BEARER.into(),
            grant: Some(ResourceGrant {
                charged: Some(ResourceVector {
                    cpu_millis: 4_000,
                    memory_bytes: 6 << 30,
                    disk_bytes: 25 << 30,
                }),
                jobs: 4,
                cpu_limit_millis: 6_000,
            }),
            yocto_task: None,
        }),
        ResponseMessage::LeaseRenewed(LeaseRenewed {
            job_id: JOB_ID,
            attempt: ATTEMPT,
            lease_id: LEASE_ID,
            lease_expires_at: EXPIRES_AT + 120,
            capability_token: RENEWAL_BEARER.into(),
        }),
        ResponseMessage::CancelJob(CancelJob {
            job_id: JOB_ID,
            attempt: ATTEMPT,
            mode: CancelMode::Badhost as i32,
        }),
        ResponseMessage::Sysrq(Sysrq {
            job_id: JOB_ID,
            attempt: ATTEMPT,
            key: "t".into(),
        }),
        ResponseMessage::Drain(Drain {
            reason: "maintenance".into(),
        }),
        ResponseMessage::UpgradeRequired(UpgradeRequired {
            minimum_worker_version: "2.0.0".into(),
            message: "protocol revision too old".into(),
        }),
    ] {
        round_trip(SessionResponse {
            message: Some(message),
        });
    }
}

#[test]
fn assign_job_grant_preserves_v1_wire_compatibility() {
    let legacy = b"\x08\x13\x10\x02\x18\x14\x20\x15\x2a\x01j\x32\x03<b>\x3a\x01t";
    let mut assignment = AssignJob {
        job_id: 19,
        attempt: 2,
        lease_id: 20,
        lease_expires_at: 21,
        job_name: "j".into(),
        buildinfo: b"<b>".to_vec(),
        capability_token: "t".into(),
        grant: None,
        yocto_task: None,
    };
    assert_eq!(
        AssignJob::decode(&legacy[..]).expect("decode legacy AssignJob"),
        assignment
    );

    assignment.grant = Some(ResourceGrant {
        charged: Some(ResourceVector {
            cpu_millis: 7,
            memory_bytes: 8,
            disk_bytes: 9,
        }),
        jobs: 2,
        cpu_limit_millis: 10,
    });
    let fields = b"\x42\x0c\x0a\x06\x08\x07\x10\x08\x18\x09\x10\x02\x18\x0a";
    assert_additive_wire_fields::<_, legacy::AssignJob>(&assignment, legacy, fields);
    assert_eq!(
        assignment.encode_to_vec(),
        [&legacy[..], &fields[..]].concat()
    );
}

#[test]
fn ordinary_recipe_check_keeps_literal_buildinfo_at_tag_six() {
    let cases = [
        (&b"\x32\x0c<buildinfo/>"[..], &b"<buildinfo/>"[..], Ok(None)),
        (
            b"\x32\x27<buildinfo><check>0</check></buildinfo>",
            b"<buildinfo><check>0</check></buildinfo>",
            Ok(Some(false)),
        ),
        (
            b"\x32\x27<buildinfo><check>1</check></buildinfo>",
            b"<buildinfo><check>1</check></buildinfo>",
            Ok(Some(true)),
        ),
        (
            b"\x32\x27<buildinfo><check>2</check></buildinfo>",
            b"<buildinfo><check>2</check></buildinfo>",
            Err(AssignmentPayloadError::InvalidBuildInfo),
        ),
    ];
    for (wire, xml, expected) in cases {
        let old = legacy::AssignJob::decode(wire).expect("old decoder accepts opaque XML");
        assert_eq!(old.buildinfo, xml);
        assert_eq!(old.encode_to_vec(), wire);

        let current = AssignJob::decode(wire).expect("current decoder accepts opaque XML");
        assert_eq!(current.buildinfo, xml);
        assert_eq!(current.encode_to_vec(), wire);
        let check = assignment_payload(&current).map(|payload| match payload {
            AssignmentPayload::Ordinary { check } => check,
            AssignmentPayload::Yocto(_) => panic!("field 6 must not select Yocto"),
        });
        assert_eq!(check, expected);
    }
}

#[test]
fn assignment_requires_exactly_one_payload() {
    // The same wire envelope can encode both fields: protobuf alone does not
    // enforce the contract, and a conflicting payload must not prefer either.
    let empty = AssignJob::decode(&[][..]).expect("empty envelope decodes");
    assert!(matches!(
        assignment_payload(&empty),
        Err(AssignmentPayloadError::Missing)
    ));

    let yocto = AssignJob::decode(&b"\x4a\x02\x08\x01"[..]).expect("Yocto envelope decodes");
    assert!(matches!(
        assignment_payload(&yocto),
        Ok(AssignmentPayload::Yocto(task)) if task.schema_version == 1
    ));

    let conflicting = AssignJob::decode(&b"\x32\x0c<buildinfo/>\x4a\x02\x08\x01"[..])
        .expect("conflicting envelope decodes");
    assert!(matches!(
        assignment_payload(&conflicting),
        Err(AssignmentPayloadError::Conflicting)
    ));
}

#[test]
fn recipe_check_capability_labels_are_exact_and_format_specific() {
    use RecipeCheckFormat::{Alpine, Arch, Debian, Rpm, Yocto};

    let labels = [
        (Rpm, "recipe-check-v1:rpm"),
        (Debian, "recipe-check-v1:debian"),
        (Arch, "recipe-check-v1:arch"),
        (Alpine, "recipe-check-v1:alpine"),
        (Yocto, "recipe-check-v1:yocto"),
    ];
    for (format, label) in labels {
        assert_eq!(format.capability(), label);
        assert_eq!(RecipeCheckFormat::from_capability(label), Some(format));
    }
    for unknown in [
        "recipe-check-v1",
        "recipe-check-v1:RPM",
        "recipe-check-v1:rpm ",
        "recipe-check-v2:rpm",
        "recipe-check-v1:*",
        "yocto",
    ] {
        assert_eq!(RecipeCheckFormat::from_capability(unknown), None);
    }

    for format in [Rpm, Debian, Arch, Alpine] {
        for check in [None, Some(true), Some(false)] {
            assert_eq!(
                supports_ordinary(format, check, |_| false),
                check != Some(false)
            );
            for (advertised_format, label) in labels {
                assert_eq!(
                    supports_ordinary(format, check, |capability| capability == label),
                    check != Some(false) || format == advertised_format,
                    "{format:?} with {check:?} and only {label}"
                );
            }
        }
    }
}

#[test]
fn yocto_task_is_an_additive_assign_job_field() {
    let legacy = b"\x08\x13\x10\x02\x18\x14\x20\x15\x2a\x01j\x3a\x01t\
                   \x42\x0c\x0a\x06\x08\x07\x10\x08\x18\x09\x10\x02\x18\x0a";
    let assignment = AssignJob {
        job_id: 19,
        attempt: 2,
        lease_id: 20,
        lease_expires_at: 21,
        job_name: "j".into(),
        buildinfo: Vec::new(),
        capability_token: "t".into(),
        grant: Some(ResourceGrant {
            charged: Some(ResourceVector {
                cpu_millis: 7,
                memory_bytes: 8,
                disk_bytes: 9,
            }),
            jobs: 2,
            cpu_limit_millis: 10,
        }),
        yocto_task: Some(YoctoTask {
            schema_version: 1,
            plan_id: 24,
            mode: YoctoMode::Batch.into(),
            units: vec!["f".into(), "g".into()],
            layers: vec![YoctoLayerSnapshot {
                project: "p".into(),
                commit: "g".into(),
                snapshot_id: 23,
                ..Default::default()
            }],
            inputs: vec![YoctoInputRef {
                domain: 7,
                kind: YoctoInputKind::Plan.into(),
                path: "a".into(),
                sha256: SHA256.into(),
            }],
            execution: None,
            ignore_sstate: Vec::new(),
            check_disabled_units: Vec::new(),
        }),
    };
    let fields = [
        &b"\x4a\x61\x08\x01\x10\x18\x18\x01\x22\x01f\x22\x01g\
           \x2a\x08\x0a\x01p\x12\x01g\x18\x17\x32\x49\x08\x07\x10\x03\x1a\x01a\x22\x40"[..],
        SHA256.as_bytes(),
    ]
    .concat();
    assert_additive_wire_fields::<_, legacy::AssignJob>(&assignment, legacy, &fields);
    assert_eq!(
        assignment.encode_to_vec(),
        [&legacy[..], fields.as_slice()].concat()
    );
}

#[test]
fn yocto_recipe_check_schema_versions_have_fixed_wire_layouts() {
    const V1: &[u8] = b"\x08\x01\x10\x18\x18\x01\x22\x08f:flavor\x22\x01g\
                        \x3a\x02\x08\x01\x42\x04zlib";
    const V2: &[u8] = b"\x08\x02\x10\x18\x18\x01\x22\x08f:flavor\x22\x01g\
                        \x3a\x02\x08\x01\x42\x04zlib\x4a\x08f:flavor\x4a\x01g";
    let mut task = YoctoTask {
        schema_version: 1,
        plan_id: 24,
        mode: YoctoMode::Batch.into(),
        units: vec!["f:flavor".into(), "g".into()],
        execution: Some(YoctoExecution {
            release: YoctoRelease::Kirkstone.into(),
            ..Default::default()
        }),
        ignore_sstate: vec!["zlib".into()],
        ..Default::default()
    };
    assert_eq!(YoctoTask::decode(V1).expect("decode schema 1"), task);
    assert_eq!(task.encode_to_vec(), V1);

    task.schema_version = 2;
    task.check_disabled_units = vec!["f:flavor".into(), "g".into()];
    assert_eq!(YoctoTask::decode(V2).expect("decode schema 2"), task);
    assert_eq!(task.encode_to_vec(), V2);

    // An immediately prior reader skips tag 9, but sees schema 2 rather
    // than silently treating the assignment as runnable schema 1.
    let mut old = legacy::YoctoTaskBeforeRecipeChecks::decode(V1).expect("old reader decodes v1");
    assert_eq!(old.encode_to_vec(), V1);
    old.schema_version = 2;
    assert_eq!(
        legacy::YoctoTaskBeforeRecipeChecks::decode(V2).expect("old reader skips tag 9"),
        old
    );
}

#[test]
fn yocto_execution_is_additive() {
    // Revision 3 task with tags 1–6 and a layer with tags 1–3.
    let old = b"\x08\x01\x10\x18\x18\x01\x22\x01f\x2a\x08\x0a\x01p\x12\x01g\x18\x17\x32\x00";
    let mut task = YoctoTask::decode(old.as_slice()).expect("decode old rev 3 task");
    assert!(task.execution.is_none());
    assert!(task.layers[0].mount.is_empty());
    assert!(task.layers[0].subdir.is_empty());
    assert_eq!(task.encode_to_vec(), old.as_slice());

    task.execution = Some(YoctoExecution {
        release: YoctoRelease::Kirkstone.into(),
        ..Default::default()
    });
    let execution = b"\x3a\x02\x08\x01";
    assert_additive_wire_fields::<_, legacy::YoctoTask>(&task, old, execution);
    assert_eq!(task.encode_to_vec(), [old.as_slice(), execution].concat());
    task.ignore_sstate = vec!["zlib".into()];
    assert_eq!(
        task.encode_to_vec(),
        [old.as_slice(), execution, b"\x42\x04zlib"].concat()
    );

    let layer = &mut task.layers[0];
    layer.mount = "m".into();
    layer.subdir = "s".into();
    assert_additive_wire_fields::<_, legacy::YoctoLayerSnapshot>(
        layer,
        b"\x0a\x01p\x12\x01g\x18\x17",
        b"\x22\x01m\x2a\x01s",
    );
    let encoded = task.encode_to_vec();
    assert_eq!(
        legacy::YoctoTask::decode(encoded.as_slice()).expect("old reader skips new fields"),
        legacy::YoctoTask::decode(old.as_slice()).expect("old reader accepts old fields")
    );
}

#[test]
fn yocto_snapshot_storage_url_is_additive() {
    let old_layer = b"\x0a\x01p\x12\x01g\x18\x17\x22\x01m\x2a\x01s";
    let mut layer = YoctoLayerSnapshot::decode(old_layer.as_slice()).expect("decode old layer");
    assert_eq!(layer.encode_to_vec(), old_layer.as_slice());
    layer.storage_url = "u".into();
    assert_additive_wire_fields::<_, legacy::YoctoLayerSnapshotRev3>(
        &layer,
        old_layer,
        b"\x32\x01u",
    );

    let old_bitbake = b"\x0a\x01p\x12\x01g\x18\x17";
    let mut bitbake =
        YoctoBitbakeSnapshot::decode(old_bitbake.as_slice()).expect("decode old BitBake snapshot");
    assert_eq!(bitbake.encode_to_vec(), old_bitbake.as_slice());
    bitbake.storage_url = "u".into();
    assert_additive_wire_fields::<_, legacy::YoctoBitbakeSnapshotRev3>(
        &bitbake,
        old_bitbake,
        b"\x22\x01u",
    );
}

fn yocto_execution_fixture() -> YoctoTask {
    const COMMIT: &str = "1234567890abcdef1234567890abcdef12345678";

    YoctoTask {
        schema_version: 1,
        plan_id: 24,
        mode: YoctoMode::Precise.into(),
        units: vec!["core-image-minimal".into()],
        layers: vec![YoctoLayerSnapshot {
            project: "Yocto:Products".into(),
            commit: COMMIT.into(),
            snapshot_id: 10,
            mount: "products".into(),
            subdir: "layers/meta-product".into(),
            storage_url: "https://layer.example/src".into(),
        }],
        inputs: vec![YoctoInputRef {
            domain: 7,
            kind: YoctoInputKind::Plan.into(),
            path: "24/plan.json.zst".into(),
            sha256: SHA256.into(),
        }],
        execution: Some(YoctoExecution {
            release: YoctoRelease::Scarthgap.into(),
            executor_image: format!("sha256:{SHA256}"),
            context_digest: SHA256.into(),
            bitbake: Some(YoctoBitbakeSnapshot {
                project: "Yocto:BitBake".into(),
                commit: COMMIT.into(),
                snapshot_id: 23,
                storage_url: "https://bitbake.example/src".into(),
            }),
            machine: "qemux86-64".into(),
            distro: "nodistro".into(),
            local_conf: "# build configuration\n".into(),
            targets: vec!["core-image-minimal".into()],
            revisions: [
                ("zlib".into(), COMMIT.into()),
                ("bzip2".into(), COMMIT.into()),
            ]
            .into(),
            core_project: Some("Yocto:Core".into()),
            domain_chain: vec![8, 7],
        }),
        ignore_sstate: vec!["core-image-minimal".into()],
        check_disabled_units: Vec::new(),
    }
}

#[test]
fn yocto_recipe_checks_use_the_current_session_on_assignment_and_resume() {
    const YOCTO: &[&str] = &["yocto"];
    const CHECKS: &[&str] = &["recipe-check-v1:yocto"];
    const BOTH: &[&str] = &["yocto", "recipe-check-v1:yocto"];
    let v1 = yocto_execution_fixture();
    let v2 = YoctoTask {
        schema_version: 2,
        check_disabled_units: vec!["core-image-minimal".into()],
        ..v1.clone()
    };
    validate_task_for_session(&v2, 3, |capability| BOTH.contains(&capability))
        .expect("the original session could start this assignment");

    for (revision, labels, permits_v1, permits_v2) in [
        (1, BOTH, false, false),
        (2, BOTH, false, false),
        (3, &[][..], false, false),
        (3, CHECKS, false, false),
        (3, YOCTO, true, false),
        (3, &["yocto", "recipe-check-v1:rpm"], true, false),
        (3, &["yocto", "recipe-check-v1:Yocto"], true, false),
        (3, BOTH, true, true),
        (4, BOTH, true, true),
    ] {
        let has_capability = |capability: &str| labels.contains(&capability);
        // Apply the same gate to fresh dispatch and to the current Hello and
        // Welcome when resuming an assignment that passed the original gate.
        for (checks_disabled, task, allowed) in [(false, &v1, permits_v1), (true, &v2, permits_v2)]
        {
            assert_eq!(
                supports_yocto(revision, checks_disabled, has_capability),
                allowed,
                "revision {revision}, labels {labels:?}, schema {}",
                task.schema_version
            );
            assert_eq!(
                validate_task_for_session(task, revision, has_capability),
                if allowed {
                    Ok(())
                } else {
                    Err(YoctoTaskError::UnsupportedSession)
                },
                "resume at revision {revision}, labels {labels:?}, schema {}",
                task.schema_version
            );
        }
    }
}

#[test]
fn yocto_execution_round_trips() {
    let task = yocto_execution_fixture();
    validate_task(&task).expect("complete task is valid");
    let mut old = task.clone();
    old.execution = None;
    let encoded = old.encode_to_vec();
    let old = YoctoTask::decode(encoded.as_slice()).expect("decode task without execution");
    assert_eq!(validate_task(&old), Err(YoctoTaskError::MissingExecution));

    let mut old = task.clone();
    old.layers[0].storage_url.clear();
    let old =
        YoctoTask::decode(old.encode_to_vec().as_slice()).expect("decode task without layer URL");
    assert_eq!(validate_task(&old), Err(YoctoTaskError::LayerStorageUrl));

    let mut old = task.clone();
    old.layers.clear();
    old.execution
        .as_mut()
        .expect("fixture has execution")
        .bitbake
        .as_mut()
        .expect("fixture has BitBake")
        .storage_url
        .clear();
    let old =
        YoctoTask::decode(old.encode_to_vec().as_slice()).expect("decode task without BitBake URL");
    assert_eq!(validate_task(&old), Err(YoctoTaskError::BitbakeStorageUrl));

    round_trip(AssignJob {
        yocto_task: Some(task),
        ..Default::default()
    });
}

#[test]
fn stream_log_messages_round_trip() {
    round_trip(StreamLogRequest {
        job_id: JOB_ID,
        attempt: ATTEMPT,
        offset: 1 << 33,
        data: vec![b'\n', 0, 0xff],
    });
    round_trip(StreamLogResponse {
        received_offset: (1 << 33) + 3,
    });
}

#[test]
fn resolve_inputs_messages_round_trip() {
    round_trip(ResolveInputsRequest {
        job_id: JOB_ID,
        attempt: ATTEMPT,
    });
    round_trip(ResolveInputsResponse {
        sources: vec![SourceInput {
            name: "package.spec".into(),
            md5: MD5.into(),
            sha256: SHA256.into(),
            size: 5,
            url: "https://storage.example/source/123".into(),
        }],
        binaries: vec![BinaryInput {
            project: "Base".into(),
            repository: "standard".into(),
            arch: "x86_64".into(),
            package: "lib".into(),
            name: "lib".into(),
            filename: "lib-1-1.x86_64.rpm".into(),
            hdrmd5: MD5.into(),
            sha256: SHA256.into(),
            size: (1 << 32) + 5,
            url: "https://storage.example/binary/456".into(),
        }],
    });
}

#[test]
fn project_certificate_has_only_the_attempt_and_opaque_certificate_bytes_on_the_wire() {
    let request = ProjectCertificateGetRequest {
        job_id: JOB_ID,
        attempt: ATTEMPT,
    };
    let request_wire = [0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x20, 0x10, 0x02];
    assert_eq!(request.encode_to_vec(), request_wire);
    assert_eq!(
        ProjectCertificateGetRequest::decode(request_wire.as_slice())
            .expect("decode the attempt fixture"),
        request
    );
    let response = ProjectCertificateGetResponse {
        certificate_pem: vec![0x00, 0xff],
    };
    let response_wire = [0x0a, 0x02, 0x00, 0xff];
    assert_eq!(response.encode_to_vec(), response_wire);
    assert_eq!(
        ProjectCertificateGetResponse::decode(response_wire.as_slice())
            .expect("decode the opaque bytes fixture"),
        response
    );
}

#[test]
fn project_public_key_request_has_only_the_attempt_on_the_wire() {
    let request = ProjectPublicKeyGetRequest {
        job_id: JOB_ID,
        attempt: u32::MAX,
    };
    let wire = [
        0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x20, 0x10, 0xff, 0xff, 0xff, 0xff, 0x0f,
    ];
    assert_eq!(request.encode_to_vec(), wire);
    assert_eq!(
        ProjectPublicKeyGetRequest::decode(wire.as_slice()).expect("decode the attempt fixture"),
        request
    );
}

#[test]
fn project_public_key_response_has_only_opaque_key_bytes_on_the_wire() {
    let response = ProjectPublicKeyGetResponse {
        public_key_armored: vec![0x00, 0xff],
    };
    let wire = [0x0a, 0x02, 0x00, 0xff];
    assert_eq!(response.encode_to_vec(), wire);
    assert_eq!(
        ProjectPublicKeyGetResponse::decode(wire.as_slice())
            .expect("decode the opaque bytes fixture"),
        response
    );
}

#[test]
fn begin_upload_messages_round_trip() {
    round_trip(BeginUploadRequest {
        job_id: JOB_ID,
        attempt: ATTEMPT,
    });
    round_trip(BeginUploadResponse {
        upload_url: "https://storage.example/upload/789".into(),
        max_chunk_bytes: 128 << 10,
        expires_at: EXPIRES_AT,
    });
}

#[test]
fn commit_result_messages_round_trip() {
    round_trip(CommitResultRequest {
        job_id: JOB_ID,
        attempt: ATTEMPT,
        lease_id: LEASE_ID,
        outcome: JobOutcome::Failed as i32,
        files: vec![ResultFile {
            name: "logs/build.log".into(),
            size: 5,
            sha256: SHA256.into(),
            md5: MD5.into(),
        }],
        telemetry: Some(telemetry_fixture()),
        boot_failure: None,
        yocto_output: None,
    });
    round_trip(CommitResultResponse {
        status: CommitResultStatus::Mismatch as i32,
        mismatched: vec!["logs/build.log".into()],
    });
}

#[test]
fn commit_result_telemetry_preserves_v1_wire_compatibility() {
    let legacy = b"\x08\x13\x10\x02\x18\x14\x20\x02\
                   \x2a\x0b\x0a\x01f\x10\x05\x1a\x01s\x22\x01m";
    let mut request = CommitResultRequest {
        job_id: 19,
        attempt: 2,
        lease_id: 20,
        outcome: JobOutcome::Failed as i32,
        files: vec![ResultFile {
            name: "f".into(),
            size: 5,
            sha256: "s".into(),
            md5: "m".into(),
        }],
        telemetry: None,
        boot_failure: None,
        yocto_output: None,
    };
    assert_eq!(
        CommitResultRequest::decode(&legacy[..]).expect("decode legacy CommitResultRequest"),
        request
    );

    request.telemetry = Some(telemetry_fixture());
    assert_additive_wire_fields::<_, legacy::CommitResultRequest>(
        &request,
        legacy,
        b"\x32\x2d\x08\x01\x10\x02\x18\x03\x20\x04\x28\x05\x30\x06\x38\x07\x40\x08\
          \x48\x09\x50\x0a\x58\x0b\x60\x0c\x68\x0d\x70\x0e\x78\x0f\x80\x01\x10\
          \x8a\x01\x03\x01\x02\x03\x92\x01\x03oom",
    );
}

#[test]
fn project_boot_failures_preserve_revision_two_commit_wire_compatibility() {
    let revision_two = b"\x08\x13\x10\x02\x18\x14\x20\x02\x32\x02\x50\x01";
    let mut request = CommitResultRequest {
        job_id: 19,
        attempt: 2,
        lease_id: 20,
        outcome: JobOutcome::Failed as i32,
        files: Vec::new(),
        telemetry: Some(ResourceTelemetry {
            oom_kills: Some(1),
            ..Default::default()
        }),
        boot_failure: None,
        yocto_output: None,
    };
    assert_eq!(
        CommitResultRequest::decode(&revision_two[..]).expect("decode revision 2 commit"),
        request
    );
    assert_eq!(request.encode_to_vec().as_slice(), revision_two);

    for (phase, wire) in [
        (BootFailure::Unspecified, b"\x38\x00"),
        (BootFailure::Input, b"\x38\x01"),
        (BootFailure::Launch, b"\x38\x02"),
        (BootFailure::Handshake, b"\x38\x03"),
        (BootFailure::Session, b"\x38\x04"),
    ] {
        request.boot_failure = Some(phase.into());
        assert_additive_wire_fields::<_, legacy::ResourceCommitResultRequest>(
            &request,
            revision_two,
            wire,
        );
        assert_eq!(
            request.encode_to_vec(),
            [&revision_two[..], &wire[..]].concat(),
            "{phase:?}"
        );
    }
}

fn partial_batch_results() -> Vec<YoctoUnitResult> {
    vec![
        YoctoUnitResult {
            unit: "f".into(),
            status: Some(UnitStatus::Succeeded(YoctoSucceeded {
                actual_signature: SHA256.into(),
            })),
        },
        YoctoUnitResult {
            unit: "g".into(),
            status: Some(UnitStatus::Failed(YoctoFailed {
                actual_signature: None,
                details: Some("x".into()),
            })),
        },
        YoctoUnitResult {
            unit: "h".into(),
            status: Some(UnitStatus::Blocked(YoctoBlocked {
                dependency: "g".into(),
            })),
        },
    ]
}

#[test]
fn yocto_result_is_an_additive_commit_result_field() {
    let legacy = [
        &b"\x08\x13\x10\x02\x18\x14\x20\x02\x2a\x47\x0a\x01f\x10\x05\x1a\x40"[..],
        SHA256.as_bytes(),
    ]
    .concat();
    let request = CommitResultRequest {
        job_id: 19,
        attempt: 2,
        lease_id: 20,
        outcome: JobOutcome::Failed.into(),
        files: vec![ResultFile {
            name: "f".into(),
            size: 5,
            sha256: SHA256.into(),
            md5: String::new(),
        }],
        telemetry: None,
        boot_failure: None,
        yocto_output: Some(YoctoBuildOutput {
            schema_version: 1,
            units: partial_batch_results(),
            artifacts: vec![YoctoBuildArtifact {
                unit: "f".into(),
                path: "f".into(),
                sha256: SHA256.into(),
                size: 5,
            }],
        }),
    };
    let fields = [
        &b"\x42\xab\x01\x08\x01\x12\x47\x0a\x01f\x12\x42\x0a\x40"[..],
        SHA256.as_bytes(),
        b"\x12\x08\x0a\x01g\x1a\x03\x12\x01x\x12\x08\x0a\x01h\x22\x03\x0a\x01g\
          \x1a\x4a\x0a\x01f\x12\x01f\x1a\x40",
        SHA256.as_bytes(),
        b"\x20\x05",
    ]
    .concat();
    assert_additive_wire_fields::<_, legacy::ProjectBootCommitResultRequest>(
        &request, &legacy, &fields,
    );
    assert_eq!(request.encode_to_vec(), [&legacy[..], &fields[..]].concat());
}

#[test]
fn yocto_batch_round_trips_hundreds_of_units_and_a_full_file_manifest() {
    let mut units = partial_batch_results();
    units.extend((0..500).map(|index| YoctoUnitResult {
        unit: format!("failed:{index}"),
        status: Some(UnitStatus::Failed(YoctoFailed {
            actual_signature: Some(SHA256.into()),
            details: None,
        })),
    }));
    let (files, artifacts) = (0..4096)
        .map(|index| {
            let path = format!("deploy/pkg-{index}");
            (
                ResultFile {
                    name: path.clone(),
                    sha256: SHA256.into(),
                    md5: MD5.into(),
                    size: 5,
                },
                YoctoBuildArtifact {
                    unit: "f".into(),
                    path,
                    sha256: SHA256.into(),
                    size: 5,
                },
            )
        })
        .unzip();
    round_trip(CommitResultRequest {
        job_id: JOB_ID,
        attempt: ATTEMPT,
        lease_id: LEASE_ID,
        outcome: JobOutcome::Failed.into(),
        files,
        yocto_output: Some(YoctoBuildOutput {
            schema_version: 1,
            units,
            artifacts,
        }),
        ..Default::default()
    });
}

#[test]
fn resource_telemetry_distinguishes_absent_measurements_from_zero() {
    let absent = ResourceTelemetry {
        setup_wall_ms: None,
        setup_cpu_ms: None,
        main_wall_ms: None,
        main_cpu_ms: None,
        post_wall_ms: None,
        post_cpu_ms: None,
        working_set_peak_bytes: None,
        memory_peak_bytes: None,
        disk_peak_bytes: None,
        oom_kills: None,
        disk_evictions: None,
        cpu_pressure_us: None,
        memory_pressure_us: None,
        io_pressure_us: None,
        sample_interval_ms: None,
        sample_count: None,
        log_signals: Vec::new(),
        evidence: String::new(),
    };
    assert_eq!(
        ResourceTelemetry::decode(&[][..]).expect("decode unreported measurements"),
        absent
    );
    assert!(absent.encode_to_vec().is_empty());

    round_trip(ResourceTelemetry {
        setup_wall_ms: Some(0),
        setup_cpu_ms: Some(0),
        main_wall_ms: Some(0),
        main_cpu_ms: Some(0),
        post_wall_ms: Some(0),
        post_cpu_ms: Some(0),
        working_set_peak_bytes: Some(0),
        memory_peak_bytes: Some(0),
        disk_peak_bytes: Some(0),
        oom_kills: Some(0),
        disk_evictions: Some(0),
        cpu_pressure_us: Some(0),
        memory_pressure_us: Some(0),
        io_pressure_us: Some(0),
        sample_interval_ms: Some(0),
        sample_count: Some(0),
        ..absent
    });
}

#[test]
fn ready_distinguishes_absent_free_resources_from_zero() {
    let absent = Ready {
        free_slots: 1,
        free: None,
    };
    let zero = Ready {
        free_slots: 1,
        free: Some(ResourceVector::default()),
    };
    assert_eq!(absent.encode_to_vec(), [0x08, 0x01]);
    assert_eq!(zero.encode_to_vec(), [0x08, 0x01, 0x12, 0x00]);
    round_trip(absent);
    round_trip(zero);
}

#[test]
fn unknown_field_does_not_hide_known_fields() {
    // job_id = 42, attempt = 2, and an unknown varint field #15 = 1.
    let decoded = ResolveInputsRequest::decode([0x08, 42, 0x10, 2, 0x78, 1].as_slice())
        .expect("a future field must not prevent decoding known fields");
    assert_eq!(
        decoded,
        ResolveInputsRequest {
            job_id: 42,
            attempt: 2,
        }
    );
}

#[test]
fn unknown_session_branch_is_left_unset() {
    // Unknown length-delimited field #15 with an empty message body.
    let bytes = [0x7a, 0];
    let request = SessionRequest::decode(bytes.as_slice()).expect("decode future worker message");
    let response =
        SessionResponse::decode(bytes.as_slice()).expect("decode future gateway message");
    assert_eq!(request.message, None);
    assert_eq!(response.message, None);
}

#[test]
fn unknown_enum_is_unspecified_to_typed_consumers() {
    // job_id = 42, attempt = 2, and the unknown CancelMode 99.
    let cancel = CancelJob::decode([0x08, 42, 0x10, 2, 0x18, 99].as_slice())
        .expect("decode an unknown cancellation mode");
    assert_eq!(cancel.mode, 99);
    assert_eq!(cancel.mode(), CancelMode::Unspecified);
}

#[test]
fn resource_enum_discriminants_match_v1() {
    assert_eq!(
        [
            ExecutionClass::Unspecified,
            ExecutionClass::Kvm,
            ExecutionClass::Container,
            ExecutionClass::Kata,
        ]
        .map(|class| class as i32),
        [0, 1, 2, 3]
    );
    assert_eq!(
        [
            RejectReason::Unspecified,
            RejectReason::InsufficientResources,
            RejectReason::ExceedsCapacity,
            RejectReason::InvalidGrant,
        ]
        .map(|reason| reason as i32),
        [0, 1, 2, 3]
    );
    assert_eq!(LogSignal::Unspecified as i32, 0);
}

#[test]
fn unknown_resource_enums_are_unspecified_to_typed_consumers() {
    let hello = Hello::decode(&b"\x80\x01\x63"[..]).expect("decode an unknown execution class");
    assert_eq!(hello.execution_class, 99);
    assert_eq!(hello.execution_class(), ExecutionClass::Unspecified);

    let rejection = RejectJob::decode(&b"\x20\x63"[..]).expect("decode an unknown reject reason");
    assert_eq!(rejection.reason, 99);
    assert_eq!(rejection.reason(), RejectReason::Unspecified);

    let telemetry = ResourceTelemetry::decode(&b"\x8a\x01\x03\x01\x63\x03"[..])
        .expect("decode log signals that include an unknown value");
    assert_eq!(telemetry.log_signals, [1, 99, 3]);
    let signals: Vec<_> = telemetry
        .log_signals
        .into_iter()
        .map(|value| LogSignal::try_from(value).unwrap_or(LogSignal::Unspecified))
        .collect();
    assert_eq!(
        signals,
        [
            LogSignal::KernelOom,
            LogSignal::Unspecified,
            LogSignal::ParallelRace,
        ]
    );
}

#[test]
fn session_debug_does_not_expose_bearer_credentials() {
    for (bearer, message) in [
        (
            ASSIGN_BEARER,
            ResponseMessage::AssignJob(AssignJob {
                capability_token: ASSIGN_BEARER.into(),
                ..Default::default()
            }),
        ),
        (
            RENEWAL_BEARER,
            ResponseMessage::LeaseRenewed(LeaseRenewed {
                capability_token: RENEWAL_BEARER.into(),
                ..Default::default()
            }),
        ),
    ] {
        let response = SessionResponse {
            message: Some(message),
        };
        assert!(
            !format!("{response:?}").contains(bearer),
            "session debug output leaked a bearer credential"
        );
    }
}

#[test]
fn commit_result_debug_does_not_expose_telemetry_evidence() {
    const EVIDENCE: &str = "private log excerpt: résumé";
    let request = CommitResultRequest {
        telemetry: Some(ResourceTelemetry {
            evidence: EVIDENCE.into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let debug = format!("{request:?}");
    assert!(
        !debug.contains("private log excerpt"),
        "commit result debug output leaked telemetry evidence"
    );
    assert!(debug.contains(&format!("evidence_bytes: {}", EVIDENCE.len())));
}

#[test]
fn yocto_debug_redacts_sensitive_fields_even_when_logged_directly() {
    const SECRET: &str = "private yocto value";
    const LAYER_URL: &str = "https://private-layer.example/prefix";
    const BITBAKE_URL: &str = "https://private-bitbake.example/prefix";
    const CHECK_DISABLED_UNIT: &str = "private-recipe:flavor";
    let layer = YoctoLayerSnapshot {
        project: SECRET.into(),
        commit: SECRET.into(),
        snapshot_id: 23,
        mount: SECRET.into(),
        subdir: SECRET.into(),
        storage_url: LAYER_URL.into(),
    };
    let bitbake = YoctoBitbakeSnapshot {
        project: SECRET.into(),
        commit: SECRET.into(),
        snapshot_id: 19,
        storage_url: BITBAKE_URL.into(),
    };
    let execution = YoctoExecution {
        release: YoctoRelease::Kirkstone.into(),
        executor_image: SECRET.into(),
        context_digest: SHA256.into(),
        bitbake: Some(bitbake.clone()),
        machine: SECRET.into(),
        distro: SECRET.into(),
        local_conf: SECRET.into(),
        targets: vec![SECRET.into()],
        revisions: [(SECRET.into(), SECRET.into())].into(),
        core_project: Some(SECRET.into()),
        domain_chain: vec![7, 1],
    };
    let debug = format!("{execution:?}");
    assert!(debug.contains(SHA256));
    assert!(debug.contains(&format!("local_conf_bytes: {}", SECRET.len())));
    let invalid_digest = YoctoExecution {
        context_digest: SECRET.into(),
        ..Default::default()
    };
    let input = YoctoInputRef {
        domain: 7,
        kind: YoctoInputKind::Download.into(),
        path: SECRET.into(),
        sha256: SECRET.into(),
    };
    let failed = YoctoFailed {
        actual_signature: Some(SECRET.into()),
        details: Some(SECRET.into()),
    };
    let status = YoctoUnitResult {
        unit: SECRET.into(),
        status: Some(UnitStatus::Failed(failed.clone())),
    };
    let artifact = YoctoBuildArtifact {
        unit: SECRET.into(),
        path: SECRET.into(),
        sha256: SECRET.into(),
        size: 5,
    };
    let leaves = [
        format!("{layer:?}"),
        format!("{bitbake:?}"),
        debug,
        format!("{invalid_digest:?}"),
        format!("{input:?}"),
        format!("{failed:?}"),
        format!("{status:?}"),
        format!("{artifact:?}"),
        format!(
            "{:?}",
            YoctoSucceeded {
                actual_signature: SECRET.into(),
            }
        ),
        format!(
            "{:?}",
            YoctoBlocked {
                dependency: SECRET.into(),
            }
        ),
    ];
    let task = YoctoTask {
        schema_version: 2,
        units: vec![SECRET.into()],
        layers: vec![layer],
        inputs: vec![input],
        execution: Some(execution),
        check_disabled_units: vec![CHECK_DISABLED_UNIT.into()],
        ..Default::default()
    };
    let task_debug = format!("{task:?}");
    let assignment = SessionResponse {
        message: Some(ResponseMessage::AssignJob(AssignJob {
            yocto_task: Some(task),
            ..Default::default()
        })),
    };
    let progress = SessionRequest {
        message: Some(RequestMessage::JobProgress(JobProgress {
            unit: SECRET.into(),
            sstate_hits: Some(3),
            sstate_queries: Some(5),
            ..Default::default()
        })),
    };
    let commit = CommitResultRequest {
        files: vec![ResultFile {
            name: SECRET.into(),
            sha256: SECRET.into(),
            ..Default::default()
        }],
        yocto_output: Some(YoctoBuildOutput {
            schema_version: 1,
            units: vec![status],
            artifacts: vec![artifact],
        }),
        ..Default::default()
    };
    for debug in leaves.into_iter().chain([
        task_debug,
        format!("{assignment:?}"),
        format!("{progress:?}"),
        format!("{commit:?}"),
    ]) {
        for value in [SECRET, LAYER_URL, BITBAKE_URL, CHECK_DISABLED_UNIT] {
            assert!(!debug.contains(value), "Yocto Debug leaked an input field");
        }
    }
}

// History of worker.v1 layouts. Keep their tags independent of the current
// generated types, reusing only messages that did not change.
mod legacy {
    use obsr_proto::worker::v1::{
        BootFailure, CrateVersion, Hardware, Heartbeat, JobFinished, JobOutcome, JobStarted, Linux,
        ResourceTelemetry, ResultFile, ResumeJob, YoctoExecution, YoctoInputRef, YoctoMode,
    };
    use prost::{Message, Oneof};

    #[derive(Clone, PartialEq, Message)]
    pub(super) struct Hello {
        #[prost(string, tag = "1")]
        worker_id: String,
        #[prost(string, tag = "2")]
        pool: String,
        #[prost(string, tag = "3")]
        hostarch: String,
        #[prost(string, repeated, tag = "4")]
        buildarch: Vec<String>,
        #[prost(message, optional, tag = "5")]
        hardware: Option<Hardware>,
        #[prost(string, tag = "6")]
        sandbox: String,
        #[prost(string, repeated, tag = "7")]
        hostlabels: Vec<String>,
        #[prost(message, optional, tag = "8")]
        linux: Option<Linux>,
        #[prost(string, tag = "9")]
        worker_version: String,
        #[prost(uint32, tag = "10")]
        protocol_revision: u32,
        #[prost(uint32, tag = "11")]
        slots: u32,
        #[prost(message, repeated, tag = "12")]
        resume: Vec<ResumeJob>,
        #[prost(string, tag = "13")]
        git_commit: String,
        #[prost(message, repeated, tag = "14")]
        crates: Vec<CrateVersion>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub(super) struct Ready {
        #[prost(uint32, tag = "1")]
        free_slots: u32,
    }

    #[derive(Clone, PartialEq, Message)]
    pub(super) struct AssignJob {
        #[prost(uint64, tag = "1")]
        job_id: u64,
        #[prost(uint32, tag = "2")]
        attempt: u32,
        #[prost(uint64, tag = "3")]
        lease_id: u64,
        #[prost(uint64, tag = "4")]
        lease_expires_at: u64,
        #[prost(string, tag = "5")]
        job_name: String,
        #[prost(bytes = "vec", tag = "6")]
        pub(super) buildinfo: Vec<u8>,
        #[prost(string, tag = "7")]
        capability_token: String,
    }

    #[derive(Clone, PartialEq, Message)]
    pub(super) struct YoctoTask {
        #[prost(uint32, tag = "1")]
        schema_version: u32,
        #[prost(int64, tag = "2")]
        plan_id: i64,
        #[prost(enumeration = "YoctoMode", tag = "3")]
        mode: i32,
        #[prost(string, repeated, tag = "4")]
        units: Vec<String>,
        #[prost(message, repeated, tag = "5")]
        layers: Vec<YoctoLayerSnapshot>,
        #[prost(message, repeated, tag = "6")]
        inputs: Vec<YoctoInputRef>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub(super) struct YoctoTaskBeforeRecipeChecks {
        #[prost(uint32, tag = "1")]
        pub(super) schema_version: u32,
        #[prost(int64, tag = "2")]
        plan_id: i64,
        #[prost(enumeration = "YoctoMode", tag = "3")]
        mode: i32,
        #[prost(string, repeated, tag = "4")]
        units: Vec<String>,
        #[prost(message, repeated, tag = "5")]
        layers: Vec<obsr_proto::worker::v1::YoctoLayerSnapshot>,
        #[prost(message, repeated, tag = "6")]
        inputs: Vec<YoctoInputRef>,
        #[prost(message, optional, tag = "7")]
        execution: Option<YoctoExecution>,
        #[prost(string, repeated, tag = "8")]
        ignore_sstate: Vec<String>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub(super) struct YoctoLayerSnapshot {
        #[prost(string, tag = "1")]
        project: String,
        #[prost(string, tag = "2")]
        commit: String,
        #[prost(int64, tag = "3")]
        snapshot_id: i64,
    }

    #[derive(Clone, PartialEq, Message)]
    pub(super) struct YoctoLayerSnapshotRev3 {
        #[prost(string, tag = "1")]
        project: String,
        #[prost(string, tag = "2")]
        commit: String,
        #[prost(int64, tag = "3")]
        snapshot_id: i64,
        #[prost(string, tag = "4")]
        mount: String,
        #[prost(string, tag = "5")]
        subdir: String,
    }

    #[derive(Clone, PartialEq, Message)]
    pub(super) struct YoctoBitbakeSnapshotRev3 {
        #[prost(string, tag = "1")]
        project: String,
        #[prost(string, tag = "2")]
        commit: String,
        #[prost(int64, tag = "3")]
        snapshot_id: i64,
    }

    #[derive(Clone, PartialEq, Message)]
    pub(super) struct CommitResultRequest {
        #[prost(uint64, tag = "1")]
        job_id: u64,
        #[prost(uint32, tag = "2")]
        attempt: u32,
        #[prost(uint64, tag = "3")]
        lease_id: u64,
        #[prost(enumeration = "JobOutcome", tag = "4")]
        outcome: i32,
        #[prost(message, repeated, tag = "5")]
        files: Vec<ResultFile>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub(super) struct ResourceCommitResultRequest {
        #[prost(uint64, tag = "1")]
        job_id: u64,
        #[prost(uint32, tag = "2")]
        attempt: u32,
        #[prost(uint64, tag = "3")]
        lease_id: u64,
        #[prost(enumeration = "JobOutcome", tag = "4")]
        outcome: i32,
        #[prost(message, repeated, tag = "5")]
        files: Vec<ResultFile>,
        #[prost(message, optional, tag = "6")]
        telemetry: Option<ResourceTelemetry>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub(super) struct ProjectBootCommitResultRequest {
        #[prost(uint64, tag = "1")]
        job_id: u64,
        #[prost(uint32, tag = "2")]
        attempt: u32,
        #[prost(uint64, tag = "3")]
        lease_id: u64,
        #[prost(enumeration = "JobOutcome", tag = "4")]
        outcome: i32,
        #[prost(message, repeated, tag = "5")]
        files: Vec<ResultFile>,
        #[prost(message, optional, tag = "6")]
        telemetry: Option<ResourceTelemetry>,
        #[prost(enumeration = "BootFailure", optional, tag = "7")]
        boot_failure: Option<i32>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub(super) struct JobProgressRev3 {
        #[prost(uint64, tag = "1")]
        job_id: u64,
        #[prost(uint32, tag = "2")]
        attempt: u32,
        #[prost(uint64, tag = "3")]
        lease_id: u64,
        #[prost(string, tag = "4")]
        unit: String,
        #[prost(uint64, tag = "5")]
        sequence: u64,
        #[prost(uint64, tag = "6")]
        completed: u64,
        #[prost(uint64, tag = "7")]
        total: u64,
    }

    #[derive(Clone, PartialEq, Message)]
    pub(super) struct SessionRequest {
        #[prost(oneof = "Request", tags = "1, 2, 3, 4, 5")]
        pub(super) message: Option<Request>,
    }

    #[derive(Clone, PartialEq, Oneof)]
    pub(super) enum Request {
        #[prost(message, tag = "1")]
        Hello(Box<Hello>),
        #[prost(message, tag = "2")]
        Heartbeat(Heartbeat),
        #[prost(message, tag = "3")]
        Ready(Ready),
        #[prost(message, tag = "4")]
        JobStarted(JobStarted),
        #[prost(message, tag = "5")]
        JobFinished(JobFinished),
    }
}
