use std::fmt::Debug;

use obsr_proto::worker::v1::{
    AssignJob, BeginUploadRequest, BeginUploadResponse, BinaryInput, CancelJob, CancelMode,
    CommitResultRequest, CommitResultResponse, CommitResultStatus, CrateVersion, Drain, Hardware,
    Heartbeat, Hello, JobFinished, JobOutcome, JobStarted, LeaseRenewed, Linux, Ready,
    ResolveInputsRequest, ResolveInputsResponse, ResultFile, ResumeJob, SessionRequest,
    SessionResponse, SlotState, SlotStatus, SourceInput, StreamLogRequest, StreamLogResponse,
    Sysrq, UpgradeRequired, Welcome, session_request::Message as RequestMessage,
    session_response::Message as ResponseMessage,
};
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
        RequestMessage::Ready(Ready { free_slots: 1 }),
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
    });
    round_trip(CommitResultResponse {
        status: CommitResultStatus::Mismatch as i32,
        mismatched: vec!["logs/build.log".into()],
    });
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
