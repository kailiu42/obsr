use obsr_proto::builder::{
    CodecError, MAX_CHUNK_BYTES, MAX_FRAME_BYTES, PROTOCOL_MAJOR, PROTOCOL_MINOR, decode_frame,
    encode_frame, frame_body_len, v1,
};
use prost::Message as _;
use v1::build_limits::Budget;
use v1::build_spec::Identity;
use v1::envelope::Body;
use v1::tool_status::Status;
use v1::window_ack::Stream;

const SUCCESS: &str = include_str!("fixtures/builder/v1/success.hex");
const TERMINALS: &str = include_str!("fixtures/builder/v1/terminals.hex");
const COMPAT: &str = include_str!("fixtures/builder/v1/compat.hex");
const SPEC: &str = include_str!("fixtures/builder/v1/spec.hex");

const RUN_ID: &str = "run-1";
const WIDE: u64 = (1 << 32) + 1;
const SPEC_DIGEST: &str = "ae71bd878904b8a507fa843788c24937072a43cd0cf70fdcf5008dbc9a18c754";

fn hex(text: &str) -> Vec<u8> {
    text.lines()
        .flat_map(|line| {
            line.split_once('#')
                .map_or(line, |(bytes, _)| bytes)
                .split_ascii_whitespace()
        })
        .flat_map(|word| {
            assert_eq!(word.len() % 2, 0, "odd hex word length: {word}");
            (0..word.len())
                .step_by(2)
                .map(move |i| u8::from_str_radix(&word[i..i + 2], 16).expect("invalid fixture hex"))
        })
        .collect()
}

struct Frames<'a>(&'a [u8]);

impl Frames<'_> {
    fn next(&mut self, run_id: &str, seq: u64, minor: u32, canonical: bool) -> Body {
        let (message, rest) = decode_frame(self.0).expect("valid fixture frame");
        assert_eq!(message.major, PROTOCOL_MAJOR);
        assert_eq!(message.minor, minor);
        assert_eq!(message.run_id, run_id);
        assert_eq!(message.seq, seq);
        let size = self.0.len() - rest.len();
        assert_eq!(frame_body_len(self.0).expect("fixture prefix"), size - 4);
        if canonical {
            let mut encoded = vec![0xff];
            encode_frame(&message, &mut encoded).expect("encode fixture");
            assert_eq!(encoded[0], 0xff, "encoder must append");
            assert_eq!(&encoded[1..], &self.0[..size], "sequence {seq}");
        }
        self.0 = rest;
        message.body.expect("fixture body")
    }

    fn end(self) {
        assert!(self.0.is_empty(), "unconsumed fixture bytes");
    }
}

fn envelope(body: Body) -> v1::Envelope {
    v1::Envelope {
        major: PROTOCOL_MAJOR,
        minor: PROTOCOL_MINOR,
        run_id: RUN_ID.into(),
        seq: WIDE,
        body: Some(body),
    }
}

macro_rules! body {
    ($frame:expr, $variant:ident) => {
        match $frame {
            Body::$variant(value) => value,
            other => panic!("expected {}, decoded {other:?}", stringify!($variant)),
        }
    };
}

#[test]
fn successful_exchange_matches_the_wire_vectors() {
    let bytes = hex(SUCCESS);
    let mut frames = Frames(&bytes);
    let mut next = |seq, canonical| frames.next(RUN_ID, seq, 0, canonical);

    let hello = body!(next(1, true), Hello);
    assert_eq!(hello.challenge.as_slice(), b"challenge-private");
    let caps = body!(next(1, true), Capabilities);
    assert_eq!(caps.challenge_response.as_slice(), b"proof-private");
    assert_eq!(caps.supported_features, ["input-v1"]);
    assert_eq!(caps.architecture, "x86_64");
    let start = body!(next(2, true), Start);
    assert_eq!(start.spec, hex(SPEC));
    assert_eq!(start.spec_sha256, hex(SPEC_DIGEST));
    let accepted = body!(next(2, false), Accepted);
    assert_eq!(accepted.spec_sha256, hex(SPEC_DIGEST));

    let log_window = body!(next(3, false), WindowAck);
    assert_eq!(log_window.next_offset, 0);
    assert_eq!(log_window.window_bytes, 64);
    assert!(matches!(log_window.stream, Some(Stream::Log(_))));
    let started = body!(next(3, false), PhaseStarted);
    assert_eq!(started.phase, v1::Phase::Build as i32);
    let log = body!(next(1, true), Log);
    assert_eq!(log.offset, 0);
    assert_eq!(log.data.as_slice(), b"recipe: ok\n");
    let sample = body!(next(4, false), Sample);
    assert_eq!(sample.memory_peak_bytes, Some(1_048_576));
    assert_eq!(sample.oom_events, None);
    assert_eq!(sample.provenance, v1::SampleProvenance::Guest as i32);
    assert_eq!(sample.elapsed_millis, Some(20));
    assert_eq!(sample.kind, v1::SampleKind::Periodic as i32);
    assert_eq!(sample.phase, Some(v1::Phase::Build as i32));
    assert!(matches!(next(5, false), Body::Heartbeat(_)));
    let ended = body!(next(6, false), PhaseEnded);
    assert_eq!(ended.phase, v1::Phase::Build as i32);
    assert_eq!(
        ended.tool_status.expect("phase tool status").status,
        Some(Status::ExitCode(0))
    );

    let manifest = body!(next(7, false), Manifest);
    let [entry] = manifest.files.as_slice() else {
        panic!("expected one manifest entry");
    };
    assert_eq!(entry.id, WIDE);
    assert_eq!(entry.relative_name, "demo.rpm");
    assert_eq!(entry.size_bytes, 5);
    assert_eq!(entry.role, v1::FileRole::MainPackage as i32);
    assert_eq!(
        entry.sha256,
        hex("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    );
    assert_eq!(entry.md5, hex("5d41402abc4b2a76b9719d911017c592"));
    let file_window = body!(next(4, false), WindowAck);
    assert_eq!(file_window.next_offset, 0);
    assert_eq!(file_window.window_bytes, 5);
    assert_eq!(file_window.stream, Some(Stream::FileId(WIDE)));
    let file = body!(next(1, true), File);
    assert_eq!(file.id, WIDE);
    assert_eq!(file.offset, 0);
    assert_eq!(file.data.as_slice(), b"hello");
    let verified = body!(next(5, false), VerifiedAck);
    assert_eq!(verified.manifest_seq, 7);

    let report = body!(next(8, false), Finished)
        .report
        .expect("success report");
    assert_eq!(report.outcome, v1::Outcome::Success as i32);
    assert_eq!(report.failure_stage, None);
    assert_eq!(
        report.tool_status.expect("successful tool status").status,
        Some(Status::ExitCode(0))
    );
    let [check] = report.checks.as_slice() else {
        panic!("expected one check result");
    };
    assert_eq!(check.name, "rpmlint");
    assert_eq!(check.outcome, v1::CheckOutcome::Passed as i32);
    assert!(report.unmet_dynamic_requirements.is_empty());
    assert_eq!(report.manifest, Some(manifest));
    assert_eq!(report.observations, [sample]);
    frames.end();
}

#[test]
fn raw_spec_preserves_typed_inputs_and_explicit_presence() {
    let start = v1::Start {
        spec: hex(SPEC),
        spec_sha256: hex(SPEC_DIGEST),
    };
    let spec = start
        .decode_spec(RUN_ID, &["input-v1"])
        .expect("accepted spec");
    assert_ne!(
        spec.encode_to_vec(),
        start.spec,
        "spec bytes are not canonical"
    );
    assert_eq!(spec.run_id, RUN_ID);
    let Some(Identity::Server(server)) = spec.identity else {
        panic!("expected server identity");
    };
    assert_eq!(server.job_id, WIDE + 3);
    assert_eq!(server.attempt, 2);
    assert_eq!(server.lease_generation, WIDE + 4);
    assert_eq!(server.lane, v1::BuildLane::Primary as i32);
    let target = spec.target.expect("spec target");
    assert_eq!(target.project, "Fixture");
    assert_eq!(target.repository, "standard");
    assert_eq!(target.package, "demo");
    assert_eq!(target.flavor.as_deref(), Some(""));
    assert_eq!(spec.build_arch, "x86_64");
    assert_eq!(spec.target_arch, "x86_64");
    assert_eq!(spec.format, v1::RecipeFormat::Rpm as i32);
    assert_eq!(spec.recipe, "demo.spec");
    assert_eq!(spec.required_features, ["input-v1"]);

    let inputs = spec.inputs.expect("spec inputs");
    let sources = inputs.sources.expect("ordered source list");
    let [source] = sources.entries.as_slice() else {
        panic!("expected one source");
    };
    assert_eq!(source.object_id, WIDE);
    assert_eq!(source.name, "demo.spec");
    assert_eq!(source.md5, Some(hex("bf07ba5006859117905fbb3b604c31eb")));
    assert_eq!(inputs.expanded_config_object_id, None);
    assert!(
        inputs
            .dependencies
            .expect("explicit empty dependencies")
            .entries
            .is_empty()
    );
    let [blob] = inputs.objects.as_slice() else {
        panic!("expected one object");
    };
    assert_eq!(blob.id, WIDE);
    assert_eq!(blob.disk_offset, WIDE + 7);
    assert_eq!(blob.size_bytes, 22);
    assert_eq!(
        blob.sha256,
        hex("928c0135b6adb0397a84dd6f99013eeb52b8fd09fac9eeeaf58667e63dc1d2f6")
    );
    let install = inputs.install.expect("spec install plan");
    assert_eq!(
        install.order_basis,
        v1::InstallOrderBasis::PackageMetadata as i32
    );
    assert!(install.preinstall.is_none());
    assert!(
        install
            .runscripts
            .expect("explicit empty runscripts")
            .object_ids
            .is_empty()
    );
    let options = spec.options.expect("spec options");
    assert_eq!(options.release.as_deref(), Some(""));
    assert_eq!(options.buildtime, Some(0));
    assert_eq!(options.debug, Some(false));
    assert_eq!(options.changelog, None);
    let checks = spec.checks.expect("spec check policy");
    assert_eq!(checks.recipe_checks, Some(true));
    let [rule] = checks.post_checks.as_slice() else {
        panic!("expected one check rule");
    };
    assert_eq!(rule.kind, v1::CheckKind::Rpmlint as i32);
    assert_eq!(rule.severity, v1::CheckSeverity::Fatal as i32);
    let profile = spec.profile.expect("spec execution profile");
    assert_eq!(profile.profile_id, "fixture-vm");
    assert_eq!(profile.isolation, v1::IsolationClass::Kvm as i32);
    let limits = spec.limits.expect("spec limits");
    let Some(Budget::Grant(grant)) = limits.budget else {
        panic!("expected resource grant");
    };
    let charged = grant.charged.expect("charged resources");
    assert_eq!(charged.cpu_millis, 2_000);
    assert_eq!(charged.memory_bytes, 1 << 30);
    assert_eq!(charged.disk_bytes, 1 << 33);
    assert_eq!(grant.jobs, 2);
    assert_eq!(grant.cpu_limit_millis, 3_000);
    assert_eq!(limits.wall_timeout_ms, 60_000);
    assert_eq!(limits.log_idle_timeout_ms, 30_000);
    assert_eq!(limits.max_log_bytes, 65_536);
    assert_eq!(limits.max_output_bytes, 1_048_576);
    assert_eq!(limits.max_output_files, 8);
    assert_eq!(limits.handshake_timeout_ms, 5_000);
    assert_eq!(limits.heartbeat_timeout_ms, 5_000);
}

#[test]
fn omitted_and_empty_spec_lists_are_distinct() {
    for (bytes, sources, dependencies, config_id) in [
        ("0a0172 4a00", false, false, None),
        ("0a0172 4a06 0a00 1000 1a00", true, true, Some(0)),
    ] {
        let spec = v1::BuildSpec::decode(hex(bytes).as_slice()).expect("fixture spec");
        let inputs = spec.inputs.expect("fixture inputs");
        assert_eq!(inputs.sources.is_some(), sources);
        assert_eq!(inputs.dependencies.is_some(), dependencies);
        assert_eq!(inputs.expanded_config_object_id, config_id);
        if let Some(sources) = inputs.sources {
            assert!(sources.entries.is_empty());
        }
        if let Some(dependencies) = inputs.dependencies {
            assert!(dependencies.entries.is_empty());
        }
    }
}

#[test]
fn start_checks_requirements_and_addresses_before_acceptance() {
    let mut start = v1::Start {
        spec: hex(SPEC),
        spec_sha256: hex(SPEC_DIGEST),
    };
    assert!(matches!(
        start.decode_spec(RUN_ID, &["optional-v2"]),
        Err(CodecError::UnknownRequiredFeature(feature)) if feature == "input-v1"
    ));
    assert!(matches!(
        start.decode_spec("another-run", &["input-v1"]),
        Err(CodecError::InvalidRunId)
    ));
    start.spec = hex("0a0572756e2d31 4a0f 220d 10ffffffffffffffffff01 1801");
    assert!(matches!(
        start.decode_spec(RUN_ID, &[]),
        Err(CodecError::OffsetOverflow)
    ));
    start.spec = hex("0a0572");
    assert!(matches!(
        start.decode_spec(RUN_ID, &[]),
        Err(CodecError::Decode(_))
    ));
    start.spec_sha256.pop();
    assert!(matches!(
        start.decode_spec(RUN_ID, &[]),
        Err(CodecError::InvalidSpecDigest)
    ));
    assert!(matches!(
        encode_frame(&envelope(Body::Start(start)), &mut Vec::new()),
        Err(CodecError::InvalidSpecDigest)
    ));
}

#[test]
fn older_and_newer_minors_preserve_known_fields() {
    let bytes = hex(COMPAT);
    let mut frames = Frames(&bytes);
    for (seq, minor, peak, canonical) in [
        (1, 0, None, true),
        (2, 0, Some(0), true),
        (3, 17, None, false),
        (4, 17, Some(0), false),
    ] {
        let sample = body!(frames.next(RUN_ID, seq, minor, canonical), Sample);
        assert_eq!(sample.memory_peak_bytes, peak);
    }
    let log = body!(frames.next(RUN_ID, WIDE, 17, true), Log);
    assert_eq!(log.offset, WIDE + 1);
    assert_eq!(log.data.as_slice(), b"log");
    let file = body!(frames.next(RUN_ID, WIDE + 1, 17, true), File);
    assert_eq!(file.id, WIDE + 2);
    assert_eq!(file.offset, WIDE + 3);
    assert_eq!(file.data.as_slice(), b"file");
    for (seq, counts) in [
        (5, (Some(5), None)),
        (6, (Some(5), Some(0))),
        (7, (None, Some(2))),
        (8, (Some(5), Some(2))),
    ] {
        let sample = body!(frames.next(RUN_ID, seq, 0, true), Sample);
        assert_eq!(
            (sample.oom_events, sample.oom_kills),
            counts,
            "sequence {seq}"
        );
    }
    frames.end();
}

#[test]
fn cancellation_and_failure_reports_may_omit_files() {
    let bytes = hex(TERMINALS);
    let mut frames = Frames(&bytes);
    let cancel = body!(frames.next(RUN_ID, 3, 0, false), Cancel);
    assert_eq!(cancel.reason, v1::StopReason::Canceled as i32);
    let stopping = body!(frames.next(RUN_ID, 3, 0, false), Stopping);
    assert_eq!(stopping.reason, v1::StopReason::Canceled as i32);
    let canceled = body!(frames.next(RUN_ID, 4, 0, false), Finished)
        .report
        .expect("cancellation report");
    assert_eq!(canceled.outcome, v1::Outcome::Canceled as i32);
    assert_eq!(canceled.failure_stage, None);
    assert!(canceled.manifest.is_none());

    let started = body!(frames.next(RUN_ID, 3, 0, false), PhaseStarted);
    assert_eq!(started.phase, v1::Phase::Build as i32);
    let ended = body!(frames.next(RUN_ID, 4, 0, false), PhaseEnded);
    assert_eq!(ended.phase, v1::Phase::Build as i32);
    assert_eq!(
        ended.tool_status.expect("phase tool status").status,
        Some(Status::ExitCode(2))
    );
    let failed = body!(frames.next(RUN_ID, 5, 0, false), Finished)
        .report
        .expect("failure report");
    assert_eq!(failed.outcome, v1::Outcome::RecipeFailure as i32);
    assert_eq!(failed.failure_stage, Some(v1::Phase::Build as i32));
    assert_eq!(
        failed.tool_status.expect("failed tool status").status,
        Some(Status::ExitCode(2))
    );
    assert!(failed.manifest.is_none());
    frames.end();
}

#[test]
fn frame_errors_distinguish_header_payload_and_protobuf() {
    for prefix in [b"".as_slice(), b"\0", b"\0\0", b"\0\0\0"] {
        assert!(matches!(
            frame_body_len(prefix),
            Err(CodecError::TruncatedPrefix)
        ));
        assert!(matches!(
            decode_frame(prefix),
            Err(CodecError::TruncatedPrefix)
        ));
    }
    let incomplete = hex("00000003 0801");
    assert_eq!(frame_body_len(&incomplete).expect("body declaration"), 3);
    assert!(matches!(
        decode_frame(&incomplete),
        Err(CodecError::TruncatedBody)
    ));
    assert!(matches!(
        decode_frame(&hex("00000005 0801 52010a")),
        Err(CodecError::Decode(_))
    ));
    assert!(matches!(
        decode_frame(&hex("00000007 0802 1a0172 5200")),
        Err(CodecError::UnsupportedMajor(2))
    ));
    assert!(matches!(
        decode_frame(&hex("00000004 0801 5200")),
        Err(CodecError::InvalidRunId)
    ));
    assert!(matches!(
        decode_frame(&hex("00000007 0801 1a0172 6200")),
        Err(CodecError::InvalidSpecDigest)
    ));
    assert!(matches!(
        decode_frame(&hex("00000005 0801 1a0172")),
        Err(CodecError::MissingBody)
    ));
    assert!(matches!(
        decode_frame(&hex("00000008 0801 1a0172 f20100")),
        Err(CodecError::MissingBody)
    ));
    assert!(matches!(
        decode_frame(&hex("00000008 0801 1a0172 ca0100")),
        Err(CodecError::InvalidFinished)
    ));
    assert!(matches!(
        decode_frame(&hex("0000000a 0801 1a0172 ca0102 0a00")),
        Err(CodecError::InvalidFinished)
    ));
    assert!(matches!(
        decode_frame(&hex("0000000c 0801 1a0172 ca0104 0a02 087f")),
        Err(CodecError::InvalidFinished)
    ));
}

// Only the lengths vary in the large vectors; all wire tags are independent
// literals rather than generated by the code being tested.
fn varint(mut value: usize, bytes: &mut Vec<u8>) {
    while value >= 0x80 {
        bytes.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    bytes.push(value as u8);
}

fn sized_field_frame(body_tag: &[u8], payload_start: &[u8], data_len: usize) -> Vec<u8> {
    let mut field = Vec::new();
    varint(data_len, &mut field);
    let mut bytes = hex("00000000 0801 1a0172 2001");
    bytes.extend_from_slice(body_tag);
    varint(payload_start.len() + field.len() + data_len, &mut bytes);
    bytes.extend_from_slice(payload_start);
    bytes.extend(field);
    bytes.resize(bytes.len() + data_len, b'x');
    let size = u32::try_from(bytes.len() - 4).expect("fixture length fits u32");
    bytes[..4].copy_from_slice(&size.to_be_bytes());
    bytes
}

#[test]
fn frame_boundary_is_inclusive_and_checked_from_prefix_alone() {
    // Capabilities response is kept empty; field 2 is one string in the
    // supported-feature list. Payload and string each have a three-byte length.
    let bytes = sized_field_frame(&[0x5a], &[0x12], MAX_FRAME_BYTES - 15);
    assert_eq!(&bytes[..4], &[0, 16, 0, 0]);
    assert_eq!(
        frame_body_len(&bytes[..4]).expect("at-limit prefix"),
        1_048_576
    );
    let (mut message, rest) = decode_frame(&bytes).expect("at-limit frame");
    assert!(rest.is_empty());
    let mut encoded = Vec::new();
    encode_frame(&message, &mut encoded).expect("encode at-limit frame");
    assert_eq!(encoded.len(), 1_048_580);

    let oversized = [0, 16, 0, 1];
    assert!(matches!(
        frame_body_len(&oversized),
        Err(CodecError::FrameTooLarge)
    ));
    assert!(matches!(
        decode_frame(&oversized),
        Err(CodecError::FrameTooLarge)
    ));
    let Some(Body::Capabilities(capabilities)) = &mut message.body else {
        panic!("expected Capabilities");
    };
    capabilities.supported_features[0].push('x');
    assert!(matches!(
        encode_frame(&message, &mut Vec::new()),
        Err(CodecError::FrameTooLarge)
    ));
}

fn chunk(body: Body) -> (u64, Vec<u8>) {
    match body {
        Body::Log(log) => (log.offset, log.data),
        Body::File(file) => (file.offset, file.data),
        _ => panic!("expected data chunk"),
    }
}

#[test]
fn chunk_boundary_is_inclusive_for_log_and_file() {
    for (tag, payload) in [
        (&[0x82, 0x01][..], &[0x08, 0x01, 0x12][..]),
        (&[0xa2, 0x01][..], &[0x08, 0x01, 0x10, 0x01, 0x1a][..]),
    ] {
        let bytes = sized_field_frame(tag, payload, MAX_CHUNK_BYTES);
        let (message, rest) = decode_frame(&bytes).expect("at-limit chunk");
        assert!(rest.is_empty());
        let mut encoded = Vec::new();
        encode_frame(&message, &mut encoded).expect("encode at-limit chunk");
        assert_eq!(encoded, bytes);
        let (offset, data) = chunk(message.body.expect("chunk body"));
        assert_eq!(offset, 1);
        assert_eq!(data.len(), 262_144);
        assert!(data.iter().all(|&byte| byte == b'x'));

        let bytes = sized_field_frame(tag, payload, MAX_CHUNK_BYTES + 1);
        assert!(matches!(
            decode_frame(&bytes),
            Err(CodecError::ChunkTooLarge)
        ));
    }
    for body in [
        Body::Log(v1::Log {
            offset: 1,
            data: vec![0; MAX_CHUNK_BYTES + 1],
        }),
        Body::File(v1::File {
            id: 1,
            offset: 1,
            data: vec![0; MAX_CHUNK_BYTES + 1],
        }),
    ] {
        assert!(matches!(
            encode_frame(&envelope(body), &mut Vec::new()),
            Err(CodecError::ChunkTooLarge)
        ));
    }
}

#[test]
fn oversized_chunk_declarations_are_rejected_before_reading_data() {
    for bytes in [
        // The outer frame and Log/File submessage are complete. Only data
        // claims bytes beyond the submessage, and none of those bytes exist.
        // Include future optional fields at both levels before the data tag.
        "00000013 0801 1a0172 2001 f20100 820106 7801 12818010",
        "00000013 0801 1a0172 2001 f20100 a20106 7801 1a818010",
    ] {
        assert!(matches!(
            decode_frame(&hex(bytes)),
            Err(CodecError::ChunkTooLarge)
        ));
    }
    assert!(matches!(
        decode_frame(&hex("0000000e 0801 1a0172 2001 820104 12808010")),
        Err(CodecError::Decode(_))
    ));
}

#[test]
fn chunk_and_window_offsets_must_not_wrap() {
    for bytes in [
        "00000016 0801 1a0172 82010e 08ffffffffffffffffff01 120178",
        "00000018 0801 1a0172 a20110 0801 10ffffffffffffffffff01 1a0178",
        "0000001d 0801 1a0572756e2d31 2001 aa010f 08ffffffffffffffffff01 1001 1a00",
    ] {
        assert!(matches!(
            decode_frame(&hex(bytes)),
            Err(CodecError::OffsetOverflow)
        ));
    }
    for body in [
        Body::Log(v1::Log {
            offset: u64::MAX,
            data: vec![b'x'],
        }),
        Body::File(v1::File {
            id: 1,
            offset: u64::MAX,
            data: vec![b'x'],
        }),
        Body::WindowAck(v1::WindowAck {
            next_offset: u64::MAX,
            window_bytes: 1,
            stream: Some(Stream::FileId(1)),
        }),
    ] {
        assert!(matches!(
            encode_frame(&envelope(body), &mut Vec::new()),
            Err(CodecError::OffsetOverflow)
        ));
    }
}

#[test]
fn debug_masks_sensitive_fields_without_hiding_message_kind() {
    let bytes = hex(SUCCESS);
    let mut remaining = bytes.as_slice();
    while !remaining.is_empty() {
        let (mut message, rest) = decode_frame(remaining).expect("fixture frame");
        remaining = rest;
        let debug = format!("{message:?}");
        let (kind, payload) = match message.body.as_mut().expect("fixture body") {
            Body::Hello(hello) => ("Hello", &mut hello.challenge),
            Body::Capabilities(caps) => ("Capabilities", &mut caps.challenge_response),
            Body::Start(start) => {
                start.spec_sha256.fill(0);
                ("Start", &mut start.spec)
            }
            Body::Log(log) => ("Log", &mut log.data),
            Body::File(file) => ("File", &mut file.data),
            _ => continue,
        };
        payload.fill(0);
        assert!(debug.contains(kind), "{kind} missing from {debug}");
        assert_eq!(debug, format!("{message:?}"), "{kind} Debug leaks bytes");
    }
    let mut spec = v1::BuildSpec::decode(hex(SPEC).as_slice()).expect("fixture spec");
    let debug = format!("{spec:?}");
    spec.recipe = "other.rpm".into();
    spec.target.as_mut().expect("fixture target").project = "another".into();
    assert_eq!(debug, format!("{spec:?}"), "BuildSpec Debug leaks content");
}
