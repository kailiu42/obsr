"""Run the configured Debian control against the real native builder wire boundary."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import uuid


SOURCES = ("obsr-check-probe_1.0.dsc", "obsr-check-probe_1.0.tar.xz")
FRAME_LIMIT = 1 << 20
CHUNK_LIMIT = 256 << 10
LOG_LIMIT = 64 << 20


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def canceled(signum, _frame):
    raise SystemExit(f"configured Debian capture stopped by signal {signum}")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256")


def describe(path):
    return {"name": path.name, "bytes": path.stat().st_size, "sha256": digest(path).hexdigest()}


def wire_modules(generated):
    proto = Path(__file__).resolve().parents[3] / "obsr-proto" / "proto"
    subprocess.run(
        ["protoc", f"--proto_path={proto}", f"--python_out={generated}",
         str(proto / "obsr/builder/v1/spec.proto"), str(proto / "obsr/builder/v1/session.proto")],
        check=True,
    )
    sys.path.insert(0, generated)
    from obsr.builder.v1 import session_pb2, spec_pb2
    return session_pb2, spec_pb2


def fixture_source(seed, objects, source, output):
    """Bind both submitted Starts to the same actual archived passing fixture."""
    refs = {entry.name: entry.object_id for entry in seed.inputs.sources.entries}
    blobs = {blob.id: blob for blob in seed.inputs.objects}
    evidence = []
    with objects.open("rb") as disk:
        for name in SOURCES:
            blob = blobs.get(refs.get(name))
            require(blob is not None, f"seed is missing the fixture object {name}")
            snapshot = output / name
            shutil.copyfile(source / name, snapshot)
            descriptor = describe(snapshot)
            require(
                descriptor["bytes"] == blob.size_bytes
                and descriptor["sha256"] == blob.sha256.hex(),
                f"seed references a different source snapshot for {name}",
            )
            disk.seek(blob.disk_offset)
            remaining = blob.size_bytes
            actual = hashlib.sha256()
            while remaining:
                chunk = disk.read(min(remaining, CHUNK_LIMIT))
                require(chunk, f"truncated seed object disk at {name}")
                actual.update(chunk)
                remaining -= len(chunk)
            require(actual.digest() == blob.sha256, f"seed object bytes changed for {name}")
            evidence.append(descriptor)
    return evidence


class Wire:
    def __init__(self, session, run_id, child):
        self.session = session
        self.run_id = run_id
        self.child = child
        self.sent = 0
        self.received = {"control": 0, "log": 0, "file": 0}

    def send(self, **body):
        self.sent += 1
        frame = self.session.Envelope(
            major=1, minor=0, run_id=self.run_id, seq=self.sent, **body,
        ).SerializeToString()
        require(len(frame) <= FRAME_LIMIT, "builder request exceeds v1 frame limit")
        self.child.stdin.write(struct.pack(">I", len(frame)) + frame)
        self.child.stdin.flush()

    def receive(self):
        length = self.child.stdout.read(4)
        require(len(length) == 4, "builder disconnected before its terminal result")
        size, = struct.unpack(">I", length)
        require(0 < size <= FRAME_LIMIT, "invalid builder frame size")
        raw = self.child.stdout.read(size)
        require(len(raw) == size, "truncated builder frame")
        frame = self.session.Envelope.FromString(raw)
        kind = frame.WhichOneof("body")
        stream = kind if kind in ("log", "file") else "control"
        self.received[stream] += 1
        require(
            (frame.major, frame.minor, frame.run_id, frame.seq)
            == (1, 0, self.run_id, self.received[stream]),
            "unexpected builder protocol version, run ID, or stream sequence",
        )
        return kind, frame


class Outputs:
    def __init__(self, manifest, directory, limits, session):
        entries = manifest.files
        require(
            0 < len(entries) <= limits.max_output_files
            and sum(entry.size_bytes for entry in entries) <= limits.max_output_bytes,
            "invalid configured Debian output manifest size",
        )
        self.pending = {}
        names = set()
        main = []
        for entry in entries:
            name = entry.relative_name
            require(
                name and not name.startswith(".") and "/" not in name and "\\" not in name
                and name not in names and entry.id and entry.id not in self.pending
                and entry.size_bytes and len(entry.sha256) == 32 and len(entry.md5) == 16,
                "invalid or duplicate configured Debian output entry",
            )
            names.add(name)
            path = directory / name
            self.pending[entry.id] = (entry, path)
            if entry.role == session.FILE_ROLE_MAIN_PACKAGE:
                main.append(path)
        require(
            len(main) == 1 and main[0].name.startswith("obsr-check-probe_")
            and main[0].suffix == ".deb",
            "builder did not report the expected Debian main package",
        )
        self.main = main[0]
        self.offsets = dict.fromkeys(self.pending, 0)

    def write(self, chunk):
        require(chunk.id in self.pending, "file data for undeclared builder output")
        entry, path = self.pending[chunk.id]
        end = chunk.offset + len(chunk.data)
        require(
            0 < len(chunk.data) <= CHUNK_LIMIT
            and chunk.offset == self.offsets[chunk.id] and end <= entry.size_bytes,
            "gapped, empty or oversized builder file chunk",
        )
        with path.open("ab") as stream:
            stream.write(chunk.data)
        self.offsets[chunk.id] = end
        if end == entry.size_bytes:
            require(digest(path).digest() == entry.sha256, "builder file SHA-256 mismatch")
            with path.open("rb") as stream:
                md5 = hashlib.file_digest(stream, lambda: hashlib.md5(usedforsecurity=False))
            require(md5.digest() == entry.md5, "builder file MD5 mismatch")
            del self.pending[chunk.id]


def build(wire, session, spec, submitted, limits, log, staging):
    wire.send(start=session.Start(spec=spec, spec_sha256=submitted))
    log_limit = min(limits.max_log_bytes, LOG_LIMIT)
    wire.send(window_ack=session.WindowAck(window_bytes=log_limit, log={}))
    accepted = None
    manifest = outputs = None
    manifest_seq = offset = 0
    while True:
        kind, frame = wire.receive()
        if kind == "accepted":
            require(accepted is None, "duplicate builder acceptance")
            accepted = frame.accepted.spec_sha256
            require(accepted == submitted, "builder did not accept the configured BuildSpec")
        elif kind == "log":
            chunk = frame.log
            end = offset + len(chunk.data)
            require(
                accepted is not None and chunk.offset == offset
                and 0 < len(chunk.data) <= CHUNK_LIMIT and end <= log_limit,
                "gapped, empty or oversized builder log chunk",
            )
            log.write(chunk.data)
            offset = end
        elif kind == "manifest":
            require(accepted is not None and manifest is None, "unexpected builder manifest")
            manifest, manifest_seq = frame.manifest, frame.seq
            outputs = Outputs(manifest, staging, limits, session)
            for entry, _ in outputs.pending.values():
                wire.send(window_ack=session.WindowAck(
                    window_bytes=entry.size_bytes, file_id=entry.id,
                ))
        elif kind == "file":
            require(outputs is not None, "file data before builder manifest")
            outputs.write(frame.file)
            if not outputs.pending:
                wire.send(verified_ack=session.VerifiedAck(manifest_seq=manifest_seq))
        elif kind == "finished":
            report = frame.finished.report
            require(
                accepted is not None and offset > 0 and outputs is not None
                and not outputs.pending and report.outcome == session.OUTCOME_SUCCESS
                and report.HasField("manifest") and report.manifest == manifest,
                f"successful verified build expected; builder reported outcome {report.outcome}",
            )
            return accepted.hex(), outputs.main
        else:
            require(
                kind in ("phase_started", "phase_ended", "sample", "heartbeat"),
                f"unexpected builder event: {kind}",
            )


def probe_payload(package, destination):
    name = "usr/bin/obsr-check-probe"
    found = False
    with subprocess.Popen(["dpkg-deb", "--fsys-tarfile", package], stdout=subprocess.PIPE) as unpack:
        with tarfile.open(fileobj=unpack.stdout, mode="r|") as archive:
            for member in archive:
                if member.name.removeprefix("./") != name:
                    continue
                require(not found and member.isfile() and 0 < member.size <= 4096,
                        "invalid probe payload in Debian data archive")
                with archive.extractfile(member) as payload, destination.open("xb") as output:
                    shutil.copyfileobj(payload, output)
                found = True
        while unpack.stdout.read(CHUNK_LIMIT):
            pass
        require(unpack.wait() == 0 and found, "could not read the packaged probe")


def run_probe(session, spec_pb, seed, launcher, objects, scope, enabled):
    scope.mkdir()
    spec = spec_pb.BuildSpec()
    spec.CopyFrom(seed)
    spec.run_id = "obsr-check-debian-" + uuid.uuid4().hex
    spec.checks.recipe_checks = enabled
    spec.options.tools.max_jobs = 2
    config = spec.options.tools.debian
    config.build_profiles.extend(["stage1", "pkg.obsr.probe"])
    config.build_options.extend([spec_pb.DEBIAN_BUILD_OPTION_NOOPT, spec_pb.DEBIAN_BUILD_OPTION_TERSE])
    path = scope / "spec.pb"
    raw = spec.SerializeToString()
    path.write_bytes(raw)
    submitted = hashlib.sha256(raw).digest()
    log = scope / "build.log"
    with tempfile.TemporaryDirectory(dir=scope) as staging, log.open("wb") as log_stream:
        with subprocess.Popen(
            [launcher, path, objects], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            start_new_session=True,
        ) as child:
            def terminate():
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

            # Bound startup, framing I/O, and shutdown in addition to the builder's wall limit.
            watchdog = threading.Timer(min(spec.limits.wall_timeout_ms / 1000 + 60, 1800), terminate)
            watchdog.start()
            try:
                accepted, main = build(
                    Wire(session, spec.run_id, child), session, raw, submitted,
                    spec.limits, log_stream, Path(staging),
                )
                child.stdin.close()
                eof = child.stdout.read(1) == b""
                require(eof and child.wait() == 0, "builder launcher did not finish cleanly")
            finally:
                watchdog.cancel()
                watchdog.join()
                if child.poll() is None:
                    terminate()
        package = scope / main.name
        main.rename(package)
    payload = scope / "probe.payload"
    probe_payload(package, payload)
    log_descriptor = describe(log)
    return {
        "id": spec.run_id,
        "spec": describe(path),
        "accepted_sha256": accepted,
        "log": {
            "id": spec.run_id, "first_byte": 0, "end_byte": log_descriptor["bytes"],
            "boundary": "process_eof", "file": log_descriptor,
        },
        "package": {"file": describe(package), "payload": describe(payload)},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--arch", required=True)
    args = parser.parse_args()
    seed_dir = args.seed.resolve(strict=True)
    objects = seed_dir / "objects.raw"
    launcher = seed_dir / "launch"
    output = args.output.resolve()
    with tempfile.TemporaryDirectory() as generated:
        session, spec_pb = wire_modules(generated)
        seed_path = seed_dir / "spec.pb"
        require(0 < seed_path.stat().st_size < FRAME_LIMIT, "invalid Debian seed spec size")
        seed = spec_pb.BuildSpec.FromString(seed_path.read_bytes())
        require(
            seed.format == spec_pb.RECIPE_FORMAT_DEBIAN and seed.recipe == SOURCES[0]
            and seed.build_arch == args.arch == seed.target_arch
            and seed.target.package == "obsr-check-probe"
            and not seed.options.tools.HasField("debian")
            and seed.checks.HasField("recipe_checks") and seed.checks.recipe_checks,
            "expected an ordinary enabled-pass Debian seed BuildSpec with no tools.debian",
        )
        output.mkdir()
        source = fixture_source(seed, objects, args.source, output)
        enabled = run_probe(session, spec_pb, seed, launcher, objects, output / "enabled", True)
        disabled = run_probe(session, spec_pb, seed, launcher, objects, output / "disabled", False)
        (output / "evidence.json").write_text(
            json.dumps({"source": source, "enabled": enabled, "disabled": disabled}, indent=2) + "\n",
            encoding="utf-8",
        )


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, canceled)
    main()
