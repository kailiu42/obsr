# SPDX-License-Identifier: GPL-2.0-only

from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runner"))
from build import _artifacts, _units
from build_observations import UnitLogs, _Progress, _Sstate, install_progress


# The pinned classes/sstate.bbclass (kirkstone) and
# classes-global/sstate.bbclass (scarthgap) emit the same native format.
_KIRKSTONE_COLD = "Sstate summary: Wanted 8 Local 0 Mirrors 0 Missed 8 Current 3 (0% match, 27% complete)"
_SCARTHGAP_WARM = "Sstate summary: Wanted 8 Local 1 Mirrors 6 Missed 1 Current 3 (87% match, 90% complete)"
_NO_QUERIES = "Sstate summary: Wanted 0 Local 0 Mirrors 0 Missed 0 Current 3 (0% match, 100% complete)"


@contextmanager
def _cooker_progress():
    bb = ModuleType("bb")
    bb.runqueue = ModuleType("bb.runqueue")
    logged = []

    def plain(*args):
        logged.append("".join(args))
        return "original logger return"

    class Queue:
        rqdata = {"a": "recipe:native", "b": "image"}
        initial_messages = ()

        def validate_hash(self, messages, d, siginfo, currentcount, summary):
            return [bb.plain(message) for message in messages]

    class Executor:
        def __init__(self, queue):
            queue.validate_hash(queue.initial_messages, None, False, 0, True)
            self.completed = []

        def task_completeoutright(self, tid):
            self.completed.append(tid)

    bb.plain = plain
    bb.runqueue.RunQueue = Queue
    bb.runqueue.RunQueueExecute = Executor
    with TemporaryDirectory() as raw, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        path = Path(raw) / "progress"
        listener.bind(str(path))
        listener.listen()
        listener.settimeout(1)
        with (patch.dict(sys.modules, {"bb": bb, "bb.runqueue": bb.runqueue}),
              patch("build_observations.PROGRESS_SOCKET", path),
              patch("build_observations._live_tasks", side_effect=lambda data, _: data.copy())):
            install_progress(frozenset(Queue.rqdata.values()))
            yield bb, Queue(), Executor, listener, logged


@contextmanager
def _incoming(listener):
    stream, _ = listener.accept()
    with stream, stream.makefile("rb") as incoming:
        stream.settimeout(1)
        yield incoming


class BuildResultsTests(unittest.TestCase):
    def test_partial_failure_keeps_independent_success_and_identifies_transitive_blocker(self):
        names = ("broken", "middle", "leaf", "independent")
        hashes = {unit: str(i) * 64 for i, unit in enumerate(names)}
        graph = {
            "tids": {unit: (unit, "do_compile") for unit in names},
            "deps": {"broken": set(), "middle": {"broken"},
                     "leaf": {"middle"}, "independent": set()},
        }
        units = _units(graph, hashes, ["broken", "leaf", "independent"],
                       {"independent"}, {"broken": 7}, 1)
        def signature(unit):
            return hashlib.sha256(f'[["do_compile","{hashes[unit]}"]]'.encode()).hexdigest()

        self.assertEqual({unit["unit"]: unit["status"] for unit in units}, {
            "broken": {"code": "failed", "actual_signature": signature("broken"),
                       "details": "do_compile failed (exit 7)"},
            "independent": {"code": "succeeded", "actual_signature": signature("independent")},
            "leaf": {"code": "blocked", "dependency": "broken"},
        })

    def test_stages_only_regular_outputs_with_a_unique_manifest_owner(self):
        with TemporaryDirectory() as raw:
            top = Path(raw)
            deploy = top / "deploy"
            deploy.mkdir()
            image = deploy / "image.bin"
            image.write_bytes(b"deployed bytes")
            (deploy / "latest.bin").symlink_to(image.name)
            manifests = top / "sstate-control"
            manifests.mkdir()
            receipts = top / "receipts"
            receipts.mkdir()

            def write_manifest(pn):
                name = manifests / f"manifest-test-arch-{pn}"
                with (manifests / "index-test-arch").open("a", encoding="utf-8") as index:
                    index.write(f"{top / pn}.stamp {name} {top / pn}\n")
                name.with_suffix(".deploy").write_text(f"{image}\n", encoding="utf-8")

            write_manifest("image-a")
            data = {"DEPLOY_DIR": str(deploy), "SSTATE_MANIFESTS": str(manifests),
                    "DEPLOY_DIR_RPM": str(deploy / "rpm")}
            s = SimpleNamespace(top=top, artifacts=top / "artifacts")
            d = SimpleNamespace(getVar=data.get)
            pns = {"image-a": "image-a", "image-b": "image-b"}
            graph = {"tids": {pn: (pn, "do_deploy") for pn in ("image-a", "image-b")}}
            self.assertEqual(_artifacts(s, d, pns, graph, {"image-a", "image-b"}, receipts), [{
                "unit": "image-a", "path": "image.bin", "size": 14,
                "sha256": hashlib.sha256(b"deployed bytes").hexdigest(),
            }])
            self.assertEqual((s.artifacts / image.name).read_bytes(), b"deployed bytes")
            self.assertFalse((s.artifacts / "latest.bin").exists())

            write_manifest("image-b")
            with self.assertRaisesRegex(RuntimeError, "ambiguous deployment ownership"):
                _artifacts(s, d, pns, graph, {"image-a", "image-b"}, receipts)

    def test_runtime_license_receipts_do_not_authorize_unlisted_files(self):
        with TemporaryDirectory() as raw:
            top = Path(raw)
            deploy = top / "deploy"
            directory = deploy / "licenses" / "real-worker-image-name"
            directory.mkdir(parents=True)
            receipts = top / "receipts"
            receipts.mkdir()
            tid = "/test/image.bb:do_rootfs"
            names = {"license.manifest", "package.manifest"}
            paths = [directory / name for name in sorted(names)]
            (receipts / "rootfs").write_text(json.dumps([tid, list(map(str, paths))]))
            for path in paths:
                path.touch()
            data = {"DEPLOY_DIR": str(deploy), "SSTATE_MANIFESTS": str(top / "sstate-control"),
                    "DEPLOY_DIR_RPM": str(deploy / "rpm")}
            s = SimpleNamespace(top=top, artifacts=top / "artifacts")
            d = SimpleNamespace(getVar=data.get)
            pns = {"image": "image"}
            graph = {"tids": {tid: ("image", "do_rootfs")}}
            artifacts = _artifacts(s, d, pns, graph, {"image"}, receipts)
            self.assertEqual({Path(artifact["path"]).name for artifact in artifacts}, names)
            (directory / "unexpected.manifest").touch()
            with self.assertRaisesRegex(RuntimeError, r"no owner: .*unexpected\.manifest"):
                _artifacts(s, d, pns, graph, {"image"}, receipts)

    def test_progress_deduplicates_tasks_and_recovers_from_a_full_socket(self):
        writer, reader = socket.socketpair()
        with writer, reader:
            writer.setblocking(False)
            writer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            reader.settimeout(1)
            sstate = _Sstate()
            progress = _Progress(writer, {"a": "recipe:native", "b": "recipe:native"}, sstate)
            progress.send("recipe:native")
            with reader.makefile("rb") as incoming:
                self.assertEqual(json.loads(incoming.readline()),
                                 {"unit": "recipe:native", "completed": 0, "total": 2})
                pending = 0
                with self.assertRaises(BlockingIOError):
                    while True:
                        pending += writer.send(b"x" * 4096)
                with self.assertRaises(BlockingIOError):
                    while True:
                        pending += writer.send(b"x")
                sstate.observe(_SCARTHGAP_WARM)
                progress.send("recipe:native")
                progress.complete("a")
                self.assertEqual(incoming.read(pending), b"x" * pending)
                progress.complete("a")
                progress.complete("unassigned")
                progress.complete("b")
                self.assertEqual(json.loads(incoming.readline()),
                                 {"unit": "recipe:native", "completed": 2, "total": 2,
                                  "sstate_hits": 7, "sstate_queries": 8})
                progress.close()
                self.assertEqual(incoming.read(), b"")

    def test_native_summary_during_executor_initialization_is_on_every_initial_unit(self):
        for message, expected in (
            (_KIRKSTONE_COLD, {"sstate_hits": 0, "sstate_queries": 8}),
            (_SCARTHGAP_WARM, {"sstate_hits": 7, "sstate_queries": 8}),
            (_NO_QUERIES, {"sstate_hits": 0, "sstate_queries": 0}),
            ("Checking sstate mirrors", {}),
        ):
            with self.subTest(message=message), _cooker_progress() as cooker:
                bb, queue, Executor, listener, logged = cooker
                bb.plain(_SCARTHGAP_WARM)  # Exact shape outside a cooker hash check.
                queue.initial_messages = (message,)
                executor = Executor(queue)
                try:
                    with _incoming(listener) as incoming:
                        for unit in ("recipe:native", "image"):
                            self.assertEqual(json.loads(incoming.readline()),
                                             {"unit": unit, "completed": 0, "total": 1, **expected})
                    self.assertEqual(logged, [_SCARTHGAP_WARM, message])
                finally:
                    executor.obsr_progress.close()

    def test_late_batches_update_without_completion_and_survive_new_executor(self):
        with _cooker_progress() as (bb, queue, Executor, listener, logged):
            first = Executor(queue)
            try:
                with _incoming(listener) as incoming:
                    for unit in ("recipe:native", "image"):
                        self.assertEqual(json.loads(incoming.readline()),
                                         {"unit": unit, "completed": 0, "total": 1})
                    queue.validate_hash([_KIRKSTONE_COLD], None, False, 0, False)
                    bb.plain("unrelated", " cooker log")
                    for repeat in (1, 2):
                        self.assertEqual(queue.validate_hash(
                            [_SCARTHGAP_WARM], None, False, 0, True), ["original logger return"])
                        self.assertEqual(json.loads(incoming.readline()),
                                         {"unit": "recipe:native", "completed": 0, "total": 1,
                                          "sstate_hits": 7 * repeat, "sstate_queries": 8 * repeat})

                    queue.initial_messages = (_KIRKSTONE_COLD,)
                    second = Executor(queue)
                    try:
                        self.assertEqual(incoming.read(), b"")
                        with _incoming(listener) as restarted:
                            for unit in ("recipe:native", "image"):
                                self.assertEqual(json.loads(restarted.readline()),
                                                 {"unit": unit, "completed": 0, "total": 1,
                                                  "sstate_hits": 14, "sstate_queries": 24})
                            second.task_completeoutright("b")
                            self.assertEqual(json.loads(restarted.readline()),
                                             {"unit": "image", "completed": 1, "total": 1,
                                              "sstate_hits": 14, "sstate_queries": 24})
                    finally:
                        second.obsr_progress.close()
            finally:
                first.obsr_progress.close()
            self.assertEqual(logged, [_KIRKSTONE_COLD, "unrelated cooker log",
                                      _SCARTHGAP_WARM, _SCARTHGAP_WARM, _KIRKSTONE_COLD])

    def test_invalid_native_summaries_and_overflow_keep_last_valid_snapshot(self):
        sstate = _Sstate()
        self.assertTrue(sstate.observe(_SCARTHGAP_WARM))
        for message in (
            "NOTE: " + _KIRKSTONE_COLD,
            _KIRKSTONE_COLD + "\n",
            _KIRKSTONE_COLD.removesuffix(" complete)"),
            _KIRKSTONE_COLD.replace("Wanted 8", "Wanted -8"),
            _KIRKSTONE_COLD.replace("Wanted 8", "Wanted ８"),
            _KIRKSTONE_COLD.replace("Wanted 8", "Wanted " + "1" * 300),
            _KIRKSTONE_COLD.replace("Wanted 8", "Wanted 18446744073709551616"),
            _KIRKSTONE_COLD.replace("Current 3", "Current 18446744073709551616"),
            _KIRKSTONE_COLD.replace("Missed 8", "Missed 18446744073709551616"),
            _SCARTHGAP_WARM.replace("Local 1", "Local 9"),
            _SCARTHGAP_WARM.replace("Local 1", "Local 18446744073709551615"),
        ):
            with self.subTest(message=message):
                self.assertFalse(sstate.observe(message))
                self.assertEqual(sstate.snapshot, (7, 8))
        limit = (1 << 64) - 1
        remaining = limit - 8
        self.assertTrue(sstate.observe(
            f"Sstate summary: Wanted {remaining} Local {remaining} Mirrors 0 Missed 0 Current 3 "
            "(100% match, 100% complete)"
        ))
        self.assertEqual(sstate.snapshot, (limit - 1, limit))
        self.assertFalse(sstate.observe(_SCARTHGAP_WARM))
        self.assertEqual(sstate.snapshot, (limit - 1, limit))

    def test_unit_logs_include_actual_setscene_output_but_not_other_units_or_symlinks(self):
        with TemporaryDirectory() as raw:
            top = Path(raw)
            tmp = top / "tmp"
            tmp.mkdir()
            path = tmp / "log.do_deploy_setscene.42"
            path.write_bytes(b"restored from cache\n")
            private = top / "outside"
            private.write_bytes(b"must not be copied\n")
            linked = tmp / "log.do_deploy_setscene.43"
            linked.symlink_to(private)
            fn = "virtual:native:/layers/tool.bb"
            tid = f"{fn}:do_deploy"
            parts = UnitLogs(top, tmp, {
                tid: ("tool:native", "do_deploy"),
                "/layers/tool.bb:do_deploy": ("tool", "do_deploy"),
                "/layers/blocked.bb:do_deploy": ("blocked", "do_deploy"),
            }, {"tool:native", "blocked"})
            event = SimpleNamespace(_fn=fn, taskname="do_deploy_setscene", logfile=str(path))
            parts.task_output(event)
            event.logfile = str(linked)
            parts.task_output(event)
            parts.lifecycle("sceneQueueTaskCompleted", SimpleNamespace(taskid=tid))
            parts.lifecycle("runQueueTaskCompleted", SimpleNamespace(taskid="/layers/tool.bb:do_deploy"))
            directory = top / "logs"
            self.assertEqual({path.name for path in directory.iterdir()}, {"tool:native.log"})
            log = (directory / "tool:native.log").read_bytes()
            self.assertIn(b"restored from cache\n", log)
            self.assertIn(b"[do_deploy] setscene completed\n", log)
            self.assertNotIn(b"must not be copied", log)
