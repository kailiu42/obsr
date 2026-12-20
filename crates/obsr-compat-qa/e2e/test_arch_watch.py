import errno
import hashlib
import json
from pathlib import Path
import runpy
import select
import stat
import struct
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("arch-watch.py")
SOLV = ":full.solv"
MARKER = ":full.gen"
MOVED_TO = 0x080


@unittest.skipUnless(sys.platform == "linux", "requires Linux inotify")
class ArchWatcherTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.arch = root / "volume" / "build" / "42" / "x86_64"
        self.arch.mkdir(parents=True)
        self.staging = root / "volume" / ".tmp"
        self.staging.mkdir()
        self.output = root / "output"
        self.side = "upstream"

    def start(self, side="upstream", timeout=1, identities=None):
        self.side = side
        if side == "obsr" and identities is None:
            # Exercise the event protocol on a real local filesystem without
            # requiring Docker; mount admission tests use the production CLI.
            argv = [sys.executable, "-c", """
import runpy
import sys

script, target, output, deadline = sys.argv[1:]
watch = runpy.run_path(script)
sys.exit(watch["observe"](watch["Watcher"](target, "obsr", output, float(deadline))))
""", str(SCRIPT), str(self.arch), str(self.output), str(timeout)]
        else:
            argv = [sys.executable, str(SCRIPT), str(self.arch), side, str(self.output),
                    str(timeout), *(identities or ())]
        self.child = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
            umask=0o077,
        )
        self.addCleanup(self.close_child, self.child)
        return self.reply("startup")

    @staticmethod
    def close_child(child):
        if child.poll() is None:
            child.kill()
        child.wait(timeout=3)
        for stream in (child.stdin, child.stdout, child.stderr):
            stream.close()

    def request(self, command):
        self.child.stdin.write(f"{command}\n".encode())

    def reply(self, command):
        ready, _, _ = select.select([self.child.stdout], [], [], 3)
        self.assertTrue(ready, f"no watcher reply for {command}")
        line = self.child.stdout.readline()
        self.assertTrue(line, f"watcher closed stdout before replying to {command}")
        self.assertTrue(line.endswith(b"\n"))
        reply = json.loads(line)
        self.assertEqual(reply["command"], command)
        return reply

    def command(self, command):
        self.request(command)
        return self.reply(command)

    def succeeded(self, command):
        reply = self.command(command)
        self.assertTrue(reply["ok"], reply)
        return reply

    def failed(self, reply, error):
        self.assertFalse(reply["ok"], reply)
        self.assertIn(error, reply["error"])
        self.assertNotEqual(self.child.wait(timeout=3), 0)
        self.assertEqual(self.child.stdout.read(), b"")

    def move(self, name, content, *, close_after_move=False):
        staged = self.staging / "new" if self.side == "obsr" else self.arch / f"{name}.new"
        target = self.arch / name
        if close_after_move:
            with staged.open("wb") as stream:
                stream.write(content)
                stream.flush()
                staged.replace(target)
        else:
            staged.write_bytes(content)
            staged.replace(target)
        return target.stat()

    def test_delayed_rename_and_artifact_match_exact_bytes(self):
        old = self.move(SOLV, b"empty baseline bytes")
        (self.arch / ":full").mkdir()
        startup = self.start()
        self.assertTrue(startup["ok"], startup)
        baseline = startup["baseline"]["solv"]
        self.assertEqual(baseline["ino"], old.st_ino)
        self.assertEqual(Path(baseline["path"]), self.output / "baseline.solv")
        self.assertEqual(Path(baseline["path"]).read_bytes(), b"empty baseline bytes")
        self.assertIsNone(startup["baseline"]["marker"])
        begin = self.succeeded("begin")
        self.request("capture")
        ready, _, _ = select.select([self.child.stdout], [], [], 0.02)
        self.assertFalse(ready, "capture replied before the rename")
        contents = b"\x00a different snapshot\xff"
        new = self.move(SOLV, contents)
        captured = self.reply("capture")
        self.assertTrue(captured["ok"], captured)
        self.assertEqual(captured["step"], 1)
        self.assertEqual(captured["dev"], new.st_dev)
        self.assertEqual(captured["ino"], new.st_ino)
        self.assertNotEqual(captured["ino"], baseline["ino"])
        self.assertEqual(captured["sha256"], hashlib.sha256(contents).hexdigest())
        self.assertEqual(Path(captured["path"]), self.output / "step-1.solv")
        self.assertEqual(Path(captured["path"]).read_bytes(), contents)
        self.assertEqual(stat.S_IMODE(Path(captured["path"]).stat().st_mode), 0o644)
        [event] = captured["events"]
        self.assertEqual((event["mask"], event["name"]), (MOVED_TO, SOLV))
        self.assertNotEqual(event["cookie"], 0)
        self.assertLessEqual(
            begin["trace"]["begin"]["monotonic_ns"], event["observed"]["monotonic_ns"]
        )
        self.succeeded("end")
        self.succeeded("stop")
        self.assertEqual(self.child.wait(timeout=3), 0)

    def test_duplicate_after_capture_is_visible_at_end(self):
        self.assertTrue(self.start()["ok"])
        self.succeeded("begin")
        self.move(SOLV, b"first")
        self.succeeded("capture")
        self.move(SOLV, b"duplicate")
        reply = self.command("end")
        self.failed(reply, "duplicate IN_MOVED_TO")
        self.assertEqual([event["name"] for event in reply["events"]], [SOLV, SOLV])
        self.assertEqual((self.output / "step-1.solv").read_bytes(), b"first")

    def test_duplicate_before_capture_is_not_coalesced(self):
        self.assertTrue(self.start("obsr")["ok"])
        self.succeeded("begin")
        self.move(SOLV, b"first")
        self.move(SOLV, b"duplicate")
        reply = self.command("capture")
        self.failed(reply, "duplicate IN_MOVED_TO")
        self.assertEqual(len({event["cookie"] for event in reply["events"]}), 2)

    def test_unwatched_source_cannot_prove_publication_count(self):
        self.assertTrue(self.start()["ok"])
        self.succeeded("begin")
        staged = self.staging / "new"
        staged.write_bytes(b"untracked source")
        staged.replace(self.arch / SOLV)
        self.failed(self.command("capture"), "unpaired IN_MOVED_TO")

    def test_no_event(self):
        self.assertTrue(self.start(timeout=0.05)["ok"])
        self.succeeded("begin")
        reply = self.command("capture")
        self.failed(reply, "timed out waiting for IN_MOVED_TO: :full.solv")
        self.assertEqual(reply["events"], [])

    def test_rebind_via_ancestor_replacement(self):
        self.assertTrue(self.start()["ok"])
        self.succeeded("begin")
        self.arch.parent.replace(self.arch.parent.with_name("detached"))
        self.arch.mkdir(parents=True)
        self.move(SOLV, b"not on the watched directory")
        self.failed(self.command("capture"), "watched directory rebound")

    def test_rename_of_watched_directory_itself(self):
        self.assertTrue(self.start()["ok"])
        self.arch.replace(self.arch.with_name("moved"))
        reply = self.command("stop")
        self.failed(reply, "watched directory renamed")
        self.assertTrue(reply["events"])

    def test_preexisting_full_member_rejects_genesis(self):
        full = self.arch / ":full"
        full.mkdir()
        (full / "stale.pkg.tar.zst").write_bytes(b"old package")
        self.failed(self.start(), "nonempty baseline :full")

    def test_missing_staging_is_distinct_from_report_failure(self):
        self.staging.rmdir()
        reply = self.start("obsr")
        self.failed(reply, "open directory (staging)")
        self.assertEqual(reply["errno"], errno.ENOENT)
        self.assertFalse(self.output.exists())

    def test_output_failure_is_attributed_to_report(self):
        self.output.touch()
        reply = self.start()
        self.failed(reply, "prepare report (report)")
        self.assertEqual(reply["errno"], errno.EEXIST)
        self.assertIsNotNone(reply["directory"])

    def writer_identities(self):
        paths = self.arch.parents[2], self.arch, self.staging
        stats = [path.stat() for path in paths]
        return [f"{info.st_dev}:{info.st_ino}" for info in stats]

    def test_obsr_rejects_wrong_volume_before_reading_baseline(self):
        expected = self.writer_identities()
        wrong_root = self.arch.parents[2].with_name("other-volume")
        wrong_root.mkdir()
        info = wrong_root.stat()
        expected[0] = f"{info.st_dev}:{info.st_ino}"
        reply = self.start("obsr", identities=expected)
        self.failed(reply, "pvc device/inode differs from the writer")
        self.assertFalse(self.output.exists())

    def test_obsr_rejects_writable_mount_even_with_matching_identity(self):
        reply = self.start("obsr", identities=self.writer_identities())
        self.failed(reply, "pvc is not on the read-only PVC mount")
        self.assertFalse(reply["mount"]["pvc"]["readonly"])
        self.assertFalse(self.output.exists())

    def test_out_of_window_rename_is_not_attributed_to_next_step(self):
        self.assertTrue(self.start()["ok"])
        self.move(SOLV, b"unrequested")
        reply = self.command("begin")
        self.failed(reply, "out-of-window event")
        self.assertEqual(reply["events"][0]["name"], SOLV)

    def test_obsr_increasing_marker_can_skip_generations(self):
        self.move(SOLV, b"baseline")
        self.move(MARKER, b"2")
        baseline = self.start("obsr")["baseline"]
        self.assertEqual(baseline["marker"]["value"], 2)
        previous_marker = baseline["marker"]["ino"]
        for step, generation in enumerate((7, 19), start=1):
            self.succeeded("begin")
            if step == 1:
                (self.arch / ":full").mkdir()
            volatile = self.arch / "_volatile"
            volatile.mkdir()
            volatile.rename(self.staging / "old-volatile")
            (self.staging / "old-volatile").rmdir()
            self.move(SOLV, f"solv {step}".encode(), close_after_move=True)
            marker = self.move(MARKER, str(generation).encode(), close_after_move=True)
            captured = self.succeeded("capture")
            self.assertEqual(captured["step"], step)
            self.assertEqual(captured["marker"]["value"], generation)
            self.assertEqual(captured["marker"]["ino"], marker.st_ino)
            self.assertNotEqual(captured["marker"]["ino"], previous_marker)
            previous_marker = marker.st_ino
            moves = [event["name"] for event in captured["events"] if event["mask"] == MOVED_TO]
            self.assertEqual(moves, [SOLV, MARKER])
            self.succeeded("end")
        self.succeeded("stop")

    def test_obsr_rejects_republished_marker_with_baseline_value(self):
        self.move(MARKER, b"3")
        self.assertTrue(self.start("obsr")["ok"])
        self.succeeded("begin")
        self.move(SOLV, b"updated")
        self.move(MARKER, b"3")
        reply = self.command("capture")
        self.failed(reply, "did not strictly increase")
        self.assertEqual(reply["current"]["marker"]["value"], 3)
        self.assertNotEqual(reply["current"]["marker"]["ino"], reply["previous"]["marker"]["ino"])

    def test_obsr_marker_must_follow_solv(self):
        self.assertTrue(self.start("obsr")["ok"])
        self.succeeded("begin")
        self.move(MARKER, b"1")
        self.move(SOLV, b"too late")
        reply = self.command("capture")
        self.failed(reply, ":full.gen IN_MOVED_TO before :full.solv")
        self.assertEqual(
            [event["name"] for event in reply["events"] if event["mask"] == MOVED_TO],
            [MARKER, SOLV],
        )

    def test_failed_put_preserves_publication_without_certifying_it(self):
        self.assertTrue(self.start()["ok"])
        self.succeeded("begin")
        self.move(SOLV, b"server committed before dropping the response")
        reply = self.command("abort")
        self.failed(reply, "diagnostic only")
        self.assertEqual([event["name"] for event in reply["events"]], [SOLV])
        self.assertEqual(
            (self.output / "step-1.solv").read_bytes(),
            b"server committed before dropping the response",
        )

    def test_overflow_is_fatal_even_without_a_watch_descriptor_or_name(self):
        watcher = runpy.run_path(str(SCRIPT))
        overflow = struct.pack("=iIII", -1, 0x4000, 0, 0)
        [event] = watcher["events_from"](overflow)
        instance = watcher["Watcher"](self.arch, "upstream", self.output, 1)
        self.assertEqual(event["wd"], -1)
        with self.assertRaisesRegex(watcher["WatchError"], "queue overflow"):
            instance.accept_event(event)


if __name__ == "__main__":
    unittest.main()
