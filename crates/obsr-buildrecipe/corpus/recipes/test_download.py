from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr
from email.message import Message
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import BytesIO, StringIO
from itertools import pairwise
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread, current_thread
from urllib.error import URLError
from unittest.mock import patch
import os
import sys
import tarfile
import unittest

import common


class Clock:
    def __init__(self):
        self.now = 0
        self.lock = Lock()

    def monotonic(self):
        with self.lock:
            return self.now

    def time(self):
        return 1_800_000_000 + self.monotonic()

    def advance_to(self, when):
        with self.lock:
            self.now = max(self.now, when)

    def sleep(self, seconds):
        self.advance_to(self.monotonic() + seconds)


class InterruptedResponse(BytesIO):
    headers = Message()

    def read(self, size):
        if self.tell():
            raise TimeoutError("interrupted body")
        return super().read(size)


class DownloadTests(unittest.TestCase):
    def setUp(self):
        common.throttles.clear()
        self.addCleanup(common.throttles.clear)
        self.clock = Clock()
        self.enterContext(patch.multiple(
            common, monotonic=self.clock.monotonic, sleep=self.clock.sleep, time=self.clock.time,
        ))
        self.enterContext(patch.dict(os.environ, {"no_proxy": "127.0.0.1"}))
        self.replies = defaultdict(deque)
        self.requests = []
        case = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                case.requests.append((self.path, case.clock.monotonic()))
                queue = case.replies[self.path]
                status, headers, body, delay = queue.popleft() if queue else (404, {}, b"", 0)
                if delay:
                    case.clock.sleep(delay)
                self.send_response_only(status)
                self.send_header("Date", formatdate(case.clock.time(), usegmt=True))
                self.send_header("Content-Length", str(len(body)))
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

        server = HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        thread = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.base = f"http://127.0.0.1:{server.server_port}"

    def reply(self, path, status=200, headers=None, *, body=b"recipe", delay=0):
        self.replies[path].append((status, headers or {}, body, delay))

    def read(self, path):
        return common.read_bytes(self.base + path, 1024)

    def test_rate_limit_hints(self):
        for kind in ("seconds", "date", "reset"):
            with self.subTest(kind=kind):
                start = self.clock.monotonic()
                wall = self.clock.time()
                reset = {"RateLimit-Reset": str(int(wall + 19))}
                headers = {
                    "seconds": {**reset, "Retry-After": "7"},
                    "date": {"Retry-After": formatdate(wall + 7, usegmt=True)},
                    "reset": {"RateLimit-Reset": str(int(wall + 7))},
                }[kind]
                path = f"/{kind}"
                self.reply(path, 429, headers)
                self.reply(path)
                self.assertEqual(self.read(path), b"recipe")
                self.assertEqual(self.requests[-2:], [(path, start), (path, start + 7)])

    def test_low_remaining_delays_next_request(self):
        self.reply("/first", headers={
            "RateLimit-Remaining": "1",
            "RateLimit-Reset": str(int(self.clock.time() + 9)),
        })
        self.reply("/second")
        self.assertEqual(self.read("/first"), b"recipe")
        self.assertEqual(self.read("/second"), b"recipe")
        self.assertEqual(self.requests, [("/first", 0), ("/second", 9)])

    def test_cooldown_is_shared_across_threads(self):
        self.reply("/limited", 429, {"Retry-After": "7"})
        self.reply("/limited")
        self.reply("/peer")
        sleeping, release = Event(), Event()
        peer = current_thread()

        def sleep(seconds):
            until = self.clock.monotonic() + seconds
            if current_thread() is not peer:
                sleeping.set()
                if not release.wait(5):
                    raise AssertionError("peer did not finish during retry sleep")
            self.clock.advance_to(until)

        with patch.object(common, "sleep", sleep), ThreadPoolExecutor(max_workers=1) as pool:
            retry = pool.submit(self.read, "/limited")
            try:
                self.assertTrue(sleeping.wait(5), "limited request did not start waiting")
                self.assertEqual(self.read("/peer"), b"recipe")
            finally:
                release.set()
            self.assertEqual(retry.result(timeout=5), b"recipe")
        self.assertEqual(self.requests, [("/limited", 0), ("/peer", 7), ("/limited", 7)])

    def test_unhinted_backoff_stops_after_eight_rejections(self):
        for _ in range(8):
            self.reply("/limited", 429)
        self.reply("/limited")
        with patch.object(common, "random", return_value=0.75):
            self.assertEqual(common.backoff(9), 600)
            with self.assertRaisesRegex(ValueError, "429"):
                self.read("/limited")
        self.assertEqual(len(self.requests), 8)
        times = [when for _, when in self.requests]
        self.assertEqual([end - start for start, end in pairwise(times)],
                         [2 ** (n + 1) + 0.75 for n in range(7)])

    def test_html_and_not_found_fail_without_retry(self):
        self.reply("/html", headers={"Content-Type": "text/html; charset=utf-8"})
        self.reply("/missing", 404)
        for path, error in (("/html", "HTML"), ("/missing", "404")):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, error):
                self.read(path)
        self.assertEqual(self.requests, [("/html", 0), ("/missing", 0)])

    def test_arch_read_timeout_recovers_without_caching_partial_body(self):
        url = "https://gitlab.archlinux.org/archlinux/PKGBUILD"
        starts = []
        payload = b"complete"

        def open_url(_url):
            starts.append(self.clock.monotonic())
            if len(starts) < 5:
                return InterruptedResponse(b"partial")
            response = BytesIO(payload)
            response.headers = Message()
            return response

        cache = common.Cache(Path(self.enterContext(TemporaryDirectory())))
        with patch.object(common, "open_url", open_url), patch.object(common, "random", return_value=0), \
             redirect_stderr(StringIO()) as stderr:
            path, reason = cache.resolve(url, lambda: common.read_bytes(url, 1024))
        self.assertIsNone(reason)
        self.assertEqual(path.read_bytes(), payload)
        self.assertEqual(list(cache.blobs.iterdir()), [path])
        self.assertEqual(starts, [0, 2, 6, 14, 30])
        self.assertIn(f"{url}: attempt 4/5 timed out: interrupted body", stderr.getvalue())

    def test_arch_read_timeout_exhaustion_is_not_cached(self):
        url = "https://gitlab.archlinux.org/archlinux/PKGBUILD"
        cache = common.Cache(Path(self.enterContext(TemporaryDirectory())))
        with patch.object(common, "open_url", side_effect=URLError(TimeoutError("read timed out"))) as request, \
             redirect_stderr(StringIO()) as stderr:
            with self.assertRaisesRegex(ValueError, "PKGBUILD: .*read timed out"):
                cache.resolve(url, lambda: common.read_bytes(url, 1024))
        self.assertEqual(request.call_count, 5)
        self.assertIn(f"{url}: attempt 5/5 timed out: read timed out", stderr.getvalue())
        self.assertIsNone(cache.index(url))
        self.assertEqual(list(cache.blobs.iterdir()), [])

    def test_other_host_keeps_existing_timeout_budget(self):
        with patch.object(common, "open_url", side_effect=TimeoutError("read timed out")) as request:
            with self.assertRaisesRegex(ValueError, "read timed out"):
                self.read("/timeout")
        self.assertEqual(request.call_count, 3)

    def test_batch_failure_takes_precedence_over_deadline(self):
        def fetch(error):
            raise error

        with self.assertRaisesRegex(ValueError, "download failed"):
            common.parallel(fetch, [common.FetchDeadline(), ValueError("download failed")], workers=2)

    def test_fetch_deadline_then_resume(self):
        pin, commit = "a" * 40, "b" * 40
        state = f"/state/-/archive/{pin}/state-{pin}.tar.gz"
        first, second = (f"/packages/{pkg}/-/raw/{commit}/PKGBUILD" for pkg in ("alpha", "beta"))
        data = BytesIO()
        with tarfile.open(fileobj=data, mode="w:gz") as archive:
            for pkg in ("alpha", "beta"):
                record = f"{pkg} 1-1 tag {commit}\n".encode()
                entry = tarfile.TarInfo(f"state-{pin}/core-x86_64/{pkg}")
                entry.size = len(record)
                archive.addfile(entry, BytesIO(record))
        self.reply(state, body=data.getvalue())
        self.reply(first, body=b"pkgname=alpha\n", delay=6)
        self.reply(second, body=b"pkgname=beta\n")

        here = Path(self.enterContext(TemporaryDirectory()))
        (here / "recipes.toml").write_text(f"""\
[arch]
packaging = "{self.base}"
commit = "{pin}"
repositories = ["core-x86_64"]
requests_per_minute = 60
workers = 1
""", encoding="utf-8")
        args = ["recipes", "fetch", "arch", str(here / "cache"), "--max-seconds"]
        with patch.object(common, "HERE", here), redirect_stderr(StringIO()) as stderr:
            with patch.object(sys, "argv", args + ["5"]):
                self.assertEqual(common.main(), 75, stderr.getvalue())
            self.assertIn("cached 1/2", stderr.getvalue())
            self.assertEqual([path for path, _ in self.requests], [state, first])
            with patch.object(sys, "argv", args + ["30"]):
                self.assertEqual(common.main(), 0, stderr.getvalue())
            self.assertIn("cached 2/2", stderr.getvalue())
        self.assertEqual([path for path, _ in self.requests], [state, first, second])


if __name__ == "__main__":
    unittest.main()
