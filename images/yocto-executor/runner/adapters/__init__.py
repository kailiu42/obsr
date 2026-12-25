# SPDX-License-Identifier: GPL-2.0-only
"""Common interfaces of the pinned BitBake releases."""

import base64
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection, HTTPException
import json
import logging
from pathlib import Path, PurePosixPath
import re
import sys
from urllib.parse import quote

logger = logging.getLogger(__name__)

SIGGEN = "bb.parse.siggen"


def evaluate(d, expression, data):
    """Read live server state through the Tinfoil datastore connector.

    Only runner-owned expressions are passed here. Quote the data separately
    so neither recipe metadata nor request fields are Python/BitBake source.
    """
    arg = base64.b64encode(json.dumps(data).encode()).decode()
    deserialize = f"__import__('json').loads(__import__('base64').b64decode('{arg}'))"
    value = d.expand(
        "${@__import__('json').dumps((lambda arg: "
        + expression + ")(" + deserialize + "))}"
    )
    return json.loads(value)


def dependency_tree(t, targets, task):
    from bb import command, event

    t.set_event_mask([
        "bb.event.DepTreeGenerated",
        "bb.event.NoProvider",
        "bb.event.ParseCompleted",
        "bb.event.ParseProgress",
        "bb.event.TreeDataPreparationProgress",
        "bb.command.CommandCompleted",
        "bb.command.CommandExit",
        "bb.command.CommandFailed",
        "logging.LogRecord",
    ])
    accepted = t.run_command("generateDepTreeEvent", targets, task, handle_events=False)
    if accepted is not True:
        raise RuntimeError("BitBake did not start dependency graph generation")
    tree = None
    missing = []
    absent_tasks = set()
    dangling = []
    while True:
        message = t.wait_event(120)
        if message is None:
            raise RuntimeError("timed out waiting for the BitBake dependency graph")
        if isinstance(message, event.DepTreeGenerated):
            tree = message._depgraph
        elif isinstance(message, event.NoProvider):
            missing.append(message)
        elif isinstance(message, event.ParseCompleted):
            print(f"BitBake recipes: {message.cached} cached, {message.parsed} parsed",
                  file=sys.stderr)
        elif isinstance(message, logging.LogRecord):
            text = message.getMessage()
            match = re.match(r"Task (do_\S+) does not exist for target (\S+)", text)
            if match:
                absent_tasks.add((match[2], match[1]))
            if re.match(r"No recipes in .* available for:", text):
                dangling.extend(line.strip() for line in text.splitlines()[1:]
                                if line.strip().endswith(".bbappend"))
            logger.handle(message)
        elif isinstance(message, command.CommandCompleted):
            if dangling:
                return tree, missing, absent_tasks, dangling
            if tree is None:
                raise RuntimeError("BitBake completed without a dependency graph")
            return tree, missing, absent_tasks, dangling
        elif isinstance(message, command.CommandExit):
            if absent_tasks or missing or dangling:
                return tree, missing, absent_tasks, dangling
            raise RuntimeError(f"BitBake dependency graph failed: {message}")


def task_metadata(d, tids, include_files):
    # Both runqueue versions publish their computed hashes on the server's
    # siggen. Scarthgap's getTaskSignatures command omits dependency recipes and
    # nostamp tasks; its output is not a substitute for this closure.
    hashes, setscene, files = evaluate(
        d,
        f"[[{SIGGEN}.get_unihash(tid) for tid in arg[0]], "
        f"[tid for tid in arg[0] if tid in {SIGGEN}.setscenetasks], "
        f"dict((tid, [path for path, _ in {SIGGEN}.file_checksum_values.get(tid, [])]) "
        "for tid in arg[0]) if arg[1] else None]",
        [tids, include_files],
    )
    return dict(zip(tids, hashes, strict=True)), set(setscene), files


def dump_sigdata(d, fn, paths):
    evaluate(
        d,
        f"[{SIGGEN}.dump_sigtask(arg[0], task, path, "
        "'customfile:' + d.getVar('STAMP')) for task, path in arg[1]]",
        [fn, paths],
    )


def _probe_sstate(entries):
    connection = HTTPConnection("127.0.0.1", 18080, timeout=30)
    try:
        for tid, path in entries:
            connection.request("HEAD", "/" + quote(path, safe="/:"))
            response = connection.getresponse()
            response.read()
            if response.status == 404:
                yield tid
            elif response.status != 200:
                raise RuntimeError(f"sstate mirror returned HTTP {response.status}")
    except (OSError, HTTPException) as error:
        raise RuntimeError(f"sstate mirror lookup failed: {error}") from error
    finally:
        connection.close()


def missing_sstate(d, archives):
    """Check real archive paths without modifying the cache or following redirects."""
    if not archives:
        return set()
    paths = evaluate(
        d,
        "[(lambda shared: (d.getVar('NATIVELSBSTRING') + '/' "
        "if hashfn[0] == 'True' and not shared else '') "
        "+ generate_sstatefn(hashfn[2 if shared else 1], unihash, task, False, d))"
        "(task in ('fetch', 'unpack', 'patch', 'populate_lic', 'preconfigure') and hashfn[2]) "
        "for _, hashfn, task, unihash in arg]",
        archives,
    )
    local = Path(d.getVar("SSTATE_DIR"))
    absent = []
    for (tid, *_), path in zip(archives, paths, strict=True):
        relative = PurePosixPath(path)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("BitBake produced a nonrelative sstate path")
        if not (local / path).is_file():
            absent.append((tid, path))
    if not absent or not d.getVar("SSTATE_MIRRORS"):
        return {tid for tid, _ in absent}

    workers = min(16, len(absent), int(d.getVar("BB_NUMBER_THREADS")))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return {
            tid
            for batch in pool.map(lambda entries: list(_probe_sstate(entries)),
                                  (absent[index::workers] for index in range(workers)))
            for tid in batch
        }


def compare_sigfiles(before, after):
    from bb.siggen import compare_sigfiles as compare

    return compare(str(before), str(after))
