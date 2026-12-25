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


def prepare_plan(t, s):
    evaluate(t.config_data,
             "(__import__('sys').path.insert(0, arg), "
             "__import__('adapters.recipe_cache', fromlist=['install']).install())[1]",
             str(Path(__file__).resolve().parents[1]))
    persist = s.request.get("cache", {}).get("parse", False)
    t.run_command("obsrPreparePlan", s.release, s.expected, s.request.get("revisions", {}), persist)


def wait_for_plan_cache(t):
    from bb import command

    if t.run_command("obsrWaitForPlanCache", handle_events=False) is not True:
        raise RuntimeError("BitBake did not start waiting for the recipe cache")
    while True:
        message = t.wait_event(120)
        if message is None:
            raise RuntimeError("timed out waiting for BitBake's recipe cache")
        if isinstance(message, command.CommandCompleted):
            return
        if isinstance(message, command.CommandFailed):
            raise RuntimeError(f"BitBake could not finish the recipe cache: {message.error}")
        if isinstance(message, command.CommandExit):
            raise RuntimeError(f"BitBake recipe cache command exited: {message}")
        if isinstance(message, logging.LogRecord):
            logger.handle(message)


def plan_metadata(t, files, details, attribution):
    error, metadata = t.run_command("obsrPlanMetadata", files, details, attribution)
    if error:
        raise ValueError(error)
    return metadata


def dump_sigdata(t, outputs):
    # Each upstream dump starts a compressor. Bound work per synchronous
    # command, including the case of a single recipe with many tasks.
    limit = 128
    batch = {}
    remaining = limit
    for fn, paths in outputs.items():
        start = 0
        while start < len(paths):
            count = min(len(paths) - start, remaining)
            batch[fn] = paths if count == len(paths) else paths[start:start + count]
            start += count
            remaining -= count
            if not remaining:
                t.run_command("obsrDumpPlanSigdata", batch)
                batch = {}
                remaining = limit
    if batch:
        t.run_command("obsrDumpPlanSigdata", batch)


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
    local = Path(d.getVar("SSTATE_DIR"))
    absent = []
    for tid, path in archives:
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
