# SPDX-License-Identifier: GPL-2.0-only

"""Source planning, AUTOREV resolution, and isolated fetch execution."""

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
from urllib.parse import urlsplit, urlunsplit


_COMMIT = re.compile(r"[0-9a-f]{40}")
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _relative(filename):
    parts = filename.split("/")
    if (
        filename.startswith("-")
        or "\\" in filename
        or any(not c.isprintable() for c in filename)
        or any(
            part in {"", ".", "..", "git2"}
            or part.endswith((".done", ".lock", ".tmp", ".temp", ".part", ".partial"))
            or "_bad-checksum_" in part
            for part in parts
        )
    ):
        raise ValueError(f"invalid download path: {filename!r}")
    return parts


def _filename(dl, path):
    try:
        filename = Path(path).relative_to(dl).as_posix()
    except ValueError:
        raise ValueError("BitBake download path is outside DL_DIR") from None
    _relative(filename)
    return filename


def _file(root, filename, *, digest=False, single_link=False):
    """Return presence or (digest, size), rejecting symlinks in every component."""
    *dirs, leaf = _relative(filename)
    dirflags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    try:
        parent = os.open(root, dirflags)
    except FileNotFoundError:
        return None
    try:
        for part in dirs:
            child = os.open(part, dirflags, dir_fd=parent)
            os.close(parent)
            parent = child
        if not digest:
            info = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f"download must be a regular file: {filename}")
            return True
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or (single_link and info.st_nlink != 1):
                raise ValueError(f"download must be a regular file: {filename}")
            sha256 = hashlib.sha256()
            block = memoryview(bytearray(1024 * 1024))
            with os.fdopen(fd, "rb", closefd=False) as stream:
                while length := stream.readinto(block):
                    sha256.update(block[:length])
            return sha256.hexdigest(), info.st_size
        finally:
            os.close(fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError(f"cannot open download {filename!r}: {exc.strerror}") from None
    finally:
        os.close(parent)


def _source_urls(d):
    return [url for url in (d.getVar("SRC_URI") or "").split() if not url.startswith("file://")]


def _selector(d, pn, name):
    # Use the same candidate order as both releases' srcrev_internal_helper.
    named = (f"SRCREV_{name}:pn-{pn}", f"SRCREV_{name}") if name else ()
    for var in (*named, f"SRCREV:pn-{pn}", "SRCREV"):
        rev = d.getVar(var)
        if rev and rev != "INVALID":
            return var, rev
    return "SRCREV", None


def _revision_inputs(d, pn, url, selectors, *, check_credentials=True):
    from bb.fetch2 import decodeurl

    _, _, _, user, password, params = decodeurl(url)
    if check_credentials and (user or password or params.get("user") or params.get("pswd")):
        raise ValueError(f"{pn}: SRC_URI credentials must be supplied by the proxy")
    inputs = {}
    for name in params.get("name", "default").split(","):
        if name not in selectors:
            selectors[name] = _selector(d, pn, name)
        inputs[name] = selectors[name]
    return inputs


def _fetchdata(d, pn, url, inputs, *, resolving=False):
    from bb.fetch2 import FetchData, NetworkAccess

    try:
        ud = FetchData(url, d)
    except NetworkAccess:
        if resolving:
            raise
        variables = ", ".join(sorted({var for var, _ in inputs.values()}))
        raise ValueError(f"{pn}: {variables} must select a fixed revision") from None
    if ud.method.supports_srcrev() and not resolving:
        for var, rev in inputs.values():
            if rev == "AUTOINC":
                raise ValueError(f"{pn}: {var} still selects AUTOREV")
    return ud


def _sources(s, d):
    # Computing names must not query upstream, even in the fetch session.
    d = _fetch_scope(d)
    s.validate(d, recipe=True)
    d.setVar("BB_NO_NETWORK", "1")
    pn, selectors = d.getVar("PN"), {}
    for url in _source_urls(d):
        inputs = _revision_inputs(d, pn, url, selectors)
        ud = _fetchdata(d, pn, url, inputs)
        if not ud.mirrortarballs:
            ud.setup_localpath(d)
        yield url, ud


def _fetch_scope(d):
    # Match the override BitBake prepends when it runs do_fetch.
    local = d.createCopy()
    local.setVar("OVERRIDES", "task-fetch:" + d.getVar("OVERRIDES", False))
    return local


def verify_revisions(s, d):
    """Reject any source still needing online revision resolution."""
    for _ in _sources(s, d):
        pass


def _mark_autorev(d, markers):
    """Executed by BitBake's parser, without reparsing unrelated recipes."""
    pn = d.getVar("PN")
    for scope in (d, _fetch_scope(d)):
        selectors = {}
        for url in _source_urls(scope):
            inputs = _revision_inputs(scope, pn, url, selectors, check_credentials=False)
            if any(rev == "AUTOINC" for _, rev in inputs.values()):
                with open(markers, "a", encoding="utf-8") as stream:
                    stream.write(json.dumps(pn) + "\n")
                return


def resolve(s):
    """Freeze all parsed AUTOREV recipes, including nonpreferred versions."""
    with tempfile.TemporaryDirectory(dir=s.top) as temp:
        root = Path(temp)
        markers = root / "autorev.jsonl"
        markers.touch()
        config = _temporary_class(
            root,
            "obsr-resolve-autorev",
            'addhandler obsr_mark_autorev\n'
            'obsr_mark_autorev[eventmask] = "bb.event.RecipeParsed"\n'
            'python obsr_mark_autorev() {\n'
            '    import sys\n'
            f'    runner = {str(Path(__file__).resolve().parent)!r}\n'
            '    if runner not in sys.path:\n'
            '        sys.path.insert(0, runner)\n'
            '    from sources import _mark_autorev\n'
            '    _mark_autorev(d, d.getVar("OBSR_RESOLVE_MARKERS"))\n'
            '}\n',
            f'OBSR_RESOLVE_MARKERS = "{markers}"\n',
        )
        with s.tinfoil(extra_conf=(config,)) as t:
            with markers.open(encoding="utf-8") as stream:
                candidates = {json.loads(line) for line in stream}
            revisions, affected = _resolve_candidates(s, t, candidates)
        if affected:
            from session import TOKEN, token

            pins = root / "pins.conf"
            pins.write_text(
                "".join(
                    f'SRCREV:pn-{token(pn, TOKEN, "BitBake PN")} = "{commit}"\n'
                    for pn, commit in sorted(revisions.items())
                ),
                encoding="utf-8",
            )
            # Kirkstone needs the recipe collections populated and only
            # handles virtual filenames through its standard datastore.
            with s.tinfoil(extra_conf=(pins,)) as pinned:
                for pn, filename, scopes in affected:
                    d = pinned.parse_recipe_file(filename)
                    for scope, original in zip((d.createCopy(), _fetch_scope(d)), scopes):
                        _check_pin(s, scope, pn, original, revisions[pn])
    return {"schema_version": 1, "revisions": revisions}


def _resolve_candidates(s, t, candidates):
    revisions = {}
    affected = []
    recipes = t.cooker.recipecaches[""].pkg_pn
    for pn in sorted(candidates):
        # Pinning is by PN, so versions of the same recipe must agree.
        versions = []
        for filename in sorted(recipes.get(pn, ())):
            d = t.parse_recipe_file(filename)
            s.validate(d, recipe=True)
            scopes = [_recipe_revisions(s, scope, pn) for scope in (d.createCopy(), _fetch_scope(d))]
            for sources in scopes:
                for var, selector, commit in sources.values():
                    if selector != "AUTOINC":
                        continue
                    if var.startswith("SRCREV_") or not isinstance(commit, str) or not _COMMIT.fullmatch(commit):
                        raise ValueError(f"{pn}: cannot freeze {var} with SRCREV:pn-{pn}")
                    if revisions.setdefault(pn, commit) != commit:
                        raise ValueError(f"{pn}: AUTOREV resolved to different commits")
            versions.append((pn, filename, scopes))
        if pn in revisions:
            affected.extend(versions)
    return revisions, affected


def _recipe_revisions(s, d, pn):
    from bb.fetch2 import BBFetchException

    # Git requires this context marker for symbolic refs even when PV has no SRCPV.
    d.setVar("__BBSEENSRCREV" if s.release == "kirkstone" else "__BBSRCREV_SEEN", "1")
    revisions, selectors = {}, {}
    for url in _source_urls(d):
        inputs = _revision_inputs(d, pn, url, selectors)
        try:
            ud = _fetchdata(d, pn, url, inputs, resolving=True)
        except BBFetchException as exc:
            variables = ", ".join(sorted({var for var, _ in inputs.values()}))
            raise ValueError(f"{pn}: cannot resolve {variables}: {exc}") from None
        if ud.method.supports_srcrev():
            for name, (var, selector) in inputs.items():
                revisions[url, name] = var, selector, ud.revisions[name]
    return revisions


def _check_pin(s, d, pn, original, commit):
    pin = f"SRCREV:pn-{pn}"
    if d.getVar(pin) != commit:
        raise ValueError(f"{pn}: recipe overrides {pin}; AUTOREV cannot be frozen")
    pinned = _recipe_revisions(s, d, pn)
    if pinned.keys() != original.keys():
        raise ValueError(f"{pn}: {pin} changes the effective SCM source URIs")
    for source, (var, selector, revision) in original.items():
        _, new_selector, new_revision = pinned[source]
        if new_selector == "AUTOINC":
            raise ValueError(f"{pn}: {var} still selects AUTOREV with {pin}")
        if new_revision != revision or (selector == "AUTOINC" and new_selector != commit):
            kind = "resolved" if selector == "AUTOINC" else "fixed"
            raise ValueError(f"{pn}: {pin} changes the {kind} revision selected by {var}")


def _source_uri(url):
    base, *parameters = url.split(";")
    origin = base.split("#", 1)[0].split("?", 1)[0]
    return ";".join((origin, *parameters))


def _requirement(filename, url, sha256=None):
    _relative(filename)
    requirement = {"filename": filename, "source_uri": _source_uri(url)}
    if sha256:
        if not _SHA256.fullmatch(sha256):
            raise ValueError(f"{filename}: invalid SHA256")
        requirement["sha256"] = sha256
    return requirement


def _git_archives(ud):
    archives = []
    for filename in ud.mirrortarballs:
        worktree = ud.shallow and filename == ud.shallowtarball and not ud.bareclone
        refs = "refs/remotes/origin" if worktree else "refs/heads"
        revisions = tuple(
            (ud.revisions[name], None if ud.nobranch else f"{refs}/{ud.branches[name]}")
            for name in ud.names
        )
        archives.append((filename, worktree, revisions))
    return tuple(archives)


def _git_archive_has_revisions(root, archive, scratch):
    filename, worktree, revisions = archive
    # Only materialize Git's data, not its configuration, hooks, alternates,
    # or worktree. The archive and its refs must be usable without network.
    with tempfile.TemporaryDirectory(dir=scratch) as temp:
        repo = Path(temp)
        (repo / "refs").mkdir()
        (repo / "objects").mkdir()
        try:
            with tarfile.open(root / filename, "r|gz") as stream:
                for member in stream:
                    path = PurePosixPath(member.name)
                    parts = path.parts
                    if path.is_absolute() or ".." in parts:
                        return False
                    if worktree:
                        if parts[:1] != (".git",):
                            continue
                        parts = parts[1:]
                    if not parts or member.isdir():
                        continue
                    if not (
                        parts in {("HEAD",), ("packed-refs",), ("shallow",)}
                        or parts[:1] == ("refs",)
                        or len(parts) == 3 and parts[0] == "objects" and parts[1] != "info"
                    ):
                        continue
                    if not member.isfile():
                        return False
                    dest = repo.joinpath(*parts)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with stream.extractfile(member) as blob, dest.open("wb") as output:
                        shutil.copyfileobj(blob, output)
        except (tarfile.TarError, EOFError):
            return False

        def git(*args):
            return subprocess.run(
                ["git", "--no-replace-objects", f"--git-dir={repo}", *args],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ).returncode == 0

        return all(
            git("merge-base", "--is-ancestor", revision, ref) if ref
            else git("rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}")
            for revision, ref in revisions
        )


def source_descriptors(s, d):
    """Capture source metadata without inspecting the current download mirror."""
    candidates = {}
    for url, ud in _sources(s, d):
        if ud.type == "gitsm":
            raise ValueError(f"{d.getVar('PN')}: gitsm:// has implicit sources not declared in SRC_URI")
        is_git = ud.type == "git"
        primary_shallow = is_git and ud.shallow and ud.write_shallow_tarballs
        if ud.mirrortarballs:
            primary = ud.shallowtarball if primary_shallow else ud.mirrortarballs[-1]
            requirement = _requirement(primary, url)
            if not primary_shallow and ud.method.supports_srcrev():
                requirement["revisions"] = [
                    {"revision": ud.revisions[name], "branch": ud.branches[name]}
                    if is_git and not ud.nobranch else {"revision": ud.revisions[name]}
                    for name in ud.names
                ]
        else:
            filename = _filename(s.dl, ud.localpath)
            requirement = _requirement(filename, url, ud.sha256_expected)
        archives = _git_archives(ud) if is_git else ()
        candidate = url, requirement, archives
        if candidates.setdefault(requirement["filename"], candidate) != candidate:
            raise ValueError(f'conflicting SRC_URI entries for {requirement["filename"]}')
    return candidates


def _mirror_git_archive(mirror, scratch, filename, archives):
    for archive in archives:
        name = archive[0]
        if not _file(mirror, name):
            continue
        if _git_archive_has_revisions(mirror, archive, scratch):
            return name
        if name == filename:
            # Refresh the invalid archive when the fetch policy can replace it.
            break
    return None


def _mirror_has_download(s, filename, archives):
    if archives:
        return _mirror_git_archive(s.mirror, s.top, filename, archives) is not None
    return _file(s.mirror, filename)


def _fetch_mirror_has_download(s, filename, requirement, archives):
    # The controller can request a replacement for a corrupt inherited file.
    # A known SHA256 must match before an existing mirror file satisfies it.
    if sha256 := requirement.get("sha256"):
        actual = _file(s.mirror, filename, digest=True)
        return actual is not None and actual[0] == sha256
    return _mirror_has_download(s, filename, archives)


def download_requirements(s, descriptors):
    """Describe downloads missing from the immutable mirror, in filename order."""
    return [
        requirement for name, (_, requirement, archives) in sorted(descriptors.items())
        if not _mirror_has_download(s, name, archives)
    ]


def _uninative(s, d):
    if not d.getVar("uninative_event_fetchloader", False):
        return None
    arch = d.getVar("BUILD_ARCH")
    sha256 = d.getVarFlag("UNINATIVE_CHECKSUM", arch)
    if not sha256 or not _SHA256.fullmatch(sha256):
        raise ValueError(f"invalid or missing UNINATIVE_CHECKSUM[{arch}]")
    tarball = d.getVar("UNINATIVE_TARBALL") or ""
    if len(_relative(tarball)) != 1:
        raise ValueError("UNINATIVE_TARBALL must be a filename")
    base = d.getVar("UNINATIVE_URL") or ""
    parsed = urlsplit(base)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.query
        or parsed.fragment
        or not base.endswith("/")
    ):
        raise ValueError("UNINATIVE_URL must be an HTTP(S) directory URL without credentials")
    url = urlunsplit(("https", parsed.netloc, parsed.path + tarball, "", ""))
    if Path(d.getVar("UNINATIVE_DLDIR")) != s.dl / "uninative":
        raise ValueError("UNINATIVE_DLDIR must be DL_DIR/uninative")
    return _requirement(f"uninative/{sha256}/{tarball}", url, sha256)


def uninative_requirement(s, d):
    expected = _uninative(s, d)
    if expected and not _file(s.mirror, expected["filename"]):
        return expected
    return None


def verify_uninative(s, d):
    expected = _uninative(s, d)
    if expected:
        filename = expected["filename"]
        actual = _file(s.mirror, filename, digest=True)
        if actual is None:
            raise ValueError(f"missing uninative download: {filename}")
        if actual[0] != expected["sha256"]:
            raise ValueError(f"uninative SHA256 mismatch: {filename}")


def preflight(s):
    with s.tinfoil(config_only=True) as t:
        d = t.config_data
        if d.getVar("BB_NO_NETWORK") != "1":
            raise ValueError("build must set BB_NO_NETWORK = 1")
        verify_uninative(s, d)


def _prepare_full_git_mirrors(d, mirror, scratch):
    """Stage a full clone before BitBake can accept an invalid shallow tarball."""
    from bb.fetch2 import Fetch

    if d.getVar("BB_GIT_SHALLOW") != "1" or d.getVar("BB_GENERATE_SHALLOW_TARBALLS") != "0":
        return
    local = d.createCopy()
    local.setVar("BB_NO_NETWORK", "1")
    pn, selectors, fallback = d.getVar("PN"), {}, []
    for url in _source_urls(d):
        if not url.startswith("git://"):
            continue
        ud = _fetchdata(local, pn, url, _revision_inputs(local, pn, url, selectors))
        if not ud.shallow:
            continue
        shallow, full = archives = _git_archives(ud)
        if (
            _file(mirror, shallow[0])
            and _mirror_git_archive(mirror, scratch, full[0], archives) == full[0]
        ):
            fallback.append(url)
    if fallback:
        # The stock Git fetcher prefers a current clone to either tarball.
        # Change shallow policy only for staging these URLs, not for the task.
        local.setVar("BB_GIT_SHALLOW", "0")
        local.setVar("BB_FETCH_PREMIRRORONLY", "1")
        local.setVar("PREMIRRORS", f"git://.*/.* file://{mirror}")
        local.setVar("MIRRORS", "")
        Fetch(fallback, local, cache=False).download()


def _fetch_uninative(s, d, expected):
    from bb.fetch2 import BBFetchException, Fetch

    filename = expected["filename"]
    target = s.dl / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    local = d.createCopy()
    local.setVar("DL_DIR", str(target.parent))
    local.setVar("PREMIRRORS", "")
    local.setVar("MIRRORS", "")
    url = f'{expected["source_uri"]};sha256sum={expected["sha256"]}'
    cwd = Path.cwd()
    try:
        Fetch([url], local, cache=False).download()
    except BBFetchException as exc:
        raise ValueError(f"uninative fetch failed: {exc}") from None
    finally:
        os.chdir(cwd)


def _temporary_class(root, name, body, conf):
    classes = root / "classes"
    classes.mkdir(exist_ok=True)
    (classes / f"{name}.bbclass").write_text(body, encoding="utf-8")
    config = root / f"{name}.conf"
    config.write_text(f'BBPATH .= ":{root}"\nINHERIT += "{name}"\n{conf}', encoding="utf-8")
    return config


def _fetch_recipe(s, recipe, urls, skip_premirrors, config_dir):
    selection = config_dir / "selected.json"
    selection.write_text(json.dumps(sorted(urls)), encoding="utf-8")
    config = _temporary_class(
        config_dir,
        "obsr-fetch-select",
        'addhandler obsr_limit_fetch\n'
        'obsr_limit_fetch[eventmask] = "bb.build.TaskStarted"\n'
        'python obsr_limit_fetch() {\n'
        '    import json\n'
        '    if e.taskname != "do_fetch":\n'
        '        return\n'
        f'    with open({str(selection)!r}, encoding="utf-8") as stream:\n'
        '        selected = set(json.load(stream))\n'
        '    urls = (d.getVar("SRC_URI") or "").split()\n'
        '    if not selected.issubset(urls):\n'
        '        bb.fatal("Selected sources are not the effective do_fetch SRC_URI entries")\n'
        f'    if d.getVar("DL_DIR") != {str(s.dl)!r}:\n'
        '        bb.fatal("Effective do_fetch DL_DIR overrides the runner directory")\n'
        '    for name in ("BB_STRICT_CHECKSUM", "BB_GENERATE_MIRROR_TARBALLS"):\n'
        '        if d.getVar(name) != "1":\n'
        '            bb.fatal("Effective do_fetch must set %s = 1" % name)\n'
        # Do not let a stale inherited archive override the selected revision.
        f'    skipped = {sorted(skip_premirrors)!r}\n'
        '    if skipped:\n'
        '        mirror = d.getVar("SOURCE_MIRROR_URL")\n'
        '        for name in ("PREMIRRORS", "MIRRORS"):\n'
        '            rules = bb.fetch2.mirror_from_string(d.getVar(name))\n'
        '            d.setVar(name, "\\n".join(" ".join(rule) for rule in rules\n'
        '                      if rule[1] != mirror or rule[0].split("://", 1)[0] not in skipped))\n'
        '    d.setVar("SRC_URI", " ".join(url for url in urls if url in selected))\n'
        '}\n',
        'INHERIT:remove = "uninative"\n',
    )
    causes = set()

    def diagnose(line):
        # Preserve native diagnostics on stderr, but don't put arbitrary
        # fetch commands, URLs or arguments into the report.
        for pattern, cause in (
            (b"Missing SRC_URI checksum", "missing SRC_URI checksum"),
            (b"Checksum failure", "source checksum mismatch"),
            (b"Checksum mismatch", "source checksum mismatch"),
            (b"404 Not Found", "source not found (HTTP 404)"),
        ):
            if pattern in line:
                causes.add(cause)

    result = s.run("-R", str(config), "-b", recipe, "-f", "-c", "fetch", on_output=diagnose)
    if result.returncode != 0:
        details = ", ".join(sorted(causes)) or "see BitBake log"
        raise ValueError(f"BitBake do_fetch failed (exit {result.returncode}): {details}")


def _report(s, requirement):
    filename = requirement["filename"]
    actual = _file(s.dl, filename, digest=True, single_link=True)
    if actual is None:
        raise ValueError(f"fetch did not produce the required download: {filename}")
    sha256, size = actual
    if "sha256" in requirement and sha256 != requirement["sha256"]:
        raise ValueError(f"fetched download SHA256 mismatch: {filename}")
    return {
        "filename": filename, "source_uri": requirement["source_uri"],
        "sha256": sha256, "size": size,
    }


def _fetch_selection(s, t, pn, requirements):
    if pn:
        recipe = t.get_recipe_file(pn)
        d = t.parse_recipe_file(recipe)
        if d is None or d.getVar("PN") != pn:
            raise ValueError("fetch selection must use the recipe PN")
        candidates = source_descriptors(s, d)
    else:
        recipe = None
        expected = _uninative(s, t.config_data)
        candidates = {expected["filename"]: (None, expected, ())} if expected else {}
    matched = {}
    for requirement in requirements:
        filename = requirement.get("filename") if isinstance(requirement, dict) else None
        candidate = candidates.get(filename) if isinstance(filename, str) else None
        if candidate is None or candidate[1] != requirement:
            raise ValueError(f"requested download does not match {'the recipe' if pn else 'uninative'}")
        matched[filename] = candidate
    return recipe, matched


def _shared_download(filename, candidates):
    _, requirement, _ = next(iter(candidates.values()))
    versioned = bool(requirement.get("revisions"))
    origin = requirement["source_uri"].split(";", 1)[0] if versioned else requirement["source_uri"]
    revisions = {}
    worktree = None
    native_constraints = None
    for _, record, archives in candidates.values():
        source = record["source_uri"]
        if versioned:
            source = source.split(";", 1)[0]
        if (source != origin or bool(record.get("revisions")) != versioned
                or record.get("sha256") != requirement.get("sha256")):
            raise ValueError(f"conflicting requests for {filename}")
        if archives:
            _, tree, constraints = next(archive for archive in archives if archive[0] == filename)
            if worktree is not None and tree != worktree:
                raise ValueError(f"conflicting Git archives for {filename}")
            worktree = tree
            for constraint in constraints:
                revisions[constraint] = None
        elif versioned:
            # There is no generic way to check a non-Git archive against
            # different revision constraints. Leave a single set to BitBake.
            constraints = {(item["revision"], item.get("branch")) for item in record["revisions"]}
            if native_constraints is not None and constraints != native_constraints:
                raise ValueError(f"cannot verify shared SCM archive revisions: {filename}")
            native_constraints = constraints
    archive = (filename, worktree, tuple(revisions)) if worktree is not None else None
    return requirement, archive


def _fetch_pending(s, matched, shared, completed):
    pending = {}
    skip_premirrors = set()
    for filename, candidate in matched.items():
        if filename not in shared or filename in completed:
            continue
        url, requirement, archives = candidate
        if requirement.get("revisions"):
            pending[filename] = candidate
            # A requested versioned object needs output bytes, not just a
            # native filename hit. A validated inherited full Git archive
            # has already been staged; do not let other inherited archives
            # short-circuit the native fetch.
            if _file(s.mirror, filename) or any(
                _file(s.mirror, item[0]) for item in archives if item[0] != filename
            ):
                skip_premirrors.add(url.split(":", 1)[0])
            continue
        if not _fetch_mirror_has_download(s, filename, requirement, archives):
            pending[filename] = candidate
            if len(archives) > 1 and _file(s.mirror, archives[0][0]):
                skip_premirrors.add("git")
    return pending, skip_premirrors


def fetch(s):
    """Fetch only the plan records requested by PN (empty PN means uninative)."""
    from bb.fetch2 import BBFetchException
    from bb.providers import NoProvider
    from bb.tinfoil import TinfoilCommandFailed

    selection = s.request.get("downloads")
    if not isinstance(selection, dict):
        raise ValueError("fetch requires a downloads object grouped by PN")
    if any(not isinstance(requirements, list) for requirements in selection.values()):
        raise ValueError("downloads for each PN must be an array")
    owners, selected, recipes, failures = {}, {}, {}, {}
    for pn, requirements in selection.items():
        for requirement in requirements:
            filename = requirement.get("filename") if isinstance(requirement, dict) else None
            if isinstance(filename, str):
                owners.setdefault(filename, set()).add(pn)
    shared, jobs, completed = {}, {}, set()
    with s.tinfoil(config_only=not any(pn and items for pn, items in selection.items())) as t:
        for pn, requirements in sorted(selection.items()):
            if not requirements:
                continue
            try:
                recipe, matched = _fetch_selection(s, t, pn, requirements)
                recipes[pn] = recipe, matched
                for filename, candidate in matched.items():
                    selected.setdefault(filename, {})[pn] = candidate
            except (BBFetchException, NoProvider, TinfoilCommandFailed):
                failures[pn] = "cannot resolve fetch selection; see BitBake log"
            except (ValueError, OSError) as exc:
                failures[pn] = str(exc)

        for filename, candidates in selected.items():
            try:
                if candidates.keys() != owners[filename]:
                    raise ValueError(f"download has an invalid fetch selection: {filename}")
                requirement, archive = _shared_download(filename, candidates)
                if (requirement.get("revisions") and archive and _file(s.mirror, filename)
                        and _git_archive_has_revisions(s.mirror, archive, s.top)):
                    shutil.copyfile(s.mirror / filename, s.dl / filename)
                    completed.add(filename)
                shared[filename] = requirement, archive
            except (ValueError, OSError) as exc:
                for pn in owners[filename]:
                    failures.setdefault(pn, str(exc))

        for pn, (recipe, matched) in recipes.items():
            try:
                pending, skip_premirrors = _fetch_pending(s, matched, shared, completed)
                if pending:
                    if pn:
                        jobs[pn] = recipe, pending, skip_premirrors
                    else:
                        [(_, requirement, _)] = pending.values()
                        _fetch_uninative(s, t.config_data, requirement)
                        completed.update(pending)
            except (ValueError, OSError) as exc:
                failures.setdefault(pn, str(exc))

    if jobs:
        with tempfile.TemporaryDirectory(dir=s.top) as config_dir:
            for pn, (recipe, pending, skip_premirrors) in jobs.items():
                try:
                    _fetch_recipe(s, recipe, {url for url, _, _ in pending.values()},
                                  skip_premirrors, Path(config_dir))
                    completed.update(pending)
                except (ValueError, OSError) as exc:
                    failures.setdefault(pn, str(exc))

    # Later fetches can change shared DL_DIR files. Validate the final archive
    # against every matched PN, including those whose fetch did not complete.
    outputs = []
    for filename in sorted(completed):
        requirement, archive = shared[filename]
        try:
            report = _report(s, requirement)
            if archive and not _git_archive_has_revisions(s.dl, archive, s.top):
                raise ValueError(f"fetched Git archive is missing required revisions: {filename}")
            outputs.append(report)
        except (ValueError, OSError) as exc:
            for pn in owners[filename]:
                failures.setdefault(pn, str(exc))
    return {
        "schema_version": 1,
        "downloads": outputs,
        "failures": failures,
    }
