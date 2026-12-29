# SPDX-License-Identifier: GPL-2.0-only
"""Construct a private BitBake session inside an externally isolated job."""

import contextlib
import importlib
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
from urllib.parse import urlsplit


OBS = Path("/obsr")
TOOL = Path("/opt/obsr")
TOKEN = re.compile(r"[A-Za-z0-9_+][A-Za-z0-9_.+-]*")
PROJECT = re.compile(r"[A-Za-z0-9_+][A-Za-z0-9_.+:-]*")
TARGET = re.compile(r"[A-Za-z0-9_+][A-Za-z0-9_./+:-]*")
COMMIT = re.compile(r"[0-9a-f]{40}")
RELEASES = {"kirkstone": ("2", "0"), "scarthgap": ("2", "8")}
PORTS = {"sstate": 18080, "hashserv": 18686, "prserv": 18585}
ASSIGNMENT = re.compile(r"^\s*([\w:+.${}-]+)(?:\[[^]]+\])?\s*(?:[:+?.]?=|=\+|=\.)", re.M)
PROXY_CA = OBS / "proxy/ca.pem"
SYSTEM_CA = Path("/etc/ssl/certs/ca-certificates.crt")


def token(value, pattern, label):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f"invalid {label}")
    return value


def layer_subdir(value):
    if value == ".":
        return value
    if not isinstance(value, str):
        raise ValueError("invalid layer subdir")
    for part in value.split("/"):
        token(part, TOKEN, "layer subdir")
        if part in (".", ".."):
            raise ValueError("invalid layer subdir")
    return value


def relay_address(name, endpoint):
    if not isinstance(endpoint, dict):
        raise ValueError(f"invalid {name} relay")
    if set(endpoint) == {"unix"}:
        filename = token(endpoint["unix"], TOKEN, "cache socket filename")
        return f"UNIX-CONNECT:{OBS / 'sockets' / filename}"
    if set(endpoint) == {"vsock"}:
        port = endpoint["vsock"]
        if type(port) is int and 1 <= port < 2**32:
            return f"VSOCK-CONNECT:2:{port}"
    raise ValueError(f"invalid {name} relay")


def proxy_settings(request, mode):
    proxy = request.get("proxy")
    use_ca = request.get("proxy_ca", False)
    if type(use_ca) is not bool:
        raise ValueError("proxy_ca must be a boolean")
    if mode in ("build", "plan"):
        if proxy is not None or use_ca:
            raise ValueError(f"{mode} must not receive an egress proxy")
        return {}
    if not isinstance(proxy, str) or any(c.isspace() for c in proxy):
        raise ValueError(f"{mode} requires an egress proxy")
    parsed = urlsplit(proxy)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname
            or not parsed.port or parsed.username is not None or parsed.password is not None
            or parsed.path not in ("", "/") or "?" in proxy or "#" in proxy):
        raise ValueError("invalid egress proxy URL")
    env = {f"{scheme}_proxy": proxy for scheme in ("http", "https")}
    env.update({name.upper(): value for name, value in env.items()})
    env.update({"no_proxy": "127.0.0.1,localhost", "NO_PROXY": "127.0.0.1,localhost"})
    if use_ca and not PROXY_CA.is_file():
        raise ValueError("proxy CA is missing")
    return env


def _proxy_ca_bundle(home):
    # Some origins are opaque TLS tunnels and still need public trust roots.
    bundle = home / "ca-bundle.pem"
    with bundle.open("wb") as combined:
        for cert in (SYSTEM_CA, PROXY_CA):
            with cert.open("rb") as stream:
                shutil.copyfileobj(stream, combined)
            combined.write(b"\n")
    return bundle


def mount_type(path):
    with open("/proc/self/mountinfo", encoding="utf-8") as mounts:
        for entry in mounts:
            fields, separator, details = entry.partition(" - ")
            if separator and fields.split()[4] == str(path):
                return details.split()[0]
    return None


def bitbake_source(snapshot, commit):
    if not mount_type(snapshot) or not os.statvfs(snapshot).f_flag & os.ST_RDONLY:
        raise ValueError("mount the selected BitBake snapshot read-only at /obsr/bitbake")
    marker = snapshot / "commit"
    if marker.is_symlink() or not marker.is_file():
        raise ValueError("BitBake snapshot commit marker is missing")
    if marker.read_text(encoding="ascii").strip() != commit:
        raise ValueError("BitBake snapshot commit does not match bitbake_commit")
    source = snapshot / "source"
    if source.resolve() != source or not (source / "bin/bitbake").is_file() \
            or not (source / "lib/bb/tinfoil.py").is_file():
        raise ValueError("BitBake snapshot source tree is incomplete")
    return source


def validate_datastore(data, expected, top, revisions, *, recipe=False):
    """Check the active datastore, not just the configuration file."""
    for key, value in expected.items():
        actual = data.getVar(key)
        if key == "BBLAYERS":
            actual = " ".join((actual or "").split())
        elif key == "BB_HASHSERVE" and value == "auto":
            if actual == f"unix://{top}/hashserve.sock":
                continue
        elif key == "UNINATIVE_URL":
            value = value.replace("${UNINATIVE_VERSION}", data.getVar("UNINATIVE_VERSION"))
        elif recipe and key == "PARALLEL_MAKE" and not actual:
            # Recipes may intentionally use an empty value to disable parallel make.
            continue
        if (actual or "") != value:
            # Metadata can contain credentials; never print its proposed value.
            raise ValueError(f"OBSR-managed variable overridden: {key}")
    if any(data.getVar(key) for key in
           ("BB_HASHSERVE_UPSTREAM", "BB_HASHSERVE_USERNAME", "BB_HASHSERVE_PASSWORD")):
        raise ValueError("OBSR-managed hashserv credentials or upstream overridden")
    inherited = set((data.getVar("INHERIT") or "").split())
    if not {"own-mirrors", "uninative", "create-spdx"} <= inherited:
        raise ValueError("OBSR-managed INHERIT classes removed")
    if recipe:
        pn = data.getVar("PN")
        revision = revisions.get(pn)
        if revision is not None and data.getVar("SRCREV") != revision:
            raise ValueError(f"OBSR-managed variable overridden: SRCREV:pn-{pn}")


class Session:
    def __init__(self, release, mode, request):
        self.release = token(release, TOKEN, "release")
        if self.release not in RELEASES:
            raise ValueError(f"unsupported release: {self.release}")
        if not isinstance(request, dict) or type(request.get("schema_version")) is not int:
            raise ValueError("expected numeric schema_version")
        version = request["schema_version"]
        if version != 1 and not (version == 2 and mode == "build"):
            raise ValueError("unsupported request schema_version")
        allowed = {"schema_version", "core_project", "targets", "layers", "machine", "distro",
                   "local_conf", "jobs", "cache", "revisions", "proxy", "proxy_ca", "bitbake_commit"}
        allowed.update({"plan": {"previous"}, "build": {"units"}, "fetch": {"downloads"}}
                       .get(mode, ()))
        self.check_disabled_units = ()
        if version == 2:
            from adapters.check_policy import disabled_units

            allowed.add("check_disabled_units")
            self.check_disabled_units = disabled_units(request.get("check_disabled_units"))
        if extra := request.keys() - allowed:
            raise ValueError(f"unknown request field: {min(extra)}")
        self.mode = mode
        self.request = request
        self.top = OBS / "work"
        self.tmp = self.top / "tmp"
        self.mirror = OBS / "downloads"
        self.dl = self.top / "downloads"
        self.artifacts = self.top / "artifacts"
        self.bitbake_commit = token(request.get("bitbake_commit"), COMMIT, "bitbake_commit")
        self.conf = self.top / "conf/obsr-managed.conf"
        self.layers = self._layers()
        targets = request.get("targets")
        if not isinstance(targets, list) or not 1 <= len(targets) <= 256:
            raise ValueError("targets must contain 1–256 BitBake targets")
        for target in targets:
            token(target, TARGET, "target")
            if ".." in target.split("/") or target.startswith(".") or target.endswith("/"):
                raise ValueError("invalid target")
        if len(set(targets)) != len(targets):
            raise ValueError("duplicate target")
        revisions = request.get("revisions", {})
        if not isinstance(revisions, dict):
            raise ValueError("revisions must be a map")
        for pn, revision in revisions.items():
            token(pn, TOKEN, "BitBake PN")
            token(revision, COMMIT, "fixed revision")
        self.proxy = proxy_settings(request, mode)
        cache = request.get("cache", {})
        if not isinstance(cache, dict) or cache.keys() - (PORTS.keys() | {"parse"}):
            raise ValueError("invalid cache configuration")
        if type(cache.get("parse", False)) is not bool or (cache.get("parse") and mode != "plan"):
            raise ValueError("parse cache is writable only in plan mode")
        self.relays = {name: relay_address(name, cache[name]) for name in PORTS if name in cache}
        self.expected = self._managed(cache)
        user_conf = request.get("local_conf", "")
        if not isinstance(user_conf, str) or len(user_conf.encode()) > 65536:
            raise ValueError("local_conf must be a string of at most 65536 bytes")
        protected = set(self.expected) | {"BB_HASHSERVE_UPSTREAM", "BB_HASHSERVE_PASSWORD",
                                         "BB_HASHSERVE_USERNAME", "BBFILE_COLLECTIONS"}
        for match in ASSIGNMENT.finditer(user_conf):
            variable = match[1].split(":", 1)[0]
            if variable in protected or variable == "SRCREV" and match[1].startswith("SRCREV:pn-"):
                raise ValueError(f"local_conf assigns OBSR-managed variable {match[1]}")
        self.user_conf = user_conf

    def _layers(self):
        core = TOOL / "oe-core"
        stock = token(self.request.get("core_project", "obsr:oe-core"), PROJECT, "core_project")
        layers = [(stock, core, core / "meta")]
        projects = {stock}
        mounts = set()
        requested = self.request.get("layers", [])
        if not isinstance(requested, list) or len(requested) > 256:
            raise ValueError("layers must be an array of at most 256 layers")
        for layer in requested:
            if not isinstance(layer, dict) or layer.keys() - {"project", "mount", "subdir", "commit"}:
                raise ValueError("invalid layer")
            project = token(layer.get("project"), PROJECT, "layer project")
            mount = token(layer.get("mount"), TOKEN, "layer mount")
            if mount in mounts or project in projects:
                raise ValueError("duplicate layer project or mount")
            if "commit" in layer:
                token(layer["commit"], COMMIT, "layer commit")
            projects.add(project)
            mounts.add(mount)
            root = OBS / "layers" / mount
            path = root / layer_subdir(layer.get("subdir", "."))
            if root.resolve() != root or not path.resolve().is_relative_to(root) \
                    or not (path / "conf/layer.conf").resolve().is_relative_to(root):
                raise ValueError(f"layer path escapes mount: {mount}")
            if not (path / "conf/layer.conf").is_file():
                raise ValueError(f"layer.conf is missing: {mount}")
            layers.append((project, root, path))
        return layers

    def _managed(self, cache):
        jobs = self.request.get("jobs", 1)
        if type(jobs) is not int or jobs < 1:
            raise ValueError("jobs must be a positive integer")
        def endpoint(name, default):
            return f"127.0.0.1:{PORTS[name]}" if name in self.relays else default
        parse_cache = (OBS / "parse-cache" / self.bitbake_commit
                       if cache.get("parse") else self.top / "parse-cache")
        return {
            "BBLAYERS": " ".join(str(path) for _, _, path in self.layers),
            "MACHINE": token(self.request.get("machine"), TOKEN, "MACHINE"),
            "DISTRO": token(self.request.get("distro", "nodistro"), TOKEN, "DISTRO"),
            "TOPDIR": str(self.top),
            "TMPDIR": str(self.tmp),
            "CACHE": str(parse_cache),
            "PERSISTENT_DIR": str(self.top / "cache"),
            "DL_DIR": str(self.dl),
            "SSTATE_DIR": str(self.top / "sstate-cache"),
            "SSTATE_MIRRORS": ("file://.* http://" + endpoint("sstate", "") + "/PATH;downloadfilename=PATH")
                             if "sstate" in self.relays else "",
            # BB fetcher ordinarily also blocks the local HTTP cache in offline builds.
            "SSTATE_MIRROR_ALLOW_NETWORK": "1" if "sstate" in self.relays else "0",
            "BB_NO_NETWORK": "1" if self.mode in ("plan", "build") else "0",
            # A proxy can grant the selected source without granting Yocto's
            # unrelated public connectivity probe.
            "CONNECTIVITY_CHECK_URIS": "",
            "BB_STRICT_CHECKSUM": "1",
            "BB_GENERATE_MIRROR_TARBALLS": "1",
            "BB_DANGLINGAPPENDS_WARNONLY": "0",
            "BB_SIGNATURE_HANDLER": "OEEquivHash",
            "BB_HASHSERVE": endpoint("hashserv", "auto"),
            "PRSERV_HOST": endpoint("prserv", ""),
            "SOURCE_MIRROR_URL": f"file://{self.mirror}",
            "UNINATIVE_URL": "https://downloads.yoctoproject.org/releases/uninative/${UNINATIVE_VERSION}/",
            "BB_NUMBER_THREADS": str(min(jobs, 32)),
            "BB_NUMBER_PARSE_THREADS": str(min(jobs, 32)),
            "PARALLEL_MAKE": f"-j {min(jobs, 16)}",
        }

    def write_configuration(self):
        # `local.conf` must establish MACHINE/DISTRO before their includes in
        # bitbake.conf. The managed file is also post-read, after those includes.
        confdir = self.conf.parent
        confdir.mkdir()
        bblayers = self.expected["BBLAYERS"]
        (confdir / "bblayers.conf").write_text(
            f'LCONF_VERSION = "7"\nBBPATH = "{self.top}"\nBBFILES ?= ""\nBBLAYERS = "{bblayers}"\n',
            encoding="utf-8",
        )
        early = ("MACHINE", "DISTRO", "TOPDIR", "TMPDIR", "DL_DIR", "SSTATE_DIR")
        (confdir / "local.conf").write_text(
            self.user_conf + "\n" + "".join(f'{key} = "{self.expected[key]}"\n' for key in early),
            encoding="utf-8",
        )
        managed = ['require conf/distro/include/yocto-uninative.inc',
                   'INHERIT += "own-mirrors uninative create-spdx"']
        if self.mode in ("resolve", "fetch"):
            managed += ['PREMIRRORS:prepend = "http://.*/.* https://HOST/PATH "']
        managed += [f'{k} = "{v}"' for k, v in self.expected.items()]
        managed += ['BB_HASHSERVE_UPSTREAM = ""', 'BB_HASHSERVE_USERNAME = ""',
                    'BB_HASHSERVE_PASSWORD = ""']
        managed += [f'SRCREV:pn-{pn} = "{rev}"'
                    for pn, rev in sorted(self.request.get("revisions", {}).items())]
        if self.release == "kirkstone":
            managed += [f'{task}[vardepsexclude] += "BB_NUMBER_THREADS"'
                        for task in ("do_create_spdx", "combine_spdx")]
        self.conf.write_text("\n".join(managed) + "\n", encoding="utf-8")

    def validate(self, data, recipe=False):
        revisions = self.request.get("revisions", {}) if self.mode != "resolve" else {}
        validate_datastore(data, self.expected, self.top, revisions, recipe=recipe)

    @contextlib.contextmanager
    def activate(self):
        if os.geteuid() == 0:
            raise RuntimeError("the runner must not run as root")
        if mount_type(self.top) not in ("ext4", "xfs"):
            raise RuntimeError("mount a private xfs or ext4 workspace at /obsr/work")
        if any(os.path.lexists(path) for path in (self.tmp, self.dl, self.conf.parent)):
            raise RuntimeError("BitBake needs a fresh work directory")
        if not self.mirror.is_dir():
            raise RuntimeError("download mirror must be mounted")
        source = bitbake_source(OBS / "bitbake", self.bitbake_commit)
        self.bindir = source / "bin"
        if self.request.get("cache", {}).get("parse") and not (OBS / "parse-cache").is_dir():
            raise RuntimeError("parse cache directory is missing")
        home = self.top / "home"
        home.mkdir(exist_ok=True)
        self.dl.mkdir()
        self.write_configuration()
        env = {"PATH": f"{self.bindir}:{TOOL / 'oe-core/scripts'}:/usr/bin:/bin",
               "HOME": str(home), "USER": "obsr", "LOGNAME": "obsr",
               "LANG": "en_US.UTF-8", "LC_ALL": "en_US.UTF-8", "TZ": "UTC",
               "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1"}
        fetch_env = dict(self.proxy)
        if self.proxy:
            # Rewrite Git's direct network transports before it selects the
            # helper. `file` is still needed for local clones and mirror tarballs.
            gitconfig = ('[url "https://"]\n'
                         '\tinsteadOf = git://\n\tinsteadOf = ssh://git@\n'
                         '\tinsteadOf = http://\n'
                         '[protocol]\n\tallow = never\n'
                         '[protocol "https"]\n\tallow = always\n'
                         '[protocol "file"]\n\tallow = always\n')
            if self.request.get("proxy_ca"):
                bundle = _proxy_ca_bundle(home)
                (home / ".wgetrc").write_text(f"ca_certificate = {bundle}\n", encoding="utf-8")
                gitconfig += f"[http]\n\tsslCAInfo = {bundle}\n\tproxySSLCAInfo = {bundle}\n"
                fetch_env.update({name: str(bundle) for name in
                                  ("SSL_CERT_FILE", "GIT_SSL_CAINFO", "CURL_CA_BUNDLE")})
            (home / ".gitconfig").write_text(gitconfig, encoding="utf-8")
        env.update(fetch_env)
        env["BB_ENV_PASSTHROUGH_ADDITIONS"] = " ".join(fetch_env)
        os.environ.clear()
        os.environ.update(env)
        os.chdir(self.top)
        sys.path.insert(0, str(source / "lib"))
        from bb import __version__

        if tuple(__version__.split(".")[:2]) != RELEASES[self.release]:
            raise ValueError(f"BitBake snapshot is not compatible with {self.release}")
        self.adapter = importlib.import_module(f"adapters.{self.release}")
        with contextlib.ExitStack() as cleanup:
            relays = {}
            for name, target in self.relays.items():
                relay = subprocess.Popen(
                    ["socat", f"TCP4-LISTEN:{PORTS[name]},bind=127.0.0.1,reuseaddr,fork", target],
                    stdin=subprocess.DEVNULL,
                    start_new_session=True,
                )
                cleanup.callback(stop_relay, relay)
                relays[name] = relay
            yield self
            for name, relay in relays.items():
                if relay.poll() is not None:
                    raise RuntimeError(f"{name} relay stopped during the job")

    @contextlib.contextmanager
    def tinfoil(self, config_only=False, *, extra_conf=()):
        from bb.tinfoil import Tinfoil, TinfoilConfigParameters

        params = TinfoilConfigParameters(config_only, postfile=[str(self.conf), *map(str, extra_conf)])
        with Tinfoil() as handle:
            handle.prepare(config_only=config_only, config_params=params)
            self.validate(handle.config_data)
            yield handle

    def run(self, *args, extra_conf=(), on_output=None):
        config = [arg for path in (self.conf, *extra_conf) for arg in ("-R", str(path))]
        command = [str(self.bindir / "bitbake"), *config, *args]
        if on_output is None:
            return subprocess.run(command, stdin=subprocess.DEVNULL,
                                  stdout=sys.stderr, stderr=subprocess.STDOUT)
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as process:
            while line := process.stdout.readline(65536):
                sys.stderr.buffer.write(line)
                on_output(line)
            return subprocess.CompletedProcess(command, process.wait())


def stop_relay(process):
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
