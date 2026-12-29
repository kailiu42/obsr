#!/usr/bin/env python3
"""Live disposable-lab contract driver; replay assertions are in contract.rs."""

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import time
import urllib.error
import urllib.parse
import urllib.request
from xml.etree import ElementTree as ET

HERE = Path(__file__).resolve().parent
BUILD = {"kind": "build", "state": "disable", "repository": "zeta", "arch": None}
TARGETS = {"z/x": ("zeta", "x86_64"), "a/y": ("alpha", "aarch64")}
SCOPES = {
    "g": (None, None),
    "r": ("zeta", None),
    "a": (None, "x86_64"),
    "t": ("zeta", "x86_64"),
}


def requirements(*names):
    return [os.environ[f"OBSR_QA_CONTRACT_{name}"] for name in names]


def encode(value):
    return urllib.parse.quote(value, safe="")


def rules(codes):
    if codes == "-":
        return []
    result = []
    for state, scope in codes.split(","):
        repo, arch = SCOPES[scope]
        result.append(dict(kind="check", state={"d": "disable", "e": "enable"}[state],
                           repository=repo, arch=arch))
    return result


def section(document, kind, flags):
    if not flags:
        return
    block = ET.SubElement(document, kind)
    for flag in flags:
        ET.SubElement(block, flag["state"], {
            key: flag[key] for key in ("repository", "arch") if flag[key] is not None
        })


def cases():
    for line in (HERE / "rules.txt").read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if fields and not fields[0].startswith("#"):
            raw = fields[0] == "@raw"
            name, target, project, package, _, _ = fields[1:] if raw else fields
            yield raw, name, target, project, package


def xml(document):
    return ET.tostring(document, encoding="unicode")


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as out:
        json.dump(value, out, indent=2, ensure_ascii=False)
        out.write("\n")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Lab:
    def __init__(self):
        self.api, self.web, self.token = requirements("API", "WEB", "TOKEN")
        self.psql, self.prefix = requirements("PSQL", "PREFIX")
        for url in [self.api, self.web]:
            parts = urllib.parse.urlsplit(url)
            if (parts.scheme not in ("http", "https") or not parts.hostname
                    or parts.path or parts.username or parts.password or parts.query or parts.fragment):
                raise ValueError("API and WEB must be bare, reviewed lab origins")
        if not self.prefix.startswith("QA-Check-") or not self.prefix.isascii():
            raise ValueError("require a dedicated QA-Check-* lab prefix")
        ca = os.environ.get("OBSR_QA_CONTRACT_CA")
        tls = ssl.create_default_context(cafile=ca)
        self.http = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=tls))

    def request(self, origin, method, path, headers=None, data=None, rpc_id=None):
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("request path is not origin-relative")
        req = urllib.request.Request(origin + path, data=data, headers=headers or {}, method=method)
        try:
            response = self.http.open(req, timeout=25)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            content_type = response.headers.get("Content-Type")
            if response.code == 200 and content_type and content_type.startswith("text/event-stream"):
                if rpc_id is None:
                    raise ValueError("unexpected event stream")
                data = matching_event(response, rpc_id)
            else:
                data = response.read(4 * 1024 * 1024 + 1)
            if len(data) > 4 * 1024 * 1024:
                raise ValueError("HTTP response exceeds evidence limit")
            return dict(status=response.code, body=data.decode("utf-8"),
                        etag=response.headers.get("ETag"), content_type=content_type)

    def source(self, method, path, body=None, match=None, *, content_type="application/xml"):
        headers = {"Authorization": f"Bearer {self.token}"}
        if body is not None:
            headers["Content-Type"] = content_type
        if match is not None:
            headers["If-Match"] = match
        return self.request(self.api, method, path, headers, None if body is None else body.encode())

    def pg(self, sql, project, package=None, **variables):
        variables.update(project=project, package=package or "")
        result = subprocess.run(
            [self.psql, "-XAtq", "-v", "ON_ERROR_STOP=1",
             *(arg for k, v in variables.items() for arg in ("-v", f"{k}={v}"))],
            input="BEGIN READ ONLY;\n" + sql + "\nCOMMIT;\n",
            text=True, check=True, stdout=subprocess.PIPE, timeout=30,
        )
        return json.loads(result.stdout)

    def metadata_pg(self, project, package=None):
        return self.pg("""
SELECT coalesce(json_agg(json_build_object(
    'position', f.position, 'rule', json_build_object(
        'kind', f.kind, 'state', f.state, 'repository', f.repository, 'arch', f.arch))
    ORDER BY array_position(ARRAY['build','publish','debuginfo','useforbuild','check']::text[], f.kind),
    f.position), '[]'::json)
FROM flags AS f JOIN projects AS p ON p.id = f.project_id
LEFT JOIN packages AS k ON k.id = f.package_id
WHERE p.name = :'project' AND p.deleted_at IS NULL
 AND ((:'package' = '' AND f.package_id IS NULL) OR (k.name = :'package' AND k.deleted_at IS NULL))
 AND f.kind IN ('build','publish','useforbuild','debuginfo','check');
""", project, package)

    def job_floor(self):
        return self.pg("SELECT coalesce(max(id), 0) FROM build_jobs;", "")

    def frozen_job(self, case):
        return self.pg("""
SELECT coalesce((SELECT json_build_object(
    'id', j.id, 'project', p.name, 'package', j.package_name,
    'repository', r.name, 'arch', j.arch, 'rev', j.rev, 'srcmd5', j.srcmd5,
    'buildinfo', j.buildinfo)
FROM build_jobs j JOIN repositories r ON j.repository_id = r.id
JOIN projects p ON r.project_id = p.id
WHERE p.name = :'project' AND p.deleted_at IS NULL AND r.name = :'repository'
  AND j.arch = :'arch' AND j.package_name = :'package'
  AND j.id > :'floor'::bigint AND (j.rev, j.srcmd5) = (:'rev', :'srcmd5')
ORDER BY j.id LIMIT 1), 'null'::json);
""", case["project_name"], case["package_name"], repository=case["repository"],
                       arch=case["arch"], floor=case["job_floor"], rev=case["revision"],
                       srcmd5=case["srcmd5"])

    def named(self, project, package=None):
        source = f"/source/{encode(project)}"
        web = f"/ui-api/v1/projects/{encode(project)}"
        if package is not None:
            source += f"/{encode(package)}"
            web += f"/packages/{encode(package)}"
        return source + "/_meta", web

    def prepare(self, project, package, kind=None):
        source, _ = self.named(project, package)
        document = ET.Element("project" if package is None else "package")
        if package is None:
            if kind:
                document.set("kind", kind)
            for repo, arch in (("zeta", "x86_64"), ("alpha", "aarch64")):
                repo_node = ET.SubElement(document, "repository", name=repo)
                ET.SubElement(repo_node, "arch").text = arch
        return source, document

    def snapshot(self, session, project, package=None):
        source, web = self.named(project, package)
        return dict(xml=ok(self.source("GET", source)), flags=ok(session.get(web + "/flags")),
                    pg=self.metadata_pg(project, package))

    def scope_fixture(self, project, package, check, actor, *, build=False, kind=None):
        source, document = self.prepare(project, package, kind)
        ET.SubElement(document, "title").text = "Check contract"
        ET.SubElement(document, "person", userid=actor, role="maintainer")
        section(document, "build", [BUILD] if build else [])
        section(document, "check", check)
        ok(self.source("PUT", source, xml(document)))


class Session:
    def __init__(self, lab, name):
        self.lab = lab
        self.cookie, = requirements(f"{name}_COOKIE")
        identity = payload(ok(self.get("/ui-api/v1/session")))
        self.name = identity["user"]["login"]
        self.csrf = identity["csrf_token"]

    def get(self, path):
        return self.lab.request(self.lab.web, "GET", path, {"Cookie": self.cookie})

    def put(self, path, body, match=None, *, schema=None, csrf=True):
        headers = {"Cookie": self.cookie, "Origin": self.lab.web, "Content-Type": "application/json"}
        if csrf:
            headers["X-CSRF-Token"] = self.csrf
        if match is not None:
            headers["If-Match"] = match
        if schema is not None:
            headers["X-OBSR-Flags-Schema"] = schema
        return self.lab.request(self.lab.web, "PUT", path, headers, json.dumps(body).encode())


class FlagConsumer:
    """Minimal projection client for the exported contract, not a product SDK."""

    def __init__(self, document, package, version):
        path = "/ui-api/v1/projects/{project}"
        if package:
            path += "/packages/{package}"
        route = document["paths"][path + "/flags"]
        self.kinds = set(document["components"]["schemas"]["BuildFlag"]["enum"])
        headers = {p["name"].lower() for p in route["put"]["parameters"] if p["in"] == "header"}
        self.schema = version if "x-obsr-flags-schema" in headers else None

    def projection(self, reply):
        return {"flags": [rule for rule in payload(reply)["flags"] if rule["kind"] in self.kinds]}


def payload(reply):
    return json.loads(reply["body"])


def matching_event(response, rpc_id):
    remaining = 4 * 1024 * 1024
    event_data = []
    while remaining > 0:
        line = response.readline(remaining)
        if not line:
            break
        remaining -= len(line)
        if line.startswith(b"data:"):
            event_data.append(line[5:].strip())
        elif not line.strip() and event_data:
            message = b"\n".join(event_data)
            if json.loads(message).get("id") == rpc_id:
                return message
            event_data.clear()
    raise ValueError("event stream did not return the catalog response")


def ok(reply):
    if reply["status"] != 200:
        # Avoid dumping responses which could contain credentials.
        raise ValueError(f"prerequisite request got HTTP {reply['status']}")
    return reply


def command(exe, *argv, env=None):
    result = subprocess.run([exe, *argv], text=True, capture_output=True, timeout=35, env=env)
    return dict(status=result.returncode, stdout=result.stdout)


def osc(*argv):
    exe, config, api = requirements("OSC", "OSCRC", "API")
    return command(exe, "--config", config, "--apiurl", api, *argv)


def vectors(lab, actor):
    output = []
    navigation = []
    for raw, name, target, project_rules, package_rules in cases():
        if raw:
            continue
        maintenance = name.startswith("maintenance-")
        project = f"{lab.prefix}-vector-{name}"
        args = (project, "probe")
        repo, arch = TARGETS[target]
        lab.scope_fixture(project, None, rules(project_rules), actor.name,
                          kind="maintenance" if maintenance else None)
        before_removal = None
        if name == "package-remove-project-fallback":
            lab.scope_fixture(*args, rules("eg"), actor.name)
            before_removal = lab.snapshot(actor, *args)
            _, package_web = lab.named(*args)
            ok(actor.put(package_web + "/flags", {"flags": []},
                         before_removal["flags"]["etag"], schema="2"))
        else:
            lab.scope_fixture(*args, rules(package_rules), actor.name)
        _, project_web = lab.named(project)
        config = "Type: spec\n" + ("BuildFlags: debuginfo\n" if maintenance else "")
        ok(lab.source("PUT", f"/source/{encode(project)}/_config", config, content_type="text/plain"))
        source = f"/source/{encode(project)}/{encode(args[1])}"
        floor = lab.job_floor()
        spec = (f"# contract vector {name}\nName: probe\nVersion: 1\nRelease: 1\n"
                "Summary: Check flag scheduler probe\nLicense: MIT\n"
                "%description\nProbe\n%check\ntrue\n%files\n")
        ok(lab.source("PUT", source + "/probe.spec", spec, content_type="application/octet-stream"))
        head = ok(lab.source("GET", source + "?rev=latest"))
        revision = ET.fromstring(head["body"]).attrib
        identities = dict(id=name, project_name=project, package_name=args[1], repository=repo, arch=arch)
        navigation.append(identities)
        output.append(dict(**identities, job_floor=floor, head=head, revision=revision["rev"],
                           srcmd5=revision["srcmd5"], project=lab.snapshot(actor, project),
                           package=lab.snapshot(actor, *args),
                           baseline=ok(actor.get(project_web + "/flag-baseline")),
                           before_removal=before_removal))

    deadline = time.monotonic() + 120
    for case in output:
        while (job := lab.frozen_job(case)) is None:
            if time.monotonic() >= deadline:
                raise ValueError(f"missing fresh frozen job for vector {case['id']}")
            time.sleep(1)
        case["job"] = job
    config, = requirements("BROWSER_CONFIG")
    browser = subprocess.run(
        ["node", HERE.parent / "browser.mjs", config, "vectors"],
        input=json.dumps(navigation), text=True, check=True, stdout=subprocess.PIPE, timeout=900,
    )
    for case, view in zip(output, json.loads(browser.stdout), strict=True):
        case.update(browser=view,
                    osc=osc("flag", "check", case["project_name"], case["package_name"],
                            "--repo", case["repository"], "--arch", case["arch"]))
    return output


def raw_conflicts():
    """Serve deliberately unpersistable XML to the real osc evaluator, on loopback."""
    documents = {}
    targets = []
    reads = []
    for raw, name, target, project, package in cases():
        if not raw:
            continue
        targets.append((name, TARGETS[target]))
        for root, path, codes in (
            ("project", f"/source/{name}/_meta", project),
            ("package", f"/source/{name}/probe/_meta", package),
        ):
            attrs = {"name": name} if root == "project" else {"name": "probe", "project": name}
            doc = ET.Element(root, attrs)
            section(doc, "check", rules(codes))
            documents[path] = xml(doc).encode()

    class RawMeta(BaseHTTPRequestHandler):
        def do_GET(self):
            body = documents.get(self.path)
            if body is None:
                self.send_error(404)
                return
            reads.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    exe, = requirements("OSC")
    osc_path = shutil.which(exe)
    if osc_path is None:
        raise FileNotFoundError("configured Rust osc is not executable")
    osc_path = Path(osc_path).resolve()
    with HTTPServer(("127.0.0.1", 0), RawMeta) as server, TemporaryDirectory() as scratch:
        loop = Thread(target=server.serve_forever, daemon=True)
        loop.start()
        try:
            api = f"http://127.0.0.1:{server.server_port}"
            config = Path(scratch) / "oscrc"
            config.write_text(f"[general]\napiurl={api}\n[{api}]\nallow_http=1\n"
                              "oidc_token_store=file\n", encoding="utf-8")
            env = {"HOME": scratch, "XDG_STATE_HOME": scratch, "PATH": os.defpath}
            results = []
            for name, (repo, arch) in targets:
                reads.clear()
                resolved = command(osc_path, "--config", str(config), "--apiurl", api, "flag", "check",
                                   name, "probe", "--repo", repo, "--arch", arch, env=env)
                results.append(dict(
                    id=name, repository=repo, arch=arch, reads=list(reads), osc=resolved,
                    project_xml=documents[f"/source/{name}/_meta"].decode(),
                    package_xml=documents[f"/source/{name}/probe/_meta"].decode(),
                ))
            return results
        finally:
            server.shutdown()
            loop.join()


def edit(lab, actor, editor, reader, package, openapi):
    project = lab.prefix + "-edits"
    args = (project, package)
    is_package = package is not None
    lab.scope_fixture(*args, [], actor.name, build=True)
    source, web = lab.named(*args)
    flags_path, roles_path = web + "/flags", web + "/roles"
    scope = "package" if is_package else "project"
    snapshot = lambda: lab.snapshot(actor, *args)

    def rejected(response):
        return dict(response=response, after=snapshot())

    initial = snapshot()
    old_client = FlagConsumer(openapi[0], is_package, None)
    new_client = FlagConsumer(openapi[1], is_package, "2")
    first_read = ok(actor.get(flags_path))
    second_read = ok(editor.get(roles_path))
    selected = {"flags": [BUILD, *rules("dt,ea")]}
    old_roles = {"users": [{"login": actor.name, "role": "maintainer"}], "groups": []}
    new_roles = {**old_roles, "users": [{"login": reader.name, "role": "reader"}, *old_roles["users"]]}
    roles_write = ok(editor.put(roles_path, new_roles, second_read["etag"]))
    roles_after = snapshot()
    stale = rejected(actor.put(flags_path, selected, first_read["etag"], schema=new_client.schema))
    flags_write = ok(actor.put(flags_path, selected, roles_after["flags"]["etag"], schema=new_client.schema))
    current = snapshot()
    old_selected = old_client.projection(current["flags"])
    keep = new_client.projection(current["flags"])
    stale_roles = editor.put(roles_path, old_roles, roles_after["flags"]["etag"])
    roles_read = ok(reader.get(roles_path))
    tag = current["xml"]["etag"]

    def duplicate(reverse):
        doc = ET.fromstring(current["xml"]["body"])
        doc.remove(doc.find("check"))
        doc.find("title").text = "must not commit"
        section(doc, "check", rules("dt,et" if reverse else "et,dt"))
        return rejected(lab.source("PUT", source, xml(doc), tag))

    invalid_xml = duplicate(False)
    reverse_duplicate_xml = duplicate(True)
    invalid_json = rejected(actor.put(flags_path, {"flags": rules("et,dt")}, tag, schema="2"))
    unauthorized = rejected(reader.put(flags_path, old_selected, tag, schema="2"))
    csrf = rejected(actor.put(flags_path, old_selected, tag, schema="2", csrf=False))
    legacy = rejected(actor.put(flags_path, old_selected, tag, schema=old_client.schema))
    legacy_unchanged = ok(actor.put(flags_path, keep, tag, schema=old_client.schema))
    missing_match = rejected(actor.put(flags_path, old_selected, schema="2"))
    lock_path = source.removesuffix("/_meta")
    ok(lab.source("POST", lock_path + "?cmd=lock&comment=contract"))
    try:
        locked_before = snapshot()
        # The normal maintainer remains locked out, despite having the fresh ETag.
        locked = rejected(actor.put(flags_path, old_selected, locked_before["xml"]["etag"], schema="2"))
    finally:
        ok(lab.source("POST", lock_path + "?cmd=unlock&comment=contract"))
    restored = snapshot()
    ok(actor.put(flags_path, old_selected, restored["xml"]["etag"], schema=new_client.schema))
    cleared = snapshot()
    names = [part for part in args if part is not None]
    osc_args = ("flag", "check", *names, "--repo", "zeta", "--arch", "x86_64", "--set")
    osc_set = osc(*osc_args, "disable")
    osc_meta = osc("meta", "pkg" if is_package else "prj", *names)
    osc_after = snapshot()
    osc_unset = osc(*osc_args, "inherit")
    osc_cleared = snapshot()
    ok(actor.put(flags_path, selected, osc_cleared["xml"]["etag"], schema="2"))
    before_unconditioned = snapshot()
    xml_doc = ET.fromstring(before_unconditioned["xml"]["body"])
    xml_doc.remove(xml_doc.find("check"))
    ok(lab.source("PUT", source, xml(xml_doc)))  # older XML replacement, deliberately unconditional
    unconditioned = snapshot()
    return dict(scope=scope, initial=initial, roles_write=roles_write, roles_after=roles_after,
                stale=stale, flags_write=flags_write, current=current, stale_roles=stale_roles,
                roles_read=roles_read, invalid_xml=invalid_xml, reverse_duplicate_xml=reverse_duplicate_xml,
                invalid_json=invalid_json, unauthorized=unauthorized, csrf=csrf, legacy=legacy,
                legacy_unchanged=legacy_unchanged, missing_match=missing_match,
                locked_before=locked_before, locked=locked, cleared=cleared, osc_set=osc_set,
                osc_meta=osc_meta, osc_after=osc_after, osc_unset=osc_unset, osc_cleared=osc_cleared,
                before_unconditioned=before_unconditioned, unconditioned=unconditioned)


def composition(lab, actor):
    one, two, package, layer, layer_package = requirements(
        "COMPOSITION_A", "COMPOSITION_B", "LOGICAL_PACKAGE", "LAYER", "LAYER_PACKAGE")
    layer_meta, _ = lab.named(layer, layer_package)
    layer_before = ok(lab.source("GET", layer_meta))

    def paths(project):
        return (f"/source/{encode(project)}/_yocto/check/{encode(package)}",
                f"/ui-api/v1/projects/{encode(project)}/yocto/packages/{encode(package)}/flags")

    def comp_snapshot(project):
        source, web = paths(project)
        pg = lab.pg("""
SELECT coalesce(json_agg(json_build_object('position', f.position, 'rule',
    json_build_object('kind','check','state',f.state,'repository',f.repository,'arch',f.arch))
    ORDER BY f.position),'[]')
FROM yocto_package_check_rules f JOIN projects p ON p.id=f.project_id
WHERE p.name=:'project' AND p.deleted_at IS NULL AND f.package_name=:'package';
""", project, package)
        return dict(xml=ok(lab.source("GET", source)), flags=ok(actor.get(web)), pg=pg)

    def snapshots():
        return [comp_snapshot(one), comp_snapshot(two)]

    origins = []
    for project in (one, two):
        live_origins = lab.pg("""
SELECT coalesce(json_agg(json_build_array(origin.layer, origin.recipe_path, origin.pn)), '[]')
FROM (
    SELECT DISTINCT owner.name AS layer, unit.recipe_path, unit.pn
    FROM projects p JOIN repositories r ON p.id=r.project_id
    JOIN yocto_targets t ON t.repository_id=r.id
    JOIN yocto_plan_units unit ON unit.plan_id=t.current_plan_id
    JOIN yocto_plans plan ON plan.id=t.current_plan_id
    JOIN yocto_contexts ctx ON ctx.id=plan.context_id
    CROSS JOIN LATERAL jsonb_to_recordset(ctx.inputs->'layers') AS configured(project text, snapshot_id bigint)
    JOIN yocto_layer_snapshots snap ON snap.id=configured.snapshot_id
    JOIN projects owner ON owner.id=snap.project_id
    WHERE p.name=:'project' AND p.deleted_at IS NULL AND split_part(unit.unit,':',1)=:'package'
      AND configured.project=unit.layer
) origin;
""", project, package)
        if len(live_origins) != 1:
            raise ValueError("need one distinct origin in each composition's current plan")
        origins.append(live_origins[0])
    first_source, first_web = paths(one)
    _, second_web = paths(two)
    before = snapshots()
    stale_tag = before[0]["xml"]["etag"]
    ok(lab.source("PUT", first_source, "<check><disable/></check>", stale_tag))
    after_first = snapshots()
    ok(actor.put(second_web, {"flags": rules("eg")}, before[1]["xml"]["etag"]))
    after_second = snapshots()
    missing = actor.put(first_web, {"flags": []})
    stale = actor.put(first_web, {"flags": []}, stale_tag)
    rejected = snapshots()
    ok(actor.put(first_web, {"flags": []}, after_second[0]["xml"]["etag"]))
    return dict(names=[one,two], layer=layer, layer_package=layer_package,
                origins=origins, layer_before=layer_before,
                layer_after=ok(lab.source("GET", layer_meta)), before=before, after_first=after_first,
                after_second=after_second, after_clear=snapshots(), rejected=rejected,
                stale=stale, missing=missing)


def mcp_catalog(lab, origin, path, token):
    tools, seen = [], set()
    cursor = None
    version = "2026-07-28"
    while True:
        params = {"_meta": {"io.modelcontextprotocol/protocolVersion": version,
                            "io.modelcontextprotocol/clientInfo": {"name": "obsr-compat-qa", "version": "1"},
                            "io.modelcontextprotocol/clientCapabilities": {}}}
        if cursor is not None:
            params["cursor"] = cursor
        request_id = len(seen) + 1
        data = {"jsonrpc": "2.0", "method": "tools/list", "id": request_id, "params": params}
        reply = ok(lab.request(origin, "POST", path, {
            "Authorization": f"Bearer {token}", "Origin": origin,
            "Accept": "application/json, text/event-stream", "Content-Type": "application/json",
            "Mcp-Protocol-Version": version, "Mcp-Method": "tools/list",
        }, json.dumps(data).encode(), rpc_id=request_id))
        envelope = payload(reply)
        if envelope["id"] != request_id or envelope["jsonrpc"] != "2.0":
            raise ValueError("wrong catalog RPC envelope")
        result = envelope["result"]
        tools.extend(result["tools"])
        cursor = result.get("nextCursor")
        if cursor is None:
            return tools
        if cursor in seen or len(seen) == 128:
            raise ValueError("invalid catalog pagination")
        seen.add(cursor)


def catalogs(lab):
    origin, ro, rw = requirements("MCP", "MCP_RO_TOKEN", "MCP_RW_TOKEN")
    return [mcp_catalog(lab, origin, "/readonly", ro), mcp_catalog(lab, origin, "/", rw)]


def migration(lab):
    project = lab.prefix + "-migration"
    observations = []
    for package in (None, "probe"):
        path, _ = lab.named(project, package)
        observations.append(dict(xml=ok(lab.source("GET", path)), pg=lab.metadata_pg(project, package)))
    return observations


def prepare_migration(lab):
    project = lab.prefix + "-migration"
    for package in (None, "probe"):
        path, doc = lab.prepare(project, package)
        ET.SubElement(doc, "title").text = f"Existing {package or 'project'} metadata"
        # Deliberately submit kinds out of render order; positions are DB evidence.
        section(doc, "useforbuild", rules("er" if package is None else "da"))
        section(doc, "debuginfo", rules("da,eg" if package is None else "eg,dt"))
        ok(lab.source("PUT", path, xml(doc)))


def migration_versions(lab):
    return lab.pg("""
SELECT coalesce(json_agg(version ORDER BY version), '[]') FROM _sqlx_migrations WHERE success;
""", "")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["before-migration", "contract"])
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    lab = Lab()
    openapi, = requirements("OPENAPI")
    if args.phase == "before-migration":
        prepare_migration(lab)
        save(args.out, dict(migration=migration(lab), versions=migration_versions(lab),
                            openapi=load(Path(openapi)), mcp=catalogs(lab)))
        return
    previous_file, browser_file = requirements("PRE_MIGRATION", "BROWSER")
    previous = load(Path(previous_file))
    after = migration(lab)
    mcp_ro, mcp_rw = catalogs(lab)
    schemas = [previous["openapi"], load(Path(openapi))]
    actor, editor, reader = (Session(lab, name) for name in ("ACTOR", "EDITOR", "READER"))
    if len({actor.name, editor.name, reader.name}) != 3:
        raise ValueError("need three independently authenticated accounts")
    save(args.out / "contract.json", dict(
        maintainer=actor.name, reader=reader.name, vectors=vectors(lab, actor),
        raw_conflicts=raw_conflicts(),
        edits=[edit(lab, actor, editor, reader, package, schemas) for package in (None, "probe")],
        migration=[dict(before_xml=old["xml"], after_xml=new["xml"], before_pg=old["pg"],
                        after_pg=new["pg"]) for old, new in zip(previous["migration"], after, strict=True)],
        migration_versions=[previous["versions"], migration_versions(lab)],
        openapi=schemas,
        mcp_ro=[previous["mcp"][0], mcp_ro], mcp_rw=[previous["mcp"][1], mcp_rw],
        combo=composition(lab, actor), browser=load(Path(browser_file)),
    ))


if __name__ == "__main__":
    main()
