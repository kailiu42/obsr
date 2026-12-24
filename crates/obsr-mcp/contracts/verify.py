#!/usr/bin/env python3
"""Compare v1 classifications with the API, Web and typed osc source inventories."""

import json
import re
import sys
from functools import cache
from pathlib import Path

import rules

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
API = ROOT / "crates/obsr-api/src"
OSC = ROOT / "crates/obsr-osc-core/src"
WEB = ROOT / "webui/src"
MCP = HERE.parent / "src"
VERBS = "get|post|put|patch|delete|head|options|trace|any"
METHOD = re.compile(rf"(?:^|\.)\s*({VERBS})\s*\(")
STRING = r'"(?:\\.|[^"\\])*"'
BUILD_ARCH = "GET /build/{project}/{repository}/{arch}"
BUILD_PACKAGE = BUILD_ARCH + "/{package}"
BUILD_LOG = BUILD_PACKAGE + "/_log"
SOURCE_PROJECT = "POST /source/{project}"
SOURCE_PACKAGE = SOURCE_PROJECT + "/{package}"
TOKEN_CREATE = "POST /person/{login}/token"
UI_RESULTS = "GET /ui-api/v1/projects/{project}/results"
FILE_READ = "GET /source/{project}/{package}/{file}"
META_READ = "GET /source/{project}/{package}/_meta"
OSC_SELECTOR_ROUTES = {
    ("build", "download_binary_archive"): (BUILD_PACKAGE,),
    ("build", "log_entry"): (BUILD_LOG,),
    ("build", "rebuild"): ("POST /build/{project}",),
    ("collaboration/branch", "branch_package"): (SOURCE_PACKAGE,),
    ("collaboration/copy", "copy_on_server"): (SOURCE_PACKAGE,),
    ("commit", "submit"): (SOURCE_PACKAGE,),
    ("token", "create_token"): (TOKEN_CREATE,),
    ("source", "get_file"): (FILE_READ,),
    # Project metadata blame targets the _project pseudo-package; prjconf
    # blame reads that package's _config file.
    ("source", "meta_get"): (META_READ, FILE_READ),
}


def read(path):
    return path.read_text(encoding="utf-8")


def load(path):
    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            put(result, key, value)
        return result

    return json.loads(read(path), object_pairs_hook=object_pairs)


def rust(path):
    # Remove comments without stripping URL literals. Test-only code is not an API.
    text = re.sub(rf'{STRING}|//[^\n]*|/\*.*?\*/',
                  lambda m: m[0] if m[0].startswith('"') else " ",
                  read(path), flags=re.S)
    return re.sub(r"(?ms)^#\[cfg\(test\)\]\s*mod\s+\w+\s*\{.*?^\}", "", text)


def calls(text, pattern):
    """Yield arguments as strings, excluding nested commas and literal contents."""
    for call in re.finditer(pattern, text):
        stack, args = [], []
        start = call.end()
        for token in re.finditer(rf'{STRING}|`[^`]*`|[()\[\]{{}},]', text[start:]):
            pos = start + token.start()
            if token[0] == ")" and not stack:
                args.append(text[previous:pos].strip() if args else text[start:pos].strip())
                yield call, args
                break
            if token[0] in ("(", "[", "{"):
                stack.append(token[0])
            elif token[0] in (")", "]", "}"):
                stack.pop()
            elif token[0] == "," and not stack:
                args.append(text[previous:pos].strip() if args else text[start:pos].strip())
                previous = pos + 1
        else:
            raise ValueError(f"unterminated call: {call[0]}")


def put(table, key, value):
    if key in table:
        raise ValueError(f"duplicate source operation: {key}")
    table[key] = value


def constants(text):
    return dict(re.findall(rf'const\s+(\w+):\s*&str\s*=\s*({STRING});', text))


def api_inventory():
    files = {p.relative_to(API).as_posix(): rust(p) for p in API.rglob("*.rs")}
    axum, ui, registrations = {}, {}, set()
    common = {**constants(files["cmd.rs"]), **constants(files["ui/mod.rs"])}
    for name, text in files.items():
        paths = {**common, **constants(text)}
        for _, args in calls(text, r"\.route\s*\("):
            path, chain = args[:2]
            if path == "&state.metadata_path" and name == "app.rs":
                routes = ["{configured_metadata_path}"]
            elif path == "well_known::PATH":
                routes = [json.loads(constants(files["auth/well_known.rs"])["PATH"])]
            elif name.endswith("/attributes/instances.rs") and path in (
                "base", '&format!("{base}/{{attribute}}")'
            ):
                loop = re.search(r"for base in \[(.*?)\]", text, re.S)[1]
                bases = [json.loads(x) for x in re.findall(STRING, loop)]
                routes = bases if path == "base" else [base + "/{attribute}" for base in bases]
                chain = re.search(r"let collection = (.*?);", text)[1] + "." + chain
            elif name.endswith("/search/mod.rs") and path == "path":
                routes = [json.loads(x) for x in re.findall(r'\(\s*("/search/[^"]+")', text)]
            else:
                path = paths.get(path.rsplit("::", 1)[-1], path)
                routes = [json.loads(path)]
            methods = list(METHOD.finditer(chain))
            if not methods:
                raise ValueError(f"{name}: cannot derive route methods: {chain}")
            for route in routes:
                for method in methods:
                    handler = chain[method.end():].split(")", 1)[0].strip()
                    put(axum, f"{method[1].upper()} {route}", f"{name}:{handler}")
        if not name.startswith("ui/"):
            continue
        for _, args in calls(text, r"\.routes\s*\(\s*routes!\s*\("):
            registrations.update((name, arg.rsplit("::", 1)[-1].rstrip(")")) for arg in args if arg)
        for match, args in calls(text, r"#\[utoipa::path\s*\("):
            if any(arg.startswith("path = $") for arg in args):
                continue  # assignments' invocations expand into GET and PUT registrations below.
            method = args[0]
            if not re.fullmatch(VERBS, method):
                raise ValueError(f"{name}: unknown Utoipa method {method}")
            fields = dict(arg.split(" = ", 1) for arg in args if " = " in arg)
            expr = fields["path"]
            path = json.loads(paths.get(expr.rsplit("::", 1)[-1], expr))
            operation = json.loads(fields["operation_id"])
            fn = re.search(r"\bfn\s+(\w+)\s*\(", text[match.end():])[1]
            put(ui, f"{method.upper()} {path}", (operation, name, fn))
        if name == "ui/v1/assignments.rs":
            for _, args in calls(text, r"(?m)^\w+!\s*\("):
                if len(args) < 6 or not args[0].startswith('"/ui-api/'):
                    continue
                path = json.loads(args[0])
                for method, fn, op in (("GET", args[2], args[3]), ("PUT", args[4], args[5])):
                    put(ui, f"{method} {path}", (json.loads(op), name, fn))
    for operation, name, fn in ui.values():
        origin = "ui/mod.rs" if name in ("ui/access.rs", "ui/auth.rs", "ui/v1/components.rs") else name
        if (origin, fn) not in registrations:
            raise ValueError(f"{name}:{fn}: {operation} not registered")
        registrations.remove((origin, fn))
    if registrations:
        raise ValueError(f"undocumented UI registrations: {sorted(registrations)}")
    return axum, {key: value[0] for key, value in ui.items()}


def openapi_inventory():
    spec = load(ROOT / "webui/openapi/ui-api-v1.json")
    result = {}
    selectors = set()
    for path, item in spec["paths"].items():
        for method, operation in item.items():
            if re.fullmatch(VERBS, method):
                route = f"{method.upper()} {path}"
                put(result, route, operation["operationId"])
                for param in operation.get("parameters", []):
                    if param.get("in") == "query" and param["name"] in ("cmd", "view"):
                        selectors.update(f"{route} {param['name']}={value}" for value in param["schema"]["enum"])
            elif method not in ("parameters", "summary", "description", "servers") and not method.startswith("x-"):
                raise ValueError(f"unsupported OpenAPI path item field: {method}")
    return result, selectors


def web_inventory(special):
    all_files = {
        p.relative_to(WEB).as_posix(): re.sub(r"(?m)^\s*//[^\n]*", "", read(p))
        for p in WEB.rglob("*.ts*") if ".test." not in p.name and not p.name.endswith(".d.ts")
    }
    result, selectors, seen_special = {}, {}, set()
    literal = rf'\bconst\s+(\w+)\s*=\s*({STRING}|`[^`]*`)(?:\s+as const)?;'
    for name, text in all_files.items():
        values = dict(re.findall(literal, text))
        for imports, module in re.findall(r'import\s*\{([^}]+)\}\s*from\s*"([^"]+)";', text):
            if not module.startswith("."):
                continue
            target = (WEB / name).parent / module
            exported = {}
            for file in (target.with_suffix(".ts"), target / "index.ts"):
                relative = file.resolve().relative_to(WEB).as_posix()
                if relative in all_files:
                    exported.update(re.findall(r"\bexport\s+" + literal, all_files[relative]))
            for item in imports.split(","):
                names = item.strip().split(" as ")
                if names[0] in exported:
                    values[names[-1]] = exported[names[0]]

        def expand(expr, visited=()):
            if expr in visited:
                raise ValueError(f"{name}: recursive Web API path expression {expr}")
            if expr in values:
                return expand(values[expr], (*visited, expr))
            if expr.startswith('"'):
                return json.loads(expr)
            if expr.startswith("`"):
                return re.sub(r"\$\{(\w+)\}", lambda m: expand(m[1], visited), expr[1:-1])
            raise ValueError(f"{name}: classify dynamic Web API path expression {expr!r}")

        for call, args in calls(text, r"\bapi\s*(?:\.\s*([A-Z]+)|\[\s*['\"]([A-Z]+)['\"]\s*\])\s*\("):
            method = call[1] or call[2]
            expr = args[0]
            source = f"{name} {method} {expr}"
            if source in special:
                paths = special[source]
                seen_special.add(source)
            else:
                paths = [f"{method} {expand(expr)}"]
            result.setdefault(source, paths)
            if UI_RESULTS in paths and re.search(r"\bquery:\s*\{\s*view\b", args[1]):
                values = re.search(rf"\bview:\s*({STRING}(?:\s*\|\s*{STRING})+)", text)
                if not values:
                    raise ValueError(f"{source}: cannot derive Web result views")
                selectors[source] = {
                    f"{UI_RESULTS} view={json.loads(value)}" for value in re.findall(STRING, values[1])
                }
        # Untyped browser routes (SSE, fetch, redirects and downloads) require a concrete mapping.
        for call, args in calls(text, r"(?<![\w.])(subscribe|fetch|window\.location\.assign|loginHref|logUrl)\s*\("):
            if re.search(r"\bfunction\s*$", text[:call.start()]):
                continue
            source = f"{name} {call[1]} {' '.join(args[0].split())}"
            if source not in special:
                raise ValueError(f"classify browser transport call: {source}")
            result.setdefault(source, special[source])
            seen_special.add(source)
    if set(special) != seen_special:
        raise ValueError(f"stale Web path mappings: {sorted(set(special) - seen_special)}")
    return result, selectors


def rust_functions(text):
    """Slice executable source by declaration for the osc and dispatch inventories."""
    matches = list(re.finditer(r"\b(?:async\s+)?fn\s+(\w+)(?=[<(])", text))
    for i, match in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        yield match[1], text[match.end():end]


def osc_inventory():
    scopes = [*OSC.joinpath("remote").rglob("*.rs"), OSC / "diff/remote.rs",
              ROOT / "crates/obsr-osc/src/commands/api.rs"]
    result, selectors = {}, {}
    for path in sorted(scopes):
        name = path.relative_to(ROOT / "crates").as_posix().removesuffix(".rs")
        declarations = rust_functions(rust(path))
        functions = {}
        if name == "obsr-osc-core/src/remote/service":
            functions = dict(declarations)
            declarations = functions.items()
        for fn, body in declarations:
            requests = []
            for call, args in calls(body, r"\.(send|send_operation_trigger|xml|send_xml|meta_get|meta_put|directory|collection|post_service|join)\s*\("):
                if call[1] == "join" and not body[max(0, call.start() - 10):call.start()].strip().endswith(".base"):
                    continue
                requests.append(" ".join(", ".join(args).split()))
            methods = re.findall(r"\bMethod::([A-Z]+)\b", body)
            if requests or methods:
                key = f"{name}:{fn}"
                put(result, key, {"calls": requests, "methods": methods})
                targets = osc_selectors(name, fn, body, functions)
                if targets:
                    selectors[key] = targets
    return result, selectors


def osc_selectors(name, fn, body, functions):
    """Bind selector arguments to the concrete requests that send them."""
    literals = {
        (selector, json.loads(value)) for selector, value in re.findall(
            rf'\("(cmd|view)",\s*(?:QueryValue::)?Text\(({STRING})\)\)', body
        )
    }
    scope = name.removeprefix("obsr-osc-core/src/remote/")
    routes = OSC_SELECTOR_ROUTES.get((scope, fn), ())
    if name == "obsr-osc-core/src/diff/remote" and fn == "server_diff":
        views = [f" view={value}" for field, value in literals if field == "view"]
        return {
            f"{SOURCE_PACKAGE} cmd={cmd}{suffix}"
            for selector, cmd in literals if selector == "cmd"
            for suffix in ("", *views)
        }
    if scope == "source" and fn == "change_signing_key":
        selection = re.search(r"\blet cmd = match change\s*\{([^}]+)\}", body)
        if not selection:
            raise ValueError(f"{name}:{fn}: cannot derive signing key commands")
        literals.update(("cmd", json.loads(value)) for value in re.findall(STRING, selection[1]))
        routes = (SOURCE_PROJECT,)
    if scope == "service" and fn in ("project_services", "service_status", "merge_service"):
        if fn == "project_services":
            literals.update(("cmd", json.loads(args[2]))
                            for _, args in calls(body, r"\.post_service\s*\("))
        else:
            names = dict(re.findall(rf"Self::(\w+)\s*=>\s*({STRING})", functions["wire_name"]))
            if fn == "service_status":
                callers = functions["run_service"] + functions["wait_service"]
            else:
                callers = body
                if re.search(r"\.wait_service\s*\(", body):
                    callers += functions["wait_service"]
            literals.update(("cmd", json.loads(names[variant]))
                            for variant in re.findall(r"ServiceCommand::(\w+)", callers))
        routes = (SOURCE_PACKAGE,)
    if literals and not routes:
        raise ValueError(f"{name}:{fn}: classify caller routes for {sorted(literals)}")
    return {f"{route} {selector}={value}" for route in routes for selector, value in literals}


def difference(label, current, classified):
    current, classified = set(current), set(classified)
    for item in sorted(current - classified):
        print(f"{label}: unclassified: {item}", file=sys.stderr)
    for item in sorted(classified - current):
        print(f"{label}: stale classification: {item}", file=sys.stderr)
    return current == classified


def variants_inventory():
    """Capture named cmd/view branches apart from the route's method and path."""
    @cache
    def source(file):
        return rust(API / file)

    def function(file, fn):
        text = source(file)
        impl_name, _, method = fn.rpartition("::")
        if impl_name:
            text = text.split(f"impl {impl_name} {{", 1)[1]
        for name, body in rust_functions(text):
            if name == method:
                return body
        raise ValueError(f"{file}: missing selector handler {fn}")

    scopes = (
        (SOURCE_PROJECT, "routes/projects.rs", "project_command", "cmd", r"command"),
        (SOURCE_PACKAGE, "routes/projects.rs", "package_command", "cmd", r"command"),
        ("POST /source/{project}/_yocto", "routes/yocto.rs", "command", "cmd", r"query\.cmd\.as_deref\(\)"),
        ("POST /build/{project}", "routes/build/command.rs", "parse", "cmd", r"value"),
        ("POST /worker", "routes/worker.rs", "command", "cmd", r"cmd\.as_deref\(\)"),
        ("GET /source/{project}", "routes/projects.rs", "list_packages", "view", r"view"),
        (BUILD_PACKAGE, "routes/build/binaries.rs", "cpio_selection", "view", r'query\.one\("view"\)'),
        (BUILD_LOG, "routes/build/log.rs", "get", "view", r'query\.one\("view"\)'),
        ("GET /build/{project}/_result", "routes/build/results.rs", "Views::new", "view", r"name\.as_str\(\)"),
        ("GET /published/{project}/{repository}", "routes/published.rs", "repository", "view", r'query\.one\("view"\)'),
    )
    result = set()
    for route, file, fn, selector, expr in scopes:
        body = function(file, fn)
        matches = list(re.finditer(r"\bmatch " + expr + r"\s*\{", body))
        if not matches:
            raise ValueError(f"{route}: no named {selector} selector")
        for match in matches:
            depth = 1
            for token in re.finditer(rf"{STRING}|[{{}}]", body[match.end():]):
                depth += (token[0] == "{") - (token[0] == "}")
                if depth == 0:
                    arms = body[match.end():match.end() + token.start()]
                    break
            else:
                raise ValueError(f"{route}: unterminated {selector} match")
            for arm in re.finditer(rf"(?:^|\n)\s*((?:Some\()?{STRING}(?:\))?(?:\s*\|\s*(?:Some\()?{STRING}(?:\))?)*)\s*=>", arms):
                for value in re.findall(STRING, arm[1]):
                    result.add(f"{route} {selector}={json.loads(value)}")
    comparisons = (
        (BUILD_ARCH, "routes/build/listing.rs", "packages", "view",
         rf'if let Some\(view\) = params\.one\("view"\)\s*\{{\s*if view != ({STRING})'),
        (TOKEN_CREATE, "routes/tokens.rs", "create", "cmd",
         rf"query\.cmd\.as_deref\(\)\.is_some_and\(\|cmd\| cmd != ({STRING})"),
        (SOURCE_PACKAGE + " cmd=diff", "routes/projects/collaboration.rs", "diff", "view",
         rf"query\.view\.as_deref\(\) == Some\(({STRING})\)"),
        (SOURCE_PACKAGE + " cmd=linkdiff", "routes/projects/collaboration.rs", "diff", "view",
         rf"query\.view\.as_deref\(\) == Some\(({STRING})\)"),
    )
    for route, file, fn, selector, pattern in comparisons:
        matches = re.findall(pattern, function(file, fn))
        if not matches:
            raise ValueError(f"{route}: no named {selector} selector")
        result.update(f"{route} {selector}={json.loads(value)}" for value in matches)

    # The attribute endpoint switches to historical XML on parameter presence,
    # not on a named value. The ignored string does not enter MCP dispatch.
    attr_file = "routes/attributes/instances.rs"
    attributes = source(attr_file)
    if re.search(r'"view"\s*=>\s*query\.history\s*=\s*true', function(attr_file, "Target::parse")):
        bases = re.search(r"for base in \[([^]]+)\]", attributes)[1]
        for value in re.findall(STRING, bases):
            base = json.loads(value)
            result.update((f"GET {base} view=*", f"GET {base}/{{attribute}} view=*"))

    # These handlers reject every explicit view; record the named variant a
    # typed caller actually requests, not an open-ended string selector.
    for route, file, fn in ((FILE_READ, "routes/files.rs", "download"),
                            (META_READ, "source/meta/mod.rs", "get_package")):
        if re.search(r'if query\.view\.is_some\(\)\s*\{\s*return Err\(unsupported\("view"\)\)',
                     function(file, fn)):
            result.add(f"{route} view=blame")

    results = source("ui/v1/results.rs")
    views = re.search(r'#\[serde\(rename_all = "lowercase"\)\]\s*enum ResultView\s*\{([^}]+)\}', results)[1]
    result.update(f"{UI_RESULTS} view={name.strip().lower()}" for name in views.split(",") if name.strip())
    legacy = source("cmd.rs").split("static COMMANDS:", 1)[1].split("];", 1)[0]
    paths = {
        "Path::Exact(PERSON)": "/person", "PERSON_ITEM": "/person/{login}",
        "GROUP_ITEM": "/group/{title}", "LEGACY_REGISTRATION": "/person/register",
        "LEGACY_PASSWORD": "/person/changepasswd",
    }
    for _, args in calls(legacy, r"\bentry\("):
        method, path, cmd, _ = args[:4]
        value = re.fullmatch(rf"Some\(({STRING})\)", cmd)
        key = f"{method.split('::')[1]} {paths[path]}"
        result.add(f"{key} cmd={json.loads(value[1])}" if value else key)
    return result


def verify_selectors(label, caller, targets, classified, routes, variants):
    for target in classified:
        if target not in variants or " ".join(target.split()[:2]) not in routes:
            raise ValueError(f"{caller}: selector is not classified for a mapped route: {target}")
    return difference(f"{label} selectors {caller}", targets, classified)


def verify_classification(row, key, method):
    if "exclusion" in row:
        if not row["exclusion"] or "tool" in row:
            raise ValueError(f"{key}: invalid exclusion")
        return
    effect = row["effect"]
    if effect not in ("read", "write", "evaluate"):
        raise ValueError(f"{key}: invalid effect {effect}")
    if row["audiences"] != (["ro", "rw"] if effect == "read" else ["rw"]):
        raise ValueError(f"{key}: effect and audiences disagree")
    expected_suffix = "_read" if effect == "read" else "_write"
    if effect == "evaluate":
        if row["tool"] != "obsr_build_evaluate" or method != "POST":
            raise ValueError(f"{key}: invalid build evaluation")
    elif not row["tool"].startswith("obsr_") or not row["tool"].endswith(expected_suffix):
        raise ValueError(f"{key}: tool name and effect disagree")
    if not row["permission"] or not row["action"]:
        raise ValueError(f"{key}: missing permission or action")
    if row["availability"] not in ("exposed", "adapter_required"):
        raise ValueError(f"{key}: invalid availability")
    if effect == "read" and method not in ("GET", "HEAD"):
        if row["availability"] != "adapter_required" or row.get("adapter_method") != "GET":
            raise ValueError(f"{key}: a non-GET read requires a pure GET adapter")


def verify_dispatch(contract):
    catalog = rust(MCP / "catalog.rs")
    upstream = rust(MCP / "upstream.rs")
    names = re.findall(rf'\bconst NAME:\s*&str\s*=\s*({STRING});', catalog)
    if len(names) != 1:
        raise ValueError("cannot derive the advertised MCP tool name")
    tool = json.loads(names[0])
    functions = dict(rust_functions(catalog))
    actions = dict(re.findall(rf'Self::(\w+)\s*=>\s*({STRING})', functions["name"]))
    operations = dict(re.findall(r'Self::(\w+)\s*=>\s*ReadOp::(\w+)', functions["operation"]))
    declared = set(re.search(r"\benum Action\s*\{([^}]+)\}", catalog)[1].replace(",", " ").split())
    good = difference("MCP action enum", declared, actions)
    good &= difference("MCP action dispatch", (
        (json.loads(actions[name]), operation) for name, operation in operations.items()
    ), ((action, row["read_op"]) for action, row in contract["dispatch"].items()))
    published = re.search(r"\bconst ALL: \[Self;\s*\d+\]\s*=\s*\[([^\]]+)\]", catalog)[1]
    good &= difference("MCP advertised actions", declared, re.findall(r"Self::(\w+)", published))
    good &= difference("MCP exposed actions", ((tool, json.loads(v)) for v in actions.values()), (
        (row["tool"], row["action"])
        for section in ("api", "openapi", "mcp_native", "variants", "diagnostics")
        for row in contract[section].values() if row.get("availability") == "exposed"
    ))
    dispatch = {}
    for mode, variant, path in re.findall(
        rf'\(Mode::(Rw|Ro),\s*Self::(\w+)\)\s*=>\s*({STRING})', upstream
    ):
        put(dispatch, (variant, mode.lower()), f"GET {json.loads(path)}")
    read_ops = set(re.search(r"\benum ReadOp\s*\{([^}]+)\}", upstream)[1].replace(",", " ").split())
    good &= difference("MCP read operations", read_ops, (op for op, _ in dispatch))
    if not re.search(r"self\s*\.\s*client\s*\.\s*get\s*\(", upstream):
        raise ValueError("closed MCP egress is not GET")
    for action, row in contract["dispatch"].items():
        if row["method"] != "GET" or set(row["paths"]) != {"ro", "rw"}:
            raise ValueError(f"{action}: read dispatch must be GET on both audiences")
        if row["input"] != {"action": action} or row["query_keys"]:
            raise ValueError(f"{action}: read dispatch takes only a typed action")
        for mode, path in row["paths"].items():
            if not path.startswith(f"/internal/mcp/v1/{mode}/"):
                raise ValueError(f"{action}: path does not match audience {mode}")
    good &= difference("MCP egress", dispatch.items(), (
        ((row["read_op"], mode), f"{row['method']} {path}")
        for row in contract["dispatch"].values() for mode, path in row["paths"].items()
    ))
    private = dict(rust_functions(rust(API / "mcp.rs")))["dispatch"]
    inbound = {}
    for method, path, mode, variant in re.findall(
        rf'\(&Method::([A-Z]+),\s*({STRING})\)\s*=>\s*\(Mode::(Rw|Ro),\s*Read::(\w+)\)',
        private
    ):
        put(inbound, (variant, mode.lower()), f"{method} {json.loads(path)}")
    good &= difference("MCP egress ↔ private API", dispatch.items(), inbound.items())
    return good


def verify():
    directory = HERE / "v1"
    contract = load(directory / "operations.json")
    if contract["version"] != 1:
        raise ValueError("unexpected contract version")
    axum, ui = api_inventory()
    openapi, openapi_selectors = openapi_inventory()
    web, web_selectors = web_inventory(load(directory / "web-special.json"))
    osc, osc_selectors = osc_inventory()
    good = difference("Axum", axum.items(), (
        (key, row["handler"]) for key, row in contract["api"].items()
    ))
    good &= difference("API ↔ OpenAPI", ui.items(), openapi.items())
    good &= difference("OpenAPI", openapi.items(), (
        (key, row["operation_id"]) for key, row in contract["openapi"].items()
    ))
    good &= difference("Web queries", ((key, tuple(paths)) for key, paths in web.items()), (
        (key, tuple(paths)) for key, paths in contract["web_queries"].items()
    ))
    for source, paths in web.items():
        if not paths:
            raise ValueError(f"{source}: no route mapping")
        for path in paths:
            if path not in ui and path not in axum:
                raise ValueError(f"{source}: no API handler for {path}")
    variants = variants_inventory()
    good &= difference("API selectors", variants, contract["variants"])
    good &= difference("API ↔ OpenAPI selectors",
                       (key for key in variants if " ".join(key.split()[:2]) in ui),
                       openapi_selectors)
    good &= difference("Web selector callers", web_selectors, contract["web_selectors"])
    for source in web_selectors.keys() & contract["web_selectors"].keys():
        good &= verify_selectors("Web", source, web_selectors[source],
                                 contract["web_selectors"][source], web[source], variants)
    good &= difference("osc", osc, contract["osc"])
    for source in osc.keys() & contract["osc"].keys():
        row = contract["osc"][source]
        if row["source"] != osc[source]:
            print(f"osc: request shape changed: {source}", file=sys.stderr)
            good = False
        for target in row.get("routes", []):
            if target not in axum:
                raise ValueError(f"{source}: no API handler for {target}")
        good &= verify_selectors("osc", source, osc_selectors.get(source, ()),
                                 row.get("selectors", []), row.get("routes", []), variants)
        if not row.get("routes") and not row.get("exclusion"):
            raise ValueError(f"{source}: requires a route mapping or exclusion")
    for section in ("api", "openapi", "mcp_native", "variants", "diagnostics"):
        for key, row in contract[section].items():
            verify_classification(row, key, key.split()[0])
    good &= verify_dispatch(contract)
    if good:
        good = rules.verify(contract, directory)
    if good:
        print(f"MCP v1 inventory: {len(axum)} API routes, {len(ui)} OpenAPI operations, "
              f"{len(web)} Web calls, {len(osc)} osc request shapes and "
              f"{len(contract['variants'])} named API selectors classified")
    return good


if __name__ == "__main__":
    try:
        sys.exit(0 if verify() else 1)
    except (ValueError, KeyError, IndexError, TypeError, OSError) as exc:
        sys.exit(f"MCP v1 inventory: {exc}")
