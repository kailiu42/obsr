"""Check RFC-0007 v1 rule data, not adapter behavior.

Fixture fields outside the response schemas describe evidence supplied by the API
or the trusted client (for example issued claims and explicit client approval).
They are not new request parameters or assertions made by an untrusted caller.
"""

import base64
import binascii
import json


SECTIONS = ("api", "openapi", "variants", "mcp_native", "diagnostics")
LIMITS = {
    "tools_per_page": 12, "page_default": 25, "page_max": 100,
    "text_default_bytes": 16 * 1024, "text_max_bytes": 64 * 1024,
    "binary_chunk_max_bytes": 48 * 1024,
}
PROFILES = {
    "structured": {"structured"},
    "page": {"structured", "page", "cursor"},
    "events": {"structured", "page", "cursor", "event"},
    "text": {"structured", "text"},
    "log": {"structured", "text", "cursor", "event", "download"},
    "log_events": {"structured", "text", "cursor", "event"},
    "download": {"structured", "download"},
    "text_or_download": {"structured", "text", "download"},
    "page_or_download": {"structured", "page", "cursor", "download"},
    "upload": {"structured", "upload"},
    "confirmation": {"confirmation"},
    "discovery": {"tools_list"},
}
READ_ONLY = {"page", "events", "text", "log", "log_events", "download",
             "text_or_download", "page_or_download"}
TYPES = {
    "array": list, "boolean": bool, "integer": int, "object": dict, "string": str,
}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate rule key: {key}")
        result[key] = value
    return result


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check_schema(schema, value, definitions, path):
    """Evaluate only the keywords used by the rule schemas."""
    if "$ref" in schema:
        check_schema(definitions[schema["$ref"].removeprefix("#/$defs/")],
                     value, definitions, path)
    if "type" in schema:
        require(type(value) is TYPES[schema["type"]], path)
    if "properties" in schema:
        properties = schema["properties"]
        for key in schema.get("required", []):
            require(key in value, f"{path}.{key}")
        for key, field in value.items():
            if key in properties:
                check_schema(properties[key], field, definitions, f"{path}.{key}")
            else:
                require(schema["additionalProperties"], f"{path}.{key}")
    if "items" in schema:
        for i, item in enumerate(value):
            check_schema(schema["items"], item, definitions, f"{path}[{i}]")
    if "minimum" in schema:
        require(value >= schema["minimum"], path)
    if "minLength" in schema:
        require(len(value) >= schema["minLength"], path)
    if "enum" in schema:
        require(value in schema["enum"], path)


def check_definitions(definitions):
    # Validate even optional branches that no single fixture traverses.
    def check(schema, parents):
        require(not schema.keys() - {
            "$ref", "type", "properties", "required", "additionalProperties",
            "items", "minimum", "minLength", "enum",
        }, "unsupported rule schema keyword")
        if "$ref" in schema:
            ref = schema["$ref"]
            name = ref.removeprefix("#/$defs/")
            require(ref != name and name in definitions and name not in parents,
                    f"bad rule schema reference: {ref}")
            require(len(schema) == 1, f"conflicting rule schema reference: {ref}")
            check(definitions[name], parents | {name})
        if "properties" in schema:
            properties = schema["properties"]
            required = schema.get("required", [])
            require(schema.get("type") == "object"
                    and type(schema.get("additionalProperties")) is bool
                    and len(set(required)) == len(required)
                    and set(required) <= properties.keys(),
                    "bad rule schema object")
            for field in properties.values():
                check(field, parents)
        if "items" in schema:
            require(schema.get("type") == "array", "bad rule schema array")
            check(schema["items"], parents)
        if "type" in schema:
            require(schema["type"] in TYPES, "unknown rule schema type")

    for name, schema in definitions.items():
        check(schema, {name})


def tools_list(case, limits):
    names = case["names"]
    require(len(names) <= limits["tools_per_page"], "tools_list.limit")
    require(names == sorted(set(names)), "tools_list.order")


def structured(case, limits):
    require(len(case["summary"].encode("utf-8")) <= limits["text_default_bytes"],
            "structured.summary")


def page(case, limits):
    limit = case.get("limit", limits["page_default"])
    require(limit <= limits["page_max"], "page.limit")
    require(case["count"] <= limit, "page.count")


def same_json(left, right):
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            same_json(value, right[key]) for key, value in left.items()
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(map(same_json, left, right))
    return left == right


def cursor(case, _limits):
    require(case["issuer"] == "api", "cursor.issuer")
    require(case["authorized"], "cursor.authorized")
    issued = case["issued"]
    require(case["now"] < issued["expires_at"], "cursor.expired")
    for field in ("subject", "mode", "filters", "snapshot"):
        require(same_json(case["current"][field], issued["scope"][field]), f"cursor.{field}")


def confirmation(case, _limits):
    require(case["mode"] == "rw", "confirmation.mode")
    require(case["client_confirmed"], "confirmation.client")
    approval = case["approval"]
    require(case["now"] < approval["expires_at"], "confirmation.expired")
    for field in ("subject", "action", "target", "revision", "arguments_digest"):
        require(case["current"][field] == approval["scope"][field], f"confirmation.{field}")


def text(case, limits):
    try:
        original = case["source"].encode("utf-8")
        actual = case["text"].encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("text.utf8") from exc
    budget = case.get("limit", limits["text_default_bytes"])
    require(budget <= limits["text_max_bytes"], "text.limit")
    offset = case["byte_offset"]
    require(offset <= len(original), "text.byte_offset")
    require(offset == len(original) or original[offset] & 0xc0 != 0x80,
            "text.byte_offset")
    end = min(len(original), offset + budget)
    while end < len(original) and original[end] & 0xc0 == 0x80:
        end -= 1
    require(original[offset:end] == actual, "text.utf8")
    require(case["truncated"] == (end < len(original)), "text.truncated")
    require(case["total_known"] == ("total_bytes" in case), "text.total_known")
    if case["total_known"]:
        require(case["total_bytes"] == len(original), "text.total_bytes")


def event(case, _limits):
    # Empty incremental pages can continue; only an explicit EOF ends a feed.
    require(case["eof"] != ("next_cursor" in case), "event.continuation")


def download(case, limits):
    require(case["authenticated"], "download.authenticated")
    info = case["metadata"]
    if "chunk" not in case:
        return
    chunk = case["chunk"]
    require(case["binary_requested"], "download.binary_requested")
    require(chunk["id"] == info["id"], "download.id")
    encoded = chunk["base64"]
    max_bytes = limits["binary_chunk_max_bytes"]
    require(len(encoded) <= 4 * ((max_bytes + 2) // 3), "download.chunk_bytes")
    try:
        decoded = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("download.base64") from exc
    require(0 < len(decoded) <= max_bytes, "download.chunk_bytes")
    offset, size = chunk["offset"], info["size"]
    require(offset + len(decoded) <= size, "download.bounds")
    require(chunk["if_match"] == info["etag"], "download.if_match")
    require(chunk["response_revision"] == chunk["revision"], "download.revision")
    if info["range_supported"]:
        require(chunk["status"] == 206 and not chunk["bounded_stream"], "download.range")
        require(chunk.get("range") == f"bytes={offset}-{offset + len(decoded) - 1}",
                "download.range_request")
        require(chunk.get("content_range") == f"bytes {offset}-{offset + len(decoded) - 1}/{size}",
                "download.content_range")
    else:
        require(chunk["bounded_stream"] and "content_range" not in chunk and "range" not in chunk,
                "download.bounded_stream")


def upload(case, _limits):
    require(case["mode"] == "rw", "upload.mode")
    require(case["authenticated"], "upload.authenticated")
    session, chunk = case["session"], case["chunk"]
    require(case["now"] < session["expires_at"], "upload.expired")
    state = session["scope"]
    for field in ("upload_id", "subject", "target", "size", "digest"):
        require(case["current"][field] == state[field], f"upload.{field}")
    offset = chunk["offset"]
    end = offset + chunk["size"]
    next_offset = case["next_offset_before"]
    require(end <= state["size"] and next_offset <= state["size"], "upload.bounds")
    if offset < next_offset:
        require(chunk == case.get("previous_chunk") and end <= next_offset, "upload.retry")
        next_offset_after = next_offset
    else:
        require(offset == next_offset, "upload.order")
        next_offset_after = end
    if case["commit"]:
        require(next_offset_after == state["size"]
                and case.get("completed_digest") == state["digest"], "upload.commit")


CHECKS = {
    check.__name__: check for check in (
        tools_list, structured, page, cursor, confirmation, text, event, download, upload,
    )
}


def patch_case(original, changes):
    """Merge fixture edits; null removes a member."""
    patched = dict(original)
    for name, value in changes.items():
        if value is None:
            del patched[name]
        elif isinstance(value, dict) and isinstance(patched.get(name), dict):
            patched[name] = patch_case(patched[name], value)
        else:
            patched[name] = value
    return patched


def run_case(rules, check, case):
    definitions = rules["$defs"]
    check_schema(definitions[check], case, definitions, check)
    CHECKS[check](case, rules["limits"])


def check_fixtures(rules):
    require(rules["fixtures"].keys() == CHECKS.keys(), "missing or unknown rule fixtures")
    for check, fixture in rules["fixtures"].items():
        accepted, rejected = fixture["accept"], fixture["reject"]
        require(accepted and rejected, f"{check}: need positive and negative fixtures")
        for name, case in accepted.items():
            try:
                run_case(rules, check, case)
            except ValueError as exc:
                raise ValueError(f"{check}/{name}: positive fixture rejected: {exc}") from exc
        for name, (source, changes, error) in rejected.items():
            require(changes, f"{check}/{name}: empty negative fixture edit")
            case = patch_case(accepted[source], changes)
            try:
                run_case(rules, check, case)
            except ValueError as exc:
                require(str(exc) == error, f"{check}/{name}: expected {error}, got {exc}")
            else:
                raise ValueError(f"{check}/{name}: negative fixture accepted ({error})")


def check_actions(contract, rules):
    active = {}
    markers = set()
    for section in SECTIONS:
        for row in contract[section].values():
            if "exclusion" in row:
                require("confirmation" not in row, "excluded operation requires confirmation")
                continue
            action = (row["tool"], row["action"])
            effect = row["effect"]
            require(active.setdefault(action, effect) == effect, f"{action}: conflicting effects")
            if "confirmation" in row:
                require(row["confirmation"] == "target_effect_version",
                        f"{action}: unknown confirmation marker")
                markers.add(action)

    assignments = {}
    for tool, groups in rules["actions"].items():
        for profile, names in groups.items():
            require(profile in PROFILES.keys() - {"discovery", "confirmation"} and names,
                    f"{tool}: invalid action profile {profile}")
            for name in names:
                action = (tool, name)
                require(action not in assignments, f"{action}: conflicting result profiles")
                require(action in active, f"{action}: unknown action in result profiles")
                require(profile not in READ_ONLY or active[action] == "read",
                        f"{action}: read profile on a non-read action")
                if profile == "upload":
                    require(active[action] == "write", f"{action}: upload profile requires write")
                assignments[action] = profile
    require(assignments.keys() == active.keys(),
            f"missing result profile for {sorted(active.keys() - assignments.keys())}")

    high_risk = set()
    for tool, actions in rules["high_risk"].items():
        for name, profile in actions.items():
            action = (tool, name)
            require(profile == "confirmation" and active.get(action) == "write",
                    f"{action}: high-risk write requires confirmation profile")
            high_risk.add(action)
    require(markers == high_risk,
            "confirmation coverage: high-risk actions and inventory markers must agree")
    for section in SECTIONS:
        for route, row in contract[section].items():
            if "exclusion" not in row and (row["tool"], row["action"]) in high_risk:
                require("confirmation" in row, f"{route}: missing confirmation marker for alias")


def validate(contract, rules):
    require(rules["version"] == 1 and rules["rfc"] == contract["rfc"] == "RFC-0007 v2",
            "wrong rule version")
    require(rules["$schema"] == "https://json-schema.org/draft/2020-12/schema",
            "wrong rule schema dialect")
    require(rules["limits"] == LIMITS, "limits differ from RFC-0007 §4.1")
    require(rules["profiles"].keys() == PROFILES.keys(), "missing or unknown profiles")
    for name, references in rules["profiles"].items():
        require(len(references) == len(set(references)) and set(references) == PROFILES[name],
                f"{name}: missing or conflicting rule references")
    require(CHECKS.keys() <= rules["$defs"].keys(), "missing rule schemas")
    check_definitions(rules["$defs"])
    check_actions(contract, rules)
    check_fixtures(rules)


def verify(contract, directory):
    """Return True or raise ValueError if the operation/profile/fixture contract drifts."""
    rules = json.loads((directory / "rules.json").read_text(encoding="utf-8"),
                       object_pairs_hook=unique_object)
    validate(contract, rules)
    return True
