use serde_json::{Value, json};

fn contract() -> Value {
    serde_json::to_value(obsr_api::ui_openapi()).expect("serialize UI API contract")
}

fn resolve_schema<'a>(api: &'a Value, schema: &'a Value) -> &'a Value {
    if let Some(reference) = schema["$ref"].as_str() {
        let pointer = reference.strip_prefix('#').expect("local schema reference");
        api.pointer(pointer).expect("referenced schema exists")
    } else {
        schema
    }
}

#[test]
fn webui_contract_matches_the_server() {
    let committed: Value =
        serde_json::from_str(include_str!("../../../webui/openapi/ui-api-v1.json"))
            .expect("parse committed UI API contract");
    assert!(
        contract() == committed,
        "Regenerate from the workspace root:\n\
         cargo run -p obsr-api -- openapi --output webui/openapi/ui-api-v1.json && \
         (cd webui && pnpm exec prettier --write openapi/ui-api-v1.json)"
    );
}

#[test]
fn build_log_download_documents_current_and_snapshot_errors() {
    let api = contract();
    let path = "/ui-api/v1/projects/{project}/packages/{package}/repositories/{repository}/{arch}/log/download";
    let download = &api["paths"][path]["get"];
    let which = download["parameters"]
        .as_array()
        .expect("log download parameters")
        .iter()
        .find(|parameter| parameter["name"] == "which")
        .expect("log download selector");
    let choices = which["schema"]["enum"].as_array().expect("selector enum");
    for choice in ["current", "last", "last_succeeded"] {
        assert!(choices.contains(&json!(choice)));
    }
    assert_eq!(which["required"], false);
    assert!(download["responses"]["200"]["content"]["text/plain; charset=utf-8"].is_object());
    for status in ["404", "413", "503"] {
        assert_eq!(
            download["responses"][status]["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/Problem"
        );
    }
}

#[test]
fn history_operations_document_filters_pages_and_exact_archives() {
    let api = contract();
    let paths = &api["paths"];
    for (path, operation_id, package_location) in [
        (
            "/ui-api/v1/projects/{project}/job-history",
            "listJobHistory",
            "query",
        ),
        (
            "/ui-api/v1/projects/{project}/packages/{package}/build-history",
            "listBuildHistory",
            "path",
        ),
    ] {
        let operation = &paths[path]["get"];
        assert_eq!(operation["operationId"], operation_id);
        assert_eq!(operation["security"], json!([{}, {"sessionCookie": []}]));
        let parameters = operation["parameters"]
            .as_array()
            .expect("history parameters");
        for name in [
            "repository",
            "arch",
            "since",
            "before",
            "code",
            "min_duration",
            "max_duration",
            "worker",
            "reason",
            "cursor",
            "limit",
        ] {
            let parameter = parameters
                .iter()
                .find(|parameter| parameter["in"] == "query" && parameter["name"] == name)
                .unwrap_or_else(|| panic!("missing {operation_id} query parameter {name}"));
            assert_eq!(parameter["required"], false, "{name}");
        }
        let package_parameters = parameters
            .iter()
            .filter(|parameter| parameter["name"] == "package")
            .collect::<Vec<_>>();
        let [package] = package_parameters.as_slice() else {
            panic!("expected exactly one package parameter for {operation_id}");
        };
        assert_eq!(package["in"], package_location);
        assert_eq!(package["required"], package_location == "path");
        assert_eq!(
            operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/BuildHistoryPage"
        );
    }

    let page = &api["components"]["schemas"]["BuildHistoryPage"];
    assert_eq!(page["properties"]["items"]["type"], "array");
    assert_eq!(
        page["properties"]["next_cursor"]["type"],
        json!(["string", "null"])
    );
    let item = resolve_schema(&api, &page["properties"]["items"]["items"]);
    let required = item["required"].as_array().expect("history item fields");
    for field in [
        "target",
        "package",
        "base_package",
        "flavor",
        "job_id",
        "attempt",
        "versrel",
        "bcnt",
        "rev",
        "srcmd5",
        "started_at",
        "finished_at",
        "duration_seconds",
        "code",
        "worker",
        "reason",
        "failure_reason",
        "log",
    ] {
        assert!(
            required.contains(&json!(field)),
            "missing history item field {field}"
        );
    }

    let log = &paths["/ui-api/v1/projects/{project}/packages/{package}/repositories/{repository}/{arch}/jobs/{job_id}/attempts/{attempt}/log"]
        ["get"];
    assert_eq!(log["operationId"], "getBuildAttemptLog");
    assert_eq!(log["security"], json!([{}, {"sessionCookie": []}]));
    let parameters = log["parameters"]
        .as_array()
        .expect("attempt log parameters");
    for (location, names) in [
        (
            "path",
            &[
                "project",
                "package",
                "repository",
                "arch",
                "job_id",
                "attempt",
            ][..],
        ),
        ("query", &["offset", "tail_bytes"][..]),
    ] {
        for name in names {
            assert!(
                parameters
                    .iter()
                    .any(|parameter| parameter["in"] == location
                        && parameter["name"] == *name
                        && parameter["required"] == (location == "path")),
                "missing {location} parameter {name}"
            );
        }
    }
    assert_eq!(
        log["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/BuildLog"
    );
    for status in ["404", "503"] {
        assert_eq!(
            log["responses"][status]["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/Problem"
        );
    }
}

#[test]
fn component_inventory_is_a_public_get_operation() {
    let api = contract();
    let paths = &api["paths"];
    let path = paths["/ui-api/v1/components"]
        .as_object()
        .expect("documented component inventory path");
    assert_eq!(path.keys().map(String::as_str).collect::<Vec<_>>(), ["get"]);
    let operation = &path["get"];
    assert_eq!(operation["operationId"], "getComponents");
    assert_eq!(operation["security"], json!([{}]));
    assert_eq!(
        operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/ComponentStatusResponse"
    );
    assert_eq!(
        paths["/ui-api/v1/workerstatus"]["get"]["security"],
        json!([{"sessionCookie": []}])
    );
    let component = &api["components"]["schemas"]["Component"];
    let required = component["required"].as_array().expect("required fields");
    for field in ["host_arch", "slots", "last_seen_at"] {
        assert!(component["properties"][field].is_object(), "{field}");
        assert!(!required.contains(&json!(field)), "{field} is worker-only");
    }
    assert_eq!(
        component["properties"]["last_seen_at"]["type"],
        json!(["string", "null"])
    );
}

#[test]
fn status_operations_document_architecture_readiness() {
    let api = contract();
    for path in ["/ui-api/v1/components", "/ui-api/v1/workerstatus"] {
        let success = &api["paths"][path]["get"]["responses"]["200"];
        let response = resolve_schema(&api, &success["content"]["application/json"]["schema"]);
        let readiness = &response["properties"]["architecture_readiness"];
        assert_eq!(readiness["type"], json!(["array", "null"]), "{path}");
        let row = &resolve_schema(&api, &readiness["items"])["properties"];
        assert_eq!(row["arch"]["type"], "string", "{path}");
        assert_eq!(
            resolve_schema(&api, &row["scheduler_state"])["enum"],
            json!(["missing", "dead", "booting", "running", "unknown"]),
            "{path}"
        );
        assert_eq!(
            resolve_schema(&api, &row["readiness"])["enum"],
            json!(["ready", "no_workers", "no_scheduler", "offline", "unknown"]),
            "{path}"
        );
        let counts = &resolve_schema(&api, &row["workers"])["properties"];
        for count in ["online", "available", "building", "offline"] {
            assert_eq!(
                counts[count]["type"],
                json!(["integer", "null"]),
                "{path}: {count}"
            );
        }
    }
}

#[test]
fn configuration_documents_scheduler_architectures_as_read_only() {
    let api = contract();
    let operations = &api["paths"]["/ui-api/v1/configuration"];
    let response = resolve_schema(
        &api,
        &operations["get"]["responses"]["200"]["content"]["application/json"]["schema"],
    );
    assert_eq!(response["properties"]["schedulers"]["readOnly"], true);
    let edit = resolve_schema(
        &api,
        &operations["put"]["requestBody"]["content"]["application/json"]["schema"],
    );
    assert_eq!(edit["properties"]["schedulers"]["deprecated"], true);
    assert!(
        edit["properties"]["schedulers"]["description"]
            .as_str()
            .expect("legacy scheduler input description")
            .to_ascii_lowercase()
            .contains("ignored")
    );
}

#[test]
fn resource_pool_reads_document_session_authentication() {
    let api = contract();
    for (path, operation_id) in [
        ("/ui-api/v1/resource-pools", "getResourcePools"),
        ("/ui-api/v1/resource-statistics", "getResourceStatistics"),
    ] {
        let operation = &api["paths"][path]["get"];
        assert_eq!(operation["operationId"], operation_id);
        assert_eq!(operation["security"], json!([{"sessionCookie": []}]));
    }
}

#[test]
fn source_transfers_use_raw_bytes_instead_of_json_arrays() {
    let api = contract();
    let package = "/ui-api/v1/projects/{project}/packages/{package}";
    let upload = &api["paths"][format!("{package}/blobs/{{file}}")]["put"]["requestBody"];
    let binary = json!({"application/octet-stream": {}});
    assert_eq!(upload["required"], true);
    assert_eq!(upload["content"], binary);
    for (suffix, media) in [
        ("files/{file}", binary),
        (
            "repositories/{repository}/{arch}/binaries/{filename}",
            json!({
                "application/octet-stream": {}, "application/x-rpm": {}, "application/x-debian-package": {}
            }),
        ),
    ] {
        let download = &api["paths"][format!("{package}/{suffix}")]["get"]["responses"];
        for status in ["200", "206"] {
            assert_eq!(download[status]["content"], media, "GET {suffix} {status}");
        }
    }
}

#[test]
fn package_diffs_document_only_committed_revision_selectors() {
    let api = contract();
    let prefix = "/ui-api/v1/projects/{project}/packages/{package}";
    for (suffix, operation_id, baseline) in [
        ("diff", "getPackageDiff", true),
        ("linkdiff", "getPackageLinkDiff", false),
    ] {
        let operation = &api["paths"][format!("{prefix}/{suffix}")]["get"];
        assert_eq!(operation["operationId"], operation_id);
        let parameters = operation["parameters"].as_array().expect("parameters");
        let query: Vec<_> = parameters.iter().filter(|p| p["in"] == "query").collect();
        assert_eq!(query.len(), if baseline { 2 } else { 1 });
        let rev = query.iter().find(|p| p["name"] == "rev").expect("rev");
        assert_eq!(rev["required"], true);
        assert_eq!(rev["schema"]["minimum"], 1);
        if baseline {
            let orev = query.iter().find(|p| p["name"] == "orev").expect("orev");
            assert_eq!(orev["required"], false);
            assert_eq!(orev["schema"]["minimum"], 0);
        }
        for status in ["400", "403", "404", "409", "413"] {
            assert_eq!(
                operation["responses"][status]["content"]["application/problem+json"]["schema"]["$ref"],
                "#/components/schemas/Problem"
            );
        }
    }
    let schemas = &api["components"]["schemas"];
    let revision = &schemas["DiffRevision"]["properties"];
    for field in ["project", "package", "rev", "srcmd5"] {
        assert_eq!(revision[field]["type"], "string", "{field}");
    }
    let file = &schemas["DiffFile"];
    let required = file["required"].as_array().expect("required fields");
    for field in ["oldName", "newName", "diff", "lines", "shown"] {
        assert!(required.contains(&json!(field)), "{field}");
        assert!(
            file["properties"][field]["type"]
                .as_array()
                .expect("nullable field type")
                .contains(&json!("null")),
            "{field}"
        );
    }
}

#[test]
fn management_operations_document_browser_guards_and_conflicts() {
    let api = contract();
    let paths = &api["paths"];
    let operation = |path: &str, method: &str| {
        let op = &paths[format!("/ui-api/v1/{path}")][method];
        assert_eq!(
            op["responses"]["default"]["$ref"], "#/components/responses/Problem",
            "{method} {path}"
        );
        op
    };
    let write = |path: &str, method: &str| {
        let op = operation(path, method);
        assert_eq!(
            op["security"],
            json!([{"sessionCookie":[]}]),
            "{method} {path}"
        );
        let required = |name: &str| {
            op["parameters"]
                .as_array()
                .expect("parameters")
                .iter()
                .any(|p| p["name"] == name && p["in"] == "header" && p["required"] == true)
        };
        assert!(required("X-CSRF-Token"), "{method} {path}");
        if path.ends_with("/roles")
            || path.ends_with("/flags")
            || path.ends_with("/resource-policy")
        {
            assert!(required("If-Match"), "{path}");
            for status in ["412", "428"] {
                assert!(
                    op["responses"][status]["content"]["application/problem+json"].is_object(),
                    "{path} {status}"
                );
            }
        }
    };
    operation("configuration", "get");
    write("configuration", "put");
    operation("workerstatus", "get");
    let key = "projects/{project}/key";
    operation(key, "get");
    write(key, "post");
    write(key, "delete");
    for base in [
        "projects/{project}",
        "projects/{project}/packages/{package}",
    ] {
        operation(base, "get");
        write(base, "delete");
        for field in ["roles", "flags", "resource-policy"] {
            let path = format!("{base}/{field}");
            operation(&path, "get");
            write(&path, "put");
        }
    }
    let yocto_flags = "projects/{project}/yocto/packages/{package}/flags";
    let yocto_read = operation(yocto_flags, "get");
    assert!(yocto_read["responses"]["200"]["headers"]["X-OBSR-Check-Unmatched"].is_object());
    write(yocto_flags, "put");
    operation(
        "projects/{project}/packages/{package}/repositories/{repository}/{arch}/binaries",
        "get",
    );
    let resources =
        "projects/{project}/packages/{package}/repositories/{repository}/{arch}/resources";
    operation(resources, "get");
    write(&format!("{resources}/profile"), "delete");
    operation("resource-options", "get");
    write("resource-capabilities/{name}", "put");
    write("resource-capabilities/{name}", "delete");
}

#[test]
fn check_rule_contract_documents_legacy_client_conflicts_and_baseline() {
    let api = contract();
    for path in [
        "/ui-api/v1/projects/{project}/flags",
        "/ui-api/v1/projects/{project}/packages/{package}/flags",
    ] {
        let put = &api["paths"][path]["put"];
        let schema_header = put["parameters"]
            .as_array()
            .expect("flags parameters")
            .iter()
            .find(|param| param["name"] == "X-OBSR-Flags-Schema")
            .expect("flags schema header");
        assert_eq!(schema_header["in"], "header");
        assert_ne!(schema_header["required"], true);
        assert!(put["responses"]["412"]["headers"]["ETag"].is_object());
        assert_eq!(
            put["responses"]["409"]["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/Problem"
        );
    }
    let schemas = &api["components"]["schemas"];
    assert!(
        schemas["BuildFlag"]["enum"]
            .as_array()
            .expect("build flag kinds")
            .contains(&json!("check"))
    );
    let target = &schemas["ProjectFlagTarget"];
    assert!(
        target["required"]
            .as_array()
            .expect("required flag target properties")
            .contains(&json!("check"))
    );
    assert_eq!(
        target["properties"]["check"]["$ref"],
        "#/components/schemas/InheritedFlag"
    );
}

#[test]
fn browser_session_client_names_and_cookie_remain_compatible() {
    let api = contract();
    let paths = &api["paths"];
    for (path, method, id) in [
        ("/ui-api/v1/session", "get", "getSession"),
        ("/ui-api/v1/auth/login", "get", "beginLogin"),
        ("/ui-api/v1/auth/logout", "post", "logout"),
    ] {
        assert_eq!(paths[path][method]["operationId"], id, "{method} {path}");
    }
    let components = &api["components"];
    for name in ["Session", "SessionUser", "Logout", "Problem"] {
        assert!(components["schemas"][name].is_object(), "missing {name}");
    }
    assert_eq!(
        components["securitySchemes"]["sessionCookie"],
        json!({"type": "apiKey", "in": "cookie", "name": "__Host-obsr_session"})
    );
    assert_eq!(
        components["responses"]["Problem"]["content"]["application/problem+json"]["schema"]["$ref"],
        "#/components/schemas/Problem"
    );
}

#[test]
fn public_operations_and_stream_payloads_are_documented() {
    let api = contract();
    let paths = &api["paths"];
    for (method, suffix) in [
        ("get", ""),
        ("get", "/{project}"),
        ("get", "/{project}/meta"),
        ("put", "/{project}/meta"),
        ("get", "/{project}/prjconf"),
        ("put", "/{project}/prjconf"),
        ("get", "/{project}/packages"),
        ("get", "/{project}/packages/{package}"),
        ("get", "/{project}/packages/{package}/files"),
        ("get", "/{project}/packages/{package}/revisions"),
        ("get", "/{project}/packages/{package}/services"),
        ("get", "/{project}/packages/{package}/services/events"),
        ("get", "/{project}/packages/{package}/meta"),
        ("put", "/{project}/packages/{package}/meta"),
        ("get", "/{project}/results"),
        ("get", "/{project}/results/events"),
        (
            "get",
            "/{project}/packages/{package}/repositories/{repository}/{arch}/log",
        ),
        (
            "get",
            "/{project}/packages/{package}/repositories/{repository}/{arch}/log/events",
        ),
        (
            "get",
            "/{project}/packages/{package}/repositories/{repository}/{arch}/log/download",
        ),
    ] {
        let path = format!("/ui-api/v1/projects{suffix}");
        let operation = &paths[&path][method];
        assert!(
            operation["operationId"].is_string(),
            "missing {method} {path}"
        );
        assert_eq!(
            operation["responses"]["default"]["$ref"], "#/components/responses/Problem",
            "{method} {path}"
        );
    }
    for (method, suffix, id) in [
        ("get", "architectures", "listArchitectures"),
        ("post", "projects", "createProject"),
        (
            "put",
            "projects/{project}/repositories",
            "putProjectRepositories",
        ),
        ("post", "projects/{project}/packages", "createPackage"),
        (
            "get",
            "projects/{project}/packages/{package}/files/{file}",
            "getSourceFile",
        ),
        (
            "put",
            "projects/{project}/packages/{package}/blobs/{file}",
            "uploadSourceBlob",
        ),
        (
            "post",
            "projects/{project}/packages/{package}/commits",
            "commitSources",
        ),
        (
            "post",
            "projects/{project}/packages/{package}/services/runs",
            "runSourceServices",
        ),
        (
            "post",
            "projects/{project}/packages/{package}/services/merge",
            "mergeSourceServices",
        ),
        ("post", "projects/{project}/rebuild", "rebuildPackages"),
    ] {
        let operation = &paths[format!("/ui-api/v1/{suffix}")][method];
        assert_eq!(operation["operationId"], id);
        assert_eq!(
            operation["responses"]["default"]["$ref"],
            "#/components/responses/Problem"
        );
        if method != "get" {
            assert_eq!(operation["security"], json!([{"sessionCookie":[]}]));
            assert!(
                operation["parameters"]
                    .as_array()
                    .expect("parameters")
                    .iter()
                    .any(|p| {
                        p["name"] == "X-CSRF-Token" && p["in"] == "header" && p["required"] == true
                    }),
                "{id}"
            );
        }
    }
    assert!(paths.get("/ui-api/v1/auth/callback").is_none());
    assert!(paths.get("/ui-api/v1/auth/logout/redirect").is_none());
    for name in [
        "ResultEvent",
        "TargetEvent",
        "ResetEvent",
        "LogChunk",
        "LogRestart",
        "LogStatus",
        "LogEnd",
        "SourceServiceEvent",
    ] {
        assert!(
            api["components"]["schemas"][name].is_object(),
            "missing {name}"
        );
    }
}

#[test]
fn package_build_control_requires_browser_guards_and_a_filter_object() {
    let api = contract();
    let base = "/ui-api/v1/projects/{project}/packages/{package}";
    let schema_ref = "#/components/schemas/PackageBuildControlRequest";
    for (suffix, id) in [
        ("abortbuild", "abortPackageBuild"),
        ("restartbuild", "restartPackageBuild"),
        ("wipebinaries", "wipePackageBinaries"),
    ] {
        let op = &api["paths"][format!("{base}/{suffix}")]["post"];
        assert_eq!(op["operationId"], id);
        assert_eq!(op["security"], json!([{"sessionCookie": []}]), "{id}");
        let parameters = op["parameters"].as_array().expect("route parameters");
        for (location, name) in [
            ("path", "project"),
            ("path", "package"),
            ("header", "X-CSRF-Token"),
        ] {
            assert!(
                parameters.iter().any(|param| {
                    param["in"] == location && param["name"] == name && param["required"] == true
                }),
                "{id}: missing required {location} parameter {name}"
            );
        }

        let body = &op["requestBody"];
        assert_eq!(body["required"], true, "{id}");
        assert_eq!(
            body["content"]["application/json"]["schema"]["$ref"], schema_ref,
            "{id}"
        );

        let responses = &op["responses"];
        let accepted = &responses["202"];
        assert!(
            accepted.is_object() && accepted.get("content").is_none(),
            "{id}: acceptance must not return a body"
        );
        for status in ["400", "401", "403", "404", "503"] {
            assert_eq!(
                responses[status]["content"]["application/problem+json"]["schema"]["$ref"],
                "#/components/schemas/Problem",
                "{id}: {status}"
            );
        }
        assert_eq!(
            responses["default"]["$ref"], "#/components/responses/Problem",
            "{id}"
        );
    }

    let filters = &api["components"]["schemas"]["PackageBuildControlRequest"];
    assert_eq!(filters["type"], "object");
    assert_eq!(filters["additionalProperties"], false);
    assert!(
        filters
            .get("required")
            .is_none_or(|fields| fields.as_array().is_some_and(Vec::is_empty))
    );
    let properties = filters["properties"]
        .as_object()
        .expect("filter properties");
    assert_eq!(properties.len(), 2);
    for field in ["repository", "arch"] {
        assert_eq!(
            properties[field]["type"],
            json!(["string", "null"]),
            "{field}"
        );
    }
}

#[test]
fn source_service_contract_describes_acceptance_and_conditional_merge() {
    let api = contract();
    let base = "/ui-api/v1/projects/{project}/packages/{package}/services";
    let paths = &api["paths"];
    let accepted = &paths[format!("{base}/runs")]["post"]["responses"]["202"];
    assert!(accepted.is_object() && accepted.get("content").is_none());
    let merge = &paths[format!("{base}/merge")]["post"];
    assert!(merge["responses"]["409"]["content"]["application/problem+json"].is_object());
    let schemas = &api["components"]["schemas"];
    let required = schemas["SourceServiceMerge"]["required"]
        .as_array()
        .expect("conditional merge fields");
    assert!(required.contains(&json!("expectedRev")));
    assert!(required.contains(&json!("expectedMark")));
    let states = schemas["SourceServiceState"]["enum"]
        .as_array()
        .expect("service states");
    assert_eq!(states.len(), 5);
    for state in ["idle", "queued", "running", "succeeded", "failed"] {
        assert!(states.contains(&json!(state)), "missing state {state}");
    }
    let stream = &paths[format!("{base}/events")]["get"]["responses"]["200"];
    assert!(stream["content"]["text/event-stream"].is_object());
}

#[test]
fn package_scmsync_reuses_status_and_requires_browser_guards_for_writes() {
    let api = contract();
    let path = "/ui-api/v1/projects/{project}/packages/{package}/scmsync";
    let operations = &api["paths"][path];
    let post = &api["paths"][format!("{path}/sync")]["post"];
    for (op, id) in [
        (&operations["get"], "getPackageScmsync"),
        (&operations["put"], "putPackageScmsync"),
        (post, "syncPackageScmsync"),
    ] {
        assert_eq!(op["operationId"], id);
        let params = op["parameters"].as_array().expect("route parameters");
        for name in ["project", "package"] {
            assert!(
                params
                    .iter()
                    .any(|p| { p["name"] == name && p["in"] == "path" && p["required"] == true })
            );
        }
    }
    for op in [&operations["get"], &operations["put"]] {
        assert_eq!(
            op["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/ScmsyncStatus"
        );
    }
    assert_eq!(
        operations["get"]["security"],
        json!([{}, {"sessionCookie":[]}])
    );
    for op in [&operations["put"], post] {
        assert_eq!(op["security"], json!([{"sessionCookie":[]}]));
        let params = op["parameters"].as_array().expect("route parameters");
        assert!(params.iter().any(|p| {
            p["name"] == "X-CSRF-Token" && p["in"] == "header" && p["required"] == true
        }));
    }
    assert_eq!(
        operations["put"]["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/ScmsyncUpdate"
    );
    assert!(post["responses"]["202"].is_object());
    assert!(post["responses"]["202"].get("content").is_none());
    let update = &api["components"]["schemas"]["ScmsyncUpdate"];
    assert_eq!(update["required"], json!(["url"]));
    assert_eq!(
        update["properties"]["url"]["type"],
        json!(["string", "null"])
    );
}

#[test]
fn package_list_documents_optional_pagination_and_preserves_the_items_response() {
    let api = contract();
    let operation = &api["paths"]["/ui-api/v1/projects/{project}/packages"]["get"];
    assert_eq!(operation["operationId"], "listPackages");

    let parameters = operation["parameters"]
        .as_array()
        .expect("route parameters");
    let query_schema = |name: &str| {
        let parameter = parameters
            .iter()
            .find(|p| p["in"] == "query" && p["name"] == name)
            .unwrap_or_else(|| panic!("missing query parameter {name}"));
        assert_eq!(parameter["required"], false, "{name}");
        resolve_schema(&api, &parameter["schema"])
    };
    assert_eq!(query_schema("q")["type"], "string");

    let limit = query_schema("limit");
    assert_eq!(limit["type"], "integer");
    assert_eq!(limit["minimum"].as_f64(), Some(1.0));
    assert_eq!(limit["maximum"].as_f64(), Some(500.0));
    assert_eq!(limit["default"].as_i64(), Some(50));

    let offset = query_schema("offset");
    assert_eq!(offset["type"], "integer");
    assert_eq!(offset["format"], "int64");
    assert_eq!(offset["minimum"].as_f64(), Some(0.0));
    assert_eq!(offset["default"].as_i64(), Some(0));

    let schema = &operation["responses"]["200"]["content"]["application/json"]["schema"];
    assert_eq!(schema["$ref"], "#/components/schemas/PackageList");
    let response = resolve_schema(&api, schema);
    assert_eq!(response["type"], "object");
    assert_eq!(response["required"], json!(["items"]));
    let properties = &response["properties"];
    let items = &properties["items"];
    assert_eq!(items["type"], "array");
    assert_eq!(items["items"]["$ref"], "#/components/schemas/SourceSummary");
    for field in ["total", "project_total"] {
        assert_eq!(properties[field]["type"], "integer", "{field}");
    }
}

#[test]
fn role_principal_search_documents_session_authentication_and_query_contract() {
    let api = contract();
    for (path, id, path_parameters) in [
        (
            "/ui-api/v1/projects/{project}/roles/principals",
            "getProjectRolePrincipals",
            &["project"][..],
        ),
        (
            "/ui-api/v1/projects/{project}/packages/{package}/roles/principals",
            "getPackageRolePrincipals",
            &["project", "package"][..],
        ),
    ] {
        let operation = &api["paths"][path]["get"];
        assert_eq!(operation["operationId"], id, "{path}");
        assert_eq!(
            operation["security"],
            json!([{"sessionCookie": []}]),
            "{id}"
        );

        let parameters = operation["parameters"]
            .as_array()
            .expect("route parameters");
        let parameter = |location: &str, name: &str| {
            parameters
                .iter()
                .find(|p| p["name"] == name && p["in"] == location)
                .unwrap_or_else(|| panic!("{id}: missing {location} parameter {name}"))
        };
        for &name in path_parameters {
            assert_eq!(parameter("path", name)["required"], true, "{id}: {name}");
        }

        let kind = parameter("query", "kind");
        assert_eq!(kind["required"], true, "{id}: kind");
        let kinds = resolve_schema(&api, &kind["schema"])["enum"]
            .as_array()
            .expect("principal kind enum");
        assert_eq!(kinds.len(), 2, "{id}: kind");
        for kind in ["user", "group"] {
            assert!(kinds.iter().any(|value| value == kind), "{id}: {kind}");
        }
        let query = parameter("query", "q");
        assert_eq!(query["required"], true, "{id}: q");
        assert_eq!(
            resolve_schema(&api, &query["schema"])["type"],
            "string",
            "{id}: q"
        );

        let limit = parameter("query", "limit");
        assert_eq!(limit["required"], false, "{id}: limit");
        let limit_schema = resolve_schema(&api, &limit["schema"]);
        for (field, value) in [("minimum", 1.0), ("maximum", 20.0), ("default", 10.0)] {
            assert_eq!(
                limit_schema[field].as_f64(),
                Some(value),
                "{id}: limit {field}"
            );
        }

        let responses = &operation["responses"];
        let result = resolve_schema(
            &api,
            &responses["200"]["content"]["application/json"]["schema"],
        );
        assert_eq!(result["type"], "object", "{id}: successful response");
        assert!(
            result["required"]
                .as_array()
                .is_some_and(|fields| fields.iter().any(|field| field == "items")),
            "{id}: successful response requires items"
        );
        let items = &result["properties"]["items"];
        assert_eq!(items["type"], "array", "{id}: items");
        assert_eq!(items["items"]["type"], "string", "{id}: items");
        assert_eq!(
            responses["default"]["$ref"], "#/components/responses/Problem",
            "{id}: error response"
        );
    }
}

#[test]
fn name_search_documents_query_bounds_and_result_shape() {
    let api = contract();
    let operation = &api["paths"]["/ui-api/v1/search"]["get"];
    assert_eq!(operation["operationId"], "searchByName");
    assert_eq!(operation["security"], json!([{}, {"sessionCookie": []}]));

    let parameters = operation["parameters"]
        .as_array()
        .expect("search query parameters");
    assert_eq!(parameters.len(), 4);
    let query_schema = |name: &str, required: bool| {
        let parameter = parameters
            .iter()
            .find(|p| p["in"] == "query" && p["name"] == name)
            .unwrap_or_else(|| panic!("missing query parameter {name}"));
        assert_eq!(parameter["required"], required, "{name}");
        resolve_schema(&api, &parameter["schema"])
    };

    let kind = query_schema("kind", true);
    assert_eq!(kind["type"], "string");
    let kinds = kind["enum"].as_array().expect("search kind enum");
    assert_eq!(kinds.len(), 2);
    for kind in ["project", "package"] {
        assert!(kinds.iter().any(|value| value == kind), "{kind}");
    }
    assert_eq!(query_schema("q", true)["type"], "string");

    for (name, min, max, default) in [
        ("limit", 1.0, 100.0, 50),
        ("offset", 0.0, 9_007_199_254_740_991.0, 0),
    ] {
        let schema = query_schema(name, false);
        assert_eq!(schema["type"], "integer", "{name}");
        assert_eq!(schema["minimum"].as_f64(), Some(min), "{name}");
        assert_eq!(schema["maximum"].as_f64(), Some(max), "{name}");
        assert_eq!(schema["default"].as_i64(), Some(default), "{name}");
    }

    let responses = &operation["responses"];
    for status in ["400", "401"] {
        let problem = &responses[status]["content"]["application/problem+json"]["schema"];
        assert_eq!(problem["$ref"], "#/components/schemas/Problem");
    }

    let result = resolve_schema(
        &api,
        &responses["200"]["content"]["application/json"]["schema"],
    );
    assert_eq!(result["type"], "object");
    let items = &result["properties"]["items"];
    assert_eq!(items["type"], "array");
    assert_eq!(result["properties"]["total"]["type"], "integer");

    let item = resolve_schema(&api, &items["items"]);
    assert_eq!(item["type"], "object");
    assert_eq!(item["properties"]["name"]["type"], "string");
    assert_eq!(
        item["properties"]["project"]["type"],
        json!(["string", "null"])
    );

    for (schema, fields) in [(result, ["items", "total"]), (item, ["name", "project"])] {
        let required = schema["required"].as_array().expect("required fields");
        for field in fields {
            assert!(required.iter().any(|value| value == field), "{field}");
        }
    }
}

#[test]
fn yocto_plans_document_browser_guards_and_pagination() {
    let api = contract();
    let root = "/ui-api/v1/projects/{project}/yocto/plans";
    let write = &api["paths"][root]["post"];
    assert_eq!(write["security"], json!([{"sessionCookie": []}]));
    assert!(
        write["parameters"]
            .as_array()
            .expect("write parameters")
            .iter()
            .any(|param| {
                param["in"] == "header"
                    && param["name"] == "X-CSRF-Token"
                    && param["required"] == true
            })
    );
    let body = resolve_schema(
        &api,
        &write["requestBody"]["content"]["application/json"]["schema"],
    );
    assert!(body["properties"]["repository"].is_object());
    assert!(body["properties"]["arch"].is_object());
    let requested = resolve_schema(
        &api,
        &write["responses"]["202"]["content"]["application/json"]["schema"]["items"],
    );
    assert_eq!(requested["properties"]["generation"]["type"], "integer");

    let target = format!("{root}/{{repo}}/{{arch}}");
    let units = format!("{target}/units");
    let unit = format!("{units}/{{unit}}");
    let graph = format!("{unit}/graph");
    let sigdiff = format!("{unit}/sigdiff/{{task}}");
    let unit_schema = resolve_schema(
        &api,
        &api["paths"][&unit]["get"]["responses"]["200"]["content"]["application/json"]["schema"],
    );
    let reason = resolve_schema(&api, &unit_schema["properties"]["reason"]["oneOf"][0]);
    let direct = &reason["properties"]["direct"];
    assert_eq!(direct["type"], "array");
    let causes = resolve_schema(&api, &direct["items"]);
    let tags: Vec<_> = causes["oneOf"]
        .as_array()
        .expect("typed direct causes")
        .iter()
        .map(|cause| &cause["properties"]["kind"]["enum"][0])
        .collect();
    assert_eq!(
        tags,
        [&json!("variable"), &json!("file"), &json!("dependency")]
    );
    let compositions = "/ui-api/v1/projects/{layer}/packages/{package}/yocto/compositions";
    for (path, query_fields) in [
        (root, &[][..]),
        (&target, &["plan"][..]),
        (&units, &["status", "root", "cursor", "limit"][..]),
        (&unit, &[][..]),
        (&graph, &["direction", "depth", "max_nodes"][..]),
        (&sigdiff, &[][..]),
        (compositions, &["cursor", "limit"][..]),
    ] {
        let read = &api["paths"][path]["get"];
        assert_eq!(
            read["security"],
            json!([{}, {"sessionCookie": []}]),
            "{path}"
        );
        assert_eq!(
            read["responses"]["default"]["$ref"], "#/components/responses/Problem",
            "{path}"
        );
        let parameters = read["parameters"].as_array().expect("route parameters");
        let query: Vec<_> = parameters.iter().filter(|p| p["in"] == "query").collect();
        assert_eq!(query.len(), query_fields.len(), "{path}");
        for name in query_fields {
            assert!(
                query
                    .iter()
                    .any(|p| p["name"] == *name && p["required"] == false),
                "{path}: {name}"
            );
        }
        if let Some(direction) = query.iter().find(|p| p["name"] == "direction") {
            let schema = resolve_schema(&api, &direction["schema"]);
            let variants = schema["enum"].as_array().expect("graph directions");
            for name in ["deps", "rdeps", "both"] {
                assert!(variants.contains(&json!(name)));
            }
        }
        if let Some(limit) = query.iter().find(|p| p["name"] == "limit") {
            let schema = &limit["schema"];
            assert_eq!(schema["minimum"].as_f64(), Some(1.0), "{path}");
            assert_eq!(schema["maximum"].as_f64(), Some(500.0), "{path}");
            assert_eq!(schema["default"], 100, "{path}");
        }
    }
}

#[test]
fn scc_policy_documents_conditional_replacement_and_browser_guards() {
    let api = contract();
    let path = &api["paths"]["/ui-api/v1/projects/{project}/scc-policy"];
    let get = &path["get"];
    let put = &path["put"];
    assert_eq!(get["security"], json!([{}, {"sessionCookie": []}]));
    assert_eq!(put["security"], json!([{"sessionCookie": []}]));
    let parameters = put["parameters"].as_array().expect("PUT parameters");
    for name in ["If-Match", "X-CSRF-Token"] {
        assert!(
            parameters.iter().any(|parameter| {
                parameter["name"] == name
                    && parameter["in"] == "header"
                    && parameter["required"] == true
            }),
            "{name}"
        );
    }
    for operation in [get, put] {
        let headers = &operation["responses"]["200"]["headers"];
        assert_eq!(headers["ETag"]["schema"]["type"], "string");
        assert_eq!(headers["Cache-Control"]["description"], "private, no-store");
    }
    for (operation, status, code) in [
        (get, "401", "authentication_required"),
        (get, "404", "unknown_project"),
        (put, "400", "invalid_scc_policy"),
        (put, "401", "session_expired"),
        (put, "403", "csrf_failed"),
        (put, "403", "update_project_not_authorized"),
        (put, "404", "unknown_project"),
        (put, "409", "scc_capability_unavailable"),
        (put, "412", "scc_policy_conflict"),
        (put, "413", "request_too_large"),
        (put, "428", "precondition_required"),
    ] {
        let response = &operation["responses"][status];
        assert_eq!(
            response["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/Problem",
            "{status}"
        );
        assert!(
            response["description"]
                .as_str()
                .expect("problem description")
                .contains(code),
            "{status}: {code}"
        );
    }
}

#[test]
fn scc_policy_schemas_distinguish_explicit_settings_from_effective_defaults() {
    let api = contract();
    let path = &api["paths"]["/ui-api/v1/projects/{project}/scc-policy"];
    let request = &path["put"]["requestBody"];
    assert_eq!(request["required"], true);
    let json_request = &request["content"]["application/json"];
    let explicit = resolve_schema(&api, &json_request["schema"]);
    assert!(
        explicit["required"].is_null() || explicit["required"] == json!([]),
        "any explicit setting can be omitted"
    );
    assert_eq!(explicit["additionalProperties"], false);
    for method in ["get", "put"] {
        let document = resolve_schema(
            &api,
            &path[method]["responses"]["200"]["content"]["application/json"]["schema"],
        );
        let required = document["required"].as_array().expect("document fields");
        for field in ["revision", "effective_revision", "explicit", "effective"] {
            assert!(required.contains(&json!(field)), "{method}: {field}");
        }
        for field in ["revision", "effective_revision"] {
            assert_eq!(document["properties"][field]["type"], "integer");
            assert_eq!(document["properties"][field]["minimum"].as_f64(), Some(0.0));
        }
        assert_eq!(
            resolve_schema(&api, &document["properties"]["explicit"]),
            explicit
        );
        let effective = resolve_schema(&api, &document["properties"]["effective"]);
        let required = effective["required"].as_array().expect("effective fields");
        for field in [
            "mode",
            "max_waves",
            "on_limit",
            "equivalence",
            "scope",
            "internal_edges",
            "downstream_edges",
            "required_local_producers",
        ] {
            assert!(required.contains(&json!(field)), "{field}");
            assert!(explicit["properties"][field].is_object(), "{field}");
        }
        for settings in [explicit, effective] {
            let waves = &settings["properties"]["max_waves"];
            assert_eq!(waves["minimum"].as_f64(), Some(1.0));
            assert_eq!(waves["maximum"].as_f64(), Some(16.0));
        }
        for (field, variants) in [
            ("mode", json!(["legacy", "observe", "bounded"])),
            ("on_limit", json!(["held", "discard"])),
            ("equivalence", json!(["meta", "rpm-interface-v1"])),
            ("scope", json!(["internal", "internal-and-downstream"])),
        ] {
            let schema = resolve_schema(&api, &effective["properties"][field]);
            assert_eq!(schema["enum"], variants, "{field}");
        }
        for (field, keys) in [
            (
                "internal_edges",
                &["target", "producer", "binary", "consumer"][..],
            ),
            (
                "downstream_edges",
                &["target", "producer", "binary", "consumer"][..],
            ),
            ("required_local_producers", &["target", "producer"][..]),
        ] {
            for settings in [explicit, effective] {
                let item = resolve_schema(&api, &settings["properties"][field]["items"]);
                let required = item["required"].as_array().expect("selector fields");
                for key in keys {
                    assert!(required.contains(&json!(key)), "{field}: {key}");
                    assert_eq!(item["properties"][key]["type"], "string", "{field}: {key}");
                }
            }
        }
    }
    let examples = &json_request["examples"];
    assert_eq!(examples["reset"]["value"], json!({}));
    let configured = &examples["configured"]["value"];
    let parsed: obsr_model::scc::PolicyOptions =
        serde_json::from_value(configured.clone()).expect("example is valid wire JSON");
    let project = "Demo".parse().expect("valid project");
    parsed.validate(&project).expect("coherent policy example");
    for field in [
        "internal_edges",
        "downstream_edges",
        "required_local_producers",
    ] {
        assert_eq!(configured[field][0]["target"], "Demo/standard/x86_64");
    }
}
