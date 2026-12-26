use std::fmt;

use axum::{
    Json,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse as _, Response},
};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use rmcp::model::{ClientCapabilities, Implementation, ProgressToken, RequestId};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value, json};

use crate::{
    catalog::{Catalog, Read, Write, WriteAction},
    upstream::Mode,
};

pub(crate) const VERSION: &str = "2026-07-28";
pub(crate) const MAX_BODY: usize = 16 * 1024;
pub(crate) const MAX_WRITE_BODY: usize = 96 * 1024;

const VERSION_HEADER: &str = "mcp-protocol-version";
const METHOD_HEADER: &str = "mcp-method";
const NAME_HEADER: &str = "mcp-name";
const B64_PREFIX: &str = "=?base64?";
const B64_SUFFIX: &str = "?=";

#[derive(Clone, Copy, Debug)]
pub(crate) enum Rpc {
    Discover,
    List,
    Call,
}

impl Rpc {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Discover => "server/discover",
            Self::List => "tools/list",
            Self::Call => "tools/call",
        }
    }
}

#[derive(Serialize)]
struct Envelope<'a> {
    jsonrpc: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a RequestId>,
    error: RpcError<'a>,
}

#[derive(Serialize)]
struct RpcError<'a> {
    code: i32,
    message: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<&'a Value>,
}

pub(crate) fn error(
    status: StatusCode,
    id: Option<&RequestId>,
    code: i32,
    message: &'static str,
    data: Option<&Value>,
) -> Response {
    (
        status,
        Json(Envelope {
            jsonrpc: "2.0",
            id,
            error: RpcError {
                code,
                message,
                data,
            },
        }),
    )
        .into_response()
}

#[derive(Debug)]
pub(crate) struct Rejection {
    status: StatusCode,
    id: Option<RequestId>,
    code: i32,
    message: &'static str,
    data: Option<Value>,
}

impl Rejection {
    fn new(status: StatusCode, id: Option<&RequestId>, code: i32, message: &'static str) -> Self {
        Self {
            status,
            id: id.cloned(),
            code,
            message,
            data: None,
        }
    }

    pub(crate) fn response(&self) -> Response {
        error(
            self.status,
            self.id.as_ref(),
            self.code,
            self.message,
            self.data.as_ref(),
        )
    }
}

pub(crate) fn is_json(value: &str) -> bool {
    value
        .split(';')
        .next()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
}

pub(crate) fn header_value<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let first = values
        .next()
        .map(|v| v.to_str().map_err(|_| ()))
        .transpose()?;
    if values.next().is_some() {
        return Err(());
    }
    Ok(first)
}

pub(crate) fn check_body_headers(headers: &HeaderMap) -> Result<(), StatusCode> {
    if !header_value(headers, header::CONTENT_TYPE.as_str())
        .map_err(|()| StatusCode::BAD_REQUEST)?
        .is_some_and(is_json)
        || headers.contains_key(header::CONTENT_ENCODING)
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if !accepts(headers, "application/json") || !accepts(headers, "text/event-stream") {
        return Err(StatusCode::NOT_ACCEPTABLE);
    }
    Ok(())
}

fn accepts(headers: &HeaderMap, media_type: &str) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|line| {
            line.split(',').any(|item| {
                let mut segments = item.split(';');
                let matches_type = segments
                    .next()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case(media_type));
                let mut quality = None;
                matches_type
                    && segments.all(|param| {
                        let Some((name, value)) = param.trim().split_once('=') else {
                            return false;
                        };
                        if !name.trim().eq_ignore_ascii_case("q") {
                            return true;
                        }
                        quality.replace(()).is_none() && positive_quality(value.trim())
                    })
            })
        })
}

fn positive_quality(value: &str) -> bool {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    fraction.len() <= 3
        && fraction.bytes().all(|b| b.is_ascii_digit())
        && match whole {
            "0" => fraction.bytes().any(|b| b != b'0'),
            "1" => fraction.bytes().all(|b| b == b'0'),
            _ => false,
        }
}

#[derive(Debug)]
pub(crate) struct Request {
    pub(crate) id: RequestId,
    pub(crate) rpc: Rpc,
    pub(crate) read: Option<Read>,
    pub(crate) write: Option<Write>,
    pub(crate) hidden_write: Option<WriteAction>,
}

pub(crate) fn body_limit(catalog: &Catalog, headers: &HeaderMap) -> usize {
    if header_value(headers, METHOD_HEADER) == Ok(Some("tools/call"))
        && !header_value(headers, NAME_HEADER)
            .is_ok_and(|tool| tool.is_some_and(|tool| catalog.is_read_tool(tool)))
    {
        MAX_WRITE_BODY
    } else {
        MAX_BODY
    }
}

pub(crate) fn validate(
    catalog: &Catalog,
    mode: Mode,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Request, Rejection> {
    let mut body = match serde_json::from_slice::<Unique>(body) {
        Ok(Unique(Value::Object(body))) => body,
        Err(err) if err.is_syntax() || err.is_eof() => {
            return Err(Rejection::new(
                StatusCode::BAD_REQUEST,
                None,
                -32700,
                "Parse error",
            ));
        }
        _ => {
            return Err(Rejection::new(
                StatusCode::BAD_REQUEST,
                None,
                -32600,
                "Invalid request",
            ));
        }
    };
    let id = body
        .get("id")
        .and_then(|id| RequestId::deserialize(id).ok());
    let bad_request = || {
        Rejection::new(
            StatusCode::BAD_REQUEST,
            id.as_ref(),
            -32600,
            "Invalid request",
        )
    };
    let mismatch = || {
        Rejection::new(
            StatusCode::BAD_REQUEST,
            id.as_ref(),
            -32020,
            "Header mismatch",
        )
    };
    let unknown = || {
        Rejection::new(
            StatusCode::NOT_FOUND,
            id.as_ref(),
            -32601,
            "Method not found",
        )
    };
    if body.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || body
            .keys()
            .any(|k| !matches!(k.as_str(), "jsonrpc" | "id" | "method" | "params"))
        || (body.contains_key("id") && id.is_none())
    {
        return Err(bad_request());
    }
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .filter(|m| !m.is_empty())
        .ok_or_else(bad_request)?;
    let params = body
        .get("params")
        .and_then(Value::as_object)
        .ok_or_else(mismatch)?;
    let meta = params
        .get("_meta")
        .and_then(Value::as_object)
        .ok_or_else(mismatch)?;
    let version = meta
        .get("io.modelcontextprotocol/protocolVersion")
        .and_then(Value::as_str)
        .ok_or_else(mismatch)?;
    if version.is_empty()
        || header_value(headers, VERSION_HEADER) != Ok(Some(version))
        || header_value(headers, METHOD_HEADER) != Ok(Some(method))
        || headers.contains_key("mcp-session-id")
        || headers.contains_key("last-event-id")
        || headers
            .keys()
            .any(|name| name.as_str().starts_with("mcp-param-"))
    {
        return Err(mismatch());
    }
    let source_name_key = match method {
        "tools/call" | "prompts/get" => Some("name"),
        "resources/read" => Some("uri"),
        _ => None,
    };
    let name_header = header_value(headers, NAME_HEADER).map_err(|()| mismatch())?;
    match source_name_key {
        Some(key) => {
            let name = params
                .get(key)
                .and_then(Value::as_str)
                .ok_or_else(mismatch)?;
            if !name_header.is_some_and(|v| canonical_name(name, v)) {
                return Err(mismatch());
            }
        }
        None if name_header.is_some() => return Err(mismatch()),
        None => {}
    }
    if version != VERSION {
        let mut unsupported = Rejection::new(
            StatusCode::BAD_REQUEST,
            id.as_ref(),
            -32022,
            "Unsupported protocol version",
        );
        unsupported.data = Some(json!({"supported": [VERSION], "requested": version}));
        return Err(unsupported);
    }
    let client = meta
        .get("io.modelcontextprotocol/clientInfo")
        .and_then(|v| Implementation::deserialize(v).ok());
    if !client.is_some_and(|c| !c.name.is_empty() && !c.version.is_empty())
        || !meta
            .get("io.modelcontextprotocol/clientCapabilities")
            .is_some_and(|v| v.is_object() && ClientCapabilities::deserialize(v).is_ok())
        || meta
            .get("progressToken")
            .is_some_and(|v| ProgressToken::deserialize(v).is_err())
    {
        return Err(mismatch());
    }
    let rpc = match method {
        "server/discover" => Rpc::Discover,
        "tools/list" => Rpc::List,
        "tools/call" => Rpc::Call,
        // There are no supported client notifications over this transport revision.
        _ => return Err(unknown()),
    };
    let Some(id) = id else {
        return Err(bad_request());
    };
    let valid_params = match rpc {
        Rpc::Discover => params.len() == 1,
        Rpc::List => {
            params
                .keys()
                .all(|key| matches!(key.as_str(), "_meta" | "cursor"))
                && params.get("cursor").is_none_or(Value::is_string)
        }
        Rpc::Call => {
            params
                .keys()
                .all(|key| matches!(key.as_str(), "_meta" | "name" | "arguments"))
                && params.get("arguments").is_none_or(Value::is_object)
        }
    };
    if !valid_params {
        return Err(Rejection::new(
            StatusCode::BAD_REQUEST,
            Some(&id),
            -32602,
            "Invalid parameters",
        ));
    }
    let mut read = None;
    let mut write = None;
    let mut hidden_write = None;
    if matches!(rpc, Rpc::Call)
        && let Some(Value::Object(mut params)) = body.remove("params")
        && let Some(Value::String(name)) = params.remove("name")
        && let Some(Value::Object(arguments)) = params.remove("arguments")
    {
        read = catalog.resolve(&name, Some(&arguments));
        if read.is_none() {
            match mode {
                Mode::Rw => write = catalog.resolve_write(&name, arguments),
                Mode::Ro => {
                    hidden_write = arguments
                        .get("action")
                        .and_then(Value::as_str)
                        .and_then(|action| catalog.write_action(&name, action));
                }
            }
        }
    }
    Ok(Request {
        id,
        rpc,
        read,
        write,
        hidden_write,
    })
}

fn canonical_name(name: &str, header: &str) -> bool {
    let plain = !name.is_empty()
        && name.trim() == name
        && name.bytes().all(|b| matches!(b, b' '..=b'~'))
        && !(name.starts_with(B64_PREFIX) && name.ends_with(B64_SUFFIX));
    if plain {
        return name == header;
    }
    header
        .strip_prefix(B64_PREFIX)
        .and_then(|s| s.strip_suffix(B64_SUFFIX))
        .is_some_and(|encoded| {
            BASE64_STANDARD
                .decode(encoded)
                .is_ok_and(|decoded| decoded == name.as_bytes())
        })
}

/// Deserialize once without the last-key-wins semantics of a JSON map, at any depth.
struct Unique(Value);

pub(crate) fn strict_json<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, serde_json::Error> {
    let Unique(value) = serde_json::from_slice(bytes)?;
    serde_json::from_value(value)
}

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(UniqueVisitor).map(Unique)
    }
}

struct UniqueVisitor;

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON without duplicate keys")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(Unique(value)) = sequence.next_element()? {
            values.push(value);
        }
        Ok(values.into())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON field"));
            }
            let Unique(value) = map.next_value()?;
            values.insert(key, value);
        }
        Ok(values.into())
    }
}

#[cfg(test)]
mod tests {
    use axum::{body::to_bytes, http::HeaderValue};

    use super::*;
    use crate::catalog::{INSTANCE, Operation};

    fn input(method: &'static str, version: &'static str) -> (HeaderMap, Value) {
        let mut headers = HeaderMap::new();
        headers.insert(VERSION_HEADER, HeaderValue::from_static(version));
        headers.insert(METHOD_HEADER, HeaderValue::from_static(method));
        let body = json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": method,
            "params": {"_meta": {
                "io.modelcontextprotocol/protocolVersion": version,
                "io.modelcontextprotocol/clientInfo": {"name": "fixture", "version": "1"},
                "io.modelcontextprotocol/clientCapabilities": {},
            }},
        });
        (headers, body)
    }

    async fn result(rejection: Rejection, status: StatusCode, code: i32) -> Value {
        let response = rejection.response();
        assert_eq!(response.status(), status);
        let bytes = to_bytes(response.into_body(), MAX_BODY)
            .await
            .expect("protocol error body");
        let value: Value = serde_json::from_slice(&bytes).expect("protocol error JSON");
        assert_eq!(value["error"]["code"], code);
        value
    }

    #[tokio::test]
    async fn refuses_inconsistent_ambiguous_or_legacy_requests() {
        let catalog = Catalog::new(false).expect("read catalog");
        let (mut headers, body) = input("tools/list", VERSION);
        let wire = body.to_string();
        assert!(validate(&catalog, Mode::Ro, &headers, wire.as_bytes()).is_ok());

        headers.append(METHOD_HEADER, HeaderValue::from_static("tools/list"));
        let duplicate = validate(&catalog, Mode::Ro, &headers, wire.as_bytes())
            .expect_err("duplicate method header");
        assert_eq!(
            result(duplicate, StatusCode::BAD_REQUEST, -32020).await["id"],
            42
        );

        let (headers, unsupported) = input("tools/list", "2025-11-25");
        let unsupported = validate(
            &catalog,
            Mode::Ro,
            &headers,
            unsupported.to_string().as_bytes(),
        )
        .expect_err("legacy version");
        let error = result(unsupported, StatusCode::BAD_REQUEST, -32022).await;
        assert_eq!(error["error"]["data"]["supported"], json!([VERSION]));

        let (headers, init) = input("initialize", VERSION);
        let unsupported_method =
            validate(&catalog, Mode::Ro, &headers, init.to_string().as_bytes())
                .expect_err("legacy initialization");
        result(unsupported_method, StatusCode::NOT_FOUND, -32601).await;

        let (headers, _) = input("tools/list", VERSION);
        let duplicate_key = wire.replace(r#""id":42"#, r#""id":42,"\u0069d":43"#);
        result(
            validate(&catalog, Mode::Ro, &headers, duplicate_key.as_bytes())
                .expect_err("duplicate id"),
            StatusCode::BAD_REQUEST,
            -32600,
        )
        .await;
        let duplicate_nested =
            wire.replace(r#""name":"fixture""#, r#""name":"fixture","name":"second""#);
        result(
            validate(&catalog, Mode::Ro, &headers, duplicate_nested.as_bytes())
                .expect_err("duplicate client name"),
            StatusCode::BAD_REQUEST,
            -32600,
        )
        .await;
        let batch = format!("[{wire}]");
        result(
            validate(&catalog, Mode::Ro, &headers, batch.as_bytes()).expect_err("JSON-RPC batch"),
            StatusCode::BAD_REQUEST,
            -32600,
        )
        .await;
    }

    #[tokio::test]
    async fn validates_canonical_name_and_blocks_extra_tool_arguments() {
        let catalog = Catalog::new(false).expect("read catalog");
        let (mut headers, mut body) = input("tools/call", VERSION);
        headers.insert(NAME_HEADER, HeaderValue::from_static(INSTANCE));
        body["params"]["name"] = json!(INSTANCE);
        body["params"]["arguments"] = json!({"action": "current_principal"});
        let valid = validate(&catalog, Mode::Ro, &headers, body.to_string().as_bytes())
            .expect("valid call");
        assert_eq!(
            valid.read.expect("validated read").action().operation,
            Operation::Principal
        );
        body["params"]["arguments"]["subject_id"] = json!(12);
        let rejected = validate(&catalog, Mode::Ro, &headers, body.to_string().as_bytes())
            .expect("valid envelope");
        assert!(rejected.read.is_none());

        let unnecessary = format!("=?base64?{}?=", BASE64_STANDARD.encode(INSTANCE));
        headers.insert(
            NAME_HEADER,
            HeaderValue::from_str(&unnecessary).expect("ASCII encoded name"),
        );
        let mismatch = validate(&catalog, Mode::Ro, &headers, body.to_string().as_bytes())
            .expect_err("noncanonical name header");
        result(mismatch, StatusCode::BAD_REQUEST, -32020).await;

        let unicode_name = "世界";
        let encoded = format!("=?base64?{}?=", BASE64_STANDARD.encode(unicode_name));
        headers.insert(
            NAME_HEADER,
            HeaderValue::from_str(&encoded).expect("ASCII encoded name"),
        );
        body["params"]["name"] = json!(unicode_name);
        let unknown_tool = validate(&catalog, Mode::Ro, &headers, body.to_string().as_bytes())
            .expect("valid canonical encoded name");
        assert!(unknown_tool.read.is_none());
    }

    #[test]
    fn only_rw_validation_constructs_write_calls() {
        let rw_catalog = Catalog::new(true).expect("write catalog");
        let ro_catalog = Catalog::new(false).expect("read catalog");
        let tool = "obsr_source_write";
        let (mut headers, mut body) = input("tools/call", VERSION);
        headers.insert(NAME_HEADER, HeaderValue::from_static(tool));
        body["params"]["name"] = json!(tool);
        body["params"]["arguments"] = json!({
            "action": "put_file", "project": "Project", "package": "Pkg",
            "file": "spec", "if_match": "base", "body": "inline",
        });
        let wire = body.to_string();
        let rw = validate(&rw_catalog, Mode::Rw, &headers, wire.as_bytes()).expect("valid call");
        assert!(rw.write.is_some());
        assert!(rw.hidden_write.is_none());

        body["params"]["arguments"] = json!({"action": "put_file"});
        let incomplete = body.to_string();
        for catalog in [&rw_catalog, &ro_catalog] {
            for wire in [&wire, &incomplete] {
                let ro =
                    validate(catalog, Mode::Ro, &headers, wire.as_bytes()).expect("valid envelope");
                assert!(ro.write.is_none());
                let hidden = ro.hidden_write.expect("hidden action metadata");
                assert_eq!((hidden.tool, hidden.name), (tool, "put_file"));
            }
        }
    }

    #[test]
    fn media_ranges_with_zero_quality_do_not_satisfy_streamable_http() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        headers.append(
            header::ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream;q=0"),
        );
        assert_eq!(
            check_body_headers(&headers),
            Err(StatusCode::NOT_ACCEPTABLE)
        );
        headers.append(
            header::ACCEPT,
            HeaderValue::from_static("text/event-stream;q=0.125"),
        );
        assert_eq!(check_body_headers(&headers), Ok(()));
    }
}
