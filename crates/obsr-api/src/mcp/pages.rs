//! Bounded read envelopes and opaque, request-bound continuation tokens.

use std::{collections::BTreeMap, io};

use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use bytes::Bytes;
use futures_util::StreamExt as _;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::aead::{self, NONCE_LEN, TAG_LEN};

use super::downloads;

const MAX_PARAMS: usize = 16 * 1024;
const MAX_PAGE_INPUT: usize = 4 * 1024 * 1024;
const MAX_TOKEN: usize = 12 * 1024;
const DATA_LIMIT: usize = 64 * 1024;
const RESPONSE_LIMIT: usize = DATA_LIMIT + 4 * 1024;
// The 64 KiB sanitized log can double in size when JSON escapes quotes and backslashes.
const DEV_LOG_RESPONSE_LIMIT: usize = 2 * DATA_LIMIT + 4 * 1024;
const TTL_SECONDS: i64 = 15 * 60;
const VERSION: u8 = 1;
const KEY_ID_LEN: usize = 8;
const HEADER_LEN: usize = 1 + KEY_ID_LEN + NONCE_LEN;
const PAGE_KEYS: [&str; 2] = ["cursor", "page_limit"];
const DOWNLOAD_KEYS: [&str; 4] = ["handle", "offset", "length", "encoding"];

pub(crate) const PIN_HEADER: &str = "x-obsr-mcp-pin";
pub(super) const MAX_PIN: usize = 8 * 1024;
const MAX_VALIDATOR: usize = 256;

pub(super) struct ReadRequest<'a> {
    pub(super) mode: &'a str,
    pub(super) subject_id: i64,
    pub(super) tool: &'a str,
    pub(super) action: &'a str,
    pub(super) params: &'a BTreeMap<String, String>,
    pub(super) trace: Uuid,
}

#[derive(Default)]
pub(super) struct Fetch {
    pub(super) range: Option<String>,
    pub(super) if_match: Option<String>,
    pub(super) pin: Option<String>,
}

impl ReadRequest<'_> {
    pub(super) fn param(&self, key: &str) -> Option<&str> {
        self.params.get(key).map(String::as_str)
    }

    fn binding(&self, purpose: Purpose) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"obsr/mcp/read/v1\0");
        hash.update([purpose as u8]);
        hash.update(self.subject_id.to_be_bytes());
        for value in [self.mode, self.tool, self.action] {
            hash_field(&mut hash, value);
        }
        let transport: &[&str] = match purpose {
            Purpose::Cursor | Purpose::Native => &PAGE_KEYS,
            Purpose::Download => &DOWNLOAD_KEYS,
        };
        for (key, value) in self.params {
            if !transport.contains(&key.as_str()) {
                hash_field(&mut hash, key);
                hash_field(&mut hash, value);
            }
        }
        hash.finalize().into()
    }
}

fn hash_field(hash: &mut Sha256, value: &str) {
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value.as_bytes());
}

#[derive(Clone, Copy)]
enum Purpose {
    Cursor = 1,
    Download = 2,
    Native = 3,
}

#[derive(Debug)]
pub(super) struct Keys(Vec<Key>);

#[derive(Debug)]
struct Key {
    id: [u8; KEY_ID_LEN],
    cipher: aead::Key,
}

#[derive(Serialize, Deserialize)]
struct Token<T> {
    expires: i64,
    state: T,
}

impl Keys {
    pub(super) fn new(raw: &[[u8; 32]]) -> anyhow::Result<Self> {
        anyhow::ensure!(
            (1..=4).contains(&raw.len()),
            "expected one to four MCP cursor keys"
        );
        let mut keys: Vec<Key> = Vec::with_capacity(raw.len());
        for bytes in raw {
            let mut id = [0; KEY_ID_LEN];
            id.copy_from_slice(&Sha256::digest(bytes)[..KEY_ID_LEN]);
            anyhow::ensure!(
                keys.iter().all(|key| key.id != id),
                "duplicate MCP cursor key ID"
            );
            let cipher = aead::Key::new(bytes)
                .map_err(|_| anyhow::anyhow!("could not initialize MCP cursor key"))?;
            keys.push(Key { id, cipher });
        }
        Ok(Self(keys))
    }

    fn seal<T: Serialize>(
        &self,
        request: &ReadRequest<'_>,
        purpose: Purpose,
        state: &T,
        now: i64,
    ) -> Result<String, StatusCode> {
        let internal = StatusCode::INTERNAL_SERVER_ERROR;
        let key = self.0.first().ok_or(internal)?;
        let mut wire = Vec::with_capacity(HEADER_LEN + 256 + TAG_LEN);
        wire.push(VERSION);
        wire.extend_from_slice(&key.id);
        wire.resize(HEADER_LEN, 0);
        serde_json::to_writer(
            &mut wire,
            &Token {
                expires: now + TTL_SECONDS,
                state,
            },
        )
        .map_err(|_| internal)?;
        let (nonce, tag) = key
            .cipher
            .seal(&request.binding(purpose), &mut wire[HEADER_LEN..])
            .map_err(|_| internal)?;
        wire[HEADER_LEN - NONCE_LEN..HEADER_LEN].copy_from_slice(&nonce);
        wire.extend_from_slice(tag.as_ref());
        let encoded = BASE64_URL_SAFE_NO_PAD.encode(wire);
        if encoded.len() > MAX_TOKEN {
            return Err(internal);
        }
        Ok(encoded)
    }

    fn open<T: DeserializeOwned>(
        &self,
        request: &ReadRequest<'_>,
        purpose: Purpose,
        encoded: &str,
        now: i64,
    ) -> Result<Token<T>, StatusCode> {
        let invalid = StatusCode::BAD_REQUEST;
        if encoded.len() > MAX_TOKEN {
            return Err(invalid);
        }
        let mut wire = BASE64_URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| invalid)?;
        let (header, payload) = wire.split_first_chunk_mut::<HEADER_LEN>().ok_or(invalid)?;
        if header[0] != VERSION || payload.len() <= TAG_LEN {
            return Err(invalid);
        }
        let key = self
            .0
            .iter()
            .find(|key| key.id == header[1..1 + KEY_ID_LEN])
            .ok_or(invalid)?;
        let nonce = header[HEADER_LEN - NONCE_LEN..]
            .try_into()
            .map_err(|_| invalid)?;
        let plain = key
            .cipher
            .open(&request.binding(purpose), nonce, payload)
            .map_err(|_| invalid)?;
        let token: Token<T> = serde_json::from_slice(plain).map_err(|_| invalid)?;
        if token.expires <= now {
            return Err(invalid);
        }
        Ok(token)
    }
}

#[derive(Serialize, Deserialize)]
struct Cursor {
    snapshot: [u8; 32],
    position: usize,
}

pub(super) struct NativePage {
    pub(super) status: StatusCode,
    pub(super) data: Value,
    pub(super) boundary: Option<String>,
    pub(super) truncated: bool,
}

impl From<(StatusCode, Value, Option<String>)> for NativePage {
    fn from((status, data, boundary): (StatusCode, Value, Option<String>)) -> Self {
        Self {
            status,
            data,
            boundary,
            truncated: false,
        }
    }
}

pub(super) async fn execute_native<F>(
    request: ReadRequest<'_>,
    keys: &Keys,
    fetch: impl FnOnce(usize, Option<String>) -> F,
) -> Result<Response, StatusCode>
where
    F: Future<Output = Result<NativePage, StatusCode>>,
{
    let invalid = StatusCode::BAD_REQUEST;
    // `offset` is an action-specific log filter for failures, not a download argument.
    if ["handle", "length", "encoding"]
        .iter()
        .any(|key| request.param(key).is_some())
    {
        return Err(invalid);
    }
    let limit = request.param("page_limit").map_or(Ok(25), |raw| {
        raw.parse::<usize>()
            .ok()
            .filter(|n| (1..=100).contains(n))
            .ok_or(invalid)
    })?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let boundary = request
        .param("cursor")
        .map(|encoded| keys.open::<String>(&request, Purpose::Native, encoded, now))
        .transpose()?
        .map(|token| token.state);
    let page = fetch(limit, boundary).await?;
    let next = page
        .boundary
        .map(|boundary| keys.seal(&request, Purpose::Native, &boundary, now))
        .transpose()?;
    let budget = if (request.tool, request.action) == ("obsr_diag_dev_read", "container_log") {
        DEV_LOG_RESPONSE_LIMIT
    } else {
        RESPONSE_LIMIT
    };
    let mut response = bounded_envelope(
        page.data,
        None,
        next.as_deref(),
        page.truncated || next.is_some(),
        request.trace,
        budget,
    )?;
    *response.status_mut() = page.status;
    Ok(response)
}

pub(super) async fn execute<F>(
    request: ReadRequest<'_>,
    keys: &Keys,
    profile: &str,
    fetch: impl FnOnce(Fetch) -> F,
) -> Result<Response, StatusCode>
where
    F: Future<Output = Result<Response, StatusCode>>,
{
    let size = request
        .params
        .iter()
        .map(|(key, value)| key.len() + value.len())
        .sum::<usize>();
    if size > MAX_PARAMS {
        return Err(StatusCode::BAD_REQUEST);
    }
    if !matches!(profile, "page" | "download" | "dynamic") {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let chunk_requested = DOWNLOAD_KEYS
        .iter()
        .any(|key| (profile != "page" || *key != "offset") && request.param(key).is_some());
    let page_requested = PAGE_KEYS.iter().any(|key| request.param(key).is_some());
    if (chunk_requested && page_requested)
        || (chunk_requested && profile == "page")
        || (page_requested && profile == "download")
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if chunk_requested {
        let encoded = request.param("handle").ok_or(StatusCode::BAD_REQUEST)?;
        let token = keys.open(&request, Purpose::Download, encoded, now)?;
        return downloads::chunk(&request, token.state, fetch).await;
    }
    let cursor: Option<Token<Cursor>> = request
        .param("cursor")
        .map(|encoded| keys.open(&request, Purpose::Cursor, encoded, now))
        .transpose()?;
    let response = upstream(fetch(Fetch::default()).await?)?;
    if profile == "download" || profile == "dynamic" && downloads::is_file(&response) {
        if cursor.is_some() {
            return Err(StatusCode::CONFLICT);
        }
        if page_requested {
            return Err(StatusCode::BAD_REQUEST);
        }
        let meta = downloads::metadata(response).await?;
        let id = keys.seal(&request, Purpose::Download, &meta, now)?;
        return envelope(
            downloads::descriptor(&meta, &id),
            Some(meta.etag()),
            None,
            false,
            request.trace,
        );
    }
    page(&request, keys, response, cursor, now).await
}

pub(super) fn upstream(response: Response) -> Result<Response, StatusCode> {
    if response.status().is_success() {
        Ok(response)
    } else if response.status().is_redirection() {
        Err(StatusCode::BAD_GATEWAY)
    } else {
        Err(response.status())
    }
}

pub(super) fn bounded_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)?
        .to_str()
        .ok()
        .filter(|value| !value.is_empty() && value.len() <= MAX_VALIDATOR)
}

pub(super) fn mime(headers: &HeaderMap) -> &str {
    bounded_header(headers, header::CONTENT_TYPE.as_str()).unwrap_or("application/octet-stream")
}

fn media_type(mime: &str) -> &str {
    mime.split_once(';').map_or(mime, |(kind, _)| kind.trim())
}

fn is_json(mime: &str) -> bool {
    let media = media_type(mime);
    media == "application/json" || media.ends_with("+json")
}

pub(super) fn is_text(mime: &str) -> bool {
    let media = media_type(mime);
    media.starts_with("text/")
        || is_json(mime)
        || media == "application/xml"
        || media.ends_with("+xml")
}

async fn page(
    request: &ReadRequest<'_>,
    keys: &Keys,
    response: Response,
    cursor: Option<Token<Cursor>>,
    now: i64,
) -> Result<Response, StatusCode> {
    if response.status() != StatusCode::OK {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let (parts, body) = response.into_parts();
    let bounded = page_body(body).await?;
    let revision = bounded_header(&parts.headers, header::ETAG.as_str());
    let content_type = mime(&parts.headers);
    let mut snapshot = Sha256::new();
    hash_field(&mut snapshot, revision.unwrap_or_default());
    hash_field(&mut snapshot, content_type);
    snapshot.update(&bounded);
    let snapshot: [u8; 32] = snapshot.finalize().into();
    let pos = match cursor {
        Some(cursor) if cursor.state.snapshot != snapshot => return Err(StatusCode::CONFLICT),
        Some(cursor) => cursor.state.position,
        None => 0,
    };
    let limit = |default, maximum| -> Result<usize, StatusCode> {
        request.param("page_limit").map_or(Ok(default), |value| {
            value
                .parse()
                .ok()
                .filter(|n| (1..=maximum).contains(n))
                .ok_or(StatusCode::BAD_REQUEST)
        })
    };
    let continuation = |position| {
        keys.seal(
            request,
            Purpose::Cursor,
            &Cursor { snapshot, position },
            now,
        )
    };
    if is_json(content_type) {
        let mut value: Value =
            serde_json::from_slice(&bounded).map_err(|_| StatusCode::BAD_GATEWAY)?;
        let limit = limit(25, 100)?;
        if let Value::Array(items) = &value {
            let end = json_page_end(items, pos, limit, Budget(DATA_LIMIT - 2))?;
            let next = (end < items.len()).then(|| continuation(end)).transpose()?;
            return envelope(
                &items[pos..end],
                revision,
                next.as_deref(),
                next.is_some(),
                request.trace,
            );
        }
        if let Some(key) = collection_key(request)
            && let Value::Object(object) = &mut value
            && let Some((items, budget)) = wrapped_collection(object, key)?
        {
            let end = json_page_end(items, pos, limit, budget)?;
            let next = (end < items.len()).then(|| continuation(end)).transpose()?;
            items.truncate(end);
            drop(items.drain(..pos));
            return envelope(
                &value,
                revision,
                next.as_deref(),
                next.is_some(),
                request.trace,
            );
        }
        if pos != 0 {
            return Err(StatusCode::CONFLICT);
        }
        envelope(&value, revision, None, false, request.trace)
    } else {
        let text = std::str::from_utf8(&bounded).map_err(|_| StatusCode::BAD_GATEWAY)?;
        let remaining = text.get(pos..).ok_or(StatusCode::BAD_REQUEST)?;
        let limit = limit(16 * 1024, DATA_LIMIT)?;
        let end = pos + text_prefix(remaining, limit)?;
        let next = (end < text.len()).then(|| continuation(end)).transpose()?;
        envelope(
            TextData {
                text: &text[pos..end],
                byte_offset: pos,
                total_known: true,
                total_bytes: text.len(),
            },
            revision,
            next.as_deref(),
            next.is_some(),
            request.trace,
        )
    }
}

fn collection_key(request: &ReadRequest<'_>) -> Option<&'static str> {
    Some(match (request.tool, request.action) {
        ("obsr_source_read", "list_files") => "files",
        // Row codes are positional: every page needs the full target list.
        ("obsr_build_read", "get_project_results") => "rows",
        ("obsr_build_read", "get_project_result_summary") => "targets",
        ("obsr_source_read", "list_revisions")
        | ("obsr_meta_read", "get_project_role_principals" | "get_package_role_principals")
        | ("obsr_yocto_read", "list_yocto_config_revisions" | "list_layer_snapshots") => "items",
        ("obsr_meta_read", "get_project_flags" | "get_package_flags") => "flags",
        ("obsr_yocto_read", "get_layer_tree") => "entries",
        ("obsr_yocto_read", "get_layer_diff") => "changes",
        ("obsr_instance_read", "get_components") => "components",
        ("obsr_resource_read", "get_resource_pools" | "get_resource_statistics") => "pools",
        _ => return None,
    })
}

fn wrapped_collection<'a>(
    object: &'a mut Map<String, Value>,
    collection: &str,
) -> Result<Option<(&'a mut Vec<Value>, Budget)>, StatusCode> {
    if !object.get(collection).is_some_and(Value::is_array) {
        return Ok(None);
    }
    let mut budget = Budget(DATA_LIMIT);
    // Count braces, brackets, one colon per field, and the inter-field commas.
    budget
        .spend(4 + object.len() * 2 - 1)
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    for (key, value) in &*object {
        serde_json::to_writer(&mut budget, key).map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        if key != collection {
            serde_json::to_writer(&mut budget, value).map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        }
    }
    Ok(object
        .get_mut(collection)
        .and_then(Value::as_array_mut)
        .map(|items| (items, budget)))
}

fn json_page_end(
    items: &[Value],
    pos: usize,
    limit: usize,
    mut budget: Budget,
) -> Result<usize, StatusCode> {
    let remaining = items.get(pos..).ok_or(StatusCode::BAD_REQUEST)?;
    let mut count = 0;
    for item in remaining.iter().take(limit) {
        if count > 0 && budget.spend(1).is_err()
            || serde_json::to_writer(&mut budget, item).is_err()
        {
            break;
        }
        count += 1;
    }
    if count == 0 && !remaining.is_empty() {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(pos + count)
}

async fn page_body(body: Body) -> Result<Bytes, StatusCode> {
    let mut stream = body.into_data_stream();
    let read_error = |_| StatusCode::BAD_GATEWAY;
    let Some(first) = stream.next().await.transpose().map_err(read_error)? else {
        return Ok(Bytes::new());
    };
    if first.len() > MAX_PAGE_INPUT {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let Some(second) = stream.next().await.transpose().map_err(read_error)? else {
        return Ok(first);
    };
    if second.len() > MAX_PAGE_INPUT - first.len() {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let mut bytes = Vec::with_capacity(first.len() + second.len());
    bytes.extend_from_slice(&first);
    bytes.extend_from_slice(&second);
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(read_error)?;
        if chunk.len() > MAX_PAGE_INPUT - bytes.len() {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes.into())
}

// Limit both source bytes and their JSON representation; control characters
// may expand into six-byte escapes even though they occupy one source byte.
pub(super) fn text_prefix(text: &str, limit: usize) -> Result<usize, StatusCode> {
    let boundary = text.floor_char_boundary(text.len().min(limit));
    let mut used = 0;
    for (index, ch) in text[..boundary].char_indices() {
        used += match ch {
            '"' | '\\' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t' => 2,
            '\u{0}'..='\u{1f}' => 6,
            _ => ch.len_utf8(),
        };
        if used > DATA_LIMIT {
            return Ok(index);
        }
    }
    if boundary == 0 && !text.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(boundary)
}

#[derive(Serialize)]
struct TextData<'a> {
    text: &'a str,
    byte_offset: usize,
    total_known: bool,
    total_bytes: usize,
}

#[derive(Serialize)]
struct Envelope<'a, T> {
    data: T,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<&'a str>,
    truncated: bool,
    trace_id: &'a str,
}

pub(super) fn envelope(
    data: impl Serialize,
    revision: Option<&str>,
    next_cursor: Option<&str>,
    truncated: bool,
    trace_id: Uuid,
) -> Result<Response, StatusCode> {
    bounded_envelope(
        data,
        revision,
        next_cursor,
        truncated,
        trace_id,
        RESPONSE_LIMIT,
    )
}

fn bounded_envelope(
    data: impl Serialize,
    revision: Option<&str>,
    next_cursor: Option<&str>,
    truncated: bool,
    trace_id: Uuid,
    budget: usize,
) -> Result<Response, StatusCode> {
    let mut bytes = Bounded {
        bytes: Vec::new(),
        budget: Budget(budget),
    };
    let mut trace_buffer = Uuid::encode_buffer();
    serde_json::to_writer(
        &mut bytes,
        &Envelope {
            data,
            revision,
            next_cursor,
            truncated,
            trace_id: trace_id.as_hyphenated().encode_lower(&mut trace_buffer),
        },
    )
    .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    let mut response = Response::new(Body::from(bytes.bytes));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(response)
}

struct Budget(usize);

impl Budget {
    fn spend(&mut self, len: usize) -> io::Result<()> {
        self.0 = self
            .0
            .checked_sub(len)
            .ok_or_else(|| io::Error::other("MCP read byte budget exceeded"))?;
        Ok(())
    }
}

impl io::Write for Budget {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.spend(buf.len())?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Bounded {
    bytes: Vec<u8>,
    budget: Budget,
}

impl io::Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.budget.spend(buf.len())?;
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use axum::{body::to_bytes, response::IntoResponse as _};
    use serde_json::json;

    use super::*;

    fn request(params: &BTreeMap<String, String>) -> ReadRequest<'_> {
        ReadRequest {
            mode: "ro",
            subject_id: 42,
            tool: "obsr_source_read",
            action: "history",
            params,
            trace: Uuid::nil(),
        }
    }

    #[tokio::test]
    async fn native_continuation_is_bound_to_identity_mode_action_and_filter() {
        let keys = Keys::new(&[[1; 32]]).expect("keys");
        let mut params = BTreeMap::from([("arch".into(), "x86_64".into())]);
        let first = execute_native(request(&params), &keys, |limit, boundary| async move {
            assert_eq!(limit, 25);
            assert_eq!(boundary, None);
            Ok((StatusCode::OK, json!({"first": 1}), Some("2".into())).into())
        })
        .await
        .expect("first page");
        let first = data(first).await;
        params.insert(
            "cursor".into(),
            first["next_cursor"].as_str().expect("next cursor").into(),
        );
        params.insert("page_limit".into(), "1".into());
        let next = execute_native(request(&params), &keys, |limit, boundary| async move {
            assert_eq!(limit, 1);
            assert_eq!(boundary.as_deref(), Some("2"));
            Ok((StatusCode::OK, json!({"second": 2}), None).into())
        })
        .await
        .expect("second page");
        assert_eq!(data(next).await["data"]["second"], 2);

        for changed in [
            ReadRequest {
                subject_id: 43,
                ..request(&params)
            },
            ReadRequest {
                mode: "rw",
                ..request(&params)
            },
            ReadRequest {
                action: "directory",
                ..request(&params)
            },
        ] {
            assert_eq!(
                execute_native(changed, &keys, |_, _| async { panic!("must not query") })
                    .await
                    .expect_err("wrong binding"),
                StatusCode::BAD_REQUEST
            );
        }
        params.insert("arch".into(), "aarch64".into());
        assert_eq!(
            execute_native(request(&params), &keys, |_, _| async {
                panic!("must not query")
            })
            .await
            .expect_err("wrong filter"),
            StatusCode::BAD_REQUEST
        );
        params.remove("cursor");
        let expired = keys
            .seal(&request(&params), Purpose::Native, &"2", 0)
            .expect("token");
        params.insert("cursor".into(), expired);
        assert_eq!(
            execute_native(request(&params), &keys, |_, _| async {
                panic!("must not query")
            })
            .await
            .expect_err("expired cursor"),
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn native_does_not_accept_chunk_parameters_or_out_of_range_limits() {
        let keys = Keys::new(&[[1; 32]]).expect("keys");
        for (key, value) in [
            ("handle", "opaque"),
            ("length", "20"),
            ("encoding", "base64"),
            ("page_limit", "0"),
            ("page_limit", "101"),
        ] {
            let params = BTreeMap::from([(key.into(), value.into())]);
            assert_eq!(
                execute_native(request(&params), &keys, |_, _| async {
                    panic!("must not query")
                })
                .await
                .expect_err("invalid pagination"),
                StatusCode::BAD_REQUEST
            );
        }
    }

    #[tokio::test]
    async fn only_dev_logs_allow_json_expansion_of_the_full_log_budget() {
        let keys = Keys::new(&[[1; 32]]).expect("keys");
        let params = BTreeMap::new();
        let fetch = |_, _| async {
            Ok(NativePage {
                status: StatusCode::OK,
                data: json!({"lines": ["\"".repeat(DATA_LIMIT)]}),
                boundary: None,
                truncated: true,
            })
        };
        let log = ReadRequest {
            tool: "obsr_diag_dev_read",
            action: "container_log",
            ..request(&params)
        };
        let response = execute_native(log, &keys, fetch)
            .await
            .expect("serialize full log");
        let body = to_bytes(response.into_body(), DEV_LOG_RESPONSE_LIMIT)
            .await
            .expect("bounded dev log envelope");
        let decoded: Value = serde_json::from_slice(&body).expect("JSON envelope");
        assert_eq!(
            decoded["data"]["lines"][0]
                .as_str()
                .expect("log line")
                .len(),
            DATA_LIMIT
        );
        assert_eq!(decoded["truncated"], true);
        assert!(decoded.get("next_cursor").is_none());
        assert_eq!(
            execute_native(request(&params), &keys, fetch)
                .await
                .expect_err("normal response cap"),
            StatusCode::PAYLOAD_TOO_LARGE,
        );
    }

    fn text(body: impl Into<Body>) -> Response {
        let mut response = Response::new(body.into());
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        response
    }

    async fn data(response: Response) -> Value {
        let body = to_bytes(response.into_body(), RESPONSE_LIMIT)
            .await
            .expect("bounded serialized envelope");
        serde_json::from_slice(&body).expect("JSON envelope")
    }

    async fn read_json(
        keys: &Keys,
        params: &BTreeMap<String, String>,
        tool: &str,
        action: &str,
        body: &Value,
    ) -> Result<Response, StatusCode> {
        let request = ReadRequest {
            tool,
            action,
            ..request(params)
        };
        execute(request, keys, "page", async |_| {
            Ok(axum::Json(body).into_response())
        })
        .await
    }

    #[tokio::test]
    async fn utf8_pages_resume_at_byte_boundaries_and_reject_changed_snapshot() {
        let keys = Keys::new(&[[1; 32]]).expect("keys");
        let mut params = BTreeMap::from([("page_limit".into(), "5".into())]);
        let response = execute(request(&params), &keys, "page", async |_| Ok(text("ab☀éz")))
            .await
            .expect("first page");
        let first = data(response).await;
        assert_eq!(first["data"]["text"], "ab☀");
        assert_eq!(first["data"]["byte_offset"], 0);
        assert_eq!(first["data"]["total_bytes"], 8);
        assert_eq!(first["truncated"], true);
        params.insert(
            "cursor".into(),
            first["next_cursor"].as_str().expect("cursor").into(),
        );
        let response = execute(request(&params), &keys, "page", async |_| Ok(text("ab☀éz")))
            .await
            .expect("second page");
        let second = data(response).await;
        assert_eq!(second["data"]["text"], "éz");
        assert_eq!(second["data"]["byte_offset"], 5);
        assert_eq!(second["truncated"], false);
        assert!(second.get("next_cursor").is_none());
        let stale = execute(request(&params), &keys, "page", async |_| Ok(text("ac☀éz"))).await;
        assert_eq!(stale.err(), Some(StatusCode::CONFLICT));
    }

    #[tokio::test]
    async fn escaped_text_and_upstream_input_have_independent_byte_caps() {
        let keys = Keys::new(&[[1; 32]]).expect("keys");
        let params = BTreeMap::from([("page_limit".into(), DATA_LIMIT.to_string())]);
        let escaped = "\0".repeat(DATA_LIMIT);
        let response = execute(request(&params), &keys, "page", async |_| {
            Ok(text(escaped.clone()))
        })
        .await
        .expect("escaped text fits after truncation");
        let first = data(response).await;
        assert_eq!(
            first["data"]["text"].as_str().expect("text").len(),
            DATA_LIMIT / 6,
        );
        assert_eq!(first["truncated"], true);
        let too_large = execute(request(&params), &keys, "page", async |_| {
            Ok(text(vec![b'x'; MAX_PAGE_INPUT + 1]))
        })
        .await;
        assert_eq!(too_large.err(), Some(StatusCode::PAYLOAD_TOO_LARGE));
    }

    #[tokio::test]
    async fn json_arrays_default_to_25_items_and_resume_without_overlap() {
        let keys = Keys::new(&[[1; 32]]).expect("keys");
        let values: Vec<_> = (0..30).collect();
        let mut params = BTreeMap::new();
        let first = execute(request(&params), &keys, "page", async |_| {
            Ok(axum::Json(&values).into_response())
        })
        .await
        .expect("first page");
        let first = data(first).await;
        assert_eq!(first["data"], serde_json::json!(&values[..25]));
        params.insert(
            "cursor".into(),
            first["next_cursor"].as_str().expect("cursor").into(),
        );
        let last = execute(request(&params), &keys, "page", async |_| {
            Ok(axum::Json(&values).into_response())
        })
        .await
        .expect("last page");
        assert_eq!(data(last).await["data"], serde_json::json!(&values[25..]));
    }

    #[tokio::test]
    async fn file_list_pages_preserve_metadata_and_bind_the_full_snapshot() {
        let keys = Keys::new(&[[1; 32]]).expect("keys");
        let mut params = BTreeMap::from([("page_limit".into(), "1".into())]);
        let read = async |params: &BTreeMap<String, String>, body: &Value| {
            read_json(&keys, params, "obsr_source_read", "list_files", body).await
        };
        let metadata = json!({
            "rev": "3",
            "vrev": "2",
            "srcmd5": "00000000000000000000000000000000",
            "linkinfo": {"project": "upstream", "package": "base"},
        });
        let a = json!({"name": "a", "md5": "11111111111111111111111111111111", "size": 1, "mtime": null});
        let b = json!({"name": "b", "md5": "22222222222222222222222222222222", "size": 2, "mtime": null});
        let mut body = metadata.clone();
        body["files"] = json!([a, b]);
        let first = data(read(&params, &body).await.expect("first page")).await;
        let mut expected = metadata;
        expected["files"] = json!([a]);
        assert_eq!(first["data"], expected);
        assert_eq!(first["truncated"], true);
        params.insert(
            "cursor".into(),
            first["next_cursor"].as_str().expect("cursor").into(),
        );
        let last = data(read(&params, &body).await.expect("last page")).await;
        expected["files"] = json!([b]);
        assert_eq!(last["data"], expected);
        assert_eq!(last["truncated"], false);
        assert!(last.get("next_cursor").is_none());

        let mut changed_item = body.clone();
        changed_item["files"][1]["size"] = json!(3);
        body["linkinfo"]["project"] = json!("other");
        for changed in [&changed_item, &body] {
            assert_eq!(
                read(&params, changed).await.err(),
                Some(StatusCode::CONFLICT)
            );
        }
    }

    #[tokio::test]
    async fn result_matrix_pages_rows_but_summary_pages_targets() {
        let keys = Keys::new(&[[1; 32]]).expect("keys");
        let params = BTreeMap::from([("page_limit".into(), "1".into())]);
        let targets = json!([
            {"repository": "standard", "arch": "x86_64", "state": "published", "details": null, "dirty": false},
            {"repository": "standard", "arch": "aarch64", "state": "building", "details": null, "dirty": true},
        ]);
        let matrix = json!({
            "cursor": "snapshot",
            "targets": targets,
            "rows": [
                {"package": "a", "codes": ["succeeded", "building"], "details": {}},
                {"package": "b", "codes": ["failed", null], "details": {"0": "failed to build"}},
            ],
        });
        let summary = json!({
            "cursor": "snapshot",
            "targets": [
                {"repository": "standard", "arch": "x86_64", "state": "published", "details": null,
                    "dirty": false, "counts": {"succeeded": 1, "failed": 1}},
                {"repository": "standard", "arch": "aarch64", "state": "building", "details": null,
                    "dirty": true, "counts": {"building": 1}},
            ],
        });
        for (action, key, body) in [
            ("get_project_results", "rows", matrix),
            ("get_project_result_summary", "targets", summary),
        ] {
            let page = read_json(&keys, &params, "obsr_build_read", action, &body)
                .await
                .expect("result page");
            let page = data(page).await;
            let first = json!([body[key][0]]);
            let mut expected = body;
            expected[key] = first;
            assert_eq!(page["data"], expected);
            assert_eq!(page["truncated"], true);
            assert!(page["next_cursor"].is_string());
        }
    }

    #[tokio::test]
    async fn wrapped_collection_counts_metadata_and_delimiters_against_data_budget() {
        let keys = Keys::new(&[[1; 32]]).expect("keys");
        let params = BTreeMap::new();
        let row = json!({"package": "example", "codes": ["succeeded"], "details": {}});
        let mut expected = json!({
            "cursor": "snapshot",
            "targets": [{"repository": "standard", "arch": "x86_64", "state": "published",
                "details": "", "dirty": false}],
            "rows": [row],
        });
        let base_size = serde_json::to_vec(&expected).expect("JSON").len();
        let padding = DATA_LIMIT - base_size;
        let details = "\0".repeat(padding / 6) + &"a".repeat(padding % 6);
        expected["targets"][0]["details"] = json!(details);

        let mut body = expected.clone();
        body["rows"] = Value::Array(vec![row; 100]);
        assert!(serde_json::to_vec(&body).expect("JSON").len() > RESPONSE_LIMIT);
        let read = async |body: &Value| {
            read_json(
                &keys,
                &params,
                "obsr_build_read",
                "get_project_results",
                body,
            )
            .await
        };
        let page = data(read(&body).await.expect("one item fits with its metadata")).await;
        assert_eq!(page["data"], expected);
        assert_eq!(page["truncated"], true);

        body["targets"][0]["details"] = json!(details + "a");
        assert_eq!(read(&body).await.err(), Some(StatusCode::PAYLOAD_TOO_LARGE));
    }

    #[tokio::test]
    async fn revisions_and_layer_diff_keep_upstream_pagination_metadata() {
        let keys = Keys::new(&[[1; 32]]).expect("keys");
        let params = BTreeMap::from([("page_limit".into(), "1".into())]);
        for (tool, action, key, mut body) in [
            (
                "obsr_source_read",
                "list_revisions",
                "items",
                json!({"items": [{"rev": 9}, {"rev": 8}], "next_before": 8}),
            ),
            (
                "obsr_yocto_read",
                "get_layer_diff",
                "changes",
                json!({"changes": [{"path": "a", "kind": "added"}, {"path": "b", "kind": "deleted"}],
                    "truncated": false}),
            ),
        ] {
            let response = read_json(&keys, &params, tool, action, &body)
                .await
                .expect("first page");
            body[key].as_array_mut().expect("collection").truncate(1);
            let page = data(response).await;
            assert_eq!(page["data"], body);
            assert_eq!(page["truncated"], true);
            assert!(page["next_cursor"].is_string());
        }
    }

    #[tokio::test]
    async fn unrelated_arrays_and_file_diff_objects_are_not_paged() {
        let keys = Keys::new(&[[1; 32]]).expect("keys");
        let params = BTreeMap::from([("page_limit".into(), "1".into())]);
        for (tool, action, body) in [
            (
                "obsr_instance_read",
                "get_worker_status",
                json!({"waiting": [{"arch": "x86_64", "count": 1}, {"arch": "aarch64", "count": 2}]}),
            ),
            (
                "obsr_yocto_read",
                "get_layer_diff",
                json!({"kind": "text", "patch": "@@ -1 +1 @@\n-old\n+new\n"}),
            ),
        ] {
            let response = read_json(&keys, &params, tool, action, &body)
                .await
                .expect("unpaged object");
            let page = data(response).await;
            assert_eq!(page["data"], body);
            assert_eq!(page["truncated"], false);
            assert!(page.get("next_cursor").is_none());
        }
    }

    #[test]
    fn cursors_bind_purpose_subject_mode_action_tool_and_filter_and_expire() {
        let keys = Keys::new(&[[1; 32]]).expect("keys");
        let rotated = Keys::new(&[[2; 32], [1; 32]]).expect("rotated keys");
        let params = BTreeMap::from([
            ("project".into(), "test".into()),
            ("offset".into(), "0".into()),
        ]);
        let base = request(&params);
        let state = Cursor {
            snapshot: [3; 32],
            position: 1,
        };
        let encoded = keys
            .seal(&base, Purpose::Cursor, &state, 10)
            .expect("sealed cursor");
        let opened = rotated
            .open::<Cursor>(&base, Purpose::Cursor, &encoded, 11)
            .expect("rotation accepts old token");
        assert_eq!(opened.state.position, 1);
        let changed = BTreeMap::from([
            ("project".into(), "another".into()),
            ("offset".into(), "0".into()),
        ]);
        let shifted = BTreeMap::from([
            ("project".into(), "test".into()),
            ("offset".into(), "1".into()),
        ]);
        for alternate in [
            ReadRequest {
                mode: "rw",
                ..request(&params)
            },
            ReadRequest {
                subject_id: 51,
                ..request(&params)
            },
            ReadRequest {
                tool: "obsr_build_read",
                ..request(&params)
            },
            ReadRequest {
                action: "file",
                ..request(&params)
            },
            request(&changed),
            request(&shifted),
        ] {
            assert_eq!(
                keys.open::<Cursor>(&alternate, Purpose::Cursor, &encoded, 11)
                    .err(),
                Some(StatusCode::BAD_REQUEST),
            );
        }
        assert_eq!(
            keys.open::<Cursor>(&base, Purpose::Download, &encoded, 11)
                .err(),
            Some(StatusCode::BAD_REQUEST),
        );
        assert_eq!(
            keys.open::<Cursor>(&base, Purpose::Cursor, &encoded, 10 + TTL_SECONDS)
                .err(),
            Some(StatusCode::BAD_REQUEST),
        );
        let mut tampered = BASE64_URL_SAFE_NO_PAD.decode(encoded).expect("wire");
        tampered[HEADER_LEN] ^= 1;
        let tampered = BASE64_URL_SAFE_NO_PAD.encode(tampered);
        assert_eq!(
            keys.open::<Cursor>(&base, Purpose::Cursor, &tampered, 11)
                .err(),
            Some(StatusCode::BAD_REQUEST),
        );
    }
}
