use std::{borrow::Cow, fmt, marker::PhantomData};

use hyper::{Method, StatusCode, Uri, body::Bytes, header::HeaderValue};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};
use url::Url;

use crate::{Error, intercept::canonical_path};

pub(crate) const BATCH_REQUEST_BYTES: usize = 128 << 10;
pub(crate) const BATCH_RESPONSE_BYTES: usize = 1 << 20;
pub(crate) const LFS_MEDIA_TYPE: HeaderValue =
    HeaderValue::from_static("application/vnd.git-lfs+json");
const MAX_OBJECTS: usize = 1_000;

#[derive(Default)]
pub(crate) struct BridgeRoute {
    pub(crate) repository: Option<Repository>,
    pub(crate) assets: bool,
}

pub(crate) struct Repository {
    path: String,
    lfs_path: Option<String>,
    authorization: Option<HeaderValue>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BridgeRequest {
    Git,
    LfsBatch,
    LfsObject,
    Asset,
}

impl Repository {
    pub(crate) fn new(url: &Url, authorization: Option<String>, lfs: bool) -> Result<Self, Error> {
        let path = url.path().strip_suffix('/').unwrap_or(url.path());
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || path.is_empty()
            || path == "/"
            || canonical_path(path).as_deref() != Some(path)
        {
            return Err(Error::InvalidSession);
        }
        let authorization = authorization
            .map(|value| {
                let mut header = HeaderValue::try_from(value).map_err(|_| Error::InvalidSession)?;
                if header.is_empty() {
                    return Err(Error::InvalidSession);
                }
                header.set_sensitive(true);
                Ok(header)
            })
            .transpose()?;
        Ok(Self {
            path: path.to_owned(),
            lfs_path: lfs.then(|| {
                if path.ends_with(".git") {
                    path.to_owned()
                } else {
                    format!("{path}.git")
                }
            }),
            authorization,
        })
    }

    fn request(&self, method: &Method, uri: &Uri) -> Option<BridgeRequest> {
        let query = uri.query();
        let path = uri.path();
        let read = matches!(*method, Method::GET | Method::HEAD);
        let post = method == Method::POST;
        match path.strip_prefix(&self.path) {
            Some("/info/refs") if read && query == Some("service=git-upload-pack") => {
                return Some(BridgeRequest::Git);
            }
            Some("/git-upload-pack") if post && query.is_none() => {
                return Some(BridgeRequest::Git);
            }
            _ => {}
        }

        // Git LFS derives this path from the clone URL, appending .git when absent.
        let path = path.strip_prefix(self.lfs_path.as_deref()?)?;
        if query.is_some() {
            return None;
        }
        if post && path == "/info/lfs/objects/batch" {
            return Some(BridgeRequest::LfsBatch);
        }
        let oid = path
            .strip_prefix("/info/lfs/objects/")
            .or_else(|| path.strip_prefix("/gitlab-lfs/objects/"))?;
        (read && valid_oid(oid)).then_some(BridgeRequest::LfsObject)
    }
}

impl BridgeRoute {
    pub(crate) fn authorize(
        &self,
        method: &Method,
        uri: &Uri,
    ) -> Option<(BridgeRequest, Option<&HeaderValue>)> {
        if let Some(repository) = &self.repository
            && let Some(kind) = repository.request(method, uri)
        {
            return Some((kind, repository.authorization.as_ref()));
        }
        if self.assets
            && matches!(*method, Method::GET | Method::HEAD)
            && safe_asset_path(uri.path()).is_some_and(|path| {
                !git_route(&path, self.repository.is_some())
                    && !self.repository.as_ref().is_some_and(|repo| {
                        path.strip_prefix(&repo.path).is_some_and(|suffix| {
                            suffix == "/HEAD" || suffix.starts_with("/objects/")
                        })
                    })
            })
        {
            return Some((BridgeRequest::Asset, None));
        }
        None
    }
}

fn safe_asset_path(path: &str) -> Option<Cow<'_, str>> {
    let unambiguous = |byte: u8| !byte.is_ascii_control() && !matches!(byte, b'\\' | b';');
    if !path.starts_with('/') || !path.bytes().all(unambiguous) {
        return None;
    }
    let decoded = if path.as_bytes().contains(&b'%') {
        let mut decoded = Vec::with_capacity(path.len());
        let mut input = path.as_bytes();
        while let Some((&byte, rest)) = input.split_first() {
            input = rest;
            if byte == b'%' {
                let mut escaped = [0];
                hex::decode_to_slice(input.get(..2)?, &mut escaped).ok()?;
                if !unambiguous(escaped[0]) || matches!(escaped[0], b'/' | b'?' | b'#' | b'%') {
                    return None;
                }
                decoded.push(escaped[0]);
                input = &input[2..];
            } else {
                decoded.push(byte);
            }
        }
        Cow::Owned(String::from_utf8(decoded).ok()?)
    } else {
        Cow::Borrowed(path)
    };
    (!decoded.contains("//") && !decoded.split('/').any(|part| matches!(part, "." | "..")))
        .then_some(decoded)
}

fn git_route(path: &str, repository_origin: bool) -> bool {
    // The asset grant must not act as a less restrictive alternate Git route.
    let mut previous = "";
    for part in path.split('/') {
        if ["git-receive-pack", "git-upload-pack"]
            .iter()
            .any(|name| part.eq_ignore_ascii_case(name))
            || previous.eq_ignore_ascii_case("info")
                && (part.eq_ignore_ascii_case("refs")
                    || repository_origin && part.eq_ignore_ascii_case("lfs"))
            || repository_origin && part.eq_ignore_ascii_case("gitlab-lfs")
            || previous.ends_with(".git")
                && (part.eq_ignore_ascii_case("HEAD") || part.eq_ignore_ascii_case("objects"))
        {
            return true;
        }
        previous = part;
    }
    false
}

fn valid_oid(oid: &str) -> bool {
    oid.len() == 64
        && oid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Operation {
    Download,
}

// Serde's derived struct deserializer also accepts positional sequences.
// LFS request structures must be JSON objects with explicit field names.
#[derive(Serialize)]
#[serde(transparent)]
struct JsonObject<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for JsonObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = JsonObject<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(JsonObject)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchRequest {
    #[serde(rename = "operation")]
    _operation: Operation,
    transfers: Option<Vec<String>>,
    #[serde(rename = "ref")]
    reference: Option<JsonObject<Reference>>,
    hash_algo: Option<String>,
    objects: Vec<JsonObject<Object>>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    name: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Object {
    oid: String,
    size: u64,
}

#[derive(Serialize)]
struct DownloadBatch {
    operation: &'static str,
    transfers: [&'static str; 1],
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    reference: Option<JsonObject<Reference>>,
    hash_algo: &'static str,
    objects: Vec<JsonObject<Object>>,
}

pub(crate) fn rebuild_batch(body: &[u8]) -> Result<Bytes, StatusCode> {
    let invalid = StatusCode::BAD_REQUEST;
    let JsonObject(batch) =
        serde_json::from_slice::<JsonObject<BatchRequest>>(body).map_err(|_| invalid)?;
    if batch.objects.is_empty()
        || batch.objects.len() > MAX_OBJECTS
        || batch
            .objects
            .iter()
            .any(|JsonObject(object)| !valid_oid(&object.oid) || object.size > i64::MAX as u64)
        || batch.hash_algo.is_some_and(|algo| algo != "sha256")
        || batch.transfers.is_some_and(|transfers| {
            transfers.len() > 16
                || !transfers.iter().any(|transfer| transfer == "basic")
                || transfers.iter().any(|transfer| {
                    transfer.is_empty()
                        || transfer.len() > 64
                        || !transfer
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                })
        })
    {
        return Err(invalid);
    }
    let reference = batch.reference.filter(|JsonObject(reference)| {
        reference.name.as_ref().is_some_and(|name| !name.is_empty())
    });
    if reference
        .as_ref()
        .and_then(|JsonObject(reference)| reference.name.as_deref())
        .is_some_and(|name| name.len() > 1024 || name.bytes().any(|byte| byte.is_ascii_control()))
    {
        return Err(invalid);
    }
    serde_json::to_vec(&DownloadBatch {
        operation: "download",
        transfers: ["basic"],
        reference,
        hash_algo: "sha256",
        objects: batch.objects,
    })
    .map(Bytes::from)
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Transfer {
    Basic,
}

#[derive(Deserialize, Serialize)]
struct BatchResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    transfer: Option<Transfer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hash_algo: Option<String>,
    objects: Vec<DownloadObject>,
}

#[derive(Deserialize, Serialize)]
struct DownloadObject {
    oid: String,
    size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    actions: Option<DownloadActions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<ObjectError>,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    authenticated: Option<bool>,
}

#[derive(Deserialize, Serialize)]
struct DownloadActions {
    download: DownloadAction,
}

#[derive(Deserialize, Serialize)]
struct DownloadAction {
    href: String,
    // Omit action headers: some servers echo the upstream Authorization there.
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_in: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct ObjectError {
    code: u16,
    message: String,
}

pub(crate) fn sanitize_batch_response(body: &[u8]) -> Result<Bytes, StatusCode> {
    let invalid = StatusCode::BAD_GATEWAY;
    let mut response: BatchResponse = serde_json::from_slice(body).map_err(|_| invalid)?;
    for object in &mut response.objects {
        if object.actions.is_some() {
            // Only the proxy may attach credentials, after authorizing the GET.
            object.authenticated = Some(true);
        }
    }
    serde_json::to_vec(&response)
        .map(Bytes::from)
        .map_err(|_| invalid)
}
