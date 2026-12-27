//! Loopback HTTPS fixture for the worker's cache object protocol.

use std::{
    collections::{HashMap, hash_map::Entry},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::Result;
use axum::{
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
    response::{IntoResponse as _, Response},
};
use hyper::{body::Bytes, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use obsr_model::types::Sha256;
use obsr_proto::dataplane::REPR_DIGEST;
use obsr_storage_client::{v1::repr_digest_header, worker::CacheClient};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use sha2::{Digest as _, Sha256 as Hasher};
use tokio::{net::TcpListener, task::JoinSet};
use tokio_rustls::TlsAcceptor;
use tokio_util::task::AbortOnDropHandle;

use super::CACHE_LIMIT;

pub(super) const TOKEN: &str = "obsrcap.v1.local-yocto-test-token";
const SSTATE_PREFIX: &str = "/v1/cache/1/sstate/";

pub(super) struct CacheFixture {
    pub(super) origin: String,
    pub(super) client: CacheClient,
    store: Arc<Store>,
    _task: AbortOnDropHandle<()>,
}

#[derive(Clone, PartialEq)]
struct Object {
    bytes: Bytes,
    digest_header: String,
}

impl Object {
    fn new(bytes: Bytes) -> Self {
        let digest =
            Sha256::try_from(hex::encode(Hasher::digest(&bytes))).expect("a hexadecimal SHA-256");
        Self {
            bytes,
            digest_header: repr_digest_header(&digest),
        }
    }
}

struct Store {
    download_path: String,
    download: Object,
    sstate: Mutex<HashMap<String, Object>>,
    download_reads: AtomicUsize,
    deploy_hits: AtomicUsize,
}

impl CacheFixture {
    pub(super) async fn start(download_path: &str, seed: Vec<u8>) -> Result<Self> {
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate()?;
        let cert = ca.self_signed(&ca_key)?;
        let issuer = Issuer::new(ca, ca_key);
        let key = KeyPair::generate()?;
        let leaf = CertificateParams::new(vec!["127.0.0.1".into()])?.signed_by(&key, &issuer)?;
        #[expect(deprecated, reason = "matches the worker's ring TLS provider")]
        let provider = rustls::crypto::ring::default_provider();
        let acceptor = TlsAcceptor::from(Arc::new(
            ServerConfig::builder_with_provider(provider.into())
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(
                    vec![leaf.der().clone()],
                    PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                )?,
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let origin = format!("https://{}", listener.local_addr()?);
        let client = CacheClient::builder(&origin)?
            .ca_pem(cert.pem().as_bytes())
            .connect_timeout(Duration::from_secs(3))
            .read_timeout(Duration::from_secs(5))
            .create_timeout(Duration::from_secs(5))
            .build()?;
        let store = Arc::new(Store {
            download_path: format!("/v1/cache/1/download/{download_path}"),
            download: Object::new(seed.into()),
            sstate: Mutex::new(HashMap::new()),
            download_reads: AtomicUsize::new(0),
            deploy_hits: AtomicUsize::new(0),
        });
        let state = Arc::clone(&store);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    finished = connections.join_next(), if !connections.is_empty() => {
                        finished.expect("pending connection").expect("HTTPS connection task");
                    }
                    incoming = listener.accept() => {
                        let (tcp, _) = incoming.expect("accept fixture connection");
                        let acceptor = acceptor.clone();
                        let state = Arc::clone(&state);
                        connections.spawn(async move {
                            if let Ok(tls) = acceptor.accept(tcp).await {
                                let _ = http1::Builder::new()
                                    .serve_connection(TokioIo::new(tls), service_fn(move |req| {
                                        let state = Arc::clone(&state);
                                        async move {
                                            Ok::<_, std::convert::Infallible>(
                                                state.serve(req.map(Body::new)).await
                                            )
                                        }
                                    }))
                                    .await;
                            }
                        });
                    }
                }
            }
        });
        Ok(Self {
            origin,
            client,
            store,
            _task: AbortOnDropHandle::new(task),
        })
    }

    pub(super) fn deploy_archives(&self) -> usize {
        self.store
            .sstate
            .lock()
            .expect("cache objects")
            .keys()
            .filter(|path| deploy_archive(path))
            .count()
    }

    pub(super) fn deploy_hits(&self) -> usize {
        self.store.deploy_hits.load(Ordering::Relaxed)
    }

    pub(super) fn download_reads(&self) -> usize {
        self.store.download_reads.load(Ordering::Relaxed)
    }
}

impl Store {
    async fn serve(&self, request: Request<Body>) -> Response {
        let (parts, body) = request.into_parts();
        if parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            != Some(TOKEN)
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let path = parts.uri.path();
        let archive = path.starts_with(SSTATE_PREFIX);
        let object = match parts.method {
            Method::GET if path == self.download_path => {
                self.download_reads.fetch_add(1, Ordering::Relaxed);
                Some(self.download.clone())
            }
            Method::GET if archive => {
                let result = self
                    .sstate
                    .lock()
                    .expect("cache objects")
                    .get(path)
                    .cloned();
                if result.is_some() && deploy_archive(path) {
                    self.deploy_hits.fetch_add(1, Ordering::Relaxed);
                }
                result
            }
            Method::PUT if archive => {
                let Ok(bytes) = to_bytes(body, CACHE_LIMIT as usize).await else {
                    return StatusCode::PAYLOAD_TOO_LARGE.into_response();
                };
                let object = Object::new(bytes);
                if !parts
                    .headers
                    .get("content-digest")
                    .is_some_and(|value| value == &object.digest_header)
                    || !parts
                        .headers
                        .get(header::IF_NONE_MATCH)
                        .is_some_and(|value| value == "*")
                {
                    return StatusCode::UNPROCESSABLE_ENTITY.into_response();
                }
                return match self
                    .sstate
                    .lock()
                    .expect("cache objects")
                    .entry(path.to_owned())
                {
                    Entry::Vacant(entry) => {
                        entry.insert(object);
                        StatusCode::CREATED
                    }
                    Entry::Occupied(entry) if entry.get() == &object => StatusCode::NO_CONTENT,
                    Entry::Occupied(_) => StatusCode::CONFLICT,
                }
                .into_response();
            }
            _ => None,
        };
        match object {
            Some(object) => (
                [
                    (
                        header::CONTENT_LENGTH.as_str(),
                        object.bytes.len().to_string(),
                    ),
                    (REPR_DIGEST, object.digest_header),
                ],
                object.bytes,
            )
                .into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }
}

fn deploy_archive(path: &str) -> bool {
    path.contains("obsr-deploy") && path.ends_with("_deploy.tar.zst")
}
