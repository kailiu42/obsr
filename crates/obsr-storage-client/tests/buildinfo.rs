#![cfg(all(feature = "buildinfo", feature = "grpc-server"))]

use std::net::Ipv4Addr;

use obsr_storage_client::buildinfo::proto::build_info_service_server::{
    BuildInfoService, BuildInfoServiceServer,
};
use obsr_storage_client::buildinfo::proto::get_build_info_request::Subject;
use obsr_storage_client::buildinfo::proto::{GetBuildInfoRequest, GetBuildInfoResponse};
use obsr_storage_client::buildinfo::{
    BuildInfoClient, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, MAX_UPLOAD_BYTES,
};
use tokio::{fs, net::TcpListener, sync::oneshot};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Code, Request, Response, Status, transport::Server};

struct BuildInfo;

#[tonic::async_trait]
impl BuildInfoService for BuildInfo {
    async fn get_build_info(
        &self,
        request: Request<GetBuildInfoRequest>,
    ) -> Result<Response<GetBuildInfoResponse>, Status> {
        let authorized = request
            .metadata()
            .get("authorization")
            .is_some_and(|value| value.as_bytes() == b"Bearer rotated");
        if !authorized {
            return Err(Status::unauthenticated("invalid token"));
        }
        let request = request.into_inner();
        let buildinfo_xml = match (request.subject, request.upload) {
            (Some(Subject::RepositoryFlavor(flavor)), Some(upload))
                if flavor.is_empty() && upload.is_empty() =>
            {
                return Err(Status::invalid_argument("no build recipe file found"));
            }
            (Some(Subject::RepositoryFlavor(flavor)), Some(upload))
                if flavor == "flavor"
                    && upload.len() == MAX_UPLOAD_BYTES
                    && upload.first() == Some(&0)
                    && upload.last() == Some(&255) =>
            {
                let detail = "x".repeat(4 * 1024 * 1024);
                format!("<buildinfo><error>{detail}</error></buildinfo>")
            }
            _ => return Err(Status::invalid_argument("unexpected buildinfo request")),
        };
        Ok(Response::new(GetBuildInfoResponse { buildinfo_xml }))
    }
}

#[tokio::test]
async fn buildinfo_rpc_preserves_upload_presence_and_uses_rotated_token() {
    let token_dir = tempfile::tempdir().expect("token directory");
    let token = token_dir.path().join("token");
    fs::write(&token, "stale\n").await.expect("stale token");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener");
    let address = listener.local_addr().expect("loopback address");
    let (shutdown, stop) = oneshot::channel();
    let service = BuildInfoServiceServer::new(BuildInfo)
        .max_decoding_message_size(MAX_REQUEST_BYTES)
        .max_encoding_message_size(MAX_RESPONSE_BYTES);
    let task = tokio::spawn(async move {
        Server::builder()
            .add_service(service)
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async move {
                let _ = stop.await;
            })
            .await
    });
    let client = BuildInfoClient::new(&format!("http://{address}"), token.clone())
        .expect("buildinfo client");
    let empty_upload = GetBuildInfoRequest {
        subject: Some(Subject::RepositoryFlavor(String::new())),
        upload: Some(Vec::new()),
        ..Default::default()
    };
    let stale = client
        .get_build_info(empty_upload.clone())
        .await
        .expect_err("stale token must not authenticate");
    assert_eq!(stale.code(), Code::Unauthenticated);

    let projection = token_dir.path().join("next");
    fs::write(&projection, "rotated\n")
        .await
        .expect("rotated token");
    fs::rename(projection, token)
        .await
        .expect("rotate projection");
    let empty = client
        .get_build_info(empty_upload)
        .await
        .expect_err("present but empty upload must reach the server as POST");
    assert_eq!(empty.code(), Code::InvalidArgument);
    assert_eq!(empty.message(), "no build recipe file found");

    let mut upload = vec![0; MAX_UPLOAD_BYTES];
    upload[MAX_UPLOAD_BYTES - 1] = 255;
    let xml = client
        .get_build_info(GetBuildInfoRequest {
            subject: Some(Subject::RepositoryFlavor("flavor".to_owned())),
            upload: Some(upload),
            ..Default::default()
        })
        .await
        .expect("buildinfo from a maximum-sized upload");
    let detail = xml
        .strip_prefix("<buildinfo><error>")
        .and_then(|xml| xml.strip_suffix("</error></buildinfo>"))
        .expect("buildinfo error element");
    assert_eq!(detail.len(), 4 * 1024 * 1024);
    assert!(detail.bytes().all(|byte| byte == b'x'));

    shutdown.send(()).expect("signal shutdown");
    task.await.expect("server task").expect("server shutdown");
}
