use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use obsr_bbserv::{Access, Error, Limits, Protocol, Server, SessionAccess};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::task::JoinHandle;

const HASH: &[u8] = b"OEHASHEQUIV 1.1\n\n";
const PR: &[u8] = b"PRSERVICE 1.0\n\n";

fn server(limits: Limits) -> Arc<Server> {
    // None of the framing and admission tests should require storage.
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://127.0.0.1:1/test")
        .expect("pool options");
    Arc::new(Server::new(pool, limits))
}

fn connect(server: &Arc<Server>) -> (BufReader<DuplexStream>, JoinHandle<Result<(), Error>>) {
    connect_with(server, SessionAccess::new(1, Access::ReadOnly))
}

fn connect_with(
    server: &Arc<Server>,
    access: SessionAccess,
) -> (BufReader<DuplexStream>, JoinHandle<Result<(), Error>>) {
    let (client, stream) = tokio::io::duplex(4096);
    let server = Arc::clone(server);
    let task = tokio::spawn(async move { server.serve(stream, access).await });
    (BufReader::new(client), task)
}

async fn send(client: &mut BufReader<DuplexStream>, frame: &[u8]) {
    client.get_mut().write_all(frame).await.expect("send frame");
}

async fn line(client: &mut BufReader<DuplexStream>) -> String {
    let mut line = String::new();
    client.read_line(&mut line).await.expect("read reply");
    line
}

async fn response(client: &mut BufReader<DuplexStream>) -> Value {
    let mut reply: Value = serde_json::from_str(&line(client).await).expect("JSON reply");
    if reply.get("chunk-stream").is_some() {
        let mut body = String::new();
        loop {
            let part = line(client).await;
            if part == "\n" {
                break;
            }
            body.push_str(part.strip_suffix('\n').expect("terminated chunk"));
        }
        reply = serde_json::from_str(&body).expect("chunked JSON reply");
    }
    reply
}

#[tokio::test]
async fn pipelined_chunk_and_stream_transitions_preserve_order() {
    let server = server(Limits::default());
    let (mut client, task) = connect(&server);
    send(&mut client, HASH).await;
    send(
        &mut client,
        b"{\"chunk-stream\":null}\n{\"get-\nstream\":{}}\n\nEND\n\
          {\"exists-stream\":{}}\nEND\n{\"ping\":{}}\n",
    )
    .await;
    assert_eq!(response(&mut client).await, "ok");
    assert_eq!(line(&mut client).await, "ok\n");
    assert_eq!(response(&mut client).await, "ok");
    assert_eq!(line(&mut client).await, "ok\n");
    assert_eq!(response(&mut client).await, json!({"alive": true}));
    assert!(response_after_shutdown(client, task).await.is_ok());
}

#[tokio::test]
async fn extended_handshake_only_acknowledges_requested_headers() {
    let server = server(Limits::default());
    let (mut client, task) = connect(&server);
    send(
        &mut client,
        b"OEHASHEQUIV 1.1\nneeds-headers: true\n\n{\"ping\":{}}\n",
    )
    .await;
    assert_eq!(line(&mut client).await, "\n");
    assert_eq!(response(&mut client).await, json!({"alive": true}));
    assert!(response_after_shutdown(client, task).await.is_ok());

    let (mut client, task) = connect(&server);
    send(
        &mut client,
        b"OEHASHEQUIV 1.1\nneeds-headers: false\n\n{\"ping\":{}}\n",
    )
    .await;
    assert_eq!(response(&mut client).await, json!({"alive": true}));
    assert!(response_after_shutdown(client, task).await.is_ok());
}

#[tokio::test]
async fn both_protocols_reject_out_of_range_commands() {
    let server = server(Limits::default());
    for (header, command) in [
        (HASH, &b"{\"remove\":{}}\n"[..]),
        (PR, &b"{\"import-one\":{}}\n"[..]),
        (PR, &b"{\"get-stream\":{}}\n"[..]),
    ] {
        let (mut client, task) = connect(&server);
        send(&mut client, header).await;
        send(&mut client, command).await;
        assert_eq!(
            response(&mut client).await,
            json!({"invoke-error": {"message": "unsupported command"}})
        );
        assert!(line(&mut client).await.is_empty());
        assert!(matches!(
            task.await.expect("session"),
            Err(Error::Protocol(_))
        ));
    }
}

#[tokio::test]
async fn restricted_sessions_reject_the_other_services_handshake() {
    let server = server(Limits::default());
    for (admitted, hello) in [
        (
            Protocol::Hash,
            &b"PRSERVICE 1.0\n\n{\"is-readonly\":{}}\n"[..],
        ),
        (
            Protocol::Pr,
            &b"OEHASHEQUIV 1.1\nneeds-headers: true\n\n{\"ping\":{}}\n"[..],
        ),
    ] {
        let access = SessionAccess::restricted(1, Access::ReadOnly, vec![], admitted);
        let (mut client, task) = connect_with(&server, access);
        send(&mut client, hello).await;
        assert!(line(&mut client).await.is_empty());
        assert!(matches!(
            task.await.expect("session"),
            Err(Error::Protocol(
                "handshake does not match admitted protocol"
            ))
        ));
    }
}

#[tokio::test]
async fn rejects_invalid_handshakes_and_truncated_messages() {
    let server = server(Limits::default());
    for bad in [
        &b"OEHASHEQUIV 1.0\n\n"[..],
        &b"OEHASHEQUIV 1.2\n\n"[..],
        &b"PRSERVICE 1.1\n\n"[..],
        &b"OEHASHEQUIV 1.1\nheader\n"[..],
        &b"PRSERVICE 1.0\n"[..],
        &b"PRSERVICE 1.0\n\n{\"ping\":"[..],
        &b"OEHASHEQUIV 1.1\n\n{\"chunk-stream\":null}\n{\"ping\":{}}\n"[..],
        &b"OEHASHEQUIV 1.1\n\n{\"chunk-stream\":null}\n{\"chunk-stream\":null}\n\n"[..],
    ] {
        let (mut client, task) = connect(&server);
        send(&mut client, bad).await;
        assert!(matches!(
            response_after_shutdown(client, task).await,
            Err(Error::Protocol(_))
        ));
    }
}

#[tokio::test]
async fn limits_line_assembled_message_and_chunk_count_independently() {
    let server = server(Limits {
        max_line_bytes: NonZeroUsize::new(32).expect("positive"),
        max_message_bytes: NonZeroUsize::new(40).expect("positive"),
        max_chunks: NonZeroUsize::new(2).expect("positive"),
        ..Limits::default()
    });
    for oversized in [
        &b"                                x"[..],
        &b"{\"chunk-stream\":null}\n                       \n                       \n\n"[..],
        &b"{\"chunk-stream\":{}}\n{\n\"ping\"\n:{}}\n\n"[..],
    ] {
        let (mut client, task) = connect(&server);
        send(&mut client, HASH).await;
        send(&mut client, oversized).await;
        assert!(matches!(
            task.await.expect("session"),
            Err(Error::MessageLimit)
        ));
    }
}

#[tokio::test]
async fn large_replies_use_chunk_framing() {
    let server = server(Limits {
        max_line_bytes: NonZeroUsize::new(32).expect("positive"),
        ..Limits::default()
    });
    let (mut client, task) = connect(&server);
    send(&mut client, HASH).await;
    send(&mut client, b"{\"get-stats\":{}}\n").await;
    assert_eq!(line(&mut client).await, "{\"chunk-stream\":null}\n");
    let mut body = String::new();
    loop {
        let part = line(&mut client).await;
        assert!(!part.is_empty() && part.len() <= 33);
        if part == "\n" {
            break;
        }
        body.push_str(part.strip_suffix('\n').expect("terminated chunk"));
    }
    let stats: Value = serde_json::from_str(&body).expect("chunked stats");
    assert_eq!(stats["requests"]["num"], 0);
    assert!(response_after_shutdown(client, task).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn partial_chunks_share_a_deadline_and_timeouts_release_admission() {
    let server = server(Limits {
        max_connections: NonZeroUsize::MIN,
        timeout: Duration::from_secs(4),
        ..Limits::default()
    });
    let (mut client, task) = connect(&server);
    send(&mut client, HASH).await;
    send(&mut client, b"{\"ping\":{}}\n").await;
    assert_eq!(response(&mut client).await, json!({"alive": true}));
    let (_excess_client, excess_task) = connect(&server);
    assert!(matches!(
        excess_task.await.expect("session"),
        Err(Error::ConnectionLimit)
    ));
    send(&mut client, b"{\"chunk-stream\":null}\n{").await;
    tokio::time::advance(Duration::from_secs(2)).await;
    send(&mut client, b"\n\"ping\":{}\n").await;
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(
        task.is_finished(),
        "reading a chunk renewed the message deadline"
    );
    assert!(matches!(task.await.expect("session"), Err(Error::Timeout)));

    // A replacement session can acquire the same permit as soon as it is freed.
    let (mut client, task) = connect(&server);
    send(&mut client, PR).await;
    send(&mut client, b"{\"is-readonly\":{}}\n").await;
    assert_eq!(response(&mut client).await, json!({"readonly": true}));
    assert!(response_after_shutdown(client, task).await.is_ok());

    let (_client, task) = connect(&server);
    assert!(matches!(task.await.expect("session"), Err(Error::Timeout)));
}

async fn response_after_shutdown(
    mut client: BufReader<DuplexStream>,
    task: JoinHandle<Result<(), Error>>,
) -> Result<(), Error> {
    client.get_mut().shutdown().await.expect("signal EOF");
    task.await.expect("session")
}
