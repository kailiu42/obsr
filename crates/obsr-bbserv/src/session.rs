use std::future::Future;
use std::time::Instant;

use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader};
use tokio::time::timeout;

use crate::codec::Framing;
use crate::{CommandError, Error, Limits, Protocol, Server, SessionAccess, hash, pr};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Requests,
    Get,
    Exists,
}

struct Handshake {
    protocol: Protocol,
    needs_headers: Option<bool>,
}

enum StreamRequest<'a> {
    End,
    Get(&'a str, &'a str),
    Exists(&'a str),
}

fn stream_request(mode: Mode, line: &[u8]) -> Result<StreamRequest<'_>, Error> {
    if line == b"END" {
        return Ok(StreamRequest::End);
    }
    let text = std::str::from_utf8(line).map_err(|_| Error::Protocol("invalid stream request"))?;
    match mode {
        Mode::Get => {
            if let Some((method, taskhash)) = text.split_once(' ')
                && hash::stream_token(method)
                && hash::stream_token(taskhash)
            {
                return Ok(StreamRequest::Get(method, taskhash));
            }
        }
        Mode::Exists if hash::stream_token(text) => return Ok(StreamRequest::Exists(text)),
        _ => {}
    }
    Err(Error::Protocol("invalid stream request"))
}

async fn handshake(
    framing: &mut Framing,
    input: &mut (impl AsyncBufRead + Unpin),
    expected: Option<Protocol>,
) -> Result<Option<Handshake>, Error> {
    let protocol = match framing.line(input).await? {
        None => return Ok(None),
        Some(b"OEHASHEQUIV 1.1") => Protocol::Hash,
        Some(b"PRSERVICE 1.0") => Protocol::Pr,
        _ => return Err(Error::Protocol("unsupported handshake")),
    };
    if expected.is_some_and(|expected| protocol != expected) {
        return Err(Error::Protocol(
            "handshake does not match admitted protocol",
        ));
    }
    let needs_headers = match framing.line(input).await? {
        Some(b"") => None,
        Some(line) => {
            let needs_headers = match line.strip_prefix(b"needs-headers:").map(<[u8]>::trim_ascii) {
                Some(b"true") => true,
                Some(b"false") => false,
                _ => return Err(Error::Protocol("unsupported handshake header")),
            };
            if framing.line(input).await? != Some(b"") {
                return Err(Error::Protocol("expected blank handshake terminator"));
            }
            Some(needs_headers)
        }
        None => return Err(Error::Protocol("unfinished handshake")),
    };
    Ok(Some(Handshake {
        protocol,
        needs_headers,
    }))
}

fn command(value: &Value) -> Result<(&str, &Value), Error> {
    value
        .as_object()
        .filter(|map| map.len() == 1)
        .and_then(|map| map.iter().next())
        .map(|(key, args)| (key.as_str(), args))
        .ok_or(Error::Protocol("expected a single command"))
}

fn select_stream(protocol: Protocol, requested: Mode) -> Option<Mode> {
    match (protocol, requested) {
        (Protocol::Hash, Mode::Get | Mode::Exists) => Some(requested),
        _ => None,
    }
}

fn enter(protocol: Protocol, name: &str) -> Option<Mode> {
    let requested = match name {
        "get-stream" => Mode::Get,
        "exists-stream" => Mode::Exists,
        _ => return None,
    };
    select_stream(protocol, requested)
}

pub(crate) async fn serve(
    server: &Server,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    access: SessionAccess,
) -> Result<(), Error> {
    let mut io = BufReader::new(stream);
    let mut framing = Framing::new(server.limits);
    let deadline = server.limits.timeout;
    let exchange_handshake = async {
        let expected = access.scope.as_ref().map(|scope| scope.protocol);
        let hello = handshake(&mut framing, &mut io, expected).await?;
        if hello
            .as_ref()
            .is_some_and(|hello| hello.needs_headers == Some(true))
        {
            // No server extension headers are advertised by OBSR.
            framing.write_line(io.get_mut(), b"").await?;
        }
        Ok::<_, Error>(hello)
    };
    let Some(Handshake {
        protocol,
        needs_headers,
    }) = timeout(deadline, exchange_handshake)
        .await
        .map_err(|_| Error::Timeout)??
    else {
        return Ok(());
    };
    let mut mode = Mode::Requests;
    // An authenticated session must not expose activity from other trust domains.
    let mut stats = hash::Stats::default();
    let mut refresh = hash::Refresh::default();
    loop {
        match mode {
            Mode::Requests => {
                let incoming = timeout(deadline, framing.json(&mut io))
                    .await
                    .map_err(|_| Error::Timeout)?;
                let value = match incoming {
                    Ok(Some(value)) => value,
                    Ok(None) => break,
                    Err(Error::Protocol(message)) => {
                        return reject(&mut framing, io.get_mut(), deadline, message).await;
                    }
                    Err(error) => return Err(error),
                };
                let (name, args) = match command(&value) {
                    Ok(command) => command,
                    Err(Error::Protocol(message)) => {
                        return reject(&mut framing, io.get_mut(), deadline, message).await;
                    }
                    Err(error) => return Err(error),
                };
                let start = Instant::now();
                let response = if let Some(stream_mode) = enter(protocol, name) {
                    mode = stream_mode;
                    Ok(json!("ok"))
                } else if protocol == Protocol::Hash && name == "get-stats" {
                    Ok(stats.response())
                } else {
                    let execute = async {
                        match protocol {
                            Protocol::Hash => {
                                hash::execute(
                                    &server.pool,
                                    &access,
                                    &mut refresh,
                                    needs_headers.is_some(),
                                    name,
                                    args,
                                )
                                .await
                            }
                            Protocol::Pr => pr::execute(&server.pool, &access, name, args).await,
                        }
                    };
                    timeout(deadline, execute)
                        .await
                        .map_err(|_| Error::Timeout)?
                };
                if protocol == Protocol::Hash {
                    stats.record(start.elapsed().as_secs_f64());
                }
                match response {
                    Ok(response) => {
                        timeout(deadline, framing.write_json(io.get_mut(), &response))
                            .await
                            .map_err(|_| Error::Timeout)??;
                    }
                    Err(CommandError::Storage(error)) => return Err(Error::Storage(error)),
                    Err(CommandError::Unsupported) => {
                        return reject(&mut framing, io.get_mut(), deadline, "unsupported command")
                            .await;
                    }
                    Err(CommandError::Invalid(message)) => {
                        return reject(&mut framing, io.get_mut(), deadline, message).await;
                    }
                }
            }
            Mode::Get | Mode::Exists => {
                let Some(line) = timeout(deadline, framing.line(&mut io))
                    .await
                    .map_err(|_| Error::Timeout)??
                else {
                    break;
                };
                let unihash;
                let response: &[u8] = match stream_request(mode, line)? {
                    StreamRequest::End => {
                        mode = Mode::Requests;
                        b"ok".as_slice()
                    }
                    StreamRequest::Get(method, taskhash) => {
                        unihash = timed_query(
                            deadline,
                            hash::get(&server.pool, &access, &mut refresh, method, taskhash),
                        )
                        .await?;
                        let value = unihash.as_deref().unwrap_or_default();
                        if !value.is_empty() && !hash::stream_token(value) {
                            return Err(Error::Protocol("invalid stored unihash"));
                        }
                        value.as_bytes()
                    }
                    StreamRequest::Exists(unihash) => {
                        if timed_query(deadline, hash::exists(&server.pool, &access, unihash))
                            .await?
                        {
                            b"true"
                        } else {
                            b"false"
                        }
                    }
                };
                timeout(deadline, framing.write_line(io.get_mut(), response))
                    .await
                    .map_err(|_| Error::Timeout)??;
            }
        }
        // Request replies and END flush immediately; stream hits otherwise batch.
        if mode == Mode::Requests || refresh.is_full() {
            timed_query(deadline, refresh.flush(&server.pool, &access)).await?;
        }
    }
    timed_query(deadline, refresh.flush(&server.pool, &access)).await
}

async fn timed_query<T>(
    deadline: std::time::Duration,
    query: impl Future<Output = Result<T, CommandError>>,
) -> Result<T, Error> {
    timeout(deadline, query)
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|error| match error {
            CommandError::Storage(error) => Error::Storage(error),
            CommandError::Invalid(message) => Error::Protocol(message),
            CommandError::Unsupported => Error::Protocol("unsupported stream query"),
        })
}

async fn reject(
    framing: &mut Framing,
    output: &mut (impl AsyncWrite + Unpin),
    deadline: std::time::Duration,
    message: &'static str,
) -> Result<(), Error> {
    let response = json!({"invoke-error": {"message": message}});
    timeout(deadline, framing.write_json(output, &response))
        .await
        .map_err(|_| Error::Timeout)??;
    Err(Error::Protocol(message))
}

pub(crate) fn fuzz(mut data: &[u8]) {
    // Slice-backed AsyncBufRead never suspends or needs an executor.
    let drive = async {
        let mut framing = Framing::new(Limits::default());
        let Ok(Some(Handshake { protocol, .. })) = handshake(&mut framing, &mut data, None).await
        else {
            return;
        };
        let mut mode = Mode::Requests;
        loop {
            match mode {
                Mode::Requests => {
                    let Ok(Some(message)) = framing.json(&mut data).await else {
                        break;
                    };
                    let Ok((name, _)) = command(&message) else {
                        break;
                    };
                    if let Some(next) = enter(protocol, name) {
                        mode = next;
                    }
                }
                Mode::Get | Mode::Exists => {
                    let Ok(Some(line)) = framing.line(&mut data).await else {
                        break;
                    };
                    match stream_request(mode, line) {
                        Ok(StreamRequest::End) => mode = Mode::Requests,
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
        }
    };
    let mut drive = std::pin::pin!(drive);
    let _ = drive
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
}

#[cfg(kani)]
#[kani::proof]
fn only_hash_sessions_can_enter_stream_modes() {
    let is_hash: bool = kani::any();
    let choice: u8 = kani::any();
    kani::assume(choice < 3);
    let requested = match choice {
        0 => Mode::Requests,
        1 => Mode::Get,
        _ => Mode::Exists,
    };
    let protocol = if is_hash {
        Protocol::Hash
    } else {
        Protocol::Pr
    };
    let mode = select_stream(protocol, requested);
    if is_hash && choice != 0 {
        assert!(mode == Some(requested));
    } else {
        assert!(mode.is_none());
    }
}
