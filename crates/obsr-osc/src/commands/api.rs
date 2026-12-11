use std::env;
use std::io::{self, IsTerminal, Write as _};
use std::process::Stdio;

use anyhow::{Context as _, Result, bail};
use obsr_osc_core::api::RequestBody;
use obsr_osc_core::auth::DeviceFlowUi;
use reqwest::Method;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, stdin, stdout};

use crate::cli::ApiArgs;
use crate::context::Context;
use crate::output::Terminal;

pub(super) async fn run(context: &Context, args: ApiArgs) -> Result<()> {
    let url = context.url(&args.url)?;
    let host = context.host_for(&url);
    let client = context.client(host)?;
    let terminal = Terminal {
        qr: host.is_some_and(|host| host.device_qr),
    };
    let ui = (io::stdin().is_terminal() && io::stderr().is_terminal())
        .then_some(&terminal as &(dyn DeviceFlowUi + Sync));
    let mut method = args.method.map_or(Method::GET, Into::into);
    if args.file.is_some() && method == Method::GET {
        method = Method::PUT;
    }
    let mut headers = HeaderMap::new();
    for [name, value] in args.headers.as_chunks::<2>().0 {
        let name =
            HeaderName::from_bytes(name.as_bytes()).context("invalid request header name")?;
        let mut value = HeaderValue::from_str(value).context("invalid request header value")?;
        value.set_sensitive(true);
        headers.insert(name, value);
    }
    let body = if let Some(data) = args.data {
        RequestBody::bytes(data.into_bytes())
    } else if let Some(file) = args.file {
        RequestBody::File(file)
    } else {
        RequestBody::Empty
    };
    let followup = args.edit.then(|| url.clone());
    let mut response = client.send(method, url, &headers, &body, ui).await?;
    if let Some(url) = followup {
        let file = tempfile::Builder::new()
            .prefix("osc-editor")
            .suffix(".txt")
            .tempfile()?
            .into_temp_path();
        let mut output = tokio::fs::File::create(&file).await?;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            output.write_all(&chunk).await?;
        }
        output.flush().await?;
        drop(output);
        edit(&file).await?;
        response = client
            .send(
                Method::PUT,
                url,
                &headers,
                &RequestBody::File(file.to_path_buf()),
                ui,
            )
            .await?;
    }
    let mut out = stdout();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        out.write_all(&chunk).await?;
    }
    out.flush().await?;
    Ok(())
}

async fn edit(file: &std::path::Path) -> Result<()> {
    let editor = env::var("VISUAL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            env::var("EDITOR")
                .ok()
                .filter(|value| !value.trim().is_empty())
        })
        .unwrap_or_else(|| {
            if cfg!(windows) {
                "notepad".to_owned()
            } else {
                "vi".to_owned()
            }
        });
    let parts = shell_words::split(&editor).context("invalid editor command")?;
    let Some((program, arguments)) = parts.split_first() else {
        bail!("invalid editor command")
    };
    let mut input = BufReader::new(stdin());
    let mut line = String::new();
    loop {
        let before = tokio::fs::metadata(file).await?;
        let status = tokio::process::Command::new(program)
            .args(arguments)
            .arg(file)
            .stdout(editor_stdout()?)
            .kill_on_drop(true)
            .status()
            .await
            .context("could not run editor")?;
        if !status.success() {
            bail!("editor exited with {status}");
        }
        let after = tokio::fs::metadata(file).await?;
        if after.len() != 0
            && (after.len() != before.len() || after.modified()? != before.modified()?)
        {
            return Ok(());
        }
        eprintln!("Log message not specified");
        loop {
            eprint!("a)bort, c)ontinue, e)dit: ");
            io::stderr().flush()?;
            line.clear();
            if input.read_line(&mut line).await? == 0 {
                bail!("aborted.");
            }
            match line.trim() {
                "a" | "A" => bail!("aborted."),
                "c" | "C" => return Ok(()),
                "e" | "E" => break,
                _ => eprintln!("Invalid option."),
            }
        }
    }
}

#[cfg(unix)]
fn editor_stdout() -> io::Result<Stdio> {
    use std::os::fd::AsFd as _;
    Ok(Stdio::from(io::stderr().as_fd().try_clone_to_owned()?))
}

#[cfg(windows)]
fn editor_stdout() -> io::Result<Stdio> {
    use std::os::windows::io::AsHandle as _;
    Ok(Stdio::from(io::stderr().as_handle().try_clone_to_owned()?))
}
