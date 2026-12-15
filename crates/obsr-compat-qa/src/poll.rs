//! Waits for an HTTP step's response to satisfy its XML predicates.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use tokio::time;

use crate::http::{Response, Target};
use crate::scenario::{Poll, Step};
use crate::token::Session;
use crate::xml::{self, Condition};

/// Returns only the final response; provisional responses never reach captures or recordings.
pub(crate) async fn execute(
    target: &mut Target,
    step: &Step,
    directory: &Path,
    variables: &BTreeMap<String, String>,
    tokens: &mut Session<'_>,
) -> Result<Response> {
    if let Some(operation) = &step.token {
        return target.execute_token(step, operation, tokens).await;
    }
    let Some(poll) = step.poll() else {
        return target.execute(step, directory, variables).await;
    };
    run(poll, step.request.method == "HEAD", async || {
        target.execute(step, directory, variables).await
    })
    .await
}

fn predicate<'a>(poll: &Poll<'a>, head: bool) -> Result<impl Fn(&Response) -> Result<bool> + 'a> {
    let status = if head {
        Some(
            poll.until[0]
                .equals
                .as_deref()
                .context("missing HEAD status")?
                .parse::<u16>()?,
        )
    } else {
        None
    };
    let conditions = if head {
        Vec::new()
    } else {
        poll.until
            .iter()
            .map(|condition| Condition::new(&condition.selector, condition.equals.as_deref()))
            .collect::<Result<Vec<_>>>()?
    };
    Ok(move |response: &Response| {
        if let Some(status) = status {
            return Ok(response.status == status);
        }
        let body = response
            .body
            .as_deref()
            .context("polling requires a retained XML response")?;
        xml::conditions_met(body, &conditions).context("evaluating polling conditions")
    })
}

pub(crate) fn check_terminal(step: &Step, response: &Response) -> Result<()> {
    if let Some(poll) = step.poll() {
        let ready = predicate(&poll, step.request.method == "HEAD")?;
        anyhow::ensure!(ready(response)?, "recording does not satisfy until");
    }
    Ok(())
}

async fn run(
    poll: Poll<'_>,
    head: bool,
    mut request: impl AsyncFnMut() -> Result<Response>,
) -> Result<Response> {
    let ready = predicate(&poll, head)?;
    time::timeout(poll.timeout, async {
        loop {
            let response = request().await?;
            if ready(&response)? {
                return Ok(response);
            }
            drop(response);
            time::sleep(poll.interval).await;
        }
    })
    .await
    .with_context(|| format!("polling timed out after {:?}", poll.timeout))?
}

#[cfg(test)]
mod tests {
    use std::future;
    use std::time::Duration;

    use super::*;

    const POLLED_STEP: &str = r#"
kind = "http"
name = "build-results"
identity = "anonymous"
request = { method = "GET", path = "/build/example/_result" }
body = { kind = "xml" }
until = [
    { selector = "//result/@dirty", absent = true },
    { selector = "//result/state", equals = "ready&stable" },
]
timeout = 1
interval = 1
"#;

    fn response(body: &[u8]) -> Response {
        Response {
            status: 200,
            media_type: Some("application/xml".into()),
            headers: BTreeMap::new(),
            md5: String::new(),
            size: body.len() as u64,
            body: Some(body.to_vec()),
        }
    }

    #[tokio::test]
    async fn returns_only_the_response_satisfying_every_condition() -> Result<()> {
        let step: Step = toml::from_str(POLLED_STEP)?;
        let mut poll = step.poll().context("missing polling config")?;
        poll.interval = Duration::from_millis(1);
        let mut responses = [
            br#"<result dirty="false"><state>ready&amp;stable</state></result>"#.as_slice(),
            b"<result><state>ready&amp;stable</state><state>ready&amp;stable</state></result>",
            b"<result><state>ready</state></result>",
            b"<result><state>ready&amp;stable</state><final/></result>",
        ]
        .into_iter();
        let final_response = run(poll, false, async || {
            Ok(response(
                responses.next().context("retried after stable response")?,
            ))
        })
        .await?;
        assert_eq!(
            final_response.body.as_deref(),
            Some(b"<result><state>ready&amp;stable</state><final/></result>".as_slice())
        );
        Ok(())
    }

    #[tokio::test]
    async fn unstable_responses_time_out_during_the_wait_between_requests() -> Result<()> {
        let step: Step = toml::from_str(POLLED_STEP)?;
        let mut poll = step.poll().context("missing polling config")?;
        poll.timeout = Duration::from_millis(20);
        let mut attempts = 0;
        let result = run(poll, false, async || {
            attempts += 1;
            Ok(response(br#"<result dirty="true"/>"#))
        })
        .await;
        let error = result
            .err()
            .context("unstable response must fail polling")?;
        assert!(
            format!("{error:#}").contains("polling timed out"),
            "{error:#}"
        );
        assert_eq!(attempts, 1);
        Ok(())
    }

    #[tokio::test]
    async fn polling_deadline_also_cancels_an_in_flight_request() -> Result<()> {
        let step: Step = toml::from_str(POLLED_STEP)?;
        let mut poll = step.poll().context("missing polling config")?;
        poll.timeout = Duration::from_millis(20);
        let result = run(poll, false, async || {
            future::pending::<Result<Response>>().await
        })
        .await;
        let error = result.err().context("in-flight request must time out")?;
        assert!(
            format!("{error:#}").contains("polling timed out"),
            "{error:#}"
        );
        Ok(())
    }
}
