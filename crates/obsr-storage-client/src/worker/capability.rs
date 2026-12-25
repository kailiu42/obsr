use obsr_proto::capability::CapabilityToken;
use reqwest::{
    Client, RequestBuilder, Response, StatusCode,
    header::{AUTHORIZATION, HeaderValue},
};
use tokio::sync::watch;

use super::{DataPlaneError, WorkerDataPlane};

pub(super) fn authorization(token: &CapabilityToken) -> Result<HeaderValue, DataPlaneError> {
    let mut value = HeaderValue::from_str(&format!("Bearer {}", token.as_str()))
        .map_err(|_| DataPlaneError::Unauthorized)?;
    value.set_sensitive(true);
    Ok(value)
}

/// Supplies the latest job capability, including renewals between chunks.
pub trait CapabilitySource: Send + Sync {
    fn current(&self) -> CapabilityToken;
}

impl CapabilitySource for CapabilityToken {
    fn current(&self) -> CapabilityToken {
        self.clone()
    }
}

impl CapabilitySource for watch::Receiver<CapabilityToken> {
    fn current(&self) -> CapabilityToken {
        self.borrow().clone()
    }
}

impl<F: Fn() -> CapabilityToken + Send + Sync> CapabilitySource for F {
    fn current(&self) -> CapabilityToken {
        self()
    }
}

impl WorkerDataPlane {
    pub(super) async fn send(
        &self,
        request: RequestBuilder,
        cap: &impl CapabilitySource,
        requests: &mut u64,
    ) -> Result<Response, DataPlaneError> {
        self.send_with(&self.client, request, cap, requests).await
    }

    pub(super) async fn send_with(
        &self,
        client: &Client,
        request: RequestBuilder,
        cap: &impl CapabilitySource,
        requests: &mut u64,
    ) -> Result<Response, DataPlaneError> {
        let request = request.build()?;
        self.trusted.check(request.url())?;
        let mut token = cap.current();
        let mut renewed_once = false;
        loop {
            // All bodies are buffered chunks; cloning shares the underlying bytes.
            let mut next = request.try_clone().ok_or(DataPlaneError::Protocol)?;
            next.headers_mut()
                .insert(AUTHORIZATION, authorization(&token)?);
            *requests = requests.checked_add(1).ok_or(DataPlaneError::Protocol)?;
            let response = client.execute(next).await?;
            if renewed_once || response.status() != StatusCode::UNAUTHORIZED {
                return Ok(response);
            }
            let renewed = cap.current();
            if renewed == token {
                return Err(DataPlaneError::Unauthorized);
            }
            token = renewed;
            renewed_once = true;
        }
    }
}
