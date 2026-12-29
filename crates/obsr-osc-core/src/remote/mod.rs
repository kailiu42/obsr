//! Transport shared by typed OBS command endpoints.

pub mod attribute;
pub mod build;
pub mod check;
pub mod collaboration;
pub(crate) mod commit;
pub mod person;
pub mod scc_policy;
pub mod search;
pub mod service;
pub mod source;
pub mod token;
pub mod yocto;

use reqwest::header::HeaderMap;
use reqwest::{Method, Response};
use url::Url;

use crate::api::{ApiClient, ApiError, ApiUrl, QueryValue, RequestBody};
use crate::auth::DeviceFlowUi;

/// Issues OBS requests below one configured API URL.
pub struct Remote<'a> {
    client: &'a ApiClient,
    base: ApiUrl,
    ui: Option<&'a (dyn DeviceFlowUi + Sync)>,
}

impl std::fmt::Debug for Remote<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Remote")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl<'a> Remote<'a> {
    /// Bind calls to an API base so relative endpoints inherit its path prefix.
    ///
    /// # Errors
    ///
    /// Returns an error if `base` is not an OBS HTTP(S) base URL.
    pub fn new(client: &'a ApiClient, base: &Url) -> Result<Self, ApiError> {
        Ok(Self {
            client,
            base: ApiUrl::new(base.clone())?,
            ui: None,
        })
    }

    /// Enable interactive device authentication when the caller has a terminal.
    #[must_use]
    pub fn with_ui(mut self, ui: Option<&'a (dyn DeviceFlowUi + Sync)>) -> Self {
        self.ui = ui;
        self
    }

    /// Send an OBS endpoint request with the standard XML media types.
    ///
    /// # Errors
    ///
    /// Returns transport, authentication, and non-success HTTP responses as errors.
    pub async fn send(
        &self,
        method: Method,
        path: &[&str],
        query: &[(&str, QueryValue<'_>)],
        body: RequestBody,
    ) -> Result<Response, ApiError> {
        let url = self.base.join(path, query)?;
        self.client
            .send(method, url, &HeaderMap::new(), &body, self.ui)
            .await
    }
}
