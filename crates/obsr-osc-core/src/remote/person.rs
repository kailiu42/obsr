//! User and group profiles on an OBS origin.

use obsr_model::xml::{Group, Person};

use super::Remote;
use super::source::{MetaRead, MetaTarget};
use crate::api::{ApiClient, ApiError};

impl Remote<'_> {
    /// Retrieve the person with this login.
    ///
    /// # Errors
    ///
    /// Returns request or profile decoding errors.
    pub async fn person(&self, login: &str) -> Result<Person, ApiError> {
        let response = self
            .meta_get(MetaTarget::User(login), MetaRead::default())
            .await?;
        ApiClient::decode_xml(response).await
    }

    /// Retrieve the group with this title.
    ///
    /// # Errors
    ///
    /// Returns request or profile decoding errors.
    pub async fn group(&self, title: &str) -> Result<Group, ApiError> {
        let response = self
            .meta_get(MetaTarget::Group(title), MetaRead::default())
            .await?;
        ApiClient::decode_xml(response).await
    }
}
