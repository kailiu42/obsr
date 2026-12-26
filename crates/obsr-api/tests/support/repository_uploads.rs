use std::sync::Mutex;

use futures_util::{StreamExt, future::BoxFuture};
use obsr_api::{RepositoryUploadError, RepositoryUploads};
use obsr_backend::{
    BackendErrorKind, RepositoryChange, RepositoryUploadOptions, RepositoryUploadSet,
    RepositoryVersion, UploadStream,
};
use obsr_model::types::{FileName, Prpa};
use tokio::sync::Notify;

#[derive(Debug, PartialEq, Eq)]
pub enum Write {
    Put(String, String, RepositoryUploadOptions, Vec<u8>),
    Delete(String, String),
}

#[derive(Default)]
pub struct FakeRepositoryUploads {
    pub first_chunk: Notify,
    pub writes: Mutex<Vec<Write>>,
    pub failure: Mutex<Option<(BackendErrorKind, String)>>,
}

impl FakeRepositoryUploads {
    fn record(&self, write: Write) -> Result<(), RepositoryUploadError> {
        self.writes.lock().expect("writes").push(write);
        if let Some((kind, detail)) = self.failure.lock().expect("failure").take() {
            return Err(RepositoryUploadError::Kind { kind, detail });
        }
        Ok(())
    }
}

impl RepositoryUploads for FakeRepositoryUploads {
    fn snapshot<'a>(
        &'a self,
        _: &'a Prpa,
    ) -> BoxFuture<'a, Result<RepositoryUploadSet, RepositoryUploadError>> {
        Box::pin(async { Err(unavailable()) })
    }

    fn put<'a>(
        &'a self,
        prpa: &'a Prpa,
        file: &'a FileName,
        mut body: UploadStream,
        options: RepositoryUploadOptions,
    ) -> BoxFuture<'a, Result<(), RepositoryUploadError>> {
        Box::pin(async move {
            let mut bytes = Vec::new();
            while let Some(chunk) = body.next().await {
                let chunk = chunk.expect("read request body");
                if bytes.is_empty() {
                    self.first_chunk.notify_one();
                }
                bytes.extend_from_slice(&chunk);
            }
            self.record(Write::Put(
                prpa.to_string(),
                file.to_string(),
                options,
                bytes,
            ))
        })
    }

    fn delete<'a>(
        &'a self,
        prpa: &'a Prpa,
        file: &'a FileName,
    ) -> BoxFuture<'a, Result<(), RepositoryUploadError>> {
        Box::pin(async move { self.record(Write::Delete(prpa.to_string(), file.to_string())) })
    }

    fn put_if<'a>(
        &'a self,
        _: &'a Prpa,
        _: &'a FileName,
        _: UploadStream,
        _: RepositoryUploadOptions,
        _: RepositoryVersion,
    ) -> BoxFuture<'a, Result<RepositoryChange, RepositoryUploadError>> {
        Box::pin(async { Err(unavailable()) })
    }

    fn delete_if<'a>(
        &'a self,
        _: &'a Prpa,
        _: &'a FileName,
        _: RepositoryVersion,
    ) -> BoxFuture<'a, Result<RepositoryChange, RepositoryUploadError>> {
        Box::pin(async { Err(unavailable()) })
    }
}

fn unavailable() -> RepositoryUploadError {
    // Conditional storage is covered against a repository shard in MCP tests.
    RepositoryUploadError::Kind {
        kind: BackendErrorKind::Unavailable,
        detail: String::new(),
    }
}
