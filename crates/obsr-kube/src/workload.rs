use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use crate::{Client, Error, decode};

/// Request strict API schema validation when creating objects.
pub const STRICT_CREATE: &[(&str, &str)] = &[("fieldValidation", "Strict")];

impl Client {
    /// Exercise server-side create admission without persisting an object.
    ///
    /// # Errors
    /// Returns API, validation, or response decoding errors.
    pub async fn dry_run_create(&self, path: &str, body: &Value) -> Result<Value, Error> {
        let query = &[("fieldValidation", "Strict"), ("dryRun", "All")];
        decode(
            self.request(Method::POST, path, query, Some(body), None)
                .await?,
        )
        .await
    }

    /// Issue an idempotent foreground delete fenced to an object's UID.
    /// Returns `false` if the object was already absent.
    ///
    /// # Errors
    /// Returns API errors other than an already absent object.
    pub async fn delete_foreground(
        &self,
        path: &str,
        uid: &str,
        grace_period_seconds: u64,
    ) -> Result<bool, Error> {
        let options = json!({
            "apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": uid},
            "propagationPolicy": "Foreground", "gracePeriodSeconds": grace_period_seconds,
        });
        match self
            .request(Method::DELETE, path, &[], Some(&options), None)
            .await
        {
            Ok(_) => Ok(true),
            Err(Error::Status(StatusCode::NOT_FOUND)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Evaluate a resource permission of the current service account.
    ///
    /// # Errors
    /// Returns an API or response decoding error. A review with an evaluation
    /// error is treated as denied.
    pub async fn access_review(
        &self,
        namespace: &str,
        group: &str,
        resource: &str,
        verb: &str,
    ) -> Result<bool, Error> {
        let (resource, subresource) = resource.split_once('/').unwrap_or((resource, ""));
        let mut review = json!({
            "apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
            "spec": {"resourceAttributes": {
                "namespace": namespace, "verb": verb, "group": group,
                "resource": resource
            }}
        });
        if !subresource.is_empty() {
            review["spec"]["resourceAttributes"]["subresource"] = json!(subresource);
        }
        let path = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews";
        let response = decode(
            self.request(Method::POST, path, &[], Some(&review), None)
                .await?,
        )
        .await?;
        if response["status"]["evaluationError"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
        {
            return Ok(false);
        }
        Ok(response["status"]["allowed"] == true)
    }

    /// Fetch a cluster RuntimeClass.
    ///
    /// # Errors
    /// Returns API or response decoding errors.
    pub async fn runtime_class(&self, name: &str) -> Result<Value, Error> {
        self.get(&format!("/apis/node.k8s.io/v1/runtimeclasses/{name}"))
            .await
    }

    /// Fetch a validating admission policy.
    ///
    /// # Errors
    /// Returns API or response decoding errors.
    pub async fn admission_policy(&self, name: &str) -> Result<Value, Error> {
        self.get(&format!(
            "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/{name}"
        ))
        .await
    }

    /// Fetch a validating admission policy binding.
    ///
    /// # Errors
    /// Returns API or response decoding errors.
    pub async fn admission_binding(&self, name: &str) -> Result<Value, Error> {
        self.get(&format!(
            "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/{name}"
        ))
        .await
    }

    /// Create an immutable Secret containing a single ticket and owned by a Job.
    /// The caller should not log the returned response body.
    ///
    /// # Errors
    /// Returns an API error or an invalid Job identity error.
    pub async fn create_job_ticket(
        &self,
        job: &Value,
        uid: &str,
        role: &str,
        ticket: &str,
        block_owner_deletion: bool,
    ) -> Result<reqwest::Response, Error> {
        let name = job["metadata"]["name"].as_str().ok_or(Error::Response)?;
        let namespace = job["metadata"]["namespace"]
            .as_str()
            .ok_or(Error::Response)?;
        let secret = json!({
            "apiVersion": "v1", "kind": "Secret", "type": "Opaque", "immutable": true,
            "metadata": {
                "name": format!("{name}-{role}"), "namespace": namespace,
                "labels": job["metadata"]["labels"],
                "ownerReferences": [job_owner_reference(name, uid, block_owner_deletion)],
            },
            "stringData": {"token": ticket}
        });
        let path = format!("/api/v1/namespaces/{namespace}/secrets");
        self.request(Method::POST, &path, STRICT_CREATE, Some(&secret), None)
            .await
    }
}

/// Build an owner reference suitable for a private object tied to a Job UID.
#[must_use]
pub fn job_owner_reference(name: &str, uid: &str, block_owner_deletion: bool) -> Value {
    json!({
        "apiVersion": "batch/v1", "kind": "Job", "name": name, "uid": uid,
        "controller": true, "blockOwnerDeletion": block_owner_deletion
    })
}
