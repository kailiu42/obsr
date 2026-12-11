use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use jsonwebtoken::{Algorithm, DecodingKey, crypto};
use serde::Deserialize;
use serde_json::{Value, error::Category};

use crate::VerifyError;

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: Option<String>,
    #[serde(default)]
    crit: Vec<String>,
    b64: Option<bool>,
}

pub(crate) struct Jws<'a> {
    pub(crate) kid: String,
    pub(crate) algorithm: Algorithm,
    signing_input: &'a str,
    payload: &'a str,
    signature: &'a str,
}

impl<'a> Jws<'a> {
    pub(crate) fn parse(token: &'a str) -> Result<Option<Self>, VerifyError> {
        if token.is_empty() {
            return Err(VerifyError::MalformedToken);
        }
        let Some((signing_input, signature)) = token.rsplit_once('.') else {
            return Ok(None);
        };
        let Some((header, payload)) = signing_input.split_once('.') else {
            return Ok(None);
        };
        if payload.contains('.') {
            return Ok(None);
        }
        let Ok(protected) = BASE64_URL_SAFE_NO_PAD.decode(header) else {
            return Ok(None);
        };
        if protected.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
            return Ok(None);
        }
        // Unrecognizable encodings can be opaque tokens. A JSON header with invalid
        // fields, or an algorithm we don't support, must never take that path.
        let header: Header = match serde_json::from_slice(&protected) {
            Ok(header) => header,
            Err(error) if matches!(error.classify(), Category::Syntax | Category::Eof) => {
                return Ok(None);
            }
            Err(_) => return Err(VerifyError::MalformedToken),
        };
        let algorithm = header
            .alg
            .parse()
            .ok()
            .filter(|alg| {
                matches!(
                    alg,
                    Algorithm::RS256
                        | Algorithm::RS384
                        | Algorithm::RS512
                        | Algorithm::PS256
                        | Algorithm::PS384
                        | Algorithm::PS512
                        | Algorithm::ES256
                        | Algorithm::ES384
                        | Algorithm::EdDSA
                )
            })
            .ok_or(VerifyError::UnsupportedAlgorithm)?;
        if !header.crit.is_empty()
            || header.b64 == Some(false)
            || payload.is_empty()
            || signature.is_empty()
        {
            return Err(VerifyError::MalformedToken);
        }
        let kid = header
            .kid
            .filter(|kid| !kid.is_empty())
            .ok_or(VerifyError::MalformedToken)?;
        Ok(Some(Self {
            kid,
            algorithm,
            signing_input,
            payload,
            signature,
        }))
    }

    pub(crate) fn verify(self, key: &DecodingKey) -> Result<Value, VerifyError> {
        match crypto::verify(
            self.signature,
            self.signing_input.as_bytes(),
            key,
            self.algorithm,
        ) {
            Ok(true) => {}
            Ok(false) | Err(_) => return Err(VerifyError::InvalidSignature),
        }
        let payload = BASE64_URL_SAFE_NO_PAD
            .decode(self.payload)
            .map_err(|_| VerifyError::MalformedToken)?;
        serde_json::from_slice(&payload).map_err(|_| VerifyError::InvalidClaims)
    }
}
