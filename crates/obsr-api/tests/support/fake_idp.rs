use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, SystemTime},
};

use aws_lc_rs::{
    rand::SystemRandom,
    rsa::KeySize,
    signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair},
};
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD, Engine as _};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::{Url, form_urlencoded};
use wiremock::{
    Mock, MockServer, Request, Respond, ResponseTemplate,
    matchers::{method, path},
};

pub(crate) const CLIENT_ID: &str = "obsr-webui";
pub(crate) const CLIENT_SECRET: &str = "fixture-secret";
pub(crate) const CALLBACK: &str = "/ui-api/v1/auth/callback";
pub(crate) const END_SESSION: &str = "/end-session";
pub(crate) const INITIAL_SID: &str = "fixture-sid";
pub(crate) const ROTATED_SID: &str = "fixture-sid-rotated";
const TOKEN: &str = "/token";
const AUTHORIZE: &str = "/authorize";
const KID: &str = "fixture-rsa";
const UNPUBLISHED_KID: &str = "fixture-unpublished-rsa";

#[derive(Debug, Clone, Copy)]
pub(crate) enum CodeReply {
    Valid,
    RejectPkce,
    Unavailable,
    WrongNonce,
    WrongAudience,
    WrongIssuer,
    WrongSignature,
    Expired,
    WrongAuthorizedParty,
    DifferentAccessSubject,
    ExistingLogin,
}

#[derive(Clone, Copy, Default)]
pub(crate) enum RefreshReply {
    #[default]
    Rotate,
    RotateUnpublishedKey {
        id_token: bool,
    },
    Retain,
    InvalidGrant,
    Unavailable,
    DifferentUser,
}

#[derive(Clone)]
pub(crate) struct Tokens {
    pub(crate) access: String,
    pub(crate) id: Option<String>,
    pub(crate) refresh: Option<String>,
}

struct Code {
    challenge: String,
    nonce: String,
    reply: CodeReply,
}

#[derive(Default)]
struct State {
    sequence: u64,
    codes: HashMap<String, Code>,
    refresh_tokens: HashSet<String>,
    refresh_reply: RefreshReply,
    refresh_delay: Duration,
    jwks_unavailable: bool,
    last_tokens: Option<Tokens>,
}

impl State {
    fn next(&mut self) -> u64 {
        self.sequence += 1;
        self.sequence
    }

    fn issue(&mut self, issue: Issuance<'_>) -> ResponseTemplate {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("fixture clock is after the Unix epoch")
            .as_secs();
        let (id_subject, access_subject, login) = match (issue.code_reply, issue.refresh_reply) {
            (CodeReply::DifferentAccessSubject, _) => ("alice-id", "bob-id", "bob"),
            (CodeReply::ExistingLogin, _) => ("new-subject", "new-subject", "alice"),
            (_, Some(RefreshReply::DifferentUser)) => ("bob-id", "bob-id", "bob"),
            _ => ("alice-id", "alice-id", "alice"),
        };
        let groups = if issue.refresh_reply.is_some() {
            ["review", "site-admins"]
        } else {
            ["build", "site-staff"]
        };
        let (kid, key) = issue.signing_key();
        let access = sign(
            &json!({
                "iss": issue.issuer,
                "aud": "obsr-api",
                "sub": access_subject,
                "preferred_username": login,
                "azp": CLIENT_ID,
                "iat": now - 1,
                "exp": now + 600,
                "jti": format!("fixture-access-{}", self.next()),
                "name": "Alice Builder",
                "email": "alice@example.test",
                "email_verified": true,
                "groups": groups,
            }),
            kid,
            key,
        );
        let id = match issue.refresh_reply {
            Some(
                RefreshReply::Retain
                | RefreshReply::DifferentUser
                | RefreshReply::RotateUnpublishedKey { id_token: false },
            ) => None,
            _ => Some(id_token(&issue, id_subject, now)),
        };
        let refresh = if matches!(issue.refresh_reply, Some(RefreshReply::Retain)) {
            None
        } else {
            let token = format!("opaque-fixture-refresh-{}", self.next());
            self.refresh_tokens.insert(token.clone());
            Some(token)
        };
        let mut body = json!({
            "token_type": "Bearer",
            "access_token": access,
            "expires_in": 300,
        });
        if let Some(id) = &id {
            body["id_token"] = json!(id);
        }
        if let Some(refresh) = &refresh {
            body["refresh_token"] = json!(refresh);
        }
        self.last_tokens = Some(Tokens {
            access,
            id,
            refresh,
        });
        ResponseTemplate::new(200).set_body_json(body)
    }
}

struct Issuance<'a> {
    issuer: &'a str,
    nonce: Option<&'a str>,
    code_reply: CodeReply,
    refresh_reply: Option<RefreshReply>,
}

impl Issuance<'_> {
    fn signing_key(&self) -> (&'static str, &'static RsaKeyPair) {
        if matches!(
            self.refresh_reply,
            Some(RefreshReply::RotateUnpublishedKey { .. })
        ) {
            (UNPUBLISHED_KID, unpublished_key())
        } else {
            (KID, signing_key())
        }
    }
}

fn id_token(issue: &Issuance<'_>, subject: &str, now: u64) -> String {
    let mut claims = json!({
        "iss": issue.issuer,
        "aud": CLIENT_ID,
        "sub": subject,
        "iat": now - 1,
        "exp": now + 600,
        "sid": if issue.refresh_reply.is_some() { ROTATED_SID } else { INITIAL_SID },
    });
    if let Some(nonce) = issue.nonce {
        claims["nonce"] = json!(nonce);
    }
    match issue.code_reply {
        CodeReply::WrongNonce => claims["nonce"] = json!("a-different-fixture-nonce"),
        CodeReply::WrongAudience => claims["aud"] = json!("another-fixture-client"),
        CodeReply::WrongIssuer => claims["iss"] = json!("https://elsewhere.example.test"),
        CodeReply::Expired => {
            claims["iat"] = json!(now - 120);
            claims["exp"] = json!(now - 60);
        }
        CodeReply::WrongAuthorizedParty => {
            claims["aud"] = json!([CLIENT_ID, "another-fixture-client"]);
            claims["azp"] = json!("another-fixture-client");
        }
        _ => {}
    }
    let (kid, key) = if matches!(issue.code_reply, CodeReply::WrongSignature) {
        (KID, unpublished_key())
    } else {
        issue.signing_key()
    };
    sign(&claims, kid, key)
}

fn generate_key() -> RsaKeyPair {
    RsaKeyPair::generate(KeySize::Rsa2048).expect("generate fixture signing key")
}

fn signing_key() -> &'static RsaKeyPair {
    static KEY: OnceLock<RsaKeyPair> = OnceLock::new();
    KEY.get_or_init(generate_key)
}

fn unpublished_key() -> &'static RsaKeyPair {
    static KEY: OnceLock<RsaKeyPair> = OnceLock::new();
    KEY.get_or_init(generate_key)
}

fn sign(claims: &Value, kid: &str, key: &RsaKeyPair) -> String {
    let encode = BASE64_URL_SAFE_NO_PAD;
    let input = format!(
        "{}.{}",
        encode.encode(json!({"alg": "RS256", "kid": kid}).to_string()),
        encode.encode(claims.to_string()),
    );
    let mut signature = vec![0; key.public_modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .expect("sign fixture JWT");
    format!("{input}.{}", encode.encode(signature))
}

fn error(status: u16, error: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({ "error": error }))
}

struct TokenEndpoint {
    state: Arc<Mutex<State>>,
    issuer: String,
    redirect_uri: String,
    basic: String,
}

impl Respond for TokenEndpoint {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        if request
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            != Some(self.basic.as_str())
        {
            return error(401, "invalid_client");
        }
        let form: HashMap<_, _> = form_urlencoded::parse(&request.body).collect();
        let field = |name: &str| form.get(name).map(|value| value.as_ref());
        let mut state = self.state.lock().expect("fixture token state");
        match field("grant_type") {
            Some("authorization_code") => {
                let Some(code) = field("code").and_then(|code| state.codes.remove(code)) else {
                    return error(400, "invalid_grant");
                };
                let challenge = field("code_verifier")
                    .map(|verifier: &str| BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(verifier)));
                if field("redirect_uri") != Some(self.redirect_uri.as_str())
                    || challenge.as_deref() != Some(code.challenge.as_str())
                {
                    return error(400, "invalid_grant");
                }
                if matches!(code.reply, CodeReply::Unavailable) {
                    return error(503, "temporarily_unavailable");
                }
                state.issue(Issuance {
                    issuer: &self.issuer,
                    nonce: Some(&code.nonce),
                    code_reply: code.reply,
                    refresh_reply: None,
                })
            }
            Some("refresh_token") => {
                let Some(token) = field("refresh_token") else {
                    return error(400, "invalid_grant");
                };
                if !state.refresh_tokens.contains(token) {
                    return error(400, "invalid_grant");
                }
                let reply = state.refresh_reply;
                if matches!(reply, RefreshReply::Unavailable) {
                    return error(503, "temporarily_unavailable");
                }
                if !matches!(reply, RefreshReply::Retain) {
                    state.refresh_tokens.remove(token);
                }
                if matches!(reply, RefreshReply::InvalidGrant) {
                    return error(400, "invalid_grant");
                }
                let delay = state.refresh_delay;
                state
                    .issue(Issuance {
                        issuer: &self.issuer,
                        nonce: None,
                        code_reply: CodeReply::Valid,
                        refresh_reply: Some(reply),
                    })
                    .set_delay(delay)
            }
            _ => error(400, "unsupported_grant_type"),
        }
    }
}

pub(crate) struct FakeIdp {
    server: MockServer,
    state: Arc<Mutex<State>>,
    issuer: String,
}

impl FakeIdp {
    pub(crate) async fn start(ui_base: &str) -> Self {
        let server = MockServer::start().await;
        let base = server.uri();
        let issuer = format!("{base}/realm");
        Mock::given(method("GET"))
            .and(path("/realm/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{base}{AUTHORIZE}"),
                "token_endpoint": format!("{base}{TOKEN}"),
                "end_session_endpoint": format!("{base}{END_SESSION}"),
                "jwks_uri": format!("{base}/jwks"),
                "code_challenge_methods_supported": ["S256"],
            })))
            .mount(&server)
            .await;
        let state = Arc::new(Mutex::new(State {
            // Keep refresh in flight while requests arrive at both replicas.
            refresh_delay: Duration::from_millis(75),
            ..State::default()
        }));
        let key = signing_key().public_key();
        let jwks = ResponseTemplate::new(200).set_body_json(json!({
            "keys": [{
                "kid": KID,
                "kty": "RSA",
                "alg": "RS256",
                "use": "sig",
                "n": BASE64_URL_SAFE_NO_PAD.encode(key.modulus().big_endian_without_leading_zero()),
                "e": BASE64_URL_SAFE_NO_PAD.encode(key.exponent().big_endian_without_leading_zero()),
            }],
        }));
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with({
                let state = Arc::clone(&state);
                move |_: &Request| {
                    if state.lock().expect("fixture token state").jwks_unavailable {
                        error(503, "temporarily_unavailable")
                    } else {
                        jwks.clone()
                    }
                }
            })
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(TOKEN))
            .respond_with(TokenEndpoint {
                state: Arc::clone(&state),
                issuer: issuer.clone(),
                redirect_uri: format!("{ui_base}{CALLBACK}"),
                basic: format!(
                    "Basic {}",
                    BASE64_STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
                ),
            })
            .mount(&server)
            .await;
        Self {
            server,
            state,
            issuer,
        }
    }

    pub(crate) fn issuer(&self) -> &str {
        &self.issuer
    }

    pub(crate) fn base(&self) -> String {
        self.server.uri()
    }

    // Stand in for browser consent; code exchange itself always uses the HTTP endpoint.
    pub(crate) fn authorize(&self, url: &Url, reply: CodeReply) -> String {
        assert_eq!(url.origin().ascii_serialization(), self.base());
        assert_eq!(url.path(), AUTHORIZE);
        let query: HashMap<_, _> = url.query_pairs().collect();
        let challenge = if matches!(reply, CodeReply::RejectPkce) {
            BASE64_URL_SAFE_NO_PAD.encode([0x5a; 32])
        } else {
            query["code_challenge"].to_string()
        };
        let mut state = self.state.lock().expect("fixture token state");
        let code = format!("one-time-fixture-code-{}", state.next());
        state.codes.insert(
            code.clone(),
            Code {
                challenge,
                nonce: query["nonce"].to_string(),
                reply,
            },
        );
        code
    }

    pub(crate) fn refresh_with(&self, reply: RefreshReply) {
        self.state
            .lock()
            .expect("fixture token state")
            .refresh_reply = reply;
    }

    pub(crate) fn delay_refresh(&self, delay: Duration) {
        self.state
            .lock()
            .expect("fixture token state")
            .refresh_delay = delay;
    }

    pub(crate) fn jwks_available(&self, available: bool) {
        self.state
            .lock()
            .expect("fixture token state")
            .jwks_unavailable = !available;
    }

    pub(crate) fn last_tokens(&self) -> Tokens {
        self.state
            .lock()
            .expect("fixture token state")
            .last_tokens
            .clone()
            .expect("fixture issued tokens")
    }

    pub(crate) async fn token_forms(&self) -> Vec<HashMap<String, String>> {
        self.server
            .received_requests()
            .await
            .expect("wiremock request recording")
            .into_iter()
            .filter(|request| request.url.path() == TOKEN)
            .map(|request| form_urlencoded::parse(&request.body).into_owned().collect())
            .collect()
    }
}
