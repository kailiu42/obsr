use std::env;
use std::fmt;
use std::path::Path;
use std::time::Duration;

use rcgen::KeyPair;
use tempfile::TempPath;
use testcontainers_modules::testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{CmdWaitFor, ExecCommand, WaitFor},
};
use testcontainers_modules::valkey::VALKEY_PORT;
use url::Host;

use super::certs::certificates;

const USERNAME: &str = "obsr";
const PASSWORD: &str = "obsr-test-valkey-password";
const AWAITING_PEMS: &str = "waiting for Valkey test certificates";
const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

const INSTALL_PEMS: &str = r#"
printf '%s' "$OBSR_TEST_SERVER_KEY" > /run/obsr-valkey-tls/key.pipe
printf '%s' "$OBSR_TEST_SERVER_CERT" > /run/obsr-valkey-tls/cert.pipe
"#;

const ENTRYPOINT: &str = r#"
umask 077
dir=/run/obsr-valkey-tls
mkdir "$dir"
mkfifo "$dir/key.pipe" "$dir/cert.pipe"
printf '%s\n' "$1"
cat "$dir/key.pipe" > "$dir/server.key"
cat "$dir/cert.pipe" > "$dir/server.crt"
rm "$dir/key.pipe" "$dir/cert.pipe"
printf 'user default reset\nuser %s on >%s ~* &* +@all\n' "$2" "$3" > "$dir/users.acl"
chown -R valkey:valkey "$dir"
exec docker-entrypoint.sh valkey-server \
    --port 0 --tls-port 6379 \
    --tls-cert-file "$dir/server.crt" --tls-key-file "$dir/server.key" \
    --tls-auth-clients no --aclfile "$dir/users.acl" --save ""
"#;

/// An isolated Valkey 8.1 service that requires TLS and ACL authentication.
pub struct TestRedisTls {
    container: ContainerAsync<GenericImage>,
    url: String,
    ca_cert: TempPath,
}

impl fmt::Debug for TestRedisTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestRedisTls").finish_non_exhaustive()
    }
}

impl TestRedisTls {
    /// Starts the Valkey TLS fixture in Docker.
    ///
    /// Returns `None` when `OBSR_TEST_REDIS_URL` is set; an external service
    /// cannot supply the fixture's controlled TLS and authentication behavior.
    ///
    /// # Panics
    ///
    /// Panics if Docker or certificate generation fails, or Valkey does not start.
    pub async fn start() -> Option<Self> {
        if env::var_os("OBSR_TEST_REDIS_URL").is_some() {
            return None;
        }
        let container = super::container::start_with_pull_retry(
            "start Valkey 8.1 TLS fixture; enable Docker or set OBSR_TEST_REDIS_URL (valkey/valkey:8.1)",
            || {
                GenericImage::new("valkey/valkey", "8.1")
                    .with_entrypoint("/bin/sh")
                    .with_exposed_port(VALKEY_PORT)
                    .with_wait_for(WaitFor::message_on_stdout(AWAITING_PEMS))
                    .with_cmd([
                        "-ec",
                        ENTRYPOINT,
                        "obsr-test-valkey",
                        AWAITING_PEMS,
                        USERNAME,
                        PASSWORD,
                    ])
            },
        )
        .await;

        let host = container.get_host().await.expect("resolve Valkey host");
        let port = match host {
            Host::Ipv6(_) => container.get_host_port_ipv6(VALKEY_PORT).await,
            _ => container.get_host_port_ipv4(VALKEY_PORT).await,
        }
        .expect("resolve mapped Valkey TLS port");
        let server_key = KeyPair::generate().expect("generate Valkey test server key");
        let (ca_cert, server_cert) = certificates(&host, &server_key);

        // Only Docker knows the published host. The entrypoint waits for its
        // certificate and key before starting the sole (TLS) listener.
        let install = ExecCommand::new(["/bin/sh", "-ec", INSTALL_PEMS])
            .with_env_vars([
                ("OBSR_TEST_SERVER_KEY", server_key.serialize_pem()),
                ("OBSR_TEST_SERVER_CERT", server_cert),
            ])
            .with_cmd_ready_condition(CmdWaitFor::exit_code(0))
            .with_container_ready_conditions(vec![WaitFor::message_on_stdout(
                "Ready to accept connections",
            )]);
        tokio::time::timeout(STARTUP_TIMEOUT, container.exec(install))
            .await
            .expect("Valkey did not become ready after installing the test certificate")
            .expect("install Valkey TLS test certificate and start the server");

        Some(Self {
            container,
            url: format!("rediss://{host}:{port}/"),
            ca_cert,
        })
    }

    /// Returns the TLS service URL without credentials.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns the fixture's non-default Valkey ACL username.
    pub fn username(&self) -> &str {
        USERNAME
    }

    /// Returns the fixture's test-only ACL password.
    pub fn password(&self) -> &str {
        PASSWORD
    }

    /// Returns the temporary PEM file clients must trust to verify the server.
    pub fn ca_cert_path(&self) -> &Path {
        self.ca_cert.as_ref()
    }

    /// Removes the Docker fixture and its temporary certificate.
    ///
    /// # Panics
    ///
    /// Panics if Docker cannot remove the container.
    pub async fn close(self) {
        self.container
            .rm()
            .await
            .expect("remove Valkey TLS container");
    }
}
