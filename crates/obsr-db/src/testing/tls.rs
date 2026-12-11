use std::io::Write;
use std::path::Path;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use tempfile::{NamedTempFile, TempPath};
use testcontainers_modules::testcontainers::{
    ContainerAsync, CopyTargetOptions, GenericImage, ImageExt,
    core::{CmdWaitFor, ExecCommand, IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};
use url::Host;

const POSTGRES_PORT: u16 = 5432;
const AWAITING_CERT: &str = "waiting for PostgreSQL test certificate";
const INSTALL_CERT: &str = r#"printf '%s' "$1" > /run/obsr-pg-tls/cert.pipe"#;

// Use a separate, authoritative HBA file: the image appends a general host
// rule to the generated file, which would also permit plaintext.
const HBA: &str = "local all all scram-sha-256\nhostssl all all all scram-sha-256\n";
const ENTRYPOINT: &str = r#"
install -d -m 0755 /run/obsr-pg-tls
install -m 0600 -o postgres -g postgres /run/obsr-test-server.key /run/obsr-pg-tls/server.key
rm /run/obsr-test-server.key
mkfifo -m 0600 /run/obsr-pg-tls/cert.pipe
printf '%s\n' "$1"
cat /run/obsr-pg-tls/cert.pipe > /run/obsr-pg-tls/server.crt
rm /run/obsr-pg-tls/cert.pipe
chmod 0644 /run/obsr-pg-tls/server.crt
exec docker-entrypoint.sh postgres \
    -c hba_file=/run/obsr-pg-hba.conf \
    -c ssl=on \
    -c ssl_cert_file=/run/obsr-pg-tls/server.crt \
    -c ssl_key_file=/run/obsr-pg-tls/server.key
"#;

pub(super) struct TlsPostgres {
    container: Box<ContainerAsync<GenericImage>>,
    ca_cert: TempPath,
}

impl TlsPostgres {
    pub(super) async fn start() -> (String, Self) {
        let server_key = KeyPair::generate().expect("generate PostgreSQL test server key");
        let container = GenericImage::new("postgres", "17")
            .with_entrypoint("/bin/sh")
            .with_exposed_port(POSTGRES_PORT.tcp())
            .with_wait_for(WaitFor::message_on_stdout(AWAITING_CERT))
            .with_cmd(["-ec", ENTRYPOINT, "obsr-test-postgres", AWAITING_CERT])
            .with_env_var("POSTGRES_PASSWORD", "postgres")
            .with_env_var("POSTGRES_INITDB_ARGS", "--auth=scram-sha-256")
            .with_copy_to("/run/obsr-pg-hba.conf", HBA.as_bytes().to_vec())
            .with_copy_to(
                CopyTargetOptions::new("/run/obsr-test-server.key").with_mode(0o600),
                server_key.serialize_pem().into_bytes(),
            )
            .start()
            .await
            .expect("start postgres:17 TLS fixture; enable Docker or set OBSR_TEST_DATABASE_URL");

        let host = container.get_host().await.expect("resolve PostgreSQL host");
        let port = container
            .get_host_port_ipv4(POSTGRES_PORT)
            .await
            .expect("resolve PostgreSQL port");
        let (ca_cert, server_cert) = certificates(&host, &server_key);

        // The Docker host is only known after the container starts. Hand the
        // public cert to the entrypoint before it launches PostgreSQL.
        container
            .exec(
                ExecCommand::new([
                    "/bin/sh",
                    "-ec",
                    INSTALL_CERT,
                    "obsr-install-cert",
                    &server_cert,
                ])
                .with_cmd_ready_condition(CmdWaitFor::exit_code(0)),
            )
            .await
            .expect("install PostgreSQL test server certificate");

        let url =
            format!("postgres://postgres:postgres@{host}:{port}/postgres?sslmode=verify-full");
        let resource = Self {
            container: Box::new(container),
            ca_cert,
        };
        (url, resource)
    }

    pub(super) fn ca_cert_path(&self) -> &Path {
        self.ca_cert.as_ref()
    }

    pub(super) async fn close(self) {
        self.container
            .rm()
            .await
            .expect("remove PostgreSQL TLS container");
    }
}

fn certificates(host: &Host, server_key: &KeyPair) -> (TempPath, String) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "OBSR PostgreSQL test CA");
    let ca_key = KeyPair::generate().expect("generate PostgreSQL test CA key");
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .expect("create PostgreSQL test root certificate");
    let issuer = Issuer::new(ca_params, ca_key);

    let san = match host {
        Host::Ipv6(address) => address.to_string(),
        _ => host.to_string(),
    };
    let mut names = vec!["localhost".to_owned(), "127.0.0.1".to_owned()];
    if !names.contains(&san) {
        names.push(san);
    }
    let mut server_params = CertificateParams::new(names).expect("encode PostgreSQL server SANs");
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_cert = server_params
        .signed_by(server_key, &issuer)
        .expect("sign PostgreSQL test server certificate");

    let mut ca_file = NamedTempFile::new().expect("create temporary PostgreSQL CA file");
    ca_file
        .write_all(ca_cert.pem().as_bytes())
        .expect("write PostgreSQL test root certificate");
    (ca_file.into_temp_path(), server_cert.pem())
}
