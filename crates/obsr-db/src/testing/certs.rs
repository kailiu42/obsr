use std::io::Write;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use tempfile::{NamedTempFile, TempPath};
use url::Host;

pub(super) fn certificates(host: &Host, server_key: &KeyPair) -> (TempPath, String) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "OBSR fixture test CA");
    let ca_key = KeyPair::generate().expect("generate test CA key");
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .expect("create test root certificate");
    let issuer = Issuer::new(ca_params, ca_key);

    let san = match host {
        Host::Ipv6(address) => address.to_string(),
        _ => host.to_string(),
    };
    let mut names = vec!["localhost".to_owned(), "127.0.0.1".to_owned()];
    if !names.contains(&san) {
        names.push(san);
    }
    let mut server_params = CertificateParams::new(names).expect("encode test server SANs");
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_cert = server_params
        .signed_by(server_key, &issuer)
        .expect("sign test server certificate");

    let mut ca_file = NamedTempFile::new().expect("create temporary test CA file");
    ca_file
        .write_all(ca_cert.pem().as_bytes())
        .expect("write test root certificate");
    (ca_file.into_temp_path(), server_cert.pem())
}
