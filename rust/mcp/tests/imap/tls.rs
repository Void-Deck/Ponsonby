// SPDX-License-Identifier: AGPL-3.0-only

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{RootCertStore, ServerConfig};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

pub(super) const SERVER_NAME: &str = "reader.imap.test";

const EXTENSIONS: &str = "\
[req]
prompt = no
distinguished_name = subject
[subject]
CN = Ponsonby ephemeral IMAP test
[authority]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[reader]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:reader.imap.test
authorityKeyIdentifier = keyid
";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let result = Command::new("mktemp")
            .arg("-d")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .expect("mktemp is available");
        assert!(
            result.status.success(),
            "create private TLS scratch directory"
        );
        let path = String::from_utf8(result.stdout).expect("UTF-8 scratch directory path");
        Self(PathBuf::from(path.trim_end()))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove TLS fixture files");
    }
}

pub(super) fn material() -> (Arc<ServerConfig>, RootCertStore, String, String) {
    let (server, roots, username, password, _) = material_with_ca();
    (server, roots, username, password)
}

pub(super) fn material_with_ca() -> (Arc<ServerConfig>, RootCertStore, String, String, String) {
    let scratch = Scratch::new();
    let home = &scratch.0;
    fs::write(home.join("extensions.cnf"), EXTENSIONS).expect("write TLS certificate extensions");
    openssl(
        home,
        &[
            "req",
            "-new",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-config",
            "extensions.cnf",
            "-extensions",
            "authority",
            "-out",
            "authority.pem",
            "-keyout",
            "authority.key",
        ],
    );
    openssl(
        home,
        &[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-config",
            "extensions.cnf",
            "-out",
            "reader.csr",
            "-subj",
            "/CN=reader.imap.test",
            "-keyout",
            "reader.key",
        ],
    );
    openssl(
        home,
        &[
            "x509",
            "-req",
            "-in",
            "reader.csr",
            "-CA",
            "authority.pem",
            "-CAkey",
            "authority.key",
            "-set_serial",
            "2",
            "-days",
            "1",
            "-extfile",
            "extensions.cnf",
            "-extensions",
            "reader",
            "-outform",
            "DER",
            "-out",
            "reader.der",
        ],
    );
    openssl(
        home,
        &[
            "x509",
            "-in",
            "authority.pem",
            "-outform",
            "DER",
            "-out",
            "authority.der",
        ],
    );
    openssl(
        home,
        &[
            "rsa",
            "-in",
            "reader.key",
            "-outform",
            "DER",
            "-out",
            "key.der",
        ],
    );
    openssl(home, &["rand", "-hex", "-out", "username", "16"]);
    openssl(home, &["rand", "-hex", "-out", "password", "16"]);

    let read = |file| fs::read(home.join(file)).expect("read ephemeral TLS fixture file");
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(read("authority.der")))
        .expect("valid test CA");
    let key = PrivateKeyDer::try_from(read("key.der")).expect("DER-encoded RSA fixture key");
    #[expect(
        deprecated,
        reason = "the fixture uses the pinned classical ring provider for the IMAP TLS dependency"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("fixture TLS protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(read("reader.der"))], key)
        .expect("matching test server certificate and key");
    let credential = |file| {
        String::from_utf8(read(file))
            .expect("ASCII synthetic IMAP credential")
            .trim_end()
            .to_owned()
    };
    (
        Arc::new(config),
        roots,
        credential("username"),
        credential("password"),
        fs::read_to_string(home.join("authority.pem")).expect("read ephemeral TLS authority"),
    )
}

fn openssl(home: &Path, arguments: &[&str]) {
    let status = Command::new("openssl")
        .args(arguments)
        .current_dir(home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl is available");
    assert!(
        status.success(),
        "openssl {} fixture setup failed",
        arguments[0]
    );
}
