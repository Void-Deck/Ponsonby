// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::{Arc, OnceLock};

use rustls::{RootCertStore, ServerConfig};

pub(super) use super::tls_material::SERVER_NAME;
use super::tls_material::material_with_ca;

type Material = (Arc<ServerConfig>, RootCertStore, String, String, String);

fn identity() -> &'static Material {
    static IDENTITY: OnceLock<Material> = OnceLock::new();
    IDENTITY.get_or_init(material_with_ca)
}

pub(super) fn ca_pem() -> &'static str {
    &identity().4
}

pub(super) fn material() -> (Arc<ServerConfig>, RootCertStore, String, String) {
    let (server, roots, user, password, _) = identity();
    (
        Arc::clone(server),
        roots.clone(),
        user.clone(),
        password.clone(),
    )
}
