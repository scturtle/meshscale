use crate::router::Hub;
use anyhow::{Context, Result};
use boring::ssl::{
    SslAlert, SslContextBuilder, SslFiletype, SslMethod, SslRef, SslVerifyError, SslVerifyMode,
    SslVersion,
};
use std::collections::HashSet;

fn spki(ssl: &SslRef) -> Option<Vec<u8>> {
    ssl.peer_certificate()?
        .public_key()
        .ok()?
        .public_key_to_der()
        .ok()
}
pub fn peer_id(ssl: &SslRef, hub: &Hub) -> Option<usize> {
    hub.access.keys.get(&spki(ssl)?).copied()
}

pub fn context(hub: &Hub) -> Result<SslContextBuilder> {
    let mut tls = SslContextBuilder::new(SslMethod::tls())?;
    tls.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    tls.set_certificate_chain_file(&hub.cfg.certificate)?;
    tls.set_private_key_file(&hub.cfg.private_key, SslFiletype::PEM)?;
    tls.check_private_key()?;
    let keys: HashSet<_> = hub.access.keys.keys().cloned().collect();
    if !keys.is_empty() {
        boring::x509::X509::from_pem(&std::fs::read(&hub.cfg.certificate)?)?
            .public_key()?
            .ec_key()
            .context("mihomo requires an ECDSA server certificate")?;
        // Request but don't require a certificate: sing-box authenticates with Basic.
        // BoringSSL verifies CertificateVerify; the leaf SPKI is the stable identity.
        tls.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            if spki(ssl).is_some_and(|key| keys.contains(&key)) {
                Ok(())
            } else {
                Err(SslVerifyError::Invalid(SslAlert::ACCESS_DENIED))
            }
        });
    }
    Ok(tls)
}
