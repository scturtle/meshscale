use crate::{Auth, Peer};
use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use boring::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::EcKey,
    hash::MessageDigest,
    pkey::PKey,
    ssl::{SslAlert, SslContextBuilder, SslMethod, SslVerifyError, SslVerifyMode, SslVersion},
    x509::{X509, X509NameBuilder},
};

fn client_certificate(ctx: &mut SslContextBuilder, private_key: &str) -> Result<()> {
    let key = PKey::from_ec_key(EcKey::private_key_from_der(&STANDARD.decode(private_key)?)?)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", "meshscale client")?;
    let name = name.build();
    // Server identifies the client by SPKI, not by this self-signed certificate's lifetime.
    let mut cert = X509::builder()?;
    cert.set_version(2)?;
    let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
    cert.set_serial_number(&serial)?;
    cert.set_subject_name(&name)?;
    cert.set_issuer_name(&name)?;
    cert.set_pubkey(&key)?;
    cert.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    cert.set_not_after(Asn1Time::days_from_now(1)?.as_ref())?;
    cert.sign(&key, MessageDigest::sha256())?;
    ctx.set_certificate(&cert.build())?;
    ctx.set_private_key(&key)?;
    Ok(())
}

/// A pinned server key is the trust anchor (no insecure fallback, even for tests).
pub(super) fn pinned_context(p: &Peer) -> Result<SslContextBuilder> {
    let pin = PKey::public_key_from_der(&STANDARD.decode(&p.public_key)?)?;
    let mut ctx = SslContextBuilder::new(SslMethod::tls())?;
    ctx.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    if let Auth::Spki { private_key, .. } = &p.auth {
        client_certificate(&mut ctx, private_key)?;
    }
    ctx.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
        if ssl
            .peer_certificate()
            .and_then(|c| c.public_key().ok())
            .is_some_and(|k| k.public_eq(&pin))
        {
            Ok(())
        } else {
            Err(SslVerifyError::Invalid(SslAlert::ACCESS_DENIED))
        }
    });
    Ok(ctx)
}
