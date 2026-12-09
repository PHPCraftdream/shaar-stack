//! The rustls client of every secure attempt: the explicit `ring` provider,
//! TLS 1.2/1.3, bundled webpki roots, and never the platform verifier.
//!
//! The dial target is a numeric IPv4 address; the catalog name is used both as
//! SNI and as the certificate SAN verification reference. A test-only
//! constructor accepts an extra root store and is not built in non-test builds.

use std::sync::Arc;

use tokio_rustls::TlsConnector;

use super::io_error;
use super::{ByteCap, CountingIo, WireError};

/// The ALPN protocol id of DoH; DoT carries no ALPN.
const DOH_ALPN: &[u8] = b"h2";

/// The counted TCP socket of one attempt.
pub(super) type CountedTcp = CountingIo<tokio::net::TcpStream>;

/// The established TLS stream over the counted socket.
pub(super) type TlsStream = tokio_rustls::client::TlsStream<CountedTcp>;

/// The production client config with the bundled webpki roots.
pub(super) fn config(alpn_h2: bool) -> Result<Arc<rustls::ClientConfig>, WireError> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    build_config(roots, alpn_h2)
}

/// Test-only constructor for fixture CAs; it does not exist in non-test builds.
#[cfg(test)]
pub(super) fn config_with_roots(
    roots: rustls::RootCertStore,
    alpn_h2: bool,
) -> Result<Arc<rustls::ClientConfig>, WireError> {
    build_config(roots, alpn_h2)
}

/// The client config over `roots` with the explicit `ring` provider.
fn build_config(
    roots: rustls::RootCertStore,
    alpn_h2: bool,
) -> Result<Arc<rustls::ClientConfig>, WireError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| WireError::Tls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    if alpn_h2 {
        config.alpn_protocols = vec![DOH_ALPN.to_vec()];
    }
    Ok(Arc::new(config))
}

/// Perform the TLS handshake over the counted socket with catalog identity.
pub(super) async fn handshake(
    tcp: CountedTcp,
    tls_name: &str,
    config: Arc<rustls::ClientConfig>,
    cap: &ByteCap,
) -> Result<TlsStream, WireError> {
    let name = rustls::pki_types::ServerName::try_from(tls_name.to_string())
        .map_err(|_| WireError::Malformed)?;
    let connector = TlsConnector::from(config);
    let stream = connector
        .connect(name, tcp)
        .await
        .map_err(|error| tls_error(cap, error))?;
    Ok(stream)
}

/// Map a TLS failure to a bounded code, `Identity` for certificate reasons.
fn tls_error(cap: &ByteCap, error: std::io::Error) -> WireError {
    if let Some(rustls_error) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        && matches!(rustls_error, rustls::Error::InvalidCertificate(_))
    {
        return WireError::Identity;
    }
    io_error(cap, WireError::Tls)
}
