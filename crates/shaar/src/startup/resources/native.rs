//! Native endpoint construction; family restriction exists only in controlled tests.

#![forbid(unsafe_code)]

use std::{net::SocketAddr, path::Path, path::PathBuf};

use crate::{
    identity::Identity,
    identity::address_key::AddressKey,
    network::{
        AdmissionSlots, Allowlist, Limits, NetworkError, SignaledEndpoint, observe::SinkContext,
    },
};

/// Where the composed startup takes the address key from: the facade
/// builder's in-memory key, or the configured key file (the same owner-only
/// load the binary uses). `Memory` takes precedence, matching the facade
/// builder's either/or validation. `Debug` is fully redacted: no key, no path.
pub(crate) enum AddressKeySource {
    None,
    Memory(AddressKey),
    File(PathBuf),
}

impl std::fmt::Debug for AddressKeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AddressKeySource(..)")
    }
}

impl AddressKeySource {
    /// Combines the configured key file and the builder's in-memory key;
    /// the in-memory key wins when both are somehow present.
    pub(crate) fn from_parts(file: Option<&Path>, memory: Option<&AddressKey>) -> Self {
        match (memory, file) {
            (Some(key), _) => Self::Memory(key.duplicate()),
            (None, Some(path)) => Self::File(path.to_path_buf()),
            (None, None) => Self::None,
        }
    }
}

/// Resolves the source to a key before anything binds, so a bad key fails the
/// start cleanly. Errors carry no path and no key material.
/// cancel-safe: NO — an already-running OS read continues after cancellation.
pub(crate) async fn load_address_key(source: AddressKeySource) -> Result<Option<AddressKey>, ()> {
    match source {
        AddressKeySource::None => Ok(None),
        AddressKeySource::Memory(key) => Ok(Some(key)),
        AddressKeySource::File(path) => {
            // The blocking read carries the role's sink explicitly: the
            // blocking thread has no thread-local role context of its own.
            let context = SinkContext::capture();
            let job = context.wrap_blocking(move || AddressKey::load_blocking(&path));
            tokio::task::spawn_blocking(job)
                .await
                .map_err(|_| ())?
                .map(Some)
                .map_err(|_| ())
        }
    }
}

/// cancel-safe: NO — the retained startup owner must join construction cleanup.
pub(super) async fn bind(
    identity: &Identity,
    signaling: Option<SocketAddr>,
    allowlist: Allowlist,
    limits: Limits,
    slots: Option<AdmissionSlots>,
    connection: crate::ConnectionSettings,
    #[cfg(test)] native: Option<SocketAddr>,
) -> Result<SignaledEndpoint, NetworkError> {
    let endpoint = open(
        identity,
        signaling,
        allowlist,
        limits,
        slots,
        connection,
        #[cfg(test)]
        native,
    )
    .await?;
    // Cases of one process take the same ports of the fixed set (leaf SET-1b) one after another.
    #[cfg(test)]
    {
        let port = endpoint.local_addr().port();
        crate::startup::role::server_close::forget_punch_candidates_for_tests(port);
        super::hidden_home::bound(identity, port);
    }
    Ok(endpoint)
}

/// cancel-safe: NO — see [`bind`].
async fn open(
    identity: &Identity,
    signaling: Option<SocketAddr>,
    allowlist: Allowlist,
    limits: Limits,
    slots: Option<AdmissionSlots>,
    connection: crate::ConnectionSettings,
    #[cfg(test)] native: Option<SocketAddr>,
) -> Result<SignaledEndpoint, NetworkError> {
    // Signaling and native authentication derive from the exact supplied list.
    #[cfg(test)]
    if let Some(native) = native {
        return SignaledEndpoint::bind_native_for_tests_with_allowlist(
            identity, native, signaling, allowlist, limits, slots, connection,
        )
        .await;
    }
    SignaledEndpoint::bind_composed_with_allowlist_and_settings(
        identity, signaling, allowlist, limits, slots, connection,
    )
    .await
}

#[cfg(test)]
impl super::SharedResourcesStart {
    pub(crate) fn start_ipv6_only_for_tests(
        identity: &Identity,
        plan: &crate::startup::preflight::ComposedStartupPlan<'_>,
        limits: Limits,
        shared_admission: bool,
    ) -> Self {
        Self::start_seamed(
            identity,
            plan,
            limits,
            super::start::StartOptions {
                shared_admission,
                gates: Some(super::test_access::StageGates {
                    after_bridge: None,
                    after_native_close: None,
                    native_bind: Some(SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0))),
                }),
                ..Default::default()
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::startup::role::server_close::{
        punch_candidates_for_tests, set_punch_candidates_for_tests,
    };

    /// Regression: the keys of two cases put the same port of the fixed set first, and the later
    /// Server answered punches with the candidates of the earlier one: a direct path opened where
    /// none was due.
    #[tokio::test]
    async fn a_bound_endpoint_drops_the_punch_candidates_of_an_earlier_holder_of_its_port() {
        let reserved = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a free port");
        let native = reserved.local_addr().expect("its address");
        set_punch_candidates_for_tests(native.port(), vec![native]);
        drop(reserved);

        let endpoint = bind(
            &Identity::from_seed([0x9D; 32]),
            None,
            Allowlist::new(&[]).expect("the empty allowlist is valid"),
            Limits::default(),
            None,
            crate::ConnectionSettings::default(),
            Some(native),
        )
        .await
        .expect("the endpoint binds the released port");

        assert_eq!(endpoint.local_addr(), native);
        assert_eq!(punch_candidates_for_tests(native.port()), None);
        endpoint.close().await.expect("the endpoint closes");
    }
}
