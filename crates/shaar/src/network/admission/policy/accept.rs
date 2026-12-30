//! The accept side of the native endpoint: the admit loop and the
//! authentication of one completed handshake, routed by ALPN. The table and
//! its mutations live in [`super::access`].
//!
//! #963.2: an authenticated peer key the table does not hold is closed first
//! with the access-denied code, exactly as before; only then, and only for a
//! data ALPN handshake whose source matched, is the key handed to the shared
//! refusal observer. No control-only attempts, mismatches or explicit
//! refusals are recorded. Under the `peer-probe` feature the incoming Ip
//! port of such a close is probed before the connection is closed.

use iroh::endpoint::{IncomingAddr, VarInt};
use iroh_base::PublicKey;

use crate::identity::PeerKey;
use crate::network::session::ACCESS_DENIED;
use crate::network::{
    ALPN, Accepted, CONTROL_ALPN, ControlPort, NetworkError, Session, classify_control,
};

use super::super::{Endpoint, HandshakeOutcome, source_matches_custom};
use super::{KeyLookup, Verdict};

#[cfg(test)]
use super::super::preflight_oracle::signal_preflight_probe_for_tests;

impl Endpoint {
    /// Accepts one fully handshaken, allowlisted peer.
    ///
    /// Inbound handshakes are driven concurrently and bounded by their own cap
    /// (`pending_cap`, the session limit but at least 8, kept separate from the slot
    /// pool): a silent or unauthenticated Initial parks without a session slot,
    /// so it never delays or displaces another peer's admission and cannot
    /// exhaust the authenticated session pool. From half of the cap upward an
    /// unproven IP source gets a QUIC Retry instead of a place, and one proven
    /// IP source holds a few places at most. An attempt beyond the cap is
    /// refused immediately, and so is one that arrives while the session pool is
    /// saturated ([`NetworkError::Capacity`], before any handshake work); a peer
    /// that authenticates after the pool filled up meanwhile is closed with the
    /// same error. Initials that arrive while no accept poll is pending
    /// queue inside the transport under its own limits.
    /// Parked handshakes progress only while this future is polled; the
    /// endpoint retains them across calls, and `pending + live` stays within
    /// the transport's `connection_limit` headroom.
    ///
    /// cancel-safe: YES — dropping or losing the select race on this future
    /// parks the polled attempt in the pending set (or leaves it queued in the
    /// transport), and a later call completes the same handshake; an attempt is
    /// always either parked or refused, never silently consumed. Each failed
    /// handshake is returned as its own error as soon as it completes
    /// ([`NetworkError::Deadline`] for the 10 s handshake deadline) while the
    /// other parked handshakes stay in place; after [`Self::close`] the call
    /// answers [`NetworkError::Closed`].
    pub async fn accept(&mut self) -> Result<Session, NetworkError> {
        self.accept_any().await?.into_data_or_refuse()
    }

    /// The raw accept behind [`Self::accept`]: data sessions and control connections, typed;
    /// same loop and cancel-safety as [`Self::accept`].
    pub(crate) async fn accept_any(&mut self) -> Result<Accepted, NetworkError> {
        loop {
            if self.inner.is_closed() {
                return Err(NetworkError::Closed);
            }
            tokio::select! {
                biased;
                completed = self.pending.next(), if !self.pending.none_running() => {
                    // The arm is disabled while the set is empty, so `None` cannot occur.
                    let Some(outcome) = completed else { continue };
                    // Task 959 diagnostics: this handshake completed; the
                    // pending set is NOT read here (`len` mutates via reap).
                    #[cfg(test)]
                    super::super::preflight_oracle::note_completed_for_tests(
                        self.address,
                        outcome.connection.is_ok(),
                    );
                    return self.finish_inbound(outcome);
                }
                incoming = self.inner.accept() => match incoming {
                    Some(incoming) => {
                        let Some(incoming) = self.pending.fresh(incoming) else {
                            continue;
                        };
                        // Task 959 diagnostics: one attempt reached the loop.
                        #[cfg(test)]
                        super::super::preflight_oracle::note_incoming_for_tests(self.address);
                        // A saturated pool refuses before any handshake work, as before;
                        // the check is read-only, so it takes and drops no permit and
                        // parked handshakes still hold none.
                        let Some(offer) = self.offer() else {
                            #[cfg(test)]
                            super::super::preflight_oracle::note_no_offer_for_tests(self.address);
                            self.pending.refuse(incoming);
                            return Err(NetworkError::Capacity);
                        };
                        #[cfg(test)]
                        signal_preflight_probe_for_tests(self.address);
                        match self.pending.verdict(self.pending_cap, &incoming) {
                            Verdict::Park => {
                                #[cfg(test)]
                                super::super::preflight_oracle::note_park_for_tests(self.address);
                                self.pending.park(incoming, offer)
                            }
                            // A Retry is refused only for a source that one has proven.
                            Verdict::Retry => {
                                #[cfg(test)]
                                super::super::preflight_oracle::note_retry_for_tests(self.address);
                                self.pending.retry(incoming)
                            }
                            Verdict::Refuse => {
                                #[cfg(test)]
                                super::super::preflight_oracle::note_refuse_for_tests(self.address);
                                self.pending.refuse(incoming)
                            }
                        }
                    }
                    None => return Err(NetworkError::Closed),
                },
            }
        }
    }

    /// A peer that completed its handshake and is then refused stays counted while the engine
    /// keeps the closing connection.
    fn finish_inbound(&mut self, outcome: HandshakeOutcome) -> Result<Accepted, NetworkError> {
        let place = self.pending.completed(&outcome);
        let accepted = self.authenticate(outcome);
        if let Some(place) = place {
            self.pending.settle(place, accepted.is_err());
        }
        accepted
    }

    /// Authenticates one completed handshake, routing by ALPN: control through the control channel, data through the session path.
    fn authenticate(&self, outcome: HandshakeOutcome) -> Result<Accepted, NetworkError> {
        let connection = outcome.connection?;
        let peer = PeerKey::from_iroh(connection.remote_id());
        // ONE table lookup: Active, explicit Refused or Absent. An unknown or
        // refused key closes first, as it always has; the observer hears only
        // the Absent data handshakes whose source matched (#963.2).
        match self.allowlist.lookup(&peer) {
            KeyLookup::Active => {}
            refusal @ (KeyLookup::Refused | KeyLookup::Paused | KeyLookup::Absent) => {
                // Probe: the incoming Ip port only; no raw source, no keys.
                #[cfg(feature = "peer-probe")]
                if let IncomingAddr::Ip(address) = outcome.source {
                    crate::network::refusal_probe::record(
                        peer,
                        self.id(),
                        format_args!("allowlist close: incoming port={}", address.port()),
                    );
                }
                connection.close(VarInt::from_u32(ACCESS_DENIED), b"");
                if refusal == KeyLookup::Absent
                    && connection.alpn() == ALPN
                    && self.source_matches(&outcome.source, &connection.remote_id())
                {
                    self.allowlist.record_unlisted(peer);
                }
                return Err(NetworkError::AccessDenied);
            }
        }
        if !self.source_matches(&outcome.source, &connection.remote_id()) {
            connection.close(VarInt::from_u32(2), b"");
            return Err(NetworkError::PeerMismatch);
        }
        if connection.alpn() == CONTROL_ALPN {
            return classify_control(
                connection,
                peer,
                self.id(),
                &self.allowlist,
                self.control.as_ref().map(ControlPort::context),
            )
            .map(Accepted::Control);
        }
        if connection.alpn() != ALPN {
            connection.close(VarInt::from_u32(2), b"");
            return Err(NetworkError::Protocol);
        }
        let admission = match self.admit() {
            Ok(admission) => admission,
            Err(error) => {
                connection.close(VarInt::from_u32(2), b"");
                return Err(error);
            }
        };
        Self::session(self.origin(), connection, admission).map(Accepted::Data)
    }

    fn source_matches(&self, source: &IncomingAddr, peer: &PublicKey) -> bool {
        source_matches_custom(self.custom.as_ref(), source, peer)
    }
}
