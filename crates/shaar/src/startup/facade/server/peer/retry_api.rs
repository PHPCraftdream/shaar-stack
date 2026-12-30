//! The retry values of one contact, for the lanes that a Peer dials.

use std::collections::HashMap;

use super::super::lane::PeerError;
use super::{HARD_PEER_LIMIT, Peer};
use crate::identity::PeerKey;
use crate::network::NetworkError;
use crate::startup::facade::SdkError;

/// The values set for single contacts, at most [`HARD_PEER_LIMIT`]. They stand apart from the
/// lanes: a lane that goes for want of a route takes nothing with it.
pub(super) type Retries = HashMap<PeerKey, ContactRetry>;

/// The retry values of one contact, in place of those of [`crate::ConnectionSettings`] with the
/// same names and limits; `None` keeps the value of the Peer. The other settings are read before
/// a handshake names the contact, or hold for a whole role, and stay those of the Peer.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContactRetry {
    /// How long a lost direct path may take to return before the standby carries new streams.
    pub loss_grace_ms: Option<u64>,
    /// The first pause between attempts.
    pub retry_base_ms: Option<u64>,
    /// The longest pause between the attempts of one search.
    pub retry_cap_ms: Option<u64>,
    /// The longest pause between searches while the standby carries.
    pub maintenance_cap_ms: Option<u64>,
    /// The attempts of one search.
    pub max_attempts: Option<u64>,
}

impl ContactRetry {
    /// Sets the grace period after path loss.
    pub const fn with_loss_grace_ms(mut self, value: u64) -> Self {
        self.loss_grace_ms = Some(value);
        self
    }

    /// Sets the first retry pause.
    pub const fn with_retry_base_ms(mut self, value: u64) -> Self {
        self.retry_base_ms = Some(value);
        self
    }

    /// Sets the retry pause cap.
    pub const fn with_retry_cap_ms(mut self, value: u64) -> Self {
        self.retry_cap_ms = Some(value);
        self
    }

    /// Sets the maintenance pause cap.
    pub const fn with_maintenance_cap_ms(mut self, value: u64) -> Self {
        self.maintenance_cap_ms = Some(value);
        self
    }

    /// Sets the attempts in one retry burst.
    pub const fn with_max_attempts(mut self, value: u64) -> Self {
        self.max_attempts = Some(value);
        self
    }

    fn over(self, role: crate::ConnectionSettings) -> crate::ConnectionSettings {
        crate::ConnectionSettings {
            loss_grace_ms: self.loss_grace_ms.or(role.loss_grace_ms),
            retry_base_ms: self.retry_base_ms.or(role.retry_base_ms),
            retry_cap_ms: self.retry_cap_ms.or(role.retry_cap_ms),
            maintenance_cap_ms: self.maintenance_cap_ms.or(role.maintenance_cap_ms),
            max_attempts: self.max_attempts.or(role.max_attempts),
            ..role
        }
    }
}

impl Peer {
    /// Sets the retry values of one contact, or gives it those of the Peer back with `None`.
    ///
    /// They take effect with the next lane of the contact, not on a lane that stands. They need
    /// no lane and no place in the allowlist, and last until they are cleared or the contact is
    /// forgotten ([`Peer::forget`]). A value outside its limits is refused by the name of its
    /// field, as in the settings of the Peer; the interruption budget of a payload standby holds
    /// for every contact of a Peer that has one. A Direct Peer refuses the two values that cannot
    /// act on a direct connection; for a contact that a Peer with a network dials at a given
    /// address they have no effect. At most [`HARD_PEER_LIMIT`] contacts have
    /// values of their own ([`PeerError::LimitReached`]).
    pub fn set_contact_retry(
        &self,
        key: PeerKey,
        retry: Option<ContactRetry>,
    ) -> Result<(), SdkError> {
        if self.stop_asked() {
            return Err(SdkError::Closed);
        }
        let Some(retry) = retry else {
            self.drop_retry(key);
            return Ok(());
        };
        let settings = retry.over(self.connection);
        if self.direct {
            settings.validate_direct().map_err(SdkError::Config)?;
        } else {
            // Not by the present access of the contact, which can change before the next lane.
            let standby = self.stack.as_ref().is_some_and(|it| it.standby.is_some());
            settings.validate(standby).map_err(|field| {
                SdkError::Network(NetworkError::InvalidConnectionSetting { field })
            })?;
        }
        let mut retries = self.retries.lock().expect("the contact retry lock");
        if retries.len() >= HARD_PEER_LIMIT && !retries.contains_key(&key) {
            let limit = HARD_PEER_LIMIT;
            return Err(SdkError::Peer(PeerError::LimitReached { limit }));
        }
        retries.insert(key, retry);
        Ok(())
    }

    /// The settings of the next lane of `key`.
    pub(super) fn connection_of(&self, key: PeerKey) -> crate::ConnectionSettings {
        let retries = self.retries.lock().expect("the contact retry lock");
        retries
            .get(&key)
            .map_or(self.connection, |retry| retry.over(self.connection))
    }

    pub(super) fn drop_retry(&self, key: PeerKey) {
        let mut retries = self.retries.lock().expect("the contact retry lock");
        retries.remove(&key);
    }

    /// The path policy of the last lane built for `key` (test oracle only).
    #[cfg(test)]
    pub(crate) fn lane_policy(&self, key: PeerKey) -> Option<crate::path::PolicyConfig> {
        let lanes = self.lanes.lock().expect("the peer lane map lock");
        let lane = lanes.by_key.get(&key)?;
        *lane.policy.lock().expect("the peer lane policy lock")
    }
}
