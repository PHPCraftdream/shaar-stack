//! The one place where a failure of a layer below becomes the code the page sees.

use shaar::network::NetworkError;
use shaar::startup::StartupError;
use shaar::{
    AccessError, AddressError, AllowListError, ControlError, PlanError, RotatorError, SdkError,
    ShareCodeError,
};

use super::data::{HistoryError, SaveError, StoreError};
use crate::bridge::ErrorCode;
use crate::core::share::PictureError;
use crate::core::state::ModelError;

impl From<&ModelError> for ErrorCode {
    fn from(error: &ModelError) -> Self {
        match error {
            ModelError::RequestUnknown => Self::UnknownContact,
            ModelError::RequestKnown | ModelError::RequestAmbiguous => Self::ContactBusy,
            ModelError::RequestsOff => Self::AddressBusy,
            ModelError::TooManyRequests
            | ModelError::TooManyAddresses
            | ModelError::TooManyContacts
            | ModelError::TooManyCutMarks
            | ModelError::TooManyKeys => Self::LimitExceeded,
            ModelError::UnknownAddress(_) => Self::UnknownAddress,
            ModelError::UnknownContact(_) | ModelError::ContactNotOnAddress { .. } => {
                Self::UnknownContact
            }
            ModelError::AddressLive => Self::AddressBusy,
            ModelError::PhaseConflict(_) => Self::ContactBusy,
            ModelError::OwnKey => Self::InvalidShareCode,
            ModelError::DuplicateKey => Self::DuplicateContact,
            ModelError::ContactNotAccepted(_) => Self::ContactNotAccepted,
            _ => Self::Internal,
        }
    }
}

/// The code of a refused rotation preview.
pub(super) fn preview(error: &ModelError) -> ErrorCode {
    match error {
        ModelError::ContactNotAccepted(_) => ErrorCode::RotationRefused,
        other => other.into(),
    }
}

impl From<&StoreError> for ErrorCode {
    fn from(_: &StoreError) -> Self {
        Self::Internal
    }
}

impl From<&HistoryError> for ErrorCode {
    fn from(error: &HistoryError) -> Self {
        match error {
            HistoryError::IdTaken => Self::InvalidField,
            HistoryError::PendingFull => Self::LimitExceeded,
        }
    }
}

impl From<&ShareCodeError> for ErrorCode {
    fn from(_: &ShareCodeError) -> Self {
        Self::InvalidShareCode
    }
}

impl From<&PictureError> for ErrorCode {
    fn from(error: &PictureError) -> Self {
        match error {
            PictureError::TooLarge => Self::PictureTooLarge,
            PictureError::NoCode | PictureError::NotAPicture => Self::NoQrCode,
            PictureError::SeveralCodes => Self::SeveralAddresses,
            PictureError::NotAnAddress(_) => Self::InvalidShareCode,
            PictureError::NotDrawn => Self::Internal,
        }
    }
}

impl From<SaveError> for ErrorCode {
    fn from(error: SaveError) -> Self {
        match error {
            SaveError::Cancelled => Self::DialogCancelled,
            SaveError::Unavailable => Self::Unsupported,
            SaveError::Failed => Self::PictureNotSaved,
        }
    }
}

impl From<&PlanError> for ErrorCode {
    fn from(_: &PlanError) -> Self {
        Self::RotationRefused
    }
}

/// A rotation that the journal did not record.
impl From<&RotatorError> for ErrorCode {
    fn from(error: &RotatorError) -> Self {
        match error {
            RotatorError::Limit => Self::LimitExceeded,
            RotatorError::ContactBusy { .. } => Self::ContactBusy,
            RotatorError::File(_) | RotatorError::Content | RotatorError::Closed => Self::Internal,
            _ => Self::RotationRefused,
        }
    }
}

/// A refused change of the keys a running host admits.
impl From<&AccessError> for ErrorCode {
    fn from(error: &AccessError) -> Self {
        match error {
            AccessError::KeyLimit { .. } => Self::LimitExceeded,
            AccessError::Closed => Self::AddressBusy,
            AccessError::OwnKey => Self::InvalidShareCode,
            _ => Self::Internal,
        }
    }
}

/// A failed start of a host.
impl From<&SdkError> for ErrorCode {
    fn from(error: &SdkError) -> Self {
        match error {
            SdkError::Address(AddressError::KeyInUse) => Self::AddressBusy,
            SdkError::Startup(StartupError::TooManyAppPeers { .. })
            | SdkError::Network(NetworkError::AllowlistTooLarge)
            | SdkError::AllowList(AllowListError::TooMany) => Self::LimitExceeded,
            _ => Self::StartFailed,
        }
    }
}

/// Whether a retry cannot heal a failed host. Only what the SDK documents as a rejected
/// setting, list, budget or builder is named; everything else may pass.
pub(super) fn lasting(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Config(_)
            | SdkError::AllowList(_)
            | SdkError::Budget(_)
            | SdkError::Setup(_)
            | SdkError::Network(
                NetworkError::InvalidLimits
                    | NetworkError::AllowlistTooLarge
                    | NetworkError::InvalidAddress
                    | NetworkError::InvalidConnectionSetting { .. }
            )
            | SdkError::Startup(
                StartupError::NetworkRequired
                    | StartupError::TooManyAppPeers { .. }
                    | StartupError::IdentityConflict { .. }
                    | StartupError::InvalidPolicy
                    | StartupError::InvalidConnectionSetting(_)
                    | StartupError::AddressKey
                    | StartupError::Budget(_)
            )
    )
}

/// A failed pause or resume. `Err` means there is nothing to report: a later pause overtook
/// the resume.
impl TryFrom<&ControlError> for ErrorCode {
    type Error = ();

    fn try_from(error: &ControlError) -> Result<Self, ()> {
        match error {
            ControlError::Superseded => Err(()),
            ControlError::Closed | ControlError::State(_) => Ok(Self::AddressBusy),
            _ => Ok(Self::Internal),
        }
    }
}

#[cfg(test)]
mod tests {
    use shaar::ServingState;

    use super::*;
    use crate::core::contacts::ContactId;
    use crate::core::state::AddressId;

    #[test]
    fn model_refusals_have_their_codes() {
        let contact = ContactId::new(1);
        let address = AddressId::new(1);
        for (error, code) in [
            (ModelError::TooManyAddresses, ErrorCode::LimitExceeded),
            (ModelError::TooManyContacts, ErrorCode::LimitExceeded),
            (ModelError::TooManyKeys, ErrorCode::LimitExceeded),
            (ModelError::TooManyCutMarks, ErrorCode::LimitExceeded),
            (ModelError::TooManyRequests, ErrorCode::LimitExceeded),
            (ModelError::RequestUnknown, ErrorCode::UnknownContact),
            (ModelError::RequestKnown, ErrorCode::ContactBusy),
            (ModelError::RequestAmbiguous, ErrorCode::ContactBusy),
            (ModelError::RequestsOff, ErrorCode::AddressBusy),
            (
                ModelError::UnknownAddress(address),
                ErrorCode::UnknownAddress,
            ),
            (
                ModelError::UnknownContact(contact),
                ErrorCode::UnknownContact,
            ),
            (
                ModelError::ContactNotOnAddress { contact, address },
                ErrorCode::UnknownContact,
            ),
            (ModelError::AddressLive, ErrorCode::AddressBusy),
            (ModelError::PhaseConflict(contact), ErrorCode::ContactBusy),
            (ModelError::OwnKey, ErrorCode::InvalidShareCode),
            (ModelError::DuplicateKey, ErrorCode::DuplicateContact),
            (
                ModelError::ContactNotAccepted(contact),
                ErrorCode::ContactNotAccepted,
            ),
            (ModelError::DuplicateAddressKey, ErrorCode::Internal),
        ] {
            assert_eq!(ErrorCode::from(&error), code, "{error}");
        }
        assert_eq!(
            preview(&ModelError::ContactNotAccepted(contact)),
            ErrorCode::RotationRefused
        );
        assert_eq!(
            preview(&ModelError::UnknownContact(contact)),
            ErrorCode::UnknownContact
        );
    }

    #[test]
    fn store_history_share_and_plan_failures_have_their_codes() {
        for error in [StoreError::Missing, StoreError::Failed] {
            assert_eq!(ErrorCode::from(&error), ErrorCode::Internal);
        }
        assert_eq!(
            ErrorCode::from(&HistoryError::IdTaken),
            ErrorCode::InvalidField
        );
        assert_eq!(
            ErrorCode::from(&HistoryError::PendingFull),
            ErrorCode::LimitExceeded
        );
        assert_eq!(
            ErrorCode::from(&ShareCodeError::MissingPrefix),
            ErrorCode::InvalidShareCode
        );
        assert_eq!(
            ErrorCode::from(&PlanError::EmptyChoice),
            ErrorCode::RotationRefused
        );
        let not_ours = PictureError::NotAnAddress(ShareCodeError::MissingPrefix);
        for (error, code) in [
            (PictureError::TooLarge, ErrorCode::PictureTooLarge),
            (PictureError::NotAPicture, ErrorCode::NoQrCode),
            (PictureError::NoCode, ErrorCode::NoQrCode),
            (PictureError::SeveralCodes, ErrorCode::SeveralAddresses),
            (not_ours, ErrorCode::InvalidShareCode),
            (PictureError::NotDrawn, ErrorCode::Internal),
        ] {
            assert_eq!(ErrorCode::from(&error), code, "{error}");
        }
    }

    #[test]
    fn journal_refusals_have_their_codes() {
        for (error, code) in [
            (RotatorError::Limit, ErrorCode::LimitExceeded),
            (
                RotatorError::ContactBusy { position: 0 },
                ErrorCode::ContactBusy,
            ),
            (RotatorError::Closed, ErrorCode::Internal),
            (RotatorError::Content, ErrorCode::Internal),
            (RotatorError::Window, ErrorCode::RotationRefused),
        ] {
            assert_eq!(ErrorCode::from(&error), code, "{error}");
        }
    }

    #[test]
    fn only_rejected_settings_outlast_a_retry() {
        for error in [
            SdkError::Setup("no handler"),
            SdkError::AllowList(AllowListError::TooMany),
            SdkError::Network(NetworkError::AllowlistTooLarge),
            SdkError::Startup(StartupError::AddressKey),
            SdkError::Startup(StartupError::TooManyAppPeers { count: 17 }),
        ] {
            assert!(lasting(&error), "{error}");
        }
        for error in [
            SdkError::Startup(StartupError::BootstrapUnresolved),
            SdkError::Startup(StartupError::NativeBind),
            SdkError::Startup(StartupError::MainlineStart),
            SdkError::Network(NetworkError::Deadline),
            SdkError::Address(AddressError::KeyInUse),
            SdkError::Io(std::io::ErrorKind::AddrInUse.into()),
            SdkError::Closed,
            SdkError::RolePanicked,
        ] {
            assert!(!lasting(&error), "{error}");
        }
    }

    #[test]
    fn network_failures_have_their_codes() {
        for (error, code) in [
            (
                AccessError::KeyLimit { limit: 16 },
                ErrorCode::LimitExceeded,
            ),
            (AccessError::Closed, ErrorCode::AddressBusy),
            (AccessError::OwnKey, ErrorCode::InvalidShareCode),
            (AccessError::Reserved, ErrorCode::Internal),
        ] {
            assert_eq!(ErrorCode::from(&error), code, "{error}");
        }
        let many = StartupError::TooManyAppPeers { count: 17 };
        for (error, code) in [
            (
                SdkError::Address(AddressError::KeyInUse),
                ErrorCode::AddressBusy,
            ),
            (SdkError::Startup(many), ErrorCode::LimitExceeded),
            (
                SdkError::Network(NetworkError::AllowlistTooLarge),
                ErrorCode::LimitExceeded,
            ),
            (
                SdkError::AllowList(AllowListError::TooMany),
                ErrorCode::LimitExceeded,
            ),
            (SdkError::Closed, ErrorCode::StartFailed),
        ] {
            assert_eq!(ErrorCode::from(&error), code, "{error}");
        }
        for (error, code) in [
            (ControlError::Superseded, Err(())),
            (ControlError::Closed, Ok(ErrorCode::AddressBusy)),
            (
                ControlError::State(ServingState::Stopping),
                Ok(ErrorCode::AddressBusy),
            ),
        ] {
            assert_eq!(ErrorCode::try_from(&error), code, "{error}");
        }
    }
}
