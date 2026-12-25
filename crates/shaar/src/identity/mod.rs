//! P04: node identity — one Ed25519 seed driving iroh, libp2p and
//! Yggdrasil identifiers, with hardened key-file storage.
//!
//! # Secret handling (threat model I3/I4)
//!
//! The seed lives in a private [`iroh_base::SecretKey`] (zeroize on
//! drop). Key-file writes use internal `zeroize::Zeroizing<[u8; 32]>`
//! staging; no seed accessor is exposed. Zeroize is best-effort in-memory
//! erasure on drop, not an OS/swap/compiler-proof guarantee. [`Identity`]
//! has redacted Debug output. Storage errors do not attach key contents;
//! underlying I/O error text is preserved and may contain paths.
//!
//! # Async discipline
//!
//! All blocking filesystem work runs in `tokio::task::spawn_blocking` with
//! owned inputs. Normal completion awaits the worker; dropping the async
//! waiter detaches it and does NOT stop running native I/O. Failure cleanup
//! remains inside the worker.

pub(crate) mod address_key;
mod error;
mod peer_key;
pub mod provision;
mod store;
mod ygg;

pub use address_key::AddressKey;
pub use error::IdentityError;
pub use peer_key::{KeyError, PeerKey};
pub use provision::{
    ConfigAction, ConfigEditError, FileState, ImportForm, NEW_PASSWORD_ENV, NetworkChoice,
    PASSWORD_ENV, PasswordSources, ProvisionError, ProvisionPaths, ProvisionReport, Provisioned,
    Role, allowlist_template_text, change_key_password, check_config_text, client_config_text,
    config_command, decrypt_key, default_data_dir, editable_keys, encrypt_key, export_address_key,
    export_key, first_run_summary_lines, import_address_key, import_key, import_key_encrypted,
    import_key_export, install_password_sources, installed_password_sources, key_load_message,
    load_unlocked, load_unlocked_default, obtain_new_password, obtain_password,
    path_as_config_value, provision, provision_encrypted, provision_with, public_network_text,
    read_key_export, read_key_text, refuse_key_text_path, resolve_data_dir, role_dir,
    set_config_network, set_config_value, unset_config_key, write_replacing,
};
pub(crate) use store::open_private_new;
pub use store::seal::{Cost as KeyCost, DEFAULT_COST as DEFAULT_KEY_COST};
pub use store::share::ShareCodeError;

use std::net::Ipv6Addr;
use std::path::PathBuf;

/// libp2p PeerId wire prefix for a 32-byte Ed25519 key:
/// identity multihash (0x00, len 0x24) over protobuf `08 01 12 20`.
const PEER_ID_PREFIX: [u8; 6] = [0x00, 0x24, 0x08, 0x01, 0x12, 0x20];

/// A node identity: one Ed25519 seed and its derived public identifiers.
///
/// `Clone` is allowed (`SecretKey` is `Clone + ZeroizeOnDrop`); there are
/// deliberately no serde derives. `Debug` is redacted.
#[derive(Clone)]
pub struct Identity {
    secret: iroh_base::SecretKey,
}

impl Identity {
    /// Generates a fresh identity from OS-backed entropy.
    /// This is the production path.
    pub fn generate() -> Self {
        Self {
            secret: iroh_base::SecretKey::generate(),
        }
    }

    /// Builds an identity from an explicit 32-byte seed.
    ///
    /// For test fixtures and explicit provisioning ONLY. Never derive
    /// seeds from passwords or other weak entropy.
    ///
    /// Erasure note: `SecretKey::from_bytes` copies the seed into the
    /// key (zeroize-on-drop); afterwards the caller-supplied buffer is
    /// zeroized as well. This is BEST-EFFORT only — not OS/swap- or
    /// compiler-proof, and any copies the caller made of the buffer
    /// before this call are out of reach.
    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let secret = iroh_base::SecretKey::from_bytes(&seed);
        use zeroize::Zeroize;
        seed.zeroize();
        Self { secret }
    }

    pub(crate) fn transport_key(&self) -> iroh_base::SecretKey {
        self.secret.clone()
    }

    pub(crate) fn signaling_key(&self) -> std::io::Result<libp2p_identity::Keypair> {
        let mut seed = zeroize::Zeroizing::new(self.secret.to_bytes());
        libp2p_identity::Keypair::ed25519_from_bytes(&mut seed[..]).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid signaling identity",
            )
        })
    }

    /// The 32-byte Ed25519 public key (stable, config-compatible form).
    pub fn public_key_bytes(&self) -> [u8; 32] {
        *self.secret.public().as_bytes()
    }

    /// The libp2p `PeerId` bytes: `00 24 08 01 12 20 || public_key`.
    pub fn peer_id_bytes(&self) -> [u8; 38] {
        let mut out = [0u8; 38];
        out[..6].copy_from_slice(&PEER_ID_PREFIX);
        out[6..].copy_from_slice(&self.public_key_bytes());
        out
    }

    /// The Yggdrasil node address (`address.AddrForKey`, one-way bit
    /// truncation — NOT invertible to the key; see [`ygg`]).
    pub fn ygg_address(&self) -> Ipv6Addr {
        ygg_address_of(&self.public_key_bytes())
    }

    /// Creates a NEW key file at `path`; never overwrites an existing one.
    ///
    /// Errors with [`IdentityError::AlreadyExists`] if the file exists.
    /// Under a concurrent race exactly one caller wins; losers get an
    /// error, never a second identity.
    /// cancel-safe: NO — a running worker may finish creation after the waiter
    /// is dropped. Existing files are never overwritten.
    pub async fn create_new(path: impl Into<PathBuf>) -> Result<Self, IdentityError> {
        let path = path.into();
        let secret = iroh_base::SecretKey::generate();
        let seed = zeroize::Zeroizing::new(secret.to_bytes());
        // Inputs are owned; normal completion joins the worker. Cancellation
        // drops this waiter but cannot abort the running blocking operation.
        tokio::task::spawn_blocking(move || store::create_new_blocking(&path, &seed))
            .await
            .map_err(|e| IdentityError::Io(std::io::Error::other(e)))??;
        Ok(Self { secret })
    }

    /// The portable text form of this key: base58 of a version byte, an identity kind byte,
    /// the seed and a checksum, for carrying the key to another device. It IS the secret; the
    /// buffer is zeroized on drop.
    pub fn export_text(&self) -> Result<zeroize::Zeroizing<String>, IdentityError> {
        let seed = zeroize::Zeroizing::new(self.secret.to_bytes());
        store::text::encode(&seed, store::text::KeyKind::Identity)
    }

    /// Decodes the portable text form of an IDENTITY key in memory, without touching
    /// the filesystem. Wrong characters, length, version or checksum are refused;
    /// an address-key text is refused as a `KeyKindMismatch`. The decoded seed is
    /// zeroized on drop.
    pub fn from_text(text: &str) -> Result<Self, IdentityError> {
        let seed = store::text::decode(text, store::text::KeyKind::Identity)?;
        Ok(Self {
            secret: iroh_base::SecretKey::from_bytes(&seed),
        })
    }

    /// Creates a NEW key file at `path` from the text form of an IDENTITY key; never overwrites
    /// an existing file. A text that is not a key, or whose checksum does not match, is refused
    /// before the file is touched; an address-key text is refused as a `KeyKindMismatch`.
    /// cancel-safe: NO — a running worker may finish creation after the waiter is dropped.
    pub async fn import_text(path: impl Into<PathBuf>, text: &str) -> Result<Self, IdentityError> {
        let seed = store::text::decode(text, store::text::KeyKind::Identity)?;
        let path = path.into();
        let staged = seed.clone();
        tokio::task::spawn_blocking(move || store::create_new_blocking(&path, &staged))
            .await
            .map_err(|e| IdentityError::Io(std::io::Error::other(e)))??;
        Ok(Self {
            secret: iroh_base::SecretKey::from_bytes(&seed),
        })
    }

    /// Loads an existing key file. A malformed, inaccessible, or
    /// insecure-permission file is ALWAYS an error and never triggers
    /// generation or overwrite.
    /// cancel-safe: NO — an already-running OS read continues after the waiter
    /// is dropped; loading performs no writes.
    pub async fn load(path: impl Into<PathBuf>) -> Result<Self, IdentityError> {
        let path = path.into();
        // Seed staging is zeroize-on-drop; the upstream constructor copies it
        // into the key. Erasure remains best-effort, not compiler/OS proof.
        let seed = tokio::task::spawn_blocking(move || store::load_blocking(&path))
            .await
            .map_err(|e| IdentityError::Io(std::io::Error::other(e)))??;
        Ok(Self {
            secret: iroh_base::SecretKey::from_bytes(&seed),
        })
    }

    /// Loads a key file of either form: a plain one, or an encrypted one opened with `password`.
    /// A wrong password and a damaged file are the same [`IdentityError::WrongPassword`].
    /// cancel-safe: NO — an already-running OS read and key derivation continue after the waiter
    /// is dropped; loading performs no writes.
    pub async fn load_with_password(
        path: impl Into<PathBuf>,
        password: &str,
    ) -> Result<Self, IdentityError> {
        let path = path.into();
        let password = zeroize::Zeroizing::new(password.to_owned());
        let seed = tokio::task::spawn_blocking(move || {
            store::load_with_password_blocking(&path, &password)
        })
        .await
        .map_err(|e| IdentityError::Io(std::io::Error::other(e)))??;
        Ok(Self {
            secret: iroh_base::SecretKey::from_bytes(&seed),
        })
    }

    /// Whether the key file at `path` is encrypted; reads the file without any password.
    /// cancel-safe: NO — an already-running OS read continues after the waiter is dropped.
    pub async fn is_encrypted(path: impl Into<PathBuf>) -> Result<bool, IdentityError> {
        let path = path.into();
        tokio::task::spawn_blocking(move || {
            store::load_stored_blocking(&path)
                .map(|stored| matches!(stored, store::Stored::Sealed(_)))
        })
        .await
        .map_err(|e| IdentityError::Io(std::io::Error::other(e)))?
    }

    /// Loads if the file exists, otherwise creates it.
    ///
    /// Under a concurrent race it may fail safely: exactly one process
    /// wins; losers get [`IdentityError::AlreadyExists`], not a second
    /// identity.
    /// Only an open-time missing file permits creation, never a later read error.
    /// cancel-safe: NO — creation already started can finish after cancellation.
    pub async fn load_or_create(path: impl Into<PathBuf>) -> Result<Self, IdentityError> {
        let path = path.into();
        let load_path = path.clone();
        let seed = tokio::task::spawn_blocking(move || store::load_if_present_blocking(&load_path))
            .await
            .map_err(|err| IdentityError::Io(std::io::Error::other(err)))??;
        match seed {
            Some(seed) => Ok(Self {
                secret: iroh_base::SecretKey::from_bytes(&seed),
            }),
            None => Self::create_new(path).await,
        }
    }
}

/// The Yggdrasil address derived from any public key (one-way).
pub(crate) fn ygg_address_of(key: &[u8; 32]) -> Ipv6Addr {
    ygg::addr_for_key(key)
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: no key material, not even the public key, in Debug.
        f.write_str("Identity(..)")
    }
}
