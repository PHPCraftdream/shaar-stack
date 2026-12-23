//! Key files created already encrypted by provisioning and import.

use super::*;

fn password(value: &str) -> PasswordSources {
    PasswordSources::new(Some(value.to_owned()), None)
}

async fn encrypted(role: Role, base: &Path, value: &str) -> Result<Provisioned, ProvisionError> {
    let server = hex(&Identity::from_seed([7; 32]).public_key_bytes());
    let network = NetworkChoice::Private;
    provision_encrypted(role, base, Some(&server), None, network, password(value)).await
}

#[tokio::test]
async fn a_new_key_is_sealed_kept_and_never_replaces_a_plain_one() {
    for role in [Role::Server, Role::Client] {
        let dir = FixtureDir::new();
        let first = encrypted(role, &dir.0, "pw").await.unwrap();
        assert_eq!(first.report.key, FileState::Created);
        let key = first.report.paths.key.clone();
        let sealed = std::fs::read(&key).unwrap();
        assert_eq!(sealed.len(), 94);
        assert!(sealed.starts_with(b"SHAARKEY"));
        let again = encrypted(role, &dir.0, "pw").await.unwrap();
        assert_eq!(again.report.key, FileState::Kept);
        assert_eq!(
            again.identity.public_key_bytes(),
            first.identity.public_key_bytes()
        );
        let wrong = encrypted(role, &dir.0, "other").await.unwrap_err();
        assert!(
            matches!(wrong, ProvisionError::Key(IdentityError::WrongPassword)),
            "{wrong}"
        );
        assert_eq!(std::fs::read(&key).unwrap(), sealed);
    }
    let dir = FixtureDir::new();
    let plain = provision(Role::Server, &dir.0, None, None).await.unwrap();
    let seed = std::fs::read(&plain.report.paths.key).unwrap();
    let refused = encrypted(Role::Server, &dir.0, "pw").await.unwrap_err();
    assert!(
        matches!(refused, ProvisionError::PlainKeyExists),
        "{refused}"
    );
    assert_eq!(std::fs::read(&plain.report.paths.key).unwrap(), seed);
}

#[tokio::test]
async fn an_import_is_sealed_and_a_refused_one_creates_nothing() {
    let dir = FixtureDir::new();
    let identity = Identity::from_seed([9; 32]);
    let text = identity.export_text().unwrap();
    let key = dir.0.join("new").join("shaar.key");
    import_key_encrypted(&key, "not a key", password("pw"))
        .await
        .unwrap_err();
    assert!(!dir.0.join("new").exists());
    import_key_encrypted(&key, &text, password("pw"))
        .await
        .unwrap();
    let sealed = std::fs::read(&key).unwrap();
    assert_eq!(sealed.len(), 94);
    assert!(sealed.starts_with(b"SHAARKEY"));
    assert!(!sealed.windows(32).any(|window| window == [9; 32]));
    let opened = Identity::load_with_password(&key, "pw").await.unwrap();
    assert_eq!(opened.public_key_bytes(), identity.public_key_bytes());
    let again = import_key_encrypted(&key, &text, password("pw"))
        .await
        .unwrap_err();
    assert!(again.contains("not overwritten"), "{again}");
    assert_eq!(std::fs::read(&key).unwrap(), sealed);
}
