// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use super::*;

const SERVER: [u8; 32] = [7; 32];
const STAMP: u64 = 1_700_000_000_000_000;

fn scratch() -> std::path::PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "shaar-address-key-facade-{}-{}",
        std::process::id(),
        iroh_base::SecretKey::generate().public()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn imported_text_opens_what_the_original_sealed() {
    let original = AddressKey::from_bytes([0xC7; 32]);
    let text = original.export_text().unwrap();
    let imported = AddressKey::import_text(text.as_str()).unwrap();
    let value = seal_addresses(&original, &SERVER, STAMP, &mixed()).unwrap();
    assert_eq!(
        open_addresses(&imported, &SERVER, STAMP, &value).unwrap(),
        mixed()
    );
}

#[test]
fn bad_text_is_refused_without_echoing_it() {
    let cases: Vec<String> = vec![
        String::new(),
        "   \t\n ".to_owned(),
        "!!! not base58 at all !!!".to_owned(),
        bs58::encode(&[0x11; 38]).into_string(),
        bs58::encode(&[0x11; 16]).into_string(),
    ];
    for text in &cases {
        let error = AddressKey::import_text(text).expect_err(text);
        let rendered = error.to_string();
        let trimmed = text.trim();
        assert!(
            !rendered.contains(trimmed) || trimmed.is_empty(),
            "error echoed the input: {rendered}"
        );
    }
}

#[tokio::test]
async fn store_new_then_load_matches_and_an_existing_file_is_untouched() {
    let directory = scratch();
    let path = directory.join("address.key");
    let key = AddressKey::from_bytes([0x5A; 32]);
    key.store_new(&path).await.unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let before = std::fs::read(&path).unwrap();
    let other = AddressKey::from_bytes([0x66; 32]);
    assert!(matches!(
        other.store_new(&path).await,
        Err(IdentityError::AlreadyExists)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before, "bytes changed");

    let loaded = AddressKey::load(&path).await.unwrap();
    let value = seal_addresses(&key, &SERVER, STAMP, &mixed()).unwrap();
    assert_eq!(
        open_addresses(&loaded, &SERVER, STAMP, &value).unwrap(),
        mixed()
    );
    std::fs::remove_dir_all(&directory).unwrap();
}

#[tokio::test]
async fn a_missing_or_wrong_size_file_is_an_error() {
    let directory = scratch();
    assert!(
        AddressKey::load(&directory.join("missing.key"))
            .await
            .is_err()
    );

    let path = directory.join("short.key");
    AddressKey::from_bytes([1; 32])
        .store_new(&path)
        .await
        .unwrap();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    std::io::Write::write_all(&mut file, &[0xAB; 31]).unwrap();
    drop(file);
    assert!(AddressKey::load(&path).await.is_err());
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn debug_hides_the_bytes_and_the_exported_text() {
    let key = AddressKey::from_bytes([0xA5; 32]);
    let rendered = format!("{:?}", key);
    assert_eq!(rendered, "AddressKey(..)");
    assert!(!rendered.contains(&hex(&[0xA5; 32])));
    let text = key.export_text().unwrap();
    assert!(!rendered.contains(text.as_str()));
}

fn mixed() -> Vec<SocketAddr> {
    vec![
        "203.0.113.7:4433".parse().unwrap(),
        "[2001:db8::7]:4433".parse().unwrap(),
    ]
}
