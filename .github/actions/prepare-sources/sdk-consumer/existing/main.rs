#![forbid(unsafe_code)]
//! An application with its own `multibase` and `tokio`, after it added the SDK. CI only builds it.

use shaar::PeerKey;

#[tokio::main]
async fn main() {
    let text = multibase::encode(multibase::Base::Base58Btc, b"existing application");
    let parsed = tokio::spawn(async move { text.parse::<PeerKey>().is_ok() }).await;
    println!("{parsed:?}");
}
