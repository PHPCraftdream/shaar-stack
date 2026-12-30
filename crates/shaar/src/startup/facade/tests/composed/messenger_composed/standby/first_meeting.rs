//! Two devices of one network whose outer addresses nobody has told them yet.

use super::*;

/// #1002: neither side knows its outer address and no record is found, and B's Answer names
/// nothing that answers. A's Offer names its home address, so B sends there and the direct path
/// opens. Turns red when such an Offer goes out empty.
#[tokio::test]
async fn a_device_that_knows_only_its_home_address_is_still_met_directly() {
    const A: u8 = 253;
    const B: u8 = 254;
    let mut pair = unrecorded(A, B, 94).await;
    hidden_home::show(pair.a.local_addr().expect("a bound address").port());
    let payload: &[u8] = b"at home";
    let direct = async {
        loop {
            let dialed = pair.a.connect(PeerTarget::by_key(key(B)));
            let opened = dialed.await.expect("the dial reaches B");
            let path = opened.path();
            assert_reply(&exchange(opened, payload).await, key(A), payload);
            assert_eq!(pair.served.try_recv().ok(), Some(key(A)), "B served it");
            if path == StreamPath::Native {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    timeout(WAIT * 2, direct)
        .await
        .expect("the direct path opens without a record");
    pair.closed().await;
}
