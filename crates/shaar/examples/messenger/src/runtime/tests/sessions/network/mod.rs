//! Two runtimes on a composed network of their own, with no address directory: a contact is
//! dialed by its key alone, also after that key has changed. The two sides reach different
//! Yggdrasil nodes, which are not connected, so neither the standby nor the punch signaling
//! leads from one to the other: a delivery needs the addresses of the looked-up record.

mod nodes;

use self::nodes::Nodes;
use super::super::within;
use super::follow::{
    Home, accept, add, change, each_once, followed, followed_first, is_moved, said, served, until,
};
use crate::bridge::Action;

#[tokio::test]
async fn two_runtimes_dial_by_key_alone_and_deliver_to_a_changed_key() {
    let nodes = Nodes::start().await;
    let (home_a, home_b) = (Home::over(nodes.net(0)), Home::over(nodes.net(1)));
    let (mut a, code_a) = served(&home_a).await;
    let (mut b, code_b) = served(&home_b).await;
    // A dial that finds no record waits out the retry pause.
    let old = home_a.own_key(1).await;
    nodes.published(old).await;
    nodes.published(home_b.own_key(1).await).await;
    add(&mut a, 1, code_b).await;
    add(&mut b, 1, code_a).await;
    accept(&mut a, 1).await;
    accept(&mut b, 1).await;
    said(&mut a, 1, 1).await;
    said(&mut b, 1, 2).await;

    a.send(change());
    until(&mut a, is_moved).await;
    assert_eq!(followed(&mut b).await, followed_first());
    said(&mut b, 1, 3).await;
    said(&mut a, 2, 4).await;

    within(b.handle.shutdown()).await;
    let new = home_a.own_key(2).await;
    assert_ne!(new, old);
    assert_eq!(home_b.keys_of_contact().await, (vec![new], new));
    // Started again, B holds the new key only and has to find it by that key.
    let mut b = home_b.boot();
    b.send(Action::PageReady);
    said(&mut b, 1, 5).await;
    each_once(&mut a, 2, &[1, 2, 3, 4, 5]).await;
    each_once(&mut b, 1, &[1, 2, 3, 4, 5]).await;
    within(a.handle.shutdown()).await;
    within(b.handle.shutdown()).await;
    nodes.close().await;
}
