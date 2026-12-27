// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Purpose-nested submodule of `wire`: a peer that answers every query with
//! one BEP 42 address vote and records every PUT, so that a test sees all
//! publications of a window, whatever the order of the walks and the PUTs.

impl super::LoopbackPeer {
    /// Answers every query for `window`, each GET voting `vote`, and returns
    /// the PUTs in order of arrival, repeats of one sequence dropped.
    ///
    /// cancel-safe: NO — cancellation may interrupt a reply.
    #[allow(dead_code)] // The composed #[path] inclusion does not call it.
    pub(crate) async fn serve_votes(
        &mut self,
        vote: std::net::Ipv4Addr,
        window: std::time::Duration,
    ) -> Vec<super::CapturedPut> {
        use super::ReplyKind;
        let mut puts: Vec<super::CapturedPut> = Vec::new();
        let until = tokio::time::Instant::now() + window;
        loop {
            let mut packet = [0; super::MAX_PACKET];
            let receive = super::recv_krpc(&self.socket, &mut packet);
            let Ok(received) = tokio::time::timeout_at(until, receive).await else {
                return puts;
            };
            let (source, parsed) = received.expect("owned KRPC receive");
            let transaction = super::bytes_field(&parsed, b"t").expect("transaction id");
            let reply = match super::bytes_field(&parsed, b"q").expect("KRPC method") {
                b"get" => {
                    let mut reply = super::response(transaction, ReplyKind::Get);
                    let mut ip = vote.octets().to_vec();
                    ip.extend_from_slice(&6881_u16.to_be_bytes());
                    let super::Value::Dict(fields) = &mut reply else {
                        panic!("KRPC replies are dictionaries");
                    };
                    fields.insert(b"ip".to_vec(), super::Value::Bytes(ip));
                    reply
                }
                b"put" => {
                    let arguments = super::field(&parsed, b"a").expect("PUT arguments");
                    let put = super::CapturedPut::from_arguments(arguments);
                    if puts.last().is_none_or(|last| last.sequence != put.sequence) {
                        puts.push(put);
                    }
                    super::response(transaction, ReplyKind::PutAcknowledgement)
                }
                b"find_node" => super::response(transaction, ReplyKind::FindNode),
                b"ping" => super::response(transaction, ReplyKind::Ping),
                other => panic!("unexpected KRPC method: {other:?}"),
            };
            self.reply(source, reply).await;
        }
    }
}
