# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Reversible bounded-resource integration for the private KRPC socket owner."""
from __future__ import annotations


def edits() -> dict[str, list[tuple[str, str]]]:
    return {
        "src/lib.rs": [
            ("mod dht;\n", "mod dht;\nmod resource;\n"),
        ],
        "src/actor/socket.rs": [
            (
                "    /// Receive one datagram. Waits for readability, then calls",
                '''    async fn send_to_owned(&self, buffer: &[u8], target: SocketAddr, deadline: Option<tokio::time::Instant>) -> io::Result<()> {
        let transmit = noq_udp::Transmit {
            destination: target,
            ecn: None,
            contents: buffer,
            segment_size: None,
            src_ip: None,
        };
        loop {
            match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, self.socket.writable()).await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "owned operation deadline elapsed"))??,
                None => self.socket.writable().await?,
            }
            if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "owned operation deadline elapsed"));
            }
            match self.socket.try_io(Interest::WRITABLE, || {
                self.state.send((&self.socket).into(), &transmit)
            }) {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => return Err(error),
            }
        }
    }

    /// Receive one datagram. Waits for readability, then calls''',
            ),
            (
                "use super::config::Config;\n",
                "use super::config::Config;\n#[path = \"socket/resources.rs\"]\nmod resources;\n#[path = \"socket/owned.rs\"]\nmod owned_socket;\n",
            ),
            (
                "const MIN_REQUEST_TIMEOUT: Duration = Duration::from_millis(500);\n",
                (
                    "const MIN_REQUEST_TIMEOUT: Duration = Duration::from_millis(500);\n"
                    "const MIN_OWNED_GET_TIMEOUT: Duration = Duration::from_millis(900);\n"
                    "/// Longest a request may stay unanswered. Slow answers feed the RTT estimate "
                    "and raise the\n"
                    "/// timeout, so the cap bounds what they can build up.\n"
                    "const MAX_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);\n"
                ),
            ),
            (
                "    fn find_by_tid(&self, tid: u32) -> Result<usize, usize> {\n",
                "    /// Drops a request that got no answer (timed out or cancelled) without feeding its age to\n    /// the RTT estimate: a timeout is not a round-trip sample, and counting it made the timeout\n    /// grow with every dead node of a lookup round.\n    fn forget(&mut self, key: u32) {\n        if let Ok(index) = self.find_by_tid(key) {\n            self.requests.remove(index);\n        }\n    }\n\n    fn find_by_tid(&self, tid: u32) -> Result<usize, usize> {\n",
            ),
            (
                "        self.estimated_rtt + self.deviation_rtt.mul_f64(4.0)\n    }\n",
                "        (self.estimated_rtt + self.deviation_rtt.mul_f64(4.0)).min(MAX_REQUEST_TIMEOUT)\n    }\n",
            ),
            (
                "    outbox: VecDeque<(Vec<u8>, SocketAddr)>,\n",
                "    outbox: VecDeque<(Vec<u8>, SocketAddr)>,\n    owned: Option<owned_socket::OwnedSocket>,\n",
            ),
            (
                "            outbox: VecDeque::new(),\n",
                "            outbox: VecDeque::new(),\n            owned: None,\n",
            ),
            (
                "        self.inflight_requests.cleanup();\n",
                "        if self.owned.is_some() {\n            self.maintain_owned_requests();\n        } else {\n            self.inflight_requests.cleanup();\n        }\n",
            ),
            (
                "    pub fn inflight(&self, transaction_id: &u32) -> bool {\n        self.inflight_requests.get(*transaction_id).is_some()\n    }",
                "    pub fn inflight(&self, transaction_id: &u32) -> bool {\n        if self.owned.is_some() {\n            self.owned_inflight(*transaction_id)\n        } else {\n            self.inflight_requests.get(*transaction_id).is_some()\n        }\n    }",
            ),
            (
                "        match self.inflight_requests.remove(message.transaction_id) {\n            Some(request) => {\n                if compare_socket_addr(&request.to, from) {\n                    return true;\n                } else {",
                "        if self.owned.is_some() {\n            self.maintain_owned_requests();\n            return self.accept_owned_response(message.transaction_id, *from);\n        }\n        match self.inflight_requests.remove(message.transaction_id) {\n            Some(request) => {\n                if compare_socket_addr(&request.to, from) {\n                    return true;\n                } else {",
            ),
            (
                "    pub fn response(\n        &mut self,\n        address: SocketAddrV4,\n        transaction_id: u32,\n        response: ResponseSpecific,\n    ) {\n        let message =",
                "    pub fn response(\n        &mut self,\n        address: SocketAddrV4,\n        transaction_id: u32,\n        response: ResponseSpecific,\n    ) {\n        if self.owned.is_some() {\n            if let Err(error) = self.response_owned(address, transaction_id, response) {\n                if let Some(owned) = self.owned.as_mut() { owned.failure = Some(error); }\n            }\n            return;\n        }\n        let message =",
            ),
            (
                "    pub fn error(&mut self, address: SocketAddrV4, transaction_id: u32, error: ErrorSpecific) {\n        let message =",
                "    pub fn error(&mut self, address: SocketAddrV4, transaction_id: u32, error: ErrorSpecific) {\n        if self.owned.is_some() {\n            if let Err(error) = self.error_owned(address, transaction_id, error) {\n                if let Some(owned) = self.owned.as_mut() { owned.failure = Some(error); }\n            }\n            return;\n        }\n        let message =",
            ),
            (
                "        while let Some((bytes, addr)) = self.outbox.pop_front() {\n            if let Err(e) = self.io.send_to(&bytes, addr).await {",
                "        if self.owned.is_some() {\n            self.flush_owned().await;\n            return;\n        }\n        while let Some((bytes, addr)) = self.outbox.pop_front() {\n            if let Err(e) = self.io.send_to(&bytes, addr).await {",
            ),
            (
                "    pub(crate) fn send_datagram(&mut self, bytes: Vec<u8>, address: SocketAddrV4) {\n        self.outbox.push_back((bytes, address.into()));\n    }",
                "    pub(crate) fn send_datagram(&mut self, bytes: Vec<u8>, address: SocketAddrV4) {\n        if self.owned.is_some() {\n            if let Err(error) = self.send_datagram_owned(bytes, address) {\n                if let Some(owned) = self.owned.as_mut() { owned.failure = Some(error); }\n            }\n        } else {\n            self.outbox.push_back((bytes, address.into()));\n        }\n    }",
            ),
            (
                "                                    \"Received response message\"\n                                );\n\n                                self.is_expected_response(&message, &from)",
                "                                    \"Received response message\"\n                                );\n\n                                self.is_expected_owned_publication_response(&message, &from)",
            ),
            (
                "                                    \"Received error message\"\n                                );\n\n                                self.is_expected_response(&message, &from)",
                "                                    \"Received error message\"\n                                );\n\n                                self.is_expected_owned_publication_response(&message, &from)",
            ),
        ],
    }
