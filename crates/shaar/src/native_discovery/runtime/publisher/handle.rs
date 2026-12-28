// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use iroh_base::TransportAddr;
use tokio::sync::{mpsc, oneshot, watch};

use super::super::owner::{Command, PUBLISH_BOUND, RuntimeError, bounded_replace};
use super::super::publisher::fault::ClockLatch;
use super::super::publisher::{Desired, PublicationStatus};

pub(super) type YggMapping = (
    &'static str,
    watch::Receiver<crate::network::signaling::ports::mapping::State>,
);

#[derive(Clone)]
pub(crate) struct PublicationHandle {
    pub(super) commands: mpsc::Sender<Command>,
    pub(super) clock_fault: ClockLatch,
    desired: tokio::sync::watch::Sender<Desired>,
    ygg_mapping: tokio::sync::watch::Sender<Option<YggMapping>>,
}

impl super::RuntimeOwner {
    pub(crate) fn publication_handle(&self) -> PublicationHandle {
        PublicationHandle {
            commands: self.commands.clone(),
            clock_fault: self.clock_fault.clone(),
            desired: self.desired.clone(),
            ygg_mapping: self.ygg_mapping.clone(),
        }
    }
}

impl PublicationHandle {
    pub(crate) fn observe(&self, events: super::super::publisher::fault::PublicationEvents) {
        self.clock_fault.observe(events);
    }

    /// Wait for any current signature, then release the watch before touching sinks.
    pub(crate) fn network_changed(&self, reflexive: &super::resolver::ReflexiveControl) {
        self.desired.send_replace(Desired::Ineligible);
        reflexive.network_changed();
    }

    /// Update signing eligibility without cancelling an already signed PUT.
    pub(crate) fn desire(&self, snapshot: &[TransportAddr]) {
        self.desired
            .send_replace(Desired::Snapshot(snapshot.to_vec()));
    }

    #[cfg(test)]
    pub(crate) fn desires_for_tests(&self, snapshot: &[TransportAddr]) -> bool {
        matches!(&*self.desired.borrow(), Desired::Snapshot(list) if list == snapshot)
    }

    pub(crate) fn hand_ygg_mapping(
        &self,
        scheme: &'static str,
        mapping: tokio::sync::watch::Receiver<crate::network::signaling::ports::mapping::State>,
    ) -> bool {
        self.ygg_mapping.send_replace(Some((scheme, mapping)));
        true
    }

    /// cancel-safe: NO — queue admission can precede response delivery; publisher retains cleanup.
    pub(crate) async fn replace_with_admission(
        &self,
        snapshot: Vec<TransportAddr>,
        admitted: oneshot::Sender<()>,
    ) -> Result<(), RuntimeError> {
        self.replace_inner(
            snapshot,
            tokio::time::Instant::now() + PUBLISH_BOUND,
            Some(admitted),
        )
        .await
    }

    async fn replace_inner(
        &self,
        snapshot: Vec<TransportAddr>,
        deadline: tokio::time::Instant,
        admitted: Option<oneshot::Sender<()>>,
    ) -> Result<(), RuntimeError> {
        let result = self.send_replacement(snapshot, deadline, admitted).await;
        self.clock_fault.note(&result);
        result
    }

    async fn send_replacement(
        &self,
        snapshot: Vec<TransportAddr>,
        deadline: tokio::time::Instant,
        admitted: Option<oneshot::Sender<()>>,
    ) -> Result<(), RuntimeError> {
        if let Some(error) = self.clock_fault.error() {
            return Err(error);
        }
        let (reply, response) = oneshot::channel();
        tokio::time::timeout_at(
            deadline,
            self.commands.send(Command::Replace(
                bounded_replace(snapshot),
                deadline,
                reply,
                admitted,
            )),
        )
        .await
        .map_err(|_| RuntimeError::DeadlineExceeded)?
        .map_err(|_| RuntimeError::Closed)?;
        tokio::time::timeout_at(deadline, response)
            .await
            .map_err(|_| RuntimeError::DeadlineExceeded)?
            .map_err(|_| RuntimeError::Closed)?
    }

    pub(crate) async fn query_publication_status(&self) -> Option<PublicationStatus> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(Command::PublicationStatus(reply))
            .await
            .ok()?;
        response.await.ok()
    }

    /// Revokes the current publication generation and cancels any in-flight
    /// or queued publication; resolves with the publisher's withdraw result.
    /// The withdraw command is owned by the publisher task: a caller that
    /// stops awaiting it does not cancel the withdraw.
    pub(crate) async fn withdraw(&self) -> Result<(), RuntimeError> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(Command::Withdraw(reply))
            .await
            .map_err(|_| RuntimeError::Closed)?;
        response.await.map_err(|_| RuntimeError::Closed)?
    }
}
