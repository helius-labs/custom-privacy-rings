use async_trait::async_trait;

use ring_service_core::landing::FinalizedTip;

use crate::{
    cosign::{CoSignFlows, CoSignRefusal, CoSignSettlement, RequestDigest, Sender},
    error::RingCosignerError,
    transfer_debits::FrameSource,
};

pub(crate) struct Operation<'a> {
    pub(crate) frame: FrameSource<'a>,
    pub(crate) flows: &'a CoSignFlows,
    pub(crate) sender: Sender,
    /// Reservation key bound to signer and message.
    pub(crate) request_digest: RequestDigest,
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApprovalDecision {
    Allowed,
    Refused(CoSignRefusal),
}

/// One check of the co-signer, the only extension point.
#[async_trait]
pub(crate) trait CoSignRule: Send + Sync {
    async fn check_allowed(
        &self,
        operation: &Operation<'_>,
    ) -> Result<ApprovalDecision, RingCosignerError>;

    /// Keeps or frees what `check_allowed` reserved under the settled digest.
    async fn settle(&self, _settlement: CoSignSettlement) -> Result<(), RingCosignerError> {
        Ok(())
    }

    /// Settles one bounded page of what `check_allowed` reserved for a wallet send.
    async fn sweep(&self, _tip: FinalizedTip) -> Result<(), RingCosignerError> {
        Ok(())
    }

    /// `next` runs only when `self` allows the operation.
    fn then<R: CoSignRule>(self, next: R) -> Chain<Self, R>
    where
        Self: Sized,
    {
        Chain { first: self, next }
    }
}

/// Two rules in order, itself a rule.
pub(crate) struct Chain<A, B> {
    first: A,
    next: B,
}

#[async_trait]
impl<A: CoSignRule, B: CoSignRule> CoSignRule for Chain<A, B> {
    async fn check_allowed(
        &self,
        operation: &Operation<'_>,
    ) -> Result<ApprovalDecision, RingCosignerError> {
        match self.first.check_allowed(operation).await? {
            ApprovalDecision::Allowed => {}
            refused @ ApprovalDecision::Refused(_) => return Ok(refused),
        }
        match self.next.check_allowed(operation).await {
            Ok(ApprovalDecision::Allowed) => Ok(ApprovalDecision::Allowed),
            // First rule frees its reservation when no signature leaves the service.
            unsigned => {
                self.first
                    .settle(CoSignSettlement::Failed(operation.request_digest))
                    .await?;
                unsigned
            }
        }
    }

    async fn settle(&self, settlement: CoSignSettlement) -> Result<(), RingCosignerError> {
        self.first.settle(settlement).await?;
        self.next.settle(settlement).await
    }

    async fn sweep(&self, tip: FinalizedTip) -> Result<(), RingCosignerError> {
        self.first.sweep(tip).await?;
        self.next.sweep(tip).await
    }
}
