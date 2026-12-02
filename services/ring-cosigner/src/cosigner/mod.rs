//! The co-signer as a chain of rules.
//!
//! A new check is one type and one `then`.
//!
//! ```ignore
//! struct BusinessHours;
//!
//! #[async_trait]
//! impl CoSignRule for BusinessHours {
//!     async fn check_allowed(
//!         &self,
//!         operation: &Operation<'_>,
//!     ) -> Result<ApprovalDecision, RingCosignerError> {
//!         Ok(if open_now() {
//!             ApprovalDecision::Allowed
//!         } else {
//!             ApprovalDecision::Refused(CoSignRefusal::NotApproved)
//!         })
//!     }
//! }
//!
//! CoSigner::new(key, ListRule::new(parties, lists).then(BusinessHours).then(window));
//! ```
//!
//! A reserving rule keys state by `Operation::request_digest` and runs last.

mod direct;
mod lists;
mod rule;
mod scope;

use async_trait::async_trait;
use solana_address::Address;
use zolana_operator_custody::SigningIdentity;

#[cfg(test)]
pub(crate) use self::lists::{List, ListDecision, ListEntry, Lists, Subject};
pub use self::{
    direct::DirectCoSign,
    lists::{co_sign_lists, edit_co_sign_list},
    scope::ApprovedCall,
};
pub(crate) use self::{
    lists::{FrameParties, ListRule, Parties, PartySource, StoredLists},
    rule::{ApprovalDecision, Chain, CoSignRule, Operation},
};
use ring_service_core::landing::FinalizedTip;

use crate::{
    cosign::{CoSignDecision, CoSignPolicy, CoSignRequest, CoSignSettlement, RequestDigest},
    error::RingCosignerError,
};

/// Signs what its rule admits.
pub(crate) struct CoSigner<R> {
    signer: SigningIdentity,
    pub(crate) rule: R,
}

impl<R: CoSignRule> CoSigner<R> {
    pub(crate) const fn new(signer: SigningIdentity, rule: R) -> Self {
        Self { signer, rule }
    }

    /// `first` judges ahead of the rules the co-signer holds.
    #[must_use]
    pub(crate) fn after<G: CoSignRule>(self, first: G) -> CoSigner<Chain<G, R>> {
        CoSigner {
            signer: self.signer,
            rule: first.then(self.rule),
        }
    }
}

#[async_trait]
impl<R: CoSignRule> CoSignPolicy for CoSigner<R> {
    fn signer(&self) -> Option<Address> {
        Some(self.signer.address())
    }

    async fn decide(&self, request: &CoSignRequest) -> Result<CoSignDecision, RingCosignerError> {
        let decision = self
            .rule
            .check_allowed(&Operation {
                frame: request.into(),
                flows: &request.flows,
                sender: request.sender,
                request_digest: RequestDigest::compute(&self.signer.address(), &request.message),
            })
            .await?;
        Ok(match decision {
            // A failed signature keeps the reservation, a repeat of the message signs under it.
            ApprovalDecision::Allowed => {
                CoSignDecision::Signed(self.signer.sign(&request.message.serialize()).await?)
            }
            ApprovalDecision::Refused(refusal) => CoSignDecision::Refused(refusal),
        })
    }

    async fn settle(&self, settlement: CoSignSettlement) -> Result<(), RingCosignerError> {
        self.rule.settle(settlement).await
    }

    async fn sweep(&self, tip: FinalizedTip) -> Result<(), RingCosignerError> {
        self.rule.sweep(tip).await
    }
}

#[cfg(test)]
mod tests;
