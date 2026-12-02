use std::{
    collections::HashSet,
    sync::{Mutex, PoisonError},
};

use solana_address::Address;
use solana_signer::Signer;
use spr_client::{AsyncRpc, ReservedKeys, RingPayment, RingTransferRequest, RingTransfers};
use spr_keypair::viewing_key::ViewTag;
use spr_transaction::instructions::transact::ConfidentialTransaction;
use zolana_ring_keys::{RingAddress, RingPaymentRequest};
use zolana_ring_policy::Member;

use crate::{
    client::{RingClient, RingIndexerBackend},
    pipeline::{
        AnonymousPayment, AnonymousTransfer, CustomRingTransfer, CustomRingTransferInput,
        OwnerSource, UtxoData,
    },
    submission::RingOperation,
    viewing_history::TransferTags,
    CustomRing, RingError, RingSubmission, SignatureHistory,
};

#[cfg(test)]
#[path = "../tests/transfer/wallet_payment.rs"]
mod tests;

pub struct RingProving<'a, R, I> {
    pub client: &'a RingClient<R, I>,
    pub ring: CustomRing,
    pub payer: &'a (dyn Signer + Sync),
    /// Signers beyond `payer`, the owner rail's owner when it is not `payer`.
    pub signers: &'a [&'a (dyn Signer + Sync)],
}

pub struct OwnerRingTransfers<'a, R, I>(pub RingProving<'a, R, I>);

/// Core's owner signs inside the proof, a public signer under its key is refused.
pub struct AnonymousRingTransfers<'a, R, I> {
    proving: RingProving<'a, R, I>,
    payees: &'a [RingPaymentRequest],
    tags: SenderTags<'a>,
}

enum SenderTags<'a> {
    Once(Mutex<Option<TransferTags>>),
    Fresh {
        next: &'a (dyn Fn() -> Result<TransferTags, RingError> + Sync),
        seen: Mutex<HashSet<ViewTag>>,
    },
}

impl<'a, R, I> AnonymousRingTransfers<'a, R, I> {
    /// Reserves one fresh sender tag per payment.
    pub fn new(
        proving: RingProving<'a, R, I>,
        next_tags: &'a (dyn Fn() -> Result<TransferTags, RingError> + Sync),
    ) -> Self {
        Self {
            proving,
            payees: &[],
            tags: SenderTags::Fresh {
                next: next_tags,
                seen: Mutex::new(HashSet::new()),
            },
        }
    }

    /// Consumes one explicit sender tag at most once.
    pub fn single_use(proving: RingProving<'a, R, I>, tags: TransferTags) -> Self {
        Self {
            proving,
            payees: &[],
            tags: SenderTags::Once(Mutex::new(Some(tags))),
        }
    }

    #[must_use = "use the updated transfers"]
    pub fn with_payees(mut self, payees: &'a [RingPaymentRequest]) -> Self {
        self.payees = payees;
        self
    }

    fn transfer<'r>(
        &self,
        request: &'r RingTransferRequest<'_>,
    ) -> Result<AnonymousTransfer<'r>, RingError> {
        let owner = request
            .authorizer
            .owner()
            .ok_or(RingError::MissingAnonymousSigner)?;
        let payment = &request.payment;
        let payee = self.resolve_payee(payment)?;
        let mut transfer = self
            .proving
            .transfer(&request.keys, request.transaction.clone())
            .with_anonymous_owner(OwnerSource::Authorized {
                authorizer: &request.authorizer,
                owner,
            })
            .with_payment(AnonymousPayment {
                to: payee.address().clone(),
                asset: payment.asset,
                amount: payment.amount,
                reply: None,
                data: UtxoData::default(),
                request_tag: payee.tag,
            })?;
        if let Some(list_salt) = payee.list_salt().copied() {
            let member =
                Member::from_bytes(payment.recipient.signing_pubkey.owner_proof_input_hash()?)?;
            transfer = transfer.with_list_salt(member, list_salt);
        }
        Ok(transfer.with_tags(self.tags.take()?))
    }

    fn resolve_payee(&self, payment: &RingPayment) -> Result<RingPaymentRequest, RingError> {
        let ring_program_id = self.proving.ring.program_id();
        let mut for_recipient = self
            .payees
            .iter()
            .filter(|payee| {
                payee.address().recipient == payment.recipient
                    && payee.address().ring_program_id == ring_program_id
            })
            .peekable();
        if for_recipient.peek().is_none() {
            return Ok(RingPaymentRequest::new(RingAddress {
                recipient: payment.recipient,
                ring_program_id,
            }));
        }
        let mut matched = for_recipient.filter(|payee| {
            payee.mint.is_none_or(|mint| mint == payment.asset.asset)
                && payee.amount.is_none_or(|amount| amount == payment.amount)
        });
        let Some(first) = matched.next() else {
            return Err(RingError::PaymentRequestMismatch);
        };
        if matched.next().is_some() {
            return Err(RingError::AmbiguousPaymentRequest);
        }
        Ok(first.clone())
    }
}

impl<R: AsyncRpc + SignatureHistory, I: RingIndexerBackend> RingTransfers
    for AnonymousRingTransfers<'_, R, I>
{
    type Error = RingError;
    type Prepared = RingSubmission<'static>;

    fn ring_program_id(&self) -> Address {
        self.proving.ring.program_id()
    }

    async fn prepare(
        &self,
        request: RingTransferRequest<'_>,
    ) -> Result<RingSubmission<'static>, RingError> {
        self.proving.prove(self.transfer(&request)?).await
    }
}

impl<R, I> RingProving<'_, R, I> {
    fn transfer<'r>(
        &self,
        keys: &'r ReservedKeys<'_>,
        transaction: ConfidentialTransaction,
    ) -> CustomRingTransfer<'r> {
        CustomRingTransfer::new(CustomRingTransferInput {
            ring: self.ring,
            sender: keys,
            nullifier_key: None,
            transaction,
        })
        .with_proof_authority(keys)
    }
}

impl<R: AsyncRpc + SignatureHistory, I: RingIndexerBackend> RingProving<'_, R, I> {
    /// A refusal a fresh proof fixes needs a new prepare.
    async fn prove<'r>(
        &self,
        operation: impl Into<RingOperation<'r>>,
    ) -> Result<RingSubmission<'static>, RingError> {
        let mut submission = RingSubmission::new(operation);
        submission
            .prove(self.client, self.payer, self.signers)
            .await?;
        submission.detached()
    }
}

impl<R, I> OwnerRingTransfers<'_, R, I> {
    fn transfer<'r>(
        &self,
        request: &'r RingTransferRequest<'_>,
    ) -> Result<CustomRingTransfer<'r>, RingError> {
        // Core reserves only default-ring notes.
        if request.authorizer.owner().is_some() {
            return Err(RingError::InProofDefaultRingInput { index: 0 });
        }
        let payment = &request.payment;
        let mut transaction = request.transaction.clone();
        transaction.transfer_with_ring(
            &payment.recipient,
            payment.asset,
            payment.amount,
            Some(self.0.ring.program_id()),
        )?;
        Ok(self
            .0
            .transfer(&request.keys, transaction)
            .with_authorizer(&request.authorizer))
    }
}

impl<R: AsyncRpc + SignatureHistory, I: RingIndexerBackend> RingTransfers
    for OwnerRingTransfers<'_, R, I>
{
    type Error = RingError;
    type Prepared = RingSubmission<'static>;

    fn ring_program_id(&self) -> Address {
        self.0.ring.program_id()
    }

    async fn prepare(
        &self,
        request: RingTransferRequest<'_>,
    ) -> Result<RingSubmission<'static>, RingError> {
        self.0.prove(self.transfer(&request)?).await
    }
}

impl SenderTags<'_> {
    fn take(&self) -> Result<TransferTags, RingError> {
        match self {
            Self::Once(slot) => slot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .ok_or(RingError::SenderTagReused),
            Self::Fresh { next, seen } => {
                let tags = next()?;
                let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
                if !seen.insert(tags.sender()) {
                    return Err(RingError::SenderTagReused);
                }
                Ok(tags)
            }
        }
    }
}
