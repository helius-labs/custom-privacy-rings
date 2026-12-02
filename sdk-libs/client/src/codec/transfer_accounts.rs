//! The account windows, policy sources and exit destinations a client derives beside a transfer frame.

use custom_ring_interface::{
    cosign::CoSignRequirement, source_map_of, tag, CustomRingError, PolicyWithdrawal, RingPolicy,
    RingTransactData, RootRead, TokenAccountControl, TokenAccountState, TransferApproval,
    TransferLayout, TransferPrefix, RING_TRANSACT_RING_CONFIG_INDEX,
};
use solana_account::Account;
use solana_address::Address;
use solana_sdk_ids::system_program;
use spr_hasher::{
    primitives::{hash_bytes, solana_owner_identity},
    HasherError,
};
use spr_interface::{SOL_ASSET_FIELD, SPL_TOKEN_2022_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID};
use zolana_ring_policy::{ListId, RuleTable, SourceMap};

/// A prefix its builder or a located SPP window fixes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KnownPrefix {
    pub co_signer_pairs: usize,
    pub delegate_mint: bool,
}

impl KnownPrefix {
    /// The prefix of a list whose SPP window starts at `spp`, a delegate frame takes no pair.
    pub fn ending_at(
        frame: &RingTransactData<'_>,
        ring: &RingPolicy,
        spp: usize,
    ) -> Result<Self, CustomRingError> {
        let delegate = frame.rail().is_delegate();
        let slots = spp.checked_sub(
            1 + ring
                .root_registries(RootRead::transfer(ring, delegate))
                .count(),
        );
        let (co_signer_pairs, delegate_mint) = match (delegate, slots) {
            (true, Some(1)) => (0, false),
            (true, Some(2)) => (0, true),
            (false, Some(slots)) if slots % 2 == 0 => (slots / 2, false),
            _ => return Err(CustomRingError::InvalidSettlementAccounts),
        };
        Ok(Self {
            co_signer_pairs,
            delegate_mint,
        })
    }
}

/// The layout of a list its one `ring_auth` slot locates, a second copy or an odd prefix refuses.
pub fn located_layout<'a>(
    frame: &RingTransactData<'_>,
    ring: &RingPolicy,
    ring_auth: &Address,
    accounts: impl ExactSizeIterator<Item = &'a Address>,
) -> Result<TransferLayout, CustomRingError> {
    let len = accounts.len();
    let mut copies = accounts
        .enumerate()
        .filter(|(_, account)| *account == ring_auth);
    let (Some((slot, _)), None) = (copies.next(), copies.next()) else {
        return Err(CustomRingError::RingAuthOutOfSlot);
    };
    let spp = slot
        .checked_sub(RING_TRANSACT_RING_CONFIG_INDEX)
        .ok_or(CustomRingError::RingAuthOutOfSlot)?;
    let mut prefix = KnownPrefix::ending_at(frame, ring, spp)?;
    TransferLayout::new(frame, ring, len, &mut prefix)
}

impl TransferPrefix for KnownPrefix {
    type Error = CustomRingError;

    fn co_signer_pairs(
        &mut self,
        _: usize,
        _: Option<CoSignRequirement>,
    ) -> Result<usize, CustomRingError> {
        Ok(self.co_signer_pairs)
    }

    fn delegate_mint(&mut self, _: usize) -> Result<bool, CustomRingError> {
        Ok(self.delegate_mint)
    }
}

pub trait CoSignerPairs {
    /// `(record, signer)` of each pair.
    fn co_signer_pairs(&self) -> impl Iterator<Item = (usize, usize)>;
}

impl CoSignerPairs for TransferLayout {
    fn co_signer_pairs(&self) -> impl Iterator<Item = (usize, usize)> {
        self.co_signers
            .clone()
            .step_by(2)
            .map(|record| (record, record + 1))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AnonymousExitRefusal {
    #[error("withdrawal token account {0} has a delegate or a close authority")]
    TokenAccountShared(Address),
    #[error("withdrawal token account {0} is at a keypair address, SPP takes an ATA or a PDA")]
    TokenAccountOnCurve(Address),
    #[error("withdrawal destination {0} is not a system account without data")]
    AccountHasData(Address),
}

pub struct WithdrawalTokenAccount {
    pub control: TokenAccountControl,
    pub token_program: Address,
}

impl WithdrawalTokenAccount {
    /// An empty system account can still receive an idempotent ATA create.
    pub fn read(
        account: Option<&Account>,
        mint: &Address,
    ) -> Result<Option<Self>, CustomRingError> {
        let Some(account) = account else {
            return Ok(None);
        };
        if account.owner == system_program::ID && account.data.is_empty() {
            return Ok(None);
        }
        if !is_token_program(&account.owner) {
            return Err(CustomRingError::AnonymousExitTokenAccountInvalid);
        }
        let state = TokenAccountState::unpack(&account.data)?;
        if state.mint != mint.to_bytes() {
            return Err(CustomRingError::AnonymousExitTokenAccountInvalid);
        }
        Ok(Some(Self {
            control: state.control,
            token_program: account.owner,
        }))
    }
}

pub(crate) fn is_token_program(program: &Address) -> bool {
    [SPL_TOKEN_PROGRAM_ID, SPL_TOKEN_2022_PROGRAM_ID].contains(program.as_array())
}

#[derive(Clone, Copy, Debug)]
pub enum AnonymousExitDestination<'a> {
    Sol {
        recipient: &'a Address,
        owner: &'a Address,
        data_len: usize,
    },
    Spl {
        token_account: &'a Address,
        control: &'a TokenAccountControl,
    },
}

impl<'a> AnonymousExitDestination<'a> {
    /// The key the anonymous audit proof proves apart from the hidden owner.
    pub fn named_key(self) -> Result<&'a [u8; 32], AnonymousExitRefusal> {
        match self {
            // Data or a program owner could name a second key.
            Self::Sol {
                recipient,
                owner,
                data_len,
            } => {
                if *owner == system_program::ID && data_len == 0 {
                    Ok(recipient.as_array())
                } else {
                    Err(AnonymousExitRefusal::AccountHasData(*recipient))
                }
            }
            // The proof binds the owner only, a keypair address could be the hidden owner's.
            Self::Spl { token_account, .. } if token_account.is_on_curve() => {
                Err(AnonymousExitRefusal::TokenAccountOnCurve(*token_account))
            }
            Self::Spl {
                control: TokenAccountControl::SoleOwner(owner),
                ..
            } => Ok(owner),
            Self::Spl {
                token_account,
                control: TokenAccountControl::Shared(_),
            } => Err(AnonymousExitRefusal::TokenAccountShared(*token_account)),
        }
    }
}

pub trait WithdrawalLeg: Sized {
    fn new(owner: &[u8; 32], mint: Option<&[u8; 32]>, amount: u64) -> Result<Self, HasherError>;
}

impl WithdrawalLeg for PolicyWithdrawal {
    fn new(owner: &[u8; 32], mint: Option<&[u8; 32]>, amount: u64) -> Result<Self, HasherError> {
        Ok(Self {
            owner: solana_owner_identity(owner)?,
            asset: match mint {
                Some(mint) => hash_bytes(mint)?,
                None => SOL_ASSET_FIELD,
            },
            amount,
        })
    }
}

const TRANSFER_APPROVAL_DATA_LEN: usize = 1 + TransferApproval::BODY_LEN;

pub trait ApprovalEncode {
    /// The instruction data from the tag.
    fn encode(&self) -> [u8; TRANSFER_APPROVAL_DATA_LEN];
}

impl ApprovalEncode for TransferApproval {
    fn encode(&self) -> [u8; TRANSFER_APPROVAL_DATA_LEN] {
        let mut data = [0; TRANSFER_APPROVAL_DATA_LEN];
        data[0] = tag::APPROVE_TRANSFER;
        data[1] = self.position;
        data[2..].copy_from_slice(&self.digest);
        data
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ListRegistry {
    Own,
    Curator(Address),
}

pub trait PolicySources {
    /// The registry serving `list_id`, `None` when the table does not reference it.
    fn registry_for(&self, list_id: ListId) -> Option<ListRegistry>;

    /// The map `policy_hash` was computed over.
    fn source_map(&self) -> Result<SourceMap, CustomRingError>;

    fn rule_table(&self) -> Result<RuleTable, CustomRingError>;
}

impl PolicySources for RingPolicy {
    fn registry_for(&self, list_id: ListId) -> Option<ListRegistry> {
        let slot = self.sources[list_id.slot()];
        (slot.list_id != 0).then(|| match slot.registry {
            registry if registry == Address::default() => ListRegistry::Own,
            registry => ListRegistry::Curator(registry),
        })
    }

    fn source_map(&self) -> Result<SourceMap, CustomRingError> {
        source_map_of(&self.sources)
    }

    fn rule_table(&self) -> Result<RuleTable, CustomRingError> {
        Ok(self.rules.validate(&self.source_map()?)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_data_parses_only_at_its_exact_length_and_tag() {
        let approval = TransferApproval {
            position: 3,
            digest: [9; 32],
        };
        let data = approval.encode();
        assert_eq!(TransferApproval::parse(&data), Some(approval));
        assert_eq!(TransferApproval::parse(&data[..33]), None);
        assert_eq!(
            TransferApproval::parse(&[data.as_slice(), &[0]].concat()),
            None
        );
        let mut other_tag = data;
        other_tag[0] = tag::TRANSFER;
        assert_eq!(TransferApproval::parse(&other_tag), None);
    }
}
