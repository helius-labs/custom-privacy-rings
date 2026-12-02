//! The anonymous rail's slots, the sender's change leading at output 0 and one record body per
//! non-exit slot.

use custom_ring_interface::{stream::slot_tag, MIN_REPLY_LEN};
use rand::{rngs::OsRng, RngCore};
use spr_keypair::{random_blinding, viewing_key::ViewTag, ShieldedAddress, X25519Pubkey};
use spr_transaction::{
    instructions::transact::FinalizedTransaction, Mint, SppProofOutputUtxo, TransactionError,
};
use zolana_ring_keys::bootstrap_slot_tag;

use crate::{
    recipient_delivery::{encrypt_empty_sender_memo, encrypt_sender_memo, OutputBlindings},
    RingRailError, SenderMemo,
};

#[derive(Clone, Debug)]
struct Payment {
    recipient: X25519Pubkey,
    tag: ViewTag,
    sender_memo: Option<SenderMemo>,
}

/// The payments of one anonymous transfer in declared order.
#[must_use]
#[derive(Clone, Debug)]
pub struct AnonymousPlan {
    payments: Vec<Payment>,
    /// One per change slot in slot order, a change slot past them takes random bytes.
    change_tags: Vec<ViewTag>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AnonymousSlot {
    /// A live output at the sender's exact address, its record sealed to the sender.
    Change,
    Payment {
        recipient: X25519Pubkey,
        tag: ViewTag,
    },
    Exit,
    Dummy,
}

impl AnonymousPlan {
    pub fn new() -> Self {
        Self {
            payments: Vec::new(),
            change_tags: Vec::new(),
        }
    }

    /// A relay's plan, the sealed outputs already publish the wallet's tags.
    pub fn from_recipients(recipients: impl IntoIterator<Item = X25519Pubkey>) -> Self {
        recipients.into_iter().fold(Self::new(), Self::with_payment)
    }

    /// Under the recipient's bootstrap tag until a later call replaces it.
    pub fn with_payment(mut self, recipient: X25519Pubkey) -> Self {
        self.payments.push(Payment {
            recipient,
            tag: bootstrap_slot_tag(recipient.u()),
            sender_memo: None,
        });
        self
    }

    /// Tags the latest payment, at the width a ring slot publishes.
    pub fn with_tag(mut self, tag: ViewTag) -> Self {
        if let Some(payment) = self.payments.last_mut() {
            payment.tag = slot_tag(tag);
        }
        self
    }

    /// No tag finds the latest payment, a note its recipient spends in the same frame does.
    pub fn with_random_tag(mut self) -> Self {
        if let Some(payment) = self.payments.last_mut() {
            payment.tag = random_slot_tag();
        }
        self
    }

    pub fn with_sender_memo(mut self, memo: SenderMemo) -> Self {
        if let Some(payment) = self.payments.last_mut() {
            payment.sender_memo = Some(memo);
        }
        self
    }

    /// A tag one change slot publishes, each call names the next change slot.
    pub fn with_sender_tag(mut self, tag: ViewTag) -> Self {
        self.change_tags.push(slot_tag(tag));
        self
    }

    pub fn recipients(&self) -> impl Iterator<Item = X25519Pubkey> + '_ {
        self.payments.iter().map(|payment| payment.recipient)
    }

    /// One length per frame, a slot without a reply carries an empty reply of it.
    fn sender_memo_len(&self) -> Result<Option<usize>, RingRailError> {
        self.payments
            .iter()
            .filter_map(|payment| payment.sender_memo.as_ref())
            .map(SenderMemo::encoded_len)
            .try_fold(None, |longest: Option<usize>, len| {
                Ok(Some(longest.unwrap_or(MIN_REPLY_LEN).max(len?)))
            })
    }

    /// Change leads, every other ring output takes the next payment in declared order.
    pub(crate) fn slots(
        &self,
        outputs: &[SppProofOutputUtxo],
        sender: &ShieldedAddress,
    ) -> Result<Vec<AnonymousSlot>, RingRailError> {
        let published = published_outputs(outputs);
        let change = leading_change(published, sender);
        let mut payments = self.payments.iter();
        let mut slots = Vec::with_capacity(published.len());
        for (slot_index, output) in published.iter().enumerate() {
            let slot = match output.owner_address {
                _ if slot_index < change => AnonymousSlot::Change,
                None => AnonymousSlot::Dummy,
                Some(_) if is_change(output, sender) => {
                    return Err(RingRailError::AnonymousChange { slot_index });
                }
                Some(owner) if output.ring_program_id.is_none() => {
                    if owner.signing_pubkey == sender.signing_pubkey {
                        return Err(RingRailError::RingSenderExit { slot_index });
                    }
                    AnonymousSlot::Exit
                }
                Some(owner) => match payments.next() {
                    Some(payment) if payment.recipient == owner.viewing_pubkey => {
                        AnonymousSlot::Payment {
                            recipient: payment.recipient,
                            tag: payment.tag,
                        }
                    }
                    Some(_) => return Err(RingRailError::RingPaymentSlot { slot_index }),
                    None => return Err(RingRailError::UnplannedRingOutput { slot_index }),
                },
            };
            slots.push(slot);
        }
        match payments.next() {
            Some(_) => Err(RingRailError::RingPaymentSlot {
                slot_index: published.len(),
            }),
            None => Ok(slots),
        }
    }

    /// The tag each slot publishes, `None` on an exit since its owner tag is no view tag.
    /// A frame publishes each tag once and random bytes on a slot that would repeat one, a match
    /// returns every slot of the transaction and equal tags would show two slots share an owner.
    pub(crate) fn tags(&self, slots: &[AnonymousSlot]) -> Vec<Option<ViewTag>> {
        let mut published: Vec<ViewTag> = Vec::new();
        let mut once = |tag: ViewTag| {
            if published.contains(&tag) {
                random_slot_tag()
            } else {
                published.push(tag);
                tag
            }
        };
        let mut change_tags = self.change_tags.iter().copied();
        slots
            .iter()
            .map(|slot| match slot {
                AnonymousSlot::Exit => None,
                AnonymousSlot::Change => {
                    Some(change_tags.next().map_or_else(random_slot_tag, &mut once))
                }
                AnonymousSlot::Dummy => Some(random_slot_tag()),
                AnonymousSlot::Payment { tag, .. } => Some(once(*tag)),
            })
            .collect()
    }

    fn slot_sender_memos(&self, slots: &[AnonymousSlot]) -> Vec<Option<&SenderMemo>> {
        let mut payments = self.payments.iter();
        slots
            .iter()
            .map(|slot| match slot {
                AnonymousSlot::Payment { .. } => payments
                    .next()
                    .and_then(|payment| payment.sender_memo.as_ref()),
                _ => None,
            })
            .collect()
    }
}

impl Default for AnonymousPlan {
    fn default() -> Self {
        Self::new()
    }
}

/// The added change leads, SPL ahead of SOL, then each dataless output `declared` to the sender.
pub(crate) fn ordered_outputs(
    finalized: &FinalizedTransaction,
    declared: &[SppProofOutputUtxo],
) -> Result<Vec<SppProofOutputUtxo>, RingRailError> {
    let outputs = finalized.output_utxos();
    let live =
        |outputs: &[SppProofOutputUtxo]| outputs.iter().filter(|output| !output.is_dummy()).count();
    let appended = outputs
        .iter()
        .zip(declared)
        .all(|(encrypted, declared)| output_identity(encrypted) == output_identity(declared));
    // SPP appends its change today, a builder that leads with it keeps the same frame.
    let first = if appended { declared.len() } else { 0 };
    let added = first..first + live(outputs).saturating_sub(live(declared));
    let rank = |index: usize| {
        let output = &outputs[index];
        if added.contains(&index) {
            if output.asset != Mint::SOL {
                0
            } else {
                1
            }
        } else if is_change(output, finalized.sender()) {
            2
        } else {
            3
        }
    };
    let mut order: Vec<usize> = (0..outputs.len()).collect();
    order.sort_by_key(|index| rank(*index));
    let first_nullifier = finalized.first_nullifier()?;
    let blindings = OutputBlindings::new(&first_nullifier, finalized.blinding_seed())?;
    order
        .iter()
        .zip(0u32..)
        .map(|(index, slot_index)| {
            Ok(SppProofOutputUtxo {
                blinding: blindings.at(slot_index)?,
                ..outputs[*index].clone()
            })
        })
        .collect()
}

pub(crate) struct AnonymousEncryptor<'a> {
    pub rail: &'a crate::RingOutputRail,
    pub first_nullifier: [u8; 32],
    pub outputs: &'a [SppProofOutputUtxo],
    pub slots: &'a [AnonymousSlot],
    pub plan: &'a AnonymousPlan,
    pub form: crate::BodyForm,
}

/// One non-exit slot's bytes, its reply empty without reply metadata.
pub(crate) struct EncryptedOutput {
    pub body: Vec<u8>,
    pub reply: Vec<u8>,
}

impl AnonymousEncryptor<'_> {
    pub(crate) fn encrypt_output(
        &self,
        slot_index: usize,
    ) -> Result<EncryptedOutput, RingRailError> {
        let memo_len = self.plan.sender_memo_len()?;
        if self.slots[slot_index] == AnonymousSlot::Exit {
            return Err(RingRailError::RingOutputFraming { slot_index });
        }
        let output = &self.outputs[slot_index];
        let body =
            self.rail
                .encrypt_output(output, &self.first_nullifier, slot_index, self.form)?;
        let Some(memo_len) = memo_len else {
            return Ok(EncryptedOutput {
                body,
                reply: Vec::new(),
            });
        };
        // The owner of a slot opens its reply bytes, so a slot with no reply seals the empty one.
        // No owner opens a dummy.
        let reply = match output.owner_address {
            None => random_bytes(memo_len),
            Some(owner) => {
                let index =
                    u32::try_from(slot_index).map_err(|_| TransactionError::TooManyOutputs)?;
                let secret =
                    self.rail
                        .slot_secret(&owner.viewing_pubkey, &self.first_nullifier, index)?;
                match self.plan.slot_sender_memos(self.slots)[slot_index] {
                    Some(memo) => encrypt_sender_memo(memo, memo_len, &secret)?,
                    None => encrypt_empty_sender_memo(memo_len, &secret)?,
                }
            }
        };
        Ok(EncryptedOutput { body, reply })
    }
}

/// The outputs the frame publishes, compact padding is an omitted suffix.
pub fn published_outputs(outputs: &[SppProofOutputUtxo]) -> &[SppProofOutputUtxo] {
    let omitted = outputs
        .iter()
        .rev()
        .take_while(|output| output.is_compact())
        .count();
    &outputs[..outputs.len() - omitted]
}

/// Uniform over the published bytes, as a sender tag and a request tag are.
fn random_slot_tag() -> ViewTag {
    slot_tag(random_blinding())
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

fn leading_change(outputs: &[SppProofOutputUtxo], sender: &ShieldedAddress) -> usize {
    outputs
        .iter()
        .take_while(|output| is_change(output, sender))
        .count()
}

fn output_identity(output: &SppProofOutputUtxo) -> (Option<ShieldedAddress>, Mint, u64) {
    (output.owner_address, output.asset, output.amount)
}

/// A change carries no data, a data note to the sender takes a payment slot.
pub(crate) fn is_change(output: &SppProofOutputUtxo, sender: &ShieldedAddress) -> bool {
    let carries_data = [output.data_hash, output.ring_data_hash]
        .into_iter()
        .flatten()
        .any(|hash| hash != [0; 32]);
    output.owner_address == Some(*sender) && output.ring_program_id.is_some() && !carries_data
}

#[cfg(test)]
mod tests {
    use solana_address::Address;
    use spr_interface::ZERO_NULLIFIER_PUBKEY;
    use spr_keypair::{ShieldedKeypair, SigningKey};

    use super::*;

    const RING: Address = Address::new_from_array([42; 32]);

    fn address(seed: u8) -> ShieldedAddress {
        ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[seed; 32]))
            .unwrap()
            .shielded_address()
            .unwrap()
    }

    #[test]
    fn slots_classify_change_payment_exit_and_dummy() {
        let sender = address(1);
        let recipient = address(2);
        let exit = address(3);
        let other_key = ShieldedAddress {
            nullifier_pubkey: ZERO_NULLIFIER_PUBKEY,
            ..sender
        };
        let outputs = [
            SppProofOutputUtxo::new(Mint::SOL, 5, sender)
                .unwrap()
                .with_ring_program_id(RING),
            SppProofOutputUtxo::new(Mint::SOL, 3, other_key)
                .unwrap()
                .with_ring_program_id(RING),
            SppProofOutputUtxo::new(Mint::SOL, 2, recipient)
                .unwrap()
                .with_ring_program_id(RING),
            SppProofOutputUtxo::new(Mint::SOL, 1, exit).unwrap(),
            SppProofOutputUtxo::default(),
        ];
        let plan = AnonymousPlan::new()
            .with_payment(other_key.viewing_pubkey)
            .with_payment(recipient.viewing_pubkey);
        let slots = plan.slots(&outputs, &sender).unwrap();
        assert_eq!(
            slots,
            [
                AnonymousSlot::Change,
                AnonymousSlot::Payment {
                    recipient: other_key.viewing_pubkey,
                    tag: bootstrap_slot_tag(other_key.viewing_pubkey.u()),
                },
                AnonymousSlot::Payment {
                    recipient: recipient.viewing_pubkey,
                    tag: bootstrap_slot_tag(recipient.viewing_pubkey.u()),
                },
                AnonymousSlot::Exit,
                AnonymousSlot::Dummy,
            ]
        );
    }
}
