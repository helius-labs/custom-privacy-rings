//! Ring output rails as the ring program expands them, mirrored by Go `prover/circuits/audit`.
//!
//! Every non-exit slot publishes its proven record under the slot's delivered secret, the record
//! then the payload in one stream. An exit keeps SPP's scheme 3 body and seals its record to the
//! auditor. Each slot's recipient key is the owner's viewing key, the auditor's on an exit, and a
//! key derived from the transaction viewing secret on a dummy.

mod anonymous_rail;
mod assets;
mod error;
mod input_map;
mod merge_seed;
mod published;
mod recipient_delivery;

use custom_ring_interface::{
    RecordForm, RecordKind, RingOutput, SlotBody, RECIPIENT_PAYLOAD_LENGTH_LEN,
};
use spr_event::MessageData;
use spr_interface::instruction::instruction_data::transact::{OwnerTag, TransactOutput};
use spr_keypair::{random_salt, viewing_key::Salt, ShieldedAddress, ViewingKey, X25519Pubkey};
use spr_transaction::{
    instructions::transact::{
        ConfidentialTransaction, ExternalData, FinalizedTransaction, Shape, SppProofInputs,
    },
    serialization::confidential::{Confidential, ConfidentialEncode, ConfidentialOutputPlaintext},
    Mint, SppProofOutputUtxo, TransactionError, UtxoSerialization,
};
use zolana_ring_keys::bootstrap_slot_tag;
use zolana_ring_keys::dummy_recipient_key;
use zolana_ring_keys::ring_blinding_seed;
use zolana_ring_keys::DeliveredSlot;
use zolana_ring_keys::OutputRecord;
use zolana_ring_keys::SlotSecret;

pub use anonymous_rail::published_outputs;
use anonymous_rail::{is_change, ordered_outputs, AnonymousEncryptor, EncryptedOutput};
pub use anonymous_rail::{AnonymousPlan, AnonymousSlot};
pub use assets::RingAssets;
pub use error::RingRailError;
pub use input_map::{address_chain, utxo_count, ClassifiedInput, InputClass};
pub use merge_seed::MergeSeed;
pub use published::PublishedSlot;
pub use recipient_delivery::{
    carried_key, decrypt_recipient_output, decrypt_sender_memo, encrypt_empty_sender_memo,
    encrypt_sender_memo, is_contributory, published_nullifier_pk, recipient_app_data, record_key,
    AnonymousOutput, AppDataRead, DecryptedOutput, DecryptedRecipientOutput, DecryptedUtxo,
    OutputBlindings, RecipientOutput, SenderMemo, SenderMemoClaim,
};

#[derive(Clone, Debug)]
pub enum RingDelivery {
    /// A body under the owner's viewing key, the owner tag its `u`.
    Delivered,
    /// Ring body under a view tag at each recipient output.
    Anonymous(Box<AnonymousPlan>),
}

#[must_use]
#[derive(Clone)]
pub struct RingOutputRail {
    tx_viewing_key: ViewingKey,
    salt: Salt,
    /// An exit's record and every unpublished capacity slot seal to it.
    auditor: X25519Pubkey,
    delivery: RingDelivery,
}

/// The rail pads, a padded transaction no longer tells the added change from a declared output.
#[must_use]
pub struct OutputEncryptor<'a> {
    pub rail: &'a RingOutputRail,
    pub shape: Shape,
    pub sender: &'a ShieldedAddress,
}

impl OutputEncryptor<'_> {
    /// Each ciphertext binds the output position after change moves to the front.
    pub fn encrypt(
        self,
        transaction: ConfidentialTransaction,
    ) -> Result<SppProofInputs, RingRailError> {
        let Self {
            rail,
            shape,
            sender,
        } = self;
        let mut transaction = transaction.with_blinding_seed(rail.blinding_seed()?)?;
        let declared = transaction.outputs().to_vec();
        if let RingDelivery::Anonymous(plan) = &rail.delivery {
            let mut padded = transaction.clone();
            padded.pad_utxos(shape, sender)?;
            // A declared dataless output to the sender is the change, a second one would add a note no program proved.
            let returns = padded
                .outputs()
                .iter()
                .any(|output| is_change(output, sender));
            let spends_note = transaction.inputs().iter().any(ClassifiedInput::is_utxo);
            let pays_ring = declared
                .iter()
                .any(|output| !output.is_dummy() && output.ring_program_id.is_some());
            // The last slot is padding whenever one is spare, it names the transaction's ring.
            let ring = padded
                .outputs()
                .last()
                .filter(|_| {
                    !returns && spends_note && pays_ring && declared.len() < shape.n_outputs()
                })
                .and_then(|padding| padding.ring_program_id);
            if let Some(ring) = ring {
                let change_asset = plan
                    .explicit_change_asset()
                    .or_else(|| {
                        transaction
                            .inputs()
                            .iter()
                            .find(|input| {
                                input.is_utxo()
                                    && input.utxo.amount > 0
                                    && input.utxo.ring_program_id == Some(ring)
                            })
                            .map(|input| input.utxo.asset)
                    })
                    .or_else(|| {
                        declared
                            .iter()
                            .find(|output| {
                                !output.is_dummy() && output.ring_program_id == Some(ring)
                            })
                            .map(|output| output.asset)
                    })
                    .or_else(|| {
                        transaction
                            .inputs()
                            .iter()
                            .find(|input| input.is_utxo() && input.utxo.amount > 0)
                            .or_else(|| transaction.inputs().iter().find(|input| input.is_utxo()))
                            .map(|input| input.utxo.asset)
                    })
                    .unwrap_or(Mint::SOL);
                transaction.add_output_utxo(SppProofOutputUtxo {
                    owner_address: Some(*sender),
                    asset: change_asset,
                    ring_program_id: Some(ring),
                    ..Default::default()
                })?;
            }
        }
        transaction.pad_utxos(shape, sender)?;
        let finalized = transaction.finalize(sender)?;
        check_compact_suffix(finalized.output_utxos())?;
        let mut output_utxos = ordered_outputs(&finalized, &declared)?;
        strip_synthesized_tag_change(&declared, &mut output_utxos, sender);
        let external_data = rail.encrypt_outputs(&finalized, &output_utxos)?;
        Ok(SppProofInputs {
            input_utxos: finalized.input_utxos().to_vec(),
            output_utxos,
            blinding_seed: *finalized.blinding_seed(),
            output_tree_id: finalized.output_tree_id(),
            external_data,
            payer: finalized.payer(),
            cache_accounts: Default::default(),
        })
    }
}

/// The shape SPP's own finalization pads to.
pub fn canonical_shape(
    transaction: &ConfidentialTransaction,
    sender: &ShieldedAddress,
) -> Result<Shape, RingRailError> {
    let finalized = transaction.clone().finalize(sender)?;
    Ok(Shape::new(
        finalized.input_utxos().len(),
        finalized.output_utxos().len(),
    ))
}

#[derive(Clone, Copy)]
enum Slot {
    Ring { owner: ShieldedAddress },
    Exit,
    Dummy,
}

impl RingOutputRail {
    /// A fresh salt per rail, a resent attempt under the same first nullifier repeats no keystream.
    pub fn new(tx_viewing_key: ViewingKey, auditor: X25519Pubkey, delivery: RingDelivery) -> Self {
        Self::encrypted(tx_viewing_key, random_salt(), auditor, delivery)
    }

    pub fn encrypted(
        tx_viewing_key: ViewingKey,
        salt: Salt,
        auditor: X25519Pubkey,
        delivery: RingDelivery,
    ) -> Self {
        Self {
            tx_viewing_key,
            salt,
            auditor,
            delivery,
        }
    }

    /// Encrypts in SPP's own shape, [`OutputEncryptor`] takes another.
    pub fn encrypt(
        &self,
        transaction: ConfidentialTransaction,
        sender: &ShieldedAddress,
    ) -> Result<SppProofInputs, RingRailError> {
        OutputEncryptor {
            rail: self,
            shape: canonical_shape(&transaction, sender)?,
            sender,
        }
        .encrypt(transaction)
    }

    pub fn blinding_seed(&self) -> Result<[u8; 32], RingRailError> {
        Ok(ring_blinding_seed(
            &self.tx_viewing_key.secret_bytes(),
            &self.salt,
        )?)
    }

    pub fn tx_viewing_key(&self) -> &ViewingKey {
        &self.tx_viewing_key
    }

    pub fn salt(&self) -> Salt {
        self.salt
    }

    pub fn auditor(&self) -> &X25519Pubkey {
        &self.auditor
    }

    pub fn delivery(&self) -> &RingDelivery {
        &self.delivery
    }

    pub fn slot_secret(
        &self,
        recipient: &X25519Pubkey,
        first_nullifier: &[u8; 32],
        slot_index: u32,
    ) -> Result<SlotSecret, RingRailError> {
        Ok(DeliveredSlot {
            agreement: &self.tx_viewing_key.ecdh(recipient)?,
            tx_viewing_pk: self.tx_viewing_key.pubkey().as_bytes(),
            recipient_viewing_pk: recipient.as_bytes(),
            salt: &self.salt,
            output_index: slot_index,
            first_nullifier,
        }
        .secret()?)
    }

    /// `V_i` of every slot of a key's `capacity`, a slot past the published outputs takes the
    /// auditor's.
    /// Any contributory key serves on a slot past them.
    pub fn recipient_keys(
        &self,
        outputs: &[SppProofOutputUtxo],
        capacity: usize,
    ) -> Result<Vec<X25519Pubkey>, RingRailError> {
        let published = published_outputs(outputs);
        (0..capacity)
            .map(|slot_index| match published.get(slot_index) {
                Some(output) => self.recipient_key(output, slot_index),
                None => Ok(self.auditor),
            })
            .collect()
    }

    /// `V_i`, the owner's viewing key on a ring output, the auditor's on an exit, a derived key on a dummy.
    /// On an exit any contributory key serves, its owner reads SPP's body and every record reader
    /// takes `V_i` from the auditor stream.
    pub fn recipient_key(
        &self,
        output: &SppProofOutputUtxo,
        slot_index: usize,
    ) -> Result<X25519Pubkey, RingRailError> {
        Ok(match self.slot(output) {
            Slot::Ring { owner } => owner.viewing_pubkey,
            Slot::Exit => self.auditor,
            Slot::Dummy => dummy_recipient_key(
                &self.tx_viewing_key.secret_bytes(),
                u32::try_from(slot_index).map_err(|_| TransactionError::TooManyOutputs)?,
            )?,
        })
    }

    /// The record the proof holds to `output`, all zero on a dummy.
    pub fn output_record(output: &SppProofOutputUtxo) -> Result<OutputRecord, RingRailError> {
        let Some(owner) = output.owner_address else {
            return Ok(OutputRecord::default());
        };
        let kind = match output.ring_program_id {
            Some(_) => RecordKind::Ring,
            None => RecordKind::Exit,
        };
        Ok(OutputRecord {
            kind,
            amount: output.amount,
            owner_key: owner.signing_pubkey.confidential_view_tag()?,
            mint: output.asset.asset.to_bytes(),
            blinding: output.blinding,
            key: record_key(kind, owner.nullifier_pubkey),
            data_hash: output.data_hash.unwrap_or_default(),
            ring_data_hash: output.ring_data_hash.unwrap_or_default(),
        })
    }

    /// An exit's record sealed to the auditor at its slot, the auditor message carries it.
    pub fn exit_record(
        &self,
        output: &SppProofOutputUtxo,
        first_nullifier: &[u8; 32],
        slot: ExitSlot,
    ) -> Result<Vec<u8>, RingRailError> {
        let position = u32::try_from(slot.index).map_err(|_| TransactionError::TooManyOutputs)?;
        let secret = self.slot_secret(&self.auditor, first_nullifier, position)?;
        RecipientOutput {
            record: &Self::output_record(output)?,
            form: slot.form,
            payload: None,
        }
        .encrypt(&secret)
    }

    /// The record then, on a data frame, the payload, sealed to the slot's recipient key.
    pub(crate) fn encrypt_output(
        &self,
        output: &SppProofOutputUtxo,
        first_nullifier: &[u8; 32],
        slot_index: usize,
        form: BodyForm,
    ) -> Result<Vec<u8>, RingRailError> {
        let position = u32::try_from(slot_index).map_err(|_| TransactionError::TooManyOutputs)?;
        let recipient = self.recipient_key(output, slot_index)?;
        let secret = self.slot_secret(&recipient, first_nullifier, position)?;
        let app_data = recipient_app_data(output);
        RecipientOutput {
            record: &Self::output_record(output)?,
            form: form.records,
            payload: form.payload_width.map(|width| (&app_data, width)),
        }
        .encrypt(&secret)
    }

    fn encrypt_outputs(
        &self,
        finalized: &FinalizedTransaction,
        outputs: &[SppProofOutputUtxo],
    ) -> Result<ExternalData, RingRailError> {
        let published = published_outputs(outputs);
        check_carried(published)?;
        let first_nullifier = finalized.first_nullifier()?;
        let form = BodyForm::from_outputs(published)?;
        let slots;
        let anonymous = match &self.delivery {
            RingDelivery::Delivered => None,
            RingDelivery::Anonymous(plan) => {
                slots = plan.slots(outputs, finalized.sender())?;
                let encryptor = AnonymousEncryptor {
                    rail: self,
                    first_nullifier,
                    outputs: published,
                    slots: &slots,
                    plan,
                    form,
                };
                Some((encryptor, plan.tags(&slots)))
            }
        };

        let mut encrypted = Vec::with_capacity(published.len());
        let mut resolved = Vec::with_capacity(published.len());
        for (index, output) in published.iter().enumerate() {
            let hash = output.hash(finalized.output_tree_id())?;
            let (wire, tag) = match self.slot(output) {
                Slot::Exit => {
                    let position =
                        u32::try_from(index).map_err(|_| TransactionError::TooManyOutputs)?;
                    let message = self.exit_slot(output, position)?;
                    let wire = TransactOutput {
                        utxo_hash: hash,
                        owner_tag: OwnerTag::Inline(message.view_tag),
                        data: Some(message.data),
                    };
                    (wire, message.view_tag)
                }
                Slot::Ring { .. } | Slot::Dummy => {
                    let (output_bytes, tag) = match &anonymous {
                        Some((encryptor, tags)) => {
                            let tag = tags[index]
                                .ok_or(RingRailError::RingOutputFraming { slot_index: index })?;
                            (encryptor.encrypt_output(index)?, tag)
                        }
                        None => {
                            let body =
                                self.encrypt_output(output, &first_nullifier, index, form)?;
                            // Static bootstrap tags are intentional, payment requests supply a fresh tag to hide recipient discovery.
                            let tag = bootstrap_slot_tag(self.recipient_key(output, index)?.u());
                            (
                                EncryptedOutput {
                                    body,
                                    reply: Vec::new(),
                                },
                                tag,
                            )
                        }
                    };
                    let wire = RingOutput {
                        hash: &hash,
                        owner_tag: tag,
                        body: SlotBody::Recipient(&output_bytes.body),
                        record: record_prefix(&output_bytes.body, form.records, index)?,
                    };
                    (wire.transact_output(&output_bytes.reply)?, tag)
                }
            };
            encrypted.push(wire);
            resolved.push(tag);
        }
        let mut external = ExternalData::new(
            *self.tx_viewing_key.pubkey().as_bytes(),
            self.salt,
            encrypted,
            resolved,
            Vec::new(),
        )
        .with_interface_transfers(finalized.interface_transfers().to_vec())?;
        external.expiry_unix_ts = finalized.expiry_unix_ts();
        Ok(external)
    }

    fn slot(&self, output: &SppProofOutputUtxo) -> Slot {
        match output.owner_address {
            None => Slot::Dummy,
            Some(owner) if output.ring_program_id.is_some() => Slot::Ring { owner },
            Some(_) => Slot::Exit,
        }
    }

    /// Scheme 3 to the exit's owner at its slot, under the rail's salt.
    fn exit_slot(
        &self,
        output: &SppProofOutputUtxo,
        slot_index: u32,
    ) -> Result<MessageData, RingRailError> {
        let owner = output
            .owner_address
            .ok_or(TransactionError::OutputWithoutOwner {
                slot_index: slot_index as usize,
            })?;
        let plaintext = ConfidentialOutputPlaintext {
            asset_id: output.asset.asset_id,
            amount: output.amount,
            blinding: output.blinding,
            ring_program_id: output.ring_program_id,
            data: output.data.clone(),
        };
        Ok(Confidential::encode_plaintext(
            &plaintext,
            owner.signing_pubkey.confidential_view_tag()?,
            &ConfidentialEncode {
                tx: self.tx_viewing_key.clone(),
                recipient_pubkey: owner.viewing_pubkey,
                salt: self.salt,
                slot_index,
            },
        )?)
    }
}

/// A recipient body leads with its record ciphertext at the form's length.
pub(crate) fn record_prefix(
    body: &[u8],
    form: RecordForm,
    slot_index: usize,
) -> Result<&[u8], RingRailError> {
    body.get(..form.published_len(RecordKind::Ring))
        .ok_or(RingRailError::RingOutputFraming { slot_index })
}

/// Custom ring circuits allow zero dummy tags without a synthetic change output.
fn strip_synthesized_tag_change(
    declared: &[SppProofOutputUtxo],
    outputs: &mut [SppProofOutputUtxo],
    sender: &ShieldedAddress,
) {
    if !declared.iter().all(SppProofOutputUtxo::is_dummy) {
        return;
    }
    let mut live = outputs
        .iter()
        .filter(|output| !output.is_dummy())
        .peekable();
    if live.peek().is_none()
        || !live.all(|output| {
            output.amount == 0 && output.asset == Mint::SOL && is_change(output, sender)
        })
    {
        return;
    }
    for output in outputs {
        if !output.is_compact() {
            *output = SppProofOutputUtxo {
                ring_program_id: output.ring_program_id,
                blinding: output.blinding,
                owner_tag: Some([0; 32]),
                ..Default::default()
            };
        }
    }
}

fn check_compact_suffix(outputs: &[SppProofOutputUtxo]) -> Result<(), RingRailError> {
    match outputs
        .windows(2)
        .position(|slots| slots[0].is_compact() && !slots[1].is_compact())
    {
        Some(index) => Err(TransactionError::OutputAfterCompactPadding { index: index + 1 }.into()),
        None => Ok(()),
    }
}

/// A ring slot holds its hashes in the record and application data in the body, nothing else may vanish from a note.
fn check_carried(outputs: &[SppProofOutputUtxo]) -> Result<(), RingRailError> {
    check_compact_suffix(outputs)?;
    for (slot_index, output) in outputs.iter().enumerate() {
        if output.is_dummy() || output.ring_program_id.is_none() {
            continue;
        }
        output.data.validate()?;
        let unbound_data = output.data.utxo_data().is_some()
            && output.data_hash.is_none_or(|hash| hash == [0; 32]);
        if unbound_data || output.data.memo().is_some() || output.data.ring_data().is_some() {
            return Err(RingRailError::OutputDataNotCarried { slot_index });
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitSlot {
    pub index: usize,
    pub form: RecordForm,
}

/// What every slot of one frame shares, a length of its own would mark a data note.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BodyForm {
    pub records: RecordForm,
    /// Every recipient payload's length, set exactly under `records.data`.
    pub payload_width: Option<usize>,
}

impl BodyForm {
    /// `data` under a nonzero `data_hash` or application data, `ring_data` under a nonzero
    /// `ring_data_hash`, an exit under a ring data hash refused.
    pub fn from_outputs(outputs: &[SppProofOutputUtxo]) -> Result<Self, RingRailError> {
        let published = published_outputs(outputs);
        let nonzero = |hash: Option<[u8; 32]>| hash.is_some_and(|hash| hash != [0; 32]);
        let exit_ring_data = published.iter().position(|output| {
            !output.is_dummy() && output.ring_program_id.is_none() && nonzero(output.ring_data_hash)
        });
        if let Some(slot_index) = exit_ring_data {
            return Err(RingRailError::ExitRingData { slot_index });
        }
        let live = || published.iter().filter(|output| !output.is_dummy());
        let records = RecordForm {
            data: live()
                .any(|output| nonzero(output.data_hash) || output.data.utxo_data().is_some()),
            ring_data: live().any(|output| nonzero(output.ring_data_hash)),
        };
        let payload_width = records.data.then(|| {
            published
                .iter()
                .filter(|output| output.ring_program_id.is_some() || output.is_dummy())
                .map(|output| recipient_app_data(output).encoded_len())
                .max()
                .unwrap_or(RECIPIENT_PAYLOAD_LENGTH_LEN)
        });
        Ok(Self {
            records,
            payload_width,
        })
    }
}

impl TryFrom<&[SppProofOutputUtxo]> for BodyForm {
    type Error = RingRailError;

    fn try_from(outputs: &[SppProofOutputUtxo]) -> Result<Self, Self::Error> {
        Self::from_outputs(outputs)
    }
}
