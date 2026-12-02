//! One planned key per transfer, fixed before its seal and read by every later stage.
//!
//! The key fixes every counter of the auditor stream. Sealing, the proof request, the relay terms
//! and the size check read one `PlannedTransfer` and never select a key again. Only a record read
//! can change the key, and it keeps the seal only where both streams open alike. Otherwise the
//! owner seals again and signs the new message, the stream never moves under a signature.

use custom_ring_interface::{
    key_catalog::{RecordPools, RingCircuit, TransferSpend},
    AuditStreamLayout, CustomRingError,
};
use spr_keypair::ShieldedAddress;
use spr_transaction::instructions::transact::SppProofInputs;
use zolana_ring_transaction::RingOutputRail;

use super::{Preview, TransferKey};
use crate::{FittedSpend, RingError};

/// One of the two rows a transfer's counts select between, the frame header's wide flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditRow {
    Narrow,
    Wide,
}

impl AuditRow {
    pub(crate) const fn from_wide(wide: bool) -> Self {
        if wide {
            Self::Wide
        } else {
            Self::Narrow
        }
    }

    pub const fn wide(self) -> bool {
        matches!(self, Self::Wide)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PlannedTransfer {
    pub key: TransferKey,
    pub stream: AuditStreamLayout,
    /// A disclosed approval opening spans every slot of the key's `N`.
    pub spans_capacity: bool,
}

impl PlannedTransfer {
    /// The key `read` selects, carrying the seal made under `self` or refusing until resealed.
    /// Mirrors `TransferShape::seals_like`, an approval opening binds `N`.
    pub(super) fn rekeyed(self, read: Self) -> Result<Self, RingError> {
        let opens_alike = self.stream.first_key_counter() == read.stream.first_key_counter()
            && (!self.spans_capacity || self.stream.capacity == read.stream.capacity);
        if opens_alike {
            Ok(read)
        } else {
            Err(RingError::ResealRequired {
                row: AuditRow::from_wide(read.key.wide),
            })
        }
    }
}

/// Every count a key is chosen from, all public before any record read.
pub(super) struct TransferPlanner<'a> {
    /// `pools` empty and `wide` clear, a plan fills them.
    pub subjects: TransferSpend,
    pub preview: &'a Preview,
    pub inputs: &'a SppProofInputs,
    pub rail: &'a RingOutputRail,
    pub sender: &'a ShieldedAddress,
    pub spans_capacity: bool,
}

impl TransferPlanner<'_> {
    /// The narrowest key holding the counts and `pools`, empty pools ahead of every record read.
    pub(super) fn plan(&self, pools: RecordPools) -> Result<PlannedTransfer, RingError> {
        self.keyed(
            TransferSpend {
                pools,
                ..self.subjects
            }
            .fitted(),
        )
    }

    /// The key of `row` whatever the reads.
    pub(super) fn plan_at(&self, row: AuditRow) -> Result<PlannedTransfer, RingError> {
        self.keyed(TransferSpend {
            wide: row.wide(),
            ..self.subjects
        })
    }

    fn keyed(&self, spend: TransferSpend) -> Result<PlannedTransfer, RingError> {
        let unkeyed = || RingError::ShapeUnkeyed { rail: spend.rail };
        let key = TransferKey {
            circuit: RingCircuit::transfer(spend).ok_or_else(unkeyed)?,
            wide: spend.wide,
        };
        // The program derives the stream from the frame header, so the plan reads it the same way.
        let stream = self
            .preview
            .parts(self.inputs, self.rail, self.sender, key)?
            .data()?
            .audit_stream()
            .map_err(|error| match error {
                CustomRingError::RingShapeUnkeyed => unkeyed(),
                error => error.into(),
            })?;
        Ok(PlannedTransfer {
            key,
            stream,
            spans_capacity: self.spans_capacity,
        })
    }
}

#[cfg(test)]
#[path = "../../tests/transfer/pipeline/plan.rs"]
mod tests;
