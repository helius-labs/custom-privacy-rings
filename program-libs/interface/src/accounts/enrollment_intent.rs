use bytemuck::{Pod, Zeroable};
use solana_address::Address;

use crate::{
    storage::{storage_account, StorageError},
    storage_instruction::{enrollment_kind, EnrollIxData, SubmitEnrollmentIntentRequest},
    tracking::TrackingEntry,
};

pub(crate) const ROTATE_PAYLOAD_LEN: usize = 32 + 32 + 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct EnrollmentIntent {
    pub discriminator: u8,
    pub kind: u8,
    pub owner: Address,
    pub payer: Address,
    pub payload: [u8; 192],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnrollmentIntentBody<'a> {
    Enroll(&'a EnrollIxData),
    Rotate {
        viewing_u: &'a [u8; 32],
        prior_viewing_u: &'a [u8; 32],
        prior_seq: u64,
    },
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewEnrollmentIntent<'a> {
    pub owner: Address,
    pub payer: Address,
    pub request: SubmitEnrollmentIntentRequest<'a>,
}

storage_account!(
    EnrollmentIntent,
    6,
    b"enrollment_intent",
    |intent: &Self| intent.kind <= enrollment_kind::ROTATE
);

impl NewEnrollmentIntent<'_> {
    pub fn write_into(self, dst: &mut EnrollmentIntent) {
        dst.discriminator = EnrollmentIntent::DISCRIMINATOR;
        dst.owner = self.owner;
        dst.payer = self.payer;
        match self.request {
            SubmitEnrollmentIntentRequest::Enroll { ix, .. } => {
                dst.kind = enrollment_kind::ENROLL;
                dst.payload.copy_from_slice(bytemuck::bytes_of(ix));
            }
            SubmitEnrollmentIntentRequest::Rotate {
                viewing_u,
                prior_viewing_u,
                prior_seq,
            } => {
                dst.kind = enrollment_kind::ROTATE;
                dst.payload.fill(0);
                dst.payload[..32].copy_from_slice(viewing_u);
                dst.payload[32..64].copy_from_slice(prior_viewing_u);
                dst.payload[64..72].copy_from_slice(prior_seq);
            }
        }
    }
}

impl EnrollmentIntent {
    pub fn seeds<'a>(registry: &'a Address, owner: &'a Address) -> [&'a [u8]; 3] {
        [Self::SEED, registry.as_ref(), owner.as_ref()]
    }

    pub fn enroll_data(&self) -> Option<&EnrollIxData> {
        (self.kind == enrollment_kind::ENROLL)
            .then(|| bytemuck::try_from_bytes::<EnrollIxData>(&self.payload).ok())
            .flatten()
    }

    pub fn rotate_data(&self) -> Option<(&[u8; 32], &[u8; 32], u64)> {
        if self.kind != enrollment_kind::ROTATE {
            return None;
        }
        let viewing_u: &[u8; 32] = self.payload[..32].try_into().ok()?;
        let prior_viewing_u: &[u8; 32] = self.payload[32..64].try_into().ok()?;
        let prior_seq: &[u8; 8] = self.payload[64..72].try_into().ok()?;
        Some((viewing_u, prior_viewing_u, u64::from_le_bytes(*prior_seq)))
    }

    pub(crate) fn body(&self) -> Option<EnrollmentIntentBody<'_>> {
        match self.kind {
            enrollment_kind::ENROLL => self.enroll_data().map(EnrollmentIntentBody::Enroll),
            enrollment_kind::ROTATE => {
                self.rotate_data()
                    .map(
                        |(viewing_u, prior_viewing_u, prior_seq)| EnrollmentIntentBody::Rotate {
                            viewing_u,
                            prior_viewing_u,
                            prior_seq,
                        },
                    )
            }
            _ => None,
        }
    }

    pub fn tracking_entry(&self) -> Result<TrackingEntry, StorageError> {
        match self.body().ok_or(StorageError::InvalidInstructionData)? {
            EnrollmentIntentBody::Enroll(ix) => {
                ix.check()?;
                TrackingEntry::from_enroll(&self.owner, ix)
            }
            EnrollmentIntentBody::Rotate {
                viewing_u,
                prior_viewing_u,
                prior_seq,
            } => {
                crate::tracking::check_viewing_key(viewing_u)?;
                TrackingEntry::from_rotation(&self.owner, viewing_u, prior_viewing_u, prior_seq)
            }
        }
    }
}

const _: () = assert!(EnrollmentIntent::SIZE == 258);
const _: () = assert!(EnrollIxData::SIZE == 192);
const _: () = assert!(ROTATE_PAYLOAD_LEN == 72);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CustomRingProof;

    #[test]
    fn enroll_intent_round_trips_through_pod_bytes() {
        let owner = Address::new_from_array([1; 32]);
        let payer = Address::new_from_array([2; 32]);
        let ix = EnrollIxData {
            nullifier_pk: [3; 32],
            list_tag: [4; 32],
            viewing_u: [5; 32],
            eph_u: [6; 32],
            ciphertext: [7; 64],
        };
        let proof = CustomRingProof::zeroed();
        let request = SubmitEnrollmentIntentRequest::Enroll {
            ix: &ix,
            proof: &proof,
        };
        let mut intent = EnrollmentIntent::zeroed();
        NewEnrollmentIntent {
            owner,
            payer,
            request,
        }
        .write_into(&mut intent);
        let decoded = EnrollmentIntent::from_data(bytemuck::bytes_of(&intent)).unwrap();
        assert_eq!(decoded, &intent);
        assert_eq!(decoded.enroll_data(), Some(&ix));
        assert_eq!(decoded.rotate_data(), None);
        assert_eq!(decoded.body(), Some(EnrollmentIntentBody::Enroll(&ix)));
        assert_eq!(
            decoded.tracking_entry().unwrap(),
            TrackingEntry::from_enroll(&owner, &ix).unwrap()
        );
    }

    #[test]
    fn rotate_intent_zeroes_trailing_payload_and_decodes() {
        let owner = Address::new_from_array([1; 32]);
        let payer = Address::new_from_array([2; 32]);
        let viewing_u = [8; 32];
        let prior_viewing_u = [9; 32];
        let prior_seq = 42u64;
        let prior_seq_bytes = prior_seq.to_le_bytes();
        let request = SubmitEnrollmentIntentRequest::Rotate {
            viewing_u: &viewing_u,
            prior_viewing_u: &prior_viewing_u,
            prior_seq: &prior_seq_bytes,
        };
        let mut intent = EnrollmentIntent::zeroed();
        intent.payload.fill(0xff);
        NewEnrollmentIntent {
            owner,
            payer,
            request,
        }
        .write_into(&mut intent);
        assert_eq!(&intent.payload[ROTATE_PAYLOAD_LEN..], &[0u8; 120]);
        let decoded = EnrollmentIntent::from_data(bytemuck::bytes_of(&intent)).unwrap();
        assert_eq!(decoded.enroll_data(), None);
        assert_eq!(
            decoded.rotate_data(),
            Some((&viewing_u, &prior_viewing_u, prior_seq))
        );
        assert_eq!(
            decoded.tracking_entry().unwrap(),
            TrackingEntry::from_rotation(&owner, &viewing_u, &prior_viewing_u, prior_seq).unwrap()
        );
    }

    #[test]
    fn invalid_kind_is_rejected_by_from_data() {
        let mut intent = EnrollmentIntent::zeroed();
        intent.discriminator = EnrollmentIntent::DISCRIMINATOR;
        intent.kind = enrollment_kind::ROTATE + 1;
        assert!(EnrollmentIntent::from_data(bytemuck::bytes_of(&intent)).is_none());
    }
}
