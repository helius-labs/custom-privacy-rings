use serde::{Deserialize, Serialize};
use spr_indexer_api::{RpcMethod, SerializablePubkey};

use super::SUBMIT_ENROLLMENT;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SubmitEnrollmentRequest {
    pub ring: SerializablePubkey,
    pub owner: SerializablePubkey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SubmitEnrollmentResponse {}

pub struct SubmitEnrollment;

impl RpcMethod for SubmitEnrollment {
    const NAME: &'static str = SUBMIT_ENROLLMENT;
    type Request = SubmitEnrollmentRequest;
    type Response = SubmitEnrollmentResponse;
}
