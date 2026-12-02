use serde::{Deserialize, Serialize};
use spr_indexer_api::SerializablePubkey;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SubmitEnrollmentRequest {
    pub ring: SerializablePubkey,
    pub owner: SerializablePubkey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SubmitEnrollmentResponse {}
