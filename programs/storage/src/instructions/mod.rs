//! One processor per instruction tag of the Storage program.

mod apply_enrollments;
mod enrollment_intent;
mod initialize;
mod initialize_tracking;
mod owner_grant;
mod update;
mod update_authority;

pub(crate) use apply_enrollments::process_apply_enrollments_ix;
pub(crate) use enrollment_intent::{
    process_cancel_enrollment_intent_ix, process_submit_enrollment_intent_ix,
};
pub(crate) use initialize::process_initialize_ix;
pub(crate) use initialize_tracking::process_initialize_tracking_ix;
pub(crate) use owner_grant::process_owner_grant_ix;
pub(crate) use update::process_update_ix;
pub(crate) use update_authority::process_update_authority_ix;
