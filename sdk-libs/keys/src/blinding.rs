//! The ring side of SPP's output blinding.
//!
//! An auditor holding the sealed key and the salt rebuilds the seed, and through it each ring output's blinding.

use custom_ring_interface::domain;
use spr_hasher::{
    primitives::{pack_be, right_align},
    Hasher, HasherError, Poseidon,
};
use zeroize::Zeroizing;

/// SPP's `blinding_seed`, the seed of every ring output's TXOB blinding.
pub fn ring_blinding_seed(
    tx_viewing_secret: &[u8; 32],
    salt: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, HasherError> {
    let packed = Zeroizing::new(pack_be::<32, 2>(tx_viewing_secret));
    Poseidon::hashv(&[
        &domain::field(domain::BLINDING_SEED),
        &packed[0],
        &packed[1],
        &right_align(salt),
    ])
    .map(Zeroizing::new)
}
