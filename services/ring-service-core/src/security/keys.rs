use p256::elliptic_curve::subtle::ConstantTimeEq;
use solana_address::Address;
use spr_keypair::{KeypairError, X25519Keypair};
use thiserror::Error;
use zeroize::Zeroizing;
use zolana_ring_client::rpc::auditor_keypair;

use crate::error::ServiceError;

const DERIVATION_INFO: &[u8] = b"zolana/ring-auditor";
pub const GRANT_ROW_KEY_INFO: &[u8] = b"zolana/ring-rpc-grant-rows";
/// Part of the pinned derivation info of every registered auditor key.
const DERIVATION_SUFFIX: &[u8] = &[0];

pub enum KeySource {
    Local {
        ring: Address,
        auditor: X25519Keypair,
    },
    Derived(RootSecret),
}

pub struct GrantRowsSecret(Zeroizing<[u8; 32]>);
pub struct RootSecret(Zeroizing<[u8; 32]>);

#[derive(Debug, Error)]
#[error("root secret cannot be zero")]
pub struct RootSecretError;

#[derive(Debug, Error)]
#[error("grant rows secret cannot be zero")]
pub struct GrantRowsSecretError;

fn is_zero_secret(bytes: &[u8; 32]) -> bool {
    bool::from(bytes.ct_eq(&[0u8; 32]))
}

impl RootSecret {
    pub fn unwrapped(secret: Zeroizing<[u8; 32]>) -> Result<Self, RootSecretError> {
        if is_zero_secret(&secret) {
            return Err(RootSecretError);
        }
        Ok(Self(secret))
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, RootSecretError> {
        Self::unwrapped(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl GrantRowsSecret {
    pub fn unwrapped(secret: Zeroizing<[u8; 32]>) -> Result<Self, GrantRowsSecretError> {
        if is_zero_secret(&secret) {
            return Err(GrantRowsSecretError);
        }
        Ok(Self(secret))
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self::unwrapped(Zeroizing::new(bytes)).expect("nonzero grant rows secret")
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The cluster and ring bind each auditor key.
#[must_use]
pub struct AuditorKeyDerivation<'a> {
    pub root: &'a RootSecret,
    pub genesis_hash: &'a [u8; 32],
    pub ring: Address,
}

impl AuditorKeyDerivation<'_> {
    pub fn derive(self) -> Result<X25519Keypair, ServiceError> {
        let mut secret = Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<sha2::Sha256>::new(None, self.root.as_bytes())
            .expand_multi_info(
                &[
                    DERIVATION_INFO,
                    self.genesis_hash,
                    self.ring.as_ref(),
                    DERIVATION_SUFFIX,
                ],
                secret.as_mut_slice(),
            )
            .map_err(|_| KeypairError::Hkdf)?;
        Ok(auditor_keypair(&secret)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ring config pins its auditor key forever, so a new derivation domain orphans every ring.
    #[test]
    fn auditor_keys_are_pinned_to_their_derivation_domain() {
        let root = RootSecret::from_bytes([7; 32]).expect("root secret");
        let auditor = AuditorKeyDerivation {
            root: &root,
            genesis_hash: &[9; 32],
            ring: Address::new_from_array([5; 32]),
        }
        .derive()
        .expect("auditor key");

        assert_eq!(
            hex::encode(auditor.pubkey().as_bytes()),
            "04dce77eb5607cf1f4b729cdbaa87b6698b1a65d52f40bcf503d4c2f978c97143f"
        );
    }

    #[test]
    fn unwrapped_refuses_all_zero_secrets() {
        assert!(RootSecret::unwrapped(Zeroizing::new([0; 32])).is_err());
        assert!(GrantRowsSecret::unwrapped(Zeroizing::new([0; 32])).is_err());
    }
}
