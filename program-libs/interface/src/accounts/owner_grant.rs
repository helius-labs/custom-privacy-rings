//! Owner signatures authorize reader grants within one tracking registry namespace.

use bytemuck::{Pod, Zeroable};
use solana_address::Address;

use crate::{
    storage::{storage_account, StorageError},
    storage_instruction::OwnerGrantIxData,
    ReaderKeyBytes, READER_KEY_ED25519, READER_KEY_P256,
};

/// A program owner's on-chain consent to one reader, a PDA cannot sign off chain, the address names both.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct OwnerGrant {
    pub discriminator: u8,
    /// Zero revokes.
    pub active: u8,
}

storage_account!(OwnerGrant, 5, b"owner_grant", |grant: &Self| {
    grant.active <= 1
});

impl OwnerGrant {
    /// One account per owner per reader, the key splits because a seed holds 32 bytes.
    pub fn seeds<'a>(
        registry: &'a Address,
        owner: &'a Address,
        reader: &'a ReaderKeyBytes,
    ) -> [&'a [u8]; 5] {
        let (scheme, key) = reader.split_at(2);
        [Self::SEED, registry.as_ref(), owner.as_ref(), scheme, key]
    }
}

impl OwnerGrantIxData {
    /// An Ed25519 key's trailing byte is in the seeds, one grant address per reader.
    pub fn check(&self) -> Result<(), StorageError> {
        let canonical = match self.reader[0] {
            READER_KEY_ED25519 => self.reader[33] == 0,
            READER_KEY_P256 => matches!(self.reader[1], 0x02 | 0x03),
            _ => false,
        };
        if !canonical {
            return Err(StorageError::InvalidReaderKey);
        }
        if self.active > 1 {
            return Err(StorageError::InvalidInstructionData);
        }
        Ok(())
    }
}

const _: () = assert!(OwnerGrant::SIZE == 2);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p256_reader_key_requires_compressed_sec1_prefix() {
        for prefix in [0x02, 0x03] {
            let mut reader = [7; 34];
            reader[0] = READER_KEY_P256;
            reader[1] = prefix;
            assert_eq!(OwnerGrantIxData { reader, active: 1 }.check(), Ok(()));
        }
        for bad_prefix in [0x00, 0x01, 0x04, 0x06, 0xff] {
            let mut reader = [7; 34];
            reader[0] = READER_KEY_P256;
            reader[1] = bad_prefix;
            assert_eq!(
                OwnerGrantIxData { reader, active: 1 }.check(),
                Err(StorageError::InvalidReaderKey),
                "bad_prefix={bad_prefix:#x}"
            );
        }
    }

    #[test]
    fn from_data_rejects_non_boolean_active_byte() {
        for active in [0u8, 1] {
            let mut bytes = [OwnerGrant::DISCRIMINATOR, active];
            let expected = OwnerGrant {
                discriminator: OwnerGrant::DISCRIMINATOR,
                active,
            };
            assert_eq!(OwnerGrant::from_data(&bytes), Some(&expected));
            assert_eq!(
                OwnerGrant::from_data_mut(&mut bytes).copied(),
                Some(expected)
            );
        }
        for active in 2u8..=u8::MAX {
            let mut bytes = [OwnerGrant::DISCRIMINATOR, active];
            assert_eq!(OwnerGrant::from_data(&bytes), None, "active={active}");
            assert_eq!(
                OwnerGrant::from_data_mut(&mut bytes),
                None,
                "active={active}"
            );
        }
    }
}
