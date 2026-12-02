use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
    Aes256Gcm, Error, Nonce,
};

const NONCE_LEN: usize = 12;

/// A stored row is its random nonce followed by the AES-256-GCM ciphertext.
pub(crate) struct RowCipher(Aes256Gcm);

impl RowCipher {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self(Aes256Gcm::new(key.into()))
    }

    pub(crate) fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ciphertext = self.0.encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )?;
        Ok([nonce.as_slice(), &ciphertext].concat())
    }

    pub(crate) fn decrypt(&self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let (nonce, body) = ciphertext.split_at_checked(NONCE_LEN).ok_or(Error)?;
        self.0
            .decrypt(Nonce::from_slice(nonce), Payload { msg: body, aad })
    }
}
