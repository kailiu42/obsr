//! Shared in-place AES-256-GCM, with each caller owning its keys and wire format.

use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, Nonce, RandomizedNonceKey, Tag},
    error::Unspecified,
};

pub(crate) use aws_lc_rs::aead::NONCE_LEN;
pub(crate) const TAG_LEN: usize = 16;

#[derive(Debug)]
pub(crate) struct Key(RandomizedNonceKey);

impl Key {
    pub(crate) fn new(bytes: &[u8; 32]) -> Result<Self, Unspecified> {
        RandomizedNonceKey::new(&AES_256_GCM, bytes).map(Self)
    }

    pub(crate) fn seal(
        &self,
        aad: &[u8],
        plaintext: &mut [u8],
    ) -> Result<([u8; NONCE_LEN], Tag), Unspecified> {
        let (nonce, tag) = self
            .0
            .seal_in_place_separate_tag(Aad::from(aad), plaintext)?;
        Ok((*nonce.as_ref(), tag))
    }

    pub(crate) fn open<'buf>(
        &self,
        aad: &[u8],
        nonce: [u8; NONCE_LEN],
        ciphertext_and_tag: &'buf mut [u8],
    ) -> Result<&'buf [u8], Unspecified> {
        let plaintext = self.0.open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            ciphertext_and_tag,
        )?;
        Ok(plaintext)
    }
}
