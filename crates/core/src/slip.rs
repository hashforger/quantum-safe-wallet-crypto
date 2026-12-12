//! SLIP-0010 ed25519 derivation.

use hmac::{Hmac, Mac};
use sha2::Sha512;

type HmacSha512 = Hmac<Sha512>;

fn master(seed: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
    let mut mac = HmacSha512::new_from_slice(b"ed25519 seed").expect("hmac key");
    mac.update(seed);
    let bytes = mac.finalize().into_bytes();
    let (mut key, mut chain) = ([0u8; 32], [0u8; 32]);
    key.copy_from_slice(&bytes[..32]);
    chain.copy_from_slice(&bytes[32..]);
    (key, chain)
}

pub fn secret(seed: &[u8; 64], path: &[u32]) -> [u8; 32] {
    let (mut key, mut chain) = master(seed);
    for index in path {
        let mut mac = HmacSha512::new_from_slice(&chain).expect("hmac key");
        mac.update(&[0x00]);
        mac.update(&key);
        mac.update(&(index | 0x8000_0000).to_be_bytes());
        let bytes = mac.finalize().into_bytes();
        key.copy_from_slice(&bytes[..32]);
        chain.copy_from_slice(&bytes[32..]);
    }
    key
}

pub fn public(seed: &[u8; 64], path: &[u32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&secret(seed, path))
        .verifying_key()
        .to_bytes()
}
