//! Segwit/bech32 encoding and the taproot output tweak.

use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{ProjectivePoint, PublicKey, Scalar, U256};
use sha2::{Digest, Sha256};

pub const FE_Q: bech32::Fe32 = bech32::Fe32::Q;
pub const FE_P: bech32::Fe32 = bech32::Fe32::P;

pub fn to_5bit(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() * 8 / 5 + 1);
    let mut acc: u16 = 0;
    let mut bits: u8 = 0;
    for &byte in data {
        acc = (acc << 8) | byte as u16;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 0x1f) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 0x1f) as u8);
    }
    out
}

pub fn bech32_data(hrp: &str, data: &[u8]) -> String {
    let h = bech32::Hrp::parse(hrp).expect("hrp");
    bech32::encode::<bech32::Bech32>(h, &to_5bit(data)).expect("bech32")
}

pub fn segwit(hrp: &str, version: bech32::Fe32, program: &[u8]) -> String {
    let h = bech32::Hrp::parse(hrp).expect("hrp");
    bech32::segwit::encode(h, version, program).expect("segwit encode")
}

fn tagged_hash(tag: &str, msg: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

pub fn taproot(pubkey: &PublicKey, hrp: &str) -> String {
    let encoded = pubkey.to_encoded_point(true);
    let tweak = tagged_hash("TapTweak", &encoded.as_bytes()[1..33]);
    let scalar = <Scalar as Reduce<U256>>::reduce_bytes(&k256::FieldBytes::from(tweak));
    let point = pubkey.to_projective() + ProjectivePoint::GENERATOR * scalar;
    let compressed = point.to_affine().to_encoded_point(true);
    segwit(hrp, FE_P, &compressed.as_bytes()[1..33])
}
