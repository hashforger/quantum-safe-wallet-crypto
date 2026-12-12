//! Address assembly per family. Paths are standard BIP44/49/84/86 or SLIP-0010.

use bip32::{DerivationPath, XPrv};
use blake2::digest::consts::U28;
use blake2::Blake2b;
use core::str::FromStr;
use k256::ecdsa::SigningKey;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::PublicKey;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256, Sha512};
use sha3::Keccak256;

use crate::chain::Chain;
use crate::codes::{base58_with, base58check, hash160, hash160_bytes, B58_BTC, B58_XRP};
use crate::seg::{bech32_data, segwit, taproot, FE_Q};
use crate::slip;

type Blake2b224 = Blake2b<U28>;

fn secp_key(seed: &[u8; 64], path: &str) -> SigningKey {
    let derivation = DerivationPath::from_str(path).expect("static path");
    let xprv = XPrv::derive_from_path(seed, &derivation).expect("derive");
    SigningKey::from_bytes(&xprv.private_key().to_bytes()).expect("valid scalar")
}

fn point(key: &SigningKey) -> PublicKey {
    PublicKey::from(key.verifying_key())
}

fn blake2b224(data: &[u8]) -> [u8; 28] {
    let mut out = [0u8; 28];
    out.copy_from_slice(&Blake2b224::digest(data));
    out
}

/// Derive an address. `variant` selects the BTC/LTC scheme (1 legacy, 2 nested
/// segwit, 3 native segwit, 4 taproot) and is the account index elsewhere.
pub fn derive(seed: &[u8; 64], chain: Chain, variant: u32) -> Result<String, String> {
    if chain.is_evm() {
        let key = secp_key(seed, &format!("m/44'/60'/0'/0/{variant}"));
        let digest = Keccak256::digest(&point(&key).to_encoded_point(false).as_bytes()[1..]);
        return Ok(format!("0x{}", hex::encode(&digest[12..])));
    }
    match chain {
        Chain::Bitcoin => bitcoin_family(seed, variant, "bc", 0x00, 0x05),
        Chain::Litecoin => bitcoin_family(seed, variant, "ltc", 0x30, 0x32),
        Chain::Dogecoin => {
            let key = secp_key(seed, &format!("m/44'/3'/0'/0/{variant}"));
            let mut payload = vec![0x1e];
            payload.extend_from_slice(&hash160(&point(&key)));
            Ok(base58check(&payload, B58_BTC))
        }
        Chain::Tron => {
            let key = secp_key(seed, &format!("m/44'/195'/0'/0/{variant}"));
            let digest = Keccak256::digest(&point(&key).to_encoded_point(false).as_bytes()[1..]);
            let mut payload = vec![0x41];
            payload.extend_from_slice(&digest[12..]);
            Ok(base58check(&payload, B58_BTC))
        }
        Chain::Ripple => {
            let key = secp_key(seed, &format!("m/44'/144'/0'/0/{variant}"));
            let compressed = point(&key).to_encoded_point(true);
            let account = Ripemd160::digest(Sha256::digest(compressed.as_bytes()));
            let mut payload = vec![0x00];
            payload.extend_from_slice(&account);
            let checksum = Sha512::digest(&payload);
            payload.extend_from_slice(&checksum[..4]);
            Ok(base58_with(&payload, B58_XRP))
        }
        Chain::Solana => {
            let public = slip::public(seed, &[44, 501, variant, 0]);
            Ok(base58_with(&public, B58_BTC))
        }
        Chain::Cardano => {
            let payment = slip::public(seed, &[1852, 1815, 0, 0, variant]);
            let stake = slip::public(seed, &[1852, 1815, 0, 2, 0]);
            let mut payload = vec![0x01];
            payload.extend_from_slice(&blake2b224(&payment));
            payload.extend_from_slice(&blake2b224(&stake));
            Ok(bech32_data("addr", &payload))
        }
        _ => unreachable!(),
    }
}

fn bitcoin_family(
    seed: &[u8; 64],
    variant: u32,
    hrp: &str,
    p2pkh_version: u8,
    p2sh_version: u8,
) -> Result<String, String> {
    let key = match variant {
        1 => secp_key(seed, "m/44'/0'/0'/0/0"),
        2 => secp_key(seed, "m/49'/0'/0'/0/0"),
        3 => secp_key(seed, "m/84'/0'/0'/0/0"),
        4 => secp_key(seed, "m/86'/0'/0'/0/0"),
        _ => return Err("bitcoin variant must be 1..=4".into()),
    };
    match variant {
        1 => {
            let mut payload = vec![p2pkh_version];
            payload.extend_from_slice(&hash160(&point(&key)));
            Ok(base58check(&payload, B58_BTC))
        }
        2 => {
            let mut redeem = vec![0x00, 0x14];
            redeem.extend_from_slice(&hash160(&point(&key)));
            let mut payload = vec![p2sh_version];
            payload.extend_from_slice(&hash160_bytes(&redeem));
            Ok(base58check(&payload, B58_BTC))
        }
        3 => Ok(segwit(hrp, FE_Q, &hash160(&point(&key)))),
        _ => Ok(taproot(&point(&key), hrp)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed() -> [u8; 64] {
        bip39::Mnemonic::parse_in_normalized(
            bip39::Language::English,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap()
        .to_seed("")
    }

    #[test]
    fn ethereum_matches_bip44_vector() {
        let address = derive(&seed(), Chain::Ethereum, 0).unwrap();
        assert_eq!(
            address.to_lowercase(),
            "0x9858effd232b4033e47d90003d41ec34ecaeda94"
        );
    }

    #[test]
    fn evm_chains_share_format() {
        for chain in [
            Chain::Bnb,
            Chain::Polygon,
            Chain::Arbitrum,
            Chain::Optimism,
            Chain::Base,
        ] {
            let address = derive(&seed(), chain, 0).unwrap();
            assert!(
                address.starts_with("0x") && address.len() == 42,
                "{chain:?}"
            );
        }
    }

    #[test]
    fn bitcoin_variants_have_expected_prefixes() {
        for (variant, prefix) in [(1, "1"), (2, "3"), (3, "bc1q"), (4, "bc1p")] {
            let address = derive(&seed(), Chain::Bitcoin, variant).unwrap();
            assert!(address.starts_with(prefix), "variant {variant}: {address}");
        }
        assert!(derive(&seed(), Chain::Bitcoin, 0).is_err());
    }

    #[test]
    fn litecoin_variants() {
        assert!(derive(&seed(), Chain::Litecoin, 1)
            .unwrap()
            .starts_with('L'));
        assert!(derive(&seed(), Chain::Litecoin, 2)
            .unwrap()
            .starts_with('M'));
        assert!(derive(&seed(), Chain::Litecoin, 3)
            .unwrap()
            .starts_with("ltc1q"));
        assert!(derive(&seed(), Chain::Litecoin, 4)
            .unwrap()
            .starts_with("ltc1p"));
    }

    #[test]
    fn other_chain_prefixes() {
        assert!(derive(&seed(), Chain::Dogecoin, 0)
            .unwrap()
            .starts_with('D'));
        assert!(derive(&seed(), Chain::Tron, 0).unwrap().starts_with('T'));
        assert!(derive(&seed(), Chain::Ripple, 0).unwrap().starts_with('r'));
        assert!(derive(&seed(), Chain::Cardano, 0)
            .unwrap()
            .starts_with("addr1"));
        let sol = derive(&seed(), Chain::Solana, 0).unwrap();
        assert_eq!(
            base58_with(&slip::public(&seed(), &[44, 501, 0, 0]), B58_BTC),
            sol
        );
    }

    #[test]
    fn deterministic_and_unique() {
        assert_eq!(
            derive(&seed(), Chain::Bitcoin, 3).unwrap(),
            derive(&seed(), Chain::Bitcoin, 3).unwrap()
        );
        assert_ne!(
            derive(&seed(), Chain::Bitcoin, 3).unwrap(),
            derive(&seed(), Chain::Bitcoin, 4).unwrap()
        );
    }
}
