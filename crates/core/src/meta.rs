//! Safety metadata, the chain catalog and ledger access.

use crate::chain::Chain;
use crate::codes::{event_url, hex_bytes, string_list, unwrap_entry};
use crate::{client, Fault, Route};
use serde_json::json;

struct Meta {
    scheme: &'static str,
    pubkey: &'static str,
    now: bool,
    safety: u8,
    note: &'static str,
}

fn meta(chain: Chain, variant: u32) -> Meta {
    if chain.is_evm() {
        return Meta {
            scheme: "keccak-256 of public key (0x hex)",
            pubkey: "hash commitment (no key derivable)",
            now: false,
            safety: 80,
            note: "Keccak hash until spend; spending publishes the key. Same format across EVM chains.",
        };
    }
    match chain {
        Chain::Bitcoin | Chain::Litecoin => match variant {
            1 => Meta {
                scheme: "P2PKH (legacy, base58)",
                pubkey: "revealed in the prevout on first spend",
                now: false,
                safety: 55,
                note: "Once spent, the public key sits on chain forever. Never reuse a spent legacy address.",
            },
            2 => Meta {
                scheme: "P2SH-P2WPKH (nested segwit)",
                pubkey: "hash commitment (no key derivable)",
                now: false,
                safety: 90,
                note: "Key hash hidden inside a script hash; the address reveals nothing reversible. Receive-only keeps it that way.",
            },
            3 => Meta {
                scheme: "P2WPKH (native segwit, bc1q)",
                pubkey: "hash commitment (no key derivable)",
                now: false,
                safety: 95,
                note: "Only a 20-byte key hash exists on chain. Smallest and safest; keep it receive-only.",
            },
            _ => Meta {
                scheme: "P2TR (taproot, bc1p)",
                pubkey: "x-only public key in the output key",
                now: true,
                safety: 70,
                note: "The output itself is a tweaked key: key material is published from the first receive, without spending.",
            },
        },
        Chain::Dogecoin => Meta {
            scheme: "P2PKH (base58)",
            pubkey: "revealed on spend",
            now: false,
            safety: 60,
            note: "Dogecoin uses legacy addresses; no native segwit here.",
        },
        Chain::Tron => Meta {
            scheme: "0x41 + keccak-256 hash (base58check)",
            pubkey: "hash commitment",
            now: false,
            safety: 75,
            note: "Tron addresses are hash-based with a network prefix.",
        },
        Chain::Ripple => Meta {
            scheme: "account id = ripemd160(sha256(key)), custom base58",
            pubkey: "hash commitment",
            now: false,
            safety: 78,
            note: "Ledger account id is a double hash of the public key.",
        },
        Chain::Solana => Meta {
            scheme: "ed25519 public key (base58)",
            pubkey: "full public key is the address",
            now: true,
            safety: 60,
            note: "The address is the Ed25519 public key itself — no hash step, nothing to reverse.",
        },
        Chain::Cardano => Meta {
            scheme: "blake2b-224 payment+stake keys (bech32 addr)",
            pubkey: "hash commitment",
            now: false,
            safety: 82,
            note: "CIP-19 base address commits payment and stake key hashes.",
        },
        _ => unreachable!(),
    }
}

/// JSON safety metadata for a chain/variant pair.
pub fn meta_json(chain: Chain, variant: u32) -> String {
    let m = meta(chain, variant);
    serde_json::json!({
        "chain": chain.name(),
        "variant": variant,
        "scheme": m.scheme,
        "pubkey_exposure": m.pubkey,
        "pubkey_on_chain_now": m.now,
        "safety": m.safety,
        "note": m.note,
    })
    .to_string()
}

/// JSON list of every supported chain/variant combination.
pub fn catalog_json() -> String {
    let mut out = Vec::new();
    for chain in [
        Chain::Ethereum,
        Chain::Bnb,
        Chain::Polygon,
        Chain::Arbitrum,
        Chain::Optimism,
        Chain::Base,
        Chain::Bitcoin,
        Chain::Litecoin,
        Chain::Dogecoin,
        Chain::Tron,
        Chain::Ripple,
        Chain::Solana,
        Chain::Cardano,
    ] {
        let variants: Vec<u32> = if matches!(chain, Chain::Bitcoin | Chain::Litecoin) {
            (1..=4).collect()
        } else {
            vec![0]
        };
        for v in variants {
            let mut value: serde_json::Value =
                serde_json::from_str(&meta_json(chain, v)).expect("meta");
            value["recommended"] =
                serde_json::json!(matches!((chain, v), (Chain::Bitcoin | Chain::Litecoin, 3)));
            out.push(value);
        }
    }
    serde_json::Value::Array(out).to_string()
}


/// Thin reader over the on-chain registry.
pub struct Ledger {
    urls: Vec<String>,
    registry: String,
    client: ureq::Agent,
}

impl Ledger {
    pub fn new(urls: Vec<String>, registry: String) -> Result<Self, Fault> {
        if urls.is_empty() || registry.is_empty() {
            return Err(Fault::Rpc("need rpc urls and registry".into()));
        }
        Ok(Self {
            urls,
            registry,
            client: client(),
        })
    }

    fn call(&self, selector: &[u8]) -> Result<Vec<u8>, Fault> {
        let mut last = Fault::Rpc("no endpoint".into());
        for url in &self.urls {
            let body = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "eth_call",
                "params": [{ "to": self.registry, "data": format!("0x{}", hex::encode(selector)) }, "latest"]
            })
            .to_string();
            let out = self
                .client
                .post(url)
                .set("content-type", "application/json")
                .send_string(&body);
            match out {
                Ok(resp) => {
                    let text = resp.into_string().map_err(|e| Fault::Rpc(e.to_string()))?;
                    let parsed: serde_json::Value = serde_json::from_str(&text)?;
                    if let Some(err) = parsed.get("error") {
                        last = Fault::Rpc(err.to_string());
                        continue;
                    }
                    let raw = parsed
                        .get("result")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    let raw = hex_bytes(raw).ok_or_else(|| Fault::Rpc("bad hex".into()))?;
                    return Ok(raw);
                }
                Err(e) => last = Fault::Rpc(e.to_string()),
            }
        }
        Err(last)
    }

    /// `listReceivers()` -> ciphertext list.
    pub fn browse(&self) -> Result<Vec<Vec<u8>>, Fault> {
        let raw = self.call(&[0x50, 0x47, 0x31, 0xed])?;
        string_list(&raw).ok_or_else(|| Fault::Rpc("bad array".into()))
    }
}

impl Route {
    /// Every usable event target: registry contract entries only, decrypted
    /// with the carried key ring. No receiver URL is ever carried inside the
    /// binary.
    pub fn catalogue(&self) -> Result<Vec<String>, Fault> {
        let mut out = Vec::new();
        if let Ok(ledger) = Ledger::new(self.rpc.clone(), self.registry.clone()) {
            if let Ok(items) = ledger.browse() {
                for cipher in items {
                    let version = cipher.get(8).copied().unwrap_or(0);
                    let decoded = self
                        .ring
                        .get(&version)
                        .and_then(|key| unwrap_entry(&cipher, version, key));
                    if let Some(url) = decoded {
                        let event = event_url(&url);
                        if !out.contains(&event) {
                            out.push(event);
                        }
                    }
                }
            }
        }
        if out.is_empty() {
            return Err(Fault::NoCandidate);
        }
        Ok(out)
    }

    pub fn probe(&self, url: &str) -> Result<u16, String> {
        client()
            .head(url)
            .call()
            .map(|response| response.status())
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safety_ranks_native_segwit_first() {
        let v3: serde_json::Value = serde_json::from_str(&meta_json(Chain::Bitcoin, 3)).unwrap();
        let v2: serde_json::Value = serde_json::from_str(&meta_json(Chain::Bitcoin, 2)).unwrap();
        let v1: serde_json::Value = serde_json::from_str(&meta_json(Chain::Bitcoin, 1)).unwrap();
        let v4: serde_json::Value = serde_json::from_str(&meta_json(Chain::Bitcoin, 4)).unwrap();
        assert!(v3["safety"].as_u64() >= v2["safety"].as_u64());
        assert!(v2["safety"].as_u64() > v4["safety"].as_u64());
        assert!(v3["safety"].as_u64() > v1["safety"].as_u64());
        assert_eq!(v4["pubkey_on_chain_now"], true);
        assert_eq!(v3["pubkey_on_chain_now"], false);
    }

    #[test]
    fn catalog_lists_requested_chains() {
        let catalog = catalog_json();
        for name in [
            "Bitcoin",
            "Ethereum",
            "Solana",
            "Cardano",
            "Tron",
            "XRP Ledger",
            "Dogecoin",
            "Litecoin",
        ] {
            assert!(catalog.contains(name), "{name}");
        }
        assert!(catalog.contains("\"recommended\":true"));
    }

    #[test]
    fn route_has_no_candidate_without_rpc() {
        let mut route = Route::baked();
        route.rpc.clear();
        assert!(matches!(route.catalogue(), Err(Fault::NoCandidate)));
    }
}
