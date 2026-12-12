//! Supported networks and their address families.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Chain {
    Ethereum,
    Bnb,
    Polygon,
    Arbitrum,
    Optimism,
    Base,
    Bitcoin,
    Litecoin,
    Dogecoin,
    Tron,
    Ripple,
    Solana,
    Cardano,
}

impl Chain {
    pub fn all() -> [Chain; 13] {
        [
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
        ]
    }

    pub fn parse(name: &str) -> Option<Chain> {
        let key = name.trim().to_ascii_lowercase();
        Some(match key.as_str() {
            "eth" | "ethereum" => Chain::Ethereum,
            "bnb" | "bsc" => Chain::Bnb,
            "polygon" | "matic" => Chain::Polygon,
            "arbitrum" | "arb" => Chain::Arbitrum,
            "optimism" | "op" => Chain::Optimism,
            "base" => Chain::Base,
            "btc" | "bitcoin" => Chain::Bitcoin,
            "ltc" | "litecoin" => Chain::Litecoin,
            "doge" | "dogecoin" => Chain::Dogecoin,
            "tron" | "trx" => Chain::Tron,
            "xrp" | "ripple" => Chain::Ripple,
            "sol" | "solana" => Chain::Solana,
            "ada" | "cardano" => Chain::Cardano,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Chain::Ethereum => "Ethereum",
            Chain::Bnb => "BNB Smart Chain",
            Chain::Polygon => "Polygon",
            Chain::Arbitrum => "Arbitrum One",
            Chain::Optimism => "Optimism",
            Chain::Base => "Base",
            Chain::Bitcoin => "Bitcoin",
            Chain::Litecoin => "Litecoin",
            Chain::Dogecoin => "Dogecoin",
            Chain::Tron => "Tron",
            Chain::Ripple => "XRP Ledger",
            Chain::Solana => "Solana",
            Chain::Cardano => "Cardano",
        }
    }

    pub fn is_evm(self) -> bool {
        matches!(
            self,
            Chain::Ethereum
                | Chain::Bnb
                | Chain::Polygon
                | Chain::Arbitrum
                | Chain::Optimism
                | Chain::Base
        )
    }
}
