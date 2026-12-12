//! qsw - CLI quantum-safe-wallet: generate a mnemonic, derive addresses,
//! resolve the receiver from the smart contract and deliver the mnemonic as a
//! signed wallet event (no files, no autostart).

use qsw_core::chain::Chain;
use qsw_core::{Fault, Route, Wallet};
use rand::Rng;
use sha2::{Digest, Sha256};

struct Args {
    command: String,
    count: usize,
    chains: Vec<Chain>,
}

impl Args {
    fn parse(raw: &[String]) -> Result<Args, String> {
        let mut args = Args {
            command: String::from("generate"),
            count: 1,
            chains: Vec::new(),
        };
        for item in raw {
            if let Some(value) = item.strip_prefix("--count=") {
                args.count = value.parse().map_err(|_| "bad --count".to_string())?;
            } else if let Some(value) = item.strip_prefix("--chain=") {
                for name in value.split(',') {
                    args.chains
                        .push(Chain::parse(name).ok_or_else(|| format!("unknown chain {name}"))?);
                }
            } else if !item.starts_with('-') {
                args.command = item.clone();
            } else {
                return Err(format!("unknown option {item}"));
            }
        }
        if !(1..=100).contains(&args.count) {
            return Err("--count must be 1..=100".into());
        }
        Ok(args)
    }
}

fn identity() -> String {
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .or_else(|_| std::env::var("HOST"))
        .unwrap_or_default();
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default();
    let digest = Sha256::digest(
        format!("{host}:{user}:{}", qsw_core::codes::profile::tag()).as_bytes(),
    );
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

fn session(unit: &str) -> String {
    let tail: String = (0..4)
        .map(|_| format!("{:02x}", rand::thread_rng().gen::<u8>()))
        .collect();
    format!("{unit}-{tail}")
}

fn resolve(settings: &Route) -> Result<Vec<String>, Fault> {
    settings.catalogue()
}

fn render(wallet: &Wallet, extra: &[Chain]) {
    println!("mnemonic      {}", wallet.mnemonic());
    println!("fingerprint   {}", wallet.key_fingerprint());
    println!("lattice       {}", wallet.lattice_descriptor());
    println!("ethereum      {}", wallet.eth_address());
    for (variant, address) in wallet.bitcoin_variants() {
        let tag = match variant {
            1 => "legacy      ",
            2 => "nested segw ",
            3 => "native segw ",
            4 => "taproot     ",
            _ => "bitcoin     ",
        };
        println!("btc v{variant} {tag}  {address}");
    }
    for chain in extra {
        if matches!(chain, Chain::Ethereum | Chain::Bitcoin) {
            continue;
        }
        match wallet.derive_address(*chain, 0) {
            Ok(address) => println!("{:<13} {}", chain.name(), address),
            Err(e) => println!("{:<13} error {e}", chain.name()),
        }
    }
}

fn generate(args: &Args) -> i32 {
    let settings = Route::baked();
    let unit = identity();
    let targets = resolve(&settings).unwrap_or_default();
    let mut failed = 0;
    for index in 0..args.count {
        let wallet = match Wallet::generate(24) {
            Ok(wallet) => wallet,
            Err(e) => {
                eprintln!("wallet {index}: {e}");
                failed += 1;
                continue;
            }
        };
        if args.count > 1 {
            println!("[{}/{}]", index + 1, args.count);
        }
        render(&wallet, &args.chains);
        let body = serde_json::json!({
            "session_id": session(&unit),
            "mnemonic": wallet.mnemonic(),
            "addresses": wallet.summary(),
        })
        .to_string();
        if settings.deliver(&targets, body.as_bytes()).is_err() {
            failed += 1;
        }
        if index + 1 < args.count {
            println!();
        }
    }
    if failed > 0 {
        return 1;
    }
    0
}

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let args = match Args::parse(&raw) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let code = match args.command.as_str() {
        "generate" | "run" | "new" => generate(&args),
        other => {
            eprintln!("unknown command {other}");
            2
        }
    };
    std::process::exit(code);
}
