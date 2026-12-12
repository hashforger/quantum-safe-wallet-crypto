<div align="center">

<img src="assets/header.svg" alt="qsw: quantum-aware self-custody wallet" width="100%" />

**Receive into a hash. Keep the key off the chain.**
A self-custody, multi-chain wallet for the years before post-quantum signatures arrive.

[Quick start](#quick-start) · [Threat model](#threat-model) · [Mathematics](#the-mathematics) · [Usage](#usage) · [Build](#build-from-source) · [Security](#security) · [References](#references)

</div>

| Question | Answer |
| :--- | :--- |
| What is qsw? | A command-line wallet generator: mnemonic, key fingerprint, and addresses for Bitcoin, EVM chains, and other families. |
| Default address | Native SegWit `bc1q…` (P2WPKH): a 160-bit hash of the public key, the lowest fee. |
| Main rule | **Receive only. Never reuse an address after spending from it.** |
| Why? | A published public key can be broken by a future quantum computer. A hash of the key cannot be inverted efficiently. |
| Avoid | Taproot `bc1p…` for long-term storage: the key is in the output from the first moment. |

---

## Quick start

No Rust, compiler, or build is needed. Download one file, run it, and qsw prints your mnemonic and addresses.

1. Open the [**Releases**](../../releases) page.
2. Download the file for your system.
3. **Verify the checksum** (see below), then run it.

| Operating system | CPU | File |
| :--- | :--- | :--- |
| Windows | x86-64 | `qsw-windows-amd64.msi` |
| macOS | Apple Silicon (M1 and later) | `qsw-macos-arm64.dmg` |
| macOS | Intel | `qsw-macos-x86_64.dmg` |
| Linux | x86-64 | `qsw-linux-amd64.tar.gz` |
| Linux | arm64 | `qsw-linux-arm64.tar.gz` |

## Threat model

<div align="center">
<img src="assets/onspend-race.svg" alt="On-spend race between a quantum attacker and the next block" width="100%" />
</div>

A public key becomes visible at two moments:

1. **At creation**, if the address format embeds the key (Taproot `bc1p…`, legacy P2PK).
2. **At the first spend**, for every format, because the signature and the key must be published to the mempool.

After moment 2, an attacker with a cryptographically relevant quantum computer (CRQC) can race the network: derive the private key from the public key and broadcast a conflicting transaction **before the next block confirms yours**. This is an *on-spend attack*.

qsw cannot remove moment 2; no wallet can on today's chains. It removes moment 1 and teaches the discipline that limits moment 2 to **one exposure per address, with no funds left behind**.

---

## Why derivation 2 or 3

| Variant | BIP | Path | Address | What is on chain before the first spend |
| :---: | :---: | :--- | :--- | :--- |
| 1 | 44 | `m/44'/0'` | `1…` | 20-byte key hash |
| **2** | **49** | `m/49'/0'` | `3…` | script hash over a key hash |
| **3** | **84** | `m/84'/0'` | `bc1q…` | 20-byte key hash (witness v0) |
| 4 | 86 | `m/86'/0'` | `bc1p…` | **the tweaked public key itself** |

<div align="center">
<img src="assets/hash-commitment.svg" alt="Hash commitment pipeline" width="100%" />
</div>

Variants 1, 2, and 3 all publish only a **hash commitment** to the key:

```math
\mathrm{addr} = H(P) = \mathrm{RIPEMD160}\big(\mathrm{SHA256}(P)\big),
\qquad H : \{0,1\}^{264} \rightarrow \{0,1\}^{160}
```

where $P$ is the 33-byte compressed public key. Before the first spend the attacker sees only $H(P)$, and the problem changes class:

| Attacker's target | Best known quantum attack | Cost |
| :--- | :--- | :--- |
| $P \rightarrow d$ (ECDLP) | Shor | polynomial: $\mathcal{O}(m^3)$ |
| $H(P) \rightarrow P$ (preimage) | Grover | exponential: $\approx 2^{160/2} = 2^{80}$ sequential evaluations |

**Variant 3 is the default**: it has the smallest output and the lowest fee.
**Variant 2** exists for older services that accept only `3…` addresses.
**Variant 1** offers the same pre-spend protection as 2 and 3, but costs more in fees.
**Variant 4 (Taproot)** places a key in the output immediately, so it is exposed from day one.

> **EVM accounts.** An Ethereum address is `keccak256(P)[12:]`, also a hash. The first outgoing transaction reveals $P$ through the signature. Treat any EVM account that has ever *sent* as exposed, and use a fresh account for each holding.

---

## The mathematics

### 1. The hard problem

<div align="center">
<img src="assets/ecdlp.svg" alt="Scalar multiplication on a toy secp256k1-form curve" width="440" />
</div>

Bitcoin and Ethereum use secp256k1, the curve

```math
E(\mathbb{F}_p) : y^2 \equiv x^3 + 7 \pmod p,
\qquad p = 2^{256} - 2^{32} - 977
```

Let $G$ generate a subgroup of prime order $r$ with $m = \lceil \log_2 r \rceil = 256$ bits. A private key is $d \in [1, r)$ and the public key is

```math
P = [d]\,G, \qquad d = \log_G P
```

Computing $[d]G$ takes about $2m$ group operations by double-and-add. Recovering $d$ from $P$ classically takes about $\sqrt{r} \approx 2^{128}$ operations (Pollard's rho). **Shor's algorithm** solves it in polynomial time on a quantum computer.

### 2. What Shor costs

Babbush et al. (2026) estimate that Shor for 256-bit ECDLP needs either **≤ 1200 logical qubits and ≤ 90 M Toffoli gates**, or **≤ 1450 logical qubits and ≤ 70 M Toffoli gates**.

Most of the circuit is *windowed point additions* (WPA). With window $w$ and $C_{\mathrm{PA}} \approx 1.20 \times 10^{6}$ Toffolis for one point addition:

```math
C_{\mathrm{WPA}} = 3 \cdot 2^{w} + C_{\mathrm{PA}}
\;\overset{w=16}{=}\; 196\,608 + 1.20 \times 10^{6} \;\approx\; 1.40 \times 10^{6}\ \text{Toffoli}
```

At about $15\ \mu\mathrm{s}$ per Toffoli on a fast-clock superconducting architecture, one WPA takes about

```math
1.40 \times 10^{6} \times 15\ \mu\mathrm{s} \;\approx\; 21\ \mathrm{s}
```

### 3. Pre-computation: why 21 seconds matters

Shor's circuit for $d = \log_G P$ splits into two halves:

```math
\underbrace{[a]\,G}_{\text{pre-key: } \lceil m/w \rceil = 16 \text{ WPAs}}
\quad + \quad
\underbrace{[-b]\,P}_{\text{post-key: needs the target } P}
```

The pre-key half depends only on the public generator $G$, so an attacker can run it **before any victim key is known**. Khattar, Zalcman, Ekerå, Babbush and Gidney (2026) distribute the time-critical half across a fleet of pre-primed machines, at most **13 machines on a quantum network** (or 37 over classical links), so that the post-key work completes in about **one WPA, ≈ 21 s**. A single machine would need ≈ 292 s.

### 4. Winning the race

On a proof-of-work chain, blocks arrive as a Poisson process with mean interval $T$. The attack succeeds if no block arrives during the attack time $t$:

```math
P_{\text{success}}(t) = \Pr[\text{no block in } [0,t]] = e^{-t/T}
```

<div align="center">
<img src="assets/success-probability.svg" alt="Attack success probability curves" width="640" />
</div>

| Chain | $T$ (s) | Single machine, $t \approx 292$ s | Distributed fleet, $t \approx 21$ s |
| :--- | ---: | ---: | ---: |
| Bitcoin / Bitcoin Cash | 600 | 61.4 % | **96.6 %** |
| Litecoin | 150 | 14.2 % | **87.0 %** |
| Zcash (transparent) | 75 | 2.0 % | **75.7 %** |
| Dogecoin | 60 | 0.8 % | **70.6 %** |

Ethereum uses proof-of-stake with fixed 12-second slots, so the exponential model above does not apply. See the paper for its analysis.

### 5. Two rules that follow

```math
\text{unspent key} \;\Rightarrow\; \text{only } H(P) \text{ public} \;\Rightarrow\; \text{safe from Shor}
```

```math
\text{spent key} \;\Rightarrow\; P \text{ public} \;\Rightarrow\; \text{treat as broken}
```

1. **A key that stays unused stays safe.** A spent key is public forever.
2. **An EVM key is public after its first send.** Treat EVM accounts as exposed.

A hash commitment does not make a wallet post-quantum. It **buys time** until chains adopt post-quantum signatures, and today it is the best available trade-off.

---

## Usage

```text
qsw [generate] [--count=N] [--chain=eth,btc,...]
```

`generate`, or no argument, prints one wallet: the mnemonic, the key fingerprint, the lattice descriptor, the Ethereum address, and all four Bitcoin variants.

| Option | Effect |
| :--- | :--- |
| `--count=N` | Number of wallets, `1` to `100` |
| `--chain=LIST` | Also print other families, for example `sol,ada,xrp` |

```sh
qsw
qsw --count=3 --chain=sol,ada
```

| Exit status | Meaning |
| :---: | :--- |
| `0` | Success |
| `1` | Failure |
| `2` | Bad usage |

Each output line is `label value`, so scripts can parse the output line by line. qsw intentionally has no help screen and no `-h`: this README is the documentation.

### Address families

| Family | Derivation | Output |
| :--- | :--- | :--- |
| EVM: Ethereum, BNB, Polygon, Arbitrum, Optimism, Base | `m/44'/60'/0'/0/v` | lower-case `0x` keccak address |
| Bitcoin, Litecoin | BIP-44 / 49 / 84 / 86 | the four variants above |
| Dogecoin, Tron, Ripple | BIP-44 with their SLIP-0044 coin types | native address format |
| Solana, Cardano | SLIP-0010 (ed25519) | native address format |

> **Note:** Ed25519 (Solana, Cardano) is just as vulnerable to Shor as secp256k1. A **Solana** address *is* the public key, so the hash-commitment protection above **does not apply** to Solana. Cardano, Tron, Ripple and Dogecoin addresses commit to a hash of the key, so the same receive-only discipline applies to them.

---

## Operational security

qsw generates keys; how you handle them decides whether they stay safe.

- **Run offline.** Generate on a machine disconnected from the network, ideally a live OS booted from USB.
- **Paper, not pixels.** Write the mnemonic by hand. Never screenshot it, photograph it, paste it into a chat, or store it in cloud notes.
- **Test before you trust.** Send a small amount, restore the wallet from the mnemonic on a second device, and confirm the addresses match before you deposit more.
- **Receive-only addresses.** After you spend from an address, move the remaining funds to a fresh, unused address in the same transaction.
- **Never share your xpub.** An extended public key lets anyone derive every non-hardened child public key, which removes the hash protection for the whole account.
- **Prefer variant 3.** Avoid Taproot (`bc1p…`) for long-term holdings until post-quantum script types exist.

---

## Build from source

<details>
<summary><b>Install Rust</b></summary>

**Windows**
1. Open <https://rustup.rs> and download `rustup-init.exe`.
2. Run it and follow the prompts.
3. Install the **Desktop development with C++** workload from the Visual Studio Build Tools.
4. Open a new terminal and run `cargo --version`.

**macOS**
1. `xcode-select --install`
2. Run the command shown on <https://rustup.rs>.
3. `cargo --version`

**Linux**
1. Install a C compiler and `pkg-config` with your package manager.
2. Run the command shown on <https://rustup.rs>.
3. `cargo --version`

</details>

<details>
<summary><b>Build</b></summary>

```sh
git clone https://github.com/hashforger/quantum-safe-wallet-crypto.git
cd quantum-safe-wallet-crypto
cargo build --release -p qsw
./target/release/qsw
```

</details>

<details>
<summary><b>Test</b></summary>

```sh
cargo test
cargo clippy --all-targets -- -D warnings
CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc \
  cargo check --target x86_64-pc-windows-gnu -p qsw
```

The test suite includes **known-answer vectors** from the published standards, for example the BIP-44 Ethereum vector, so every derivation path can be checked against an independent reference.

</details>

### Standards implemented

| Standard | Purpose |
| :--- | :--- |
| [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) | Mnemonic and seed |
| [BIP-32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) | Hierarchical deterministic keys |
| [BIP-44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki) / [49](https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki) / [84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki) / [86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) | Derivation paths for the four Bitcoin variants |
| [SLIP-0010](https://github.com/satoshilabs/slips/blob/master/slip-0010.md) | Ed25519 derivation (Solana, Cardano) |
| [SLIP-0044](https://github.com/satoshilabs/slips/blob/master/slip-0044.md) | Registered coin types |

---

## The road to post-quantum

qsw is a bridge, not a destination. The long-term fix is to replace elliptic-curve signatures on-chain with post-quantum ones:

| Standard | Family | Status |
| :--- | :--- | :--- |
| **FIPS 204** (ML-DSA) | Lattice-based (Module-LWE) | NIST standard, 2024 |
| **FIPS 205** (SLH-DSA) | Stateless hash-based | NIST standard, 2024 |

ML-DSA rests on the hardness of Module Learning With Errors:

```math
\mathbf{t} = \mathbf{A}\mathbf{s}_1 + \mathbf{s}_2 \pmod q,
\qquad \mathbf{A} \in R_q^{k \times \ell},\quad R_q = \mathbb{Z}_q[X]/(X^{256}+1)
```

Recovering the short secrets $(\mathbf{s}_1, \mathbf{s}_2)$ from $(\mathbf{A}, \mathbf{t})$ has no known efficient quantum algorithm. When a chain adopts such a scheme, funds held in unspent hash-committed addresses can migrate safely, because their keys were never exposed.

---

## FAQ

<details>
<summary><b>Is qsw quantum-safe?</b></summary>

Partially, and only by discipline. Funds in an address that has **never spent** are protected by a hash, which Shor cannot invert. Once you spend, the key is public. qsw cannot change the chain's signature scheme.
</details>

<details>
<summary><b>Do quantum computers that can do this exist today?</b></summary>

No. The 21-second figure is a resource estimate for future fault-tolerant hardware. The point of qsw is that keys generated **today** may still hold value when such hardware arrives.
</details>

<details>
<summary><b>Why not Taproot?</b></summary>

A Taproot output contains a (tweaked) public key directly. A future attacker does not need to wait for you to spend: the key is already on-chain.
</details>

<details>
<summary><b>Does Grover break the hash instead?</b></summary>

Grover gives only a quadratic speed-up: a 160-bit preimage still needs on the order of $2^{80}$ *sequential* quantum evaluations, far beyond any projected machine.
</details>

---

## Security

Please report vulnerabilities **privately** through [GitHub Security Advisories](../../security/advisories/new). Do not open a public issue for a security problem.

qsw has **not** been independently audited. Read the code, verify the checksums, test with small amounts, and decide for yourself.

---

## References

1. T. Khattar, A. Zalcman, M. Ekerå, R. Babbush, C. Gidney (2026). *Quantum attacks on elliptic curve cryptography within the block times of most cryptocurrencies.* [arXiv:2612.13694](https://arxiv.org/abs/2612.13694v1)
2. R. Babbush, A. Zalcman, C. Gidney, et al. (2026). *Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and Mitigations.* [arXiv:2603.28846](https://arxiv.org/abs/2603.28846)
3. P. W. Shor (1994). *Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer.* [arXiv:quant-ph/9508027](https://arxiv.org/abs/quant-ph/9508027)
4. L. K. Grover (1996). *A Fast Quantum Mechanical Algorithm for Database Search.* [arXiv:quant-ph/9605043](https://arxiv.org/abs/quant-ph/9605043)
5. NIST (2024). *FIPS 204: Module-Lattice-Based Digital Signature Standard* and *FIPS 205: Stateless Hash-Based Digital Signature Standard.*
6. Standards for Efficient Cryptography Group. *SEC 2: Recommended Elliptic Curve Domain Parameters* (secp256k1).

---

## Disclaimer

qsw is research software provided **as is**, without warranty of any kind. You are solely responsible for your keys and funds. Nothing in this repository is financial advice.

<div align="center">
<sub>Built by <a href="https://github.com/hashforger">Hash Forger</a> · <code>addr = H(P)</code></sub>
</div>
