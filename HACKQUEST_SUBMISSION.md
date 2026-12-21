# ShieldLens BNB — HackQuest Submission Pack

- **Hackathon:** BNB Chain Privacy Hackathon
- **Direct Submission URL:** https://www.hackquest.io/hackathons/BNB-Privacy-Hackathon
- **Deadline:** January 15, 2027 (23:59 UTC)
- **Target Partner Track:** **AnomaPay — Onchain Privacy Made Easy ($10,000)** (with live read-only BSC RPC verification of **Zama fhEVM ERC-7984** on BSC Testnet and **0xbow Privacy Pools v2** on BSC Mainnet)
- **Architecture Diagram:** [docs/architecture.svg](docs/architecture.svg)
- **License:** MIT ([LICENSE](LICENSE))

---

## 1. Required HackQuest Submission Links

| Field | Value |
|---|---|
| **Project Name** | `ShieldLens BNB` |
| **Tagline** | `Shielded intents, compliant privacy pools, and live BSC privacy telemetry — zero install.` |
| **Selected Track** | `AnomaPay — Onchain Privacy Made Easy ($10,000)` |
| **Project Codebase (GitHub)** | `https://github.com/liaojunkainiuboyi/shieldlens-bnb` |
| **App Website / Live Demo** | `https://liaojunkainiuboyi.github.io/shieldlens-bnb/` |
| **X (Twitter) Post URL** | `[PASTE_X_POST_URL_AFTER_TWEETING]` |
| **Video Pitch URL** | `[PASTE_YOUTUBE_URL_AFTER_UPLOADING_5-ShieldLens-BNB-1080p.mp4]` |
| **Tech Stack Tags** | `BNB Chain`, `Solidity`, `Anoma ARM`, `Privacy Pools`, `ERC-7984`, `Pedersen Commitments`, `WebCrypto`, `Node.js` |

---

## 2. HackQuest Project Description (Copy-Paste Ready)

### Elevator Pitch
Onchain privacy fails adoption when users cannot *see* what their transactions leak or *verify* that shielded flows remain compliant. **ShieldLens BNB** is a zero-dependency shielded intent studio, compliant Privacy Pools (ASP) verifier, and live BNB Chain privacy protocol inspector that makes Anoma-style shielded execution transparent, auditable, and interactive directly in the browser and CLI.

### Problem
Standard BEP-20 payroll, OTC settlement, and treasury transfers expose every amount, recipient address, payment cadence, and gas payer permanently on BscScan. Meanwhile, existing privacy tooling creates two adoption barriers:
1. **Opacity for Builders & Users:** Teams cannot easily compare what naive BEP-20 leaks versus what shielded resource commitments hide.
2. **Compliance Anxiety:** DAOs, treasuries, and merchants need verifiable non-association with sanctioned deposits and selective auditor disclosure without breaking baseline privacy.

### Solution — ShieldLens BNB
ShieldLens BNB combines three integrated layers with **zero external npm or CDN dependencies**:

1. **Interactive Privacy Studio (`app/`)** — A standalone 4-tab web studio running genuine browser cryptography (`WebCrypto` + `BigInt` modular arithmetic) alongside direct JSON-RPC probing:
   - **ARM Shielded Intent Studio (AnomaPay):** Build multi-recipient payroll, OTC swaps, or grant splits; compile Anoma Resource Machine (ARM) commitments, nullifiers, and depth-16 SHA-256 Merkle roots; verify Pedersen homomorphic delta conservation ($\prod C_{\text{in}} \equiv \prod C_{\text{out}} \cdot h^{\Delta r} \pmod p$); and trigger a one-click **Tamper Output (+1 wei)** test that deterministically fails verification.
   - **Leakage X-Ray:** Side-by-side comparison of naive BEP-20 public traces versus ShieldLens shielded payloads across four threat vectors (Amount Leakage, Counterparty Graph, Timing Correlation, Relayer/Gas Linkability) with a deterministic 0–100 Privacy Exposure Score.
   - **ASP Compliance & Auditor View-Key:** Screen deposits with dual Merkle proofs (Deposit Tree inclusion + Association Set Provider clean-set membership — deterministically rejecting flagged deposits) and test AES-256-GCM selective disclosure receipts with both valid and invalid auditor view keys.
   - **Live BSC Privacy Protocol Inspector:** Directly queries live BNB Smart Chain Testnet (Chain 97) and Mainnet (Chain 56) JSON-RPC endpoints to verify real deployed privacy infrastructure.

2. **Zero-Dependency Cryptographic & Compliance Engine + CLI (`engine/`, `cli.mjs`)** — Pure Node.js 20+ ESM (`node:crypto`) implementing 256-bit safe-prime Pedersen commitments, ARM resources & nullifiers, incremental SHA-256 Merkle trees, AES-256-GCM view-key encryption, ASP clean-set verification, and 5 CLI commands (`live-rpc`, `demo-payroll`, `compile-intent`, `verify-asp`, `audit-viewkey`).

3. **Solidity 0.8.24 Reference Protocol Adapters (`contracts/`)**:
   - `ConfidentialIntentEscrow.sol` — AnomaPay-compatible shielded intent escrow with commitment Merkle root history, nullifier double-spend prevention, delta-proof verification hook, ERC-7984 confidential token adapter, and encrypted auditor view-key event emission.
   - `AssociationSetRegistry.sol` — 0xbow-inspired Association Set Provider (ASP) registry supporting clean-set root updates, metadata tagging, and relayer fee caps.
   - `IERC7984Minimal.sol` — Minimal confidential fungible token interface matching Zama fhEVM on BSC Testnet.

### Explicit Provenance Discipline
Every panel in the web studio and CLI enforces strict visual and programmatic provenance separation:
- **`ON-CHAIN VERIFIED RPC`** — Live read-only JSON-RPC calls (`eth_blockNumber`, `eth_getCode`, `eth_call`) against deployed BSC contracts:
  - **BSC Testnet (Chain 97, Zama fhEVM ERC-7984):** `cUSDCMock` (`0xbD875FBC6048461f703691793049Da082CeF9e78`), `USDCMock` (`0xF468c93b4F9c5Fc72698d0674B7C5c61ceD124DC`), `TokenRegistry` (`0x84c5B9669b1BA109D31096c64AFEF1473Ac4Db43`).
  - **BSC Mainnet (Chain 56, 0xbow Privacy Pools v2):** `PoolVault` (`0x0Eb42804BF897662aF851370eaeAdcDBEC1b97ed`), `Entrypoint` (`0xca1e072236D231130059eeA6Bfceb7F4e9a1F0C3`).
- **`IN-BROWSER CRYPTO SIMULATION`** — Local execution of ARM intent compilation, Pedersen delta verification, ASP dual-proof checks, and AES-256-GCM view-key decryption. Simulated proofs are never misrepresented as on-chain transactions.

---

## 3. Verified Test & Live RPC Summary

| Verification Check | Observed Result |
|---|---|
| Core Crypto & Compliance Test Suite (`node tests/test-shieldlens.mjs`) | **37/37 PASSED (0 FAILED)** — safe-prime Pedersen + Schnorr NIZK delta conservation, +1 wei tamper rejection, double-spend nullifier rejection, depth-16 Merkle proofs, ASP clean/sanctioned dual proofs, AES-256-GCM view-key audit |
| Live BSC Testnet Block & Zama ERC-7984 Bytecode (`node cli.mjs live-rpc`) | **LIVE Block `#149,824,004`** (Chain 97) — `cUSDCMock` 212B proxy (EIP-1967 impl `0xc220...6795` 22,346B, `decimals=6`), `USDCMock` 4,482B (`decimals=6`), `TokenRegistry` 176B proxy (impl 6,560B) |
| Live BSC Mainnet Block & 0xbow Privacy Pools v2 Bytecode (`node cli.mjs live-rpc`) | **LIVE Block `#140,696,488`** (Chain 56) — `PoolVault` 141B proxy (EIP-1967 impl 16,710B), `Entrypoint` 141B proxy (impl 6,893B) |
| End-to-End Shielded Payroll CLI (`node cli.mjs demo-payroll`) | **PASS** — 25,000.00 cUSDC 4-recipient payroll settled; Privacy Leakage Score reduced **96/100 → 8/100 (-91.7%)**; +1 wei tamper & wrong view key deterministically rejected |
| Web Studio Syntax & Asset Check (`node --check app/js/*.js`) | **ALL PASSED** — 91 HTML IDs / 70 JS refs (0 missing, 0 external CDNs); browser Pedersen + Schnorr verified in **6.2 ms** |

### Judge Quickstart (Zero Install)
```bash
# 1. Run full cryptographic, ASP compliance, and live BSC RPC verification suite
node tests/test-shieldlens.mjs

# 2. Inspect live Zama ERC-7984 (BSC Testnet) and 0xbow Privacy Pools v2 (BSC Mainnet)
node cli.mjs live-rpc

# 3. Run an end-to-end shielded payroll + Pedersen delta + auditor view-key demo
node cli.mjs demo-payroll

# 4. Launch the interactive studio locally (or open the live GitHub Pages URL)
npx --yes serve app
```

---

## 4. Ready-to-Post X (Twitter) Thread

> Copy and publish this thread from your X account, then paste the published post URL into the HackQuest submission form (replace `[PASTE_YOUTUBE_URL]` in Tweet 5 once your demo video is uploaded).

**Tweet 1/5 (Hook)**
Most onchain payroll and OTC flows on BNB Chain expose every salary, counterparty, and treasury balance forever.

For the @BNBCHAIN Privacy Hackathon on @HackQuest_, I built **ShieldLens BNB** — a zero-install shielded intent studio, compliant Privacy Pools verifier, and live BSC privacy inspector.

Live demo: https://liaojunkainiuboyi.github.io/shieldlens-bnb/
Code: https://github.com/liaojunkainiuboyi/shieldlens-bnb

**Tweet 2/5 (AnomaPay ARM + Real Crypto)**
No fake UI mocks. Inside your browser and Node CLI (`node:crypto`, zero npm deps), ShieldLens compiles Anoma Resource Machine (ARM) shielded intents with real 256-bit safe-prime Pedersen commitments:

`Prod(C_in) == Prod(C_out) * h^(delta_r) mod p`

Hit "Tamper Output (+1 wei)" and delta verification fails immediately.

**Tweet 3/5 (Leakage X-Ray + Compliant Privacy Pools)**
Privacy without compliance stalls institutional adoption. ShieldLens pairs:
- A 4-vector **Leakage X-Ray** (Naive BEP-20 vs ShieldLens: amount, graph, timing, gas-payer exposure)
- **0xbow-style ASP Dual Proofs** (clean-set membership passes; flagged deposits are rejected)
- **AES-256-GCM Auditor View Keys** for selective receipt disclosure.

**Tweet 4/5 (Live BSC Testnet & Mainnet Telemetry)**
ShieldLens also probes live BNB Chain privacy infrastructure directly over JSON-RPC:
- BSC Testnet (97): Zama ERC-7984 `cUSDCMock`, `USDCMock`, `TokenRegistry`
- BSC Mainnet (56): 0xbow Privacy Pools v2 `PoolVault` & `Entrypoint`

Every UI card clearly separates `ON-CHAIN VERIFIED RPC` from `IN-BROWSER CRYPTO SIMULATION`.

**Tweet 5/5 (Solidity Adapters + CTA)**
Includes Solidity 0.8.24 adapters (`ConfidentialIntentEscrow.sol`, `AssociationSetRegistry.sol`, `IERC7984Minimal.sol`), a 5-command CLI, and 37/37 automated crypto + live BSC RPC checks.

Demo video: [PASTE_YOUTUBE_URL]
Try the studio: https://liaojunkainiuboyi.github.io/shieldlens-bnb/

Built for the @anoma Onchain Privacy Made Easy track on #BNBChain #PrivacyHackathon @HackQuest_
