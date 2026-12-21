# ShieldLens BNB

**Compliant On-Chain Privacy, AnomaPay ARM Shielded Intent Studio & Live BSC Privacy Protocol Inspector**

Built for the **[BNB Chain Privacy Hackathon](https://www.hackquest.io/hackathons/BNB-Privacy-Hackathon)** on HackQuest — targeting **AnomaPay: Onchain Privacy Made Easy ($10,000)** with live read-only BNB Chain verification of **Zama fhEVM ERC-7984** (BSC Testnet) and **0xbow Privacy Pools v2** (BSC Mainnet).

- **Live Web Studio:** https://liaojunkainiuboyi.github.io/shieldlens-bnb/
- **Repository:** https://github.com/liaojunkainiuboyi/shieldlens-bnb
- **Zero External Dependencies:** Pure Node.js 20+ ESM (`node:crypto`), browser-native WebCrypto + `BigInt`, and Solidity `^0.8.24`.

![ShieldLens BNB Architecture](docs/architecture.svg)

---

## Provenance & Honesty Guarantee

Every module in the web studio and CLI visibly separates live chain queries from local cryptographic execution:

| Badge | Meaning |
|---|---|
| **`ON-CHAIN VERIFIED RPC`** | Direct live JSON-RPC calls (`eth_blockNumber`, `eth_getCode`, `eth_getStorageAt` EIP-1967, `eth_call`) against BNB Smart Chain Testnet (Chain 97) and Mainnet (Chain 56). |
| **`IN-BROWSER CRYPTO SIMULATION`** | Genuine local cryptography (`WebCrypto` / `node:crypto` + 256-bit safe-prime `BigInt` Pedersen commitments, Fiat-Shamir Schnorr NIZK delta proofs, SHA-256 Merkle trees, AES-256-GCM view keys). Simulated intents are never misrepresented as on-chain transactions. |

---

## Core Capabilities

1. **Anoma Resource Machine (ARM) Shielded Intent Compiler (`engine/arm-crypto.mjs`, `app/js/crypto-browser.js`)**
   - Compiles shielded inputs/outputs with deterministic resource commitments, HMAC-SHA256 nullifiers, and depth-16 incremental SHA-256 Merkle proofs.
   - Verifies value conservation homomorphically on a Miller-Rabin verified 256-bit safe-prime group: $\prod C_{\text{in}} \equiv \prod C_{\text{out}} \cdot h^{\Delta r} \pmod p$ alongside a Fiat-Shamir Schnorr NIZK proof.
   - Includes a 1-click **Tamper Output (+1 wei)** red-team button that deterministically breaks delta verification.

2. **Privacy Leakage X-Ray & 0xbow-Style ASP Compliance (`engine/asp-compliance.mjs`)**
   - Compares a naive BEP-20 transfer against a ShieldLens ARM+ASP flow across 4 threat vectors (Amount Exposure, Counterparty Graph, Timing Correlation, Gas-Payer Linkability), cutting exposure from **96/100 → 8/100 (-91.7%)**.
   - Dual-tree Association Set Provider (ASP) screening verifies global deposit membership + clean association set inclusion (deterministically blocking flagged deposits) while preserving ragequit rights.
   - **AES-256-GCM Auditor View-Key** selective disclosure lets authorized auditors decrypt payroll receipts while flipping 1 bit of the key triggers deterministic `OperationError` rejection.

3. **Live BNB Chain Privacy Telemetry (`engine/bsc-rpc.mjs`, `app/js/bsc-live.js`)**
   - **BSC Testnet (Chain 97 — Zama fhEVM ERC-7984):** Verifies `cUSDCMock` (`0xbD875FBC6048461f703691793049Da082CeF9e78`, 212B proxy → 22,346B impl, `decimals=6`), `USDCMock` (`0xF468c93b4F9c5Fc72698d0674B7C5c61ceD124DC`, 4,482B), and `TokenRegistry` (`0x84c5B9669b1BA109D31096c64AFEF1473Ac4Db43`, 176B proxy → 6,560B impl).
   - **BSC Mainnet (Chain 56 — 0xbow Privacy Pools v2):** Verifies `PoolVault` (`0x0Eb42804BF897662aF851370eaeAdcDBEC1b97ed`, 141B proxy → 16,710B impl) and `Entrypoint` (`0xca1e072236D231130059eeA6Bfceb7F4e9a1F0C3`, 141B proxy → 6,893B impl).

4. **Solidity `^0.8.24` Reference Protocol Adapters (`contracts/`)**
   - `ConfidentialIntentEscrow.sol` — Depth-16 SHA-256 commitment tree, 64-root history, nullifier spend guard, delta/dual-proof verifier hooks, ERC-7984 shield/unshield adapter, and encrypted auditor view-key events.
   - `AssociationSetRegistry.sol` — Curated ASP root history, clean/sanctioned status registry, and `MAX_RELAYER_FEE_BPS = 250` fee cap.
   - `IERC7984Minimal.sol` — Minimal confidential fungible token interface compatible with Zama fhEVM.

---

## Quickstart (Zero Install)

```bash
# 1. Run all 37 automated cryptography, ASP compliance, Solidity, and live BSC RPC tests
node tests/test-shieldlens.mjs

# 2. Verify live BSC Testnet Zama ERC-7984 & BSC Mainnet 0xbow contracts
node cli.mjs live-rpc

# 3. Run the end-to-end 25,000 cUSDC shielded payroll + tamper + auditor view-key demo
node cli.mjs demo-payroll

# 4. Run additional CLI utilities
node cli.mjs compile-intent --inputs 10000 --outputs 6000,4000
node cli.mjs compile-intent --inputs 10000 --outputs 6000,4000 --tamper
node cli.mjs verify-asp
node cli.mjs audit-viewkey

# 5. Serve the interactive web studio locally (zero build step)
npx --yes serve app
```

---

## Verification Summary

| Suite | Result |
|---|---|
| `node tests/test-shieldlens.mjs` | **37/37 PASSED (0 FAILED)** |
| `node cli.mjs live-rpc` | **5/5 live BSC contracts verified** (Testnet `#149,824,004`, Mainnet `#140,696,488`) |
| `node --check app/js/*.js` | **PASS** (0 syntax errors, 91 HTML IDs / 70 JS refs, 0 missing, 0 external CDNs) |

## License

MIT — see [LICENSE](LICENSE).
