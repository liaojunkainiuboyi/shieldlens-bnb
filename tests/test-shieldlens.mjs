/**
 * ShieldLens BNB — Comprehensive Verification Test Suite (Zero External Dependencies)
 *
 * Covers:
 *  1. 256-bit Safe Prime Group & Pedersen Homomorphic Commitments (balanced + tampered +1 rejection)
 *  2. Anoma Resource Machine (ARM) Resources, Nullifiers & Double-Spend Prevention
 *  3. Incremental Binary SHA-256 Merkle Tree (Depth 16) Inclusion & Tamper Rejection
 *  4. 0xbow ASP Privacy Pools v2 (Clean vs Sanctioned Dual Proofs, Leaf Binding, Retroactive Sanction, Fee Cap)
 *  5. Deterministic Privacy Leakage Score (Naive BEP-20 vs ShieldLens ARM+ASP)
 *  6. Selective Disclosure View-Key AES-256-GCM Encryption & Wrong-Key / Tamper Rejection
 *  7. Solidity 0.8.24 Smart Contract Structural Validation
 *  8. Live BSC Testnet (Zama ERC-7984) & BSC Mainnet (0xbow Privacy Pools v2) RPC Inspection
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  GENERATOR_G,
  GENERATOR_H,
  IncrementalMerkleTree,
  SAFE_PRIME_P,
  SUBGROUP_ORDER_Q,
  bigIntToHex32,
  compileShieldedIntent,
  computeNullifier,
  computeResourceCommitment,
  createDeltaProof,
  createResource,
  decryptAuditorReceipt,
  deriveNullifierKey,
  encryptAuditorReceipt,
  generateAuditorViewKey,
  hexToBigInt,
  isProbablePrime,
  matchIntentsWithSolver,
  modPow,
  pedersenCommit,
  randomScalarQ,
  sha256Hex,
  tryDecryptAuditorReceipt,
  verifyDeltaProof,
  verifyGroupParameters,
  verifyPedersenOpening,
} from '../engine/arm-crypto.mjs';

import {
  AssociationSetProvider,
  compareNaiveVsShieldLens,
  computePrivacyLeakageScore,
} from '../engine/asp-compliance.mjs';

import {
  inspectAllLiveBscContracts,
} from '../engine/bsc-rpc.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

let totalAssertions = 0;
let passedAssertions = 0;
const failures = [];

async function test(section, name, fn) {
  totalAssertions += 1;
  try {
    await fn();
    passedAssertions += 1;
    console.log(`  [PASS] (${String(totalAssertions).padStart(2, '0')}) [${section}] ${name}`);
  } catch (err) {
    failures.push({ index: totalAssertions, section, name, error: err });
    console.error(`  [FAIL] (${String(totalAssertions).padStart(2, '0')}) [${section}] ${name}`);
    console.error(`         -> ${err.message}`);
  }
}

async function runSuite() {
  console.log('============================================================================');
  console.log('  SHIELDLENS BNB — PROTOCOL, CRYPTOGRAPHY, SOLIDITY & LIVE BSC RPC TESTS');
  console.log('============================================================================\n');

  // -------------------------------------------------------------------------
  // Suite 1: 256-Bit Safe Prime Group & Pedersen Homomorphic Delta Proofs
  // -------------------------------------------------------------------------

  await test('Pedersen', 'Safe prime p = 2q + 1 (256-bit) and generators G, H in subgroup G_q', () => {
    const info = verifyGroupParameters();
    assert.equal(info.valid, true);
    assert.equal(info.pBitLength, 256);
    assert.equal(info.qBitLength, 255);
    assert.equal(SAFE_PRIME_P, 2n * SUBGROUP_ORDER_Q + 1n);
    assert.equal(isProbablePrime(SAFE_PRIME_P), true);
    assert.equal(isProbablePrime(SUBGROUP_ORDER_Q), true);
    assert.equal(modPow(GENERATOR_G, SUBGROUP_ORDER_Q, SAFE_PRIME_P), 1n);
    assert.equal(modPow(GENERATOR_H, SUBGROUP_ORDER_Q, SAFE_PRIME_P), 1n);
    assert.notEqual(GENERATOR_G, GENERATOR_H);
  });

  await test('Pedersen', 'Pedersen opening passes for exact (v, r) and fails for wrong value or blinding', () => {
    const r = randomScalarQ();
    const cm = pedersenCommit(12_345_678n, r);
    assert.equal(verifyPedersenOpening(cm.commitmentHex, 12_345_678n, r), true);
    assert.equal(verifyPedersenOpening(cm.commitmentHex, 12_345_679n, r), false);
    assert.equal(verifyPedersenOpening(cm.commitmentHex, 12_345_678n, r + 1n), false);
  });

  await test('Pedersen', 'Multiplicative homomorphism: C(v1,r1) * C(v2,r2) == C(v1+v2, r1+r2) mod p', () => {
    const r1 = randomScalarQ();
    const r2 = randomScalarQ();
    const c1 = pedersenCommit(4000n, r1);
    const c2 = pedersenCommit(6000n, r2);
    const cSum = pedersenCommit(10000n, (r1 + r2) % SUBGROUP_ORDER_Q);
    assert.equal((c1.commitment * c2.commitment) % SAFE_PRIME_P, cSum.commitment);
  });

  await test('Pedersen', 'Balanced multi-input/multi-output delta proof passes homomorphic + Schnorr NIZK', () => {
    const in1 = pedersenCommit(15_000_000n);
    const in2 = pedersenCommit(10_000_000n);
    const out1 = pedersenCommit(8_500_000n);
    const out2 = pedersenCommit(6_200_000n);
    const out3 = pedersenCommit(5_800_000n);
    const out4 = pedersenCommit(4_500_000n);

    const proof = createDeltaProof({
      inputCommitments: [in1.commitmentHex, in2.commitmentHex],
      outputCommitments: [out1.commitmentHex, out2.commitmentHex, out3.commitmentHex, out4.commitmentHex],
      inputBlindings: [in1.blinding, in2.blinding],
      outputBlindings: [out1.blinding, out2.blinding, out3.blinding, out4.blinding],
      publicValueDelta: 0n,
      contextTag: 'balanced-test',
    });

    const res = verifyDeltaProof(proof);
    assert.equal(res.valid, true);
    assert.equal(res.homomorphicValid, true);
    assert.equal(res.schnorrValid, true);
    assert.equal(res.prodInHex, res.rhsHex);
  });

  await test('Pedersen', 'Tampering ANY output amount by +1 post-proving MUST FAIL delta verification', () => {
    const in1 = pedersenCommit(10_000n);
    const out1 = pedersenCommit(6_000n);
    const out2 = pedersenCommit(4_000n);
    const proof = createDeltaProof({
      inputCommitments: [in1.commitmentHex],
      outputCommitments: [out1.commitmentHex, out2.commitmentHex],
      inputBlindings: [in1.blinding],
      outputBlindings: [out1.blinding, out2.blinding],
    });

    const tamperedOut2 = pedersenCommit(4_001n, out2.blinding); // +1 inflation attack
    const tampered = {
      ...proof,
      outputCommitments: [out1.commitmentHex, tamperedOut2.commitmentHex],
    };
    const res = verifyDeltaProof(tampered);
    assert.equal(res.valid, false);
    assert.equal(res.homomorphicValid, false);
    assert.equal(res.schnorrValid, false);
  });

  await test('Pedersen', 'Attempting to re-prove an unbalanced intent (+1 output) MUST FAIL mathematically', () => {
    const in1 = pedersenCommit(10_000n);
    const out1 = pedersenCommit(6_000n);
    const out2Inflated = pedersenCommit(4_001n);
    const forgedProof = createDeltaProof({
      inputCommitments: [in1.commitmentHex],
      outputCommitments: [out1.commitmentHex, out2Inflated.commitmentHex],
      inputBlindings: [in1.blinding],
      outputBlindings: [out1.blinding, out2Inflated.blinding],
    });

    const res = verifyDeltaProof(forgedProof);
    assert.equal(res.valid, false);
    assert.equal(res.homomorphicValid, false);
    assert.equal(res.schnorrValid, false);
  });

  await test('Pedersen', 'Tampering blindingDelta fails homomorphic identity check', () => {
    const in1 = pedersenCommit(5_000n);
    const out1 = pedersenCommit(5_000n);
    const proof = createDeltaProof({
      inputCommitments: [in1.commitmentHex],
      outputCommitments: [out1.commitmentHex],
      inputBlindings: [in1.blinding],
      outputBlindings: [out1.blinding],
    });
    const wrongDeltaR = (hexToBigInt(proof.blindingDeltaHex) + 1n) % SUBGROUP_ORDER_Q;
    const res = verifyDeltaProof({ ...proof, blindingDeltaHex: bigIntToHex32(wrongDeltaR) });
    assert.equal(res.valid, false);
    assert.equal(res.homomorphicValid, false);
  });

  await test('Pedersen', 'Tampering Schnorr NIZK response s fails Schnorr check', () => {
    const in1 = pedersenCommit(5_000n);
    const out1 = pedersenCommit(5_000n);
    const proof = createDeltaProof({
      inputCommitments: [in1.commitmentHex],
      outputCommitments: [out1.commitmentHex],
      inputBlindings: [in1.blinding],
      outputBlindings: [out1.blinding],
    });
    const badS = (hexToBigInt(proof.schnorr.sHex) + 1n) % SUBGROUP_ORDER_Q;
    const res = verifyDeltaProof({
      ...proof,
      schnorr: { ...proof.schnorr, sHex: bigIntToHex32(badS) },
    });
    assert.equal(res.valid, false);
    assert.equal(res.schnorrValid, false);
  });

  await test('Pedersen', 'Public value delta (unshielding fee/withdrawal) passes exact & fails off-by-1', () => {
    const in1 = pedersenCommit(10_000n);
    const out1 = pedersenCommit(9_750n);
    const exact = createDeltaProof({
      inputCommitments: [in1.commitmentHex],
      outputCommitments: [out1.commitmentHex],
      inputBlindings: [in1.blinding],
      outputBlindings: [out1.blinding],
      publicValueDelta: 250n,
    });
    assert.equal(verifyDeltaProof(exact).valid, true);

    const offByOne = createDeltaProof({
      inputCommitments: [in1.commitmentHex],
      outputCommitments: [out1.commitmentHex],
      inputBlindings: [in1.blinding],
      outputBlindings: [out1.blinding],
      publicValueDelta: 251n,
    });
    assert.equal(verifyDeltaProof(offByOne).valid, false);
  });

  // -------------------------------------------------------------------------
  // Suite 2: ARM Resources, Nullifiers & Solver Double-Spend Protection
  // -------------------------------------------------------------------------

  await test('ARM', 'Resource commitment is deterministic and unique per nonce', () => {
    const nk = deriveNullifierKey('user-alpha');
    const r1 = createResource({ quantity: 1000n, nullifierKeyCommitment: nk.nullifierKeyCommitment });
    const r2 = createResource({ quantity: 1000n, nullifierKeyCommitment: nk.nullifierKeyCommitment });
    assert.equal(computeResourceCommitment(r1), r1.commitment);
    assert.notEqual(r1.nonce, r2.nonce);
    assert.notEqual(r1.commitment, r2.commitment);
  });

  await test('ARM', 'Nullifier derivation is deterministic with valid key and rejects wrong key', () => {
    const nk = deriveNullifierKey('owner-secret');
    const wrong = deriveNullifierKey('attacker-secret');
    const res = createResource({ quantity: 500n, nullifierKeyCommitment: nk.nullifierKeyCommitment });
    const nf1 = computeNullifier(res, nk.nullifierKey);
    const nf2 = computeNullifier(res, nk.nullifierKey);
    assert.equal(nf1, nf2);
    assert.throws(() => computeNullifier(res, wrong.nullifierKey), /does not match/);
  });

  await test('ARM', 'Solver matches multi-party partial intents into a balanced shielded transaction', () => {
    const tree = new IncrementalMerkleTree(16);
    const spent = new Set();

    const aliceKey = deriveNullifierKey('alice');
    const bobKey = deriveNullifierKey('bob');

    const aliceIn = createResource({ quantity: 700n, nullifierKeyCommitment: aliceKey.nullifierKeyCommitment });
    const bobIn = createResource({ quantity: 300n, nullifierKeyCommitment: bobKey.nullifierKeyCommitment });
    tree.insert(aliceIn.commitment);
    tree.insert(bobIn.commitment);

    // Partial intent A: Alice contributes 700, receives 400 (deficit +300 supplied by Bob's excess)
    const intentA = compileShieldedIntent({
      intentId: 'alice-partial',
      consumedResources: [aliceIn],
      createdResources: [createResource({ quantity: 400n, nullifierKeyCommitment: aliceKey.nullifierKeyCommitment })],
      nullifierKeys: [aliceKey.nullifierKey],
    });
    // Partial intent B: Bob contributes 300, receives 600
    const intentB = compileShieldedIntent({
      intentId: 'bob-partial',
      consumedResources: [bobIn],
      createdResources: [createResource({ quantity: 600n, nullifierKeyCommitment: bobKey.nullifierKeyCommitment })],
      nullifierKeys: [bobKey.nullifierKey],
    });

    const settled = matchIntentsWithSolver([intentA, intentB], {
      commitmentTree: tree,
      nullifierSet: spent,
      commitState: true,
    });

    assert.equal(settled.settled, true);
    assert.equal(settled.deltaVerification.valid, true);
    assert.equal(settled.inclusionProofs.length, 2);
    assert.equal(spent.size, 2);
    assert.equal(tree.size(), 4);
  });

  await test('ARM', 'Double-spend replay of an already-spent nullifier is REJECTED by solver', () => {
    const tree = new IncrementalMerkleTree(16);
    const spent = new Set();
    const key = deriveNullifierKey('treasury-ds');

    const note = createResource({ quantity: 5000n, nullifierKeyCommitment: key.nullifierKeyCommitment });
    tree.insert(note.commitment);

    const tx1Intent = compileShieldedIntent({
      intentId: 'spend-1',
      consumedResources: [note],
      createdResources: [createResource({ quantity: 5000n })],
      nullifierKeys: [key.nullifierKey],
    });
    const first = matchIntentsWithSolver([tx1Intent], { commitmentTree: tree, nullifierSet: spent });
    assert.equal(first.settled, true);

    const tx2Replay = compileShieldedIntent({
      intentId: 'spend-2-replay',
      consumedResources: [note],
      createdResources: [createResource({ quantity: 5000n })],
      nullifierKeys: [key.nullifierKey],
    });
    const second = matchIntentsWithSolver([tx2Replay], { commitmentTree: tree, nullifierSet: spent });
    assert.equal(second.settled, false);
    assert.equal(second.failedCheck, 'NULLIFIER_ALREADY_SPENT');
  });

  await test('ARM', 'Intra-transaction duplicate nullifier double-spend is REJECTED', () => {
    const tree = new IncrementalMerkleTree(16);
    const spent = new Set();
    const key = deriveNullifierKey('intra-ds');
    const note = createResource({ quantity: 1000n, nullifierKeyCommitment: key.nullifierKeyCommitment });
    tree.insert(note.commitment);

    const dupIntent = compileShieldedIntent({
      intentId: 'dup-same-tx',
      consumedResources: [note, note],
      createdResources: [createResource({ quantity: 2000n })],
      nullifierKeys: [key.nullifierKey, key.nullifierKey],
    });
    const res = matchIntentsWithSolver([dupIntent], { commitmentTree: tree, nullifierSet: spent });
    assert.equal(res.settled, false);
    assert.equal(res.failedCheck, 'NULLIFIER_DUPLICATE_IN_TX');
  });

  await test('ARM', 'Solver rejects unbalanced intent (+1 output inflation)', () => {
    const tree = new IncrementalMerkleTree(16);
    const spent = new Set();
    const key = deriveNullifierKey('unbalanced-key');
    const note = createResource({ quantity: 1000n, nullifierKeyCommitment: key.nullifierKeyCommitment });
    tree.insert(note.commitment);

    const badIntent = compileShieldedIntent({
      intentId: 'inflated-intent',
      consumedResources: [note],
      createdResources: [createResource({ quantity: 1001n })],
      nullifierKeys: [key.nullifierKey],
    });
    const res = matchIntentsWithSolver([badIntent], { commitmentTree: tree, nullifierSet: spent });
    assert.equal(res.settled, false);
    assert.equal(res.failedCheck, 'DELTA_PROOF_INVALID');
    assert.equal(spent.size, 0);
  });

  // -------------------------------------------------------------------------
  // Suite 3: Incremental Binary Merkle Tree (Depth 16, SHA-256)
  // -------------------------------------------------------------------------

  await test('Merkle', 'Depth-16 tree initializes empty root and updates root history on inserts', () => {
    const tree = new IncrementalMerkleTree(16);
    const emptyRoot = tree.getRoot();
    assert.equal(tree.isKnownRoot(emptyRoot), true);
    const r1 = tree.insert(sha256Hex('leaf-0'));
    const r2 = tree.insert(sha256Hex('leaf-1'));
    assert.notEqual(r1.root, emptyRoot);
    assert.notEqual(r2.root, r1.root);
    assert.equal(tree.isKnownRoot(emptyRoot), true);
    assert.equal(tree.isKnownRoot(r1.root), true);
    assert.equal(tree.isKnownRoot(r2.root), true);
  });

  await test('Merkle', 'Inclusion proofs verify for first, middle, and last leaves across 10 insertions', () => {
    const tree = new IncrementalMerkleTree(16);
    for (let i = 0; i < 10; i += 1) {
      tree.insert(sha256Hex(`commitment-${i}`));
    }
    for (const idx of [0, 4, 9]) {
      const proof = tree.generateProof(idx);
      assert.equal(proof.siblings.length, 16);
      assert.equal(proof.pathIndices.length, 16);
      assert.equal(IncrementalMerkleTree.verifyProof(proof), true);
    }
  });

  await test('Merkle', 'Tampered leaf, sibling, path index, or root all FAIL verification', () => {
    const tree = new IncrementalMerkleTree(16);
    tree.insert(sha256Hex('leaf-a'));
    tree.insert(sha256Hex('leaf-b'));
    tree.insert(sha256Hex('leaf-c'));

    const valid = tree.generateProof(1);
    assert.equal(IncrementalMerkleTree.verifyProof(valid), true);
    assert.equal(IncrementalMerkleTree.verifyProof({ ...valid, leaf: sha256Hex('forged-leaf') }), false);
    assert.equal(
      IncrementalMerkleTree.verifyProof({
        ...valid,
        siblings: [sha256Hex('bad-sib'), ...valid.siblings.slice(1)],
      }),
      false
    );
    assert.equal(
      IncrementalMerkleTree.verifyProof({
        ...valid,
        pathIndices: [valid.pathIndices[0] ^ 1, ...valid.pathIndices.slice(1)],
      }),
      false
    );
    assert.equal(IncrementalMerkleTree.verifyProof({ ...valid, root: sha256Hex('wrong-root') }), false);
  });

  // -------------------------------------------------------------------------
  // Suite 4: 0xbow ASP Privacy Pools v2 Compliance Engine
  // -------------------------------------------------------------------------

  await test('ASP', 'Clean deposits enter both trees while sanctioned deposit is excluded from ASP tree', () => {
    const asp = new AssociationSetProvider();
    const cmClean = sha256Hex('clean-deposit-1');
    const cmBad = sha256Hex('sanctioned-deposit-1');

    asp.registerDeposit({ commitment: cmClean, depositorAddress: '0x1111', amount: 1000n, status: 'CLEAN' });
    asp.registerDeposit({ commitment: cmBad, depositorAddress: '0xdead', amount: 1000n, status: 'SANCTIONED', reason: 'OFAC SDN' });

    const state = asp.getAspState();
    assert.equal(state.totalDeposits, 2);
    assert.equal(state.cleanCount, 1);
    assert.equal(state.sanctionedCount, 1);
    assert.equal(asp.depositTree.indexOf(cmBad), 1); // Ragequit inclusion retained in global deposit tree
    assert.equal(asp.aspTree.indexOf(cmBad), -1); // Excluded from clean ASP tree
  });

  await test('ASP', 'Clean deposit dual proof (deposit inclusion + ASP clean-set membership) PASSES', () => {
    const asp = new AssociationSetProvider({ relayerFeeCapBps: 150 });
    const k = deriveNullifierKey('clean-withdrawer');
    const r = createResource({ quantity: 10_000n, nullifierKeyCommitment: k.nullifierKeyCommitment });
    asp.registerDeposit({ commitment: r.commitment, depositorAddress: '0xaaa', amount: r.quantity, status: 'CLEAN' });

    const dual = asp.generateDualWithdrawalProof({
      commitment: r.commitment,
      nullifier: computeNullifier(r, k.nullifierKey),
      withdrawalAmount: 10_000n,
      relayerFee: 100n, // 1.00% <= 1.50% cap
    });
    assert.equal(dual.eligible, true);
    const verified = asp.verifyDualWithdrawalProof(dual, { consumeNullifier: true });
    assert.equal(verified.valid, true);
    assert.equal(verified.checks.depositInclusion, true);
    assert.equal(verified.checks.aspMembership, true);
    assert.equal(verified.checks.leafBinding, true);
  });

  await test('ASP', 'Sanctioned deposit withdrawal is REJECTED by ASP engine', () => {
    const asp = new AssociationSetProvider();
    const k = deriveNullifierKey('sanctioned-actor');
    const r = createResource({ quantity: 5_000n, nullifierKeyCommitment: k.nullifierKeyCommitment });
    asp.registerDeposit({ commitment: r.commitment, depositorAddress: '0xbad', amount: r.quantity, status: 'SANCTIONED' });

    const dual = asp.generateDualWithdrawalProof({
      commitment: r.commitment,
      nullifier: computeNullifier(r, k.nullifierKey),
      withdrawalAmount: 5_000n,
      relayerFee: 0n,
    });
    assert.equal(dual.eligible, false);
    const verified = asp.verifyDualWithdrawalProof(dual);
    assert.equal(verified.valid, false);
  });

  await test('ASP', 'Cross-leaf splice forgery (sanctioned deposit proof + clean ASP proof) FAILS leaf binding', () => {
    const asp = new AssociationSetProvider();
    const kClean = deriveNullifierKey('honest');
    const kBad = deriveNullifierKey('bad');
    const rClean = createResource({ quantity: 5_000n, nullifierKeyCommitment: kClean.nullifierKeyCommitment });
    const rBad = createResource({ quantity: 5_000n, nullifierKeyCommitment: kBad.nullifierKeyCommitment });

    asp.registerDeposit({ commitment: rClean.commitment, depositorAddress: '0x1', amount: 5_000n, status: 'CLEAN' });
    asp.registerDeposit({ commitment: rBad.commitment, depositorAddress: '0x2', amount: 5_000n, status: 'SANCTIONED' });

    const cleanDual = asp.generateDualWithdrawalProof({
      commitment: rClean.commitment,
      nullifier: computeNullifier(rClean, kClean.nullifierKey),
      withdrawalAmount: 5_000n,
    });
    const badDepositProof = asp.depositTree.generateProof(asp.depositTree.indexOf(rBad.commitment));

    const splicedForgery = {
      ...cleanDual,
      depositProof: badDepositProof,
      nullifier: computeNullifier(rBad, kBad.nullifierKey),
    };
    const res = asp.verifyDualWithdrawalProof(splicedForgery);
    assert.equal(res.valid, false);
    assert.equal(res.checks.leafBinding, false);
    assert.equal(res.checks.notSanctioned, false);
  });

  await test('ASP', 'Retroactive sanctioning rotates ASP root and blocks previously clean deposit', () => {
    const asp = new AssociationSetProvider();
    const k = deriveNullifierKey('retro-flagged');
    const r1 = createResource({ quantity: 3_000n, nullifierKeyCommitment: k.nullifierKeyCommitment });
    const r2 = createResource({ quantity: 4_000n });

    asp.registerDeposit({ commitment: r1.commitment, depositorAddress: '0x11', amount: 3_000n, status: 'CLEAN' });
    asp.registerDeposit({ commitment: r2.commitment, depositorAddress: '0x22', amount: 4_000n, status: 'CLEAN' });

    const staleProof = asp.generateDualWithdrawalProof({
      commitment: r1.commitment,
      nullifier: computeNullifier(r1, k.nullifierKey),
      withdrawalAmount: 3_000n,
    });
    const oldRoot = asp.getAspState().aspRoot;

    const rotated = asp.flagSanctioned(r1.commitment, 'Post-deposit exploit attribution');
    assert.notEqual(rotated.aspRoot, oldRoot);
    assert.equal(rotated.cleanCount, 1);
    assert.equal(rotated.sanctionedCount, 1);

    const res = asp.verifyDualWithdrawalProof(staleProof, { requireLatestAspRoot: false });
    assert.equal(res.valid, false);
    assert.equal(res.checks.notSanctioned, false);
  });

  await test('ASP', 'ASP withdrawal rejects replayed nullifier and excessive relayer fee', () => {
    const asp = new AssociationSetProvider({ relayerFeeCapBps: 100 }); // 1.00% cap
    const k = deriveNullifierKey('fee-check');
    const r = createResource({ quantity: 10_000n, nullifierKeyCommitment: k.nullifierKeyCommitment });
    asp.registerDeposit({ commitment: r.commitment, depositorAddress: '0x55', amount: 10_000n, status: 'CLEAN' });

    const nf = computeNullifier(r, k.nullifierKey);
    const highFeeProof = asp.generateDualWithdrawalProof({
      commitment: r.commitment,
      nullifier: nf,
      withdrawalAmount: 10_000n,
      relayerFee: 101n, // 1.01% > 1.00% cap
    });
    const highFeeRes = asp.verifyDualWithdrawalProof(highFeeProof);
    assert.equal(highFeeRes.valid, false);
    assert.equal(highFeeRes.checks.relayerFeeWithinCap, false);

    const validFeeProof = asp.generateDualWithdrawalProof({
      commitment: r.commitment,
      nullifier: nf,
      withdrawalAmount: 10_000n,
      relayerFee: 100n, // exactly 1.00% cap
    });
    assert.equal(asp.verifyDualWithdrawalProof(validFeeProof, { consumeNullifier: true }).valid, true);
    const replayRes = asp.verifyDualWithdrawalProof(validFeeProof);
    assert.equal(replayRes.valid, false);
    assert.equal(replayRes.checks.nullifierFresh, false);
  });

  await test('ASP', 'Deterministic Privacy Leakage Score differentiates Naive BEP-20 vs ShieldLens ARM+ASP', () => {
    const cmp1 = compareNaiveVsShieldLens({ recipientCount: 5, anonymitySetSize: 64, batchWindowMinutes: 45 });
    const cmp2 = compareNaiveVsShieldLens({ recipientCount: 5, anonymitySetSize: 64, batchWindowMinutes: 45 });
    assert.deepEqual(cmp1, cmp2); // 100% deterministic
    assert.ok(cmp1.naiveBep20.leakageScore >= 85, `Expected high naive leakage, got ${cmp1.naiveBep20.leakageScore}`);
    assert.ok(cmp1.shieldLensArmAsp.leakageScore <= 15, `Expected low ShieldLens leakage, got ${cmp1.shieldLensArmAsp.leakageScore}`);
    assert.ok(cmp1.leakageReductionPoints >= 70);

    const custom = computePrivacyLeakageScore({ confidentialAmounts: true, shieldedPool: false, relayerSponsoredGas: false });
    assert.ok(custom.leakageScore >= 0 && custom.leakageScore <= 100);
    assert.equal(custom.leakageScore + custom.privacyProtectionScore, 100);
  });

  // -------------------------------------------------------------------------
  // Suite 5: Selective Disclosure View-Key (AES-256-GCM)
  // -------------------------------------------------------------------------

  await test('ViewKey', 'Authorized auditor view key decrypts confidential payroll receipt with BigInt amounts', () => {
    const auditor = generateAuditorViewKey('EY-Audit-BSC');
    const payload = {
      payrollBatch: '2026-Q4',
      totalMicroUsdc: 25_000_000_000n,
      recipients: [
        { id: 'emp-1', salaryMicroUsdc: 15_000_000_000n },
        { id: 'emp-2', salaryMicroUsdc: 10_000_000_000n },
      ],
    };
    const envelope = encryptAuditorReceipt(payload, auditor.viewKeyHex);
    assert.equal(envelope.scheme, 'AES-256-GCM');
    const recovered = decryptAuditorReceipt(envelope, auditor.viewKeyHex);
    assert.deepEqual(recovered, payload);
    assert.equal(typeof recovered.totalMicroUsdc, 'bigint');
  });

  await test('ViewKey', 'Wrong view key FAILS AES-256-GCM authentication tag verification', () => {
    const auditor = generateAuditorViewKey('Authorized');
    const intruder = generateAuditorViewKey('Intruder');
    const envelope = encryptAuditorReceipt({ salary: 9000n }, auditor.viewKeyHex);
    assert.throws(() => decryptAuditorReceipt(envelope, intruder.viewKeyHex));
    const attempt = tryDecryptAuditorReceipt(envelope, intruder.viewKeyHex);
    assert.equal(attempt.ok, false);
  });

  await test('ViewKey', 'Tampered ciphertext or tampered AAD context FAILS AES-256-GCM verification', () => {
    const auditor = generateAuditorViewKey('Tamper-Test');
    const envelope = encryptAuditorReceipt({ amount: 5000n }, auditor.viewKeyHex, 'BSC::97::Audit');

    // Flip last hex nibble of ciphertext
    const lastChar = envelope.ciphertextHex.slice(-1);
    const flipped = lastChar === '0' ? '1' : '0';
    const tamperedCt = {
      ...envelope,
      ciphertextHex: envelope.ciphertextHex.slice(0, -1) + flipped,
    };
    assert.equal(tryDecryptAuditorReceipt(tamperedCt, auditor.viewKeyHex).ok, false);

    // Alter AAD context
    const tamperedAad = { ...envelope, aadContext: 'BSC::56::Tampered' };
    assert.equal(tryDecryptAuditorReceipt(tamperedAad, auditor.viewKeyHex).ok, false);
  });

  // -------------------------------------------------------------------------
  // Suite 6: Solidity 0.8.24 Contract Structural Validation
  // -------------------------------------------------------------------------

  await test('Solidity', 'IERC7984Minimal.sol defines Solidity 0.8.24 ERC-7984 & wrapper interfaces', () => {
    const sol = fs.readFileSync(path.join(ROOT_DIR, 'contracts', 'IERC7984Minimal.sol'), 'utf8');
    assert.match(sol, /SPDX-License-Identifier:\s*MIT/);
    assert.match(sol, /pragma solidity \^0\.8\.24;/);
    assert.match(sol, /type euint64 is bytes32;/);
    assert.match(sol, /interface IERC7984Minimal/);
    assert.match(sol, /function confidentialTransfer\(/);
    assert.match(sol, /function confidentialTransferFrom\(/);
    assert.match(sol, /function confidentialBalanceOf\(/);
    assert.match(sol, /function setOperator\(/);
    assert.match(sol, /interface IERC7984ERC20WrapperMinimal/);
    assert.equal((sol.match(/\{/g) || []).length, (sol.match(/\}/g) || []).length);
  });

  await test('Solidity', 'AssociationSetRegistry.sol defines ASP root history, clean/sanctioned sets & relayer fee cap', () => {
    const sol = fs.readFileSync(path.join(ROOT_DIR, 'contracts', 'AssociationSetRegistry.sol'), 'utf8');
    assert.match(sol, /SPDX-License-Identifier:\s*MIT/);
    assert.match(sol, /pragma solidity \^0\.8\.24;/);
    assert.match(sol, /contract AssociationSetRegistry/);
    assert.match(sol, /MAX_RELAYER_FEE_BPS/);
    assert.match(sol, /relayerFeeCapBps/);
    assert.match(sol, /function publishAssociationSetRoot\(/);
    assert.match(sol, /function setDepositStatus\(/);
    assert.match(sol, /function validateRelayerFee\(/);
    assert.match(sol, /function verifyCleanWithdrawalContext\(/);
    assert.equal((sol.match(/\{/g) || []).length, (sol.match(/\}/g) || []).length);
  });

  await test('Solidity', 'ConfidentialIntentEscrow.sol defines Merkle root history, nullifier map, delta hook, ERC-7984 & view-key event', () => {
    const sol = fs.readFileSync(path.join(ROOT_DIR, 'contracts', 'ConfidentialIntentEscrow.sol'), 'utf8');
    assert.match(sol, /SPDX-License-Identifier:\s*MIT/);
    assert.match(sol, /pragma solidity \^0\.8\.24;/);
    assert.match(sol, /contract ConfidentialIntentEscrow/);
    assert.match(sol, /BSC_MAINNET_CHAIN_ID = 56/);
    assert.match(sol, /BSC_TESTNET_CHAIN_ID = 97/);
    assert.match(sol, /mapping\(bytes32 => bool\) public nullifierSpent/);
    assert.match(sol, /mapping\(bytes32 => bool\) public isKnownCommitmentRoot/);
    assert.match(sol, /interface IDeltaVerifier/);
    assert.match(sol, /event AuditorViewCiphertext\(/);
    assert.match(sol, /function shieldFromERC7984\(/);
    assert.match(sol, /function executeShieldedTransaction\(/);
    assert.match(sol, /function unshieldToERC7984\(/);
    assert.match(sol, /ShieldLens::MerkleZero::0/);
    assert.match(sol, /ShieldLens::MerkleNode::/);
    assert.equal((sol.match(/\{/g) || []).length, (sol.match(/\}/g) || []).length);
  });

  // -------------------------------------------------------------------------
  // Suite 7: Live BSC Testnet & Mainnet RPC Verification
  // -------------------------------------------------------------------------

  const liveReport = await inspectAllLiveBscContracts();

  await test('Live-RPC', `BSC Testnet (Chain 97) live block #${liveReport.testnet.blockNumber} & chainId verified`, () => {
    assert.equal(liveReport.testnet.chainId, 97);
    assert.ok(liveReport.testnet.blockNumber > 100_000_000);
  });

  await test('Live-RPC', 'BSC Testnet Zama cUSDCMock (0xbD87...9e78) deployed with ERC-7984 metadata', () => {
    const c = liveReport.testnet.contracts.find((x) => x.name === 'cUSDCMock');
    assert.ok(c, 'cUSDCMock entry missing');
    assert.equal(c.hasCode, true);
    assert.ok(c.byteLength > 0);
    assert.equal(c.metadata.symbol, 'cUSDCMock');
    assert.equal(c.metadata.decimals, 6);
    assert.match(c.metadata.name, /Confidential USDC/i);
  });

  await test('Live-RPC', 'BSC Testnet USDCMock (0xF468...24DC) deployed with BEP-20 metadata', () => {
    const c = liveReport.testnet.contracts.find((x) => x.name === 'USDCMock');
    assert.ok(c, 'USDCMock entry missing');
    assert.equal(c.hasCode, true);
    assert.ok(c.byteLength > 1000);
    assert.equal(c.metadata.symbol, 'USDCMock');
    assert.equal(c.metadata.decimals, 6);
  });

  await test('Live-RPC', 'BSC Testnet Zama TokenRegistry (0x84c5...Db43) deployed on-chain', () => {
    const c = liveReport.testnet.contracts.find((x) => x.name === 'TokenRegistry');
    assert.ok(c, 'TokenRegistry entry missing');
    assert.equal(c.hasCode, true);
    assert.ok(c.byteLength > 0);
  });

  await test('Live-RPC', `BSC Mainnet (Chain 56) live block #${liveReport.mainnet.blockNumber} & chainId verified`, () => {
    assert.equal(liveReport.mainnet.chainId, 56);
    assert.ok(liveReport.mainnet.blockNumber > 100_000_000);
  });

  await test('Live-RPC', 'BSC Mainnet 0xbow Privacy Pools v2 PoolVault & Entrypoint deployed on-chain', () => {
    const vault = liveReport.mainnet.contracts.find((x) => x.name === 'PoolVault');
    const entry = liveReport.mainnet.contracts.find((x) => x.name === 'Entrypoint');
    assert.ok(vault && vault.hasCode && vault.byteLength > 0, 'PoolVault bytecode missing');
    assert.ok(entry && entry.hasCode && entry.byteLength > 0, 'Entrypoint bytecode missing');
    assert.ok(vault.eip1967Implementation, 'PoolVault EIP-1967 implementation missing');
    assert.ok(entry.eip1967Implementation, 'Entrypoint EIP-1967 implementation missing');
  });

  // -------------------------------------------------------------------------
  // Final Summary
  // -------------------------------------------------------------------------

  console.log('\n============================================================================');
  console.log(`  TEST SUMMARY: ${passedAssertions}/${totalAssertions} PASSED (${failures.length} FAILED)`);
  console.log(`  LIVE BLOCKS : BSC Testnet (97) #${liveReport.testnet.blockNumber} | BSC Mainnet (56) #${liveReport.mainnet.blockNumber}`);
  console.log('============================================================================\n');

  if (failures.length > 0) {
    process.exitCode = 1;
  }
}

runSuite().catch((err) => {
  console.error('Fatal test suite error:', err);
  process.exitCode = 1;
});
