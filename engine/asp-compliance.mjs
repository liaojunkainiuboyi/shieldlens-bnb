/**
 * ShieldLens BNB — 0xbow-Inspired Association Set Provider (ASP) Privacy Pools v2 Engine
 *
 * Implements compliant Privacy Pools on BNB Smart Chain:
 * 1. Dual-tree architecture: Global Deposit Merkle Tree (all deposits, preserving ragequit rights)
 *    + Curated Association Set Merkle Tree (screened clean deposits only).
 * 2. Dual-proof generation & verification (deposit inclusion + ASP clean-set membership +
 *    leaf binding + sanction check + nullifier anti-double-spend + relayer fee cap).
 * 3. Deterministic Privacy Leakage Score (0-100) across 4 auditable dimensions comparing
 *    Naive BEP-20 transfers vs ShieldLens ARM + ERC-7984 + ASP Privacy Pools.
 */

import {
  IncrementalMerkleTree,
  normalizeHex32,
  sha256Hex,
} from './arm-crypto.mjs';

export const MAX_RELAYER_FEE_BPS = 250n; // 2.50% hard protocol ceiling
export const BPS_DENOMINATOR = 10_000n;

export class AssociationSetProvider {
  constructor({
    providerId = 'ShieldLens-BSC-ASP-01',
    treeDepth = 16,
    relayerFeeCapBps = 150,
    policyVersion = 'BSC-ASP-Policy-v2.0',
  } = {}) {
    if (BigInt(relayerFeeCapBps) > MAX_RELAYER_FEE_BPS) {
      throw new RangeError(`relayerFeeCapBps (${relayerFeeCapBps}) exceeds hard max (${MAX_RELAYER_FEE_BPS})`);
    }
    this.providerId = providerId;
    this.treeDepth = treeDepth;
    this.relayerFeeCapBps = BigInt(relayerFeeCapBps);
    this.policyVersion = policyVersion;
    this.policyHash = sha256Hex('ShieldLens::ASP::Policy::', policyVersion);

    this.depositTree = new IncrementalMerkleTree(treeDepth);
    this.aspTree = new IncrementalMerkleTree(treeDepth);

    this.deposits = new Map(); // commitmentHex -> deposit record
    this.cleanOrder = []; // ordered list of currently clean commitments
    this.sanctionedSet = new Set();
    this.spentNullifiers = new Set();

    this.epoch = 0;
    this.aspRootHistory = new Set([this.aspTree.getRoot()]);
  }

  /**
   * Registers a deposit into the global pool tree and, if CLEAN, into the curated ASP tree.
   * Sanctioned deposits still enter `depositTree` (preserving non-custodial ragequit semantics)
   * while being cryptographically excluded from the clean Association Set.
   */
  registerDeposit({
    commitment,
    depositorAddress,
    amount,
    asset = 'cUSDCMock',
    timestamp = new Date().toISOString(),
    status = 'CLEAN',
    reason = 'Automated KYT/sanctions screening passed',
  }) {
    const cm = normalizeHex32(commitment);
    if (this.deposits.has(cm)) {
      throw new Error(`Deposit commitment already registered: ${cm}`);
    }
    if (status !== 'CLEAN' && status !== 'SANCTIONED') {
      throw new RangeError(`Invalid deposit compliance status: ${status}`);
    }

    const depositInsertion = this.depositTree.insert(cm);
    let aspLeafIndex = null;

    if (status === 'CLEAN') {
      const aspInsertion = this.aspTree.insert(cm);
      aspLeafIndex = aspInsertion.index;
      this.cleanOrder.push(cm);
      this.epoch += 1;
      this.aspRootHistory.add(aspInsertion.root);
    } else {
      this.sanctionedSet.add(cm);
    }

    const record = {
      commitment: cm,
      depositorAddress,
      amount: BigInt(amount),
      asset,
      timestamp,
      status,
      reason,
      depositLeafIndex: depositInsertion.index,
      aspLeafIndex,
    };

    this.deposits.set(cm, record);
    return {
      record,
      depositRoot: this.depositTree.getRoot(),
      aspRoot: this.aspTree.getRoot(),
      epoch: this.epoch,
    };
  }

  /**
   * Retroactively flags a previously clean deposit as SANCTIONED and publishes a fresh ASP root
   * excluding that commitment without modifying the append-only global deposit tree.
   */
  flagSanctioned(commitment, reason = 'Retroactive OFAC/illicit-cluster match') {
    const cm = normalizeHex32(commitment);
    const rec = this.deposits.get(cm);
    if (!rec) {
      throw new Error(`Unknown deposit commitment: ${cm}`);
    }
    rec.status = 'SANCTIONED';
    rec.reason = reason;
    rec.aspLeafIndex = null;
    this.sanctionedSet.add(cm);
    this.cleanOrder = this.cleanOrder.filter((item) => item !== cm);

    return this.rebuildAspTree();
  }

  /**
   * Deterministically rebuilds the clean Association Set Merkle tree from current clean deposits.
   */
  rebuildAspTree() {
    const freshAsp = new IncrementalMerkleTree(this.treeDepth);
    for (const cm of this.cleanOrder) {
      const { index } = freshAsp.insert(cm);
      const rec = this.deposits.get(cm);
      if (rec) rec.aspLeafIndex = index;
    }
    this.aspTree = freshAsp;
    this.epoch += 1;
    const newRoot = this.aspTree.getRoot();
    this.aspRootHistory.add(newRoot);
    return {
      epoch: this.epoch,
      aspRoot: newRoot,
      cleanCount: this.cleanOrder.length,
      sanctionedCount: this.sanctionedSet.size,
    };
  }

  validateRelayerFee(withdrawalAmount, relayerFee) {
    const amt = BigInt(withdrawalAmount);
    const fee = BigInt(relayerFee);
    if (fee < 0n || amt < 0n) return false;
    if (fee === 0n) return true;
    if (amt === 0n) return false;
    const maxFee = (amt * this.relayerFeeCapBps) / BPS_DENOMINATOR;
    return fee <= maxFee;
  }

  getAspState() {
    const aspRoot = this.aspTree.getRoot();
    const depositRoot = this.depositTree.getRoot();
    const ipfsSnapshotDigest = sha256Hex(
      'ShieldLens::ASP::IPFS::',
      String(this.epoch),
      '::',
      aspRoot,
      '::',
      this.cleanOrder.join(',')
    );
    return {
      providerId: this.providerId,
      policyVersion: this.policyVersion,
      policyHash: this.policyHash,
      epoch: this.epoch,
      depositRoot,
      aspRoot,
      totalDeposits: this.deposits.size,
      cleanCount: this.cleanOrder.length,
      sanctionedCount: this.sanctionedSet.size,
      relayerFeeCapBps: Number(this.relayerFeeCapBps),
      ipfsSnapshotDigest,
    };
  }

  /**
   * Generates a dual Privacy Pools v2 withdrawal proof bundle:
   * 1. Deposit inclusion proof against the global deposit Merkle tree.
   * 2. Clean-set membership proof against the curated ASP Merkle tree.
   * Rejects sanctioned commitments explicitly.
   */
  generateDualWithdrawalProof({
    commitment,
    nullifier,
    withdrawalAmount,
    relayerFee = 0n,
  }) {
    const cm = normalizeHex32(commitment);
    const nf = normalizeHex32(nullifier);
    const rec = this.deposits.get(cm);

    if (!rec) {
      return {
        eligible: false,
        reason: 'Deposit commitment not found in Privacy Pool',
        commitment: cm,
        nullifier: nf,
        depositProof: null,
        aspProof: null,
      };
    }

    const depositProof = this.depositTree.generateProof(rec.depositLeafIndex);

    if (rec.status === 'SANCTIONED' || this.sanctionedSet.has(cm) || rec.aspLeafIndex === null) {
      return {
        eligible: false,
        reason: `Sanctioned deposit excluded from clean Association Set (${rec.reason})`,
        commitment: cm,
        nullifier: nf,
        epoch: this.epoch,
        depositRoot: this.depositTree.getRoot(),
        aspRoot: this.aspTree.getRoot(),
        depositProof,
        aspProof: null,
        withdrawalAmount: BigInt(withdrawalAmount),
        relayerFee: BigInt(relayerFee),
      };
    }

    const aspProof = this.aspTree.generateProof(rec.aspLeafIndex);

    return {
      eligible: true,
      reason: 'Dual proof generated (deposit inclusion + clean ASP membership)',
      commitment: cm,
      nullifier: nf,
      epoch: this.epoch,
      depositRoot: depositProof.root,
      aspRoot: aspProof.root,
      depositProof,
      aspProof,
      withdrawalAmount: BigInt(withdrawalAmount),
      relayerFee: BigInt(relayerFee),
    };
  }

  /**
   * Verifies a dual Privacy Pools v2 withdrawal proof against current ASP policy & roots.
   */
  verifyDualWithdrawalProof(
    dualProof,
    { consumeNullifier = false, requireLatestAspRoot = true } = {}
  ) {
    const checks = {
      proofPresent: false,
      depositRootKnown: false,
      aspRootValid: false,
      depositInclusion: false,
      aspMembership: false,
      leafBinding: false,
      notSanctioned: false,
      nullifierFresh: false,
      relayerFeeWithinCap: false,
    };

    if (!dualProof || !dualProof.depositProof || !dualProof.aspProof) {
      return {
        valid: false,
        checks,
        reason: dualProof?.reason || 'Missing deposit or ASP membership proof',
      };
    }

    checks.proofPresent = true;

    const depositLeaf = normalizeHex32(dualProof.depositProof.leaf);
    const aspLeaf = normalizeHex32(dualProof.aspProof.leaf);
    const nf = normalizeHex32(dualProof.nullifier);

    checks.depositRootKnown = this.depositTree.isKnownRoot(dualProof.depositProof.root);
    checks.aspRootValid = requireLatestAspRoot
      ? normalizeHex32(dualProof.aspProof.root) === this.aspTree.getRoot()
      : this.aspRootHistory.has(normalizeHex32(dualProof.aspProof.root));

    checks.depositInclusion = IncrementalMerkleTree.verifyProof(dualProof.depositProof);
    checks.aspMembership = IncrementalMerkleTree.verifyProof(dualProof.aspProof);
    checks.leafBinding = depositLeaf === aspLeaf;
    checks.notSanctioned = !this.sanctionedSet.has(depositLeaf);
    checks.nullifierFresh = !this.spentNullifiers.has(nf);
    checks.relayerFeeWithinCap = this.validateRelayerFee(
      dualProof.withdrawalAmount ?? 0n,
      dualProof.relayerFee ?? 0n
    );

    const valid = Object.values(checks).every(Boolean);

    if (!valid) {
      const failed = Object.entries(checks)
        .filter(([, ok]) => !ok)
        .map(([name]) => name);
      return {
        valid: false,
        checks,
        reason: `Dual ASP withdrawal verification failed on: ${failed.join(', ')}`,
      };
    }

    if (consumeNullifier) {
      this.spentNullifiers.add(nf);
    }

    return {
      valid: true,
      checks,
      reason: 'Compliant Privacy Pools v2 dual proof verified (clean ASP + deposit inclusion)',
    };
  }
}

// ---------------------------------------------------------------------------
// Deterministic Privacy Leakage Score (0-100 across 4 auditable dimensions)
// Higher leakageScore = MORE private information leaked (worse privacy)
// Higher privacyProtectionScore (100 - leakageScore) = STRONGER privacy
// ---------------------------------------------------------------------------

function clamp(val, min, max) {
  return Math.max(min, Math.min(max, val));
}

/**
 * Computes a deterministic Privacy Leakage Score (0-100) across:
 *   1. amountExposure (0-25)
 *   2. counterpartyGraphLinkability (0-25)
 *   3. timingCorrelation (0-25)
 *   4. gasPayerLinkability (0-25)
 */
export function computePrivacyLeakageScore({
  mode = 'naive-bep20',
  confidentialAmounts = false,
  shieldedPool = false,
  aspEnabled = false,
  relayerSponsoredGas = false,
  recipientCount = 4,
  anonymitySetSize = 1,
  batchWindowMinutes = 0,
  reuseRecipientAddresses = true,
  publicMemoOrCalldata = false,
} = {}) {
  // 1. Amount Exposure (0-25)
  let amountExposure = 0;
  if (!confidentialAmounts) {
    amountExposure = 22; // Plaintext BEP-20 transfer amounts visible on BscScan
    if (recipientCount >= 3) amountExposure += 3; // Unique salary/invoice amounts fingerprint exact roles
  } else {
    // Pedersen commitments + ERC-7984 encrypted handles hide exact transfer values
    amountExposure = shieldedPool ? 2 : 6;
    if (publicMemoOrCalldata) amountExposure += 4;
  }
  amountExposure = clamp(amountExposure, 0, 25);

  // 2. Counterparty Graph Linkability (0-25)
  let counterpartyGraphLinkability = 0;
  if (!shieldedPool) {
    counterpartyGraphLinkability = 20;
    if (recipientCount >= 3) counterpartyGraphLinkability += 3; // Hub-and-spoke treasury fan-out graph
    if (reuseRecipientAddresses) counterpartyGraphLinkability += 2;
  } else {
    // Shielded pool breaks direct sender -> recipient edges; larger anonymity set reduces residual clustering
    const setSize = Math.max(1, Number(anonymitySetSize));
    if (setSize >= 64) counterpartyGraphLinkability = 2;
    else if (setSize >= 16) counterpartyGraphLinkability = 5;
    else if (setSize >= 4) counterpartyGraphLinkability = 9;
    else counterpartyGraphLinkability = 14;
    if (reuseRecipientAddresses) counterpartyGraphLinkability += 3;
    if (aspEnabled) counterpartyGraphLinkability = Math.max(1, counterpartyGraphLinkability - 1);
  }
  counterpartyGraphLinkability = clamp(counterpartyGraphLinkability, 0, 25);

  // 3. Timing Correlation (0-25)
  let timingCorrelation = 0;
  const delay = Math.max(0, Number(batchWindowMinutes));
  if (!shieldedPool) {
    timingCorrelation = delay === 0 ? 23 : delay < 15 ? 18 : 13;
  } else if (delay >= 30 && anonymitySetSize >= 32) {
    timingCorrelation = 3;
  } else if (delay >= 10) {
    timingCorrelation = 7;
  } else {
    timingCorrelation = 12;
  }
  timingCorrelation = clamp(timingCorrelation, 0, 25);

  // 4. Gas-Payer Linkability (0-25)
  let gasPayerLinkability = 0;
  if (!relayerSponsoredGas) {
    gasPayerLinkability = shieldedPool ? 14 : 23;
  } else {
    // Relayer / solver sponsors BNB gas with capped fee from shielded pool
    gasPayerLinkability = 2;
  }
  gasPayerLinkability = clamp(gasPayerLinkability, 0, 25);

  const leakageScore =
    amountExposure +
    counterpartyGraphLinkability +
    timingCorrelation +
    gasPayerLinkability;

  const privacyProtectionScore = 100 - leakageScore;

  const riskGrade =
    leakageScore >= 75
      ? 'CRITICAL_EXPOSURE'
      : leakageScore >= 45
        ? 'HIGH_LEAKAGE'
        : leakageScore >= 20
          ? 'MODERATE_LEAKAGE'
          : 'STRONG_PRIVACY';

  return {
    mode,
    leakageScore,
    privacyProtectionScore,
    riskGrade,
    breakdown: {
      amountExposure,
      counterpartyGraphLinkability,
      timingCorrelation,
      gasPayerLinkability,
    },
    parameters: {
      confidentialAmounts,
      shieldedPool,
      aspEnabled,
      relayerSponsoredGas,
      recipientCount,
      anonymitySetSize,
      batchWindowMinutes,
      reuseRecipientAddresses,
    },
  };
}

/**
 * Deterministic side-by-side comparison of Naive BEP-20 vs ShieldLens ARM + ERC-7984 + ASP.
 */
export function compareNaiveVsShieldLens({
  recipientCount = 4,
  anonymitySetSize = 64,
  batchWindowMinutes = 45,
  relayerSponsoredGas = true,
} = {}) {
  const naiveBep20 = computePrivacyLeakageScore({
    mode: 'naive-bep20',
    confidentialAmounts: false,
    shieldedPool: false,
    aspEnabled: false,
    relayerSponsoredGas: false,
    recipientCount,
    anonymitySetSize: 1,
    batchWindowMinutes: 0,
    reuseRecipientAddresses: true,
  });

  const shieldLensArmAsp = computePrivacyLeakageScore({
    mode: 'shieldlens-arm-asp',
    confidentialAmounts: true,
    shieldedPool: true,
    aspEnabled: true,
    relayerSponsoredGas,
    recipientCount,
    anonymitySetSize,
    batchWindowMinutes,
    reuseRecipientAddresses: false,
  });

  return {
    naiveBep20,
    shieldLensArmAsp,
    leakageReductionPoints: naiveBep20.leakageScore - shieldLensArmAsp.leakageScore,
    leakageReductionPercent: Number(
      (
        ((naiveBep20.leakageScore - shieldLensArmAsp.leakageScore) /
          Math.max(1, naiveBep20.leakageScore)) *
        100
      ).toFixed(1)
    ),
  };
}
