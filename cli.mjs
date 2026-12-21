#!/usr/bin/env node
/**
 * ShieldLens BNB — Protocol CLI
 *
 * Subcommands:
 *   live-rpc        Inspect live BSC Testnet (Zama ERC-7984) & BSC Mainnet (0xbow Privacy Pools v2)
 *   demo-payroll    Run full confidential institutional payroll flow (ARM + Pedersen + ASP + View-Key)
 *   compile-intent  Compile and verify an AnomaPay ARM shielded intent (--inputs, --outputs, --tamper)
 *   verify-asp      Verify 0xbow ASP Privacy Pools v2 dual proofs (clean vs sanctioned) & leakage score
 *   audit-viewkey   Demonstrate AES-256-GCM selective disclosure view-key decrypt & wrong-key rejection
 */

import {
  PEDERSEN_PARAMS,
  IncrementalMerkleTree,
  compileShieldedIntent,
  computeNullifier,
  createDeltaProof,
  createResource,
  decryptAuditorReceipt,
  deriveNullifierKey,
  encryptAuditorReceipt,
  generateAuditorViewKey,
  matchIntentsWithSolver,
  pedersenCommit,
  sha256Hex,
  tryDecryptAuditorReceipt,
  verifyDeltaProof,
  verifyGroupParameters,
} from './engine/arm-crypto.mjs';

import {
  AssociationSetProvider,
  compareNaiveVsShieldLens,
} from './engine/asp-compliance.mjs';

import {
  inspectAllLiveBscContracts,
} from './engine/bsc-rpc.mjs';

const USDC_DECIMALS = 6n;
const USDC_UNIT = 10n ** USDC_DECIMALS;

function formatUsdc(microAmount) {
  const n = BigInt(microAmount);
  const whole = n / USDC_UNIT;
  const frac = (n % USDC_UNIT).toString().padStart(6, '0').replace(/0+$/, '');
  const wholeStr = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return frac ? `${wholeStr}.${frac} cUSDC` : `${wholeStr}.00 cUSDC`;
}

function shortHex(hex, head = 10, tail = 6) {
  if (!hex || hex.length <= head + tail + 2) return hex;
  return `${hex.slice(0, head)}...${hex.slice(-tail)}`;
}

function parseFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i += 1;
      }
    }
  }
  return flags;
}

function jsonStringifySafe(obj) {
  return JSON.stringify(
    obj,
    (_k, v) => (typeof v === 'bigint' ? v.toString(10) : v),
    2
  );
}

function printBanner(title) {
  const line = '='.repeat(76);
  console.log(`\n${line}`);
  console.log(`  SHIELDLENS BNB :: ${title}`);
  console.log(line);
}

function printUsage() {
  printBanner('AnomaPay ARM + Zama ERC-7984 + 0xbow ASP Protocol CLI');
  console.log(`
Usage:
  node cli.mjs <command> [options]

Commands:
  live-rpc        Query live BSC Testnet (Chain 97) Zama ERC-7984 contracts &
                  BSC Mainnet (Chain 56) 0xbow Privacy Pools v2 contracts.
  demo-payroll    Execute end-to-end confidential institutional payroll on BNB Chain
                  (ARM intents, 256-bit Pedersen delta proof, ASP dual proof, AES-256-GCM audit).
  compile-intent  Compile and verify an ARM shielded intent.
                  Options: --inputs 10000 --outputs 4000,3500,2500 [--tamper]
  verify-asp      Run 0xbow ASP Privacy Pools v2 clean vs sanctioned dual proof checks
                  and deterministic Privacy Leakage Score comparison.
  audit-viewkey   Generate an AES-256-GCM auditor view key, encrypt a receipt,
                  decrypt with valid key, and prove wrong-key tag rejection.

Global options:
  --json          Output machine-readable JSON
  --help          Show this help message
`);
}

// ---------------------------------------------------------------------------
// Command 1: live-rpc
// ---------------------------------------------------------------------------

async function cmdLiveRpc(flags) {
  const report = await inspectAllLiveBscContracts();
  if (flags.json) {
    console.log(jsonStringifySafe(report));
    return;
  }

  printBanner('LIVE BNB SMART CHAIN RPC CONTRACT VERIFICATION');
  console.log(`Inspected At : ${report.inspectedAt}`);
  console.log(`Verified     : ${report.verifiedCount}/${report.totalContracts} live contracts deployed\n`);

  const { testnet, mainnet } = report;
  console.log(`[1] ${testnet.network} (Chain ID ${testnet.chainId})`);
  console.log(`    RPC Endpoint : ${testnet.rpcUrl}`);
  console.log(`    Latest Block : #${testnet.blockNumber.toLocaleString('en-US')} (${testnet.blockHex}) [${testnet.latencyMs}ms]`);
  for (const c of testnet.contracts) {
    console.log(`    - ${c.name.padEnd(14)} ${c.address}`);
    console.log(`      Role       : ${c.role}`);
    console.log(`      Bytecode   : ${c.hasCode ? 'DEPLOYED' : 'MISSING'} (${c.byteLength} bytes)${c.eip1967Implementation ? ` | EIP-1967 Impl: ${c.eip1967Implementation}` : ''}`);
    if (c.metadata) {
      console.log(`      Token Meta : name="${c.metadata.name}", symbol="${c.metadata.symbol}", decimals=${c.metadata.decimals}`);
    }
  }

  console.log(`\n[2] ${mainnet.network} (Chain ID ${mainnet.chainId})`);
  console.log(`    RPC Endpoint : ${mainnet.rpcUrl}`);
  console.log(`    Latest Block : #${mainnet.blockNumber.toLocaleString('en-US')} (${mainnet.blockHex}) [${mainnet.latencyMs}ms]`);
  for (const c of mainnet.contracts) {
    console.log(`    - ${c.name.padEnd(14)} ${c.address}`);
    console.log(`      Role       : ${c.role}`);
    console.log(`      Bytecode   : ${c.hasCode ? 'DEPLOYED' : 'MISSING'} (${c.byteLength} bytes)${c.eip1967Implementation ? ` | EIP-1967 Impl: ${c.eip1967Implementation}` : ''}`);
  }
  console.log('');
}

// ---------------------------------------------------------------------------
// Command 2: demo-payroll
// ---------------------------------------------------------------------------

async function cmdDemoPayroll(flags) {
  const groupCheck = verifyGroupParameters();
  const commitmentTree = new IncrementalMerkleTree(16);
  const nullifierSet = new Set();
  const asp = new AssociationSetProvider({ relayerFeeCapBps: 150 });

  const logicRef = sha256Hex('ShieldLens::Logic::InstitutionalConfidentialPayrollV1');
  const labelRef = sha256Hex('BSC::97::ERC7984::0xbD875FBC6048461f703691793049Da082CeF9e78');

  // 1. Setup keys & initial shielded Treasury note (25,000.00 cUSDC)
  const treasuryKey = deriveNullifierKey('BNB-DAO-Treasury-Payroll-2026');
  const payrollEntries = [
    { role: 'Lead Protocol Engineer', amountUsdc: 8500n },
    { role: 'ZK Cryptography Researcher', amountUsdc: 6200n },
    { role: 'Smart Contract Security Auditor', amountUsdc: 5800n },
    { role: 'Ecosystem DevRel Lead', amountUsdc: 4500n },
  ];
  const totalMicroUsdc = payrollEntries.reduce((acc, e) => acc + e.amountUsdc * USDC_UNIT, 0n);

  const treasuryResource = createResource({
    logicRef,
    labelRef,
    quantity: totalMicroUsdc,
    nullifierKeyCommitment: treasuryKey.nullifierKeyCommitment,
    ownerLabel: 'BNB-DAO-Treasury',
  });

  // Seed anonymity set with clean deposits + 1 sanctioned deposit
  const bgClean1 = createResource({ logicRef, labelRef, quantity: 15_000n * USDC_UNIT, ownerLabel: 'Institution-Alpha' });
  const bgClean2 = createResource({ logicRef, labelRef, quantity: 40_000n * USDC_UNIT, ownerLabel: 'MarketMaker-Beta' });
  const sanctionedDeposit = createResource({ logicRef, labelRef, quantity: 12_000n * USDC_UNIT, ownerLabel: 'Flagged-Exploiter' });

  for (const r of [bgClean1, bgClean2, treasuryResource, sanctionedDeposit]) {
    commitmentTree.insert(r.commitment);
  }

  asp.registerDeposit({
    commitment: bgClean1.commitment,
    depositorAddress: '0x1111111111111111111111111111111111111111',
    amount: bgClean1.quantity,
    status: 'CLEAN',
  });
  asp.registerDeposit({
    commitment: bgClean2.commitment,
    depositorAddress: '0x2222222222222222222222222222222222222222',
    amount: bgClean2.quantity,
    status: 'CLEAN',
  });
  asp.registerDeposit({
    commitment: treasuryResource.commitment,
    depositorAddress: '0x3333333333333333333333333333333333333333',
    amount: treasuryResource.quantity,
    status: 'CLEAN',
    reason: 'KYB-verified DAO treasury multisig on BNB Chain',
  });
  asp.registerDeposit({
    commitment: sanctionedDeposit.commitment,
    depositorAddress: '0xdead00000000000000000000000000000000dead',
    amount: sanctionedDeposit.quantity,
    status: 'SANCTIONED',
    reason: 'OFAC SDN / Bridge Exploit Cluster Match',
  });

  // 2. Compile ARM Shielded Payroll Intent splitting Treasury note -> 4 employee notes
  const employeeResources = payrollEntries.map((entry, idx) => {
    const empKey = deriveNullifierKey(`Employee-${idx + 1}-${entry.role}`);
    return {
      role: entry.role,
      amountMicroUsdc: entry.amountUsdc * USDC_UNIT,
      resource: createResource({
        logicRef,
        labelRef,
        quantity: entry.amountUsdc * USDC_UNIT,
        nullifierKeyCommitment: empKey.nullifierKeyCommitment,
        ownerLabel: entry.role,
      }),
    };
  });

  const payrollIntent = compileShieldedIntent({
    intentId: 'bsc-payroll-2026-12',
    senderLabel: 'BNB-DAO-Treasury',
    consumedResources: [treasuryResource],
    createdResources: employeeResources.map((e) => e.resource),
    nullifierKeys: [treasuryKey.nullifierKey],
    publicValueDelta: 0n,
    metadata: { cycle: '2026-12', network: 'BSC Testnet (97)', token: 'cUSDCMock (ERC-7984)' },
  });

  // 3. Solver matching + Pedersen Homomorphic Delta Proof verification + state settlement
  const settlement = matchIntentsWithSolver([payrollIntent], {
    solverId: 'ShieldLens-AnomaPay-Solver-BSC',
    commitmentTree,
    nullifierSet,
    commitState: true,
  });

  // 4. Prove tamper resistance (+1 micro-USDC output tampering MUST FAIL!)
  const tamperedOut = pedersenCommit(
    employeeResources[0].amountMicroUsdc + 1n,
    employeeResources[0].resource.blinding
  );
  const tamperedProof = {
    ...settlement.deltaProof,
    outputCommitments: [
      tamperedOut.commitmentHex,
      ...settlement.deltaProof.outputCommitments.slice(1),
    ],
  };
  const tamperedCheck = verifyDeltaProof(tamperedProof);

  // 5. Prove double-spend rejection on replayed nullifier
  const doubleSpendAttempt = matchIntentsWithSolver([payrollIntent], {
    solverId: 'ShieldLens-AnomaPay-Solver-BSC',
    commitmentTree,
    nullifierSet,
    commitState: true,
  });

  // 6. Verify 0xbow ASP Privacy Pools v2 Dual Proofs (Clean vs Sanctioned)
  const treasuryNullifier = payrollIntent.nullifiers[0];
  const cleanDualProof = asp.generateDualWithdrawalProof({
    commitment: treasuryResource.commitment,
    nullifier: treasuryNullifier,
    withdrawalAmount: totalMicroUsdc,
    relayerFee: 25n * USDC_UNIT, // 0.10% <= 1.50% cap
  });
  const cleanAspVerify = asp.verifyDualWithdrawalProof(cleanDualProof, { consumeNullifier: true });

  const sanctionedKey = deriveNullifierKey('Sanctioned-Actor');
  const fakeSanctionedRes = createResource({
    logicRef,
    labelRef,
    quantity: 12_000n * USDC_UNIT,
    nullifierKeyCommitment: sanctionedKey.nullifierKeyCommitment,
  });
  const sanctionedNf = computeNullifier(fakeSanctionedRes, sanctionedKey.nullifierKey);
  const sanctionedDualProof = asp.generateDualWithdrawalProof({
    commitment: sanctionedDeposit.commitment,
    nullifier: sanctionedNf,
    withdrawalAmount: sanctionedDeposit.quantity,
    relayerFee: 10n * USDC_UNIT,
  });
  const sanctionedAspVerify = asp.verifyDualWithdrawalProof(sanctionedDualProof);

  // 7. Selective Disclosure View-Key Audit (AES-256-GCM)
  const auditorKey = generateAuditorViewKey('Big4-Compliance-Auditor-BNB');
  const unauthorizedKey = generateAuditorViewKey('Unauthorized-Third-Party');

  const confidentialReceipt = {
    txId: settlement.txId,
    cycle: '2026-12',
    chainId: 97,
    confidentialToken: '0xbD875FBC6048461f703691793049Da082CeF9e78',
    totalDisbursedMicroUsdc: totalMicroUsdc,
    aspEpoch: asp.getAspState().epoch,
    aspRoot: asp.getAspState().aspRoot,
    payouts: employeeResources.map((e) => ({
      role: e.role,
      amountMicroUsdc: e.amountMicroUsdc,
      commitment: e.resource.commitment,
    })),
  };

  const encryptedEnvelope = encryptAuditorReceipt(confidentialReceipt, auditorKey.viewKeyHex);
  const decryptedByAuditor = decryptAuditorReceipt(encryptedEnvelope, auditorKey.viewKeyHex);
  const unauthorizedAttempt = tryDecryptAuditorReceipt(encryptedEnvelope, unauthorizedKey.viewKeyHex);

  // 8. Privacy Leakage Score Comparison
  const leakageComparison = compareNaiveVsShieldLens({
    recipientCount: payrollEntries.length,
    anonymitySetSize: 64,
    batchWindowMinutes: 45,
    relayerSponsoredGas: true,
  });

  const summary = {
    groupParametersValid: groupCheck.valid,
    pedersenSafePrimeBits: groupCheck.pBitLength,
    totalPayrollMicroUsdc: totalMicroUsdc,
    recipientCount: payrollEntries.length,
    settlement: {
      settled: settlement.settled,
      txId: settlement.txId,
      anchorCommitmentRoot: settlement.anchorCommitmentRoot,
      newCommitmentRoot: settlement.newCommitmentRoot,
      homomorphicValid: settlement.deltaVerification.homomorphicValid,
      schnorrValid: settlement.deltaVerification.schnorrValid,
      tamperedPlusOneRejected: !tamperedCheck.valid,
      doubleSpendRejected: !doubleSpendAttempt.settled,
    },
    aspCompliance: {
      state: asp.getAspState(),
      cleanDepositVerified: cleanAspVerify.valid,
      sanctionedDepositRejected: !sanctionedAspVerify.valid,
    },
    selectiveDisclosure: {
      scheme: encryptedEnvelope.scheme,
      auditorKeyId: auditorKey.keyId,
      authorizedDecryptSucceeded:
        decryptedByAuditor.totalDisbursedMicroUsdc === totalMicroUsdc &&
        decryptedByAuditor.payouts.length === payrollEntries.length,
      wrongKeyRejected: !unauthorizedAttempt.ok,
    },
    privacyLeakage: leakageComparison,
  };

  if (flags.json) {
    console.log(jsonStringifySafe(summary));
    return;
  }

  printBanner('CONFIDENTIAL INSTITUTIONAL PAYROLL DEMO (ANOMAPAY ARM + ERC-7984 + 0XBOW ASP)');
  console.log(`[1] 256-Bit Safe Prime Pedersen Group (p = 2q + 1)`);
  console.log(`    p (256-bit)  : ${PEDERSEN_PARAMS.pHex}`);
  console.log(`    q (255-bit)  : ${PEDERSEN_PARAMS.qHex}`);
  console.log(`    Group Check  : ${groupCheck.valid ? 'VERIFIED (prime p, prime q, G,H in G_q)' : 'FAILED'}`);

  console.log(`\n[2] Shielded Payroll Compilation & Solver Settlement`);
  console.log(`    Treasury In  : ${formatUsdc(totalMicroUsdc)} (1 shielded cUSDCMock resource)`);
  console.log(`    Payroll Out  : ${payrollEntries.length} unlinkable employee notes (hidden on-chain)`);
  console.log(`    Tx Digest    : ${shortHex(settlement.txId, 16, 10)}`);
  console.log(`    Merkle Root  : ${shortHex(settlement.anchorCommitmentRoot, 14, 8)} -> ${shortHex(settlement.newCommitmentRoot, 14, 8)}`);
  console.log(`    Delta Proof  : ${settlement.deltaVerification.valid ? 'PASS' : 'FAIL'} (Homomorphic=${settlement.deltaVerification.homomorphicValid}, Schnorr-NIZK=${settlement.deltaVerification.schnorrValid})`);
  console.log(`    Tamper (+1)  : ${!tamperedCheck.valid ? 'REJECTED (mathematically caught)' : 'UNEXPECTED PASS'}`);
  console.log(`    Double-Spend : ${!doubleSpendAttempt.settled ? 'REJECTED (nullifier already spent)' : 'UNEXPECTED PASS'}`);

  const aspState = asp.getAspState();
  console.log(`\n[3] 0xbow Privacy Pools v2 Association Set Provider (ASP)`);
  console.log(`    ASP Epoch    : #${aspState.epoch} | Clean=${aspState.cleanCount} | Sanctioned=${aspState.sanctionedCount} | Fee Cap=${aspState.relayerFeeCapBps} bps`);
  console.log(`    ASP Root     : ${shortHex(aspState.aspRoot, 16, 10)}`);
  console.log(`    Clean Proof  : ${cleanAspVerify.valid ? 'VERIFIED (Deposit Inclusion + Clean ASP Membership)' : 'FAILED'}`);
  console.log(`    Sanctioned   : ${!sanctionedAspVerify.valid ? 'BLOCKED (Excluded from clean ASP)' : 'UNEXPECTED PASS'}`);

  console.log(`\n[4] Selective Disclosure Auditor View-Key (AES-256-GCM)`);
  console.log(`    Auditor Key  : ${shortHex(auditorKey.keyId, 16, 10)}`);
  console.log(`    Ciphertext   : ${shortHex(encryptedEnvelope.ciphertextHex, 20, 12)} (${(encryptedEnvelope.ciphertextHex.length - 2) / 2} bytes)`);
  console.log(`    Auth Decrypt : PASS — Recovered ${decryptedByAuditor.payouts.length} payroll entries totaling ${formatUsdc(decryptedByAuditor.totalDisbursedMicroUsdc)}`);
  for (const p of decryptedByAuditor.payouts) {
    console.log(`      * ${p.role.padEnd(32)} ${formatUsdc(p.amountMicroUsdc)}  cm=${shortHex(p.commitment, 10, 6)}`);
  }
  console.log(`    Wrong Key    : ${!unauthorizedAttempt.ok ? 'REJECTED (AES-256-GCM auth tag verification failed)' : 'UNEXPECTED PASS'}`);

  console.log(`\n[5] Deterministic Privacy Leakage Score (0-100, lower is better)`);
  console.log(`    Naive BEP-20       : ${leakageComparison.naiveBep20.leakageScore}/100 leakage (${leakageComparison.naiveBep20.riskGrade}) | Protection: ${leakageComparison.naiveBep20.privacyProtectionScore}/100`);
  console.log(`    ShieldLens ARM+ASP : ${leakageComparison.shieldLensArmAsp.leakageScore}/100 leakage (${leakageComparison.shieldLensArmAsp.riskGrade}) | Protection: ${leakageComparison.shieldLensArmAsp.privacyProtectionScore}/100`);
  console.log(`    Leakage Reduction  : -${leakageComparison.leakageReductionPoints} pts (${leakageComparison.leakageReductionPercent}% improvement)\n`);
}

// ---------------------------------------------------------------------------
// Command 3: compile-intent
// ---------------------------------------------------------------------------

async function cmdCompileIntent(flags) {
  const inValues = String(flags.inputs || '10000')
    .split(',')
    .map((v) => BigInt(v.trim()) * USDC_UNIT);
  const outValues = String(flags.outputs || '4000,3500,2500')
    .split(',')
    .map((v) => BigInt(v.trim()) * USDC_UNIT);
  const tamper = Boolean(flags.tamper);

  const nk = deriveNullifierKey('CLI-Compile-Intent-Sender');
  const consumed = inValues.map((qty, i) =>
    createResource({
      quantity: qty,
      nullifierKeyCommitment: nk.nullifierKeyCommitment,
      ownerLabel: `input-${i}`,
    })
  );
  const created = outValues.map((qty, i) =>
    createResource({
      quantity: qty,
      nullifierKeyCommitment: deriveNullifierKey(`CLI-Out-${i}`).nullifierKeyCommitment,
      ownerLabel: `output-${i}`,
    })
  );

  const intent = compileShieldedIntent({
    intentId: 'cli-arm-intent',
    consumedResources: consumed,
    createdResources: created,
    nullifierKeys: consumed.map(() => nk.nullifierKey),
  });

  let proof = createDeltaProof({
    inputCommitments: intent.inputCommitments,
    outputCommitments: intent.outputCommitments,
    inputBlindings: intent.inputBlindings,
    outputBlindings: intent.outputBlindings,
    publicValueDelta: 0n,
    contextTag: intent.intentHash,
  });

  if (tamper) {
    const forged = pedersenCommit(outValues[0] + 1n, created[0].blinding);
    proof = {
      ...proof,
      outputCommitments: [forged.commitmentHex, ...proof.outputCommitments.slice(1)],
    };
  }

  const verification = verifyDeltaProof(proof);

  const out = {
    intentId: intent.intentId,
    intentHash: intent.intentHash,
    inputCount: consumed.length,
    outputCount: created.length,
    tamperedOutputPlusOne: tamper,
    nullifiers: intent.nullifiers,
    deltaProof: proof,
    verification,
  };

  if (flags.json) {
    console.log(jsonStringifySafe(out));
    return;
  }

  printBanner('ANOMAPAY ARM SHIELDED INTENT COMPILER');
  console.log(`Intent Hash   : ${intent.intentHash}`);
  console.log(`Inputs (${consumed.length})    : ${inValues.map(formatUsdc).join(' + ')}`);
  console.log(`Outputs (${created.length})   : ${outValues.map(formatUsdc).join(' + ')}`);
  console.log(`Tamper (+1)   : ${tamper ? 'YES (output[0] + 1 micro-USDC)' : 'NO'}`);
  console.log(`Prod(C_in)    : ${verification.prodInHex}`);
  console.log(`RHS Check     : ${verification.rhsHex}`);
  console.log(`Homomorphic   : ${verification.homomorphicValid ? 'PASS' : 'FAIL'}`);
  console.log(`Schnorr NIZK  : ${verification.schnorrValid ? 'PASS' : 'FAIL'}`);
  console.log(`Result        : ${verification.valid ? 'VALID BALANCED INTENT' : `REJECTED — ${verification.reason}`}\n`);
}

// ---------------------------------------------------------------------------
// Command 4: verify-asp
// ---------------------------------------------------------------------------

async function cmdVerifyAsp(flags) {
  const asp = new AssociationSetProvider({ relayerFeeCapBps: 150 });
  const kClean = deriveNullifierKey('ASP-Clean-User');
  const kBad = deriveNullifierKey('ASP-Sanctioned-User');

  const rClean = createResource({ quantity: 5000n * USDC_UNIT, nullifierKeyCommitment: kClean.nullifierKeyCommitment });
  const rPeer = createResource({ quantity: 9000n * USDC_UNIT, nullifierKeyCommitment: deriveNullifierKey('ASP-Peer').nullifierKeyCommitment });
  const rBad = createResource({ quantity: 7500n * USDC_UNIT, nullifierKeyCommitment: kBad.nullifierKeyCommitment });

  asp.registerDeposit({ commitment: rClean.commitment, depositorAddress: '0x1000000000000000000000000000000000000001', amount: rClean.quantity, status: 'CLEAN' });
  asp.registerDeposit({ commitment: rPeer.commitment, depositorAddress: '0x2000000000000000000000000000000000000002', amount: rPeer.quantity, status: 'CLEAN' });
  asp.registerDeposit({ commitment: rBad.commitment, depositorAddress: '0xbad0000000000000000000000000000000000bad', amount: rBad.quantity, status: 'SANCTIONED', reason: 'Sanctioned mixer cluster' });

  const cleanProof = asp.generateDualWithdrawalProof({
    commitment: rClean.commitment,
    nullifier: computeNullifier(rClean, kClean.nullifierKey),
    withdrawalAmount: rClean.quantity,
    relayerFee: 50n * USDC_UNIT,
  });
  const cleanResult = asp.verifyDualWithdrawalProof(cleanProof, { consumeNullifier: true });

  const badProof = asp.generateDualWithdrawalProof({
    commitment: rBad.commitment,
    nullifier: computeNullifier(rBad, kBad.nullifierKey),
    withdrawalAmount: rBad.quantity,
    relayerFee: 50n * USDC_UNIT,
  });
  const badResult = asp.verifyDualWithdrawalProof(badProof);

  const leakage = compareNaiveVsShieldLens({ recipientCount: 5, anonymitySetSize: 64, batchWindowMinutes: 45 });

  const output = {
    aspState: asp.getAspState(),
    cleanVerification: cleanResult,
    sanctionedVerification: badResult,
    privacyLeakageComparison: leakage,
  };

  if (flags.json) {
    console.log(jsonStringifySafe(output));
    return;
  }

  printBanner('0XBOW ASP PRIVACY POOLS V2 VERIFICATION');
  console.log(`ASP Root       : ${output.aspState.aspRoot}`);
  console.log(`Deposit Root   : ${output.aspState.depositRoot}`);
  console.log(`Pool Counts    : Total=${output.aspState.totalDeposits}, Clean=${output.aspState.cleanCount}, Sanctioned=${output.aspState.sanctionedCount}`);
  console.log(`Clean Deposit  : ${cleanResult.valid ? 'PASS' : 'FAIL'} (${cleanResult.reason})`);
  console.log(`Sanctioned     : ${!badResult.valid ? 'REJECTED' : 'UNEXPECTED PASS'} (${badResult.reason})`);
  console.log(`Leakage Score  : Naive BEP-20=${leakage.naiveBep20.leakageScore}/100 vs ShieldLens=${leakage.shieldLensArmAsp.leakageScore}/100 (-${leakage.leakageReductionPercent}%)\n`);
}

// ---------------------------------------------------------------------------
// Command 5: audit-viewkey
// ---------------------------------------------------------------------------

async function cmdAuditViewkey(flags) {
  const validKey = generateAuditorViewKey('Regulated-Compliance-Auditor');
  const wrongKey = generateAuditorViewKey('Eavesdropper');

  const receipt = {
    protocol: 'ShieldLens BNB',
    settlementNetwork: 'BNB Smart Chain Testnet (97)',
    token: 'cUSDCMock (0xbD875FBC6048461f703691793049Da082CeF9e78)',
    sender: 'BNB-DAO-Treasury',
    recipient: 'Contractor-042',
    amountMicroUsdc: 12_500n * USDC_UNIT,
    aspCompliant: true,
    issuedAt: new Date().toISOString(),
  };

  const envelope = encryptAuditorReceipt(receipt, validKey.viewKeyHex);
  const authorized = tryDecryptAuditorReceipt(envelope, validKey.viewKeyHex);
  const unauthorized = tryDecryptAuditorReceipt(envelope, wrongKey.viewKeyHex);

  const output = {
    keyId: validKey.keyId,
    envelope,
    authorizedDecrypt: authorized,
    unauthorizedDecrypt: unauthorized,
  };

  if (flags.json) {
    console.log(jsonStringifySafe(output));
    return;
  }

  printBanner('SELECTIVE DISCLOSURE VIEW-KEY AUDIT (AES-256-GCM)');
  console.log(`Auditor Key ID : ${validKey.keyId}`);
  console.log(`IV (12B)       : ${envelope.ivHex}`);
  console.log(`Auth Tag (16B) : ${envelope.authTagHex}`);
  console.log(`Ciphertext     : ${shortHex(envelope.ciphertextHex, 24, 14)}`);
  console.log(`Valid Key      : ${authorized.ok ? 'DECRYPTED & AUTHENTICATED' : 'FAILED'}`);
  if (authorized.ok) {
    console.log(`  Receipt      : ${authorized.receipt.sender} -> ${authorized.receipt.recipient} | ${formatUsdc(authorized.receipt.amountMicroUsdc)}`);
  }
  console.log(`Wrong Key      : ${!unauthorized.ok ? `REJECTED (${unauthorized.error})` : 'UNEXPECTED PASS'}\n`);
}

// ---------------------------------------------------------------------------
// Main Entrypoint
// ---------------------------------------------------------------------------

async function main() {
  const [, , command, ...rest] = process.argv;
  const flags = parseFlags(rest);

  if (!command || command === '--help' || command === '-h' || flags.help) {
    printUsage();
    return;
  }

  switch (command) {
    case 'live-rpc':
      await cmdLiveRpc(flags);
      break;
    case 'demo-payroll':
      await cmdDemoPayroll(flags);
      break;
    case 'compile-intent':
      await cmdCompileIntent(flags);
      break;
    case 'verify-asp':
      await cmdVerifyAsp(flags);
      break;
    case 'audit-viewkey':
      await cmdAuditViewkey(flags);
      break;
    default:
      console.error(`Unknown subcommand: "${command}"`);
      printUsage();
      process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(`[ShieldLens CLI Error] ${err.message}`);
  process.exitCode = 1;
});
