/* ============================================================================
 * ShieldLens BNB — Genuine In-Browser Cryptography Engine
 * ----------------------------------------------------------------------------
 * Provenance: IN-BROWSER CRYPTO SIMULATION (100% real WebCrypto + BigInt math;
 * nothing in this module is broadcast on-chain).
 *
 * Implements:
 *   1. WebCrypto SHA-256 hashing & CSPRNG randomness
 *   2. 256-bit safe-prime Pedersen homomorphic commitments (C = g^v * h^r mod p)
 *      + Fiat-Shamir Schnorr proof of delta binding scalar
 *   3. Anoma Resource Machine (ARM) Shielded Intent Compiler & Verifier
 *      with live +1 wei tamper verification test
 *   4. Binary SHA-256 Merkle Tree & Dual-Tree ASP Compliance Verifier
 *      (Global Deposit Tree + Association Set Provider Clean Set Tree)
 *   5. Real WebCrypto AES-256-GCM Auditor View-Key Selective Disclosure
 * ============================================================================ */

(function (root) {
  'use strict';

  const PROVENANCE_SIM = 'IN-BROWSER CRYPTO SIMULATION';

  // ---------------------------------------------------------------------------
  // 1. Verified 256-bit Safe Prime Group (p = 2q + 1)
  //    p = 2^256 - 36113 (verified probable prime, p === 11 mod 12)
  //    q = (p - 1) / 2   (verified 255-bit Sophie Germain prime)
  //    g = SHA256("ShieldLens-BNB:Pedersen:Generator:G:v1")^2 mod p  (order q)
  //    h = SHA256("ShieldLens-BNB:Pedersen:Generator:H:v1")^2 mod p  (order q)
  // ---------------------------------------------------------------------------
  const GROUP = Object.freeze({
    name: 'ShieldLens-SafePrime-256 (QR_p, order q)',
    p: 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff72efn,
    q: 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffb977n,
    g: 0xeea4e914f4196645f2583310b02b1e64bde738c9dacdd801c6de9e4eb91d9762n,
    h: 0x0abda757fb28a9251cf195cd425764c314c12ad41926e3e9d4c82c642786b952n,
  });

  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder();

  function getCrypto() {
    const c = (typeof globalThis !== 'undefined' && globalThis.crypto) || null;
    if (!c || !c.subtle || !c.getRandomValues) {
      throw new Error('WebCrypto API (crypto.subtle) is unavailable in this environment.');
    }
    return c;
  }

  // ---------------------------------------------------------------------------
  // Hex / Byte Utilities
  // ---------------------------------------------------------------------------
  function bytesToHex(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, '0');
    }
    return out;
  }

  function hexToBytes(hex) {
    const clean = String(hex || '').replace(/^0x/i, '').trim();
    if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
      throw new Error('Invalid hexadecimal string.');
    }
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function bigIntToHex64(n) {
    const pos = mod(n, GROUP.p);
    return '0x' + pos.toString(16).padStart(64, '0');
  }

  function randomBytes(len) {
    const buf = new Uint8Array(len);
    getCrypto().getRandomValues(buf);
    return buf;
  }

  function randomHex(byteLen) {
    return '0x' + bytesToHex(randomBytes(byteLen));
  }

  function shortHex(hex, head = 10, tail = 6) {
    const s = String(hex || '');
    if (s.length <= head + tail + 3) return s;
    return s.slice(0, head) + '…' + s.slice(-tail);
  }

  // ---------------------------------------------------------------------------
  // BigInt Modular Arithmetic
  // ---------------------------------------------------------------------------
  function mod(a, m) {
    const r = a % m;
    return r >= 0n ? r : r + m;
  }

  function modPow(base, exp, m) {
    let result = 1n;
    let b = mod(base, m);
    let e = exp;
    if (e < 0n) {
      throw new Error('Negative exponent not allowed directly in modPow; invert first.');
    }
    while (e > 0n) {
      if ((e & 1n) === 1n) {
        result = (result * b) % m;
      }
      b = (b * b) % m;
      e >>= 1n;
    }
    return result;
  }

  function modInvPrime(a, p) {
    const x = mod(a, p);
    if (x === 0n) throw new Error('Cannot invert 0 modulo p.');
    return modPow(x, p - 2n, p);
  }

  function randomScalarQ() {
    // Sample 32 random bytes, reduce into [1, q - 1]
    const hex = bytesToHex(randomBytes(32));
    const v = BigInt('0x' + hex);
    return (v % (GROUP.q - 1n)) + 1n;
  }

  // ---------------------------------------------------------------------------
  // WebCrypto SHA-256
  // ---------------------------------------------------------------------------
  async function sha256Bytes(data) {
    const bytes = typeof data === 'string' ? textEncoder.encode(data) : data;
    const digest = await getCrypto().subtle.digest('SHA-256', bytes);
    return new Uint8Array(digest);
  }

  async function sha256Hex(data) {
    const digest = await sha256Bytes(data);
    return '0x' + bytesToHex(digest);
  }

  // ---------------------------------------------------------------------------
  // Decimal <-> Wei (18 decimals) Exact BigInt Conversion
  // ---------------------------------------------------------------------------
  function parseAmountToWei(value, decimals = 18) {
    const str = String(value ?? '0').trim().replace(/,/g, '');
    if (!/^\d+(\.\d+)?$/.test(str)) {
      return 0n;
    }
    const parts = str.split('.');
    const whole = BigInt(parts[0] || '0');
    const fracRaw = (parts[1] || '').slice(0, decimals).padEnd(decimals, '0');
    const frac = BigInt(fracRaw || '0');
    const scale = 10n ** BigInt(decimals);
    return whole * scale + frac;
  }

  function formatWei(weiBigInt, decimals = 18, maxFrac = 4) {
    const neg = weiBigInt < 0n;
    const abs = neg ? -weiBigInt : weiBigInt;
    const scale = 10n ** BigInt(decimals);
    const whole = abs / scale;
    const frac = (abs % scale).toString().padStart(decimals, '0');
    const trimmed = frac.slice(0, maxFrac).replace(/0+$/, '');
    const wholeFormatted = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    return (neg ? '-' : '') + (trimmed ? `${wholeFormatted}.${trimmed}` : wholeFormatted);
  }

  // ---------------------------------------------------------------------------
  // 2. Pedersen Homomorphic Commitments + Fiat-Shamir Schnorr Delta Proof
  // ---------------------------------------------------------------------------
  function pedersenCommit(valueWei, blindingScalar) {
    const v = BigInt(valueWei);
    const r = blindingScalar !== undefined ? mod(BigInt(blindingScalar), GROUP.q) : randomScalarQ();
    const gv = modPow(GROUP.g, mod(v, GROUP.q), GROUP.p);
    const hr = modPow(GROUP.h, r, GROUP.p);
    const C = (gv * hr) % GROUP.p;
    return {
      C,
      C_hex: bigIntToHex64(C),
      valueWei: v,
      blinding: r,
      blindingHex: '0x' + r.toString(16).padStart(64, '0'),
    };
  }

  async function createSchnorrDeltaProof(prodIn, prodOut, deltaBlinding) {
    // Prove knowledge of delta_r such that (prodIn * prodOut^-1) = h^(delta_r) mod p
    const k = randomScalarQ();
    const R = modPow(GROUP.h, k, GROUP.p);
    const transcript = [
      'ShieldLens-BNB:ARM:DeltaSchnorr:v1',
      bigIntToHex64(GROUP.g),
      bigIntToHex64(GROUP.h),
      bigIntToHex64(prodIn),
      bigIntToHex64(prodOut),
      bigIntToHex64(R),
    ].join('|');
    const eHashHex = await sha256Hex(transcript);
    const e = mod(BigInt(eHashHex), GROUP.q);
    const s = mod(k + e * deltaBlinding, GROUP.q);
    return {
      R,
      R_hex: bigIntToHex64(R),
      e,
      e_hex: '0x' + e.toString(16).padStart(64, '0'),
      s,
      s_hex: '0x' + s.toString(16).padStart(64, '0'),
    };
  }

  async function verifyHomomorphicDelta(inputCommitments, outputCommitments, deltaBlinding, schnorrProof) {
    let prodIn = 1n;
    for (const c of inputCommitments) {
      prodIn = (prodIn * BigInt(c)) % GROUP.p;
    }
    let prodOut = 1n;
    for (const c of outputCommitments) {
      prodOut = (prodOut * BigInt(c)) % GROUP.p;
    }

    const hDelta = modPow(GROUP.h, mod(deltaBlinding, GROUP.q), GROUP.p);
    const rhs = (prodOut * hDelta) % GROUP.p;
    const homomorphicMatch = prodIn === rhs;

    // Verify Fiat-Shamir Schnorr proof: h^s == R * (prodIn * prodOut^-1)^e mod p
    let schnorrValid = false;
    let schnorrLhsHex = '0x0';
    let schnorrRhsHex = '0x0';
    if (schnorrProof) {
      const transcript = [
        'ShieldLens-BNB:ARM:DeltaSchnorr:v1',
        bigIntToHex64(GROUP.g),
        bigIntToHex64(GROUP.h),
        bigIntToHex64(prodIn),
        bigIntToHex64(prodOut),
        bigIntToHex64(schnorrProof.R),
      ].join('|');
      const recomputedE = mod(BigInt(await sha256Hex(transcript)), GROUP.q);
      const ratio = (prodIn * modInvPrime(prodOut, GROUP.p)) % GROUP.p;
      const lhsS = modPow(GROUP.h, schnorrProof.s, GROUP.p);
      const rhsS = (schnorrProof.R * modPow(ratio, recomputedE, GROUP.p)) % GROUP.p;
      schnorrLhsHex = bigIntToHex64(lhsS);
      schnorrRhsHex = bigIntToHex64(rhsS);
      schnorrValid = recomputedE === schnorrProof.e && lhsS === rhsS;
    }

    return {
      valid: homomorphicMatch && schnorrValid,
      homomorphicMatch,
      schnorrValid,
      prodIn,
      prodOut,
      hDelta,
      rhs,
      lhsHex: bigIntToHex64(prodIn),
      rhsHex: bigIntToHex64(rhs),
      prodOutHex: bigIntToHex64(prodOut),
      hDeltaHex: bigIntToHex64(hDelta),
      deltaHex: '0x' + mod(deltaBlinding, GROUP.q).toString(16).padStart(64, '0'),
      schnorrLhsHex,
      schnorrRhsHex,
    };
  }

  // ---------------------------------------------------------------------------
  // 3. Binary SHA-256 Merkle Tree + Inclusion Proof Verifier
  // ---------------------------------------------------------------------------
  async function hashMerkleNode(leftHex, rightHex) {
    return sha256Hex(`MERKLE:NODE:v1|${leftHex.toLowerCase()}|${rightHex.toLowerCase()}`);
  }

  async function buildMerkleTree(leavesHex) {
    if (!leavesHex || leavesHex.length === 0) {
      const emptyRoot = await sha256Hex('MERKLE:EMPTY:v1');
      return { root: emptyRoot, depth: 0, leafCount: 0, layers: [[emptyRoot]], leaves: [] };
    }
    const normalized = leavesHex.map((h) => (h.startsWith('0x') ? h.toLowerCase() : '0x' + h.toLowerCase()));
    // Pad to next power of 2 with deterministic zero leaves for clean balanced depth
    let size = 1;
    while (size < normalized.length) size <<= 1;
    const zeroLeaf = await sha256Hex('MERKLE:ZERO_LEAF:v1');
    const baseLayer = normalized.slice();
    while (baseLayer.length < size) {
      baseLayer.push(zeroLeaf);
    }

    const layers = [baseLayer];
    let current = baseLayer;
    while (current.length > 1) {
      const next = [];
      for (let i = 0; i < current.length; i += 2) {
        next.push(await hashMerkleNode(current[i], current[i + 1]));
      }
      layers.push(next);
      current = next;
    }

    return {
      root: current[0],
      depth: layers.length - 1,
      leafCount: normalized.length,
      paddedSize: size,
      layers,
      leaves: normalized,
    };
  }

  function getMerkleProof(tree, index) {
    if (index < 0 || index >= tree.leafCount) {
      return null;
    }
    const path = [];
    let idx = index;
    for (let level = 0; level < tree.depth; level++) {
      const isRight = idx % 2 === 1;
      const siblingIdx = isRight ? idx - 1 : idx + 1;
      path.push({
        level,
        sibling: tree.layers[level][siblingIdx],
        direction: isRight ? 'left' : 'right', // position of sibling relative to current node
      });
      idx = Math.floor(idx / 2);
    }
    return {
      leaf: tree.leaves[index],
      index,
      root: tree.root,
      depth: tree.depth,
      path,
    };
  }

  async function verifyMerkleProof(leafHex, proof, expectedRoot) {
    if (!proof || !Array.isArray(proof.path)) {
      return {
        valid: false,
        computedRoot: null,
        expectedRoot,
        steps: [],
        reason: 'Commitment leaf not present in tree (no valid inclusion path).',
      };
    }
    let current = leafHex.toLowerCase();
    const steps = [];
    for (const hop of proof.path) {
      const left = hop.direction === 'left' ? hop.sibling : current;
      const right = hop.direction === 'left' ? current : hop.sibling;
      const next = await hashMerkleNode(left, right);
      steps.push({
        level: hop.level,
        input: current,
        sibling: hop.sibling,
        siblingSide: hop.direction,
        output: next,
      });
      current = next;
    }
    const valid = current.toLowerCase() === String(expectedRoot || '').toLowerCase();
    return {
      valid,
      computedRoot: current,
      expectedRoot,
      steps,
      reason: valid ? 'Computed Merkle root matches anchor root.' : 'Computed Merkle root mismatch.',
    };
  }

  // ---------------------------------------------------------------------------
  // 4. Anoma Resource Machine (ARM) Shielded Intent Compiler
  // ---------------------------------------------------------------------------
  async function compileArmIntent(spec) {
    const started = typeof performance !== 'undefined' ? performance.now() : Date.now();
    const decimals = spec.decimals ?? 18;
    const asset = spec.asset || 'cUSDC (ERC-7984)';
    const senderLabel = spec.senderLabel || 'BNB DAO Shielded Treasury';
    const logicRef = await sha256Hex(`ARM:LOGIC_REF:v1|${asset}|anoma.bnb`);

    const recipients = (spec.recipients || []).filter((r) => parseAmountToWei(r.amount, decimals) > 0n);
    if (recipients.length === 0) {
      throw new Error('Add at least one recipient with a positive amount.');
    }

    let totalOutWei = 0n;
    for (const r of recipients) {
      totalOutWei += parseAmountToWei(r.amount, decimals);
    }

    const requestedTreasuryWei = parseAmountToWei(spec.treasuryBalance || '0', decimals);
    const inputWei = requestedTreasuryWei > totalOutWei ? requestedTreasuryWei : totalOutWei;
    const changeWei = inputWei - totalOutWei;

    // 1. Build Consumed Input Resource (Treasury Shielded Note)
    const inNonce = randomHex(32);
    const inNullifierKey = randomHex(32);
    const inOwnerHash = await sha256Hex(`ARM:OWNER:v1|${senderLabel}|${randomHex(16)}`);
    const inPedersen = pedersenCommit(inputWei);
    const inCommitment = await sha256Hex(
      `ARM:RESOURCE_CM:v1|${logicRef}|${inputWei.toString()}|${inOwnerHash}|${inNonce}|${inPedersen.C_hex}`
    );
    const inNullifier = await sha256Hex(
      `ARM:NULLIFIER:v1|${inNullifierKey}|${inCommitment}|${inNonce}`
    );

    const inputs = [
      {
        id: 'IN-0',
        kind: 'Consumed Shielded Note',
        label: senderLabel,
        asset,
        valueWei: inputWei,
        amountFormatted: formatWei(inputWei, decimals),
        ownerHash: inOwnerHash,
        nonce: inNonce,
        commitment: inCommitment,
        nullifier: inNullifier,
        pedersenC: inPedersen.C,
        pedersenHex: inPedersen.C_hex,
        blinding: inPedersen.blinding,
        blindingHex: inPedersen.blindingHex,
      },
    ];

    // 2. Build Created Output Resources (Recipients + optional Shielded Change)
    const outputs = [];
    for (let i = 0; i < recipients.length; i++) {
      const rec = recipients[i];
      const valWei = parseAmountToWei(rec.amount, decimals);
      const nonce = randomHex(32);
      const stealthSalt = randomHex(16);
      const ownerHash = await sha256Hex(`ARM:STEALTH_OWNER:v1|${rec.address || rec.label}|${stealthSalt}`);
      const ped = pedersenCommit(valWei);
      const cm = await sha256Hex(
        `ARM:RESOURCE_CM:v1|${logicRef}|${valWei.toString()}|${ownerHash}|${nonce}|${ped.C_hex}`
      );
      outputs.push({
        id: `OUT-${i}`,
        kind: 'Recipient Shielded Note',
        label: rec.label || `Recipient #${i + 1}`,
        role: rec.role || 'Beneficiary',
        address: rec.address || '0x0000...stealth',
        asset,
        valueWei: valWei,
        amountFormatted: formatWei(valWei, decimals),
        ownerHash,
        nonce,
        commitment: cm,
        pedersenC: ped.C,
        pedersenHex: ped.C_hex,
        blinding: ped.blinding,
        blindingHex: ped.blindingHex,
        tampered: false,
      });
    }

    if (changeWei > 0n) {
      const changeNonce = randomHex(32);
      const changeOwnerHash = await sha256Hex(`ARM:CHANGE_OWNER:v1|${senderLabel}|${randomHex(16)}`);
      const changePed = pedersenCommit(changeWei);
      const changeCm = await sha256Hex(
        `ARM:RESOURCE_CM:v1|${logicRef}|${changeWei.toString()}|${changeOwnerHash}|${changeNonce}|${changePed.C_hex}`
      );
      outputs.push({
        id: `OUT-${outputs.length}`,
        kind: 'Treasury Change Note',
        label: `${senderLabel} (Change)`,
        role: 'Shielded Change',
        address: 'stealth://treasury-change',
        asset,
        valueWei: changeWei,
        amountFormatted: formatWei(changeWei, decimals),
        ownerHash: changeOwnerHash,
        nonce: changeNonce,
        commitment: changeCm,
        pedersenC: changePed.C,
        pedersenHex: changePed.C_hex,
        blinding: changePed.blinding,
        blindingHex: changePed.blindingHex,
        tampered: false,
      });
    }

    // 3. Compute Delta Blinding Scalar delta_r = (sum(r_in) - sum(r_out)) mod q
    let sumInR = 0n;
    for (const inp of inputs) sumInR = mod(sumInR + inp.blinding, GROUP.q);
    let sumOutR = 0n;
    for (const out of outputs) sumOutR = mod(sumOutR + out.blinding, GROUP.q);
    const deltaBlinding = mod(sumInR - sumOutR, GROUP.q);

    let prodIn = 1n;
    for (const inp of inputs) prodIn = (prodIn * inp.pedersenC) % GROUP.p;
    let prodOut = 1n;
    for (const out of outputs) prodOut = (prodOut * out.pedersenC) % GROUP.p;

    const schnorrProof = await createSchnorrDeltaProof(prodIn, prodOut, deltaBlinding);

    // 4. Verify Homomorphic Conservation & Schnorr Proof
    const deltaVerification = await verifyHomomorphicDelta(
      inputs.map((i) => i.pedersenC),
      outputs.map((o) => o.pedersenC),
      deltaBlinding,
      schnorrProof
    );

    // 5. Anchor Created Commitments into ARM Commitment Merkle Tree
    const commitmentTree = await buildMerkleTree(outputs.map((o) => o.commitment));
    const intentId = await sha256Hex(
      `ARM:INTENT:v1|${commitmentTree.root}|${inputs[0].nullifier}|${deltaVerification.deltaHex}`
    );

    const elapsedMs = Math.max(1, Math.round(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - started) * 10) / 10);

    return {
      provenance: PROVENANCE_SIM,
      intentId,
      title: spec.title || 'Shielded ARM Intent',
      asset,
      decimals,
      senderLabel,
      memo: spec.memo || 'Confidential BNB Chain settlement via Anoma ARM',
      logicRef,
      totalPayoutWei: totalOutWei,
      totalPayoutFormatted: formatWei(totalOutWei, decimals),
      totalInputWei: inputWei,
      totalInputFormatted: formatWei(inputWei, decimals),
      changeWei,
      changeFormatted: formatWei(changeWei, decimals),
      inputs,
      outputs,
      deltaBlinding,
      schnorrProof,
      deltaVerification,
      commitmentTree,
      tamperedState: null,
      compiledAt: new Date().toISOString(),
      compileTimeMs: elapsedMs,
    };
  }

  async function tamperArmIntentOutput(compiled, targetIndex = 0, deltaWei = 1n) {
    const idx = Math.min(Math.max(0, targetIndex), compiled.outputs.length - 1);
    const clonedOutputs = compiled.outputs.map((o, i) => {
      if (i !== idx) return { ...o, tampered: false };
      // Multiply commitment by g^(deltaWei) mod p -> simulates forging +1 wei out of thin air
      const gDelta = modPow(GROUP.g, mod(BigInt(deltaWei), GROUP.q), GROUP.p);
      const forgedC = (o.pedersenC * gDelta) % GROUP.p;
      return {
        ...o,
        valueWei: o.valueWei + BigInt(deltaWei),
        pedersenC: forgedC,
        pedersenHex: bigIntToHex64(forgedC),
        tampered: true,
        tamperDeltaWei: BigInt(deltaWei),
      };
    });

    const deltaVerification = await verifyHomomorphicDelta(
      compiled.inputs.map((i) => i.pedersenC),
      clonedOutputs.map((o) => o.pedersenC),
      compiled.deltaBlinding,
      compiled.schnorrProof
    );

    return {
      ...compiled,
      outputs: clonedOutputs,
      deltaVerification,
      tamperedState: {
        active: true,
        targetId: clonedOutputs[idx].id,
        targetLabel: clonedOutputs[idx].label,
        deltaWei: BigInt(deltaWei).toString(),
        reason: `Output ${clonedOutputs[idx].id} (${clonedOutputs[idx].label}) mutated by +${deltaWei} wei without matching input value — conservation law Prod(C_in) == Prod(C_out) * h^delta BROKEN.`,
      },
    };
  }

  // ---------------------------------------------------------------------------
  // 5. Dual-Tree ASP Compliance Verifier (0xbow Privacy Pools v2 Model)
  // ---------------------------------------------------------------------------
  const DEFAULT_ASP_DEPOSITS = [
    {
      id: 'DEP-01',
      depositor: '0x71C7…4E9a',
      label: 'BNB Core Payroll Treasury',
      amount: '25.00 BNB',
      timestamp: '2026-12-21 14:02 UTC',
      aspStatus: 'CLEAN',
      riskScore: 4,
      riskNote: 'Verified multisig payroll funding source (0xbow ASP Clean Set)',
    },
    {
      id: 'DEP-02',
      depositor: '0x94aF…12bD',
      label: 'DeFi Validator Staking Yield',
      amount: '10.00 BNB',
      timestamp: '2026-12-21 14:19 UTC',
      aspStatus: 'CLEAN',
      riskScore: 7,
      riskNote: 'Direct BNB Beacon validator reward claim — clean provenance',
    },
    {
      id: 'DEP-03',
      depositor: '0x3b8E…C901',
      label: 'Institutional OTC Desk #4',
      amount: '50.00 BNB',
      timestamp: '2026-12-21 15:04 UTC',
      aspStatus: 'CLEAN',
      riskScore: 6,
      riskNote: 'KYB-screened market maker deposit — included in ASP Clean Root',
    },
    {
      id: 'DEP-04',
      depositor: '0xDeAd…666F',
      label: 'Exploit Bridge Drainer Hop',
      amount: '25.00 BNB',
      timestamp: '2026-12-21 15:18 UTC',
      aspStatus: 'FLAGGED',
      riskScore: 98,
      riskNote: 'Excluded by ASP: 1-hop tainted funds from known cross-chain bridge exploit',
    },
    {
      id: 'DEP-05',
      depositor: '0x52cD…88F1',
      label: 'Hackathon Grant Escrow',
      amount: '10.00 BNB',
      timestamp: '2026-12-21 16:11 UTC',
      aspStatus: 'CLEAN',
      riskScore: 3,
      riskNote: 'Public ecosystem grant treasury — verified clean',
    },
    {
      id: 'DEP-06',
      depositor: '0x18eA…A42c',
      label: 'DAO Contributor Savings',
      amount: '5.00 BNB',
      timestamp: '2026-12-21 16:45 UTC',
      aspStatus: 'CLEAN',
      riskScore: 8,
      riskNote: 'Standard retail wallet — no sanctions or exploit exposure',
    },
    {
      id: 'DEP-07',
      depositor: '0xBaD9…0404',
      label: 'Phishing Approval Drainer',
      amount: '10.00 BNB',
      timestamp: '2026-12-21 17:09 UTC',
      aspStatus: 'FLAGGED',
      riskScore: 95,
      riskNote: 'Excluded by ASP: linked to Inferno/Permit2 phishing cluster',
    },
    {
      id: 'DEP-08',
      depositor: '0x6a9B…F107',
      label: 'Audited Protocol Fee Vault',
      amount: '25.00 BNB',
      timestamp: '2026-12-21 17:52 UTC',
      aspStatus: 'CLEAN',
      riskScore: 5,
      riskNote: 'On-chain DEX protocol fee collector — approved by ASP',
    },
  ];

  async function buildAspPoolState(rawDeposits) {
    const list = rawDeposits || DEFAULT_ASP_DEPOSITS;
    const deposits = [];
    for (let i = 0; i < list.length; i++) {
      const d = list[i];
      const preimage = `0xBOW:POOL_V2:DEPOSIT:v1|${d.id}|${d.depositor}|${d.amount}|${d.label}`;
      const commitment = d.commitment || (await sha256Hex(preimage));
      const nullifierHash = d.nullifierHash || (await sha256Hex(`0xBOW:NULLIFIER:v1|${commitment}|${i}`));
      deposits.push({
        ...d,
        poolIndex: i,
        commitment,
        nullifierHash,
      });
    }

    const depositTree = await buildMerkleTree(deposits.map((d) => d.commitment));
    const cleanDeposits = deposits.filter((d) => d.aspStatus === 'CLEAN');
    const aspCleanTree = await buildMerkleTree(cleanDeposits.map((d) => d.commitment));

    // Index map into clean tree
    const cleanIndexMap = {};
    cleanDeposits.forEach((d, idx) => {
      cleanIndexMap[d.id] = idx;
    });

    return {
      provenance: PROVENANCE_SIM,
      deposits,
      cleanCount: cleanDeposits.length,
      flaggedCount: deposits.length - cleanDeposits.length,
      depositTree,
      aspCleanTree,
      cleanIndexMap,
    };
  }

  async function verifyAspDeposit(poolState, depositId) {
    const dep = poolState.deposits.find((d) => d.id === depositId);
    if (!dep) {
      throw new Error(`Deposit ${depositId} not found.`);
    }

    // Proof 1: Inclusion in Global Deposit Pool Tree (all deposits exist here)
    const depositProof = getMerkleProof(poolState.depositTree, dep.poolIndex);
    const depositCheck = await verifyMerkleProof(dep.commitment, depositProof, poolState.depositTree.root);

    // Proof 2: Inclusion in ASP Clean Association Set Tree (flagged deposits absent!)
    const cleanIdx = poolState.cleanIndexMap[dep.id];
    let aspProof = null;
    let aspCheck;
    if (cleanIdx !== undefined) {
      aspProof = getMerkleProof(poolState.aspCleanTree, cleanIdx);
      aspCheck = await verifyMerkleProof(dep.commitment, aspProof, poolState.aspCleanTree.root);
    } else {
      aspCheck = {
        valid: false,
        computedRoot: null,
        expectedRoot: poolState.aspCleanTree.root,
        steps: [],
        reason: 'REJECTED — Commitment is excluded from the ASP Clean Association Set root. Only original-depositor ragequit() is permitted.',
      };
    }

    const compliant = depositCheck.valid && aspCheck.valid;
    return {
      provenance: PROVENANCE_SIM,
      deposit: dep,
      compliant,
      verdict: compliant
        ? 'COMPLIANT — DUAL MERKLE PROOF VERIFIED'
        : 'REJECTED — EXCLUDED FROM ASP CLEAN SET',
      depositProof,
      depositCheck,
      aspProof,
      aspCheck,
    };
  }

  // ---------------------------------------------------------------------------
  // 6. Real WebCrypto AES-256-GCM Selective Disclosure Auditor View-Key
  // ---------------------------------------------------------------------------
  async function generateAuditorViewKey() {
    const raw = randomBytes(32); // 256-bit key
    const keyHex = '0x' + bytesToHex(raw);
    const fingerprint = await sha256Hex('VIEWKEY:FP:v1|' + keyHex);
    return {
      keyHex,
      fingerprint: shortHex(fingerprint, 12, 8),
      bits: 256,
    };
  }

  async function importAesGcmKey(keyHex) {
    const bytes = hexToBytes(keyHex);
    if (bytes.length !== 32) {
      throw new Error(`AES-256-GCM requires a 32-byte (64-hex-char) key; got ${bytes.length} bytes.`);
    }
    return getCrypto().subtle.importKey('raw', bytes, { name: 'AES-GCM', length: 256 }, false, [
      'encrypt',
      'decrypt',
    ]);
  }

  async function encryptAuditPayload(payloadObj, keyHex, aadLabel = 'ShieldLens-BNB:AuditViewKey:v1') {
    const cryptoKey = await importAesGcmKey(keyHex);
    const iv = randomBytes(12); // 96-bit NIST standard GCM nonce
    const aad = textEncoder.encode(aadLabel);
    const plaintextStr = JSON.stringify(payloadObj, null, 2);
    const plaintextBytes = textEncoder.encode(plaintextStr);

    const encryptedBuf = await getCrypto().subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      cryptoKey,
      plaintextBytes
    );

    const combined = new Uint8Array(encryptedBuf);
    // WebCrypto appends the 16-byte GCM authentication tag at the end of ciphertext
    const ciphertext = combined.slice(0, combined.length - 16);
    const authTag = combined.slice(combined.length - 16);
    const payloadHash = await sha256Hex(plaintextBytes);

    return {
      provenance: PROVENANCE_SIM,
      algorithm: 'AES-256-GCM (128-bit Auth Tag, 96-bit Nonce)',
      aadLabel,
      ivHex: '0x' + bytesToHex(iv),
      ciphertextHex: '0x' + bytesToHex(ciphertext),
      authTagHex: '0x' + bytesToHex(authTag),
      combinedHex: '0x' + bytesToHex(combined),
      plaintextBytesLength: plaintextBytes.length,
      payloadHash,
      encryptedAt: new Date().toISOString(),
    };
  }

  async function decryptAuditPayload(bundle, keyHex) {
    try {
      const cryptoKey = await importAesGcmKey(keyHex);
      const iv = hexToBytes(bundle.ivHex);
      const combined = hexToBytes(bundle.combinedHex);
      const aad = textEncoder.encode(bundle.aadLabel || 'ShieldLens-BNB:AuditViewKey:v1');

      const decryptedBuf = await getCrypto().subtle.decrypt(
        { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
        cryptoKey,
        combined
      );

      const plaintextStr = textDecoder.decode(decryptedBuf);
      const parsed = JSON.parse(plaintextStr);
      const digest = await sha256Hex(new Uint8Array(decryptedBuf));

      return {
        ok: true,
        verifiedTag: true,
        hashMatches: digest === bundle.payloadHash,
        plaintext: plaintextStr,
        parsed,
        digest,
      };
    } catch (err) {
      return {
        ok: false,
        verifiedTag: false,
        errorName: err && err.name ? err.name : 'OperationError',
        error:
          err && err.name === 'OperationError'
            ? 'AES-256-GCM Authentication Tag Verification Failed — Wrong View Key or Tampered Ciphertext.'
            : (err && err.message) || 'Decryption failed.',
      };
    }
  }

  function corruptKeyHex(keyHex) {
    const bytes = hexToBytes(keyHex);
    if (bytes.length === 0) return '0x' + 'ff'.repeat(32);
    // Flip lowest bit of last byte to demonstrate avalanche/GCM auth failure on 1-bit mismatch
    bytes[bytes.length - 1] ^= 0x01;
    return '0x' + bytesToHex(bytes);
  }

  // ---------------------------------------------------------------------------
  // Public Export (Browser global + CommonJS for Node unit testing)
  // ---------------------------------------------------------------------------
  const ShieldCrypto = {
    PROVENANCE_SIM,
    GROUP,
    bytesToHex,
    hexToBytes,
    bigIntToHex64,
    randomBytes,
    randomHex,
    shortHex,
    mod,
    modPow,
    modInvPrime,
    randomScalarQ,
    sha256Bytes,
    sha256Hex,
    parseAmountToWei,
    formatWei,
    pedersenCommit,
    verifyHomomorphicDelta,
    buildMerkleTree,
    getMerkleProof,
    verifyMerkleProof,
    compileArmIntent,
    tamperArmIntentOutput,
    DEFAULT_ASP_DEPOSITS,
    buildAspPoolState,
    verifyAspDeposit,
    generateAuditorViewKey,
    encryptAuditPayload,
    decryptAuditPayload,
    corruptKeyHex,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = ShieldCrypto;
  }
  if (root) {
    root.ShieldCrypto = ShieldCrypto;
  }
})(typeof window !== 'undefined' ? window : globalThis);
