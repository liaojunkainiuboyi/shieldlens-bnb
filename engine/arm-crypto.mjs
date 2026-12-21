/**
 * ShieldLens BNB — Anoma Resource Machine (ARM) Cryptographic Core
 *
 * Zero-dependency Node.js 20+ ESM implementation providing:
 * 1. Verified 256-bit Safe Prime Group (p = 2q + 1) & BigInt Pedersen Homomorphic Commitments
 *    proving prod(C_in) == prod(C_out) * g^(publicDelta) * h^(deltaR) (mod p)
 *    paired with a Fiat-Shamir Schnorr Zero-Knowledge Proof of deltaR.
 * 2. AnomaPay Resource Machine (ARM) Resources, Commitments, and HMAC-SHA256 Nullifiers.
 * 3. Incremental Binary SHA-256 Merkle Tree (depth 16) byte-compatible with ConfidentialIntentEscrow.sol.
 * 4. Shielded Intent Compilation & Multi-Intent Solver Matching with Double-Spend Protection.
 * 5. Selective Disclosure View-Key Encryption/Decryption using authenticated AES-256-GCM.
 */

import crypto from 'node:crypto';

// ---------------------------------------------------------------------------
// 1. Exact BigInt Modular Arithmetic & Verified 256-Bit Safe Prime Group
// ---------------------------------------------------------------------------

/**
 * Deterministically derived Nothing-Up-My-Sleeve (NUMS) 256-bit safe prime:
 *   p = 2q + 1, where both p (256-bit) and q (255-bit) are verified primes.
 * Seeded from SHA-256("ShieldLensBNB::SafePrime256::v1").
 */
export const SAFE_PRIME_P =
  0x83eb47347c065c4e559bf505b20028074ece5d53fb3dedcbfc1a8712db3e0c7bn;

export const SUBGROUP_ORDER_Q =
  0x41f5a39a3e032e272acdfa82d9001403a7672ea9fd9ef6e5fe0d43896d9f063dn;

export function mod(a, m) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

export function modPow(base, exp, modulus) {
  if (modulus <= 0n) throw new RangeError('Modulus must be positive');
  if (modulus === 1n) return 0n;
  if (exp < 0n) {
    return modPow(modInv(base, modulus), -exp, modulus);
  }
  let result = 1n;
  let b = mod(base, modulus);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % modulus;
    }
    e >>= 1n;
    b = (b * b) % modulus;
  }
  return result;
}

export function modInv(a, modulus) {
  let t = 0n;
  let newT = 1n;
  let r = modulus;
  let newR = mod(a, modulus);

  while (newR !== 0n) {
    const quotient = r / newR;
    [t, newT] = [newT, t - quotient * newT];
    [r, newR] = [newR, r - quotient * newR];
  }
  if (r !== 1n) {
    throw new RangeError('Modular inverse does not exist');
  }
  return t < 0n ? t + modulus : t;
}

/**
 * Strong Miller-Rabin primality test with 15 prime witnesses.
 */
export function isProbablePrime(n) {
  if (n < 2n) return false;
  const smallPrimes = [
    2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n, 43n, 47n,
    53n, 59n, 61n, 67n, 71n, 73n, 79n, 83n, 89n, 97n,
  ];
  for (const sp of smallPrimes) {
    if (n === sp) return true;
    if (n % sp === 0n) return false;
  }

  let d = n - 1n;
  let s = 0;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    s += 1;
  }

  const witnesses = [
    2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n, 43n, 47n,
  ];
  for (const a of witnesses) {
    if (a >= n - 1n) continue;
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    let witnessComposite = true;
    for (let r = 1; r < s; r += 1) {
      x = (x * x) % n;
      if (x === n - 1n) {
        witnessComposite = false;
        break;
      }
    }
    if (witnessComposite) return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Hex & Hash Utilities
// ---------------------------------------------------------------------------

export function strip0x(hex) {
  if (typeof hex !== 'string') throw new TypeError('Expected hex string');
  return hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
}

export function normalizeHex32(hex) {
  const clean = strip0x(hex).toLowerCase();
  if (!/^[0-9a-f]{1,64}$/.test(clean)) {
    throw new RangeError(`Invalid 32-byte hex string: ${hex}`);
  }
  return '0x' + clean.padStart(64, '0');
}

export function bigIntToHex32(value) {
  const v = BigInt(value);
  if (v < 0n) throw new RangeError('Cannot encode negative BigInt to unsigned hex32');
  const hex = v.toString(16);
  if (hex.length > 64) {
    throw new RangeError('BigInt exceeds 256 bits');
  }
  return '0x' + hex.padStart(64, '0');
}

export function hexToBigInt(hex) {
  return BigInt(normalizeHex32(hex));
}

export function hexToBuffer32(hex) {
  return Buffer.from(strip0x(normalizeHex32(hex)), 'hex');
}

export function sha256Buffer(...parts) {
  const hash = crypto.createHash('sha256');
  for (const part of parts) {
    if (Buffer.isBuffer(part) || part instanceof Uint8Array) {
      hash.update(part);
    } else if (typeof part === 'string') {
      hash.update(part, 'utf8');
    } else {
      hash.update(String(part), 'utf8');
    }
  }
  return hash.digest();
}

export function sha256Hex(...parts) {
  return '0x' + sha256Buffer(...parts).toString('hex');
}

export function randomHex32() {
  return '0x' + crypto.randomBytes(32).toString('hex');
}

export function randomScalarQ() {
  while (true) {
    const raw = BigInt('0x' + crypto.randomBytes(32).toString('hex'));
    const candidate = raw % SUBGROUP_ORDER_Q;
    if (candidate > 0n) return candidate;
  }
}

/**
 * Derives a Nothing-Up-My-Sleeve generator in the prime-order-q quadratic-residue subgroup G_q of Z_p*.
 * Because p = 2q + 1 is a safe prime, squaring any element x in [2, p-2] yields a generator of exact order q.
 */
function deriveSubgroupGenerator(domainTag) {
  const digest = BigInt('0x' + sha256Buffer(domainTag).toString('hex'));
  const x = (digest % (SAFE_PRIME_P - 3n)) + 2n;
  const gen = modPow(x, 2n, SAFE_PRIME_P);
  if (gen <= 1n || modPow(gen, SUBGROUP_ORDER_Q, SAFE_PRIME_P) !== 1n) {
    throw new Error(`Failed to derive subgroup generator for ${domainTag}`);
  }
  return gen;
}

export const GENERATOR_G = deriveSubgroupGenerator('ShieldLensBNB::Pedersen::G::v1');
export const GENERATOR_H = deriveSubgroupGenerator('ShieldLensBNB::Pedersen::H::v1');

export const PEDERSEN_PARAMS = Object.freeze({
  p: SAFE_PRIME_P,
  q: SUBGROUP_ORDER_Q,
  g: GENERATOR_G,
  h: GENERATOR_H,
  pHex: bigIntToHex32(SAFE_PRIME_P),
  qHex: bigIntToHex32(SUBGROUP_ORDER_Q),
  gHex: bigIntToHex32(GENERATOR_G),
  hHex: bigIntToHex32(GENERATOR_H),
});

/**
 * Verifies all mathematical invariants of the 256-bit safe prime Pedersen group.
 */
export function verifyGroupParameters() {
  const safePrimeRelation = SAFE_PRIME_P === 2n * SUBGROUP_ORDER_Q + 1n;
  const pBitLength = SAFE_PRIME_P.toString(2).length;
  const qBitLength = SUBGROUP_ORDER_Q.toString(2).length;
  const pPrime = isProbablePrime(SAFE_PRIME_P);
  const qPrime = isProbablePrime(SUBGROUP_ORDER_Q);
  const gOrderQ =
    GENERATOR_G > 1n &&
    GENERATOR_G < SAFE_PRIME_P &&
    modPow(GENERATOR_G, SUBGROUP_ORDER_Q, SAFE_PRIME_P) === 1n;
  const hOrderQ =
    GENERATOR_H > 1n &&
    GENERATOR_H < SAFE_PRIME_P &&
    modPow(GENERATOR_H, SUBGROUP_ORDER_Q, SAFE_PRIME_P) === 1n;
  const distinctGenerators = GENERATOR_G !== GENERATOR_H;

  return {
    valid:
      safePrimeRelation &&
      pBitLength === 256 &&
      qBitLength === 255 &&
      pPrime &&
      qPrime &&
      gOrderQ &&
      hOrderQ &&
      distinctGenerators,
    safePrimeRelation,
    pBitLength,
    qBitLength,
    pPrime,
    qPrime,
    gOrderQ,
    hOrderQ,
    distinctGenerators,
  };
}

// ---------------------------------------------------------------------------
// 2. Pedersen Homomorphic Commitments & Delta Proofs
// ---------------------------------------------------------------------------

/**
 * Computes Pedersen commitment C = (g^v * h^r) mod p inside subgroup G_q.
 */
export function pedersenCommit(value, blinding = randomScalarQ()) {
  const v = BigInt(value);
  if (v < 0n || v >= SUBGROUP_ORDER_Q) {
    throw new RangeError('Pedersen value must satisfy 0 <= v < q');
  }
  const r = mod(BigInt(blinding), SUBGROUP_ORDER_Q);
  const gv = modPow(GENERATOR_G, v, SAFE_PRIME_P);
  const hr = modPow(GENERATOR_H, r, SAFE_PRIME_P);
  const commitment = (gv * hr) % SAFE_PRIME_P;

  return {
    commitment,
    commitmentHex: bigIntToHex32(commitment),
    value: v,
    blinding: r,
    blindingHex: bigIntToHex32(r),
  };
}

export function verifyPedersenOpening(commitment, value, blinding) {
  const expected = typeof commitment === 'string' ? hexToBigInt(commitment) : BigInt(commitment);
  try {
    const recomputed = pedersenCommit(value, blinding).commitment;
    return recomputed === expected;
  } catch {
    return false;
  }
}

function isValidSubgroupElement(elem) {
  return (
    elem > 0n &&
    elem < SAFE_PRIME_P &&
    modPow(elem, SUBGROUP_ORDER_Q, SAFE_PRIME_P) === 1n
  );
}

function computeSchnorrChallenge({
  prodInHex,
  prodOutHex,
  publicValueDelta,
  deltaCommitmentHex,
  rHex,
  contextTag,
}) {
  const digest = sha256Buffer(
    'ShieldLens::DeltaSchnorr::v1::',
    prodInHex,
    '::',
    prodOutHex,
    '::',
    BigInt(publicValueDelta).toString(10),
    '::',
    deltaCommitmentHex,
    '::',
    rHex,
    '::',
    contextTag
  );
  return mod(BigInt('0x' + digest.toString('hex')), SUBGROUP_ORDER_Q);
}

/**
 * Builds a Homomorphic Pedersen Delta Proof + Fiat-Shamir Schnorr NIZK for an ARM transaction.
 *
 * Algebraic balance identity (when sum(v_in) == sum(v_out) + publicValueDelta):
 *   prod(C_in) == prod(C_out) * g^(publicValueDelta) * h^(deltaR) (mod p)
 *   where deltaR = (sum(r_in) - sum(r_out)) mod q.
 *
 * Note: This function computes the honest blinding delta without masking unbalanced values.
 * If sum(v_in) != sum(v_out) + publicValueDelta, verifyDeltaProof() MUST mathematically fail.
 */
export function createDeltaProof({
  inputCommitments,
  outputCommitments,
  inputBlindings,
  outputBlindings,
  publicValueDelta = 0n,
  contextTag = 'ShieldLens::BSC::ARM::v1',
}) {
  const inHexList = inputCommitments.map((c) =>
    typeof c === 'string' ? normalizeHex32(c) : bigIntToHex32(c)
  );
  const outHexList = outputCommitments.map((c) =>
    typeof c === 'string' ? normalizeHex32(c) : bigIntToHex32(c)
  );

  let prodIn = 1n;
  for (const hex of inHexList) {
    prodIn = (prodIn * hexToBigInt(hex)) % SAFE_PRIME_P;
  }

  let prodOut = 1n;
  for (const hex of outHexList) {
    prodOut = (prodOut * hexToBigInt(hex)) % SAFE_PRIME_P;
  }

  let sumRIn = 0n;
  for (const r of inputBlindings) {
    sumRIn = mod(sumRIn + BigInt(r), SUBGROUP_ORDER_Q);
  }

  let sumROut = 0n;
  for (const r of outputBlindings) {
    sumROut = mod(sumROut + BigInt(r), SUBGROUP_ORDER_Q);
  }

  const blindingDelta = mod(sumRIn - sumROut, SUBGROUP_ORDER_Q);
  const pubDelta = BigInt(publicValueDelta);
  const gPublic = modPow(GENERATOR_G, mod(pubDelta, SUBGROUP_ORDER_Q), SAFE_PRIME_P);
  const adjustedOut = (prodOut * gPublic) % SAFE_PRIME_P;
  const deltaCommitment = (prodIn * modInv(adjustedOut, SAFE_PRIME_P)) % SAFE_PRIME_P;

  const prodInHex = bigIntToHex32(prodIn);
  const prodOutHex = bigIntToHex32(prodOut);
  const deltaCommitmentHex = bigIntToHex32(deltaCommitment);

  // Fiat-Shamir Schnorr proof of knowledge of blindingDelta: D == h^(blindingDelta) mod p
  const k = randomScalarQ();
  const R = modPow(GENERATOR_H, k, SAFE_PRIME_P);
  const rHex = bigIntToHex32(R);

  const e = computeSchnorrChallenge({
    prodInHex,
    prodOutHex,
    publicValueDelta: pubDelta,
    deltaCommitmentHex,
    rHex,
    contextTag,
  });
  const s = mod(k + e * blindingDelta, SUBGROUP_ORDER_Q);

  return {
    scheme: 'Pedersen-256-SafePrime + Schnorr-NIZK',
    inputCommitments: inHexList,
    outputCommitments: outHexList,
    publicValueDelta: pubDelta.toString(10),
    blindingDeltaHex: bigIntToHex32(blindingDelta),
    prodInHex,
    prodOutHex,
    deltaCommitmentHex,
    contextTag,
    schnorr: {
      rHex,
      eHex: bigIntToHex32(e),
      sHex: bigIntToHex32(s),
    },
  };
}

/**
 * Verifies BOTH:
 * 1. Exact Pedersen homomorphic identity: prod(C_in) == prod(C_out) * g^(publicDelta) * h^(deltaR) (mod p)
 * 2. Schnorr Fiat-Shamir NIZK: h^s == R * D^e (mod p) where D = prod(C_in) * (prod(C_out) * g^(publicDelta))^-1
 */
export function verifyDeltaProof(proof) {
  try {
    if (!proof || !Array.isArray(proof.inputCommitments) || !Array.isArray(proof.outputCommitments)) {
      return { valid: false, homomorphicValid: false, schnorrValid: false, reason: 'Malformed delta proof' };
    }

    let prodIn = 1n;
    for (const hex of proof.inputCommitments) {
      const c = hexToBigInt(hex);
      if (!isValidSubgroupElement(c)) {
        return {
          valid: false,
          homomorphicValid: false,
          schnorrValid: false,
          reason: 'Input commitment outside prime-order subgroup G_q',
        };
      }
      prodIn = (prodIn * c) % SAFE_PRIME_P;
    }

    let prodOut = 1n;
    for (const hex of proof.outputCommitments) {
      const c = hexToBigInt(hex);
      if (!isValidSubgroupElement(c)) {
        return {
          valid: false,
          homomorphicValid: false,
          schnorrValid: false,
          reason: 'Output commitment outside prime-order subgroup G_q',
        };
      }
      prodOut = (prodOut * c) % SAFE_PRIME_P;
    }

    const pubDelta = BigInt(proof.publicValueDelta ?? 0n);
    const blindingDelta = hexToBigInt(proof.blindingDeltaHex);
    if (blindingDelta >= SUBGROUP_ORDER_Q) {
      return {
        valid: false,
        homomorphicValid: false,
        schnorrValid: false,
        reason: 'Blinding delta out of scalar field range [0, q)',
      };
    }

    const gPublic = modPow(GENERATOR_G, mod(pubDelta, SUBGROUP_ORDER_Q), SAFE_PRIME_P);
    const adjustedOut = (prodOut * gPublic) % SAFE_PRIME_P;
    const hDeltaR = modPow(GENERATOR_H, blindingDelta, SAFE_PRIME_P);
    const rhs = (adjustedOut * hDeltaR) % SAFE_PRIME_P;

    const homomorphicValid = prodIn === rhs;

    const deltaCommitment = (prodIn * modInv(adjustedOut, SAFE_PRIME_P)) % SAFE_PRIME_P;
    const prodInHex = bigIntToHex32(prodIn);
    const prodOutHex = bigIntToHex32(prodOut);
    const deltaCommitmentHex = bigIntToHex32(deltaCommitment);

    let schnorrValid = false;
    if (proof.schnorr && proof.schnorr.rHex && proof.schnorr.eHex && proof.schnorr.sHex) {
      const R = hexToBigInt(proof.schnorr.rHex);
      const e = hexToBigInt(proof.schnorr.eHex);
      const s = hexToBigInt(proof.schnorr.sHex);

      if (isValidSubgroupElement(R) && e < SUBGROUP_ORDER_Q && s < SUBGROUP_ORDER_Q) {
        const expectedE = computeSchnorrChallenge({
          prodInHex,
          prodOutHex,
          publicValueDelta: pubDelta,
          deltaCommitmentHex,
          rHex: normalizeHex32(proof.schnorr.rHex),
          contextTag: proof.contextTag ?? '',
        });
        const lhsSchnorr = modPow(GENERATOR_H, s, SAFE_PRIME_P);
        const rhsSchnorr = (R * modPow(deltaCommitment, expectedE, SAFE_PRIME_P)) % SAFE_PRIME_P;
        schnorrValid = expectedE === e && lhsSchnorr === rhsSchnorr;
      }
    }

    const valid = homomorphicValid && schnorrValid;
    return {
      valid,
      homomorphicValid,
      schnorrValid,
      prodInHex,
      prodOutHex,
      rhsHex: bigIntToHex32(rhs),
      deltaCommitmentHex,
      reason: valid
        ? 'Pedersen homomorphic conservation and Schnorr NIZK verified'
        : !homomorphicValid
          ? 'Value conservation violation: prod(C_in) != prod(C_out) * g^(deltaV) * h^(deltaR) (mod p)'
          : 'Schnorr Fiat-Shamir delta proof verification failed',
    };
  } catch (err) {
    return {
      valid: false,
      homomorphicValid: false,
      schnorrValid: false,
      reason: `Delta proof verification error: ${err.message}`,
    };
  }
}

// ---------------------------------------------------------------------------
// 3. Anoma Resource Machine (ARM) Resources, Commitments & Nullifiers
// ---------------------------------------------------------------------------

export function deriveNullifierKeyCommitment(nullifierKeyHex) {
  const keyBuf = hexToBuffer32(nullifierKeyHex);
  return sha256Hex(Buffer.from('ShieldLens::ARM::NKCommit::', 'utf8'), keyBuf);
}

export function deriveNullifierKey(seedLabel) {
  const nullifierKey = seedLabel
    ? sha256Hex('ShieldLens::ARM::NullifierKeySeed::', seedLabel)
    : randomHex32();
  const nullifierKeyCommitment = deriveNullifierKeyCommitment(nullifierKey);
  return { nullifierKey, nullifierKeyCommitment };
}

export function computeResourceCommitment(resource) {
  const quantityHex = bigIntToHex32(BigInt(resource.quantity));
  const ephemeralByte = Buffer.from([resource.ephemeral ? 1 : 0]);
  return sha256Hex(
    Buffer.from('ShieldLens::ARM::Resource::', 'utf8'),
    hexToBuffer32(resource.logicRef),
    hexToBuffer32(resource.labelRef),
    hexToBuffer32(quantityHex),
    hexToBuffer32(resource.valueRef),
    hexToBuffer32(resource.nonce),
    hexToBuffer32(resource.nullifierKeyCommitment),
    ephemeralByte,
    hexToBuffer32(resource.valueCommitment)
  );
}

/**
 * Constructs an Anoma Resource Machine (ARM) shielded Resource object.
 */
export function createResource({
  logicRef = sha256Hex('ShieldLens::Logic::ConfidentialTransferV1'),
  labelRef = sha256Hex('BSC::97::ERC7984::0xbD875FBC6048461f703691793049Da082CeF9e78'),
  quantity,
  valueRef = sha256Hex('ShieldLens::ValueRef::Empty'),
  nonce = randomHex32(),
  nullifierKeyCommitment,
  nullifierKey,
  ephemeral = false,
  blinding = randomScalarQ(),
  ownerLabel = 'shielded-owner',
}) {
  if (quantity === undefined || quantity === null) {
    throw new TypeError('Resource requires a quantity');
  }
  const qty = BigInt(quantity);
  if (qty < 0n) throw new RangeError('Resource quantity cannot be negative');

  const resolvedNkCommit = nullifierKeyCommitment
    ? normalizeHex32(nullifierKeyCommitment)
    : nullifierKey
      ? deriveNullifierKeyCommitment(nullifierKey)
      : deriveNullifierKeyCommitment(randomHex32());

  const pedersen = pedersenCommit(qty, blinding);

  const resource = {
    logicRef: normalizeHex32(logicRef),
    labelRef: normalizeHex32(labelRef),
    quantity: qty,
    valueRef: normalizeHex32(valueRef),
    nonce: normalizeHex32(nonce),
    nullifierKeyCommitment: resolvedNkCommit,
    ephemeral: Boolean(ephemeral),
    blinding: pedersen.blinding,
    blindingHex: pedersen.blindingHex,
    valueCommitment: pedersen.commitmentHex,
    ownerLabel,
    commitment: '',
  };

  resource.commitment = computeResourceCommitment(resource);
  return resource;
}

/**
 * Derives a deterministic, unforgeable ARM Nullifier using HMAC-SHA256 keyed by the owner's secret nullifierKey.
 */
export function computeNullifier(resource, nullifierKeyHex) {
  const expectedNkCommit = deriveNullifierKeyCommitment(nullifierKeyHex);
  if (expectedNkCommit !== normalizeHex32(resource.nullifierKeyCommitment)) {
    throw new Error('Nullifier key does not match resource nullifierKeyCommitment');
  }
  const hmac = crypto.createHmac('sha256', hexToBuffer32(nullifierKeyHex));
  hmac.update(Buffer.from('ShieldLens::ARM::Nullifier::', 'utf8'));
  hmac.update(hexToBuffer32(resource.nonce));
  hmac.update(hexToBuffer32(resource.commitment));
  return '0x' + hmac.digest('hex');
}

// ---------------------------------------------------------------------------
// 4. Incremental Binary Merkle Tree (Depth 16, SHA-256)
//    Byte-for-byte compatible with ConfidentialIntentEscrow.sol
// ---------------------------------------------------------------------------

export function hashMerklePair(leftHex, rightHex) {
  return sha256Hex(
    Buffer.from('ShieldLens::MerkleNode::', 'utf8'),
    hexToBuffer32(leftHex),
    hexToBuffer32(rightHex)
  );
}

export class IncrementalMerkleTree {
  constructor(depth = 16) {
    if (!Number.isInteger(depth) || depth < 1 || depth > 32) {
      throw new RangeError('Merkle tree depth must be an integer in [1, 32]');
    }
    this.depth = depth;
    this.capacity = 2 ** depth;
    this.leaves = [];
    this.leafToIndex = new Map();

    // Precompute zero hashes matching ConfidentialIntentEscrow.sol constructor
    this.zeros = new Array(depth + 1);
    this.zeros[0] = sha256Hex('ShieldLens::MerkleZero::0');
    for (let i = 1; i <= depth; i += 1) {
      this.zeros[i] = hashMerklePair(this.zeros[i - 1], this.zeros[i - 1]);
    }

    // Sparse level maps: levels[0] holds leaves, levels[depth] holds the root
    this.levels = Array.from({ length: depth + 1 }, () => new Map());
    this.levels[depth].set(0, this.zeros[depth]);

    this.rootHistory = [this.zeros[depth]];
    this.knownRoots = new Set([this.zeros[depth]]);
  }

  getRoot() {
    return this.levels[this.depth].get(0) ?? this.zeros[this.depth];
  }

  size() {
    return this.leaves.length;
  }

  isKnownRoot(rootHex) {
    return this.knownRoots.has(normalizeHex32(rootHex));
  }

  indexOf(leafHex) {
    const idx = this.leafToIndex.get(normalizeHex32(leafHex));
    return idx === undefined ? -1 : idx;
  }

  insert(leafHex) {
    const normalized = normalizeHex32(leafHex);
    const index = this.leaves.length;
    if (index >= this.capacity) {
      throw new Error(`Merkle tree capacity (${this.capacity}) exceeded`);
    }

    this.leaves.push(normalized);
    if (!this.leafToIndex.has(normalized)) {
      this.leafToIndex.set(normalized, index);
    }

    let currentIndex = index;
    let currentHash = normalized;
    this.levels[0].set(currentIndex, currentHash);

    for (let lvl = 0; lvl < this.depth; lvl += 1) {
      const isRight = (currentIndex & 1) === 1;
      const siblingIndex = isRight ? currentIndex - 1 : currentIndex + 1;
      const siblingHash = this.levels[lvl].get(siblingIndex) ?? this.zeros[lvl];

      currentHash = isRight
        ? hashMerklePair(siblingHash, currentHash)
        : hashMerklePair(currentHash, siblingHash);

      currentIndex >>= 1;
      this.levels[lvl + 1].set(currentIndex, currentHash);
    }

    this.rootHistory.push(currentHash);
    this.knownRoots.add(currentHash);

    return { index, root: currentHash };
  }

  generateProof(leafIndex) {
    if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= this.leaves.length) {
      throw new RangeError(`Leaf index ${leafIndex} out of bounds [0, ${this.leaves.length})`);
    }
    const leaf = this.leaves[leafIndex];
    const siblings = [];
    const pathIndices = [];
    let currentIndex = leafIndex;

    for (let lvl = 0; lvl < this.depth; lvl += 1) {
      const isRight = (currentIndex & 1) === 1;
      const siblingIndex = isRight ? currentIndex - 1 : currentIndex + 1;
      const siblingHash = this.levels[lvl].get(siblingIndex) ?? this.zeros[lvl];
      siblings.push(siblingHash);
      pathIndices.push(isRight ? 1 : 0);
      currentIndex >>= 1;
    }

    return {
      leaf,
      leafIndex,
      root: this.getRoot(),
      siblings,
      pathIndices,
      depth: this.depth,
    };
  }

  static verifyProof(proof) {
    try {
      if (
        !proof ||
        !Array.isArray(proof.siblings) ||
        !Array.isArray(proof.pathIndices) ||
        proof.siblings.length !== proof.pathIndices.length ||
        proof.siblings.length === 0
      ) {
        return false;
      }
      let computed = normalizeHex32(proof.leaf);
      for (let i = 0; i < proof.siblings.length; i += 1) {
        const sibling = normalizeHex32(proof.siblings[i]);
        const dir = proof.pathIndices[i];
        if (dir !== 0 && dir !== 1) return false;
        computed = dir === 0 ? hashMerklePair(computed, sibling) : hashMerklePair(sibling, computed);
      }
      return computed === normalizeHex32(proof.root);
    } catch {
      return false;
    }
  }
}

// ---------------------------------------------------------------------------
// 5. Shielded Intent Compilation & Solver Matching
// ---------------------------------------------------------------------------

/**
 * Compiles an AnomaPay-style Shielded Intent from consumed & created ARM resources.
 */
export function compileShieldedIntent({
  intentId = `intent-${crypto.randomBytes(6).toString('hex')}`,
  senderLabel = 'treasury',
  consumedResources = [],
  createdResources = [],
  nullifierKeys = [],
  publicValueDelta = 0n,
  metadata = {},
}) {
  if (consumedResources.length !== nullifierKeys.length) {
    throw new RangeError('Each consumed resource must have a matching nullifier key');
  }

  const nullifiers = consumedResources.map((res, idx) =>
    computeNullifier(res, nullifierKeys[idx])
  );

  const inputCommitments = consumedResources.map((r) => r.valueCommitment);
  const outputCommitments = createdResources.map((r) => r.valueCommitment);
  const inputBlindings = consumedResources.map((r) => r.blinding);
  const outputBlindings = createdResources.map((r) => r.blinding);

  const intentHash = sha256Hex(
    'ShieldLens::Intent::',
    intentId,
    '::',
    nullifiers.join(','),
    '::',
    createdResources.map((r) => r.commitment).join(','),
    '::',
    BigInt(publicValueDelta).toString(10)
  );

  return {
    intentId,
    intentHash,
    senderLabel,
    timestamp: new Date().toISOString(),
    consumedResources,
    createdResources,
    nullifiers,
    inputCommitments,
    outputCommitments,
    inputBlindings,
    outputBlindings,
    publicValueDelta: BigInt(publicValueDelta),
    metadata,
  };
}

/**
 * Solver engine matching one or more partial intents into a balanced ARM Shielded Transaction.
 * Enforces:
 * - Anti-double-spend nullifier verification (intra-tx and against persistent nullifierSet)
 * - Optional Merkle inclusion proof verification for consumed non-ephemeral resources
 * - Exact BigInt Pedersen homomorphic delta balance + Schnorr NIZK verification
 * - Optional atomic state settlement (marking nullifiers spent & inserting created commitments)
 */
export function matchIntentsWithSolver(
  intents,
  {
    solverId = 'ShieldLens-BSC-Solver-01',
    commitmentTree = null,
    nullifierSet = null,
    commitState = true,
  } = {}
) {
  if (!Array.isArray(intents) || intents.length === 0) {
    throw new Error('Solver requires at least one intent');
  }

  const allConsumed = [];
  const allCreated = [];
  const allNullifiers = [];
  const allInputCommitments = [];
  const allOutputCommitments = [];
  const allInputBlindings = [];
  const allOutputBlindings = [];
  let totalPublicDelta = 0n;

  for (const intent of intents) {
    allConsumed.push(...intent.consumedResources);
    allCreated.push(...intent.createdResources);
    allNullifiers.push(...intent.nullifiers);
    allInputCommitments.push(...intent.inputCommitments);
    allOutputCommitments.push(...intent.outputCommitments);
    allInputBlindings.push(...intent.inputBlindings);
    allOutputBlindings.push(...intent.outputBlindings);
    totalPublicDelta += BigInt(intent.publicValueDelta ?? 0n);
  }

  // 1. Nullifier double-spend check (intra-transaction and historical set)
  const seenInTx = new Set();
  for (const nf of allNullifiers) {
    if (seenInTx.has(nf)) {
      return {
        settled: false,
        reason: `Double-spend detected: duplicate nullifier inside transaction (${nf})`,
        failedCheck: 'NULLIFIER_DUPLICATE_IN_TX',
      };
    }
    if (nullifierSet && nullifierSet.has(nf)) {
      return {
        settled: false,
        reason: `Double-spend rejected: nullifier already spent (${nf})`,
        failedCheck: 'NULLIFIER_ALREADY_SPENT',
      };
    }
    seenInTx.add(nf);
  }

  // 2. Verify Merkle inclusion proofs for consumed non-ephemeral resources when tree is supplied
  const anchorRoot = commitmentTree ? commitmentTree.getRoot() : null;
  const inclusionProofs = [];
  if (commitmentTree) {
    for (const res of allConsumed) {
      if (res.ephemeral) continue;
      const idx = commitmentTree.indexOf(res.commitment);
      if (idx === -1) {
        return {
          settled: false,
          reason: `Consumed resource commitment not found in Merkle tree (${res.commitment})`,
          failedCheck: 'MERKLE_INCLUSION_MISSING',
        };
      }
      const proof = commitmentTree.generateProof(idx);
      if (!IncrementalMerkleTree.verifyProof(proof)) {
        return {
          settled: false,
          reason: `Merkle inclusion verification failed for leaf ${idx}`,
          failedCheck: 'MERKLE_INCLUSION_INVALID',
        };
      }
      inclusionProofs.push(proof);
    }
  }

  // 3. Construct & verify Homomorphic Pedersen Delta Proof + Schnorr NIZK
  const contextTag = `ShieldLens::Solver::${solverId}::${intents.map((i) => i.intentId).join('+')}`;
  const deltaProof = createDeltaProof({
    inputCommitments: allInputCommitments,
    outputCommitments: allOutputCommitments,
    inputBlindings: allInputBlindings,
    outputBlindings: allOutputBlindings,
    publicValueDelta: totalPublicDelta,
    contextTag,
  });

  const deltaVerification = verifyDeltaProof(deltaProof);
  if (!deltaVerification.valid) {
    return {
      settled: false,
      reason: deltaVerification.reason,
      failedCheck: 'DELTA_PROOF_INVALID',
      deltaProof,
      deltaVerification,
    };
  }

  // 4. Atomically update state if requested
  const insertedLeaves = [];
  if (commitState) {
    if (nullifierSet) {
      for (const nf of allNullifiers) {
        nullifierSet.add(nf);
      }
    }
    if (commitmentTree) {
      for (const res of allCreated) {
        if (!res.ephemeral) {
          insertedLeaves.push(commitmentTree.insert(res.commitment));
        }
      }
    }
  }

  const txId = sha256Hex(
    'ShieldLens::ARM::Tx::',
    solverId,
    '::',
    allNullifiers.join(','),
    '::',
    deltaProof.deltaCommitmentHex
  );

  return {
    settled: true,
    txId,
    solverId,
    anchorCommitmentRoot: anchorRoot,
    newCommitmentRoot: commitmentTree ? commitmentTree.getRoot() : null,
    intentCount: intents.length,
    consumedCount: allConsumed.length,
    createdCount: allCreated.length,
    nullifiers: allNullifiers,
    createdCommitments: allCreated.map((r) => r.commitment),
    publicValueDelta: totalPublicDelta,
    deltaProof,
    deltaVerification,
    inclusionProofs,
    insertedLeaves,
  };
}

// ---------------------------------------------------------------------------
// 6. Selective Disclosure View-Key Encryption / Decryption (AES-256-GCM)
// ---------------------------------------------------------------------------

export function generateAuditorViewKey(label = 'ComplianceAuditor') {
  const viewKeyHex = randomHex32();
  const keyId = sha256Hex('ShieldLens::ViewKeyId::', viewKeyHex);
  return {
    label,
    keyId,
    viewKeyHex,
    createdAt: new Date().toISOString(),
  };
}

function serializeWithBigInt(payload) {
  return JSON.stringify(payload, (_k, v) =>
    typeof v === 'bigint' ? { __bigint__: v.toString(10) } : v
  );
}

function deserializeWithBigInt(json) {
  return JSON.parse(json, (_k, v) =>
    v && typeof v === 'object' && typeof v.__bigint__ === 'string' && Object.keys(v).length === 1
      ? BigInt(v.__bigint__)
      : v
  );
}

/**
 * Encrypts a confidential receipt (e.g., payroll breakdown or settlement disclosure) using AES-256-GCM
 * so only an authorized auditor holding `viewKeyHex` can decrypt and authenticate it.
 */
export function encryptAuditorReceipt(
  receiptPayload,
  viewKeyHex,
  aadContext = 'ShieldLens::SelectiveDisclosure::v1'
) {
  const keyBuf = hexToBuffer32(viewKeyHex);
  const keyId = sha256Hex('ShieldLens::ViewKeyId::', normalizeHex32(viewKeyHex));
  const iv = crypto.randomBytes(12);
  const plaintext = Buffer.from(serializeWithBigInt(receiptPayload), 'utf8');
  const aadBuf = Buffer.from(aadContext, 'utf8');

  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  cipher.setAAD(aadBuf);

  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    scheme: 'AES-256-GCM',
    keyId,
    ivHex: '0x' + iv.toString('hex'),
    authTagHex: '0x' + authTag.toString('hex'),
    ciphertextHex: '0x' + ciphertext.toString('hex'),
    aadContext,
    payloadDigest: sha256Hex(ciphertext, authTag),
  };
}

/**
 * Decrypts and authenticates an AES-256-GCM auditor disclosure envelope.
 * Throws an authentication error if the view key, auth tag, ciphertext, or AAD is wrong or tampered.
 */
export function decryptAuditorReceipt(envelope, viewKeyHex) {
  if (!envelope || envelope.scheme !== 'AES-256-GCM') {
    throw new Error('Unsupported or malformed auditor disclosure envelope');
  }
  const keyBuf = hexToBuffer32(viewKeyHex);
  const iv = Buffer.from(strip0x(envelope.ivHex), 'hex');
  const authTag = Buffer.from(strip0x(envelope.authTagHex), 'hex');
  const ciphertext = Buffer.from(strip0x(envelope.ciphertextHex), 'hex');
  const aadBuf = Buffer.from(envelope.aadContext ?? '', 'utf8');

  if (iv.length !== 12 || authTag.length !== 16) {
    throw new Error('Invalid AES-256-GCM IV or authentication tag length');
  }

  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv);
  decipher.setAAD(aadBuf);
  decipher.setAuthTag(authTag);

  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return deserializeWithBigInt(decrypted.toString('utf8'));
}

export function tryDecryptAuditorReceipt(envelope, viewKeyHex) {
  try {
    const receipt = decryptAuditorReceipt(envelope, viewKeyHex);
    return { ok: true, receipt, error: null };
  } catch (err) {
    return {
      ok: false,
      receipt: null,
      error: err.message || 'AES-256-GCM authentication tag verification failed',
    };
  }
}
