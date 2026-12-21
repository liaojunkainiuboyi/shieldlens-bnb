/**
 * ShieldLens BNB — Live BNB Smart Chain JSON-RPC Inspector
 *
 * Zero-dependency Node.js 20+ ESM JSON-RPC client inspecting verified live privacy contracts on:
 * - BSC Testnet (Chain ID 97): Zama fhEVM ERC-7984 Confidential Tokens (cUSDCMock, USDCMock, TokenRegistry)
 * - BSC Mainnet (Chain ID 56): 0xbow Privacy Pools v2 (PoolVault, Entrypoint)
 */

export const BSC_NETWORKS = Object.freeze({
  testnet: {
    name: 'BNB Smart Chain Testnet',
    chainId: 97,
    rpcUrls: [
      'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
      'https://bsc-testnet-rpc.publicnode.com',
    ],
  },
  mainnet: {
    name: 'BNB Smart Chain Mainnet',
    chainId: 56,
    rpcUrls: [
      'https://bsc-dataseed.bnbchain.org',
      'https://bsc-rpc.publicnode.com',
    ],
  },
});

export const LIVE_CONTRACTS = Object.freeze({
  bscTestnetZama: [
    {
      name: 'cUSDCMock',
      role: 'Zama fhEVM ERC-7984 Confidential USDC',
      address: '0xbD875FBC6048461f703691793049Da082CeF9e78',
      inspectMetadata: true,
    },
    {
      name: 'USDCMock',
      role: 'Underlying Mock BEP-20 USDC',
      address: '0xF468c93b4F9c5Fc72698d0674B7C5c61ceD124DC',
      inspectMetadata: true,
    },
    {
      name: 'TokenRegistry',
      role: 'Zama Confidential Token Registry',
      address: '0x84c5B9669b1BA109D31096c64AFEF1473Ac4Db43',
      inspectMetadata: false,
    },
  ],
  bscMainnetPrivacyPools: [
    {
      name: 'PoolVault',
      role: '0xbow Privacy Pools v2 Vault',
      address: '0x0Eb42804BF897662aF851370eaeAdcDBEC1b97ed',
      inspectMetadata: false,
    },
    {
      name: 'Entrypoint',
      role: '0xbow Privacy Pools v2 Entrypoint & ASP Router',
      address: '0xca1e072236D231130059eeA6Bfceb7F4e9a1F0C3',
      inspectMetadata: false,
    },
  ],
});

// Standard EVM 4-byte function selectors
const SELECTOR_NAME = '0x06fdde03'; // name()
const SELECTOR_SYMBOL = '0x95d89b41'; // symbol()
const SELECTOR_DECIMALS = '0x313ce567'; // decimals()

// EIP-1967 implementation storage slot: bytes32(uint256(keccak256('eip1967.proxy.implementation')) - 1)
const EIP1967_IMPLEMENTATION_SLOT =
  '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';

/**
 * Sends a JSON-RPC 2.0 request with timeout and optional fallback URLs.
 */
export async function rpcCall(rpcUrls, method, params = [], { timeoutMs = 10_000 } = {}) {
  const urls = Array.isArray(rpcUrls) ? rpcUrls : [rpcUrls];
  let lastError = null;

  for (const url of urls) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method,
          params,
        }),
        signal: controller.signal,
      });

      if (!res.ok) {
        throw new Error(`HTTP ${res.status} ${res.statusText}`);
      }
      const payload = await res.json();
      if (payload.error) {
        const rpcErr = new Error(
          `RPC error (${payload.error.code}): ${payload.error.message}`
        );
        rpcErr.rpcCode = payload.error.code;
        rpcErr.isRevert = true;
        throw rpcErr;
      }
      return { result: payload.result, rpcUrl: url };
    } catch (err) {
      lastError = err;
      // Do not fail over to another endpoint on deterministic contract execution revert
      if (err.isRevert) throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  throw lastError ?? new Error(`RPC call ${method} failed across all endpoints`);
}

export async function getBlockNumber(rpcUrls) {
  const { result, rpcUrl } = await rpcCall(rpcUrls, 'eth_blockNumber', []);
  return {
    hex: result,
    number: Number.parseInt(result, 16),
    rpcUrl,
  };
}

export async function getChainId(rpcUrls) {
  const { result } = await rpcCall(rpcUrls, 'eth_chainId', []);
  return {
    hex: result,
    number: Number.parseInt(result, 16),
  };
}

export async function getCode(rpcUrls, address) {
  const { result } = await rpcCall(rpcUrls, 'eth_getCode', [address, 'latest']);
  const bytecode = typeof result === 'string' ? result : '0x';
  const byteLength = bytecode.length > 2 ? (bytecode.length - 2) / 2 : 0;
  return {
    bytecode,
    byteLength,
    hasCode: byteLength > 0,
  };
}

export async function getEip1967Implementation(rpcUrls, address) {
  try {
    const { result } = await rpcCall(rpcUrls, 'eth_getStorageAt', [
      address,
      EIP1967_IMPLEMENTATION_SLOT,
      'latest',
    ]);
    if (!result || typeof result !== 'string' || !result.startsWith('0x')) return null;
    const padded = result.slice(2).padStart(64, '0');
    const addrHex = padded.slice(24); // lower 20 bytes (40 hex chars)
    if (/^0+$/.test(addrHex)) return null;
    return '0x' + addrHex;
  } catch {
    return null;
  }
}

export async function ethCall(rpcUrls, to, data) {
  try {
    const { result } = await rpcCall(rpcUrls, 'eth_call', [{ to, data }, 'latest']);
    return result;
  } catch {
    return null;
  }
}

/**
 * Decodes ABI-encoded dynamic string or bytes32 short-string return data.
 */
export function decodeAbiString(hex) {
  if (!hex || typeof hex !== 'string' || hex === '0x' || hex.length < 66) return null;
  const clean = hex.slice(2);
  // Standard dynamic ABI string: offset (32B) + length (32B) + UTF-8 bytes
  if (clean.length >= 128) {
    const offsetBytes = Number.parseInt(clean.slice(0, 64), 16);
    const offsetHex = offsetBytes * 2;
    if (offsetHex + 64 <= clean.length) {
      const lengthBytes = Number.parseInt(clean.slice(offsetHex, offsetHex + 64), 16);
      const dataStart = offsetHex + 64;
      const dataEnd = dataStart + lengthBytes * 2;
      if (lengthBytes > 0 && dataEnd <= clean.length) {
        return Buffer.from(clean.slice(dataStart, dataEnd), 'hex').toString('utf8');
      }
    }
  }
  // Fallback: bytes32 null-terminated string
  const raw = Buffer.from(clean.slice(0, 64), 'hex');
  const trimmed = raw.subarray(0, raw.indexOf(0) === -1 ? raw.length : raw.indexOf(0));
  return trimmed.length > 0 ? trimmed.toString('utf8') : null;
}

export function decodeAbiUint(hex) {
  if (!hex || typeof hex !== 'string' || hex === '0x') return null;
  return Number(BigInt(hex));
}

export async function inspectTokenMetadata(rpcUrls, address) {
  const [nameHex, symbolHex, decimalsHex] = await Promise.all([
    ethCall(rpcUrls, address, SELECTOR_NAME),
    ethCall(rpcUrls, address, SELECTOR_SYMBOL),
    ethCall(rpcUrls, address, SELECTOR_DECIMALS),
  ]);

  return {
    name: decodeAbiString(nameHex),
    symbol: decodeAbiString(symbolHex),
    decimals: decodeAbiUint(decimalsHex),
  };
}

/**
 * Inspects Zama fhEVM ERC-7984 contracts on live BSC Testnet (Chain ID 97).
 */
export async function inspectBscTestnetZama({ rpcUrls = BSC_NETWORKS.testnet.rpcUrls } = {}) {
  const startedAt = Date.now();
  const [block, chain] = await Promise.all([
    getBlockNumber(rpcUrls),
    getChainId(rpcUrls),
  ]);

  const contracts = await Promise.all(
    LIVE_CONTRACTS.bscTestnetZama.map(async (item) => {
      const [code, implementation, metadata] = await Promise.all([
        getCode(rpcUrls, item.address),
        getEip1967Implementation(rpcUrls, item.address),
        item.inspectMetadata ? inspectTokenMetadata(rpcUrls, item.address) : Promise.resolve(null),
      ]);
      return {
        name: item.name,
        role: item.role,
        address: item.address,
        hasCode: code.hasCode,
        byteLength: code.byteLength,
        eip1967Implementation: implementation,
        metadata,
      };
    })
  );

  return {
    network: BSC_NETWORKS.testnet.name,
    expectedChainId: BSC_NETWORKS.testnet.chainId,
    chainId: chain.number,
    blockNumber: block.number,
    blockHex: block.hex,
    rpcUrl: block.rpcUrl,
    latencyMs: Date.now() - startedAt,
    contracts,
    allDeployed: contracts.every((c) => c.hasCode),
  };
}

/**
 * Inspects 0xbow Privacy Pools v2 contracts on live BSC Mainnet (Chain ID 56).
 */
export async function inspectBscMainnetPrivacyPools({
  rpcUrls = BSC_NETWORKS.mainnet.rpcUrls,
} = {}) {
  const startedAt = Date.now();
  const [block, chain] = await Promise.all([
    getBlockNumber(rpcUrls),
    getChainId(rpcUrls),
  ]);

  const contracts = await Promise.all(
    LIVE_CONTRACTS.bscMainnetPrivacyPools.map(async (item) => {
      const [code, implementation] = await Promise.all([
        getCode(rpcUrls, item.address),
        getEip1967Implementation(rpcUrls, item.address),
      ]);
      return {
        name: item.name,
        role: item.role,
        address: item.address,
        hasCode: code.hasCode,
        byteLength: code.byteLength,
        eip1967Implementation: implementation,
        metadata: null,
      };
    })
  );

  return {
    network: BSC_NETWORKS.mainnet.name,
    expectedChainId: BSC_NETWORKS.mainnet.chainId,
    chainId: chain.number,
    blockNumber: block.number,
    blockHex: block.hex,
    rpcUrl: block.rpcUrl,
    latencyMs: Date.now() - startedAt,
    contracts,
    allDeployed: contracts.every((c) => c.hasCode),
  };
}

/**
 * Queries both BSC Testnet (Zama ERC-7984) and BSC Mainnet (0xbow Privacy Pools v2) concurrently.
 */
export async function inspectAllLiveBscContracts() {
  const [testnet, mainnet] = await Promise.all([
    inspectBscTestnetZama(),
    inspectBscMainnetPrivacyPools(),
  ]);

  const allContracts = [...testnet.contracts, ...mainnet.contracts];
  const verifiedCount = allContracts.filter((c) => c.hasCode).length;

  return {
    inspectedAt: new Date().toISOString(),
    verifiedCount,
    totalContracts: allContracts.length,
    allVerified: verifiedCount === allContracts.length,
    testnet,
    mainnet,
  };
}
