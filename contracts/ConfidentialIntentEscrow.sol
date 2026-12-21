// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC7984Minimal, euint64, externalEuint64} from "./IERC7984Minimal.sol";
import {AssociationSetRegistry} from "./AssociationSetRegistry.sol";

/// @title IDeltaVerifier
/// @notice Verification hook for AnomaPay Resource Machine (ARM) homomorphic Pedersen delta proofs
///         proving prod(C_in) == prod(C_out) * g^(publicDelta) * h^(deltaR) (mod p).
interface IDeltaVerifier {
    function verifyDeltaProof(
        bytes32[] calldata consumedCommitments,
        bytes32[] calldata createdCommitments,
        int256 publicValueDelta,
        bytes32 deltaCommitment,
        bytes calldata deltaProof
    ) external view returns (bool);
}

/// @title IDualMembershipVerifier
/// @notice Optional ZK verifier hook confirming simultaneous membership in the global commitment
///         Merkle tree and the 0xbow-style clean Association Set Merkle tree.
interface IDualMembershipVerifier {
    function verifyDualMembership(
        bytes32 commitmentRoot,
        bytes32 aspRoot,
        bytes32[] calldata nullifiers,
        bytes calldata membershipProof
    ) external view returns (bool);
}

/// @title ConfidentialIntentEscrow
/// @notice AnomaPay-compatible Protocol Adapter & Shielded Intent Escrow for BNB Smart Chain
///         (BSC Testnet Chain ID 97 / BSC Mainnet Chain ID 56).
/// @dev Integrates:
///      1. Incremental binary commitment Merkle tree (depth 16) with circular root history.
///      2. Nullifier set preventing resource double-spending across all shielded actions.
///      3. Homomorphic delta-proof verifier hook ensuring strict value conservation.
///      4. Zama ERC-7984 confidential fungible token wrapper/escrow adapter.
///      5. 0xbow Association Set Registry validation for compliant Privacy Pools.
///      6. Encrypted auditor view-key ciphertext emission for selective disclosure.
contract ConfidentialIntentEscrow {
    /// @notice Represents one Anoma Resource Machine (ARM) action inside a shielded transaction.
    struct Action {
        bytes32[] consumedNullifiers;
        bytes32[] consumedCommitments;
        bytes32[] createdCommitments;
        bytes32 logicRef;
        bytes32 appDataHash;
    }

    /// @notice Complete AnomaPay-style shielded transaction settled atomically by a solver or relayer.
    struct ShieldedTransaction {
        bytes32 anchorCommitmentRoot;
        bytes32 anchorAspRoot;
        Action[] actions;
        int256 publicValueDelta;
        bytes32 deltaCommitment;
        bytes deltaProof;
        bytes membershipProof;
        bytes32 auditorKeyId;
        bytes auditorCiphertext;
        uint256 relayerFee;
    }

    /// @notice Supported BNB Smart Chain network IDs.
    uint256 public constant BSC_MAINNET_CHAIN_ID = 56;
    uint256 public constant BSC_TESTNET_CHAIN_ID = 97;

    /// @notice Depth of the incremental SHA-256 commitment Merkle tree (65,536 leaves).
    uint32 public constant TREE_DEPTH = 16;

    /// @notice Maximum leaf capacity (2^16).
    uint32 public constant MAX_LEAVES = uint32(1) << TREE_DEPTH;

    /// @notice Number of historical commitment roots preserved in circular history.
    uint32 public constant ROOT_HISTORY_SIZE = 64;

    /// @notice Chain ID captured at deployment for domain separation.
    uint256 public immutable DEPLOYED_CHAIN_ID;

    /// @notice Governance admin for verifier & ERC-7984 adapter registration.
    address public governance;

    /// @notice External homomorphic Pedersen delta-proof verifier contract.
    IDeltaVerifier public deltaVerifier;

    /// @notice Optional dual membership (commitment tree + ASP clean set) verifier contract.
    IDualMembershipVerifier public membershipVerifier;

    /// @notice On-chain 0xbow-inspired Association Set Provider registry.
    AssociationSetRegistry public aspRegistry;

    /// @notice Emergency circuit breaker for deposits and settlements.
    bool public paused;

    /// @notice Reentrancy guard state.
    uint256 private _locked = 1;

    /// @notice Incremental commitment tree frontier nodes at each level.
    bytes32[TREE_DEPTH] public filledSubtrees;

    /// @notice Precomputed domain-separated zero hashes at each tree level.
    bytes32[TREE_DEPTH] public zeros;

    /// @notice Circular buffer of valid historical commitment Merkle roots.
    bytes32[ROOT_HISTORY_SIZE] public commitmentRoots;

    /// @notice Active slot in `commitmentRoots`.
    uint32 public currentRootIndex;

    /// @notice Next sequential leaf index in the commitment Merkle tree.
    uint32 public nextLeafIndex;

    /// @notice Lookup table of recognized commitment Merkle roots.
    mapping(bytes32 => bool) public isKnownCommitmentRoot;

    /// @notice Double-spend guard: maps each consumed resource nullifier to spent status.
    mapping(bytes32 => bool) public nullifierSpent;

    /// @notice Prevents duplicate insertion of identical resource commitments.
    mapping(bytes32 => bool) public commitmentExists;

    /// @notice Allowlist of ERC-7984 confidential tokens supported by the adapter (e.g., cUSDCMock).
    mapping(address => bool) public supportedConfidentialTokens;

    /// @notice Optional mapping from confidential ERC-7984 token to its underlying BEP-20 wrapper.
    mapping(address => address) public tokenToWrapper;

    event ConfidentialTokenRegistered(address indexed confidentialToken, address indexed wrapper);
    event VerifiersUpdated(address indexed deltaVerifier, address indexed membershipVerifier);
    event AspRegistryUpdated(address indexed aspRegistry);
    event PauseStateChanged(bool paused);

    event ResourceShielded(
        address indexed depositor,
        address indexed confidentialToken,
        bytes32 indexed resourceCommitment,
        euint64 encryptedHandle,
        uint32 leafIndex,
        bytes32 newCommitmentRoot
    );

    event ResourceUnshielded(
        address indexed recipient,
        address indexed confidentialToken,
        bytes32 indexed nullifier,
        euint64 encryptedHandle,
        uint256 relayerFee
    );

    event NullifierConsumed(bytes32 indexed nullifier, bytes32 indexed txDigest);

    event CommitmentInserted(
        bytes32 indexed commitment,
        uint32 indexed leafIndex,
        bytes32 newCommitmentRoot
    );

    event ShieldedTransactionExecuted(
        bytes32 indexed txDigest,
        address indexed solver,
        bytes32 anchorCommitmentRoot,
        bytes32 anchorAspRoot,
        bytes32 newCommitmentRoot,
        uint256 nullifierCount,
        uint256 createdCount,
        int256 publicValueDelta
    );

    /// @notice Emits AES-256-GCM encrypted settlement metadata readable solely by an authorized
    ///         auditor holding the view key identified by `auditorKeyId`.
    event AuditorViewCiphertext(
        bytes32 indexed txDigest,
        bytes32 indexed auditorKeyId,
        bytes32 indexed anchorAspRoot,
        bytes ciphertext
    );

    error Unauthorized();
    error ZeroAddress();
    error Paused();
    error ReentrancyDetected();
    error UnsupportedConfidentialToken(address token);
    error TreeCapacityExceeded();
    error DuplicateCommitment(bytes32 commitment);
    error UnknownCommitmentRoot(bytes32 root);
    error InvalidAspRoot(bytes32 root);
    error NullifierAlreadySpent(bytes32 nullifier);
    error EmptyActions();
    error InvalidDeltaProof();
    error InvalidMembershipProof();
    error RelayerFeeExceedsCap(uint256 fee);
    error ZeroCommitment();
    error ZeroNullifier();

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert Paused();
        _;
    }

    modifier nonReentrant() {
        if (_locked != 1) revert ReentrancyDetected();
        _locked = 2;
        _;
        _locked = 1;
    }

    constructor(
        address initialGovernance,
        address initialDeltaVerifier,
        address initialMembershipVerifier,
        address initialAspRegistry
    ) {
        if (initialGovernance == address(0)) revert ZeroAddress();
        if (initialDeltaVerifier == address(0)) revert ZeroAddress();
        if (initialAspRegistry == address(0)) revert ZeroAddress();

        DEPLOYED_CHAIN_ID = block.chainid;
        governance = initialGovernance;
        deltaVerifier = IDeltaVerifier(initialDeltaVerifier);
        membershipVerifier = IDualMembershipVerifier(initialMembershipVerifier);
        aspRegistry = AssociationSetRegistry(initialAspRegistry);

        // Initialize domain-separated SHA-256 zero hashes matching engine/arm-crypto.mjs
        bytes32 currentZero = sha256(abi.encodePacked("ShieldLens::MerkleZero::0"));
        zeros[0] = currentZero;
        filledSubtrees[0] = currentZero;

        for (uint32 i = 1; i < TREE_DEPTH; ) {
            currentZero = _hashPair(currentZero, currentZero);
            zeros[i] = currentZero;
            filledSubtrees[i] = currentZero;
            unchecked {
                ++i;
            }
        }

        bytes32 initialRoot = _hashPair(currentZero, currentZero);
        commitmentRoots[0] = initialRoot;
        isKnownCommitmentRoot[initialRoot] = true;
    }

    /// @notice Registers an ERC-7984 confidential token (such as BSC Testnet cUSDCMock) for shielding.
    function registerConfidentialToken(
        address confidentialToken,
        address wrapper
    ) external onlyGovernance {
        if (confidentialToken == address(0)) revert ZeroAddress();
        supportedConfidentialTokens[confidentialToken] = true;
        tokenToWrapper[confidentialToken] = wrapper;
        emit ConfidentialTokenRegistered(confidentialToken, wrapper);
    }

    /// @notice Updates external delta and dual-membership verifier contracts.
    function setVerifiers(
        address newDeltaVerifier,
        address newMembershipVerifier
    ) external onlyGovernance {
        if (newDeltaVerifier == address(0)) revert ZeroAddress();
        deltaVerifier = IDeltaVerifier(newDeltaVerifier);
        membershipVerifier = IDualMembershipVerifier(newMembershipVerifier);
        emit VerifiersUpdated(newDeltaVerifier, newMembershipVerifier);
    }

    /// @notice Updates the linked AssociationSetRegistry contract.
    function setAspRegistry(address newAspRegistry) external onlyGovernance {
        if (newAspRegistry == address(0)) revert ZeroAddress();
        aspRegistry = AssociationSetRegistry(newAspRegistry);
        emit AspRegistryUpdated(newAspRegistry);
    }

    /// @notice Toggles emergency pause state.
    function setPaused(bool nextPaused) external onlyGovernance {
        paused = nextPaused;
        emit PauseStateChanged(nextPaused);
    }

    /// @notice Shields confidential ERC-7984 tokens into the ARM commitment Merkle tree.
    /// @dev Caller must first authorize this escrow via `IERC7984Minimal.setOperator(address(this), until)`.
    function shieldFromERC7984(
        address confidentialToken,
        externalEuint64 encryptedAmount,
        bytes calldata inputProof,
        bytes32 resourceCommitment,
        bytes32 auditorKeyId,
        bytes calldata auditorCiphertext
    ) external whenNotPaused nonReentrant returns (uint32 leafIndex, bytes32 newRoot) {
        if (!supportedConfidentialTokens[confidentialToken]) {
            revert UnsupportedConfidentialToken(confidentialToken);
        }
        if (resourceCommitment == bytes32(0)) revert ZeroCommitment();
        if (commitmentExists[resourceCommitment]) revert DuplicateCommitment(resourceCommitment);

        euint64 transferredHandle = IERC7984Minimal(confidentialToken).confidentialTransferFrom(
            msg.sender,
            address(this),
            encryptedAmount,
            inputProof
        );

        (leafIndex, newRoot) = _insertCommitment(resourceCommitment);

        emit ResourceShielded(
            msg.sender,
            confidentialToken,
            resourceCommitment,
            transferredHandle,
            leafIndex,
            newRoot
        );

        if (auditorCiphertext.length > 0) {
            bytes32 depositDigest = sha256(
                abi.encodePacked(DEPLOYED_CHAIN_ID, address(this), resourceCommitment, leafIndex)
            );
            emit AuditorViewCiphertext(
                depositDigest,
                auditorKeyId,
                aspRegistry.latestAspRoot(),
                auditorCiphertext
            );
        }
    }

    /// @notice Atomically verifies and settles a solver-matched AnomaPay ARM shielded transaction.
    /// @dev Enforces commitment root validity, 0xbow ASP root validity, nullifier uniqueness,
    ///      homomorphic Pedersen delta balance proof, optional dual-membership proof, and emits
    ///      encrypted auditor view-key payloads for selective disclosure.
    function executeShieldedTransaction(
        ShieldedTransaction calldata txData
    ) external whenNotPaused nonReentrant returns (bytes32 newCommitmentRoot) {
        uint256 actionCount = txData.actions.length;
        if (actionCount == 0) revert EmptyActions();
        if (!isKnownCommitmentRoot[txData.anchorCommitmentRoot]) {
            revert UnknownCommitmentRoot(txData.anchorCommitmentRoot);
        }
        if (!aspRegistry.isValidAspRoot(txData.anchorAspRoot)) {
            revert InvalidAspRoot(txData.anchorAspRoot);
        }

        // Enforce ASP relayer fee cap when unshielding public value
        if (txData.relayerFee > 0) {
            uint256 absPublicDelta = txData.publicValueDelta < 0
                ? uint256(-txData.publicValueDelta)
                : uint256(txData.publicValueDelta);
            if (!aspRegistry.validateRelayerFee(absPublicDelta, txData.relayerFee)) {
                revert RelayerFeeExceedsCap(txData.relayerFee);
            }
        }

        // Flatten nullifiers and commitments across all ARM actions for delta verification
        uint256 totalNullifiers;
        uint256 totalConsumedCommitments;
        uint256 totalCreatedCommitments;
        for (uint256 i = 0; i < actionCount; ) {
            totalNullifiers += txData.actions[i].consumedNullifiers.length;
            totalConsumedCommitments += txData.actions[i].consumedCommitments.length;
            totalCreatedCommitments += txData.actions[i].createdCommitments.length;
            unchecked {
                ++i;
            }
        }

        bytes32[] memory allNullifiers = new bytes32[](totalNullifiers);
        bytes32[] memory allConsumed = new bytes32[](totalConsumedCommitments);
        bytes32[] memory allCreated = new bytes32[](totalCreatedCommitments);

        bytes32 txDigest = sha256(
            abi.encode(
                DEPLOYED_CHAIN_ID,
                address(this),
                txData.anchorCommitmentRoot,
                txData.anchorAspRoot,
                txData.publicValueDelta,
                txData.deltaCommitment,
                actionCount
            )
        );

        uint256 nfIdx;
        uint256 inIdx;
        uint256 outIdx;

        // Checks & Effects: mark all nullifiers spent (blocks both cross-tx and intra-tx double spends)
        for (uint256 i = 0; i < actionCount; ) {
            Action calldata act = txData.actions[i];

            for (uint256 j = 0; j < act.consumedNullifiers.length; ) {
                bytes32 nf = act.consumedNullifiers[j];
                if (nf == bytes32(0)) revert ZeroNullifier();
                if (nullifierSpent[nf]) revert NullifierAlreadySpent(nf);
                nullifierSpent[nf] = true;
                allNullifiers[nfIdx] = nf;
                emit NullifierConsumed(nf, txDigest);
                unchecked {
                    ++nfIdx;
                    ++j;
                }
            }

            for (uint256 j = 0; j < act.consumedCommitments.length; ) {
                allConsumed[inIdx] = act.consumedCommitments[j];
                unchecked {
                    ++inIdx;
                    ++j;
                }
            }

            for (uint256 j = 0; j < act.createdCommitments.length; ) {
                allCreated[outIdx] = act.createdCommitments[j];
                unchecked {
                    ++outIdx;
                    ++j;
                }
            }

            unchecked {
                ++i;
            }
        }

        // Verify homomorphic Pedersen delta conservation proof
        bool deltaOk = deltaVerifier.verifyDeltaProof(
            allConsumed,
            allCreated,
            txData.publicValueDelta,
            txData.deltaCommitment,
            txData.deltaProof
        );
        if (!deltaOk) revert InvalidDeltaProof();

        // Verify dual inclusion (global commitment tree + 0xbow ASP clean set) if hook is configured
        if (address(membershipVerifier) != address(0)) {
            bool memberOk = membershipVerifier.verifyDualMembership(
                txData.anchorCommitmentRoot,
                txData.anchorAspRoot,
                allNullifiers,
                txData.membershipProof
            );
            if (!memberOk) revert InvalidMembershipProof();
        }

        // Insert newly created output commitments into the incremental commitment tree
        newCommitmentRoot = commitmentRoots[currentRootIndex];
        for (uint256 k = 0; k < totalCreatedCommitments; ) {
            bytes32 cm = allCreated[k];
            if (cm == bytes32(0)) revert ZeroCommitment();
            if (commitmentExists[cm]) revert DuplicateCommitment(cm);
            (, newCommitmentRoot) = _insertCommitment(cm);
            unchecked {
                ++k;
            }
        }

        emit ShieldedTransactionExecuted(
            txDigest,
            msg.sender,
            txData.anchorCommitmentRoot,
            txData.anchorAspRoot,
            newCommitmentRoot,
            totalNullifiers,
            totalCreatedCommitments,
            txData.publicValueDelta
        );

        if (txData.auditorCiphertext.length > 0) {
            emit AuditorViewCiphertext(
                txDigest,
                txData.auditorKeyId,
                txData.anchorAspRoot,
                txData.auditorCiphertext
            );
        }
    }

    /// @notice Releases confidential ERC-7984 tokens from the escrow after nullifier & ASP verification.
    function unshieldToERC7984(
        address confidentialToken,
        address recipient,
        euint64 encryptedHandle,
        bytes32 nullifier,
        bytes32 anchorCommitmentRoot,
        bytes32 anchorAspRoot,
        bytes calldata membershipProof,
        uint256 publicAmountHint,
        uint256 relayerFee
    ) external whenNotPaused nonReentrant {
        if (!supportedConfidentialTokens[confidentialToken]) {
            revert UnsupportedConfidentialToken(confidentialToken);
        }
        if (recipient == address(0)) revert ZeroAddress();
        if (nullifier == bytes32(0)) revert ZeroNullifier();
        if (nullifierSpent[nullifier]) revert NullifierAlreadySpent(nullifier);
        if (!isKnownCommitmentRoot[anchorCommitmentRoot]) {
            revert UnknownCommitmentRoot(anchorCommitmentRoot);
        }
        if (!aspRegistry.isValidAspRoot(anchorAspRoot)) {
            revert InvalidAspRoot(anchorAspRoot);
        }
        if (!aspRegistry.validateRelayerFee(publicAmountHint, relayerFee)) {
            revert RelayerFeeExceedsCap(relayerFee);
        }

        nullifierSpent[nullifier] = true;

        if (address(membershipVerifier) != address(0)) {
            bytes32[] memory nfs = new bytes32[](1);
            nfs[0] = nullifier;
            bool ok = membershipVerifier.verifyDualMembership(
                anchorCommitmentRoot,
                anchorAspRoot,
                nfs,
                membershipProof
            );
            if (!ok) revert InvalidMembershipProof();
        }

        IERC7984Minimal(confidentialToken).confidentialTransfer(recipient, encryptedHandle);

        emit ResourceUnshielded(
            recipient,
            confidentialToken,
            nullifier,
            encryptedHandle,
            relayerFee
        );
    }

    /// @notice Returns the latest commitment Merkle root.
    function latestCommitmentRoot() external view returns (bytes32) {
        return commitmentRoots[currentRootIndex];
    }

    /// @notice Checks whether a resource nullifier has already been spent.
    function isNullifierSpent(bytes32 nullifier) external view returns (bool) {
        return nullifierSpent[nullifier];
    }

    /// @notice Pure SHA-256 Merkle inclusion check matching `engine/arm-crypto.mjs`.
    function verifyMerklePath(
        bytes32 leaf,
        bytes32 expectedRoot,
        bytes32[] calldata siblings,
        uint8[] calldata pathIndices
    ) external pure returns (bool) {
        if (siblings.length != TREE_DEPTH || pathIndices.length != TREE_DEPTH) {
            return false;
        }
        bytes32 computed = leaf;
        for (uint256 i = 0; i < TREE_DEPTH; ) {
            if (pathIndices[i] == 0) {
                computed = _hashPair(computed, siblings[i]);
            } else {
                computed = _hashPair(siblings[i], computed);
            }
            unchecked {
                ++i;
            }
        }
        return computed == expectedRoot;
    }

    /// @dev Inserts a commitment leaf into the incremental SHA-256 Merkle tree and records root history.
    function _insertCommitment(bytes32 leaf) internal returns (uint32 leafIndex, bytes32 newRoot) {
        leafIndex = nextLeafIndex;
        if (leafIndex >= MAX_LEAVES) revert TreeCapacityExceeded();

        commitmentExists[leaf] = true;

        uint32 currentIndex = leafIndex;
        bytes32 currentHash = leaf;
        bytes32 left;
        bytes32 right;

        for (uint32 i = 0; i < TREE_DEPTH; ) {
            if (currentIndex % 2 == 0) {
                left = currentHash;
                right = zeros[i];
                filledSubtrees[i] = currentHash;
            } else {
                left = filledSubtrees[i];
                right = currentHash;
            }
            currentHash = _hashPair(left, right);
            currentIndex /= 2;
            unchecked {
                ++i;
            }
        }

        unchecked {
            nextLeafIndex = leafIndex + 1;
            currentRootIndex = (currentRootIndex + 1) % ROOT_HISTORY_SIZE;
        }

        bytes32 evictedRoot = commitmentRoots[currentRootIndex];
        if (evictedRoot != bytes32(0)) {
            isKnownCommitmentRoot[evictedRoot] = false;
        }

        commitmentRoots[currentRootIndex] = currentHash;
        isKnownCommitmentRoot[currentHash] = true;
        newRoot = currentHash;

        emit CommitmentInserted(leaf, leafIndex, newRoot);
    }

    /// @dev Domain-separated SHA-256 node hash matching `engine/arm-crypto.mjs`.
    function _hashPair(bytes32 left, bytes32 right) internal pure returns (bytes32) {
        return sha256(abi.encodePacked("ShieldLens::MerkleNode::", left, right));
    }
}
