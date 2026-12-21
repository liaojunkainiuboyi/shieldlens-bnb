// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title AssociationSetRegistry
/// @notice 0xbow-inspired Association Set Provider (ASP) Registry for compliant Privacy Pools
///         on BNB Smart Chain (Chain ID 56 / 97). Publishes versioned ASP Merkle roots covering
///         screened clean deposit commitments, tracks excluded/sanctioned commitments, and
///         enforces a deterministic protocol-level relayer fee cap.
contract AssociationSetRegistry {
    /// @notice Compliance classification of an individual pool deposit commitment.
    enum DepositComplianceStatus {
        Unknown,
        Clean,
        Sanctioned,
        UnderReview
    }

    /// @notice Metadata snapshot anchored alongside every published ASP Merkle root.
    struct AssociationSetUpdate {
        bytes32 aspRoot;
        string ipfsCID;
        uint64 cleanDepositCount;
        uint64 sanctionedCount;
        uint64 updatedAt;
        uint32 epoch;
        bytes32 policyHash;
    }

    /// @notice Hard protocol ceiling on relayer fees (2.50% = 250 bps).
    uint16 public constant MAX_RELAYER_FEE_BPS = 250;

    /// @notice Basis points denominator (100% = 10,000 bps).
    uint256 public constant BPS_DENOMINATOR = 10_000;

    /// @notice Circular buffer size of historical ASP roots accepted for in-flight proofs.
    uint32 public constant ROOT_HISTORY_SIZE = 64;

    /// @notice Active ASP curator authorized to publish roots and deposit screening updates.
    address public aspCurator;

    /// @notice Pending curator for safe two-step governance handoff.
    address public pendingCurator;

    /// @notice Current active relayer fee cap in basis points (<= MAX_RELAYER_FEE_BPS).
    uint16 public relayerFeeCapBps;

    /// @notice Monotonically increasing ASP epoch counter.
    uint32 public currentEpoch;

    /// @notice Index of the latest root inside the circular `rootHistory` buffer.
    uint32 public currentRootIndex;

    /// @notice Circular history of recent valid ASP Merkle roots.
    bytes32[ROOT_HISTORY_SIZE] public rootHistory;

    /// @notice Fast membership lookup for valid historical and current ASP roots.
    mapping(bytes32 => bool) public isKnownAspRoot;

    /// @notice Full metadata record keyed by ASP root.
    mapping(bytes32 => AssociationSetUpdate) public aspMetadata;

    /// @notice Compliance status per deposit commitment (clean vs sanctioned vs under review).
    mapping(bytes32 => DepositComplianceStatus) public depositStatus;

    /// @notice Screening reason code (e.g., keccak256("OFAC_SDN_MATCH")) per commitment.
    mapping(bytes32 => bytes32) public depositReasonCode;

    event AssociationSetRootPublished(
        uint32 indexed epoch,
        bytes32 indexed aspRoot,
        string ipfsCID,
        uint64 cleanDepositCount,
        uint64 sanctionedCount,
        bytes32 policyHash
    );

    event DepositStatusUpdated(
        bytes32 indexed depositCommitment,
        DepositComplianceStatus indexed status,
        bytes32 reasonCode
    );

    event RelayerFeeCapUpdated(uint16 previousCapBps, uint16 newCapBps);
    event CuratorTransferProposed(address indexed currentCurator, address indexed proposedCurator);
    event CuratorTransferred(address indexed previousCurator, address indexed newCurator);

    error Unauthorized();
    error ZeroAddress();
    error ZeroRoot();
    error DuplicateRoot(bytes32 root);
    error FeeCapExceeded(uint16 requestedBps, uint16 maxBps);
    error LengthMismatch();
    error EmptyIpfsCid();

    modifier onlyCurator() {
        if (msg.sender != aspCurator) revert Unauthorized();
        _;
    }

    constructor(address initialCurator, uint16 initialRelayerFeeCapBps) {
        if (initialCurator == address(0)) revert ZeroAddress();
        if (initialRelayerFeeCapBps > MAX_RELAYER_FEE_BPS) {
            revert FeeCapExceeded(initialRelayerFeeCapBps, MAX_RELAYER_FEE_BPS);
        }
        aspCurator = initialCurator;
        relayerFeeCapBps = initialRelayerFeeCapBps;
        emit CuratorTransferred(address(0), initialCurator);
        emit RelayerFeeCapUpdated(0, initialRelayerFeeCapBps);
    }

    /// @notice Publishes a new verified Association Set Merkle root covering clean pool deposits.
    /// @param newAspRoot Merkle root of approved (clean) deposit commitments.
    /// @param ipfsCID Content identifier of the public Association Set dataset for deterministic verification.
    /// @param cleanDepositCount Number of clean commitments included in `newAspRoot`.
    /// @param sanctionedCount Number of sanctioned/excluded commitments omitted from `newAspRoot`.
    /// @param policyHash Hash of the screening ruleset applied for this epoch.
    function publishAssociationSetRoot(
        bytes32 newAspRoot,
        string calldata ipfsCID,
        uint64 cleanDepositCount,
        uint64 sanctionedCount,
        bytes32 policyHash
    ) external onlyCurator returns (uint32 epoch) {
        if (newAspRoot == bytes32(0)) revert ZeroRoot();
        if (bytes(ipfsCID).length == 0) revert EmptyIpfsCid();
        if (isKnownAspRoot[newAspRoot]) revert DuplicateRoot(newAspRoot);

        unchecked {
            epoch = ++currentEpoch;
            currentRootIndex = (currentRootIndex + 1) % ROOT_HISTORY_SIZE;
        }

        bytes32 evictedRoot = rootHistory[currentRootIndex];
        if (evictedRoot != bytes32(0)) {
            isKnownAspRoot[evictedRoot] = false;
        }

        rootHistory[currentRootIndex] = newAspRoot;
        isKnownAspRoot[newAspRoot] = true;

        aspMetadata[newAspRoot] = AssociationSetUpdate({
            aspRoot: newAspRoot,
            ipfsCID: ipfsCID,
            cleanDepositCount: cleanDepositCount,
            sanctionedCount: sanctionedCount,
            updatedAt: uint64(block.timestamp),
            epoch: epoch,
            policyHash: policyHash
        });

        emit AssociationSetRootPublished(
            epoch,
            newAspRoot,
            ipfsCID,
            cleanDepositCount,
            sanctionedCount,
            policyHash
        );
    }

    /// @notice Sets compliance classification for a single deposit commitment.
    function setDepositStatus(
        bytes32 depositCommitment,
        DepositComplianceStatus status,
        bytes32 reasonCode
    ) external onlyCurator {
        if (depositCommitment == bytes32(0)) revert ZeroRoot();
        depositStatus[depositCommitment] = status;
        depositReasonCode[depositCommitment] = reasonCode;
        emit DepositStatusUpdated(depositCommitment, status, reasonCode);
    }

    /// @notice Batch-updates compliance classifications for multiple deposit commitments.
    function batchSetDepositStatus(
        bytes32[] calldata commitments,
        DepositComplianceStatus[] calldata statuses,
        bytes32 reasonCode
    ) external onlyCurator {
        uint256 len = commitments.length;
        if (len != statuses.length) revert LengthMismatch();
        for (uint256 i = 0; i < len; ) {
            bytes32 cm = commitments[i];
            if (cm == bytes32(0)) revert ZeroRoot();
            depositStatus[cm] = statuses[i];
            depositReasonCode[cm] = reasonCode;
            emit DepositStatusUpdated(cm, statuses[i], reasonCode);
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Updates the active relayer fee cap within the hard protocol ceiling.
    function setRelayerFeeCap(uint16 newCapBps) external onlyCurator {
        if (newCapBps > MAX_RELAYER_FEE_BPS) {
            revert FeeCapExceeded(newCapBps, MAX_RELAYER_FEE_BPS);
        }
        uint16 prev = relayerFeeCapBps;
        relayerFeeCapBps = newCapBps;
        emit RelayerFeeCapUpdated(prev, newCapBps);
    }

    /// @notice Initiates two-step curator governance transfer.
    function proposeCurator(address newCurator) external onlyCurator {
        if (newCurator == address(0)) revert ZeroAddress();
        pendingCurator = newCurator;
        emit CuratorTransferProposed(aspCurator, newCurator);
    }

    /// @notice Completes two-step curator governance transfer.
    function acceptCurator() external {
        if (msg.sender != pendingCurator) revert Unauthorized();
        address prev = aspCurator;
        aspCurator = msg.sender;
        pendingCurator = address(0);
        emit CuratorTransferred(prev, msg.sender);
    }

    /// @notice Returns the most recently published Association Set Merkle root.
    function latestAspRoot() external view returns (bytes32) {
        return rootHistory[currentRootIndex];
    }

    /// @notice Returns true if `root` is currently recognized in the active ASP root window.
    function isValidAspRoot(bytes32 root) external view returns (bool) {
        return root != bytes32(0) && isKnownAspRoot[root];
    }

    /// @notice Checks whether a relayer fee respects the configured cap for `withdrawalAmount`.
    function validateRelayerFee(
        uint256 withdrawalAmount,
        uint256 relayerFee
    ) public view returns (bool) {
        if (relayerFee == 0) return true;
        if (withdrawalAmount == 0) return false;
        uint256 maxFee = (withdrawalAmount * uint256(relayerFeeCapBps)) / BPS_DENOMINATOR;
        return relayerFee <= maxFee;
    }

    /// @notice Composite pre-check used by shielded escrows before settling a withdrawal.
    /// @dev Sanctioned commitments remain blocked even if a stale proof is replayed.
    function verifyCleanWithdrawalContext(
        bytes32 aspRoot,
        bytes32 depositCommitment,
        uint256 withdrawalAmount,
        uint256 relayerFee
    ) external view returns (bool) {
        if (aspRoot == bytes32(0) || !isKnownAspRoot[aspRoot]) return false;
        if (depositStatus[depositCommitment] == DepositComplianceStatus.Sanctioned) {
            return false;
        }
        return validateRelayerFee(withdrawalAmount, relayerFee);
    }
}
