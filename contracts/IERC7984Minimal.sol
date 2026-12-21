// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Zama fhEVM encrypted 64-bit unsigned integer handle (ABI-encoded as bytes32).
type euint64 is bytes32;

/// @notice External client-encrypted 64-bit integer handle submitted with an input ZKPoK proof.
type externalEuint64 is bytes32;

/// @title IERC7984Minimal
/// @notice Minimal ERC-7984 Confidential Fungible Token interface matching Zama fhEVM deployments
///         on BNB Smart Chain Testnet (e.g., cUSDCMock at 0xbD875FBC6048461f703691793049Da082CeF9e78).
interface IERC7984Minimal {
    /// @notice Emitted when an encrypted transfer occurs between accounts.
    event ConfidentialTransfer(
        address indexed from,
        address indexed to,
        euint64 indexed amount
    );

    /// @notice Emitted when `holder` authorizes `operator` until timestamp `until`.
    event OperatorSet(
        address indexed holder,
        address indexed operator,
        uint48 until
    );

    /// @notice Emitted when an encrypted amount handle is publicly disclosed on-chain.
    event AmountDisclosed(
        euint64 indexed encryptedAmount,
        uint64 amount
    );

    /// @notice Returns the human-readable token name (e.g., "Confidential USDC (Mock)").
    function name() external view returns (string memory);

    /// @notice Returns the token ticker symbol (e.g., "cUSDCMock").
    function symbol() external view returns (string memory);

    /// @notice Returns token decimals (typically 6 for confidential stablecoins).
    function decimals() external view returns (uint8);

    /// @notice Returns optional contract-level metadata URI.
    function contractURI() external view returns (string memory);

    /// @notice Returns the encrypted total supply handle.
    function confidentialTotalSupply() external view returns (euint64);

    /// @notice Returns the encrypted balance handle for `account`.
    function confidentialBalanceOf(address account) external view returns (euint64);

    /// @notice Returns true if `spender` is currently an active operator for `holder`.
    function isOperator(address holder, address spender) external view returns (bool);

    /// @notice Authorizes `operator` to transfer caller's confidential tokens until `until`.
    function setOperator(address operator, uint48 until) external;

    /// @notice Transfers a client-encrypted amount with a Zama input proof to `to`.
    function confidentialTransfer(
        address to,
        externalEuint64 encryptedAmount,
        bytes calldata inputProof
    ) external returns (euint64 transferred);

    /// @notice Transfers an already-registered encrypted handle `amount` to `to`.
    function confidentialTransfer(
        address to,
        euint64 amount
    ) external returns (euint64 transferred);

    /// @notice Operator-initiated transfer of a client-encrypted amount from `from` to `to`.
    function confidentialTransferFrom(
        address from,
        address to,
        externalEuint64 encryptedAmount,
        bytes calldata inputProof
    ) external returns (euint64 transferred);

    /// @notice Operator-initiated transfer of an already-registered encrypted handle from `from` to `to`.
    function confidentialTransferFrom(
        address from,
        address to,
        euint64 amount
    ) external returns (euint64 transferred);

    /// @notice Transfers a client-encrypted amount to `to` and invokes ERC-7984 receiver callback.
    function confidentialTransferAndCall(
        address to,
        externalEuint64 encryptedAmount,
        bytes calldata inputProof,
        bytes calldata data
    ) external returns (euint64 transferred);
}

/// @title IERC7984ERC20WrapperMinimal
/// @notice Minimal interface for wrapping standard BEP-20/ERC-20 tokens (e.g., USDCMock)
///         into ERC-7984 confidential tokens (e.g., cUSDCMock).
interface IERC7984ERC20WrapperMinimal is IERC7984Minimal {
    /// @notice Returns the underlying BEP-20 token address.
    function underlying() external view returns (address);

    /// @notice Wraps plaintext `amount` of underlying BEP-20 into confidential ERC-7984 tokens for `to`.
    function wrap(address to, uint256 amount) external;

    /// @notice Requests unwrapping of confidential tokens back to underlying BEP-20 for `to`.
    function unwrap(
        address from,
        address to,
        externalEuint64 encryptedAmount,
        bytes calldata inputProof
    ) external;
}
