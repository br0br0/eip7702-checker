// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

/**
 * @title SafeDelegate
 * @notice Example of a well-designed EIP-7702 delegate contract.
 *         Implements all recommended security patterns.
 */
contract SafeDelegate is EIP712 {
    using ECDSA for bytes32;

    // ERC-7201 namespaced storage to prevent cross-delegation collisions
    /// @custom:storage-location erc7201:safedelegate.storage
    struct SafeDelegateStorage {
        mapping(address => uint256) nonces;
        mapping(address => mapping(address => bool)) allowedTargets;
    }

    // keccak256(abi.encode(uint256(keccak256("safedelegate.storage")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_SLOT = 0x8a0c9d8ec1d9f8b4ae1f9b47a7c3b2d0e5f6a8c7d9e0b1f2a3c4d5e6f7a8b900;

    // Immutable self-reference for delegatecall protection (EIP7702-08)
    address private immutable _self;

    // EIP-712 type hash for execute operations
    bytes32 private constant EXECUTE_TYPEHASH = keccak256(
        "Execute(address target,uint256 value,bytes data,uint256 nonce,uint256 gas)"
    );

    constructor() EIP712("SafeDelegate", "1") {
        _self = address(this);
    }

    modifier onlyDelegated() {
        require(address(this) != _self, "Must be delegatecalled");
        _;
    }

    modifier onlySelf() {
        // In EIP-7702 context, msg.sender == address(this) means the EOA is calling itself
        require(msg.sender == address(this), "Only self");
        _;
    }

    function execute(
        address target,
        uint256 value,
        bytes calldata data,
        uint256 nonce,
        uint256 minGas,
        bytes calldata signature
    ) external payable onlyDelegated {
        SafeDelegateStorage storage $ = _getStorage();

        // EIP7702-01: Nonce replay protection
        require(nonce == $.nonces[address(this)], "Invalid nonce");
        $.nonces[address(this)]++;

        // EIP7702-03: Gas validation
        require(gasleft() >= minGas, "Insufficient gas");

        // EIP7702-02 + EIP7702-04: Value and target in signed data via EIP-712
        bytes32 structHash = keccak256(abi.encode(
            EXECUTE_TYPEHASH,
            target,
            value,
            keccak256(data),
            nonce,
            minGas
        ));
        bytes32 digest = _hashTypedDataV4(structHash);
        address signer = ECDSA.recover(digest, signature);

        // Signer must be the EOA itself (address(this) in delegated context)
        require(signer == address(this), "Invalid signer");

        // EIP7702-02: Value validation
        require(msg.value == value, "Value mismatch");

        // Execute with validated parameters
        (bool success, bytes memory result) = target.call{value: value, gas: minGas}(data);
        if (!success) {
            assembly {
                revert(add(result, 32), mload(result))
            }
        }
    }

    function getNonce(address account) external view returns (uint256) {
        return _getStorage().nonces[account];
    }

    function _getStorage() private pure returns (SafeDelegateStorage storage $) {
        assembly {
            $.slot := STORAGE_SLOT
        }
    }

    // No selfdestruct — intentionally omitted (EIP7702-09)
    // No initialize — ownership derived from delegation signer (EIP7702-05)
}
