// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title VulnerableDelegate
 * @notice INTENTIONALLY VULNERABLE - for testing EIP-7702 checker only.
 *         DO NOT DEPLOY. Contains every anti-pattern for educational purposes.
 */
contract VulnerableDelegate {
    // EIP7702-06: Using sequential storage slots instead of ERC-7201
    address public owner;
    uint256 public counter;
    mapping(address => bool) public authorized;

    // EIP7702-05: Front-runnable initialization
    // Anyone can call this and become owner
    function initialize(address _owner) external {
        require(owner == address(0), "Already initialized");
        owner = _owner;
        authorized[_owner] = true;
    }

    // EIP7702-01: No nonce/replay protection
    // EIP7702-02: No value validation in signed data
    // EIP7702-03: No gas validation
    // EIP7702-04: Unrestricted execution target
    function execute(
        address target,
        uint256 value,
        bytes calldata data,
        bytes calldata signature
    ) external payable {
        // Weak signature check — doesn't include value, gas, or nonce
        bytes32 hash = keccak256(abi.encodePacked(target, data));
        address signer = ecrecover(hash, uint8(signature[0]), bytes32(signature[1:33]), bytes32(signature[33:65]));

        require(signer == owner, "Invalid signature");

        // No target restriction, no value check, no gas check
        (bool success, ) = target.call{value: value}(data);
        require(success, "Execution failed");

        counter++;
    }

    // EIP7702-09: SELFDESTRUCT in delegate — would destroy the EOA!
    function destroy() external {
        require(msg.sender == owner, "Not owner");
        selfdestruct(payable(owner));
    }

    // No EIP7702-08 protection: no address(this) check for delegatecall context

    receive() external payable {}
}
