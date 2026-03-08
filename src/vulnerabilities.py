"""
Vulnerability definitions for EIP-7702 delegate contracts.

Each vulnerability has:
- id: unique identifier
- severity: CRITICAL / HIGH / MEDIUM / LOW / INFO
- title: short description
- description: detailed explanation
- check_fn: name of the check function in analyzer.py
- references: links to relevant specs/discussions
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    def __lt__(self, other):
        order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        return order[self] < order[other]


@dataclass
class Finding:
    vuln_id: str
    severity: Severity
    title: str
    description: str
    location: Optional[str] = None  # line number or function name
    recommendation: str = ""
    references: List[str] = field(default_factory=list)
    confidence: str = "HIGH"  # HIGH / MEDIUM / LOW

    def to_dict(self):
        return {
            "id": self.vuln_id,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "location": self.location,
            "recommendation": self.recommendation,
            "references": self.references,
            "confidence": self.confidence,
        }


# ─── Vulnerability Registry ───────────────────────────────────────────

VULN_REGISTRY = {
    "EIP7702-01": {
        "title": "Missing Replay Protection",
        "severity": Severity.CRITICAL,
        "description": (
            "The delegate contract does not implement nonce-based replay protection. "
            "Without a nonce check, a signed delegation can be replayed multiple times, "
            "potentially draining the delegator's account. EIP-7702 authorizations include "
            "a nonce, but the delegate's execute() function must also validate a per-operation "
            "nonce to prevent replaying individual operations within a delegation session."
        ),
        "recommendation": (
            "Implement a mapping(address => uint256) nonce tracker and require callers to "
            "include a nonce in signed messages. Increment the nonce after each successful "
            "execution. Consider using EIP-712 typed data for structured signing."
        ),
        "references": [
            "https://eips.ethereum.org/EIPS/eip-7702#security-considerations",
        ],
    },
    "EIP7702-02": {
        "title": "Missing Value Validation in Signed Data",
        "severity": Severity.HIGH,
        "description": (
            "The delegate does not include msg.value in the signed payload. A transaction "
            "sponsor (the account paying gas) can manipulate the value sent with the "
            "transaction, causing the delegator's ETH to be spent in unintended ways. "
            "Since EIP-7702 allows sponsored transactions, the sponsor controls value."
        ),
        "recommendation": (
            "Include the intended msg.value in the data signed by the delegator. "
            "Verify that msg.value matches the signed value before executing."
        ),
        "references": [
            "https://eips.ethereum.org/EIPS/eip-7702#security-considerations",
        ],
    },
    "EIP7702-03": {
        "title": "Missing Gas Validation",
        "severity": Severity.MEDIUM,
        "description": (
            "The delegate does not validate gas parameters in signed data. A malicious "
            "sponsor can provide insufficient gas, causing the inner call to fail while "
            "the outer transaction succeeds. This is a griefing vector — the nonce gets "
            "consumed but the intended operation doesn't execute."
        ),
        "recommendation": (
            "Include a minimum gas requirement in the signed payload. Use gasleft() checks "
            "or EIP-150 63/64 rule awareness to ensure sufficient gas is forwarded to "
            "inner calls. Consider implementing gas stipend validation."
        ),
        "references": [
            "https://eips.ethereum.org/EIPS/eip-7702#security-considerations",
        ],
    },
    "EIP7702-04": {
        "title": "Unrestricted Execution Target",
        "severity": Severity.HIGH,
        "description": (
            "The delegate allows execution to arbitrary targets without restriction. "
            "If the signed data doesn't constrain which contracts can be called, an "
            "attacker who obtains a valid signature can redirect execution to malicious "
            "contracts (e.g., token approvals to attacker-controlled addresses)."
        ),
        "recommendation": (
            "Include the target address in the signed payload. Consider implementing "
            "an allowlist of permitted target contracts, or require the target to be "
            "explicitly signed by the delegator for each operation."
        ),
        "references": [
            "https://eips.ethereum.org/EIPS/eip-7702#security-considerations",
        ],
    },
    "EIP7702-05": {
        "title": "Front-runnable Initialization",
        "severity": Severity.CRITICAL,
        "description": (
            "The delegate contract has an initialization function (initialize, init, setup) "
            "that can be called by anyone. Since EIP-7702 delegation sets the code on an EOA, "
            "the initialization is a separate transaction that can be front-run. An attacker "
            "can observe the set-code transaction in the mempool and front-run the init call, "
            "becoming the owner/admin of the delegated account."
        ),
        "recommendation": (
            "Do NOT use an initializer pattern for EIP-7702 delegates. Instead, use the "
            "authorization signature itself to establish ownership (the signer IS the owner). "
            "If initialization is needed, require it to be signed by the delegator or "
            "bundle it atomically with the set-code transaction using a multicall."
        ),
        "references": [
            "https://eips.ethereum.org/EIPS/eip-7702#security-considerations",
        ],
    },
    "EIP7702-06": {
        "title": "Storage Collision Risk",
        "severity": Severity.MEDIUM,
        "description": (
            "The delegate contract uses standard storage slots (slot 0, 1, 2...) instead "
            "of ERC-7201 namespaced storage. When an EOA delegates to a contract, the "
            "contract's storage operations affect the EOA's storage. If the user later "
            "delegates to a different contract, storage layouts may collide, corrupting "
            "state and potentially bypassing access controls."
        ),
        "recommendation": (
            "Use ERC-7201 namespaced storage (keccak256-derived slots) to isolate storage "
            "from other potential delegates. This prevents cross-delegation storage collisions."
        ),
        "references": [
            "https://eips.ethereum.org/EIPS/eip-7201",
            "https://eips.ethereum.org/EIPS/eip-7702#security-considerations",
        ],
    },
    "EIP7702-07": {
        "title": "Delegation Persistence After Revert",
        "severity": Severity.INFO,
        "description": (
            "EIP-7702 delegations persist even if the transaction that set them reverts. "
            "The set-code operation happens at the transaction level, not within the EVM "
            "execution context. This means a reverted transaction still modifies the "
            "account's code delegation, which may surprise users and developers."
        ),
        "recommendation": (
            "Document this behavior clearly. Ensure your delegate contract handles the case "
            "where delegation exists but the initializing transaction reverted. Consider "
            "implementing a self-check mechanism."
        ),
        "references": [
            "https://eips.ethereum.org/EIPS/eip-7702#security-considerations",
        ],
    },
    "EIP7702-08": {
        "title": "Missing DELEGATECALL Protection",
        "severity": Severity.HIGH,
        "description": (
            "The delegate contract does not check execution context to prevent being called "
            "via DELEGATECALL from another contract. Since the delegate's code runs in the "
            "context of the EOA's account, a malicious contract could delegatecall into it "
            "and execute privileged operations with the EOA's identity."
        ),
        "recommendation": (
            "Implement an immutable self-reference check: store address(this) at deployment "
            "and verify it matches in critical functions. Alternatively, use EIP-7702's "
            "address(this) == msg.sender pattern to verify direct delegation context."
        ),
        "references": [
            "https://eips.ethereum.org/EIPS/eip-7702",
        ],
    },
    "EIP7702-09": {
        "title": "Unsafe SELFDESTRUCT or SSTORE Patterns",
        "severity": Severity.HIGH,
        "description": (
            "The delegate contract contains SELFDESTRUCT or unrestricted SSTORE operations. "
            "Since the delegate code executes in the EOA's context, SELFDESTRUCT would destroy "
            "the EOA's account state. Unrestricted SSTORE could overwrite critical storage."
        ),
        "recommendation": (
            "Never include SELFDESTRUCT in delegate contracts. Gate all SSTORE operations "
            "behind proper authorization checks. Use namespaced storage (ERC-7201)."
        ),
        "references": [],
    },
    "EIP7702-10": {
        "title": "Missing EIP-712 Typed Data Signing",
        "severity": Severity.LOW,
        "description": (
            "The delegate contract uses raw hash signing instead of EIP-712 typed structured "
            "data. EIP-712 provides human-readable signing prompts in wallets, making it harder "
            "for users to be tricked into signing malicious payloads."
        ),
        "recommendation": (
            "Implement EIP-712 typed data signing with a proper domain separator that includes "
            "the chain ID, verifying contract address, and version string."
        ),
        "references": [
            "https://eips.ethereum.org/EIPS/eip-712",
        ],
    },
}
