"""
EIP-7702 Delegate Contract Analyzer
=====================================
Static analysis engine that checks Solidity source code for
vulnerabilities specific to EIP-7702 delegate contracts.

Uses regex-based pattern matching and AST-like heuristics to identify
security issues. This is NOT a formal verifier — it's a fast first-pass
tool that catches common mistakes.

Author: br0br0 (@br0br0ing)
"""

import re
import json
from typing import List, Dict, Optional, Tuple
from .vulnerabilities import Finding, Severity, VULN_REGISTRY


class SourceAnalyzer:
    """Analyzes Solidity source code for EIP-7702 delegate vulnerabilities."""

    def __init__(self, source: str, contract_name: Optional[str] = None):
        self.source = source
        self.lines = source.split("\n")
        self.contract_name = contract_name or self._detect_contract_name()
        self.findings: List[Finding] = []

        # Comment-stripped source for checks that shouldn't match comments
        self._clean_source = self._strip_comments(source)

        # Pre-process: extract key structures
        self._functions = self._extract_functions()
        self._state_vars = self._extract_state_variables()
        self._imports = self._extract_imports()
        self._modifiers = self._extract_modifiers()

    def _detect_contract_name(self) -> str:
        """Extract the main contract name from source."""
        match = re.search(r'contract\s+(\w+)\s*(?:is\s+[^{]+)?\{', self.source)
        return match.group(1) if match else "Unknown"

    def _strip_comments(self, source: str) -> str:
        """Remove single-line and multi-line comments from source."""
        # Remove multi-line comments /* ... */
        result = re.sub(r'/\*.*?\*/', '', source, flags=re.DOTALL)
        # Remove single-line comments // ...
        result = re.sub(r'//[^\n]*', '', result)
        return result

    def _extract_functions(self) -> List[Dict]:
        """Extract function signatures and bodies."""
        functions = []
        # Match function declarations
        pattern = r'function\s+(\w+)\s*\(([^)]*)\)\s*((?:public|external|internal|private|view|pure|payable|virtual|override|\s)*)\s*(?:returns\s*\([^)]*\))?\s*\{'
        for match in re.finditer(pattern, self.source):
            name = match.group(1)
            params = match.group(2)
            modifiers = match.group(3).strip()
            start = match.start()
            line_num = self.source[:start].count('\n') + 1

            # Find the matching closing brace (simple brace counting)
            body_start = match.end()
            body = self._extract_brace_block(body_start)

            functions.append({
                "name": name,
                "params": params,
                "modifiers": modifiers,
                "body": body,
                "line": line_num,
                "full_match": match.group(0),
            })
        return functions

    def _extract_brace_block(self, start_pos: int) -> str:
        """Extract content between braces starting from a position (after opening brace)."""
        depth = 1
        pos = start_pos
        while pos < len(self.source) and depth > 0:
            if self.source[pos] == '{':
                depth += 1
            elif self.source[pos] == '}':
                depth -= 1
            pos += 1
        return self.source[start_pos:pos - 1]

    def _extract_state_variables(self) -> List[Dict]:
        """Extract state variable declarations."""
        variables = []
        # Match state variable patterns (outside of functions)
        pattern = r'(mapping\s*\([^)]+\)|(?:uint|int|address|bool|bytes|string)\w*(?:\[\])?)\s+((?:public|private|internal|constant|immutable)\s+)*(\w+)\s*(?:=\s*([^;]+))?\s*;'
        for match in re.finditer(pattern, self.source):
            variables.append({
                "type": match.group(1),
                "visibility": (match.group(2) or "").strip(),
                "name": match.group(3),
                "default": match.group(4),
                "line": self.source[:match.start()].count('\n') + 1,
            })
        return variables

    def _extract_imports(self) -> List[str]:
        """Extract import paths."""
        return re.findall(r'import\s+["\']([^"\']+)["\']', self.source) + \
               re.findall(r'import\s+\{[^}]+\}\s+from\s+["\']([^"\']+)["\']', self.source)

    def _extract_modifiers(self) -> List[Dict]:
        """Extract modifier definitions."""
        modifiers = []
        pattern = r'modifier\s+(\w+)\s*\(([^)]*)\)\s*\{'
        for match in re.finditer(pattern, self.source):
            body_start = match.end()
            body = self._extract_brace_block(body_start)
            modifiers.append({
                "name": match.group(1),
                "params": match.group(2),
                "body": body,
                "line": self.source[:match.start()].count('\n') + 1,
            })
        return modifiers

    # ─── Check Functions ──────────────────────────────────────────────

    def check_all(self) -> List[Finding]:
        """Run all checks and return findings."""
        self.findings = []
        self._check_replay_protection()
        self._check_value_validation()
        self._check_gas_validation()
        self._check_unrestricted_execution()
        self._check_frontrunnable_init()
        self._check_storage_collision()
        self._check_delegation_persistence()
        self._check_delegatecall_protection()
        self._check_selfdestruct()
        self._check_eip712()
        return sorted(self.findings, key=lambda f: f.severity)

    def _check_replay_protection(self):
        """EIP7702-01: Check for nonce-based replay protection."""
        vuln = VULN_REGISTRY["EIP7702-01"]

        # Look for nonce-related patterns
        has_nonce_mapping = bool(re.search(
            r'mapping\s*\(\s*address\s*=>\s*uint\d*\s*\)\s*(?:public\s+|private\s+|internal\s+)?nonce',
            self.source, re.IGNORECASE
        ))
        has_nonce_var = bool(re.search(r'\bnonces?\b', self.source, re.IGNORECASE))
        has_nonce_increment = bool(re.search(r'nonce\s*[\+\=]|nonce\s*\+\+|\+\+\s*nonce', self.source, re.IGNORECASE))
        has_nonce_check = bool(re.search(r'require\s*\([^)]*nonce', self.source, re.IGNORECASE))

        # Look for execute-like functions
        exec_functions = [f for f in self._functions if f["name"].lower() in
                         ("execute", "exec", "run", "perform", "call", "invoke",
                          "executebatch", "executecall", "multicall")]

        if not exec_functions:
            # No execute function found — might not be a delegate contract
            return

        if not has_nonce_mapping and not has_nonce_var:
            self.findings.append(Finding(
                vuln_id="EIP7702-01",
                severity=vuln["severity"],
                title=vuln["title"],
                description=vuln["description"],
                location=f"No nonce variable found in contract {self.contract_name}",
                recommendation=vuln["recommendation"],
                references=vuln["references"],
                confidence="HIGH",
            ))
        elif has_nonce_var and not has_nonce_increment:
            self.findings.append(Finding(
                vuln_id="EIP7702-01",
                severity=vuln["severity"],
                title=vuln["title"],
                description="A nonce variable exists but is never incremented, suggesting incomplete replay protection.",
                location=f"Nonce variable found but no increment in {self.contract_name}",
                recommendation=vuln["recommendation"],
                references=vuln["references"],
                confidence="MEDIUM",
            ))

    def _check_value_validation(self):
        """EIP7702-02: Check for msg.value in signed data."""
        vuln = VULN_REGISTRY["EIP7702-02"]

        # Look for signature verification functions
        has_sig_verify = bool(re.search(
            r'ecrecover|ECDSA\.recover|SignatureChecker|isValidSignature',
            self.source
        ))

        if not has_sig_verify:
            return  # No signature verification — different issue

        # Check if msg.value is included in the hash/signed data
        # Look for abi.encode* calls that include msg.value
        encode_calls = re.findall(r'abi\.encode(?:Packed)?\s*\(([^)]+)\)', self.source)
        hash_calls = re.findall(r'keccak256\s*\(([^)]+)\)', self.source)

        value_in_signed = False
        for call in encode_calls + hash_calls:
            if 'msg.value' in call or 'value' in call.lower():
                value_in_signed = True
                break

        # Also check EIP-712 typed hash structs
        if re.search(r'struct\s+\w+\s*\{[^}]*uint\d*\s+value[^}]*\}', self.source, re.DOTALL):
            value_in_signed = True

        if not value_in_signed:
            self.findings.append(Finding(
                vuln_id="EIP7702-02",
                severity=vuln["severity"],
                title=vuln["title"],
                description=vuln["description"],
                recommendation=vuln["recommendation"],
                references=vuln["references"],
                confidence="MEDIUM",
            ))

    def _check_gas_validation(self):
        """EIP7702-03: Check for gas validation in signed data."""
        vuln = VULN_REGISTRY["EIP7702-03"]

        has_sig_verify = bool(re.search(
            r'ecrecover|ECDSA\.recover|SignatureChecker|isValidSignature',
            self.source
        ))

        if not has_sig_verify:
            return

        # Check for gas-related patterns in signed data
        has_gas_in_signed = bool(re.search(
            r'(?:abi\.encode|keccak256)[^;]*(?:gas|gasleft|gasLimit)',
            self.source, re.IGNORECASE
        ))

        has_gasleft_check = bool(re.search(
            r'require\s*\([^)]*gasleft\s*\(\)',
            self.source
        ))

        has_gas_param = bool(re.search(
            r'uint\d*\s+(?:gas|gasLimit|minGas)',
            self.source
        ))

        if not has_gas_in_signed and not has_gasleft_check and not has_gas_param:
            self.findings.append(Finding(
                vuln_id="EIP7702-03",
                severity=vuln["severity"],
                title=vuln["title"],
                description=vuln["description"],
                recommendation=vuln["recommendation"],
                references=vuln["references"],
                confidence="MEDIUM",
            ))

    def _check_unrestricted_execution(self):
        """EIP7702-04: Check for unrestricted execution targets."""
        vuln = VULN_REGISTRY["EIP7702-04"]

        exec_functions = [f for f in self._functions if f["name"].lower() in
                         ("execute", "exec", "run", "call", "invoke",
                          "executebatch", "executecall")]

        for func in exec_functions:
            body = func["body"]

            # Check if there's a target address parameter
            has_target_param = bool(re.search(r'address\s+(?:target|to|dest|recipient)', func["params"]))

            if not has_target_param:
                continue

            # Check if target is validated against signed data
            has_target_in_sig = bool(re.search(
                r'(?:abi\.encode|keccak256|hash)[^;]*(?:target|to|dest)',
                body
            ))

            # Check for allowlist
            has_allowlist = bool(re.search(
                r'(?:allowed|whitelist|permitted|approved)\s*\[',
                body
            )) or bool(re.search(
                r'require\s*\([^)]*(?:allowed|whitelist|permitted|approved)',
                body
            ))

            if not has_target_in_sig and not has_allowlist:
                self.findings.append(Finding(
                    vuln_id="EIP7702-04",
                    severity=vuln["severity"],
                    title=vuln["title"],
                    description=vuln["description"],
                    location=f"function {func['name']}() at line {func['line']}",
                    recommendation=vuln["recommendation"],
                    references=vuln["references"],
                    confidence="MEDIUM",
                ))

    def _check_frontrunnable_init(self):
        """EIP7702-05: Check for front-runnable initialization."""
        vuln = VULN_REGISTRY["EIP7702-05"]

        init_functions = [f for f in self._functions if f["name"].lower() in
                         ("initialize", "init", "setup", "configure", "setUp")]

        for func in init_functions:
            # Check visibility — only external/public are vulnerable
            if 'internal' in func["modifiers"] or 'private' in func["modifiers"]:
                continue

            body = func["body"]

            # Check if it has owner-setting logic
            sets_owner = bool(re.search(
                r'(?:owner|admin|controller|authority)\s*=\s*(?:msg\.sender|_\w+)',
                body
            ))

            # Check for initializer modifier (OpenZeppelin pattern)
            has_initializer_guard = bool(re.search(
                r'initializer\b', func["modifiers"]
            )) or bool(re.search(
                r'require\s*\(\s*!?\s*(?:initialized|_initialized)',
                body
            ))

            # Check if msg.sender is validated
            has_sender_check = bool(re.search(
                r'require\s*\([^)]*msg\.sender',
                body
            ))

            if sets_owner and not has_sender_check:
                confidence = "HIGH" if not has_initializer_guard else "MEDIUM"
                desc = vuln["description"]
                if has_initializer_guard:
                    desc += (
                        " Note: An initializer guard was detected, but in the EIP-7702 context, "
                        "this may not be sufficient — the attacker can still front-run the first call."
                    )

                self.findings.append(Finding(
                    vuln_id="EIP7702-05",
                    severity=vuln["severity"],
                    title=vuln["title"],
                    description=desc,
                    location=f"function {func['name']}() at line {func['line']}",
                    recommendation=vuln["recommendation"],
                    references=vuln["references"],
                    confidence=confidence,
                ))

    def _check_storage_collision(self):
        """EIP7702-06: Check for ERC-7201 namespaced storage usage."""
        vuln = VULN_REGISTRY["EIP7702-06"]

        # Check for ERC-7201 patterns
        has_erc7201 = bool(re.search(
            r'erc7201|ERC-7201|namespaced.*storage|StorageSlot|keccak256.*erc7201',
            self.source, re.IGNORECASE
        ))

        # Check for custom storage slot patterns (assembly sload/sstore with computed slots)
        has_custom_slots = bool(re.search(
            r'assembly\s*\{[^}]*(?:sload|sstore)\s*\(\s*(?:keccak256|add)\s*\(',
            self.source, re.DOTALL
        ))

        # Check for Diamond storage pattern
        has_diamond_storage = bool(re.search(
            r'(?:DIAMOND|STORAGE)_(?:POSITION|SLOT)',
            self.source
        ))

        # Check if there are state variables (which use sequential slots)
        has_state_vars = len(self._state_vars) > 0

        if has_state_vars and not has_erc7201 and not has_custom_slots and not has_diamond_storage:
            var_names = [v["name"] for v in self._state_vars[:5]]
            self.findings.append(Finding(
                vuln_id="EIP7702-06",
                severity=vuln["severity"],
                title=vuln["title"],
                description=vuln["description"],
                location=f"State variables: {', '.join(var_names)}",
                recommendation=vuln["recommendation"],
                references=vuln["references"],
                confidence="HIGH",
            ))

    def _check_delegation_persistence(self):
        """EIP7702-07: Informational — delegation persists after revert."""
        vuln = VULN_REGISTRY["EIP7702-07"]

        # Always emit this as informational if it looks like a delegate contract
        exec_functions = [f for f in self._functions if f["name"].lower() in
                         ("execute", "exec", "run", "call", "invoke",
                          "executebatch", "initialize", "init")]

        if exec_functions:
            self.findings.append(Finding(
                vuln_id="EIP7702-07",
                severity=vuln["severity"],
                title=vuln["title"],
                description=vuln["description"],
                recommendation=vuln["recommendation"],
                references=vuln["references"],
                confidence="HIGH",
            ))

    def _check_delegatecall_protection(self):
        """EIP7702-08: Check for DELEGATECALL protection."""
        vuln = VULN_REGISTRY["EIP7702-08"]

        # Check for self-reference immutable
        has_self_check = bool(re.search(
            r'address\s+(?:private\s+|internal\s+)?immutable\s+(?:self|_self|SELF|thisAddress)',
            self.source
        ))

        # Check for address(this) comparison
        has_this_check = bool(re.search(
            r'require\s*\([^)]*address\s*\(\s*this\s*\)',
            self.source
        ))

        # Check for msg.sender == address(this) pattern (common in EIP-7702)
        has_sender_is_this = bool(re.search(
            r'msg\.sender\s*==\s*address\s*\(\s*this\s*\)',
            self.source
        ))

        if not has_self_check and not has_this_check and not has_sender_is_this:
            # Only flag if there are external/public functions with state changes
            has_external_state_change = any(
                ('external' in f["modifiers"] or 'public' in f["modifiers"]) and
                not ('view' in f["modifiers"] or 'pure' in f["modifiers"])
                for f in self._functions
            )

            if has_external_state_change:
                self.findings.append(Finding(
                    vuln_id="EIP7702-08",
                    severity=vuln["severity"],
                    title=vuln["title"],
                    description=vuln["description"],
                    recommendation=vuln["recommendation"],
                    references=vuln["references"],
                    confidence="MEDIUM",
                ))

    def _check_selfdestruct(self):
        """EIP7702-09: Check for SELFDESTRUCT usage."""
        vuln = VULN_REGISTRY["EIP7702-09"]

        # Use comment-stripped source to avoid false positives from comments
        if re.search(r'\bselfdestruct\b|\bsuicide\b', self._clean_source):
            match = re.search(r'\bselfdestruct\b|\bsuicide\b', self.source)
            line = self.source[:match.start()].count('\n') + 1
            self.findings.append(Finding(
                vuln_id="EIP7702-09",
                severity=Severity.CRITICAL,  # Upgrade to CRITICAL for delegates
                title=vuln["title"],
                description=(
                    "SELFDESTRUCT found in delegate contract. This is CRITICAL in the "
                    "EIP-7702 context — executing SELFDESTRUCT would destroy the EOA's "
                    "account state, not just the delegate contract."
                ),
                location=f"Line {line}",
                recommendation=vuln["recommendation"],
                references=vuln["references"],
                confidence="HIGH",
            ))

    def _check_eip712(self):
        """EIP7702-10: Check for EIP-712 typed data signing."""
        vuln = VULN_REGISTRY["EIP7702-10"]

        has_sig_verify = bool(re.search(
            r'ecrecover|ECDSA\.recover|SignatureChecker',
            self.source
        ))

        if not has_sig_verify:
            return  # No signatures, no issue

        has_eip712 = bool(re.search(
            r'EIP712|DOMAIN_SEPARATOR|domainSeparator|_domainSeparatorV4|typedDataHash|_hashTypedDataV4',
            self.source
        ))

        has_domain = bool(re.search(
            r'DOMAIN_TYPEHASH|EIP712Domain|_HASHED_NAME|_HASHED_VERSION',
            self.source
        ))

        if not has_eip712 and not has_domain:
            self.findings.append(Finding(
                vuln_id="EIP7702-10",
                severity=vuln["severity"],
                title=vuln["title"],
                description=vuln["description"],
                recommendation=vuln["recommendation"],
                references=vuln["references"],
                confidence="MEDIUM",
            ))


def analyze_source(source: str, contract_name: Optional[str] = None) -> Dict:
    """
    Analyze Solidity source code and return a security report.

    Args:
        source: Solidity source code as string
        contract_name: Optional contract name to focus analysis on

    Returns:
        Dictionary containing the security report
    """
    analyzer = SourceAnalyzer(source, contract_name)
    findings = analyzer.check_all()

    # Build summary
    severity_counts = {}
    for f in findings:
        sev = f.severity.value
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    risk_score = _calculate_risk_score(findings)

    return {
        "contract": analyzer.contract_name,
        "version": "0.1.0",
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "risk_score": risk_score,
        "risk_level": _risk_level(risk_score),
        "findings": [f.to_dict() for f in findings],
    }


def _calculate_risk_score(findings: List[Finding]) -> int:
    """Calculate a 0-100 risk score based on findings."""
    weights = {
        Severity.CRITICAL: 30,
        Severity.HIGH: 20,
        Severity.MEDIUM: 10,
        Severity.LOW: 5,
        Severity.INFO: 0,
    }
    confidence_multiplier = {
        "HIGH": 1.0,
        "MEDIUM": 0.7,
        "LOW": 0.4,
    }

    score = 0
    for f in findings:
        score += weights.get(f.severity, 0) * confidence_multiplier.get(f.confidence, 1.0)

    return min(100, int(score))


def _risk_level(score: int) -> str:
    """Convert risk score to human-readable level."""
    if score >= 70:
        return "🔴 CRITICAL"
    elif score >= 50:
        return "🟠 HIGH"
    elif score >= 30:
        return "🟡 MEDIUM"
    elif score >= 10:
        return "🟢 LOW"
    else:
        return "⚪ INFORMATIONAL"
