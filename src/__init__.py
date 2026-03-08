"""
EIP-7702 Delegate Contract Security Checker
============================================
Static analysis tool for Ethereum delegate contracts used with
EIP-7702 set-code transactions (SET_CODE_TX_TYPE = 0x04).

Checks for common security vulnerabilities specific to the delegation
pattern where EOAs temporarily adopt contract code.

Author: br0br0 (@br0br0ing)
License: MIT
"""

__version__ = "0.1.0"
