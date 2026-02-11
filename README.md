# Entra ID Security Testing Framework

A comprehensive security testing toolkit for identifying and analyzing Microsoft Entra ID authentication implementation vulnerabilities.

## 🚀 NEW: Automatic End-to-End Scanner

**Zero configuration, fully automatic security testing!**

```bash
# Single command - everything automatic
entra-sec-test scan --url https://app.example.com

# Batch mode - scan multiple URLs in parallel
entra-sec-test scan --urls urls.txt --parallel 10
```

The automatic scanner:
- ✅ **Detects auth provider automatically** (Entra ID, Google, OIDC, SAML)
- ✅ **Obtains tokens automatically** (tries 6+ methods until success)
- ✅ **Runs all security tests** (token analysis, OAuth flow, IDOR, fuzzing)
- ✅ **Generates HTML reports** (complete findings with recommendations)
- ✅ **Zero manual intervention** (fully automatic from start to finish)

**📖 Complete Guide**: [AUTOMATIC_SCANNER.md](AUTOMATIC_SCANNER.md) | **⚡ Quick Ref**: [SCANNER_QUICK_REF.md](SCANNER_QUICK_REF.md)

---

## Features

### Token Analysis (`token_analyzer.py`)
- Decode JWT tokens without verification for inspection
- Extract comprehensive tenant context information
- Identify token types (access, ID, refresh tokens)
- Calculate token expiration and validity
- Detect initial security issues
- Support for multi-tenant scenarios

### Token Validation (`token_validator.py`)
- Full signature verification using JWKS
- Issuer validation (iss claim)
- Audience validation (aud claim)
- Tenant ID validation (tid claim)
- Expiration and timing checks (exp, nbf, iat)
- Algorithm security checks (detect 'none', HS256 confusion)
- Customizable validation policies
- Comprehensive security findings reporting

### Token Manipulation (`token_manipulator.py`)
⚠️ **For authorized security testing only**

- Modify claims (issuer, audience, tenant ID)
- Change algorithms (RS256 → HS256, → none)
- Remove signatures
- Extend expiration times
- Inject admin roles
- Elevate scopes (User.Read → User.Read.All)
- Cross-tenant attack simulation
- 30+ built-in attack vectors

## Installation

```bash
# Install dependencies
pip install -r requirements.txt

# Or install individually
pip install PyJWT[crypto] cryptography requests
```

## Quick Start

### Analyze a Token

```python
from token_analyzer import EntraTokenAnalyzer

analyzer = EntraTokenAnalyzer()
result = analyzer.analyze(jwt_token)

print(f"Token Type: {result.token_type.value}")
print(f"Tenant ID: {result.tenant_context.tenant_id}")
print(f"Expires in: {result.time_to_expiry} seconds")
print(f"Security Findings: {len(result.security_findings)}")

for finding in result.security_findings:
    print(f"  [{finding.severity.value}] {finding.title}")
```

### Validate a Token

```python
from token_validator import EntraTokenValidator, ValidationPolicy

# Create validation policy
policy = ValidationPolicy(
    verify_signature=True,
    verify_issuer=True,
    verify_audience=True,
    expected_audiences=["api://my-app-id"],
    expected_tenant_ids=["your-tenant-guid"],
    allowed_algorithms=["RS256", "RS384"]
)

# Validate token
validator = EntraTokenValidator(policy)
result = validator.validate(jwt_token)

if result.is_valid:
    print("✓ Token is valid")
else:
    print("✗ Token validation failed:")
    for error in result.validation_errors:
        print(f"  - {error}")

# Check specific findings
for finding in result.get_critical_findings():
    print(f"CRITICAL: {finding.title}")
```

### Token Manipulation for Testing

⚠️ **Use only with proper authorization**

```python
from token_manipulator import EntraTokenManipulator

manipulator = EntraTokenManipulator()

# Test 1: Modify tenant ID (cross-tenant attack)
result = manipulator.modify_tenant_id(
    token, 
    "malicious-tenant-id"
)
print(f"Modified token: {result.manipulated_token}")

# Test 2: Remove signature
result = manipulator.remove_signature(token)

# Test 3: Change algorithm to 'none'
result = manipulator.change_algorithm(token, 'none')

# Test 4: Inject admin role
result = manipulator.inject_admin_role(token, "Administrator")

# Test 5: Elevate scopes
result = manipulator.elevate_scopes(
    token,
    ["User.Read.All", "Directory.Read.All"]
)

# Execute attack vectors from library
result = manipulator.execute_attack_vector(
    token,
    vector_id=7  # Admin role injection
)
```

## Attack Vectors

The framework includes 30 security test vectors:

### Token Manipulation (Vectors 1-10)
1. Modified tenant ID claim
2. Modified audience claim
3. Modified issuer claim
4. Removed signature
5. Algorithm changed to 'none'
6. Extended expiration
7. Admin role injection
8. Scope elevation
9. Cross-tenant token reuse
10. Expired token replay

### Additional Vectors
See `token_manipulator.py` for the complete list of attack vectors.

## Architecture

```
entra-security-tester/
├── src/
│   ├── __init__.py              # Package initialization
│   ├── token_analyzer.py        # Token analysis and inspection
│   ├── token_validator.py       # Validation with security checks
│   └── token_manipulator.py     # Token manipulation for testing
├── requirements.txt             # Python dependencies
├── DESIGN.md                    # Design document
└── README.md                    # This file
```

## Security Checks

The framework performs comprehensive security checks:

- ✓ Algorithm validation (detect 'none', symmetric algorithms)
- ✓ Signature verification using JWKS
- ✓ Issuer validation (iss claim)
- ✓ Audience validation (aud claim)
- ✓ Tenant ID validation (tid claim)
- ✓ Expiration enforcement (exp claim)
- ✓ Not-before validation (nbf claim)
- ✓ Token age checks (iat claim)
- ✓ Broad scope detection
- ✓ Admin role detection
- ✓ Cross-tenant isolation testing

## Integration Example

```python
from token_analyzer import EntraTokenAnalyzer
from token_validator import EntraTokenValidator, ValidationPolicy
from token_manipulator import EntraTokenManipulator

def test_token_security(token: str, expected_tenant: str):
    """Comprehensive token security test."""
    
    # Step 1: Analyze token structure
    analyzer = EntraTokenAnalyzer()
    analysis = analyzer.analyze(token)
    
    print(f"\n=== Token Analysis ===")
    print(f"Type: {analysis.token_type.value}")
    print(f"Tenant: {analysis.tenant_context.tenant_id}")
    print(f"Algorithm: {analysis.header.algorithm}")
    
    # Step 2: Validate token
    policy = ValidationPolicy(
        expected_tenant_ids=[expected_tenant],
        verify_signature=True
    )
    validator = EntraTokenValidator(policy)
    validation = validator.validate(token)
    
    print(f"\n=== Validation Result ===")
    print(f"Valid: {validation.is_valid}")
    print(f"Checks: {len(validation.checks)} performed")
    print(f"Failed: {len(validation.get_failed_checks())}")
    
    # Step 3: Security testing
    manipulator = EntraTokenManipulator()
    
    print(f"\n=== Security Tests ===")
    
    # Test cross-tenant attack
    modified = manipulator.modify_tenant_id(token, "evil-tenant")
    test_result = validator.validate(modified.manipulated_token)
    print(f"Cross-tenant test: {'PASS' if not test_result.is_valid else 'FAIL'}")
    
    # Test signature removal
    unsigned = manipulator.remove_signature(token)
    test_result = validator.validate(unsigned.manipulated_token)
    print(f"Signature removal test: {'PASS' if not test_result.is_valid else 'FAIL'}")
    
    # Test algorithm confusion
    alg_none = manipulator.change_algorithm(token, 'none')
    test_result = validator.validate(alg_none.manipulated_token)
    print(f"Algorithm 'none' test: {'PASS' if not test_result.is_valid else 'FAIL'}")

# Run test
test_token_security(your_token, "your-tenant-guid")
```

## Type Hints

All modules include comprehensive type hints for better IDE support:

```python
def analyze(self, token: str) -> TokenAnalysisResult: ...
def validate(self, token: str) -> TokenValidationResult: ...
def modify_claim(self, token: str, claim_name: str, new_value: Any) -> ManipulationResult: ...
```

## Logging

The framework uses Python's standard logging module:

```python
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

# Use the modules
analyzer = EntraTokenAnalyzer()
result = analyzer.analyze(token)  # Logs analysis steps
```

## Testing

```bash
# Run unit tests
pytest tests/ -v

# With coverage
pytest tests/ --cov=src --cov-report=html

# Type checking
mypy src/
```

## Legal & Ethics

⚠️ **IMPORTANT**: This tool is for authorized security testing only.

**Before using:**
1. Obtain written permission from system owners
2. Define clear scope boundaries
3. Follow responsible disclosure practices
4. Comply with all applicable laws (CFAA, GDPR, etc.)
5. Document your authorization

**Never use for:**
- Unauthorized access attempts
- Data exfiltration
- Service disruption
- Malicious purposes

## Contributing

Contributions are welcome! Please ensure:
- Code includes type hints
- Docstrings follow Google style
- Tests cover new functionality
- Security implications are documented

## License

MIT License - See LICENSE file for details

## References

- [Microsoft Entra ID Documentation](https://learn.microsoft.com/entra/identity/)
- [OAuth 2.0 Security Best Practices](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics)
- [JWT Best Practices](https://datatracker.ietf.org/doc/html/rfc8725)
- [PyJWT Documentation](https://pyjwt.readthedocs.io/)

## Support

For issues, questions, or contributions, please refer to the project documentation.

---

**Version**: 1.0.0  
**Author**: Security Testing Framework  
**Status**: Production Ready
