# IDOR & Tenant Isolation Testing Module

Comprehensive IDOR (Insecure Direct Object Reference) and tenant isolation testing for multi-tenant Entra ID applications.

## Overview

This module provides production-ready security testing capabilities for identifying cross-tenant data access vulnerabilities in multi-tenant applications. It implements the attack vectors described in the [DESIGN.md](../DESIGN.md) document.

## Features

### 🎯 Attack Vectors

1. **App ID Manipulation**
   - Submit app_id from Tenant A with token from Tenant B
   - Tests if app_id validation is properly enforced
   - Detects context confusion vulnerabilities

2. **Tenant ID Fuzzing**
   - Enumerate valid tenant IDs through response analysis
   - Test tenant context switching attacks
   - Identify information disclosure in error messages

3. **Resource ID Manipulation**
   - Classic IDOR testing across tenant boundaries
   - Test if resource ownership is validated
   - Detect unauthorized cross-tenant data access

4. **Token Replay Across Tenants**
   - Replay tokens from one tenant against another's endpoints
   - Test tenant context validation in token processing
   - Identify insufficient audience/issuer validation

5. **Authorization Context Validation**
   - Test tenant boundary enforcement
   - Validate token-to-tenant binding
   - Detect shared resource contamination

### 🛡️ Key Capabilities

- **Multi-Tenant Testing**: Test all tenant pair combinations automatically
- **Comprehensive Evidence**: Capture detailed evidence of vulnerabilities
- **Severity Classification**: CRITICAL/HIGH/MEDIUM/LOW/INFO ratings
- **Compliance Mapping**: Map findings to GDPR, SOC 2, ISO 27001, etc.
- **Remediation Guidance**: Actionable recommendations for each finding
- **Multiple Report Formats**: JSON, Markdown, and programmatic access
- **Rate Limiting**: Built-in rate limiting to avoid DoS
- **Async Operations**: High-performance async/await architecture

## Installation

The module is part of the `entra-security-tester` package. Ensure dependencies are installed:

```bash
pip install -r requirements.txt
```

## Quick Start

### Basic Usage

```python
import asyncio
from src.idor_tester import IDORTester, TenantCredentials

async def test_idor():
    # Configure tenant credentials
    tenants = [
        TenantCredentials(
            tenant_id="tenant-a-guid",
            tenant_name="Tenant A",
            access_token="eyJ0eXAiOiJKV1Qi...",
            app_id="app-a-guid",
            resource_ids=["res-1", "res-2"]
        ),
        TenantCredentials(
            tenant_id="tenant-b-guid",
            tenant_name="Tenant B",
            access_token="eyJ0eXAiOiJKV1Qi...",
            app_id="app-b-guid",
            resource_ids=["res-10", "res-11"]
        )
    ]
    
    # Initialize tester
    tester = IDORTester(
        tenant_credentials=tenants,
        api_base_url="https://api.example.com",
        rate_limit=5.0
    )
    
    try:
        # Run full test suite
        result = await tester.run_full_test_suite()
        
        # Check for critical findings
        critical = result.get_critical_findings()
        if critical:
            print(f"🚨 {len(critical)} critical vulnerabilities found!")
            for finding in critical:
                print(f"  - {finding.title}")
        
        # Save report
        with open("report.json", "w") as f:
            json.dump(result.to_dict(), f, indent=2)
    
    finally:
        await tester.close()

asyncio.run(test_idor())
```

### Advanced Usage

#### Individual Attack Testing

```python
from src.cross_tenant_attacks import (
    AppIDManipulationAttack,
    CrossTenantAttacker
)
from src.tenant_isolation import TenantContext

# Setup contexts
attacker = TenantContext(
    tenant_id="attacker-id",
    tenant_name="Attacker",
    access_token="attacker-token",
    app_id="attacker-app-id"
)

victim = TenantContext(
    tenant_id="victim-id",
    tenant_name="Victim",
    access_token="victim-token",
    app_id="victim-app-id",
    resource_ids=["sensitive-data-1"]
)

# Execute specific attack
attacker_engine = CrossTenantAttacker()
attack = AppIDManipulationAttack(attacker, victim, "https://api.example.com")
result = await attacker_engine.execute_attack(attack)

if result.success:
    print(f"VULNERABILITY FOUND: {result.evidence}")
```

#### Tenant Isolation Testing

```python
from src.tenant_isolation import TenantIsolationValidator, TenantContext

validator = TenantIsolationValidator()

# Test isolation for a tenant
violations = await validator.validate_tenant_isolation(
    primary_tenant=primary_tenant,
    other_tenants=other_tenants,
    api_base_url="https://api.example.com"
)

# Analyze violations
for violation in violations:
    if violation.severity == "CRITICAL":
        print(f"CRITICAL: {violation.title}")
        print(f"Remediation: {violation.remediation}")
```

## Module Structure

```
src/
├── idor_tester.py              # Main orchestrator
│   ├── IDORTester             # Primary testing class
│   ├── TenantCredentials      # Tenant configuration
│   ├── IDORFinding            # Vulnerability findings
│   └── IDORTestResult         # Test results
│
├── tenant_isolation.py         # Tenant boundary validation
│   ├── TenantIsolationValidator
│   ├── IsolationViolation
│   └── TenantBoundaryAnalyzer
│
└── cross_tenant_attacks.py    # Attack implementations
    ├── CrossTenantAttacker
    ├── AppIDManipulationAttack
    ├── TenantIDFuzzingAttack
    ├── ResourceIDManipulationAttack
    └── TokenReplayAttack
```

## Attack Vector Details

### 1. App ID Manipulation

Tests if the application validates that the `app_id` in requests matches the `appid` claim in the JWT token.

**Test Locations:**
- Query parameters: `?app_id=...` or `?client_id=...`
- HTTP headers: `X-App-ID` or `X-Client-ID`
- Request body (POST/PUT requests)

**Success Criteria:**
- 200 OK response when using mismatched app_id
- Data returned from different tenant context

### 2. Tenant ID Fuzzing

Enumerates valid tenant IDs through:
- Response timing analysis
- Error message differentiation
- Status code variations
- Response size analysis

**Payloads Generated:**
- Known tenant IDs
- Common GUID patterns
- Sequential GUID variations
- Random GUIDs

### 3. Resource ID Manipulation

Classic IDOR testing across tenant boundaries.

**Test Patterns:**
- `/api/resources/{id}`
- `/api/v1/resources/{id}`
- `/api/data/{id}`
- `/resources/{id}`
- `/api/resource?id={id}`

**Success Criteria:**
- Successful access to another tenant's resources
- Data leakage across tenant boundaries

### 4. Token Replay

Tests if tokens can be replayed across different tenant contexts.

**Test Scenarios:**
- Token from Tenant A → Tenant B endpoints
- Tenant-specific paths with foreign tokens
- Global endpoints with tenant context switching

### 5. Authorization Context

Validates comprehensive tenant isolation:
- Token claim validation (tid, iss, aud)
- Context switching prevention
- Shared resource isolation
- Token-to-tenant binding

## Output Formats

### JSON Report

```json
{
  "test_id": "uuid",
  "start_time": "2024-01-01T00:00:00Z",
  "end_time": "2024-01-01T00:05:00Z",
  "duration_seconds": 300,
  "findings": [
    {
      "finding_id": "uuid",
      "severity": "CRITICAL",
      "vulnerability_type": "cross_tenant_access",
      "title": "Cross-Tenant Data Access via App ID Manipulation",
      "description": "...",
      "evidence": {...},
      "affected_tenants": ["tenant-a", "tenant-b"],
      "attack_vector": "app_id_manipulation",
      "remediation": "...",
      "compliance_impact": ["GDPR Article 32", "SOC 2 CC6.1"]
    }
  ],
  "summary": {
    "total_findings": 5,
    "critical": 2,
    "high": 1,
    "medium": 2,
    "low": 0
  }
}
```

### Markdown Report

```markdown
# IDOR Security Test Report

**Test ID:** `abc-123-def-456`
**Date:** 2024-01-01 00:00:00 UTC
**Duration:** 300.00 seconds

## Summary

- **Total Findings:** 5
- **Critical:** 2
- **High:** 1
- **Medium:** 2

## 🚨 Critical Findings

### Cross-Tenant Data Access via App ID Manipulation

**Severity:** CRITICAL

**Description:** Successfully accessed data from tenant 'Victim Corp'...

**Remediation:**
1. Implement strict tenant context validation
2. Validate app_id matches the token's appid claim
...
```

## Configuration

### TenantCredentials

```python
TenantCredentials(
    tenant_id: str,              # Tenant GUID
    tenant_name: str,            # Friendly name
    access_token: str,           # JWT access token
    app_id: Optional[str],       # Application ID
    resource_ids: List[str],     # Known resource IDs for testing
    api_base_url: Optional[str], # Tenant-specific API URL
    user_id: Optional[str],      # User object ID
    metadata: Dict[str, Any]     # Additional metadata
)
```

### IDORTester Options

```python
IDORTester(
    tenant_credentials: List[TenantCredentials],
    api_base_url: str,
    timeout: float = 30.0,           # Request timeout
    rate_limit: float = 10.0,        # Requests per second
    verify_ssl: bool = True,         # SSL verification
    custom_headers: Optional[Dict]   # Additional headers
)
```

## Best Practices

### 1. Authorization

⚠️ **CRITICAL**: Only test applications you own or have explicit written permission to test.

### 2. Rate Limiting

- Use appropriate rate limits to avoid DoS
- Start with low rates (1-5 req/sec)
- Monitor target application health

### 3. Test Data

- Use dedicated test tenants
- Avoid production data
- Use synthetic test resources

### 4. Evidence Handling

- Sanitize sensitive data in reports
- Store reports securely
- Follow data protection regulations

### 5. Responsible Disclosure

- Follow responsible disclosure practices
- Document all findings thoroughly
- Provide remediation guidance

## Severity Classification

| Severity | Criteria | Example |
|----------|----------|---------|
| **CRITICAL** | Successful cross-tenant data access | Reading another tenant's data |
| **HIGH** | Authorization bypass, weak validation | Tenant enumeration, context switching |
| **MEDIUM** | Configuration issues, weak boundaries | Missing tenant_id claim |
| **LOW** | Information disclosure | Verbose error messages |
| **INFO** | Best practice violations | Missing security headers |

## Compliance Mapping

Findings are automatically mapped to compliance frameworks:

- **GDPR**: Articles 25, 32 (Security of processing)
- **SOC 2**: CC6.1, CC6.6 (Logical access controls)
- **ISO 27001**: A.9.4.1 (Information access restriction)
- **PCI DSS**: Requirement 7.1 (Access control)
- **HIPAA**: 164.308 (Security management)

## Remediation Patterns

### Prevent App ID Manipulation

```python
# ❌ BAD: Using client-provided app_id
app_id = request.args.get('app_id')
data = get_data_for_app(app_id)

# ✅ GOOD: Extract from validated token
token_data = validate_token(request.headers['Authorization'])
app_id = token_data['appid']
data = get_data_for_app(app_id)
```

### Prevent Resource IDOR

```python
# ❌ BAD: No authorization check
@app.route('/api/resources/<resource_id>')
def get_resource(resource_id):
    return get_resource_by_id(resource_id)

# ✅ GOOD: Tenant-scoped query
@app.route('/api/resources/<resource_id>')
def get_resource(resource_id):
    tenant_id = get_tenant_from_token()
    return get_resource_by_id_and_tenant(resource_id, tenant_id)
```

### Prevent Context Switching

```python
# ❌ BAD: Accept tenant_id from client
tenant_id = request.args.get('tenant_id')
set_tenant_context(tenant_id)

# ✅ GOOD: Extract from token only
token_data = validate_token(request.headers['Authorization'])
tenant_id = token_data['tid']
set_tenant_context(tenant_id)
```

## Performance

- **Async Architecture**: High-throughput testing with asyncio
- **Rate Limiting**: Configurable to prevent target overload
- **Batch Processing**: Test multiple tenants concurrently
- **Efficient Caching**: Token analysis results cached

Typical performance:
- 2 tenants: ~30 seconds
- 5 tenants: ~2 minutes
- 10 tenants: ~5 minutes

## Examples

See [examples/idor_testing_example.py](../examples/idor_testing_example.py) for comprehensive examples:

1. Full IDOR test suite
2. Focused tenant isolation testing
3. Individual attack vector testing
4. Batch testing multiple tenants

## Troubleshooting

### Import Errors

```python
# Ensure you're importing from the correct module
from src.idor_tester import IDORTester
# NOT: from idor_tester import IDORTester
```

### SSL Verification

```python
# Disable SSL verification for testing (not recommended for production)
tester = IDORTester(..., verify_ssl=False)
```

### Rate Limit Errors

```python
# Reduce rate limit if getting 429 responses
tester = IDORTester(..., rate_limit=1.0)  # 1 request per second
```

## Contributing

When adding new attack vectors:

1. Extend `BaseAttack` class in `cross_tenant_attacks.py`
2. Implement `execute()` method
3. Return `AttackResult` with evidence
4. Add test case to `IDORTester`
5. Update documentation

## Related Modules

- `token_analyzer.py`: JWT token inspection
- `token_validator.py`: Token validation checks
- `http_client.py`: HTTP client with retry/rate limiting
- `patterns.py`: Detection patterns for Entra ID

## References

- [OWASP: Insecure Direct Object References](https://owasp.org/www-project-top-ten/2017/A5_2017-Broken_Access_Control)
- [Microsoft: Multi-tenant SaaS patterns](https://docs.microsoft.com/en-us/azure/architecture/guide/multitenant/)
- [NIST: Access Control](https://csrc.nist.gov/glossary/term/access_control)

## License

MIT License - See LICENSE file for details

## Disclaimer

This tool is for authorized security testing only. Unauthorized use may be illegal. Always obtain explicit permission before testing any system you do not own.
