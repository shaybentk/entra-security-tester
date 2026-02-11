# Entra ID Security Testing - Fuzzing Library

A comprehensive fuzzing library for testing Microsoft Entra ID authentication implementations. This library provides 30 attack vectors organized in 3 categories to identify common security vulnerabilities.

## 📋 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Attack Vectors](#attack-vectors)
- [Architecture](#architecture)
- [Usage Examples](#usage-examples)
- [API Reference](#api-reference)
- [Security & Ethics](#security--ethics)
- [Contributing](#contributing)

## 🎯 Overview

This fuzzing library implements 30 attack vectors targeting common vulnerabilities in Entra ID (formerly Azure AD) implementations:

- **Token Manipulation (Vectors 1-10)**: JWT token validation vulnerabilities
- **Endpoint Fuzzing (Vectors 11-20)**: OAuth/OIDC flow and SAML vulnerabilities
- **Business Logic (Vectors 21-30)**: Multi-tenant and permission vulnerabilities

## ✨ Features

- **30 Comprehensive Attack Vectors**: Covering token manipulation, endpoint fuzzing, and business logic
- **Production-Ready Code**: Type hints, comprehensive docstrings, error handling
- **Async Execution**: High-performance async HTTP requests with rate limiting
- **Vulnerability Detection**: Intelligent analysis of responses to detect exploits
- **Flexible Configuration**: Customizable execution parameters and filtering
- **Evidence Collection**: Detailed capture of request/response data
- **Severity Classification**: CRITICAL, HIGH, MEDIUM, LOW, INFO
- **Export Capabilities**: JSON export for integration with other tools

## 📦 Installation

### Requirements

```bash
Python 3.8+
httpx >= 0.24.0
```

### Install Dependencies

```bash
pip install httpx
```

### Project Structure

```
src/fuzzing/
├── __init__.py         # Package initialization
├── payloads.py         # 30 attack vector payload generators
├── executor.py         # Async execution engine
├── detectors.py        # Vulnerability detection logic
├── examples.py         # Usage examples
└── README.md          # This file
```

## 🚀 Quick Start

### Basic Usage

```python
import asyncio
from fuzzing.payloads import generate_all_payloads
from fuzzing.executor import FuzzingExecutor, ExecutionConfig
from fuzzing.detectors import VulnerabilityDetector

async def basic_fuzzing():
    # 1. Generate all 30 attack vectors
    target_url = "https://your-app.example.com/api"
    token = "your.jwt.token"  # Optional
    
    payloads = generate_all_payloads(
        target_url=target_url,
        original_token=token
    )
    
    # 2. Configure execution
    config = ExecutionConfig(
        timeout=30,
        rate_limit=10,
        severity_threshold="high"  # Test only high/critical
    )
    
    # 3. Execute fuzzing campaign
    executor = FuzzingExecutor(config)
    results = await executor.execute_all(payloads, target_url)
    
    # 4. Detect vulnerabilities
    detector = VulnerabilityDetector()
    detections = detector.detect_all(results)
    
    # 5. Get critical findings
    critical = detector.get_critical_findings(min_confidence=0.7)
    
    print(f"Found {len(critical)} critical vulnerabilities")
    for finding in critical:
        print(f"  - {finding.vulnerability_type.value}")
        print(f"    Impact: {finding.impact}")
        print(f"    Remediation: {finding.remediation}")

asyncio.run(basic_fuzzing())
```

## 🎯 Attack Vectors

### Token Manipulation (Vectors 1-10)

| Vector | Name | Severity | Description |
|--------|------|----------|-------------|
| 1 | Modified Tenant ID | CRITICAL | Tests tenant isolation bypass |
| 2 | Modified Audience | HIGH | Tests audience validation |
| 3 | Modified Issuer | CRITICAL | Tests issuer validation |
| 4 | Removed Signature | CRITICAL | Tests signature verification |
| 5 | Algorithm None | CRITICAL | Tests algorithm confusion |
| 6 | Extended Expiration | HIGH | Tests expiration validation |
| 7 | Admin Role Injection | CRITICAL | Tests role-based authorization |
| 8 | Scope Elevation | HIGH | Tests OAuth scope validation |
| 9 | Cross-Tenant Reuse | CRITICAL | Tests tenant context enforcement |
| 10 | Expired Token Replay | MEDIUM | Tests token expiration |

### Endpoint Fuzzing (Vectors 11-20)

| Vector | Name | Severity | Description |
|--------|------|----------|-------------|
| 11 | Path Traversal | HIGH | Tests directory traversal in callbacks |
| 12 | Open Redirect | MEDIUM | Tests redirect URI validation |
| 13 | XSS in State | MEDIUM | Tests state parameter sanitization |
| 14 | CSRF Missing State | HIGH | Tests CSRF protection |
| 15 | SQL Injection | CRITICAL | Tests input sanitization |
| 16 | SSRF | HIGH | Tests server-side request forgery |
| 17 | XXE in SAML | CRITICAL | Tests XML parsing security |
| 18 | Parameter Pollution | MEDIUM | Tests duplicate parameter handling |
| 19 | HTTP Verb Tampering | MEDIUM | Tests method-based authorization |
| 20 | Content-Type Confusion | MEDIUM | Tests parser consistency |

### Business Logic (Vectors 21-30)

| Vector | Name | Severity | Description |
|--------|------|----------|-------------|
| 21 | App ID Enumeration | LOW | Tests application discovery |
| 22 | Tenant Enumeration | LOW | Tests tenant discovery |
| 23 | User Enumeration | LOW | Tests user discovery |
| 24 | Resource ID Guessing | HIGH | Tests IDOR vulnerabilities |
| 25 | Consent Phishing | HIGH | Tests consent flow security |
| 26 | Consent Grant Elevation | MEDIUM | Tests permission escalation |
| 27 | Refresh Token Theft | HIGH | Tests token security |
| 28 | Token Exchange Abuse | HIGH | Tests OBO flow security |
| 29 | Client Credential Misuse | CRITICAL | Tests service principal security |
| 30 | Permission Escalation | HIGH | Tests delegated permissions |

## 🏗️ Architecture

### Component Overview

```
┌─────────────────────────────────────────────────────────┐
│                    Fuzzing Library                       │
├─────────────────────────────────────────────────────────┤
│                                                          │
│  ┌────────────────┐  ┌────────────────┐  ┌───────────┐ │
│  │   Payloads     │→ │   Executor     │→ │ Detectors │ │
│  │   Generator    │  │   (Async HTTP) │  │  (Analysis)│ │
│  └────────────────┘  └────────────────┘  └───────────┘ │
│         │                    │                   │       │
│         ↓                    ↓                   ↓       │
│  30 Attack Vectors   ExecutionResults   Detections     │
│                                                          │
└─────────────────────────────────────────────────────────┘
```

### Key Classes

#### 1. PayloadGenerator (payloads.py)

Generates attack payloads for each vector.

```python
from fuzzing.payloads import TokenManipulationPayloads

generator = TokenManipulationPayloads(
    target_url="https://api.example.com",
    original_token="your.jwt.token"
)

# Generate all token manipulation payloads (vectors 1-10)
payloads = generator.generate_all()

# Or generate specific vectors
payload = generator.vector_1_modified_tid()
```

#### 2. FuzzingExecutor (executor.py)

Executes payloads with async HTTP requests.

```python
from fuzzing.executor import FuzzingExecutor, ExecutionConfig

config = ExecutionConfig(
    timeout=30,
    max_retries=3,
    rate_limit=10,
    parallel_requests=5,
    severity_threshold="high",
    vector_ids=[1, 2, 3, 4, 5]  # Test specific vectors
)

executor = FuzzingExecutor(config)
results = await executor.execute_all(payloads, target_url)
```

#### 3. VulnerabilityDetector (detectors.py)

Analyzes execution results to detect vulnerabilities.

```python
from fuzzing.detectors import VulnerabilityDetector

detector = VulnerabilityDetector()
detections = detector.detect_all(execution_results)

# Get summary
summary = detector.get_vulnerability_summary()
print(f"Detected: {summary['vulnerabilities_detected']}")

# Get critical findings
critical = detector.get_critical_findings(min_confidence=0.7)
```

## 📚 Usage Examples

### Example 1: Test Specific Category

```python
from fuzzing.payloads import TokenManipulationPayloads

# Test only token manipulation vectors
generator = TokenManipulationPayloads(
    target_url="https://api.example.com",
    original_token="your.jwt.token"
)

payloads = generator.generate_all()  # Vectors 1-10

# Execute and detect...
```

### Example 2: Custom Configuration

```python
config = ExecutionConfig(
    timeout=30,
    rate_limit=5,
    delay_between_tests=1.0,
    parallel_requests=3,
    verify_ssl=False,  # For testing only!
    severity_threshold="critical",
    categories=["Token Manipulation"],
    custom_headers={
        "X-Api-Key": "your-api-key"
    }
)
```

### Example 3: Export Results

```python
import json

# Export payloads
payloads_dict = [p.to_dict() for p in payloads]
with open('payloads.json', 'w') as f:
    json.dump(payloads_dict, f, indent=2)

# Export detections
detections_dict = [d.to_dict() for d in detections]
with open('detections.json', 'w') as f:
    json.dump(detections_dict, f, indent=2)
```

### Example 4: Progress Tracking

```python
def progress_callback(current, total):
    percentage = (current / total) * 100
    print(f"Progress: {current}/{total} ({percentage:.1f}%)")

results = await executor.execute_all(
    payloads,
    target_url,
    progress_callback=progress_callback
)
```

### Example 5: Filter by Severity

```python
from fuzzing.payloads import Severity

# Filter critical payloads only
critical_payloads = [
    p for p in payloads 
    if p.severity == Severity.CRITICAL
]

print(f"Testing {len(critical_payloads)} critical vectors")
```

### Example 6: Targeted Testing

```python
# Test specific vulnerability types
token_gen = TokenManipulationPayloads(target_url, token)

critical_tests = [
    token_gen.vector_4_removed_signature(),      # Signature bypass
    token_gen.vector_5_algorithm_none(),         # Algorithm confusion
    token_gen.vector_1_modified_tid(),           # Tenant isolation
]

# Execute only these tests
config = ExecutionConfig(
    vector_ids=[p.vector_id for p in critical_tests]
)
```

## 📖 API Reference

### PayloadResult

```python
@dataclass
class PayloadResult:
    vector_id: int                      # 1-30
    name: str                           # Attack vector name
    description: str                    # Detailed description
    severity: Severity                  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    payload: Dict[str, Any]            # Attack payload data
    expected_vulnerable_behavior: str   # What to look for
    remediation: str                    # How to fix
    category: str                       # Token/Endpoint/Business Logic
    custom_params: Dict[str, Any]      # Custom parameters
```

### ExecutionConfig

```python
@dataclass
class ExecutionConfig:
    # Connection
    timeout: int = 30
    max_retries: int = 3
    verify_ssl: bool = True
    
    # Rate limiting
    rate_limit: int = 10
    delay_between_tests: float = 0.1
    
    # Execution
    parallel_requests: int = 5
    fail_fast: bool = False
    
    # Filtering
    vector_ids: Optional[List[int]] = None
    categories: Optional[List[str]] = None
    severity_threshold: Optional[str] = None
    
    # Headers
    custom_headers: Dict[str, str] = field(default_factory=dict)
```

### DetectionResult

```python
@dataclass
class DetectionResult:
    vector_id: int
    vulnerability_type: VulnerabilityType
    detected: bool
    confidence: float                   # 0.0 to 1.0
    indicators: List[str]               # Evidence found
    evidence: Dict[str, Any]           # Raw evidence
    description: str                    # What was found
    impact: str                         # Security impact
    remediation: str                    # How to fix
    timestamp: datetime
```

## 🔒 Security & Ethics

### ⚠️ CRITICAL WARNINGS

**This tool is for authorized security testing ONLY.**

### Before Using

1. ✅ Obtain written authorization
2. ✅ Define clear scope boundaries
3. ✅ Follow responsible disclosure
4. ✅ Comply with local laws (CFAA, GDPR, etc.)
5. ✅ Avoid production disruption

### DO NOT Use For

- ❌ Unauthorized access
- ❌ Data exfiltration
- ❌ Service disruption
- ❌ Malicious purposes

### Responsible Testing

```python
# Good: Test your own application
config = ExecutionConfig(
    rate_limit=5,           # Gentle rate limiting
    delay_between_tests=1.0  # Respect target servers
)

# Bad: Aggressive testing
# config = ExecutionConfig(
#     rate_limit=1000,      # DON'T DO THIS
#     parallel_requests=100  # DON'T DO THIS
# )
```

### Legal Considerations

- Only test systems you own or have explicit permission to test
- Document all authorization
- Implement rate limiting to avoid DoS
- Follow responsible disclosure timelines
- Respect bug bounty program rules

## 🧪 Testing

### Run Examples

```bash
cd src/fuzzing
python examples.py
```

### Unit Tests (coming soon)

```bash
pytest tests/
```

## 📊 Output Examples

### Payload Generation

```json
{
  "vector_id": 1,
  "name": "Modified Tenant ID (tid) Claim",
  "description": "Modifies the tenant ID claim to test cross-tenant isolation",
  "severity": "critical",
  "category": "Token Manipulation",
  "payload": {
    "token": "eyJhbGc...",
    "original_tid": "tenant-a",
    "modified_tid": "tenant-b"
  },
  "expected_vulnerable_behavior": "Application accepts the token and grants access...",
  "remediation": "1. Always validate the 'tid' claim matches expected tenant\n2. Verify token issuer..."
}
```

### Detection Result

```json
{
  "vector_id": 1,
  "vulnerability_type": "tenant_isolation_bypass",
  "detected": true,
  "confidence": 0.8,
  "indicators": [
    "Request accepted with modified tenant ID",
    "Tenant data present in response"
  ],
  "impact": "Cross-tenant data access, tenant isolation breach",
  "remediation": "Validate 'tid' claim against expected tenant..."
}
```

## 🤝 Contributing

Contributions welcome! Please:

1. Follow existing code style
2. Add comprehensive docstrings
3. Include type hints
4. Add examples for new vectors
5. Update this README

## 📝 License

See project root LICENSE file.

## 🔗 Resources

- [Entra ID Documentation](https://learn.microsoft.com/en-us/azure/active-directory/)
- [OAuth 2.0 Security Best Practices](https://tools.ietf.org/html/rfc6749)
- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

## 📧 Contact

For security issues, please practice responsible disclosure.

---

**Version**: 1.0.0  
**Last Updated**: 2026-02-09  
**Status**: Production Ready
