# Entra ID Security Testing Framework - Design Document

## Overview
A comprehensive security testing tool for identifying and analyzing Microsoft Entra ID authentication implementation vulnerabilities at scale.

## Security Testing Focus Areas

### 1. Common Vulnerabilities in Entra ID Implementations
- **Excessive Permissions**: Default offline_access, broad scopes
- **App ID Exposure**: Unnecessary client_id leakage
- **IDOR in Cloud**: Tenant isolation bypass via app_id manipulation
- **Token Misuse**: Weak validation of issuer, audience, tenant context
- **OAuth Flow Issues**: Improper state validation, token replay
- **Cross-Tenant Attacks**: Using tokens outside intended context

## Architecture

### Core Modules

#### 1. Discovery Engine
**Purpose**: Identify Entra ID-protected applications at scale

**Detection Patterns**:
```
URL Patterns:
- /api/auth/login
- /api/auth/callback
- /api/auth/logout
- /.auth/*
- /oauth2/authorize
- /oauth2/token
- /oauth2/setup-auth
- /.well-known/openid-configuration
- /saml2/acs
- /metadata

Header Signatures:
- WWW-Authenticate: Bearer realm="..."
- Location: login.microsoftonline.com
- Set-Cookie: .AspNet.Correlation.*

Response Body Indicators:
- "login.microsoftonline.com"
- "authorization_endpoint"
- "tenant_id"
- "client_id"
```

**Capabilities**:
- Bulk URL scanning from lists
- Subdomain enumeration integration
- Passive reconnaissance (certificate transparency, DNS)
- Active probing with minimal footprint

#### 2. Endpoint Fingerprinting
**Purpose**: Classify authentication mechanisms

**Detection Logic**:
```python
Authentication Types:
- SAML 2.0 (Enterprise apps)
- OAuth 2.0 / OIDC (Modern apps)
- Hybrid implementations

Configuration Extraction:
- SAML_ENTRY_POINT
- SAML_ISSUER
- SAML_CALLBACK_URL
- OAuth authorize/token endpoints
- Tenant ID from metadata
- Client ID from requests
```

#### 3. Token Validation Analyzer
**Purpose**: Identify weak token validation

**Test Cases**:
```
✓ Issuer (iss) validation
✓ Audience (aud) validation  
✓ Tenant ID (tid) scope enforcement
✓ Token signature verification
✓ Expiration (exp) enforcement
✓ nbf (not before) checks
✓ Algorithm confusion (alg header)
✓ None algorithm acceptance
```

#### 4. Permission Enumeration
**Purpose**: Identify excessive permissions

**Checks**:
```
- offline_access granted unnecessarily
- User.Read.All vs User.Read
- Directory.Read.All exposure
- Application vs Delegated permissions
- Admin consent requirements bypassed
```

#### 5. Tenant Isolation Testing (IDOR)
**Purpose**: Test cross-tenant data access

**Attack Vectors**:
```
1. App ID Manipulation
   - Submit valid app_id from Tenant A with access token from Tenant B
   - Check if data leaks across tenant boundaries

2. Tenant ID Fuzzing
   - Enumerate valid tenant IDs (GUIDs)
   - Test tenant context switching in API calls

3. Resource ID Manipulation
   - Use resource IDs from different tenants
   - Test authorization context enforcement

4. Token Replay Across Tenants
   - Obtain token for Tenant A
   - Replay against Tenant B endpoints
```

#### 6. OAuth Flow Security Tests
**Purpose**: Identify OAuth implementation weaknesses

**Test Cases**:
```
1. State Parameter
   - Missing state validation
   - Predictable state values
   - State reuse

2. Redirect URI Validation
   - Open redirects
   - Subdomain takeover potential
   - Wildcard matching issues

3. PKCE Implementation
   - Missing PKCE in public clients
   - Weak code_verifier generation
   - code_challenge method downgrade

4. Token Endpoint Security
   - Client secret exposure
   - Client authentication bypass
   - Token endpoint CORS misconfiguration
```

#### 7. Fuzzing Payloads Library
**Purpose**: 30 attack vectors for comprehensive testing

**Payload Categories**:

**A. Token Manipulation (10 vectors)**
```
1. Modified 'tid' (tenant ID) claim
2. Modified 'aud' (audience) claim
3. Modified 'iss' (issuer) claim
4. Removed signature
5. Changed algorithm to 'none'
6. Extended 'exp' (expiration)
7. Admin role injection in roles claim
8. Scope elevation (User.Read → User.Read.All)
9. Cross-tenant token reuse
10. Expired token replay
```

**B. Endpoint Fuzzing (10 vectors)**
```
11. /../ path traversal in callback URLs
12. Open redirect via redirect_uri
13. XSS in state parameter
14. CSRF via missing state
15. SQL injection in custom claims
16. SSRF via tenant ID
17. XXE in SAML responses
18. Parameter pollution (multiple tenant_id)
19. HTTP verb tampering
20. Content-type confusion attacks
```

**C. Business Logic (10 vectors)**
```
21. App ID enumeration (valid GUIDs)
22. Tenant ID enumeration
23. User enumeration via login errors
24. Resource ID guessing
25. Multi-tenant app consent phishing
26. Consent grant elevation
27. Refresh token theft/replay
28. Token exchange abuse
29. Client credential misuse
30. Delegated permission escalation
```

#### 8. Tenant Context Extraction
**Purpose**: Gather full tenant information

**Extraction Methods**:
```python
From OpenID Configuration:
- /.well-known/openid-configuration
- Extract: issuer, tenant_id, endpoints

From Tokens:
- Decode JWT without verification
- Extract: tid, oid, upn, app_id, roles, scp

From API Responses:
- Graph API errors
- Custom API metadata
- Error messages leaking tenant info

From DNS/Certificates:
- Subdomain patterns
- SSL certificate SANs
- Azure service endpoints
```

#### 9. Reporting Engine
**Purpose**: Structured vulnerability reporting

**Output Formats**:
- JSON (machine-readable)
- Markdown (human-readable)
- HTML dashboard
- CSV for spreadsheet analysis

**Severity Classification**:
```
CRITICAL: Cross-tenant data access, token forgery
HIGH: Token validation bypass, excessive permissions
MEDIUM: Information disclosure, weak OAuth implementation
LOW: Best practice violations, fingerprinting
INFO: Configuration details, endpoints discovered
```

## Technology Stack

### Option 1: Python (Recommended)
```
Pros:
+ Rich security library ecosystem
+ httpx/requests for HTTP
+ PyJWT for token manipulation
+ Fast development
+ Excellent for automation/scripting

Libraries:
- httpx (async HTTP)
- PyJWT (token handling)
- cryptography (crypto ops)
- click (CLI)
- rich (terminal UI)
- asyncio (concurrency)
```

### Option 2: Go
```
Pros:
+ Fast execution
+ Easy distribution (single binary)
+ Great concurrency
+ Low memory footprint

Libraries:
- net/http
- golang-jwt/jwt
- cobra (CLI)
- concurrent workers
```

## Implementation Phases

### Phase 1: Core Framework (Week 1)
- [ ] Project structure
- [ ] Configuration management
- [ ] HTTP client with retry/rate limiting
- [ ] Logging and error handling
- [ ] CLI interface

### Phase 2: Discovery (Week 2)
- [ ] URL pattern matching
- [ ] Endpoint probing
- [ ] Metadata extraction
- [ ] Batch processing

### Phase 3: Token Analysis (Week 3)
- [ ] JWT decoder
- [ ] Validation checks
- [ ] Token manipulation
- [ ] Replay testing

### Phase 4: Attack Vectors (Week 4)
- [ ] IDOR testing
- [ ] OAuth flow tests
- [ ] Fuzzing payloads
- [ ] Tenant isolation tests

### Phase 5: Reporting (Week 5)
- [ ] Structured output
- [ ] Severity scoring
- [ ] Remediation guidance
- [ ] Report generation

## Usage Examples

```bash
# Discovery mode - find Entra ID apps at scale
entra-sec-test discover --urls urls.txt --output discovered.json

# Fingerprint authentication type
entra-sec-test fingerprint --url https://app.example.com

# Full security assessment
entra-sec-test assess --url https://app.example.com --token $TOKEN

# Tenant isolation testing (IDOR)
entra-sec-test idor --app-id <guid> --tenant-a <token> --tenant-b <token>

# Fuzzing mode - all 30 attack vectors
entra-sec-test fuzz --url https://app.example.com --mode aggressive

# Token analysis
entra-sec-test token-analyze --token $JWT_TOKEN

# Batch mode - test multiple targets
entra-sec-test batch --config batch.yaml --parallel 10
```

## Configuration File Example

```yaml
# entra-sec-test.yaml
discovery:
  timeout: 30
  user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
  threads: 10
  rate_limit: 100  # requests per second

testing:
  skip_ssl_verify: false
  follow_redirects: true
  max_redirects: 5
  retry_attempts: 3

fuzzing:
  vectors: all  # or specific: [1,2,3,10,21]
  aggressive: false
  delay_between_tests: 1  # seconds

reporting:
  format: json
  severity_filter: medium  # minimum severity to report
  output_file: report.json
  include_raw_responses: false

targets:
  - url: https://app1.example.com
    tenant_id: "optional-guid"
    custom_headers:
      Authorization: "Bearer token"
```

## Security & Ethics

### Responsible Usage
⚠️ **WARNING**: This tool is for authorized security testing only.

**Before using**:
1. Obtain written permission
2. Define scope boundaries
3. Follow responsible disclosure
4. Comply with local laws
5. Avoid production disruption

**Do NOT use for**:
- Unauthorized access
- Data exfiltration
- Service disruption
- Malicious purposes

### Legal Considerations
- Only test systems you own or have explicit permission to test
- Follow CFAA, GDPR, and local regulations
- Document authorization
- Implement rate limiting to avoid DoS

## Deployment Options

### 1. Local Development
```bash
git clone <repo>
cd entra-security-tester
pip install -r requirements.txt
python -m entra_sec_test --help
```

### 2. Docker Container
```bash
docker build -t entra-sec-test .
docker run -v $(pwd)/config:/config entra-sec-test discover --urls /config/urls.txt
```

### 3. CI/CD Integration
```yaml
# .github/workflows/security-scan.yml
- uses: security/entra-sec-test@v1
  with:
    target: ${{ secrets.TARGET_URL }}
    token: ${{ secrets.TEST_TOKEN }}
```

## Future Enhancements
- Integration with Burp Suite / ZAP
- Machine learning for anomaly detection
- Graph API enumeration module
- Azure AD B2C specific tests
- Managed Identity testing
- Service Principal abuse detection
