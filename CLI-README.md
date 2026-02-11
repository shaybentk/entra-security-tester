# Entra ID Security Tester - CLI Module

Comprehensive command-line interface for security testing Microsoft Entra ID (formerly Azure AD) protected applications.

## Quick Start

### Installation

```bash
# Install dependencies
pip install -r requirements.txt

# Or install in development mode
pip install -e .
```

### Basic Usage

```bash
# Show help
python -m src.entra_sec_test --help

# Discover Entra ID protected apps
python -m src.entra_sec_test discover --urls urls.txt --output discovered.json

# Fingerprint a target
python -m src.entra_sec_test fingerprint --url https://app.example.com

# Full security assessment
python -m src.entra_sec_test assess --url https://app.example.com --token $TOKEN --output report.json

# Analyze a JWT token
python -m src.entra_sec_test token-analyze --token $JWT_TOKEN --validate

# Batch assessment
python -m src.entra_sec_test batch --config batch.yaml --parallel 10
```

## CLI Commands

### 1. `discover` - Find Entra ID Apps at Scale

Scan multiple URLs to identify Entra ID protected applications.

```bash
python -m src.entra_sec_test discover \
  --urls urls.txt \
  --output discovered.json \
  --threads 10 \
  --timeout 30
```

**Options:**
- `--urls`: File containing URLs to scan (one per line)
- `--output`: Output file for results (JSON)
- `--threads`: Number of concurrent threads (default: 10)
- `--timeout`: Request timeout in seconds (default: 30)
- `--no-ssl-verify`: Disable SSL certificate verification

**Example urls.txt:**
```
https://app1.example.com
https://app2.example.com
https://portal.contoso.com
```

**Output format:**
```json
{
  "timestamp": "2024-01-15T10:30:00Z",
  "total_scanned": 100,
  "entra_apps_found": 45,
  "apps": [
    {
      "url": "https://app1.example.com",
      "auth_type": "OIDC",
      "confidence": "HIGH",
      "tenant_id": "12345678-1234-1234-1234-123456789abc",
      "endpoints": {...}
    }
  ]
}
```

### 2. `fingerprint` - Identify Authentication Type

Analyze a single target to determine authentication mechanism.

```bash
python -m src.entra_sec_test fingerprint \
  --url https://app.example.com \
  --output fingerprint.json \
  --verbose
```

**Options:**
- `--url`: Target URL to fingerprint
- `--output`: Output file for results (optional)
- `--verbose`: Show detailed information

### 3. `assess` - Comprehensive Security Assessment

Perform full security assessment including discovery, token analysis, and validation.

```bash
python -m src.entra_sec_test assess \
  --url https://app.example.com \
  --token $JWT_TOKEN \
  --output assessment.json \
  --format json
```

**Options:**
- `--url`: Target URL to assess
- `--token`: JWT token for analysis (optional)
- `--output`: Output file path
- `--format`: Output format (json, markdown, html, csv)

**Output includes:**
- Discovery results
- Token analysis (if provided)
- Token validation checks
- Security findings by severity
- Recommendations

### 4. `idor` - Tenant Isolation Testing

Test for IDOR vulnerabilities (cross-tenant data access).

```bash
python -m src.entra_sec_test idor \
  --app-id "12345678-1234-1234-1234-123456789abc" \
  --tenant-a $TOKEN_TENANT_A \
  --tenant-b $TOKEN_TENANT_B \
  --endpoints endpoints.txt \
  --output idor-results.json
```

**Options:**
- `--app-id`: Application ID to test
- `--tenant-a`: JWT token from tenant A
- `--tenant-b`: JWT token from tenant B
- `--endpoints`: File with endpoints to test (optional)
- `--output`: Output file for results

### 5. `fuzz` - Run Fuzzing Payloads

Execute fuzzing payloads against target application.

```bash
python -m src.entra_sec_test fuzz \
  --url https://app.example.com \
  --token $JWT_TOKEN \
  --mode aggressive \
  --vectors "1,2,3,10,21" \
  --delay 1.0 \
  --output fuzzing-results.json
```

**Options:**
- `--url`: Target URL
- `--token`: JWT token (optional)
- `--mode`: Fuzzing mode (normal, aggressive)
- `--vectors`: Comma-separated vector IDs or "all"
- `--categories`: Comma-separated categories (token, endpoint, business_logic)
- `--delay`: Delay between tests in seconds
- `--output`: Output file

### 6. `token-analyze` - Analyze JWT Tokens

Decode and analyze JWT token structure, claims, and security.

```bash
python -m src.entra_sec_test token-analyze \
  --token $JWT_TOKEN \
  --output analysis.json \
  --validate \
  --show-raw
```

**Options:**
- `--token`: JWT token to analyze
- `--output`: Output file (optional)
- `--validate`: Also perform validation checks
- `--show-raw`: Show raw token data

**Displays:**
- Token type (access, ID, refresh)
- Header (algorithm, key ID)
- Claims (issuer, audience, subject, etc.)
- Tenant context (tenant ID, app ID, roles, scopes)
- Security findings
- Expiration status

### 7. `batch` - Test Multiple Targets

Batch assessment of multiple targets from configuration file.

```bash
python -m src.entra_sec_test batch \
  --config batch.yaml \
  --parallel 10 \
  --output-dir ./results \
  --format json
```

**Options:**
- `--config`: Path to batch configuration YAML file
- `--parallel`: Number of parallel assessments (default: 10)
- `--output-dir`: Directory for results (default: ./results)
- `--format`: Output format (json, markdown, html, csv)

### 8. `init-config` - Create Example Configuration

Generate an example configuration file.

```bash
python -m src.entra_sec_test init-config --output entra-sec-test.yaml
```

## Configuration File

The tool supports YAML configuration files for complex testing scenarios.

### Example Configuration

```yaml
# entra-sec-test.yaml

discovery:
  timeout: 30
  user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
  threads: 10
  rate_limit: 100
  verify_ssl: true

testing:
  skip_ssl_verify: false
  follow_redirects: true
  max_redirects: 5
  retry_attempts: 3
  timeout: 30

fuzzing:
  vectors: all  # or [1, 2, 3, 10, 21]
  aggressive: false
  delay_between_tests: 1.0
  parallel_requests: 5
  severity_threshold: MEDIUM

validation:
  verify_signature: true
  verify_issuer: true
  verify_audience: true
  verify_expiration: true
  verify_tenant_id: true
  allowed_algorithms:
    - RS256
    - RS384
    - RS512
  expected_issuers:
    - https://login.microsoftonline.com/{tenant_id}/v2.0
  expected_audiences:
    - api://my-app-id

reporting:
  format: json
  severity_filter: MEDIUM
  output_file: report.json
  include_raw_responses: false
  include_recommendations: true

logging:
  level: INFO
  console: true
  file: entra-sec-test.log

batch:
  parallel: 10
  fail_on_error: false
  output_dir: ./results
  combine_results: true

targets:
  - url: https://app1.example.com
    name: "Production App 1"
    tenant_id: "12345678-1234-1234-1234-123456789abc"
    token: "${TOKEN_APP1}"
    enabled: true
  
  - url: https://app2.example.com
    name: "Production App 2"
    enabled: true
  
  - url: https://staging.example.com
    name: "Staging Environment"
    enabled: false
    skip_tests:
      - fuzzing
      - idor
```

### Using Configuration

```bash
# Load configuration file
python -m src.entra_sec_test --config custom.yaml assess --url https://app.example.com

# Batch mode uses targets from config
python -m src.entra_sec_test batch --config batch.yaml
```

### Environment Variables

Configuration can be overridden with environment variables:

- `ENTRA_SEC_TEST_CONFIG`: Path to config file
- `ENTRA_SEC_TEST_TIMEOUT`: Request timeout
- `ENTRA_SEC_TEST_THREADS`: Number of threads
- `ENTRA_SEC_TEST_LOG_LEVEL`: Logging level (DEBUG, INFO, WARNING, ERROR)
- `ENTRA_SEC_TEST_VERIFY_SSL`: SSL verification (true/false)

Example:
```bash
export ENTRA_SEC_TEST_LOG_LEVEL=DEBUG
export ENTRA_SEC_TEST_THREADS=20
python -m src.entra_sec_test discover --urls urls.txt --output results.json
```

## Global Options

Available for all commands:

```bash
python -m src.entra_sec_test [OPTIONS] COMMAND [COMMAND_OPTIONS]

Global Options:
  -v, --version          Show version
  -c, --config PATH      Configuration file path
  --log-level LEVEL      Logging level (DEBUG, INFO, WARNING, ERROR)
  --log-file PATH        Log file path
  --no-banner            Suppress banner output
  --no-color             Disable colored output
```

## Output Formats

### JSON Format

Machine-readable format, ideal for automation and further processing.

```bash
python -m src.entra_sec_test assess --url https://app.example.com --format json
```

### Markdown Format

Human-readable format with structured sections.

```bash
python -m src.entra_sec_test assess --url https://app.example.com --format markdown
```

### HTML Format

Interactive HTML report with styling.

```bash
python -m src.entra_sec_test assess --url https://app.example.com --format html
```

### CSV Format

Spreadsheet-compatible format for analysis in Excel or similar tools.

```bash
python -m src.entra_sec_test assess --url https://app.example.com --format csv
```

## Examples

### Example 1: Quick Security Scan

```bash
# Discover Entra ID apps
python -m src.entra_sec_test discover --urls targets.txt --output discovered.json

# Assess each discovered app
for url in $(jq -r '.apps[].url' discovered.json); do
  python -m src.entra_sec_test assess --url "$url" --output "results/${url//\//_}.json"
done
```

### Example 2: Token Analysis Workflow

```bash
# Get token (example - your method may vary)
TOKEN=$(az account get-access-token --resource api://my-app-id --query accessToken -o tsv)

# Analyze token
python -m src.entra_sec_test token-analyze --token "$TOKEN" --validate --show-raw

# Use token in assessment
python -m src.entra_sec_test assess --url https://app.example.com --token "$TOKEN" --output report.json
```

### Example 3: Batch Testing

```bash
# Create configuration
python -m src.entra_sec_test init-config --output test-config.yaml

# Edit configuration (add your targets)
vim test-config.yaml

# Run batch assessment
python -m src.entra_sec_test batch --config test-config.yaml --parallel 5 --output-dir ./batch-results
```

### Example 4: CI/CD Integration

```bash
#!/bin/bash
# security-test.sh - Run in CI/CD pipeline

set -e

echo "Running Entra ID security tests..."

# Run assessment
python -m src.entra_sec_test assess \
  --url "$TARGET_URL" \
  --token "$TEST_TOKEN" \
  --output security-report.json \
  --format json

# Check for critical findings
CRITICAL_COUNT=$(jq '.critical_findings' security-report.json)

if [ "$CRITICAL_COUNT" -gt 0 ]; then
  echo "❌ Critical security findings detected!"
  exit 1
fi

echo "✅ Security tests passed"
```

## Security & Ethics

⚠️ **WARNING**: This tool is for AUTHORIZED security testing only!

### Before using:
1. ✅ Obtain written permission from system owners
2. ✅ Define clear scope boundaries
3. ✅ Follow responsible disclosure practices
4. ✅ Comply with local laws (CFAA, GDPR, etc.)
5. ✅ Avoid production system disruption

### Do NOT use for:
- ❌ Unauthorized access attempts
- ❌ Data exfiltration
- ❌ Service disruption (DoS/DDoS)
- ❌ Any malicious purposes

**Unauthorized access to computer systems is illegal.**

## Troubleshooting

### Common Issues

**Issue: Module not found errors**
```bash
# Solution: Install dependencies
pip install -r requirements.txt
```

**Issue: SSL certificate verification errors**
```bash
# Solution: Use --no-ssl-verify flag (only for testing!)
python -m src.entra_sec_test discover --urls urls.txt --no-ssl-verify --output results.json
```

**Issue: Rate limiting or timeouts**
```bash
# Solution: Adjust timeout and threads
python -m src.entra_sec_test discover --urls urls.txt --timeout 60 --threads 5
```

**Issue: Token expired**
```bash
# Solution: Refresh your token before testing
TOKEN=$(az account get-access-token --query accessToken -o tsv)
python -m src.entra_sec_test assess --url https://app.example.com --token "$TOKEN"
```

### Enable Debug Logging

```bash
python -m src.entra_sec_test --log-level DEBUG --log-file debug.log assess --url https://app.example.com
```

## Architecture

The CLI orchestrates multiple modules:

- **config.py**: Configuration management (YAML, environment variables)
- **orchestrator.py**: Workflow orchestration across modules
- **discovery.py**: Entra ID app discovery engine
- **token_analyzer.py**: JWT token analysis
- **token_validator.py**: Token validation checks
- **fuzzing/**: Fuzzing payloads and execution
- **http_client.py**: Async HTTP client with retry logic

## Contributing

Contributions welcome! Please ensure:
- Code follows existing patterns
- Type hints are included
- Docstrings are comprehensive
- Tests are added for new features

## License

MIT License - See LICENSE file for details

## Support

For issues, questions, or contributions:
- GitHub Issues: [project-url]/issues
- Documentation: [project-url]/docs

---

**Remember: Only test systems you own or have explicit permission to test.**
