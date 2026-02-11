# Entra ID Security Tester - Quick Start Guide

Get up and running with the Entra ID Security Tester in 5 minutes!

## 1. Installation (2 minutes)

### Clone or Navigate to the Project

```bash
cd entra-security-tester
```

### Install Dependencies

```bash
# Using pip
pip install -r requirements.txt

# Or install the package in development mode
pip install -e .
```

### Verify Installation

```bash
# Run with Python module syntax
python -m src.entra_sec_test --version

# Or if installed via setup.py
entra-sec-test --version
```

You should see: `entra-sec-test 1.0.0`

## 2. Your First Security Test (3 minutes)

### Option A: Discover Entra ID Apps

Create a file with URLs to scan:

```bash
# Create urls.txt
cat > urls.txt << EOF
https://portal.azure.com
https://admin.microsoft.com
https://myapp.example.com
EOF

# Run discovery
python -m src.entra_sec_test discover \
  --urls urls.txt \
  --output discovered.json
```

### Option B: Analyze a JWT Token

Get a token and analyze it:

```bash
# Example: Get Azure AD token (requires Azure CLI)
TOKEN=$(az account get-access-token --query accessToken -o tsv)

# Analyze the token
python -m src.entra_sec_test token-analyze \
  --token "$TOKEN" \
  --validate \
  --show-raw
```

### Option C: Full Security Assessment

Assess a single application:

```bash
python -m src.entra_sec_test assess \
  --url https://app.example.com \
  --token "$TOKEN" \
  --output assessment.json \
  --format json
```

## 3. View Results

### JSON Results

```bash
# Pretty-print JSON output
cat assessment.json | jq '.'

# Check for critical findings
jq '.critical_findings' assessment.json
```

### Markdown Report

```bash
# Generate markdown report
python -m src.entra_sec_test assess \
  --url https://app.example.com \
  --format markdown \
  --output report.md

# View in terminal
cat report.md
```

## 4. Batch Testing (Advanced)

### Create Configuration

```bash
# Generate example config
python -m src.entra_sec_test init-config --output my-config.yaml

# Edit configuration file
vim my-config.yaml
```

### Run Batch Assessment

```bash
python -m src.entra_sec_test batch \
  --config my-config.yaml \
  --parallel 5 \
  --output-dir ./results
```

## Common Use Cases

### Use Case 1: Token Security Check

**Scenario:** You have a JWT token and want to quickly check for security issues.

```bash
# Quick analysis
python -m src.entra_sec_test token-analyze --token "$TOKEN"

# Detailed analysis with validation
python -m src.entra_sec_test token-analyze \
  --token "$TOKEN" \
  --validate \
  --show-raw \
  --output token-report.json
```

**What it checks:**
- Token expiration
- Signature algorithm
- Tenant ID
- Permissions/scopes
- Security findings

### Use Case 2: Find All Entra ID Apps on Your Network

**Scenario:** You want to discover all applications using Entra ID authentication.

```bash
# Prepare URL list (from subdomain enum, port scan, etc.)
cat > targets.txt << EOF
https://app1.company.com
https://app2.company.com
https://portal.company.com
# ... more URLs
EOF

# Run discovery with 20 threads
python -m src.entra_sec_test discover \
  --urls targets.txt \
  --threads 20 \
  --timeout 30 \
  --output entra-apps.json

# View discovered apps
jq '.apps[] | {url: .url, auth_type: .auth_type, confidence: .confidence}' entra-apps.json
```

### Use Case 3: Comprehensive Security Assessment

**Scenario:** Full security assessment of a production application.

```bash
# Get authentication token
TOKEN=$(az account get-access-token --resource api://your-app-id --query accessToken -o tsv)

# Run comprehensive assessment
python -m src.entra_sec_test assess \
  --url https://yourapp.example.com \
  --token "$TOKEN" \
  --output full-assessment.json \
  --format json

# Generate multiple report formats
python -m src.entra_sec_test assess \
  --url https://yourapp.example.com \
  --token "$TOKEN" \
  --output report.md \
  --format markdown

# Check critical findings
CRITICAL=$(jq '.critical_findings' full-assessment.json)
if [ "$CRITICAL" -gt 0 ]; then
  echo "⚠️  WARNING: $CRITICAL critical findings detected!"
  exit 1
fi
```

### Use Case 4: Test Tenant Isolation (IDOR)

**Scenario:** Test if your multi-tenant app properly isolates tenant data.

```bash
# Get tokens from two different tenants
TOKEN_TENANT_A=$(az account get-access-token --tenant TENANT_A_ID --query accessToken -o tsv)
TOKEN_TENANT_B=$(az account get-access-token --tenant TENANT_B_ID --query accessToken -o tsv)

# Run IDOR test
python -m src.entra_sec_test idor \
  --app-id "your-app-id-guid" \
  --tenant-a "$TOKEN_TENANT_A" \
  --tenant-b "$TOKEN_TENANT_B" \
  --output idor-results.json

# Check for vulnerabilities
jq '.vulnerabilities_found' idor-results.json
```

### Use Case 5: CI/CD Integration

**Scenario:** Integrate security testing into your CI/CD pipeline.

```bash
#!/bin/bash
# security-check.sh

set -e

echo "Running Entra ID security tests..."

# Get token from CI/CD secrets
TOKEN="${CI_TEST_TOKEN}"
TARGET_URL="${CI_TARGET_URL}"

# Run assessment
python -m src.entra_sec_test assess \
  --url "$TARGET_URL" \
  --token "$TOKEN" \
  --output security-report.json \
  --format json \
  --log-level WARNING

# Parse results
CRITICAL=$(jq '.critical_findings' security-report.json)
HIGH=$(jq '.high_findings' security-report.json)

echo "Security scan complete:"
echo "  Critical: $CRITICAL"
echo "  High: $HIGH"

# Fail build if critical issues found
if [ "$CRITICAL" -gt 0 ]; then
  echo "❌ Build failed: Critical security issues detected"
  exit 1
fi

if [ "$HIGH" -gt 5 ]; then
  echo "⚠️  WARNING: Multiple high-severity issues detected"
  exit 1
fi

echo "✅ Security checks passed"
```

## Tips & Best Practices

### 1. Start with Discovery

Always start with discovery mode to identify Entra ID apps before running more intensive tests.

### 2. Use Configuration Files

For repeated testing, use configuration files instead of command-line arguments:

```bash
# Copy example config
cp examples/batch-example.yaml my-tests.yaml

# Edit as needed
vim my-tests.yaml

# Run tests
python -m src.entra_sec_test batch --config my-tests.yaml
```

### 3. Rate Limiting

If testing many targets, use appropriate delays:

```yaml
# In your config file
testing:
  retry_attempts: 3
  timeout: 30

fuzzing:
  delay_between_tests: 2.0  # 2 seconds between tests
```

### 4. Environment Variables

Store sensitive data in environment variables:

```bash
# Set environment variables
export APP1_TOKEN="eyJ0eXAiOiJKV1QiLCJhbGc..."
export APP2_TOKEN="eyJ0eXAiOiJKV1QiLCJhbGc..."

# Reference in config file
targets:
  - url: https://app1.example.com
    token: "${APP1_TOKEN}"
```

### 5. Enable Debug Logging

For troubleshooting:

```bash
python -m src.entra_sec_test \
  --log-level DEBUG \
  --log-file debug.log \
  discover --urls urls.txt --output results.json
```

## Troubleshooting

### Problem: Module not found

```bash
# Solution: Install dependencies
pip install -r requirements.txt
```

### Problem: SSL certificate errors

```bash
# Solution: Use --no-ssl-verify (only for testing!)
python -m src.entra_sec_test discover \
  --urls urls.txt \
  --no-ssl-verify \
  --output results.json
```

### Problem: Rate limiting

```bash
# Solution: Reduce threads and add delays
python -m src.entra_sec_test discover \
  --urls urls.txt \
  --threads 5 \
  --timeout 60 \
  --output results.json
```

### Problem: Token expired

```bash
# Solution: Refresh token before testing
TOKEN=$(az account get-access-token --query accessToken -o tsv)
python -m src.entra_sec_test assess --url https://app.example.com --token "$TOKEN"
```

## Next Steps

1. **Read the CLI README**: `cat CLI-README.md`
2. **Review examples**: `ls examples/`
3. **Create your config**: `python -m src.entra_sec_test init-config`
4. **Join the community**: Check GitHub issues and discussions

## Security Reminder

⚠️ **IMPORTANT**: Only test systems you own or have explicit written permission to test.

Unauthorized access to computer systems is illegal and unethical.

---

**Happy Testing! 🔒**

For more detailed documentation, see [CLI-README.md](CLI-README.md)
