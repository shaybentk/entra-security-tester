# Reporting Engine - Quick Start Guide

Get started with the Entra ID Security Testing reporting engine in 5 minutes.

## Installation

```bash
cd entra-security-tester
pip install -r requirements.txt
```

## 5-Minute Quick Start

### 1. Create Your First Report

```python
from reporting import SecurityReporter, Finding, FindingSeverity, FindingCategory

# Initialize reporter
reporter = SecurityReporter(
    scan_id="my-first-scan",
    target="https://myapp.example.com",
    scan_type="manual"
)

# Create a finding
finding = Finding(
    id="",  # Auto-generated
    title="Missing Token Validation",
    description="Application accepts tokens without proper validation",
    severity=FindingSeverity.HIGH,
    category=FindingCategory.TOKEN_VALIDATION,
    target_url="https://myapp.example.com/api"
)

# Add and generate report
reporter.add_finding(finding)
reporter.finalize()
reporter.save_report("my_first_report.html", format="html")

print("✅ Report generated: my_first_report.html")
```

### 2. Run the Example

```bash
cd src/reporting
python -c "from examples import example_1_basic_usage; example_1_basic_usage()"
```

This generates reports in multiple formats:
- `reports/example1_report.json` - Machine-readable
- `reports/example1_report.md` - Human-readable
- `reports/example1_report.html` - Interactive dashboard
- `reports/example1_report.csv` - Spreadsheet format

### 3. Use the CLI Tool

Generate a sample report:

```bash
cd src/reporting
python cli.py sample -o demo_report.html -f html
```

View the HTML report in your browser!

## Common Use Cases

### Generate Report from Scan Results

```python
from reporting import SecurityReporter, Finding

# Initialize
reporter = SecurityReporter(
    scan_id="prod-scan-001",
    target="https://production-app.example.com",
    scan_type="comprehensive",
    operator="security-team@company.com"
)

# Collect findings from various modules
# ... run discovery, token analysis, fuzzing ...

# Add all findings
reporter.add_module_findings("discovery", discovery_findings)
reporter.add_module_findings("token_validator", token_findings)
reporter.add_module_findings("fuzzing", fuzzing_findings)

# Generate reports
reporter.finalize()
reporter.save_report("full_report.json", format="json")
reporter.save_report("dashboard.html", format="html")

# Also generate executive summary (critical + high only)
reporter.save_report(
    "executive_summary.md",
    format="markdown",
    min_severity=FindingSeverity.HIGH
)
```

### Filter and Generate Custom Reports

```python
# Get only critical findings
critical = reporter.filter_findings(min_severity=FindingSeverity.CRITICAL)
print(f"Critical issues: {len(critical)}")

# Get findings by category
token_issues = reporter.get_findings_by_category(FindingCategory.TOKEN_VALIDATION)

# Generate filtered report
reporter.save_report(
    "critical_only.json",
    format="json",
    min_severity=FindingSeverity.CRITICAL
)
```

### Print Summary to Console

```python
reporter.finalize()
reporter.print_summary()

# Output:
# ============================================================
# Security Scan Report Summary
# ============================================================
# Scan ID: scan-001
# Target: https://app.example.com
# Duration: 45.23 seconds
# Risk Score: 42.5/100
# 
# ============================================================
# Findings by Severity:
# ============================================================
#   🔴 CRITICAL: 2
#   🟠 HIGH:     5
#   🟡 MEDIUM:   8
#   🟢 LOW:      3
#   🔵 INFO:     10
#   ─────────────────────────
#   TOTAL:       28
```

## Complete Workflow Example

```python
"""
Complete security assessment workflow with reporting
"""
from reporting import (
    SecurityReporter, Finding, FindingSeverity, 
    FindingCategory, RemediationGuidance
)

def run_security_assessment(target_url: str):
    """Run complete security assessment"""
    
    # 1. Initialize reporter
    reporter = SecurityReporter(
        scan_id=f"assessment-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
        target=target_url,
        scan_type="full-assessment",
        operator="security-team@example.com",
        configuration={
            "modules": ["discovery", "token-analysis", "fuzzing"],
            "timeout": 60,
            "aggressive": False
        }
    )
    
    # 2. Run discovery
    print("🔍 Running discovery...")
    # discovery_results = await discovery_engine.scan(target_url)
    # for result in discovery_results:
    #     finding = Finding.from_discovery_result(result)
    #     reporter.add_finding(finding)
    
    # 3. Run token analysis
    print("🎫 Analyzing tokens...")
    # token_results = await token_analyzer.analyze(tokens)
    # for result in token_results:
    #     finding = Finding.from_security_finding(result, token_data)
    #     reporter.add_finding(finding)
    
    # 4. Run fuzzing
    print("⚡ Running fuzzing tests...")
    # fuzzing_results = await fuzzer.execute_all(target_url)
    # for result in fuzzing_results:
    #     finding = Finding.from_fuzzing_result(result)
    #     if finding:
    #         reporter.add_finding(finding)
    
    # 5. Finalize and generate reports
    print("📊 Generating reports...")
    reporter.finalize()
    
    # Console summary
    reporter.print_summary()
    
    # Generate all formats
    base_name = f"assessment_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    reporter.save_report(f"reports/{base_name}.json", format="json")
    reporter.save_report(f"reports/{base_name}.md", format="markdown")
    reporter.save_report(f"reports/{base_name}.html", format="html")
    reporter.save_report(f"reports/{base_name}.csv", format="csv")
    
    # Executive summary for leadership
    reporter.save_report(
        f"reports/{base_name}_executive.md",
        format="markdown",
        min_severity=FindingSeverity.HIGH
    )
    
    print(f"\n✅ Assessment complete!")
    print(f"   Risk Score: {reporter.summary.risk_score:.1f}/100")
    print(f"   Critical+High: {reporter.summary.severity_breakdown.total_high_and_critical}")
    print(f"   Reports saved to: reports/{base_name}.*")
    
    return reporter

# Run assessment
if __name__ == "__main__":
    reporter = run_security_assessment("https://myapp.example.com")
```

## Next Steps

### Learn More

1. **Read the full [README.md](README.md)** for comprehensive documentation
2. **Explore [examples.py](examples.py)** for 6 detailed examples
3. **Check [DESIGN.md](../../DESIGN.md)** for the overall framework architecture

### Try the Examples

```bash
cd src/reporting
python examples.py
```

This runs all 6 examples:
1. Basic report generation
2. Filtering findings
3. Multi-module integration
4. Deduplication
5. Custom finding creation
6. Comprehensive scan simulation

### Run Tests

```bash
cd src/reporting
python -m pytest test_reporting.py -v
```

### Use the CLI

```bash
# Create sample report
python cli.py sample -o demo.html -f html

# Show available formats
python cli.py formats

# Generate report from existing findings
python cli.py generate -i findings.json -o report.html -f html --min-severity high
```

## Integrating with Your Testing Modules

### From Discovery Module

```python
from discovery import DiscoveryEngine
from reporting import SecurityReporter, Finding

discovery = DiscoveryEngine()
results = await discovery.scan_urls(urls)

for result in results:
    finding = Finding.from_discovery_result(result)
    reporter.add_finding(finding)
```

### From Token Validator

```python
from token_validator import EntraTokenValidator
from reporting import Finding

validator = EntraTokenValidator()
validation_result = await validator.validate(token, policy)

for check in validation_result.checks:
    finding = Finding.from_validation_check(check, token_data)
    if finding:  # Only failed checks return findings
        reporter.add_finding(finding)
```

### From Fuzzing Module

```python
from fuzzing import FuzzingExecutor
from reporting import Finding

executor = FuzzingExecutor()
results = await executor.execute_payloads(payloads, target)

for result in results:
    finding = Finding.from_fuzzing_result(result)
    if finding:  # Only suspicious responses
        reporter.add_finding(finding)
```

## Customizing Reports

### Add Custom Remediation

```python
remediation = RemediationGuidance(
    summary="Fix JWT validation in authentication middleware",
    detailed_steps=[
        "Install Microsoft.IdentityModel.Tokens package",
        "Configure token validation parameters",
        "Enable signature verification",
        "Test with invalid tokens"
    ],
    code_examples={
        "csharp": """
services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options => {
        options.TokenValidationParameters = new TokenValidationParameters {
            ValidateIssuerSigningKey = true,
            ValidateIssuer = true,
            ValidateAudience = true
        };
    });
        """
    },
    references=[
        "https://learn.microsoft.com/en-us/azure/active-directory/develop/access-tokens"
    ],
    estimated_effort="2-4 hours"
)

finding = Finding(
    # ... other fields ...
    remediation=remediation
)
```

### Add Rich Evidence

```python
finding = Finding(
    id="",
    title="Token Manipulation Successful",
    description="Successfully modified token claims",
    severity=FindingSeverity.CRITICAL,
    category=FindingCategory.TOKEN_MANIPULATION,
    evidence={
        "original_token": original_token,
        "manipulated_token": manipulated_token,
        "modifications": {
            "claims_modified": ["roles", "scope"],
            "signature_removed": True
        },
        "response_status": 200,
        "response_body": response_data
    },
    proof_of_concept="""
# Reproduce:
1. Capture valid JWT token
2. Decode and modify 'roles' claim to admin
3. Remove signature (set to empty string)
4. Replay modified token
5. Observe successful authentication
    """
)
```

## Tips & Best Practices

### ✅ DO

- Initialize reporter at the start of your scan
- Add findings progressively as modules complete
- Include rich evidence and remediation guidance
- Finalize before generating reports
- Generate multiple formats for different audiences
- Use filtering for executive summaries

### ❌ DON'T

- Don't add findings after calling finalize()
- Don't forget to include target URLs in findings
- Don't skip remediation guidance for HIGH+ findings
- Don't generate reports without calling finalize()

## Troubleshooting

### Import Errors

```bash
# Make sure you're in the right directory
cd entra-security-tester/src

# Verify module structure
python -c "from reporting import SecurityReporter; print('✅ OK')"
```

### Report Not Generated

```python
# Always call finalize() first
reporter.finalize()

# Then generate reports
reporter.save_report("report.html", format="html")
```

### Missing Evidence in Reports

```python
# Include evidence when saving
reporter.save_report(
    "report.json",
    format="json",
    include_evidence=True  # ← Important!
)
```

## Need Help?

- 📚 Read [README.md](README.md) for full API reference
- 💡 Check [examples.py](examples.py) for code samples
- 🎯 See [DESIGN.md](../../DESIGN.md) for architecture
- 🔧 Run tests: `python -m pytest test_reporting.py`

---

**Happy Testing! 🛡️**
