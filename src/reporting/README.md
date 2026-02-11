# Security Reporting Engine

A comprehensive reporting engine for aggregating and presenting security findings from Entra ID security testing.

## Overview

The reporting engine aggregates findings from all testing modules (discovery, token analysis, IDOR testing, OAuth flow analysis, fuzzing) and generates comprehensive security reports in multiple formats.

## Features

✅ **Finding Aggregation** - Collect findings from all testing modules  
✅ **Severity Classification** - CRITICAL, HIGH, MEDIUM, LOW, INFO  
✅ **Multiple Output Formats** - JSON, Markdown, HTML, CSV  
✅ **Interactive Dashboard** - HTML reports with charts and filtering  
✅ **Remediation Guidance** - Step-by-step fix instructions  
✅ **Statistics & Analytics** - Risk scoring, severity breakdown, category analysis  
✅ **Filtering** - Filter by severity, category, tags, status  
✅ **Deduplication** - Automatically remove duplicate findings  
✅ **Scan Metadata** - Track target, duration, modules executed  

## Architecture

```
reporting/
├── __init__.py           # Module exports
├── finding.py            # Finding data structures
├── reporter.py           # Main reporting engine
├── formatters.py         # Output formatters
├── templates/            # HTML templates
│   ├── __init__.py
│   └── dashboard.html
├── examples.py           # Usage examples
└── README.md            # This file
```

## Quick Start

### Basic Usage

```python
from reporting import SecurityReporter, Finding, FindingSeverity, FindingCategory

# Initialize reporter
reporter = SecurityReporter(
    scan_id="scan-001",
    target="https://app.example.com",
    scan_type="full",
    operator="security-team@example.com"
)

# Create a finding
finding = Finding(
    id="",  # Auto-generated
    title="Token Signature Validation Disabled",
    description="The application does not validate JWT token signatures.",
    severity=FindingSeverity.CRITICAL,
    category=FindingCategory.TOKEN_VALIDATION,
    target_url="https://app.example.com/api/auth",
    remediation=RemediationGuidance(
        summary="Enable JWT signature validation",
        detailed_steps=["Configure token validation middleware", "..."]
    )
)

# Add finding
reporter.add_finding(finding)

# Finalize and generate reports
reporter.finalize()
reporter.save_report("report.json", format="json")
reporter.save_report("report.html", format="html")
reporter.print_summary()
```

### Integrating with Testing Modules

```python
# From discovery module
discovery_results = await discovery_engine.scan_urls(urls)
for result in discovery_results:
    finding = Finding.from_discovery_result(result)
    reporter.add_finding(finding)

# From token validator
validation_result = await validator.validate(token, policy)
for check in validation_result.checks:
    finding = Finding.from_validation_check(check, token_data)
    if finding:  # Only failed checks return findings
        reporter.add_finding(finding)

# From fuzzing module
exec_results = await fuzzer.execute_payloads(payloads, target)
for result in exec_results:
    finding = Finding.from_fuzzing_result(result)
    if finding:  # Only suspicious responses return findings
        reporter.add_finding(finding)
```

## Finding Structure

Each `Finding` contains:

### Core Fields
- **id**: Unique identifier (auto-generated)
- **title**: Brief title
- **description**: Detailed description
- **severity**: CRITICAL, HIGH, MEDIUM, LOW, INFO
- **category**: discovery, token_validation, idor, oauth_flow, etc.

### Classification
- **status**: NEW, CONFIRMED, FALSE_POSITIVE, MITIGATED, ACCEPTED_RISK
- **confidence**: 0.0 to 1.0
- **cvss_score**: Optional CVSS score
- **cwe_ids**: Related CWE identifiers

### Target Information
- **target_url**: Where the finding was discovered
- **tenant_id**: Affected tenant
- **app_id**: Affected application

### Evidence
- **evidence**: Supporting data (requests, responses, tokens)
- **proof_of_concept**: PoC code or steps
- **affected_components**: List of affected components

### Remediation
- **remediation**: RemediationGuidance object with:
  - Summary
  - Detailed steps
  - Code examples
  - References
  - Estimated effort

## Severity Levels

| Severity | Description | Examples |
|----------|-------------|----------|
| 🔴 **CRITICAL** | Immediate action required | Cross-tenant data access, token forgery |
| 🟠 **HIGH** | Significant risk | Token validation bypass, excessive permissions |
| 🟡 **MEDIUM** | Moderate risk | Info disclosure, weak OAuth implementation |
| 🟢 **LOW** | Minor risk | Best practice violations, missing headers |
| 🔵 **INFO** | Informational | Endpoints discovered, configuration details |

## Output Formats

### JSON Format
```bash
reporter.save_report("report.json", format="json")
```

Machine-readable format with complete data including:
- Scan metadata
- Summary statistics
- All findings with evidence
- Timestamps and IDs

**Use for**: Automation, CI/CD integration, further processing

### Markdown Format
```bash
reporter.save_report("report.md", format="markdown")
```

Human-readable documentation with:
- Executive summary
- Severity breakdown tables
- Detailed findings by severity
- Remediation guidance

**Use for**: Documentation, sharing with team, knowledge base

### HTML Format
```bash
reporter.save_report("report.html", format="html")
```

Interactive dashboard with:
- Risk score visualization
- Summary cards
- Charts (severity, category)
- Collapsible finding sections
- Filtering by severity
- Professional styling

**Use for**: Executive presentations, stakeholder reports

### CSV Format
```bash
reporter.save_report("report.csv", format="csv")
```

Spreadsheet-compatible format with:
- One finding per row
- All key fields as columns
- Easy import to Excel/Google Sheets

**Use for**: Spreadsheet analysis, tracking, metrics

## Filtering

### By Severity
```python
# Get only critical findings
critical = reporter.filter_findings(min_severity=FindingSeverity.CRITICAL)

# Get high and critical
high_critical = reporter.get_high_and_critical_findings()
```

### By Category
```python
# Get all token validation findings
token_findings = reporter.filter_findings(
    categories=[FindingCategory.TOKEN_VALIDATION]
)

# Get findings from specific module
fuzzing_findings = reporter.get_findings_by_category(FindingCategory.FUZZING)
```

### By Tags
```python
# Get findings with specific tags
auth_findings = reporter.filter_findings(tags=["authentication", "bypass"])
```

### By Status
```python
# Get only confirmed findings
confirmed = reporter.filter_findings(
    status=[FindingStatus.CONFIRMED]
)
```

### Generate Filtered Reports
```python
# Save report with only high severity and above
reporter.save_report(
    "executive_summary.md",
    format="markdown",
    min_severity=FindingSeverity.HIGH
)
```

## Statistics & Analytics

### Risk Score
Composite risk score (0-100) calculated from severity distribution:
- CRITICAL: 10 points each
- HIGH: 5 points each
- MEDIUM: 2 points each
- LOW: 0.5 points each
- INFO: 0.1 points each

```python
reporter.finalize()
print(f"Risk Score: {reporter.summary.risk_score}/100")
```

### Severity Breakdown
```python
sev = reporter.summary.severity_breakdown
print(f"Critical: {sev.critical}")
print(f"High: {sev.high}")
print(f"Total High+Critical: {sev.total_high_and_critical}")
```

### Category Analysis
```python
for category, count in reporter.summary.category_breakdown.items():
    print(f"{category}: {count}")
```

### Coverage Statistics
```python
print(f"Unique Targets: {len(reporter.summary.unique_targets)}")
print(f"Unique Tenants: {len(reporter.summary.unique_tenants)}")
print(f"Unique Apps: {len(reporter.summary.unique_apps)}")
```

## Remediation Guidance

Each finding can include comprehensive remediation guidance:

```python
remediation = RemediationGuidance(
    summary="Enable JWT signature validation in your application",
    detailed_steps=[
        "Install Microsoft.IdentityModel.Tokens package",
        "Configure token validation parameters",
        "Enable signature validation in middleware",
        "Test with manipulated tokens"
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
        """,
        "python": """
from jwt import decode

token_data = decode(
    token,
    key=public_key,
    algorithms=["RS256"],
    audience="api://my-app",
    issuer="https://login.microsoftonline.com/tenant/v2.0"
)
        """
    },
    references=[
        "https://learn.microsoft.com/en-us/azure/active-directory/develop/access-tokens",
        "https://jwt.io/introduction"
    ],
    estimated_effort="2-4 hours",
    prerequisites=[
        "Access to application code",
        "Understanding of JWT validation"
    ]
)

finding = Finding(
    # ... other fields ...
    remediation=remediation
)
```

## Deduplication

Remove duplicate findings based on title, target URL, and category:

```python
reporter.add_findings(all_findings)
duplicates_removed = reporter.deduplicate_findings()
print(f"Removed {duplicates_removed} duplicate findings")
```

## Scan Metadata

Track important metadata about the scan:

```python
reporter = SecurityReporter(
    scan_id="scan-2026-02-09-001",
    target="https://app.example.com",
    scan_type="comprehensive",
    operator="security-team@example.com",
    configuration={
        "modules": ["discovery", "token_analysis", "fuzzing"],
        "aggressive": True,
        "timeout": 60
    }
)

# Finalize automatically calculates duration
reporter.finalize()

metadata = reporter.metadata
print(f"Scan ID: {metadata.scan_id}")
print(f"Duration: {metadata.duration_seconds}s")
print(f"Modules: {metadata.modules_executed}")
```

## Examples

See [examples.py](examples.py) for comprehensive usage examples:

1. **Basic Usage** - Simple report generation
2. **Filtering** - Filter findings by various criteria
3. **Multi-Module Integration** - Aggregate from multiple modules
4. **Deduplication** - Remove duplicate findings
5. **Custom Findings** - Create findings from module results
6. **Comprehensive Scan** - Full security assessment simulation

Run examples:
```bash
cd src/reporting
python examples.py
```

## Integration with CI/CD

### Generate JSON for CI/CD

```python
reporter.save_report("scan-results.json", format="json")
```

### Fail Build on Critical Findings

```python
reporter.finalize()
if reporter.summary.severity_breakdown.critical > 0:
    print(f"❌ Build failed: {reporter.summary.severity_breakdown.critical} critical findings")
    sys.exit(1)
```

### Generate Multiple Reports

```python
# For different audiences
reporter.save_report("technical_report.json", format="json", include_evidence=True)
reporter.save_report("executive_summary.html", format="html", min_severity=FindingSeverity.HIGH)
reporter.save_report("tracking.csv", format="csv")
```

## Best Practices

### 1. Initialize Early
```python
reporter = SecurityReporter(scan_id="...", target="...", scan_type="...")
```

### 2. Add Findings Progressively
```python
# As each module completes
reporter.add_module_findings("discovery", discovery_findings)
reporter.add_module_findings("token_validator", validation_findings)
```

### 3. Include Rich Context
```python
finding = Finding(
    # ... required fields ...
    evidence={...},              # Include supporting evidence
    proof_of_concept="...",      # Show how to reproduce
    remediation=...,             # Provide fix guidance
    cwe_ids=["CWE-xxx"],        # Map to CWEs
    cvss_score=8.5               # Calculate CVSS if applicable
)
```

### 4. Finalize Before Reporting
```python
reporter.finalize()  # Calculate statistics, duration, etc.
```

### 5. Generate Multiple Formats
```python
# For different use cases
reporter.save_report("technical.json", format="json")
reporter.save_report("summary.html", format="html")
reporter.save_report("tracking.csv", format="csv")
```

### 6. Use Filtering
```python
# Generate executive summary
reporter.save_report(
    "exec_summary.md",
    format="markdown",
    min_severity=FindingSeverity.HIGH
)
```

## API Reference

### SecurityReporter

**Main reporting engine class**

#### Constructor
```python
SecurityReporter(
    scan_id: str,
    target: str,
    scan_type: str = "full",
    operator: Optional[str] = None,
    configuration: Optional[Dict[str, Any]] = None
)
```

#### Methods

- `add_finding(finding: Finding)` - Add single finding
- `add_findings(findings: List[Finding])` - Add multiple findings
- `add_module_findings(module_name: str, findings: List[Finding])` - Add findings from module
- `filter_findings(...)` - Filter findings by criteria
- `finalize()` - Calculate statistics and finalize report
- `save_report(path: str, format: str, ...)` - Save report to file
- `print_summary()` - Print summary to console
- `get_critical_findings()` - Get critical findings
- `get_high_and_critical_findings()` - Get high + critical
- `get_findings_by_category(category)` - Get findings by category
- `deduplicate_findings()` - Remove duplicates

### Finding

**Security finding data structure**

See finding.py for complete field reference.

#### Factory Methods

- `Finding.from_discovery_result(result)` - Create from DiscoveryResult
- `Finding.from_security_finding(finding, token_data)` - Create from SecurityFinding
- `Finding.from_validation_check(check, token_data)` - Create from ValidationCheck
- `Finding.from_manipulation_result(result)` - Create from ManipulationResult
- `Finding.from_fuzzing_result(result)` - Create from ExecutionResult

### Formatters

- `JSONFormatter` - JSON output
- `MarkdownFormatter` - Markdown output
- `HTMLFormatter` - HTML dashboard output
- `CSVFormatter` - CSV output

## License

MIT License - See project root for details.

## Support

For issues or questions about the reporting engine:
1. Check examples in [examples.py](examples.py)
2. Review this README
3. See main project [DESIGN.md](../../DESIGN.md)

---

**Created by**: Security Research Team  
**Version**: 1.0.0  
**Last Updated**: 2026-02-09
