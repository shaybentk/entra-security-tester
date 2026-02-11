"""
Reporting Engine Usage Examples

This module demonstrates how to use the reporting engine to aggregate findings
from various testing modules and generate comprehensive security reports.
"""

import asyncio
from datetime import datetime, timedelta
from typing import List

# Import reporting components
from reporting import (
    SecurityReporter,
    Finding,
    FindingSeverity,
    FindingCategory,
    FindingStatus,
    RemediationGuidance,
)

# Import other modules (for demonstration)
# from discovery import DiscoveryEngine
# from token_analyzer import EntraTokenAnalyzer
# from token_validator import EntraTokenValidator
# from fuzzing import FuzzingExecutor


def example_1_basic_usage():
    """Example 1: Basic usage of the reporting engine"""
    print("="*60)
    print("Example 1: Basic Report Generation")
    print("="*60 + "\n")
    
    # Initialize reporter
    reporter = SecurityReporter(
        scan_id="scan-2026-02-09-001",
        target="https://app.example.com",
        scan_type="full",
        operator="security-team@example.com",
        configuration={
            "timeout": 30,
            "aggressive": False,
            "modules": ["discovery", "token_analysis", "fuzzing"]
        }
    )
    
    # Create some example findings
    finding1 = Finding(
        id="",  # Auto-generated
        title="Token Signature Validation Disabled",
        description="The application does not validate JWT token signatures, allowing attackers to forge tokens.",
        severity=FindingSeverity.CRITICAL,
        category=FindingCategory.TOKEN_VALIDATION,
        target_url="https://app.example.com/api/auth",
        confidence=0.95,
        cvss_score=9.1,
        cwe_ids=["CWE-345"],
        impact_description="An attacker can create arbitrary tokens with any claims, leading to complete authentication bypass.",
        attack_complexity="LOW",
        privileges_required="NONE",
        remediation=RemediationGuidance(
            summary="Implement proper JWT signature validation using Microsoft's recommended libraries.",
            detailed_steps=[
                "Enable signature validation in your JWT middleware",
                "Use Microsoft.IdentityModel.Tokens library for validation",
                "Configure proper signing key validation",
                "Test with manipulated tokens to ensure validation is working"
            ],
            code_examples={
                "csharp": """
services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options => {
        options.TokenValidationParameters = new TokenValidationParameters {
            ValidateIssuerSigningKey = true,
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidIssuer = "https://login.microsoftonline.com/{tenant}/v2.0",
            ValidAudience = "api://{client-id}"
        };
    });
                """.strip()
            },
            references=[
                "https://learn.microsoft.com/en-us/azure/active-directory/develop/access-tokens",
                "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html"
            ],
            estimated_effort="2-4 hours"
        ),
        tags=["critical", "authentication", "token"]
    )
    
    finding2 = Finding(
        id="",
        title="Excessive OAuth Permissions Granted",
        description="The application requests offline_access and Directory.Read.All permissions unnecessarily.",
        severity=FindingSeverity.HIGH,
        category=FindingCategory.PERMISSION_AUDIT,
        target_url="https://app.example.com",
        tenant_id="12345678-1234-1234-1234-123456789abc",
        app_id="87654321-4321-4321-4321-cba987654321",
        confidence=0.90,
        impact_description="Users grant excessive permissions that could be abused if the application is compromised.",
        remediation=RemediationGuidance(
            summary="Request only the minimum required permissions for application functionality.",
            detailed_steps=[
                "Review actual API calls and required permissions",
                "Remove offline_access if refresh tokens aren't needed",
                "Replace Directory.Read.All with User.Read if only user profile is needed",
                "Update application registration in Azure Portal",
                "Test application functionality with reduced permissions"
            ],
            references=[
                "https://learn.microsoft.com/en-us/azure/active-directory/develop/permissions-consent-overview"
            ]
        ),
        tags=["permissions", "oauth", "best-practice"]
    )
    
    finding3 = Finding(
        id="",
        title="Entra ID Authentication Detected",
        description="Application uses Entra ID for authentication via OAuth 2.0",
        severity=FindingSeverity.INFO,
        category=FindingCategory.DISCOVERY,
        target_url="https://app.example.com",
        confidence=0.95,
        tags=["discovery", "oauth"]
    )
    
    # Add findings to reporter
    reporter.add_findings([finding1, finding2, finding3])
    
    # Finalize and generate reports
    reporter.finalize()
    
    # Print summary to console
    reporter.print_summary()
    
    # Save reports in multiple formats
    reporter.save_report("reports/example1_report.json", format="json")
    reporter.save_report("reports/example1_report.md", format="markdown")
    reporter.save_report("reports/example1_report.html", format="html")
    reporter.save_report("reports/example1_report.csv", format="csv")
    
    print("\n✅ Reports generated successfully!")
    print("   - reports/example1_report.json")
    print("   - reports/example1_report.md")
    print("   - reports/example1_report.html")
    print("   - reports/example1_report.csv")


def example_2_filtering():
    """Example 2: Filtering findings by severity"""
    print("\n" + "="*60)
    print("Example 2: Filtering Findings")
    print("="*60 + "\n")
    
    reporter = SecurityReporter(
        scan_id="scan-2026-02-09-002",
        target="https://app.example.com",
        scan_type="full"
    )
    
    # Add various findings
    for i in range(10):
        severity = [
            FindingSeverity.CRITICAL,
            FindingSeverity.HIGH,
            FindingSeverity.MEDIUM,
            FindingSeverity.LOW,
            FindingSeverity.INFO
        ][i % 5]
        
        finding = Finding(
            id="",
            title=f"Test Finding {i+1}",
            description=f"This is test finding {i+1}",
            severity=severity,
            category=FindingCategory.FUZZING,
        )
        reporter.add_finding(finding)
    
    reporter.finalize()
    
    # Get only critical and high findings
    critical_high = reporter.get_high_and_critical_findings()
    print(f"Critical + High findings: {len(critical_high)}")
    
    # Filter by minimum severity
    medium_and_above = reporter.filter_findings(min_severity=FindingSeverity.MEDIUM)
    print(f"Medium and above: {len(medium_and_above)}")
    
    # Save filtered report (only critical)
    reporter.save_report(
        "reports/example2_critical_only.json",
        format="json",
        min_severity=FindingSeverity.CRITICAL
    )
    
    print("\n✅ Filtered report generated!")


def example_3_module_integration():
    """Example 3: Integrating findings from multiple modules"""
    print("\n" + "="*60)
    print("Example 3: Multi-Module Integration")
    print("="*60 + "\n")
    
    reporter = SecurityReporter(
        scan_id="scan-2026-02-09-003",
        target="https://multi-app.example.com",
        scan_type="comprehensive"
    )
    
    # Simulate findings from discovery module
    discovery_findings = [
        Finding(
            id="",
            title="Entra ID OAuth Endpoint Discovered",
            description="Found OAuth authorization endpoint",
            severity=FindingSeverity.INFO,
            category=FindingCategory.DISCOVERY,
            target_url="https://multi-app.example.com/oauth/authorize",
            tags=["discovery", "oauth"]
        )
    ]
    reporter.add_module_findings("discovery", discovery_findings)
    
    # Simulate findings from token analysis module
    token_findings = [
        Finding(
            id="",
            title="Weak Token Validation - Missing Issuer Check",
            description="Token validation does not properly verify the issuer claim",
            severity=FindingSeverity.HIGH,
            category=FindingCategory.TOKEN_VALIDATION,
            target_url="https://multi-app.example.com/api",
            tenant_id="tenant-123",
            tags=["token", "validation"]
        )
    ]
    reporter.add_module_findings("token_validator", token_findings)
    
    # Simulate findings from fuzzing module
    fuzzing_findings = [
        Finding(
            id="",
            title="SQL Injection in Custom Claims",
            description="Fuzzing payload with SQL injection in custom claim triggered error",
            severity=FindingSeverity.CRITICAL,
            category=FindingCategory.FUZZING,
            target_url="https://multi-app.example.com/api/users",
            tags=["fuzzing", "injection", "sql"]
        ),
        Finding(
            id="",
            title="Open Redirect via redirect_uri",
            description="OAuth redirect_uri parameter vulnerable to open redirect",
            severity=FindingSeverity.MEDIUM,
            category=FindingCategory.OAUTH_FLOW,
            target_url="https://multi-app.example.com/oauth/authorize",
            tags=["fuzzing", "redirect", "oauth"]
        )
    ]
    reporter.add_module_findings("fuzzing", fuzzing_findings)
    
    # IDOR testing findings
    idor_findings = [
        Finding(
            id="",
            title="Cross-Tenant Data Access via App ID Manipulation",
            description="Successfully accessed Tenant A data using Tenant B token by manipulating app_id",
            severity=FindingSeverity.CRITICAL,
            category=FindingCategory.TENANT_ISOLATION,
            target_url="https://multi-app.example.com/api/data",
            tenant_id="tenant-A",
            app_id="app-B",
            impact_description="Complete tenant isolation bypass allows unauthorized cross-tenant data access",
            tags=["idor", "tenant-isolation", "critical"]
        )
    ]
    reporter.add_module_findings("idor_tester", idor_findings)
    
    reporter.finalize()
    reporter.print_summary()
    
    # Show breakdown by category
    print("\nFindings by Module:")
    for module in reporter.metadata.modules_executed:
        findings = [f for f in reporter.findings if module.lower() in " ".join(f.tags)]
        print(f"  {module}: {len(findings)} findings")
    
    reporter.save_report("reports/example3_multi_module.html", format="html")
    print("\n✅ Multi-module report generated!")


def example_4_deduplication():
    """Example 4: Deduplicating findings"""
    print("\n" + "="*60)
    print("Example 4: Finding Deduplication")
    print("="*60 + "\n")
    
    reporter = SecurityReporter(
        scan_id="scan-2026-02-09-004",
        target="https://app.example.com",
        scan_type="full"
    )
    
    # Add duplicate findings (same title, target, category)
    for i in range(3):
        finding = Finding(
            id="",
            title="Missing State Parameter in OAuth Flow",
            description="OAuth flow does not use state parameter for CSRF protection",
            severity=FindingSeverity.MEDIUM,
            category=FindingCategory.OAUTH_FLOW,
            target_url="https://app.example.com/oauth/authorize",
        )
        reporter.add_finding(finding)
    
    # Add unique findings
    for i in range(5):
        finding = Finding(
            id="",
            title=f"Unique Finding {i+1}",
            description=f"Description {i+1}",
            severity=FindingSeverity.LOW,
            category=FindingCategory.CONFIGURATION,
            target_url=f"https://app.example.com/endpoint{i+1}",
        )
        reporter.add_finding(finding)
    
    print(f"Total findings before deduplication: {len(reporter.findings)}")
    
    # Deduplicate
    duplicates_removed = reporter.deduplicate_findings()
    
    print(f"Duplicates removed: {duplicates_removed}")
    print(f"Total findings after deduplication: {len(reporter.findings)}")
    
    reporter.finalize()
    reporter.save_report("reports/example4_deduplicated.json", format="json")
    
    print("\n✅ Deduplication complete!")


def example_5_custom_findings():
    """Example 5: Creating findings from module-specific results"""
    print("\n" + "="*60)
    print("Example 5: Creating Findings from Module Results")
    print("="*60 + "\n")
    
    reporter = SecurityReporter(
        scan_id="scan-2026-02-09-005",
        target="https://app.example.com",
        scan_type="token-analysis"
    )
    
    # Example: Creating finding from a hypothetical DiscoveryResult
    class MockDiscoveryResult:
        detected = True
        confidence = type('obj', (object,), {'value': 'HIGH'})
        auth_type = type('obj', (object,), {'value': 'OAUTH2'})
        url = "https://app.example.com"
        evidence = type('obj', (object,), {
            'url_patterns': ['/oauth/authorize', '/.well-known/openid-configuration'],
            'header_patterns': ['WWW-Authenticate: Bearer'],
            'body_patterns': ['login.microsoftonline.com'],
        })()
        http_status = 200
        redirect_url = None
    
    discovery_result = MockDiscoveryResult()
    finding = Finding.from_discovery_result(discovery_result)
    reporter.add_finding(finding)
    
    # Example: Creating finding from a hypothetical ValidationCheck
    class MockValidationCheck:
        passed = False
        check_name = "issuer_valid"
        message = "Token issuer does not match expected value"
        details = {"expected": "https://login.microsoftonline.com/tenant/v2.0", "actual": "https://evil.com"}
    
    validation_check = MockValidationCheck()
    token_data = {
        "target_url": "https://app.example.com/api",
        "tenant_id": "tenant-123"
    }
    finding = Finding.from_validation_check(validation_check, token_data)
    if finding:
        reporter.add_finding(finding)
    
    reporter.finalize()
    reporter.print_summary()
    
    print("\n✅ Custom findings created successfully!")


def example_6_comprehensive_scan():
    """Example 6: Comprehensive security scan simulation"""
    print("\n" + "="*60)
    print("Example 6: Comprehensive Security Scan")
    print("="*60 + "\n")
    
    reporter = SecurityReporter(
        scan_id="scan-2026-02-09-006",
        target="https://enterprise-app.example.com",
        scan_type="comprehensive",
        operator="security-team@example.com",
        configuration={
            "modules": ["discovery", "token_analysis", "validation", "idor", "oauth", "fuzzing"],
            "aggressive": True,
            "timeout": 60,
            "parallel_threads": 10
        }
    )
    
    # Simulate findings from a comprehensive scan
    findings = [
        # Critical findings
        Finding(
            id="", title="Authentication Bypass via Token Manipulation",
            description="Removed signature from JWT and successfully authenticated",
            severity=FindingSeverity.CRITICAL, category=FindingCategory.TOKEN_MANIPULATION,
            target_url="https://enterprise-app.example.com/api", cvss_score=9.8,
            cwe_ids=["CWE-287", "CWE-345"], tags=["critical", "auth-bypass"]
        ),
        Finding(
            id="", title="Cross-Tenant Data Leakage",
            description="Accessed Tenant A resources using Tenant B credentials",
            severity=FindingSeverity.CRITICAL, category=FindingCategory.TENANT_ISOLATION,
            target_url="https://enterprise-app.example.com/api/data", cvss_score=9.1,
            cwe_ids=["CWE-639"], tags=["critical", "idor", "data-leak"]
        ),
        
        # High findings
        Finding(
            id="", title="Missing Token Expiration Validation",
            description="Expired tokens are accepted by the API",
            severity=FindingSeverity.HIGH, category=FindingCategory.TOKEN_VALIDATION,
            target_url="https://enterprise-app.example.com/api", cvss_score=7.5,
            cwe_ids=["CWE-613"], tags=["high", "token", "validation"]
        ),
        Finding(
            id="", title="Excessive OAuth Scopes",
            description="Application requests Directory.Read.All without justification",
            severity=FindingSeverity.HIGH, category=FindingCategory.PERMISSION_AUDIT,
            tenant_id="tenant-enterprise", app_id="app-enterprise",
            tags=["high", "permissions", "oauth"]
        ),
        
        # Medium findings
        Finding(
            id="", title="Missing PKCE in OAuth Flow",
            description="Public client does not use PKCE for authorization code flow",
            severity=FindingSeverity.MEDIUM, category=FindingCategory.OAUTH_FLOW,
            target_url="https://enterprise-app.example.com/oauth/authorize",
            cwe_ids=["CWE-352"], tags=["medium", "oauth", "pkce"]
        ),
        Finding(
            id="", title="Information Disclosure in Error Messages",
            description="Detailed error messages reveal tenant ID and internal structure",
            severity=FindingSeverity.MEDIUM, category=FindingCategory.INFORMATION_DISCLOSURE,
            target_url="https://enterprise-app.example.com/api/error",
            tags=["medium", "info-disclosure"]
        ),
        
        # Low findings
        Finding(
            id="", title="Missing Security Headers",
            description="Response lacks recommended security headers",
            severity=FindingSeverity.LOW, category=FindingCategory.CONFIGURATION,
            target_url="https://enterprise-app.example.com", tags=["low", "headers"]
        ),
        
        # Info findings
        Finding(
            id="", title="Entra ID Endpoints Discovered",
            description="Identified OAuth and OIDC configuration endpoints",
            severity=FindingSeverity.INFO, category=FindingCategory.DISCOVERY,
            target_url="https://enterprise-app.example.com", tags=["info", "discovery"]
        ),
    ]
    
    reporter.add_findings(findings)
    reporter.finalize()
    
    # Generate comprehensive report
    reporter.print_summary()
    
    # Save in all formats
    reporter.save_report("reports/example6_comprehensive.json", format="json", include_evidence=True)
    reporter.save_report("reports/example6_comprehensive.md", format="markdown")
    reporter.save_report("reports/example6_comprehensive.html", format="html")
    reporter.save_report("reports/example6_comprehensive.csv", format="csv")
    
    # Also generate executive summary (critical + high only)
    reporter.save_report(
        "reports/example6_executive_summary.md",
        format="markdown",
        min_severity=FindingSeverity.HIGH
    )
    
    print("\n✅ Comprehensive scan report generated!")
    print(f"   Risk Score: {reporter.summary.risk_score}/100")
    print(f"   Critical: {reporter.summary.severity_breakdown.critical}")
    print(f"   High: {reporter.summary.severity_breakdown.high}")


def main():
    """Run all examples"""
    print("\n" + "🛡️ "*20)
    print("Entra ID Security Testing - Reporting Engine Examples")
    print("🛡️ "*20 + "\n")
    
    examples = [
        example_1_basic_usage,
        example_2_filtering,
        example_3_module_integration,
        example_4_deduplication,
        example_5_custom_findings,
        example_6_comprehensive_scan,
    ]
    
    for example in examples:
        try:
            example()
        except Exception as e:
            print(f"\n❌ Error in {example.__name__}: {e}")
            import traceback
            traceback.print_exc()
    
    print("\n" + "="*60)
    print("All examples completed!")
    print("="*60 + "\n")


if __name__ == "__main__":
    main()
