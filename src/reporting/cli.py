"""
Reporting CLI - Command-line interface for report generation

This CLI tool provides command-line access to the reporting engine
for generating reports from existing scan results or test data.
"""

import argparse
import json
import sys
from pathlib import Path
from datetime import datetime

from reporting import (
    SecurityReporter,
    Finding,
    FindingSeverity,
    FindingCategory,
    RemediationGuidance,
)


def load_findings_from_json(json_path: str) -> list:
    """Load findings from a JSON file"""
    with open(json_path, 'r') as f:
        data = json.load(f)
    
    findings = []
    for item in data.get('findings', []):
        # Convert dict back to Finding object
        severity = FindingSeverity[item['severity']]
        category = FindingCategory[item['category']]
        
        # Handle remediation
        remediation = None
        if item.get('remediation'):
            rem_data = item['remediation']
            remediation = RemediationGuidance(
                summary=rem_data['summary'],
                detailed_steps=rem_data.get('detailed_steps', []),
                code_examples=rem_data.get('code_examples', {}),
                references=rem_data.get('references', []),
                estimated_effort=rem_data.get('estimated_effort'),
                prerequisites=rem_data.get('prerequisites', [])
            )
        
        finding = Finding(
            id=item['id'],
            title=item['title'],
            description=item['description'],
            severity=severity,
            category=category,
            target_url=item.get('target_url'),
            tenant_id=item.get('tenant_id'),
            app_id=item.get('app_id'),
            confidence=item.get('confidence', 1.0),
            cvss_score=item.get('cvss_score'),
            cwe_ids=item.get('cwe_ids', []),
            evidence=item.get('evidence', {}),
            proof_of_concept=item.get('proof_of_concept'),
            affected_components=item.get('affected_components', []),
            impact_description=item.get('impact_description'),
            attack_complexity=item.get('attack_complexity'),
            privileges_required=item.get('privileges_required'),
            remediation=remediation,
            tags=item.get('tags', [])
        )
        findings.append(finding)
    
    return findings


def generate_report(args):
    """Generate report from findings"""
    print(f"📊 Generating report from {args.input}")
    
    # Load findings
    if args.input.endswith('.json'):
        with open(args.input, 'r') as f:
            input_data = json.load(f)
        
        # Check if it's a complete report or just findings
        if 'metadata' in input_data and 'findings' in input_data:
            # It's a complete report, re-generate in different format
            findings = load_findings_from_json(args.input)
            metadata = input_data['metadata']
            
            reporter = SecurityReporter(
                scan_id=metadata['scan_id'],
                target=metadata['target'],
                scan_type=metadata['scan_type'],
                operator=metadata.get('operator'),
                configuration=metadata.get('configuration', {})
            )
        else:
            # It's just findings
            findings = load_findings_from_json(args.input)
            reporter = SecurityReporter(
                scan_id=f"report-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
                target=args.target or "Unknown",
                scan_type="imported"
            )
    else:
        print(f"❌ Error: Unsupported input format. Expected JSON file.")
        sys.exit(1)
    
    # Add findings
    reporter.add_findings(findings)
    
    # Apply filters
    if args.min_severity:
        severity_map = {
            'critical': FindingSeverity.CRITICAL,
            'high': FindingSeverity.HIGH,
            'medium': FindingSeverity.MEDIUM,
            'low': FindingSeverity.LOW,
            'info': FindingSeverity.INFO
        }
        min_sev = severity_map.get(args.min_severity.lower())
        if min_sev:
            original_count = len(reporter.findings)
            reporter.findings = reporter.filter_findings(min_severity=min_sev)
            print(f"   Filtered: {original_count} → {len(reporter.findings)} findings (min severity: {args.min_severity})")
    
    # Deduplicate
    if args.deduplicate:
        duplicates = reporter.deduplicate_findings()
        if duplicates > 0:
            print(f"   Removed {duplicates} duplicate findings")
    
    # Finalize
    reporter.finalize()
    
    # Print summary if verbose
    if args.verbose:
        reporter.print_summary()
    else:
        print(f"   Total findings: {reporter.summary.total_findings}")
        print(f"   Risk score: {reporter.summary.risk_score:.1f}/100")
    
    # Generate output
    output_path = args.output
    output_format = args.format.lower()
    
    reporter.save_report(
        output_path,
        format=output_format,
        include_evidence=not args.no_evidence
    )
    
    print(f"✅ Report generated: {output_path}")


def create_sample_report(args):
    """Create a sample report for demonstration"""
    print("📝 Creating sample report...")
    
    reporter = SecurityReporter(
        scan_id=f"sample-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
        target=args.target or "https://sample-app.example.com",
        scan_type="demonstration",
        operator="sample-generator"
    )
    
    # Create sample findings
    findings = [
        Finding(
            id="", title="Token Signature Validation Disabled",
            description="The application accepts tokens without verifying signatures, allowing token forgery.",
            severity=FindingSeverity.CRITICAL,
            category=FindingCategory.TOKEN_VALIDATION,
            target_url=args.target or "https://sample-app.example.com/api",
            cvss_score=9.1,
            cwe_ids=["CWE-345"],
            remediation=RemediationGuidance(
                summary="Enable JWT signature validation",
                detailed_steps=[
                    "Configure token validation middleware",
                    "Enable signature verification",
                    "Test with manipulated tokens"
                ]
            ),
            tags=["critical", "token", "signature"]
        ),
        Finding(
            id="", title="Excessive OAuth Permissions",
            description="Application requests Directory.Read.All unnecessarily",
            severity=FindingSeverity.HIGH,
            category=FindingCategory.PERMISSION_AUDIT,
            target_url=args.target or "https://sample-app.example.com",
            tags=["high", "permissions"]
        ),
        Finding(
            id="", title="Missing PKCE in OAuth Flow",
            description="Public client doesn't use PKCE",
            severity=FindingSeverity.MEDIUM,
            category=FindingCategory.OAUTH_FLOW,
            target_url=args.target or "https://sample-app.example.com/oauth",
            tags=["medium", "oauth"]
        ),
        Finding(
            id="", title="Information Disclosure in Errors",
            description="Error messages reveal internal structure",
            severity=FindingSeverity.LOW,
            category=FindingCategory.INFORMATION_DISCLOSURE,
            target_url=args.target or "https://sample-app.example.com/api",
            tags=["low", "info-disclosure"]
        ),
        Finding(
            id="", title="Entra ID Authentication Detected",
            description="Application uses Entra ID OAuth 2.0",
            severity=FindingSeverity.INFO,
            category=FindingCategory.DISCOVERY,
            target_url=args.target or "https://sample-app.example.com",
            tags=["info", "discovery"]
        ),
    ]
    
    reporter.add_findings(findings)
    reporter.finalize()
    
    if args.verbose:
        reporter.print_summary()
    
    # Save report
    output_format = args.format.lower()
    output_path = args.output or f"sample_report.{output_format}"
    
    reporter.save_report(output_path, format=output_format)
    
    print(f"✅ Sample report created: {output_path}")


def list_formats():
    """List available output formats"""
    formats = {
        'json': 'Machine-readable JSON format with complete data',
        'markdown': 'Human-readable Markdown documentation',
        'html': 'Interactive HTML dashboard with charts',
        'csv': 'Spreadsheet-compatible CSV format'
    }
    
    print("\n📋 Available Output Formats:\n")
    for fmt, desc in formats.items():
        print(f"  {fmt:12s} - {desc}")
    print()


def main():
    """Main CLI entry point"""
    parser = argparse.ArgumentParser(
        description='Entra ID Security Testing - Reporting CLI',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Generate HTML report from JSON findings
  %(prog)s generate -i findings.json -o report.html -f html
  
  # Generate filtered markdown report (critical + high only)
  %(prog)s generate -i findings.json -o summary.md -f markdown --min-severity high
  
  # Create sample report
  %(prog)s sample -o demo.html -f html --target https://app.example.com
  
  # List available formats
  %(prog)s formats
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Command to execute')
    
    # Generate command
    gen_parser = subparsers.add_parser('generate', help='Generate report from findings')
    gen_parser.add_argument('-i', '--input', required=True, help='Input JSON file with findings')
    gen_parser.add_argument('-o', '--output', required=True, help='Output file path')
    gen_parser.add_argument('-f', '--format', default='json', 
                           choices=['json', 'markdown', 'md', 'html', 'csv'],
                           help='Output format (default: json)')
    gen_parser.add_argument('--min-severity', 
                           choices=['critical', 'high', 'medium', 'low', 'info'],
                           help='Minimum severity to include')
    gen_parser.add_argument('--target', help='Override target URL')
    gen_parser.add_argument('--deduplicate', action='store_true', 
                           help='Remove duplicate findings')
    gen_parser.add_argument('--no-evidence', action='store_true',
                           help='Exclude evidence from output')
    gen_parser.add_argument('-v', '--verbose', action='store_true',
                           help='Verbose output')
    gen_parser.set_defaults(func=generate_report)
    
    # Sample command
    sample_parser = subparsers.add_parser('sample', help='Create sample report')
    sample_parser.add_argument('-o', '--output', help='Output file path')
    sample_parser.add_argument('-f', '--format', default='html',
                              choices=['json', 'markdown', 'md', 'html', 'csv'],
                              help='Output format (default: html)')
    sample_parser.add_argument('--target', help='Target URL for sample findings')
    sample_parser.add_argument('-v', '--verbose', action='store_true',
                              help='Verbose output')
    sample_parser.set_defaults(func=create_sample_report)
    
    # Formats command
    formats_parser = subparsers.add_parser('formats', help='List available output formats')
    formats_parser.set_defaults(func=lambda args: list_formats())
    
    # Parse arguments
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        sys.exit(0)
    
    # Execute command
    try:
        args.func(args)
    except Exception as e:
        print(f"\n❌ Error: {e}")
        if args.verbose if hasattr(args, 'verbose') else False:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
