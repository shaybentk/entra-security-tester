#!/usr/bin/env python3
"""
Entra ID Security Tester - Main CLI Entry Point

A comprehensive security testing tool for identifying and analyzing Microsoft Entra ID
authentication implementation vulnerabilities at scale.

Author: Security Testing Framework
License: MIT

Usage:
    entra-sec-test discover --urls urls.txt --output discovered.json
    entra-sec-test assess --url https://app.example.com --token $TOKEN
    entra-sec-test batch --config batch.yaml --parallel 10
"""

import asyncio
import sys
import logging
from pathlib import Path
from typing import Optional, List
import argparse
import json

# Try to import rich for better terminal output
try:
    from rich.console import Console
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
    from rich.table import Table
    from rich.panel import Panel
    from rich.syntax import Syntax
    HAS_RICH = True
    console = Console()
except ImportError:
    HAS_RICH = False
    console = None

from .config import ConfigLoader, AppConfig, TargetConfig, setup_logging
from .orchestrator import SecurityOrchestrator
from .token_analyzer import EntraTokenAnalyzer
from .token_manipulator import EntraTokenManipulator


logger = logging.getLogger(__name__)

# Application metadata
__version__ = "1.0.0"
__author__ = "Security Testing Framework"


class CLIColors:
    """ANSI color codes for terminal output (fallback when rich not available)."""
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'


def print_banner():
    """Print application banner."""
    banner = """
╔═══════════════════════════════════════════════════════════════════════╗
║                                                                       ║
║           Entra ID Security Tester v{version}                    ║
║                                                                       ║
║   Comprehensive Security Testing for Microsoft Entra ID Apps         ║
║                                                                       ║
╚═══════════════════════════════════════════════════════════════════════╝
""".format(version=__version__)
    
    if HAS_RICH:
        console.print(banner, style="bold cyan")
    else:
        print(f"{CLIColors.OKCYAN}{banner}{CLIColors.ENDC}")


def print_warning():
    """Print security warning."""
    warning = """
⚠️  WARNING: This tool is for AUTHORIZED security testing only!

Before using this tool:
  • Obtain written permission from system owners
  • Define clear scope boundaries
  • Follow responsible disclosure practices
  • Comply with local laws and regulations
  • Avoid production system disruption

Unauthorized access to computer systems is illegal.
"""
    
    if HAS_RICH:
        console.print(Panel(warning, style="bold yellow", title="Security Notice"))
    else:
        print(f"{CLIColors.WARNING}{warning}{CLIColors.ENDC}")


def print_success(message: str):
    """Print success message."""
    if HAS_RICH:
        console.print(f"✅ {message}", style="bold green")
    else:
        print(f"{CLIColors.OKGREEN}✅ {message}{CLIColors.ENDC}")


def print_error(message: str):
    """Print error message."""
    if HAS_RICH:
        console.print(f"❌ {message}", style="bold red")
    else:
        print(f"{CLIColors.FAIL}❌ {message}{CLIColors.ENDC}")


def print_info(message: str):
    """Print info message."""
    if HAS_RICH:
        console.print(f"ℹ️  {message}", style="bold blue")
    else:
        print(f"{CLIColors.OKBLUE}ℹ️  {message}{CLIColors.ENDC}")


def create_parser() -> argparse.ArgumentParser:
    """Create and configure argument parser."""
    parser = argparse.ArgumentParser(
        description="Entra ID Security Tester - Comprehensive security assessment tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # 🚀 NEW: Automatic end-to-end scan (ZERO configuration!)
  %(prog)s scan --url https://app.example.com
  %(prog)s scan --urls urls.txt --parallel 10
  %(prog)s scan --url https://app.com --client-id xxx --client-secret yyy

  # Discovery mode - find Entra ID apps
  %(prog)s discover --urls urls.txt --output discovered.json

  # Fingerprint authentication type
  %(prog)s fingerprint --url https://app.example.com

  # Full security assessment
  %(prog)s assess --url https://app.example.com --token $TOKEN

  # Tenant isolation testing (IDOR)
  %(prog)s idor --app-id <guid> --tenant-a $TOKEN_A --tenant-b $TOKEN_B

  # Fuzzing mode
  %(prog)s fuzz --url https://app.example.com --mode aggressive

  # Token analysis
  %(prog)s token-analyze --token $JWT_TOKEN

  # Batch mode
  %(prog)s batch --config batch.yaml --parallel 10

For more information, visit: https://github.com/your-org/entra-security-tester
        """
    )
    
    # Global arguments
    parser.add_argument('-v', '--version', action='version', version=f'%(prog)s {__version__}')
    parser.add_argument('-c', '--config', type=Path, help='Path to configuration file')
    parser.add_argument('--log-level', choices=['DEBUG', 'INFO', 'WARNING', 'ERROR'], 
                       default='INFO', help='Logging level')
    parser.add_argument('--log-file', type=Path, help='Log file path')
    parser.add_argument('--no-banner', action='store_true', help='Suppress banner output')
    parser.add_argument('--no-color', action='store_true', help='Disable colored output')
    
    # Create subparsers for commands
    subparsers = parser.add_subparsers(dest='command', help='Command to execute')
    
    # Command: discover
    parser_discover = subparsers.add_parser('discover', 
        help='Discover Entra ID protected applications')
    parser_discover.add_argument('--urls', type=Path, required=True,
        help='File containing URLs to scan (one per line)')
    parser_discover.add_argument('--output', type=Path, required=True,
        help='Output file for discovered apps (JSON)')
    parser_discover.add_argument('--threads', type=int, default=10,
        help='Number of concurrent threads')
    parser_discover.add_argument('--timeout', type=int, default=30,
        help='Request timeout in seconds')
    parser_discover.add_argument('--no-ssl-verify', action='store_true',
        help='Disable SSL certificate verification')
    
    # Command: fingerprint
    parser_fingerprint = subparsers.add_parser('fingerprint',
        help='Identify authentication type for a target')
    parser_fingerprint.add_argument('--url', required=True,
        help='Target URL to fingerprint')
    parser_fingerprint.add_argument('--output', type=Path,
        help='Output file for results (JSON)')
    parser_fingerprint.add_argument('--verbose', action='store_true',
        help='Show detailed fingerprinting information')
    
    # Command: assess
    parser_assess = subparsers.add_parser('assess',
        help='Perform comprehensive security assessment')
    parser_assess.add_argument('--url', required=True,
        help='Target URL to assess')
    parser_assess.add_argument('--token', 
        help='JWT token for analysis (optional)')
    parser_assess.add_argument('--output', type=Path, required=True,
        help='Output file for assessment results')
    parser_assess.add_argument('--format', choices=['json', 'markdown', 'html', 'csv'],
        default='json', help='Output format')
    
    # Command: idor
    parser_idor = subparsers.add_parser('idor',
        help='Test for tenant isolation bypass (IDOR)')
    parser_idor.add_argument('--app-id', required=True,
        help='Application ID to test')
    parser_idor.add_argument('--tenant-a', required=True,
        help='JWT token from tenant A')
    parser_idor.add_argument('--tenant-b', required=True,
        help='JWT token from tenant B')
    parser_idor.add_argument('--endpoints', type=Path,
        help='File containing endpoints to test (one per line)')
    parser_idor.add_argument('--output', type=Path, required=True,
        help='Output file for IDOR test results')
    
    # Command: fuzz
    parser_fuzz = subparsers.add_parser('fuzz',
        help='Run fuzzing payloads against target')
    parser_fuzz.add_argument('--url', required=True,
        help='Target URL to fuzz')
    parser_fuzz.add_argument('--token',
        help='JWT token to use in fuzzing')
    parser_fuzz.add_argument('--mode', choices=['normal', 'aggressive'],
        default='normal', help='Fuzzing mode')
    parser_fuzz.add_argument('--vectors', 
        help='Comma-separated list of vector IDs (e.g., "1,2,3" or "all")')
    parser_fuzz.add_argument('--categories',
        help='Comma-separated list of categories (token,endpoint,business_logic)')
    parser_fuzz.add_argument('--delay', type=float, default=1.0,
        help='Delay between tests in seconds')
    parser_fuzz.add_argument('--output', type=Path, required=True,
        help='Output file for fuzzing results')
    
    # Command: token-analyze
    parser_token = subparsers.add_parser('token-analyze',
        help='Analyze JWT token structure and claims')
    parser_token.add_argument('--token', required=True,
        help='JWT token to analyze')
    parser_token.add_argument('--output', type=Path,
        help='Output file for analysis results (JSON)')
    parser_token.add_argument('--validate', action='store_true',
        help='Also perform validation checks')
    parser_token.add_argument('--show-raw', action='store_true',
        help='Show raw token data')
    
    # Command: batch
    parser_batch = subparsers.add_parser('batch',
        help='Test multiple targets from configuration')
    parser_batch.add_argument('--config', type=Path, required=True,
        help='Path to batch configuration file (YAML)')
    parser_batch.add_argument('--parallel', type=int, default=10,
        help='Number of parallel assessments')
    parser_batch.add_argument('--output-dir', type=Path, default=Path('./results'),
        help='Output directory for results')
    parser_batch.add_argument('--format', choices=['json', 'markdown', 'html', 'csv'],
        default='json', help='Output format')
    
    # Command: scan (NEW - Automatic end-to-end scanner)
    parser_scan = subparsers.add_parser('scan',
        help='🚀 AUTOMATIC end-to-end security scan (ZERO manual intervention)')
    scan_group = parser_scan.add_mutually_exclusive_group(required=True)
    scan_group.add_argument('--url',
        help='Single URL to scan')
    scan_group.add_argument('--urls', type=Path,
        help='File with multiple URLs (one per line)')
    scan_group.add_argument('--resume', type=Path,
        help='Resume previous scan from directory')
    
    # Authentication options (optional)
    parser_scan.add_argument('--client-id',
        help='OAuth client ID (optional - will try to auto-detect)')
    parser_scan.add_argument('--client-secret',
        help='OAuth client secret (optional)')
    parser_scan.add_argument('--tenant-id',
        help='Azure tenant ID (optional)')
    parser_scan.add_argument('--username',
        help='Username for ROPC flow (optional)')
    parser_scan.add_argument('--password',
        help='Password for ROPC flow (optional)')
    parser_scan.add_argument('--scope', default='openid profile email',
        help='OAuth scopes (default: openid profile email)')
    
    # Execution options
    parser_scan.add_argument('--parallel', type=int, default=5,
        help='Number of parallel scans (for --urls mode)')
    parser_scan.add_argument('--output-dir', type=Path,
        help='Custom output directory (default: ./scan-results)')
    parser_scan.add_argument('--no-interactive', action='store_true',
        help='Disable interactive authentication methods')
    parser_scan.add_argument('--profile', choices=['quick', 'standard', 'deep'],
        default='standard',
        help='Scan profile: quick (discovery+token only), standard (all stages), deep (all stages + aggressive fuzzing)')
    parser_scan.add_argument('--force-scan', action='store_true',
        help='Force scan even if no Entra/OAuth provider detected (default: skip if no provider found)')
    
    # Command: init-config
    parser_init = subparsers.add_parser('init-config',
        help='Create example configuration file')
    parser_init.add_argument('--output', type=Path, default=Path('entra-sec-test.yaml'),
        help='Path for example configuration file')
    
    return parser


async def cmd_discover(args: argparse.Namespace, config: AppConfig):
    """Execute discover command."""
    print_info(f"Loading URLs from {args.urls}")
    
    # Read URLs from file
    try:
        with open(args.urls, 'r') as f:
            urls = [line.strip() for line in f if line.strip() and not line.startswith('#')]
    except FileNotFoundError:
        print_error(f"URLs file not found: {args.urls}")
        return 1
    
    print_info(f"Loaded {len(urls)} URLs to scan")
    
    # Update config with CLI arguments
    if args.threads:
        config.discovery.threads = args.threads
    if args.timeout:
        config.discovery.timeout = args.timeout
    if args.no_ssl_verify:
        config.testing.skip_ssl_verify = True
    
    # Run discovery
    async with SecurityOrchestrator(config) as orchestrator:
        discovered = await orchestrator.discover_targets(urls)
        
        # Save results
        results = {
            'timestamp': discovered[0].timestamp.isoformat() if discovered else None,
            'total_scanned': len(urls),
            'entra_apps_found': len(discovered),
            'apps': [app.to_dict() for app in discovered],
        }
        
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        
        print_success(f"Discovery complete: {len(discovered)}/{len(urls)} apps use Entra ID")
        print_success(f"Results saved to {args.output}")
        
        # Print summary table
        if HAS_RICH and discovered:
            table = Table(title="Discovered Entra ID Applications")
            table.add_column("URL", style="cyan")
            table.add_column("Auth Type", style="green")
            table.add_column("Confidence", style="yellow")
            
            for app in discovered[:10]:  # Show first 10
                table.add_row(
                    app.url,
                    app.auth_type.value if app.auth_type else "Unknown",
                    app.confidence.value
                )
            
            console.print(table)
            if len(discovered) > 10:
                console.print(f"... and {len(discovered) - 10} more")
    
    return 0


async def cmd_fingerprint(args: argparse.Namespace, config: AppConfig):
    """Execute fingerprint command."""
    print_info(f"Fingerprinting target: {args.url}")
    
    async with SecurityOrchestrator(config) as orchestrator:
        result = await orchestrator.fingerprint_target(args.url)
        
        if result:
            print_success("Target uses Entra ID authentication")
            
            if HAS_RICH:
                table = Table(title="Fingerprint Results")
                table.add_column("Property", style="cyan")
                table.add_column("Value", style="green")
                
                table.add_row("Authentication Type", result.auth_type.value if result.auth_type else "Unknown")
                table.add_row("Confidence", result.confidence.value)
                table.add_row("Tenant ID", result.tenant_id or "Not detected")
                table.add_row("Client ID", result.client_id or "Not detected")
                
                console.print(table)
                
                if result.endpoints:
                    console.print("\n[bold]Discovered Endpoints:[/bold]")
                    for name, url in result.endpoints.items():
                        console.print(f"  • {name}: {url}")
            else:
                print(f"Authentication Type: {result.auth_type.value if result.auth_type else 'Unknown'}")
                print(f"Confidence: {result.confidence.value}")
                print(f"Tenant ID: {result.tenant_id or 'Not detected'}")
                print(f"Client ID: {result.client_id or 'Not detected'}")
            
            if args.output:
                with open(args.output, 'w') as f:
                    json.dump(result.to_dict(), f, indent=2)
                print_success(f"Results saved to {args.output}")
        else:
            print_error("Target does not appear to use Entra ID")
            return 1
    
    return 0


async def cmd_assess(args: argparse.Namespace, config: AppConfig):
    """Execute assess command."""
    print_info(f"Starting comprehensive assessment: {args.url}")
    
    async with SecurityOrchestrator(config) as orchestrator:
        result = await orchestrator.assess_target(args.url, args.token)
        
        # Export results
        orchestrator.export_results(result, args.output, args.format)
        
        print_success(f"Assessment complete: {result.total_findings} findings")
        
        # Print summary
        if HAS_RICH:
            table = Table(title="Assessment Summary")
            table.add_column("Severity", style="bold")
            table.add_column("Count", justify="right")
            
            table.add_row("[red]Critical[/red]", str(result.critical_findings))
            table.add_row("[orange1]High[/orange1]", str(result.high_findings))
            table.add_row("[yellow]Medium[/yellow]", str(result.medium_findings))
            table.add_row("[green]Low[/green]", str(result.low_findings))
            table.add_row("[blue]Info[/blue]", str(result.info_findings))
            
            console.print(table)
        else:
            print(f"Critical: {result.critical_findings}")
            print(f"High: {result.high_findings}")
            print(f"Medium: {result.medium_findings}")
            print(f"Low: {result.low_findings}")
            print(f"Info: {result.info_findings}")
        
        print_success(f"Results saved to {args.output}")
        
        if result.critical_findings > 0:
            print_error(f"⚠️  CRITICAL vulnerabilities detected! Review immediately.")
            return 2
    
    return 0


async def cmd_idor(args: argparse.Namespace, config: AppConfig):
    """Execute IDOR testing command."""
    print_info(f"Starting IDOR testing for app: {args.app_id}")
    
    # Load test endpoints if provided
    endpoints = None
    if args.endpoints:
        try:
            with open(args.endpoints, 'r') as f:
                endpoints = [line.strip() for line in f if line.strip()]
            print_info(f"Loaded {len(endpoints)} endpoints to test")
        except FileNotFoundError:
            print_error(f"Endpoints file not found: {args.endpoints}")
            return 1
    
    async with SecurityOrchestrator(config) as orchestrator:
        vulnerabilities = await orchestrator.test_idor(
            app_id=args.app_id,
            token_a=args.tenant_a,
            token_b=args.tenant_b,
            test_endpoints=endpoints,
        )
        
        # Save results
        results = {
            'app_id': args.app_id,
            'vulnerabilities_found': len(vulnerabilities),
            'vulnerabilities': vulnerabilities,
        }
        
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        
        if vulnerabilities:
            print_error(f"⚠️  IDOR vulnerabilities detected: {len(vulnerabilities)}")
            return 2
        else:
            print_success("No IDOR vulnerabilities detected")
    
    return 0


async def cmd_fuzz(args: argparse.Namespace, config: AppConfig):
    """Execute fuzzing command."""
    print_info(f"Starting fuzzing: {args.url}")

    # Import fuzzing module
    try:
        from .fuzzing.executor import FuzzingExecutor, ExecutionConfig
        from .fuzzing.payloads import generate_all_payloads
    except ImportError:
        print_error("Fuzzing module not available")
        return 1

    # Update config from CLI arguments
    aggressive = (args.mode == 'aggressive') if args.mode else config.fuzzing.aggressive

    print_info(f"Mode: {args.mode}, Vectors: {args.vectors or 'all'}")

    # Generate payloads
    payloads = generate_all_payloads(
        target_url=args.url,
        original_token=args.token,
    )
    print_info(f"Generated {len(payloads)} attack vectors")

    # Configure executor
    exec_config = ExecutionConfig(
        timeout=config.testing.timeout,
        rate_limit=10,
        parallel_requests=config.fuzzing.parallel_requests,
        delay_between_tests=args.delay if args.delay else config.fuzzing.delay_between_tests,
        verify_ssl=not config.testing.skip_ssl_verify,
        capture_responses=config.fuzzing.capture_responses,
        aggressive_mode=aggressive,
        verbose=True,
    )

    # Apply vector/category filters
    if args.vectors and args.vectors != "all":
        exec_config.vector_ids = [int(v.strip()) for v in args.vectors.split(",")]
    if args.categories:
        exec_config.categories = [c.strip() for c in args.categories.split(",")]

    # Execute
    executor = FuzzingExecutor(exec_config)

    def progress_cb(current, total):
        if HAS_RICH:
            console.print(f"  [{current}/{total}] Testing payload...", end="\r")
        else:
            print(f"\r  Progress: {current}/{total}", end="", flush=True)

    results = await executor.execute_all(payloads, args.url, progress_cb)
    print()  # newline after progress

    # Analyze results
    interesting = [r for r in results if r.status_code and r.status_code in [200, 201, 302, 303]]
    summary = executor.get_summary()

    print_info(f"Tested {len(results)} payloads, {len(interesting)} returned success/redirect responses")

    # Print summary table
    if HAS_RICH:
        table = Table(title="Fuzzing Results Summary")
        table.add_column("Category", style="cyan")
        table.add_column("Count", justify="right")
        for cat, count in summary.get("by_category", {}).items():
            table.add_row(cat, str(count))
        console.print(table)

        if interesting:
            vuln_table = Table(title="Potentially Interesting Responses")
            vuln_table.add_column("Vector", style="cyan")
            vuln_table.add_column("Status", justify="right")
            vuln_table.add_column("Severity", style="yellow")
            vuln_table.add_column("Time (s)", justify="right")
            for r in interesting[:20]:
                vuln_table.add_row(
                    r.name[:40],
                    str(r.status_code),
                    r.severity,
                    f"{r.response_time:.2f}" if r.response_time else "N/A",
                )
            console.print(vuln_table)

    # Save results
    output_data = {
        "target": args.url,
        "mode": args.mode,
        "total_payloads": len(results),
        "interesting_responses": len(interesting),
        "summary": summary,
        "results": [r.to_dict() for r in results],
    }

    with open(args.output, 'w') as f:
        json.dump(output_data, f, indent=2)

    print_success(f"Fuzzing complete: {len(results)} payloads tested")
    print_success(f"Results saved to {args.output}")

    return 0


def cmd_token_analyze(args: argparse.Namespace, config: AppConfig):
    """Execute token analysis command."""
    print_info("Analyzing JWT token")
    
    analyzer = EntraTokenAnalyzer()
    
    try:
        result = analyzer.analyze(args.token)
        
        # Print analysis
        if HAS_RICH:
            console.print(Panel(f"[bold]Token Type:[/bold] {result.token_type.value}", 
                              title="Token Analysis"))
            
            # Header
            console.print("\n[bold cyan]Header:[/bold cyan]")
            console.print(f"  Algorithm: {result.header.algorithm}")
            console.print(f"  Type: {result.header.token_type}")
            if result.header.key_id:
                console.print(f"  Key ID: {result.header.key_id}")
            
            # Claims
            console.print("\n[bold cyan]Claims:[/bold cyan]")
            if result.claims.issuer:
                console.print(f"  Issuer: {result.claims.issuer}")
            if result.claims.audience:
                console.print(f"  Audience: {result.claims.audience}")
            if result.claims.subject:
                console.print(f"  Subject: {result.claims.subject}")
            
            # Tenant context
            if result.tenant_context:
                console.print("\n[bold cyan]Tenant Context:[/bold cyan]")
                console.print(f"  Tenant ID: {result.tenant_context.tenant_id}")
                console.print(f"  App ID: {result.tenant_context.app_id}")
                if result.tenant_context.roles:
                    console.print(f"  Roles: {', '.join(result.tenant_context.roles)}")
                if result.tenant_context.scopes:
                    console.print(f"  Scopes: {', '.join(result.tenant_context.scopes)}")
            
            # Security findings
            if result.security_findings:
                console.print("\n[bold red]Security Findings:[/bold red]")
                for finding in result.security_findings:
                    severity_color = {
                        'CRITICAL': 'red',
                        'HIGH': 'orange1',
                        'MEDIUM': 'yellow',
                        'LOW': 'green',
                        'INFO': 'blue',
                    }.get(finding.severity.value, 'white')
                    
                    console.print(f"  [{severity_color}]{finding.severity.value}[/{severity_color}]: {finding.title}")
                    console.print(f"    {finding.description}")
        else:
            print(f"Token Type: {result.token_type.value}")
            print(f"Issuer: {result.claims.issuer}")
            print(f"Tenant ID: {result.tenant_context.tenant_id if result.tenant_context else 'N/A'}")
            print(f"Security Findings: {len(result.security_findings)}")
        
        # Show raw token if requested
        if args.show_raw:
            if HAS_RICH:
                console.print("\n[bold]Raw Token Data:[/bold]")
                syntax = Syntax(json.dumps(result.claims.raw, indent=2), "json")
                console.print(syntax)
            else:
                print("\nRaw Token Data:")
                print(json.dumps(result.claims.raw, indent=2))
        
        # Save to file if requested
        if args.output:
            output_data = {
                'token_type': result.token_type.value,
                'header': {
                    'algorithm': result.header.algorithm,
                    'type': result.header.token_type,
                    'key_id': result.header.key_id,
                },
                'claims': result.claims.raw,
                'tenant_context': {
                    'tenant_id': result.tenant_context.tenant_id if result.tenant_context else None,
                    'app_id': result.tenant_context.app_id if result.tenant_context else None,
                    'roles': result.tenant_context.roles if result.tenant_context else [],
                    'scopes': result.tenant_context.scopes if result.tenant_context else [],
                } if result.tenant_context else None,
                'security_findings': [
                    {
                        'severity': f.severity.value,
                        'title': f.title,
                        'description': f.description,
                        'recommendation': f.recommendation,
                    }
                    for f in result.security_findings
                ],
            }
            
            with open(args.output, 'w') as f:
                json.dump(output_data, f, indent=2)
            
            print_success(f"Analysis saved to {args.output}")
        
        # Perform validation if requested
        if args.validate:
            print_info("Performing validation checks...")
            from .token_validator import EntraTokenValidator, ValidationPolicy
            
            policy = ValidationPolicy(
                verify_signature=config.validation.verify_signature,
                verify_issuer=config.validation.verify_issuer,
                verify_audience=config.validation.verify_audience,
                verify_expiration=config.validation.verify_expiration,
            )
            validator = EntraTokenValidator(policy)
            validation_result = validator.validate_token(args.token)
            
            if validation_result.is_valid:
                print_success("Token validation passed")
            else:
                print_error("Token validation failed")
                for check in validation_result.get_failed_checks():
                    print(f"  • {check.name}: {check.message}")
        
        return 0
    
    except Exception as e:
        print_error(f"Token analysis failed: {e}")
        logger.exception("Token analysis error")
        return 1


async def cmd_batch(args: argparse.Namespace, config: AppConfig):
    """Execute batch assessment command."""
    print_info(f"Loading batch configuration from {args.config}")
    
    # Load batch configuration
    try:
        batch_config = ConfigLoader.load_from_file(args.config)
    except Exception as e:
        print_error(f"Failed to load configuration: {e}")
        return 1
    
    # Override parallel setting if provided
    if args.parallel:
        batch_config.batch.parallel = args.parallel
    if args.output_dir:
        batch_config.batch.output_dir = str(args.output_dir)
    
    print_info(f"Batch assessment: {len(batch_config.targets)} targets, {batch_config.batch.parallel} parallel")
    
    async with SecurityOrchestrator(batch_config) as orchestrator:
        if HAS_RICH:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            ) as progress:
                task = progress.add_task("Assessing targets...", total=len(batch_config.targets))
                
                # This is simplified - real implementation would update progress
                batch_result = await orchestrator.batch_assess()
                progress.update(task, completed=len(batch_config.targets))
        else:
            print("Assessing targets...")
            batch_result = await orchestrator.batch_assess()
        
        # Save combined results
        output_dir = Path(args.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        
        combined_file = output_dir / f"batch-results.{args.format}"
        orchestrator.export_results(batch_result, combined_file, args.format)
        
        print_success(f"Batch assessment complete: {batch_result.targets_succeeded}/{batch_result.targets_tested} succeeded")
        print_success(f"Results saved to {output_dir}")
        
        # Print summary
        if HAS_RICH:
            table = Table(title="Batch Assessment Summary")
            table.add_column("Target", style="cyan")
            table.add_column("Status", style="green")
            table.add_column("Findings", justify="right")
            
            for result in batch_result.results[:10]:  # Show first 10
                status = "✅ Success" if result.is_entra_protected else "❌ Failed"
                table.add_row(
                    result.target_name or result.target_url,
                    status,
                    str(result.total_findings)
                )
            
            console.print(table)
            if len(batch_result.results) > 10:
                console.print(f"... and {len(batch_result.results) - 10} more")
    
    return 0


async def cmd_scan(args: argparse.Namespace, config: AppConfig):
    """
    Execute automatic end-to-end scan command.
    
    This is the NEW fully automatic scanner that requires ZERO manual intervention.
    """
    from .auto_scanner import AutoScanner
    from .auto_auth import AuthCredentials
    from .scan_manager import ScanManager
    
    # Build credentials from arguments
    credentials = AuthCredentials(
        client_id=args.client_id,
        client_secret=args.client_secret,
        tenant_id=args.tenant_id,
        username=args.username,
        password=args.password,
        scope=args.scope,
    )
    
    # Initialize scanner with profile
    scanner = AutoScanner(
        credentials=credentials,
        output_dir=args.output_dir,
        interactive=not args.no_interactive,
        profile=args.profile,
        skip_if_no_provider=not args.force_scan,  # Default True (skip), False if --force-scan
    )
    
    try:
        # Handle resume mode
        if args.resume:
            print_info(f"Resuming scan from: {args.resume}")

            session = await scanner.resume_scan(Path(args.resume))

            if session.metadata.status == "completed":
                print_success(f"Scan resumed and completed!")
                print_success(f"Results: {session.scan_dir}")
                print_success(f"Report: {session.get_report_file()}")
                return 0
            else:
                print_error(f"Resume failed: {session.metadata.error_message}")
                return 1
        
        # Handle single URL mode
        elif args.url:
            print_info(f"Starting automatic scan for: {args.url}")
            session = await scanner.scan_url(args.url)

            # Handle skipped scan (no provider detected)
            if session is None:
                print_info("Scan skipped - not an Entra ID target")
                return 0

            if session.metadata.status == "completed":
                print_success(f"✅ Scan completed successfully!")
                print_success(f"📁 Results saved to: {session.scan_dir}")
                print_success(f"📄 Report: {session.get_report_file()}")

                if session.metadata.critical_findings > 0 or session.metadata.high_findings > 0:
                    print_error(f"⚠️  Found {session.metadata.critical_findings} CRITICAL and {session.metadata.high_findings} HIGH severity findings!")
                    return 2

                return 0
            else:
                print_error(f"❌ Scan failed: {session.metadata.error_message}")
                return 1
        
        # Handle multiple URLs mode
        elif args.urls:
            print_info(f"Loading URLs from: {args.urls}")
            
            try:
                with open(args.urls, 'r') as f:
                    urls = [line.strip() for line in f if line.strip() and not line.startswith('#')]
            except FileNotFoundError:
                print_error(f"URLs file not found: {args.urls}")
                return 1
            
            if not urls:
                print_error("No URLs found in file")
                return 1
            
            print_info(f"Loaded {len(urls)} URLs to scan")
            print_info(f"Parallel execution: {args.parallel} concurrent scans")
            
            sessions = await scanner.scan_multiple_urls(urls, max_parallel=args.parallel)

            # Filter out None sessions (skipped due to no provider)
            valid_sessions = [s for s in sessions if s is not None]
            skipped = len(sessions) - len(valid_sessions)

            # Aggregate results
            completed = sum(1 for s in valid_sessions if s.metadata.status == "completed")
            failed = sum(1 for s in valid_sessions if s.metadata.status == "failed")
            total_critical = sum(s.metadata.critical_findings for s in valid_sessions)
            total_high = sum(s.metadata.high_findings for s in valid_sessions)
            total_findings = sum(s.metadata.total_findings for s in valid_sessions)
            
            print_success(f"✅ Batch scan complete!")
            print_info(f"   Total URLs: {len(urls)}")
            print_info(f"   Completed: {completed}")
            print_info(f"   Failed: {failed}")
            if skipped > 0:
                print_info(f"   Skipped (not Entra ID): {skipped}")
            print_info(f"   Total Findings: {total_findings}")
            
            if total_critical > 0 or total_high > 0:
                print_error(f"⚠️  Found {total_critical} CRITICAL and {total_high} HIGH severity findings across all scans!")
            
            # Print table of results if rich is available
            if HAS_RICH and valid_sessions:
                table = Table(title="Scan Results Summary")
                table.add_column("URL", style="cyan")
                table.add_column("Status", style="green")
                table.add_column("Critical", justify="right", style="red")
                table.add_column("High", justify="right", style="yellow")
                table.add_column("Total", justify="right")

                for session in valid_sessions:
                    status_icon = "✅" if session.metadata.status == "completed" else "❌"
                    table.add_row(
                        session.url[:50] + "..." if len(session.url) > 50 else session.url,
                        status_icon,
                        str(session.metadata.critical_findings),
                        str(session.metadata.high_findings),
                        str(session.metadata.total_findings),
                    )

                console.print(table)
            
            return 0 if failed == 0 else 1
        
        else:
            print_error("Must specify --url, --urls, or --resume")
            return 1
            
    except KeyboardInterrupt:
        print_error("\n⚠️  Scan interrupted by user")
        return 130
    except Exception as e:
        print_error(f"❌ Scan failed: {e}")
        logger.exception("Scan error")
        return 1
    finally:
        await scanner.close()


def cmd_init_config(args: argparse.Namespace):
    """Execute init-config command."""
    print_info(f"Creating example configuration file: {args.output}")
    
    try:
        ConfigLoader.create_example_config(args.output)
        print_success(f"Example configuration created at {args.output}")
        print_info("Edit this file to customize your testing configuration")
        return 0
    except Exception as e:
        print_error(f"Failed to create configuration: {e}")
        return 1


def main():
    """Main entry point."""
    parser = create_parser()
    args = parser.parse_args()
    
    # Show banner unless suppressed
    if not args.no_banner:
        print_banner()
        print_warning()
    
    # Show help if no command provided
    if not args.command:
        parser.print_help()
        return 0
    
    # Load configuration
    try:
        config = ConfigLoader.load_or_default(args.config)
        
        # Override logging from CLI
        if args.log_level:
            config.logging.level = args.log_level
        if args.log_file:
            config.logging.file = str(args.log_file)
        
        # Setup logging
        setup_logging(config.logging)
        
    except Exception as e:
        print_error(f"Configuration error: {e}")
        return 1
    
    # Execute command
    try:
        if args.command == 'init-config':
            return cmd_init_config(args)
        elif args.command == 'scan':
            return asyncio.run(cmd_scan(args, config))
        elif args.command == 'discover':
            return asyncio.run(cmd_discover(args, config))
        elif args.command == 'fingerprint':
            return asyncio.run(cmd_fingerprint(args, config))
        elif args.command == 'assess':
            return asyncio.run(cmd_assess(args, config))
        elif args.command == 'idor':
            return asyncio.run(cmd_idor(args, config))
        elif args.command == 'fuzz':
            return asyncio.run(cmd_fuzz(args, config))
        elif args.command == 'token-analyze':
            return cmd_token_analyze(args, config)
        elif args.command == 'batch':
            return asyncio.run(cmd_batch(args, config))
        else:
            print_error(f"Unknown command: {args.command}")
            parser.print_help()
            return 1
    
    except KeyboardInterrupt:
        print_error("\n Interrupted by user")
        return 130
    except Exception as e:
        print_error(f"Unexpected error: {e}")
        logger.exception("Unexpected error")
        return 1


if __name__ == '__main__':
    sys.exit(main())
