"""
Example CLI for Entra ID Discovery Module

This script demonstrates how to use the discovery module to scan URLs
for Entra ID authentication mechanisms.
"""

import asyncio
import argparse
import logging
import sys
from pathlib import Path
from typing import List

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent))

from .discovery import DiscoveryEngine, DiscoveryResult
from .patterns import DetectionConfidence


# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def print_result(result: DiscoveryResult) -> None:
    """Print a single discovery result in a human-readable format."""
    print(f"\n{'='*80}")
    print(f"URL: {result.url}")
    print(f"Detected: {'✓ YES' if result.detected else '✗ NO'}")
    
    if result.detected:
        print(f"Confidence: {result.confidence.value.upper()}")
        print(f"Auth Type: {result.auth_type.value}")
        
        if result.evidence.tenant_ids:
            print(f"Tenant IDs: {', '.join(result.evidence.tenant_ids)}")
        
        if result.evidence.client_ids:
            print(f"Client IDs: {', '.join(result.evidence.client_ids)}")
        
        if result.evidence.url_patterns:
            print(f"\nURL Patterns Detected:")
            for pattern in result.evidence.url_patterns:
                print(f"  - {pattern}")
        
        if result.evidence.header_patterns:
            print(f"\nHeader Patterns Detected:")
            for pattern in result.evidence.header_patterns:
                print(f"  - {pattern}")
        
        if result.evidence.body_patterns:
            print(f"\nBody Patterns Detected:")
            for pattern in result.evidence.body_patterns:
                print(f"  - {pattern}")
        
        if result.evidence.endpoints:
            print(f"\nEndpoints Found:")
            for key, value in result.evidence.endpoints.items():
                print(f"  - {key}: {value}")
    
    print(f"\nHTTP Status: {result.http_status}")
    print(f"Response Time: {result.response_time_ms:.2f}ms")
    
    if result.redirect_url:
        print(f"Redirect URL: {result.redirect_url}")
    
    if result.error:
        print(f"Error: {result.error}")


async def scan_single_url(args: argparse.Namespace) -> None:
    """Scan a single URL for Entra ID authentication."""
    logger.info(f"Scanning single URL: {args.url}")
    
    async with DiscoveryEngine(
        rate_limit=args.rate_limit,
        timeout=args.timeout,
        verify_ssl=not args.no_verify_ssl,
        probe_paths=not args.no_probe,
    ) as engine:
        result = await engine.discover_url(args.url)
        
        if args.json:
            engine.export_json(args.output)
            logger.info(f"Results exported to {args.output}")
        else:
            print_result(result)


async def scan_multiple_urls(args: argparse.Namespace) -> None:
    """Scan multiple URLs from command line."""
    logger.info(f"Scanning {len(args.urls)} URLs")
    
    async with DiscoveryEngine(
        rate_limit=args.rate_limit,
        timeout=args.timeout,
        verify_ssl=not args.no_verify_ssl,
        probe_paths=not args.no_probe,
    ) as engine:
        results = await engine.discover_bulk(args.urls, concurrency=args.concurrency)
        
        if args.json:
            engine.export_json(args.output)
            logger.info(f"Results exported to {args.output}")
        else:
            for result in results:
                print_result(result)
            
            # Print summary
            summary = engine.generate_summary(results)
            print(f"\n{'='*80}")
            print(f"SUMMARY")
            print(f"{'='*80}")
            print(f"Total Scanned: {summary.total_scanned}")
            print(f"Total Detected: {summary.total_detected}")
            print(f"High Confidence: {summary.high_confidence}")
            print(f"Medium Confidence: {summary.medium_confidence}")
            print(f"Low Confidence: {summary.low_confidence}")
            print(f"Errors: {summary.errors}")
            
            if summary.auth_types:
                print(f"\nAuthentication Types:")
                for auth_type, count in summary.auth_types.items():
                    print(f"  - {auth_type}: {count}")
            
            if summary.unique_tenants:
                print(f"\nUnique Tenants Found: {len(summary.unique_tenants)}")
            
            if summary.unique_clients:
                print(f"Unique Clients Found: {len(summary.unique_clients)}")


async def scan_from_file(args: argparse.Namespace) -> None:
    """Scan URLs from a file."""
    logger.info(f"Scanning URLs from file: {args.file}")
    
    async with DiscoveryEngine(
        rate_limit=args.rate_limit,
        timeout=args.timeout,
        verify_ssl=not args.no_verify_ssl,
        probe_paths=not args.no_probe,
    ) as engine:
        results = await engine.discover_from_file(args.file, concurrency=args.concurrency)
        
        if args.json:
            engine.export_json(args.output)
            logger.info(f"Results exported to {args.output}")
        else:
            # Print only detected results if --detected-only flag is set
            results_to_print = [r for r in results if r.detected] if args.detected_only else results
            
            for result in results_to_print:
                print_result(result)
            
            # Print summary
            summary = engine.generate_summary(results)
            print(f"\n{'='*80}")
            print(f"SUMMARY")
            print(f"{'='*80}")
            print(f"Total Scanned: {summary.total_scanned}")
            print(f"Total Detected: {summary.total_detected} ({summary.total_detected/summary.total_scanned*100:.1f}%)")
            print(f"High Confidence: {summary.high_confidence}")
            print(f"Medium Confidence: {summary.medium_confidence}")
            print(f"Low Confidence: {summary.low_confidence}")
            print(f"Errors: {summary.errors}")
            
            if summary.auth_types:
                print(f"\nAuthentication Types:")
                for auth_type, count in summary.auth_types.items():
                    print(f"  - {auth_type}: {count}")
            
            if summary.unique_tenants:
                print(f"\nUnique Tenants Found: {len(summary.unique_tenants)}")
                if args.verbose:
                    for tenant_id in summary.unique_tenants:
                        print(f"  - {tenant_id}")
            
            if summary.unique_clients:
                print(f"Unique Clients Found: {len(summary.unique_clients)}")
                if args.verbose:
                    for client_id in summary.unique_clients:
                        print(f"  - {client_id}")


def main():
    """Main entry point for CLI."""
    parser = argparse.ArgumentParser(
        description="Entra ID Discovery Tool - Identify Microsoft Entra ID protected applications",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan a single URL
  python example_cli.py --url https://app.example.com

  # Scan multiple URLs
  python example_cli.py --urls https://app1.example.com https://app2.example.com

  # Scan URLs from a file and export to JSON
  python example_cli.py --file urls.txt --json --output results.json

  # Scan with custom rate limit and concurrency
  python example_cli.py --file urls.txt --rate-limit 20 --concurrency 15

  # Scan without SSL verification (for testing)
  python example_cli.py --url https://test.local --no-verify-ssl
        """
    )
    
    # Input options
    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument(
        "--url",
        help="Single URL to scan"
    )
    input_group.add_argument(
        "--urls",
        nargs="+",
        help="Multiple URLs to scan"
    )
    input_group.add_argument(
        "--file",
        help="File containing URLs to scan (one per line)"
    )
    
    # Scan options
    parser.add_argument(
        "--rate-limit",
        type=float,
        default=10.0,
        help="Maximum requests per second (default: 10)"
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Request timeout in seconds (default: 30)"
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=10,
        help="Maximum concurrent scans (default: 10)"
    )
    parser.add_argument(
        "--no-verify-ssl",
        action="store_true",
        help="Disable SSL certificate verification"
    )
    parser.add_argument(
        "--no-probe",
        action="store_true",
        help="Disable probing of common authentication paths"
    )
    
    # Output options
    parser.add_argument(
        "--json",
        action="store_true",
        help="Export results as JSON"
    )
    parser.add_argument(
        "--output",
        default="discovery_results.json",
        help="Output file path for JSON export (default: discovery_results.json)"
    )
    parser.add_argument(
        "--detected-only",
        action="store_true",
        help="Show only detected Entra ID applications"
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Show verbose output including all IDs"
    )
    
    args = parser.parse_args()
    
    # Set logging level
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Run appropriate scan function
    try:
        if args.url:
            asyncio.run(scan_single_url(args))
        elif args.urls:
            asyncio.run(scan_multiple_urls(args))
        elif args.file:
            asyncio.run(scan_from_file(args))
    except KeyboardInterrupt:
        logger.info("Scan interrupted by user")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Error during scan: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
