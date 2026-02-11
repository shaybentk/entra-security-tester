"""
Practical Examples for Entra ID Discovery Module

This file contains real-world usage examples demonstrating various
scenarios for the discovery module.
"""

import asyncio
import json
from pathlib import Path

from .discovery import DiscoveryEngine, DiscoveryResult
from .patterns import EntraIDPatterns, DetectionConfidence


async def example_1_single_url():
    """
    Example 1: Scan a single URL for Entra ID authentication.
    """
    print("\n" + "="*80)
    print("Example 1: Single URL Scan")
    print("="*80)
    
    async with DiscoveryEngine() as engine:
        result = await engine.discover_url("https://portal.azure.com")
        
        print(f"\nURL: {result.url}")
        print(f"Detected: {result.detected}")
        
        if result.detected:
            print(f"Confidence: {result.confidence.value}")
            print(f"Auth Type: {result.auth_type.value}")
            
            if result.evidence.tenant_ids:
                print(f"Tenant IDs found: {len(result.evidence.tenant_ids)}")
            
            if result.evidence.endpoints:
                print(f"\nOAuth/OIDC Endpoints:")
                for name, url in result.evidence.endpoints.items():
                    print(f"  {name}: {url}")


async def example_2_bulk_scan():
    """
    Example 2: Scan multiple URLs concurrently.
    """
    print("\n" + "="*80)
    print("Example 2: Bulk URL Scan")
    print("="*80)
    
    # Sample URLs to test
    urls = [
        "https://portal.azure.com",
        "https://outlook.office.com",
        "https://teams.microsoft.com",
        "https://example.com",
        "https://github.com",
    ]
    
    async with DiscoveryEngine(rate_limit=5, timeout=15) as engine:
        results = await engine.discover_bulk(urls, concurrency=3)
        
        detected_count = sum(1 for r in results if r.detected)
        print(f"\nScanned {len(results)} URLs")
        print(f"Detected Entra ID: {detected_count}/{len(results)}")
        
        print("\nDetailed Results:")
        for result in results:
            status = "✓ DETECTED" if result.detected else "✗ Not detected"
            print(f"  {result.url}: {status}")
            if result.detected:
                print(f"    - Confidence: {result.confidence.value}")
                print(f"    - Type: {result.auth_type.value}")


async def example_3_file_based_scan():
    """
    Example 3: Scan URLs from a file and export results.
    """
    print("\n" + "="*80)
    print("Example 3: File-Based Scan with JSON Export")
    print("="*80)
    
    # Create a sample URLs file
    sample_urls = [
        "# Sample URLs for testing",
        "https://portal.azure.com",
        "https://myapps.microsoft.com",
        "",  # Empty line
        "https://example.com",
        "https://login.microsoftonline.com",
    ]
    
    urls_file = Path("sample_urls.txt")
    urls_file.write_text("\n".join(sample_urls))
    print(f"Created sample file: {urls_file}")
    
    async with DiscoveryEngine(rate_limit=10) as engine:
        results = await engine.discover_from_file(str(urls_file), concurrency=5)
        
        # Export to JSON
        output_file = "example_results.json"
        engine.export_json(output_file, include_summary=True)
        print(f"\nResults exported to: {output_file}")
        
        # Generate and display summary
        summary = engine.generate_summary(results)
        print(f"\nSummary:")
        print(f"  Total Scanned: {summary.total_scanned}")
        print(f"  Total Detected: {summary.total_detected}")
        print(f"  Detection Rate: {summary.total_detected/summary.total_scanned*100:.1f}%")
        
        if summary.unique_tenants:
            print(f"  Unique Tenants: {len(summary.unique_tenants)}")
    
    # Cleanup
    # urls_file.unlink()
    # Path(output_file).unlink()


async def example_4_pattern_extraction():
    """
    Example 4: Extract metadata from responses using pattern matching.
    """
    print("\n" + "="*80)
    print("Example 4: Pattern Matching and Metadata Extraction")
    print("="*80)
    
    # Sample OIDC configuration response
    sample_metadata = """
    {
        "issuer": "https://login.microsoftonline.com/12345678-1234-1234-1234-123456789012/v2.0",
        "authorization_endpoint": "https://login.microsoftonline.com/12345678-1234-1234-1234-123456789012/oauth2/v2.0/authorize",
        "token_endpoint": "https://login.microsoftonline.com/12345678-1234-1234-1234-123456789012/oauth2/v2.0/token",
        "jwks_uri": "https://login.microsoftonline.com/12345678-1234-1234-1234-123456789012/discovery/v2.0/keys",
        "tenant_id": "12345678-1234-1234-1234-123456789012",
        "client_id": "abcdef00-1111-2222-3333-444444444444"
    }
    """
    
    # Extract tenant IDs
    tenant_ids = EntraIDPatterns.extract_tenant_id(sample_metadata)
    print(f"Extracted Tenant IDs: {tenant_ids}")
    
    # Extract client IDs
    client_ids = EntraIDPatterns.extract_client_id(sample_metadata)
    print(f"Extracted Client IDs: {client_ids}")
    
    # Extract endpoints
    endpoints = EntraIDPatterns.extract_endpoints(sample_metadata)
    print(f"\nExtracted Endpoints:")
    for name, url in endpoints.items():
        print(f"  {name}: {url}")
    
    # Match body patterns
    body_patterns = EntraIDPatterns.match_body_pattern(sample_metadata)
    print(f"\nMatched Body Patterns:")
    for pattern in body_patterns:
        print(f"  - {pattern.description} (confidence: {pattern.confidence.value})")


async def example_5_custom_configuration():
    """
    Example 5: Use custom configuration for specific scenarios.
    """
    print("\n" + "="*80)
    print("Example 5: Custom Configuration")
    print("="*80)
    
    # Scenario: Testing internal applications without SSL verification
    print("\nScenario: Internal testing with relaxed SSL")
    
    async with DiscoveryEngine(
        rate_limit=20.0,           # Higher rate for internal network
        timeout=10.0,              # Shorter timeout for local apps
        max_retries=2,             # Fewer retries
        verify_ssl=False,          # Skip SSL verification
        probe_paths=True,          # Still probe common paths
    ) as engine:
        # This is just an example - would need actual internal URLs
        result = await engine.discover_url("https://example.com")
        print(f"Scan completed: {result.url}")
        print(f"HTTP Status: {result.http_status}")


async def example_6_high_volume_scanning():
    """
    Example 6: High-volume scanning with progress tracking.
    """
    print("\n" + "="*80)
    print("Example 6: High-Volume Scanning")
    print("="*80)
    
    # Generate a large list of URLs (simulated)
    urls = [f"https://app{i}.example.com" for i in range(50)]
    
    async with DiscoveryEngine(rate_limit=15, timeout=20) as engine:
        print(f"\nScanning {len(urls)} URLs...")
        
        # Process in batches for better progress tracking
        batch_size = 10
        all_results = []
        
        for i in range(0, len(urls), batch_size):
            batch = urls[i:i+batch_size]
            batch_results = await engine.discover_bulk(batch, concurrency=5)
            all_results.extend(batch_results)
            
            # Progress update
            detected = sum(1 for r in all_results if r.detected)
            print(f"Progress: {len(all_results)}/{len(urls)} scanned, {detected} detected")
        
        # Final summary
        summary = engine.generate_summary(all_results)
        print(f"\nFinal Results:")
        print(f"  Total: {summary.total_scanned}")
        print(f"  Detected: {summary.total_detected} ({summary.total_detected/summary.total_scanned*100:.1f}%)")
        print(f"  High Confidence: {summary.high_confidence}")
        print(f"  Medium Confidence: {summary.medium_confidence}")
        print(f"  Low Confidence: {summary.low_confidence}")


async def example_7_filtering_results():
    """
    Example 7: Filter and analyze results based on criteria.
    """
    print("\n" + "="*80)
    print("Example 7: Filtering and Analysis")
    print("="*80)
    
    urls = [
        "https://portal.azure.com",
        "https://example.com",
        "https://myapps.microsoft.com",
    ]
    
    async with DiscoveryEngine() as engine:
        results = await engine.discover_bulk(urls)
        
        # Filter high-confidence detections
        high_confidence = [
            r for r in results 
            if r.detected and r.confidence == DetectionConfidence.HIGH
        ]
        print(f"\nHigh-confidence detections: {len(high_confidence)}")
        for result in high_confidence:
            print(f"  - {result.url}")
            print(f"    Tenant IDs: {result.evidence.tenant_ids}")
        
        # Filter by authentication type
        from patterns import AuthenticationType
        oidc_apps = [
            r for r in results 
            if r.detected and r.auth_type == AuthenticationType.OIDC
        ]
        print(f"\nOIDC applications: {len(oidc_apps)}")
        
        # Find applications with exposed tenant IDs
        apps_with_tenants = [
            r for r in results 
            if r.detected and len(r.evidence.tenant_ids) > 0
        ]
        print(f"\nApplications with exposed tenant IDs: {len(apps_with_tenants)}")
        
        # Collect all unique tenant IDs across results
        all_tenant_ids = set()
        for result in results:
            all_tenant_ids.update(result.evidence.tenant_ids)
        print(f"\nUnique tenant IDs found: {len(all_tenant_ids)}")
        if all_tenant_ids:
            print("Tenant IDs:")
            for tid in all_tenant_ids:
                print(f"  - {tid}")


async def example_8_error_handling():
    """
    Example 8: Proper error handling and resilience.
    """
    print("\n" + "="*80)
    print("Example 8: Error Handling")
    print("="*80)
    
    # Mix of valid and invalid URLs
    urls = [
        "https://portal.azure.com",
        "https://invalid-domain-that-does-not-exist-12345.com",
        "https://example.com",
        "not-a-valid-url",
    ]
    
    async with DiscoveryEngine(max_retries=2, timeout=10) as engine:
        results = await engine.discover_bulk(urls, concurrency=2)
        
        # Separate successful and failed scans
        successful = [r for r in results if not r.error]
        failed = [r for r in results if r.error]
        
        print(f"\nSuccessful scans: {len(successful)}")
        print(f"Failed scans: {len(failed)}")
        
        if failed:
            print("\nFailed URLs:")
            for result in failed:
                print(f"  - {result.url}")
                print(f"    Error: {result.error}")
        
        # Still analyze successful results
        if successful:
            detected = sum(1 for r in successful if r.detected)
            print(f"\nFrom successful scans:")
            print(f"  Detected Entra ID: {detected}/{len(successful)}")


async def main():
    """Run all examples."""
    examples = [
        ("Single URL Scan", example_1_single_url),
        ("Bulk URL Scan", example_2_bulk_scan),
        ("File-Based Scan", example_3_file_based_scan),
        ("Pattern Extraction", example_4_pattern_extraction),
        ("Custom Configuration", example_5_custom_configuration),
        ("High-Volume Scanning", example_6_high_volume_scanning),
        ("Filtering Results", example_7_filtering_results),
        ("Error Handling", example_8_error_handling),
    ]
    
    print("\n" + "="*80)
    print("ENTRA ID DISCOVERY MODULE - PRACTICAL EXAMPLES")
    print("="*80)
    print("\nThese examples demonstrate various use cases for the discovery module.")
    print("Note: Some examples use real Microsoft URLs which may or may not be accessible.")
    print("="*80)
    
    for i, (name, example_func) in enumerate(examples, 1):
        try:
            await example_func()
        except Exception as e:
            print(f"\n❌ Error in example {i} ({name}): {e}")
        
        # Small delay between examples
        await asyncio.sleep(0.5)
    
    print("\n" + "="*80)
    print("All examples completed!")
    print("="*80)


if __name__ == "__main__":
    # Run all examples
    asyncio.run(main())
    
    # Or run individual examples:
    # asyncio.run(example_1_single_url())
    # asyncio.run(example_2_bulk_scan())
    # asyncio.run(example_3_file_based_scan())
    # asyncio.run(example_4_pattern_extraction())
