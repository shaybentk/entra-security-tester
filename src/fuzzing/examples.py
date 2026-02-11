"""
Example Usage of Entra ID Security Testing Fuzzing Library

This script demonstrates how to use the fuzzing payloads library
to test Entra ID implementations for security vulnerabilities.
"""

import asyncio
import json
from typing import List

from fuzzing.payloads import (
    generate_all_payloads,
    TokenManipulationPayloads,
    EndpointFuzzingPayloads,
    BusinessLogicPayloads,
    Severity,
)
from fuzzing.executor import (
    FuzzingExecutor,
    ExecutionConfig,
    execute_fuzzing_campaign,
)
from fuzzing.detectors import VulnerabilityDetector


async def example_1_basic_usage():
    """Example 1: Basic usage - generate and execute all payloads"""
    print("=" * 70)
    print("Example 1: Basic Fuzzing Campaign")
    print("=" * 70)
    
    # Target configuration
    target_url = "https://example.com/api"
    sample_token = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJ0aWQiOiJ0ZW5hbnQtaWQiLCJhdWQiOiJhcGk6Ly9teS1hcHAifQ.signature"
    
    # Generate all 30 payloads
    payloads = generate_all_payloads(
        target_url=target_url,
        original_token=sample_token
    )
    
    print(f"\n✓ Generated {len(payloads)} attack vector payloads\n")
    
    # Display sample payload
    print("Sample Payload (Vector 1 - Modified Tenant ID):")
    print(f"  Name: {payloads[0].name}")
    print(f"  Severity: {payloads[0].severity.value}")
    print(f"  Category: {payloads[0].category}")
    print(f"  Description: {payloads[0].description}")
    print(f"  Remediation: {payloads[0].remediation[:100]}...")
    
    return payloads


async def example_2_category_specific():
    """Example 2: Test specific categories only"""
    print("\n" + "=" * 70)
    print("Example 2: Category-Specific Testing")
    print("=" * 70)
    
    target_url = "https://example.com/api"
    
    # Test only Token Manipulation vectors
    print("\n--- Token Manipulation Tests ---")
    token_gen = TokenManipulationPayloads(
        target_url=target_url,
        original_token="sample.jwt.token"
    )
    token_payloads = token_gen.generate_all()
    print(f"Generated {len(token_payloads)} token manipulation payloads")
    
    for payload in token_payloads[:3]:  # Show first 3
        print(f"  • Vector {payload.vector_id}: {payload.name} [{payload.severity.value}]")
    
    # Test only Endpoint Fuzzing vectors
    print("\n--- Endpoint Fuzzing Tests ---")
    endpoint_gen = EndpointFuzzingPayloads(target_url=target_url)
    endpoint_payloads = endpoint_gen.generate_all()
    print(f"Generated {len(endpoint_payloads)} endpoint fuzzing payloads")
    
    for payload in endpoint_payloads[:3]:  # Show first 3
        print(f"  • Vector {payload.vector_id}: {payload.name} [{payload.severity.value}]")
    
    # Test only Business Logic vectors
    print("\n--- Business Logic Tests ---")
    business_gen = BusinessLogicPayloads(target_url=target_url)
    business_payloads = business_gen.generate_all()
    print(f"Generated {len(business_payloads)} business logic payloads")
    
    for payload in business_payloads[:3]:  # Show first 3
        print(f"  • Vector {payload.vector_id}: {payload.name} [{payload.severity.value}]")


async def example_3_execution_with_config():
    """Example 3: Execute payloads with custom configuration"""
    print("\n" + "=" * 70)
    print("Example 3: Custom Execution Configuration")
    print("=" * 70)
    
    target_url = "https://example.com/api"
    
    # Generate payloads
    payloads = generate_all_payloads(target_url=target_url)
    
    # Custom configuration
    config = ExecutionConfig(
        timeout=30,
        max_retries=3,
        rate_limit=5,  # 5 requests per second
        delay_between_tests=0.5,  # 500ms delay
        parallel_requests=3,
        verbose=True,
        verify_ssl=False,  # For testing only!
        # Filter to high/critical severity only
        severity_threshold="high",
        # Test specific vectors
        vector_ids=[1, 2, 3, 4, 5, 15, 24],  # Critical vectors
        custom_headers={
            "X-Api-Key": "test-api-key"
        }
    )
    
    print("\nConfiguration:")
    print(f"  • Rate limit: {config.rate_limit} req/sec")
    print(f"  • Parallel requests: {config.parallel_requests}")
    print(f"  • Severity threshold: {config.severity_threshold}")
    print(f"  • Vectors to test: {config.vector_ids}")
    
    # Execute (commented out to avoid actual requests in example)
    # executor = FuzzingExecutor(config)
    # results = await executor.execute_all(payloads, target_url)
    
    print("\n✓ Configuration ready (execution commented out in example)")


async def example_4_vulnerability_detection():
    """Example 4: Analyze results for vulnerabilities"""
    print("\n" + "=" * 70)
    print("Example 4: Vulnerability Detection")
    print("=" * 70)
    
    # Simulate execution results (in real usage, these come from executor)
    from fuzzing.executor import ExecutionResult, ExecutionStatus
    
    # Create mock results
    mock_results = [
        ExecutionResult(
            vector_id=1,
            name="Modified Tenant ID",
            category="Token Manipulation",
            severity="critical",
            status=ExecutionStatus.SUCCESS,
            url="https://example.com/api",
            method="GET",
            request_headers={"Authorization": "Bearer fake.token"},
            status_code=200,  # Vulnerable: accepted modified tenant
            response_body='{"data": "sensitive tenant data"}'
        ),
        ExecutionResult(
            vector_id=4,
            name="Removed Signature",
            category="Token Manipulation",
            severity="critical",
            status=ExecutionStatus.SUCCESS,
            url="https://example.com/api",
            method="GET",
            request_headers={"Authorization": "Bearer unsigned.token"},
            status_code=401,  # Secure: rejected unsigned token
            response_body='{"error": "Invalid token"}'
        ),
        ExecutionResult(
            vector_id=15,
            name="SQL Injection",
            category="Endpoint Fuzzing",
            severity="critical",
            status=ExecutionStatus.SUCCESS,
            url="https://example.com/api",
            method="GET",
            request_headers={},
            status_code=500,  # Vulnerable: SQL error
            response_body='MySQL error: You have an error in your SQL syntax'
        ),
    ]
    
    # Initialize detector
    detector = VulnerabilityDetector()
    
    # Analyze results
    print("\nAnalyzing execution results...\n")
    detections = detector.detect_all(mock_results)
    
    # Display findings
    for detection in detections:
        status_icon = "🔴" if detection.detected else "🟢"
        print(f"{status_icon} Vector {detection.vector_id}: {detection.vulnerability_type.value}")
        print(f"   Detected: {detection.detected}")
        print(f"   Confidence: {detection.confidence:.2%}")
        if detection.detected:
            print(f"   Indicators: {', '.join(detection.indicators)}")
            print(f"   Impact: {detection.impact}")
        print()
    
    # Get summary
    summary = detector.get_vulnerability_summary()
    print("\nVulnerability Summary:")
    print(f"  • Total tests: {summary['total_tests']}")
    print(f"  • Vulnerabilities detected: {summary['vulnerabilities_detected']}")
    print(f"  • Detection rate: {summary['detection_rate']}")
    print(f"  • High confidence: {summary['by_confidence']['high']}")
    print(f"  • Medium confidence: {summary['by_confidence']['medium']}")
    
    # Get critical findings
    critical = detector.get_critical_findings(min_confidence=0.7)
    if critical:
        print(f"\n🚨 Critical Findings ({len(critical)}):")
        for finding in critical:
            print(f"  • {finding.vulnerability_type.value} (confidence: {finding.confidence:.2%})")
            print(f"    Remediation: {finding.remediation[:80]}...")


async def example_5_export_results():
    """Example 5: Export results to JSON"""
    print("\n" + "=" * 70)
    print("Example 5: Export Results")
    print("=" * 70)
    
    target_url = "https://example.com/api"
    
    # Generate payloads
    payloads = generate_all_payloads(target_url=target_url)
    
    # Export payloads to JSON
    payloads_data = [p.to_dict() for p in payloads]
    
    # Save to file (example)
    output_file = "fuzzing_payloads.json"
    with open(output_file, 'w') as f:
        json.dump(payloads_data, f, indent=2)
    
    print(f"\n✓ Exported {len(payloads)} payloads to {output_file}")
    print(f"  File size: {len(json.dumps(payloads_data, indent=2))} bytes")
    
    # Show sample structure
    print("\nSample payload structure:")
    print(json.dumps(payloads_data[0], indent=2)[:500] + "...")


async def example_6_filter_by_severity():
    """Example 6: Filter payloads by severity"""
    print("\n" + "=" * 70)
    print("Example 6: Filter by Severity")
    print("=" * 70)
    
    target_url = "https://example.com/api"
    payloads = generate_all_payloads(target_url=target_url)
    
    # Count by severity
    by_severity = {}
    for payload in payloads:
        severity = payload.severity.value
        by_severity[severity] = by_severity.get(severity, 0) + 1
    
    print("\nPayloads by Severity:")
    for severity, count in sorted(by_severity.items()):
        print(f"  {severity.upper()}: {count} payloads")
    
    # Filter critical only
    critical_payloads = [p for p in payloads if p.severity == Severity.CRITICAL]
    print(f"\n🔴 Critical Severity Payloads ({len(critical_payloads)}):")
    for payload in critical_payloads:
        print(f"  • Vector {payload.vector_id}: {payload.name}")


async def example_7_progress_tracking():
    """Example 7: Track execution progress"""
    print("\n" + "=" * 70)
    print("Example 7: Progress Tracking")
    print("=" * 70)
    
    target_url = "https://example.com/api"
    payloads = generate_all_payloads(target_url=target_url)
    
    # Progress callback
    def progress_callback(current: int, total: int):
        percentage = (current / total) * 100
        bar_length = 40
        filled = int(bar_length * current / total)
        bar = "█" * filled + "░" * (bar_length - filled)
        print(f"\rProgress: [{bar}] {current}/{total} ({percentage:.1f}%)", end="")
        if current == total:
            print()  # New line when complete
    
    print("\nSimulating progress tracking:")
    print("(In actual usage, this would track real execution)")
    
    # Simulate progress
    for i in range(1, len(payloads) + 1):
        progress_callback(i, len(payloads))
        await asyncio.sleep(0.05)  # Simulate work
    
    print("\n✓ Execution complete!")


async def example_8_targeted_testing():
    """Example 8: Targeted testing for specific vulnerabilities"""
    print("\n" + "=" * 70)
    print("Example 8: Targeted Vulnerability Testing")
    print("=" * 70)
    
    target_url = "https://example.com/api"
    token = "sample.jwt.token"
    
    # Scenario 1: Test token validation only
    print("\n📋 Scenario 1: Token Validation Testing")
    token_gen = TokenManipulationPayloads(target_url, token)
    
    # Test specific vectors
    tests = [
        ("Signature bypass", token_gen.vector_4_removed_signature()),
        ("Algorithm confusion", token_gen.vector_5_algorithm_none()),
        ("Issuer validation", token_gen.vector_3_modified_iss()),
    ]
    
    for name, payload in tests:
        print(f"  • {name}: Vector {payload.vector_id} ready")
    
    # Scenario 2: Test injection attacks
    print("\n📋 Scenario 2: Injection Attack Testing")
    endpoint_gen = EndpointFuzzingPayloads(target_url)
    
    injection_tests = [
        ("SQL Injection", endpoint_gen.vector_15_sql_injection()),
        ("XSS", endpoint_gen.vector_13_xss_in_state()),
        ("XXE", endpoint_gen.vector_17_xxe_saml()),
    ]
    
    for name, payload in injection_tests:
        print(f"  • {name}: Vector {payload.vector_id} ready")
    
    # Scenario 3: Test multi-tenancy
    print("\n📋 Scenario 3: Multi-Tenancy Security")
    all_gen = [
        TokenManipulationPayloads(target_url, token),
        BusinessLogicPayloads(target_url)
    ]
    
    tenancy_tests = [
        all_gen[0].vector_1_modified_tid(),  # Modified tenant ID
        all_gen[0].vector_9_cross_tenant_reuse(),  # Cross-tenant token
        all_gen[1].vector_24_resource_id_guessing(),  # IDOR
    ]
    
    for payload in tenancy_tests:
        print(f"  • {payload.name}: Vector {payload.vector_id} ready")


async def main():
    """Run all examples"""
    print("\n" + "=" * 70)
    print("Entra ID Security Testing - Fuzzing Library Examples")
    print("=" * 70)
    
    try:
        # Run examples
        await example_1_basic_usage()
        await example_2_category_specific()
        await example_3_execution_with_config()
        await example_4_vulnerability_detection()
        await example_5_export_results()
        await example_6_filter_by_severity()
        await example_7_progress_tracking()
        await example_8_targeted_testing()
        
        print("\n" + "=" * 70)
        print("✓ All examples completed successfully!")
        print("=" * 70)
        print("\n📚 Next Steps:")
        print("  1. Review the generated payloads")
        print("  2. Configure ExecutionConfig for your target")
        print("  3. Run fuzzing campaign against authorized targets only")
        print("  4. Analyze detection results")
        print("  5. Generate security report")
        print("\n⚠️  WARNING: Only test systems you own or have explicit permission to test!")
        print("=" * 70 + "\n")
        
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    asyncio.run(main())
