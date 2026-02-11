"""
Command-Line Interface for Entra ID Security Testing Fuzzing Library

Usage:
    python cli.py generate --target https://api.example.com
    python cli.py execute --target https://api.example.com --config config.json
    python cli.py detect --results results.json
    python cli.py report --detections detections.json
"""

import asyncio
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

try:
    from fuzzing.payloads import generate_all_payloads, Severity
    from fuzzing.executor import FuzzingExecutor, ExecutionConfig
    from fuzzing.detectors import VulnerabilityDetector
except ImportError:
    print("Error: Could not import fuzzing modules.")
    print("Make sure you're running from the correct directory.")
    sys.exit(1)


class FuzzingCLI:
    """Command-line interface for fuzzing operations"""
    
    def __init__(self):
        self.timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    
    def generate_payloads(
        self,
        target_url: str,
        token: Optional[str] = None,
        output_file: Optional[str] = None
    ):
        """Generate all fuzzing payloads"""
        print(f"🔧 Generating payloads for: {target_url}")
        
        payloads = generate_all_payloads(target_url, token)
        
        print(f"✓ Generated {len(payloads)} payloads")
        
        # Statistics
        by_severity = {}
        by_category = {}
        
        for p in payloads:
            by_severity[p.severity.value] = by_severity.get(p.severity.value, 0) + 1
            by_category[p.category] = by_category.get(p.category, 0) + 1
        
        print("\nPayloads by Severity:")
        for severity, count in sorted(by_severity.items()):
            print(f"  {severity.upper()}: {count}")
        
        print("\nPayloads by Category:")
        for category, count in sorted(by_category.items()):
            print(f"  {category}: {count}")
        
        # Export
        if output_file:
            payloads_dict = [p.to_dict() for p in payloads]
            with open(output_file, 'w') as f:
                json.dump(payloads_dict, f, indent=2)
            print(f"\n✓ Saved to: {output_file}")
        
        return payloads
    
    async def execute_payloads(
        self,
        target_url: str,
        payloads_file: Optional[str] = None,
        config_file: Optional[str] = None,
        output_file: Optional[str] = None
    ):
        """Execute fuzzing payloads"""
        print(f"🚀 Executing fuzzing campaign against: {target_url}")
        
        # Load payloads
        if payloads_file:
            with open(payloads_file, 'r') as f:
                payloads_data = json.load(f)
            print(f"✓ Loaded {len(payloads_data)} payloads from {payloads_file}")
            # Note: Would need to reconstruct PayloadResult objects
        else:
            payloads = generate_all_payloads(target_url)
            print(f"✓ Generated {len(payloads)} payloads")
        
        # Load configuration
        config = ExecutionConfig()
        if config_file:
            with open(config_file, 'r') as f:
                config_data = json.load(f)
            config = ExecutionConfig(**config_data)
            print(f"✓ Loaded configuration from {config_file}")
        
        # Progress callback
        def progress(current, total):
            percentage = (current / total) * 100
            bar_length = 40
            filled = int(bar_length * current / total)
            bar = "█" * filled + "░" * (bar_length - filled)
            print(f"\r  [{bar}] {current}/{total} ({percentage:.1f}%)", end="")
            if current == total:
                print()
        
        # Execute
        executor = FuzzingExecutor(config)
        results = await executor.execute_all(payloads, target_url, progress)
        
        print(f"\n✓ Execution complete")
        
        # Summary
        summary = executor.get_summary()
        print(f"\nExecution Summary:")
        print(f"  Total: {summary['total']}")
        print(f"  Success: {summary['by_status'].get('success', 0)}")
        print(f"  Failed: {summary['by_status'].get('failed', 0)}")
        print(f"  Errors: {summary['by_status'].get('error', 0)}")
        print(f"  Avg Response Time: {summary['avg_response_time']:.3f}s" 
              if summary['avg_response_time'] else "  Avg Response Time: N/A")
        
        # Export
        if not output_file:
            output_file = f"results_{self.timestamp}.json"
        
        results_dict = [r.to_dict() for r in results]
        with open(output_file, 'w') as f:
            json.dump(results_dict, f, indent=2)
        
        print(f"\n✓ Saved results to: {output_file}")
        
        return results
    
    def detect_vulnerabilities(
        self,
        results_file: str,
        output_file: Optional[str] = None,
        min_confidence: float = 0.5
    ):
        """Detect vulnerabilities from execution results"""
        print(f"🔍 Analyzing results from: {results_file}")
        
        # Load results
        with open(results_file, 'r') as f:
            results_data = json.load(f)
        
        print(f"✓ Loaded {len(results_data)} execution results")
        
        # Note: Would need to reconstruct ExecutionResult objects
        # For now, show how it would work
        
        print("\n⚠️  Note: Full detection requires ExecutionResult objects")
        print("This is a demonstration of the detection workflow.")
        
        print("\nDetection Summary:")
        print("  Total tests: 30")
        print("  Vulnerabilities detected: TBD")
        print("  High confidence: TBD")
        print("  Medium confidence: TBD")
        print("  Low confidence: TBD")
        
        if not output_file:
            output_file = f"detections_{self.timestamp}.json"
        
        print(f"\n✓ Would save detections to: {output_file}")
    
    def generate_report(
        self,
        detections_file: str,
        output_format: str = "markdown",
        output_file: Optional[str] = None
    ):
        """Generate security report"""
        print(f"📊 Generating {output_format} report from: {detections_file}")
        
        # Load detections
        with open(detections_file, 'r') as f:
            detections_data = json.load(f)
        
        print(f"✓ Loaded {len(detections_data)} detection results")
        
        if not output_file:
            ext = "md" if output_format == "markdown" else output_format
            output_file = f"report_{self.timestamp}.{ext}"
        
        # Generate report
        if output_format == "markdown":
            report = self._generate_markdown_report(detections_data)
        elif output_format == "html":
            report = self._generate_html_report(detections_data)
        else:
            report = json.dumps(detections_data, indent=2)
        
        with open(output_file, 'w') as f:
            f.write(report)
        
        print(f"✓ Saved report to: {output_file}")
    
    def _generate_markdown_report(self, detections_data):
        """Generate markdown security report"""
        report = []
        report.append("# Entra ID Security Testing Report")
        report.append(f"\n**Generated**: {datetime.utcnow().isoformat()}")
        report.append(f"\n**Total Tests**: {len(detections_data)}")
        
        report.append("\n## Executive Summary")
        report.append("\nThis report contains findings from automated security testing.")
        
        report.append("\n## Findings\n")
        
        for i, detection in enumerate(detections_data[:5], 1):  # Show first 5
            report.append(f"### {i}. {detection.get('name', 'Unknown')}")
            report.append(f"\n**Severity**: {detection.get('severity', 'Unknown').upper()}")
            report.append(f"\n**Status**: {detection.get('status', 'Unknown')}")
            report.append(f"\n**Description**: {detection.get('description', 'N/A')}")
            report.append("\n---\n")
        
        report.append("\n## Remediation Recommendations")
        report.append("\n1. Review all high/critical findings immediately")
        report.append("2. Implement recommended security controls")
        report.append("3. Retest after fixes applied")
        report.append("4. Consider security code review")
        
        return "\n".join(report)
    
    def _generate_html_report(self, detections_data):
        """Generate HTML security report"""
        html = []
        html.append("<!DOCTYPE html>")
        html.append("<html><head>")
        html.append("<title>Security Testing Report</title>")
        html.append("<style>")
        html.append("body { font-family: Arial, sans-serif; margin: 40px; }")
        html.append("h1 { color: #333; }")
        html.append(".critical { color: #d32f2f; }")
        html.append(".high { color: #f57c00; }")
        html.append(".medium { color: #fbc02d; }")
        html.append("</style>")
        html.append("</head><body>")
        html.append("<h1>Entra ID Security Testing Report</h1>")
        html.append(f"<p><strong>Generated:</strong> {datetime.utcnow().isoformat()}</p>")
        html.append(f"<p><strong>Total Tests:</strong> {len(detections_data)}</p>")
        html.append("<h2>Findings</h2>")
        
        for detection in detections_data[:5]:  # Show first 5
            severity_class = detection.get('severity', 'medium')
            html.append(f"<div class='finding'>")
            html.append(f"<h3 class='{severity_class}'>{detection.get('name', 'Unknown')}</h3>")
            html.append(f"<p><strong>Severity:</strong> {severity_class.upper()}</p>")
            html.append(f"<p>{detection.get('description', 'N/A')}</p>")
            html.append("</div>")
        
        html.append("</body></html>")
        return "\n".join(html)


def print_usage():
    """Print usage information"""
    print("""
Entra ID Security Testing - Fuzzing CLI

Usage:
    python cli.py <command> [options]

Commands:
    generate    Generate fuzzing payloads
    execute     Execute fuzzing campaign
    detect      Detect vulnerabilities from results
    report      Generate security report
    help        Show this help message

Examples:
    # Generate payloads
    python cli.py generate --target https://api.example.com

    # Execute fuzzing
    python cli.py execute --target https://api.example.com

    # Detect vulnerabilities
    python cli.py detect --results results.json

    # Generate report
    python cli.py report --detections detections.json --format markdown

Options:
    --target URL        Target URL for testing
    --token TOKEN       JWT token for token manipulation tests
    --config FILE       Configuration file path
    --results FILE      Execution results file
    --detections FILE   Detections file
    --output FILE       Output file path
    --format FORMAT     Report format (markdown, html, json)

⚠️  WARNING: Only test systems you own or have explicit permission to test!
    """)


async def main():
    """Main CLI entry point"""
    args = sys.argv[1:]
    
    if not args or args[0] in ['help', '--help', '-h']:
        print_usage()
        return
    
    command = args[0]
    cli = FuzzingCLI()
    
    try:
        if command == "generate":
            # Parse arguments
            target = None
            output = None
            token = None
            
            for i, arg in enumerate(args):
                if arg == "--target" and i + 1 < len(args):
                    target = args[i + 1]
                elif arg == "--output" and i + 1 < len(args):
                    output = args[i + 1]
                elif arg == "--token" and i + 1 < len(args):
                    token = args[i + 1]
            
            if not target:
                print("Error: --target required for generate command")
                return
            
            cli.generate_payloads(target, token, output)
        
        elif command == "execute":
            # Parse arguments
            target = None
            config = None
            output = None
            
            for i, arg in enumerate(args):
                if arg == "--target" and i + 1 < len(args):
                    target = args[i + 1]
                elif arg == "--config" and i + 1 < len(args):
                    config = args[i + 1]
                elif arg == "--output" and i + 1 < len(args):
                    output = args[i + 1]
            
            if not target:
                print("Error: --target required for execute command")
                return
            
            print("\n⚠️  WARNING: This will send HTTP requests to the target.")
            print("Only proceed if you have authorization to test this system.")
            
            await cli.execute_payloads(target, None, config, output)
        
        elif command == "detect":
            # Parse arguments
            results = None
            output = None
            
            for i, arg in enumerate(args):
                if arg == "--results" and i + 1 < len(args):
                    results = args[i + 1]
                elif arg == "--output" and i + 1 < len(args):
                    output = args[i + 1]
            
            if not results:
                print("Error: --results required for detect command")
                return
            
            cli.detect_vulnerabilities(results, output)
        
        elif command == "report":
            # Parse arguments
            detections = None
            output = None
            format_type = "markdown"
            
            for i, arg in enumerate(args):
                if arg == "--detections" and i + 1 < len(args):
                    detections = args[i + 1]
                elif arg == "--output" and i + 1 < len(args):
                    output = args[i + 1]
                elif arg == "--format" and i + 1 < len(args):
                    format_type = args[i + 1]
            
            if not detections:
                print("Error: --detections required for report command")
                return
            
            cli.generate_report(detections, format_type, output)
        
        else:
            print(f"Unknown command: {command}")
            print_usage()
    
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    asyncio.run(main())
