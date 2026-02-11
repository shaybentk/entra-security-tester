"""
Unit Tests for Reporting Module

This module contains unit tests for the reporting engine components.
"""

import unittest
from datetime import datetime
from pathlib import Path
import tempfile
import json

from reporting import (
    SecurityReporter,
    Finding,
    FindingSeverity,
    FindingCategory,
    FindingStatus,
    RemediationGuidance,
    ScanMetadata,
    JSONFormatter,
    MarkdownFormatter,
    HTMLFormatter,
    CSVFormatter,
)


class TestFinding(unittest.TestCase):
    """Test Finding class"""
    
    def test_finding_creation(self):
        """Test basic finding creation"""
        finding = Finding(
            id="test-001",
            title="Test Finding",
            description="Test description",
            severity=FindingSeverity.HIGH,
            category=FindingCategory.TOKEN_VALIDATION,
        )
        
        self.assertEqual(finding.id, "test-001")
        self.assertEqual(finding.title, "Test Finding")
        self.assertEqual(finding.severity, FindingSeverity.HIGH)
        self.assertEqual(finding.category, FindingCategory.TOKEN_VALIDATION)
    
    def test_finding_auto_id(self):
        """Test automatic ID generation"""
        finding = Finding(
            id="",
            title="Test Finding",
            description="Test description",
            severity=FindingSeverity.MEDIUM,
            category=FindingCategory.FUZZING,
        )
        
        self.assertIsNotNone(finding.id)
        self.assertGreater(len(finding.id), 0)
    
    def test_severity_priority(self):
        """Test severity priority ordering"""
        self.assertGreater(
            FindingSeverity.CRITICAL.priority,
            FindingSeverity.HIGH.priority
        )
        self.assertGreater(
            FindingSeverity.HIGH.priority,
            FindingSeverity.MEDIUM.priority
        )
    
    def test_matches_severity(self):
        """Test severity matching"""
        finding = Finding(
            id="", title="Test", description="Test",
            severity=FindingSeverity.HIGH,
            category=FindingCategory.TOKEN_VALIDATION
        )
        
        self.assertTrue(finding.matches_severity(FindingSeverity.HIGH))
        self.assertTrue(finding.matches_severity(FindingSeverity.MEDIUM))
        self.assertFalse(finding.matches_severity(FindingSeverity.CRITICAL))
    
    def test_matches_category(self):
        """Test category matching"""
        finding = Finding(
            id="", title="Test", description="Test",
            severity=FindingSeverity.MEDIUM,
            category=FindingCategory.OAUTH_FLOW
        )
        
        self.assertTrue(finding.matches_category([FindingCategory.OAUTH_FLOW]))
        self.assertTrue(finding.matches_category([
            FindingCategory.TOKEN_VALIDATION,
            FindingCategory.OAUTH_FLOW
        ]))
        self.assertFalse(finding.matches_category([FindingCategory.DISCOVERY]))
    
    def test_finding_to_dict(self):
        """Test finding serialization"""
        remediation = RemediationGuidance(
            summary="Fix the issue",
            detailed_steps=["Step 1", "Step 2"]
        )
        
        finding = Finding(
            id="test-001",
            title="Test Finding",
            description="Test description",
            severity=FindingSeverity.CRITICAL,
            category=FindingCategory.TOKEN_MANIPULATION,
            remediation=remediation
        )
        
        data = finding.to_dict()
        
        self.assertEqual(data['id'], "test-001")
        self.assertEqual(data['severity'], "CRITICAL")
        self.assertIn('remediation', data)
        self.assertEqual(data['remediation']['summary'], "Fix the issue")


class TestSecurityReporter(unittest.TestCase):
    """Test SecurityReporter class"""
    
    def setUp(self):
        """Set up test reporter"""
        self.reporter = SecurityReporter(
            scan_id="test-scan-001",
            target="https://test.example.com",
            scan_type="test"
        )
    
    def test_reporter_initialization(self):
        """Test reporter initialization"""
        self.assertEqual(self.reporter.metadata.scan_id, "test-scan-001")
        self.assertEqual(self.reporter.metadata.target, "https://test.example.com")
        self.assertEqual(len(self.reporter.findings), 0)
        self.assertFalse(self.reporter._finalized)
    
    def test_add_finding(self):
        """Test adding findings"""
        finding = Finding(
            id="", title="Test", description="Test",
            severity=FindingSeverity.HIGH,
            category=FindingCategory.TOKEN_VALIDATION
        )
        
        self.reporter.add_finding(finding)
        self.assertEqual(len(self.reporter.findings), 1)
    
    def test_add_findings(self):
        """Test adding multiple findings"""
        findings = [
            Finding(
                id="", title=f"Test {i}", description=f"Test {i}",
                severity=FindingSeverity.MEDIUM,
                category=FindingCategory.FUZZING
            )
            for i in range(5)
        ]
        
        self.reporter.add_findings(findings)
        self.assertEqual(len(self.reporter.findings), 5)
    
    def test_filter_by_severity(self):
        """Test filtering by severity"""
        findings = [
            Finding(id="", title="Critical", description="Test",
                   severity=FindingSeverity.CRITICAL,
                   category=FindingCategory.TOKEN_VALIDATION),
            Finding(id="", title="High", description="Test",
                   severity=FindingSeverity.HIGH,
                   category=FindingCategory.TOKEN_VALIDATION),
            Finding(id="", title="Medium", description="Test",
                   severity=FindingSeverity.MEDIUM,
                   category=FindingCategory.TOKEN_VALIDATION),
        ]
        
        self.reporter.add_findings(findings)
        
        critical = self.reporter.filter_findings(min_severity=FindingSeverity.CRITICAL)
        self.assertEqual(len(critical), 1)
        
        high_and_above = self.reporter.filter_findings(min_severity=FindingSeverity.HIGH)
        self.assertEqual(len(high_and_above), 2)
    
    def test_filter_by_category(self):
        """Test filtering by category"""
        findings = [
            Finding(id="", title="Discovery", description="Test",
                   severity=FindingSeverity.INFO,
                   category=FindingCategory.DISCOVERY),
            Finding(id="", title="Token", description="Test",
                   severity=FindingSeverity.HIGH,
                   category=FindingCategory.TOKEN_VALIDATION),
            Finding(id="", title="Fuzzing", description="Test",
                   severity=FindingSeverity.MEDIUM,
                   category=FindingCategory.FUZZING),
        ]
        
        self.reporter.add_findings(findings)
        
        token_findings = self.reporter.filter_findings(
            categories=[FindingCategory.TOKEN_VALIDATION]
        )
        self.assertEqual(len(token_findings), 1)
    
    def test_finalize(self):
        """Test report finalization"""
        findings = [
            Finding(id="", title=f"Test {i}", description="Test",
                   severity=FindingSeverity.HIGH,
                   category=FindingCategory.TOKEN_VALIDATION)
            for i in range(3)
        ]
        
        self.reporter.add_findings(findings)
        self.reporter.finalize()
        
        self.assertTrue(self.reporter._finalized)
        self.assertIsNotNone(self.reporter.summary)
        self.assertEqual(self.reporter.summary.total_findings, 3)
        self.assertIsNotNone(self.reporter.metadata.end_time)
    
    def test_summary_statistics(self):
        """Test summary statistics generation"""
        findings = [
            Finding(id="", title="Critical 1", description="Test",
                   severity=FindingSeverity.CRITICAL,
                   category=FindingCategory.TOKEN_VALIDATION),
            Finding(id="", title="Critical 2", description="Test",
                   severity=FindingSeverity.CRITICAL,
                   category=FindingCategory.TOKEN_MANIPULATION),
            Finding(id="", title="High", description="Test",
                   severity=FindingSeverity.HIGH,
                   category=FindingCategory.OAUTH_FLOW),
            Finding(id="", title="Medium", description="Test",
                   severity=FindingSeverity.MEDIUM,
                   category=FindingCategory.FUZZING),
        ]
        
        self.reporter.add_findings(findings)
        self.reporter.finalize()
        
        self.assertEqual(self.reporter.summary.severity_breakdown.critical, 2)
        self.assertEqual(self.reporter.summary.severity_breakdown.high, 1)
        self.assertEqual(self.reporter.summary.severity_breakdown.medium, 1)
        self.assertEqual(self.reporter.summary.total_findings, 4)
    
    def test_risk_score_calculation(self):
        """Test risk score calculation"""
        findings = [
            # Critical: 10 points each
            Finding(id="", title="Critical 1", description="Test",
                   severity=FindingSeverity.CRITICAL, category=FindingCategory.TOKEN_VALIDATION),
            Finding(id="", title="Critical 2", description="Test",
                   severity=FindingSeverity.CRITICAL, category=FindingCategory.TOKEN_VALIDATION),
            # High: 5 points each
            Finding(id="", title="High", description="Test",
                   severity=FindingSeverity.HIGH, category=FindingCategory.TOKEN_VALIDATION),
        ]
        
        self.reporter.add_findings(findings)
        self.reporter.finalize()
        
        # Expected: 2*10 + 1*5 = 25
        self.assertEqual(self.reporter.summary.risk_score, 25.0)
    
    def test_deduplication(self):
        """Test finding deduplication"""
        # Add duplicate findings (same title, target, category)
        finding1 = Finding(
            id="", title="Duplicate Finding", description="Test",
            severity=FindingSeverity.MEDIUM, category=FindingCategory.OAUTH_FLOW,
            target_url="https://test.example.com/api"
        )
        finding2 = Finding(
            id="", title="Duplicate Finding", description="Test",
            severity=FindingSeverity.MEDIUM, category=FindingCategory.OAUTH_FLOW,
            target_url="https://test.example.com/api"
        )
        finding3 = Finding(
            id="", title="Unique Finding", description="Test",
            severity=FindingSeverity.HIGH, category=FindingCategory.TOKEN_VALIDATION,
            target_url="https://test.example.com/api"
        )
        
        self.reporter.add_findings([finding1, finding2, finding3])
        self.assertEqual(len(self.reporter.findings), 3)
        
        duplicates = self.reporter.deduplicate_findings()
        
        self.assertEqual(duplicates, 1)
        self.assertEqual(len(self.reporter.findings), 2)


class TestFormatters(unittest.TestCase):
    """Test report formatters"""
    
    def setUp(self):
        """Set up test data"""
        self.reporter = SecurityReporter(
            scan_id="test-scan",
            target="https://test.example.com",
            scan_type="test"
        )
        
        findings = [
            Finding(id="", title="Critical Finding", description="Critical issue",
                   severity=FindingSeverity.CRITICAL,
                   category=FindingCategory.TOKEN_VALIDATION),
            Finding(id="", title="High Finding", description="High issue",
                   severity=FindingSeverity.HIGH,
                   category=FindingCategory.OAUTH_FLOW),
        ]
        
        self.reporter.add_findings(findings)
        self.reporter.finalize()
        
        self.report_data = self.reporter.get_report_data()
    
    def test_json_formatter(self):
        """Test JSON formatter"""
        formatter = JSONFormatter()
        output = formatter.format(self.report_data)
        
        # Should be valid JSON
        data = json.loads(output)
        self.assertIn('metadata', data)
        self.assertIn('summary', data)
        self.assertIn('findings', data)
        self.assertEqual(len(data['findings']), 2)
    
    def test_markdown_formatter(self):
        """Test Markdown formatter"""
        formatter = MarkdownFormatter()
        output = formatter.format(self.report_data)
        
        # Should contain markdown elements
        self.assertIn('# Security Assessment Report', output)
        self.assertIn('## Scan Metadata', output)
        self.assertIn('### Findings by Severity', output)
        self.assertIn('Critical Finding', output)
    
    def test_html_formatter(self):
        """Test HTML formatter"""
        formatter = HTMLFormatter()
        output = formatter.format(self.report_data)
        
        # Should contain HTML elements
        self.assertIn('<!DOCTYPE html>', output)
        self.assertIn('<html', output)
        self.assertIn('Security Assessment Report', output)
        self.assertIn('Critical Finding', output)
    
    def test_csv_formatter(self):
        """Test CSV formatter"""
        formatter = CSVFormatter()
        output = formatter.format(self.report_data)
        
        # Should contain CSV data
        lines = output.strip().split('\n')
        self.assertGreater(len(lines), 1)  # Header + at least one row
        self.assertIn('severity', lines[0].lower())


class TestReportGeneration(unittest.TestCase):
    """Test report generation to files"""
    
    def setUp(self):
        """Set up test reporter"""
        self.reporter = SecurityReporter(
            scan_id="test-scan",
            target="https://test.example.com",
            scan_type="test"
        )
        
        findings = [
            Finding(id="", title="Test Finding", description="Test",
                   severity=FindingSeverity.HIGH,
                   category=FindingCategory.TOKEN_VALIDATION)
        ]
        
        self.reporter.add_findings(findings)
        self.reporter.finalize()
        
        # Create temp directory for outputs
        self.temp_dir = tempfile.mkdtemp()
    
    def test_save_json_report(self):
        """Test saving JSON report"""
        output_path = Path(self.temp_dir) / "test_report.json"
        
        self.reporter.save_report(str(output_path), format="json")
        
        self.assertTrue(output_path.exists())
        
        # Verify it's valid JSON
        with open(output_path) as f:
            data = json.load(f)
            self.assertIn('metadata', data)
            self.assertIn('findings', data)
    
    def test_save_markdown_report(self):
        """Test saving Markdown report"""
        output_path = Path(self.temp_dir) / "test_report.md"
        
        self.reporter.save_report(str(output_path), format="markdown")
        
        self.assertTrue(output_path.exists())
        
        # Verify content
        with open(output_path) as f:
            content = f.read()
            self.assertIn('# Security Assessment Report', content)
    
    def test_save_html_report(self):
        """Test saving HTML report"""
        output_path = Path(self.temp_dir) / "test_report.html"
        
        self.reporter.save_report(str(output_path), format="html")
        
        self.assertTrue(output_path.exists())
        
        # Verify content
        with open(output_path) as f:
            content = f.read()
            self.assertIn('<!DOCTYPE html>', content)
    
    def test_save_csv_report(self):
        """Test saving CSV report"""
        output_path = Path(self.temp_dir) / "test_report.csv"
        
        self.reporter.save_report(str(output_path), format="csv")
        
        self.assertTrue(output_path.exists())


if __name__ == '__main__':
    unittest.main()
