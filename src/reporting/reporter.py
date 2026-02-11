"""
Security Reporter - Main Reporting Engine

This module provides the main reporting engine that aggregates findings from
all testing modules and generates comprehensive security reports.
"""

import logging
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Any, Set, Tuple
from enum import Enum

from .finding import Finding, FindingSeverity, FindingCategory, FindingStatus
from .formatters import (
    JSONFormatter,
    MarkdownFormatter,
    HTMLFormatter,
    CSVFormatter,
)


logger = logging.getLogger(__name__)


@dataclass
class ScanMetadata:
    """Metadata about the security scan"""
    
    scan_id: str
    """Unique scan identifier"""
    
    target: str
    """Primary target (URL, application, or tenant)"""
    
    scan_type: str
    """Type of scan (full, discovery, token-only, etc.)"""
    
    start_time: datetime
    """When the scan started"""
    
    end_time: Optional[datetime] = None
    """When the scan completed"""
    
    duration_seconds: float = 0.0
    """Total scan duration"""
    
    scanner_version: str = "1.0.0"
    """Version of the scanner"""
    
    modules_executed: List[str] = field(default_factory=list)
    """List of modules that were executed"""
    
    configuration: Dict[str, Any] = field(default_factory=dict)
    """Scan configuration parameters"""
    
    operator: Optional[str] = None
    """Person/system who initiated the scan"""
    
    notes: Optional[str] = None
    """Additional notes about the scan"""
    
    def finalize(self):
        """Finalize scan metadata (called when scan completes)"""
        if not self.end_time:
            self.end_time = datetime.utcnow()
        
        if self.end_time and self.start_time:
            self.duration_seconds = (self.end_time - self.start_time).total_seconds()
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "scan_type": self.scan_type,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "duration_seconds": self.duration_seconds,
            "scanner_version": self.scanner_version,
            "modules_executed": self.modules_executed,
            "configuration": self.configuration,
            "operator": self.operator,
            "notes": self.notes,
        }


@dataclass
class SeverityStatistics:
    """Statistics broken down by severity level"""
    
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    
    @property
    def total(self) -> int:
        """Total findings across all severities"""
        return self.critical + self.high + self.medium + self.low + self.info
    
    @property
    def total_high_and_critical(self) -> int:
        """Total critical and high severity findings"""
        return self.critical + self.high
    
    def to_dict(self) -> Dict[str, int]:
        """Convert to dictionary"""
        return {
            "critical": self.critical,
            "high": self.high,
            "medium": self.medium,
            "low": self.low,
            "info": self.info,
            "total": self.total,
            "total_high_and_critical": self.total_high_and_critical,
        }


@dataclass
class ReportSummary:
    """Summary statistics for the security report"""
    
    total_findings: int = 0
    severity_breakdown: SeverityStatistics = field(default_factory=SeverityStatistics)
    category_breakdown: Dict[str, int] = field(default_factory=dict)
    status_breakdown: Dict[str, int] = field(default_factory=dict)
    
    unique_targets: Set[str] = field(default_factory=set)
    unique_tenants: Set[str] = field(default_factory=set)
    unique_apps: Set[str] = field(default_factory=set)
    
    top_cwes: List[Tuple[str, int]] = field(default_factory=list)
    """Top CWEs by frequency"""
    
    risk_score: float = 0.0
    """Composite risk score (0-100)"""
    
    def calculate_risk_score(self):
        """
        Calculate composite risk score based on findings.
        
        Risk score formula:
        - CRITICAL: 10 points each
        - HIGH: 5 points each
        - MEDIUM: 2 points each
        - LOW: 0.5 points each
        - INFO: 0.1 points each
        
        Normalized to 0-100 scale
        """
        raw_score = (
            self.severity_breakdown.critical * 10 +
            self.severity_breakdown.high * 5 +
            self.severity_breakdown.medium * 2 +
            self.severity_breakdown.low * 0.5 +
            self.severity_breakdown.info * 0.1
        )
        
        # Normalize to 0-100 scale (cap at 100)
        self.risk_score = min(100.0, raw_score)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        return {
            "total_findings": self.total_findings,
            "severity_breakdown": self.severity_breakdown.to_dict(),
            "category_breakdown": self.category_breakdown,
            "status_breakdown": self.status_breakdown,
            "unique_targets": len(self.unique_targets),
            "unique_tenants": len(self.unique_tenants),
            "unique_apps": len(self.unique_apps),
            "top_cwes": [{"cwe": cwe, "count": count} for cwe, count in self.top_cwes[:10]],
            "risk_score": round(self.risk_score, 2),
        }


class SecurityReporter:
    """
    Main security reporting engine that aggregates findings from all modules
    and generates comprehensive reports in multiple formats.
    
    Features:
    - Aggregates findings from all testing modules
    - Classifies severity and calculates statistics
    - Generates reports in JSON, Markdown, HTML, and CSV formats
    - Provides filtering by severity, category, and tags
    - Includes remediation guidance per finding
    - Tracks scan metadata and duration
    
    Example:
        >>> reporter = SecurityReporter(
        ...     scan_id="scan-001",
        ...     target="https://app.example.com",
        ...     scan_type="full"
        ... )
        >>> # Add findings from various modules
        >>> reporter.add_finding(finding1)
        >>> reporter.add_findings([finding2, finding3])
        >>> # Generate reports
        >>> reporter.finalize()
        >>> reporter.save_report("report.json", format="json")
        >>> reporter.save_report("report.html", format="html")
    """
    
    def __init__(
        self,
        scan_id: str,
        target: str,
        scan_type: str = "full",
        operator: Optional[str] = None,
        configuration: Optional[Dict[str, Any]] = None,
    ):
        """
        Initialize the security reporter.
        
        Args:
            scan_id: Unique identifier for this scan
            target: Primary scan target (URL, tenant, etc.)
            scan_type: Type of scan (full, discovery, token-only, etc.)
            operator: Person/system who initiated the scan
            configuration: Scan configuration parameters
        """
        self.metadata = ScanMetadata(
            scan_id=scan_id,
            target=target,
            scan_type=scan_type,
            start_time=datetime.utcnow(),
            operator=operator,
            configuration=configuration or {},
        )
        
        self.findings: List[Finding] = []
        self.summary: Optional[ReportSummary] = None
        self._finalized = False
        
        logger.info(f"Initialized SecurityReporter - Scan ID: {scan_id}, Target: {target}")
    
    def add_finding(self, finding: Finding) -> None:
        """
        Add a single finding to the report.
        
        Args:
            finding: Finding object to add
        """
        if self._finalized:
            logger.warning("Cannot add findings after report is finalized")
            return
        
        self.findings.append(finding)
        logger.debug(f"Added finding: {finding.title} ({finding.severity.value})")
    
    def add_findings(self, findings: List[Finding]) -> None:
        """
        Add multiple findings to the report.
        
        Args:
            findings: List of Finding objects to add
        """
        for finding in findings:
            self.add_finding(finding)
        
        logger.info(f"Added {len(findings)} findings to report")
    
    def add_module_findings(self, module_name: str, findings: List[Finding]) -> None:
        """
        Add findings from a specific module.
        
        Args:
            module_name: Name of the module (e.g., "discovery", "token_validator")
            findings: List of findings from the module
        """
        self.add_findings(findings)
        
        if module_name not in self.metadata.modules_executed:
            self.metadata.modules_executed.append(module_name)
        
        logger.info(f"Added {len(findings)} findings from module: {module_name}")
    
    def filter_findings(
        self,
        min_severity: Optional[FindingSeverity] = None,
        categories: Optional[List[FindingCategory]] = None,
        tags: Optional[List[str]] = None,
        status: Optional[List[FindingStatus]] = None,
    ) -> List[Finding]:
        """
        Filter findings based on criteria.
        
        Args:
            min_severity: Minimum severity level to include
            categories: List of categories to include
            tags: List of tags to match (any)
            status: List of statuses to include
            
        Returns:
            Filtered list of findings
        """
        filtered = self.findings
        
        if min_severity:
            filtered = [f for f in filtered if f.matches_severity(min_severity)]
        
        if categories:
            filtered = [f for f in filtered if f.matches_category(categories)]
        
        if tags:
            filtered = [f for f in filtered if f.matches_tags(tags)]
        
        if status:
            filtered = [f for f in filtered if f.status in status]
        
        return filtered
    
    def finalize(self) -> None:
        """
        Finalize the report by calculating statistics and generating summary.
        Must be called before generating reports.
        """
        if self._finalized:
            logger.warning("Report already finalized")
            return
        
        # Finalize scan metadata
        self.metadata.finalize()
        
        # Generate summary statistics
        self.summary = self._generate_summary()
        
        self._finalized = True
        logger.info(
            f"Report finalized - Total findings: {self.summary.total_findings}, "
            f"Duration: {self.metadata.duration_seconds:.2f}s"
        )
    
    def _generate_summary(self) -> ReportSummary:
        """Generate summary statistics from findings"""
        summary = ReportSummary()
        summary.total_findings = len(self.findings)
        
        # Count by severity
        for finding in self.findings:
            if finding.severity == FindingSeverity.CRITICAL:
                summary.severity_breakdown.critical += 1
            elif finding.severity == FindingSeverity.HIGH:
                summary.severity_breakdown.high += 1
            elif finding.severity == FindingSeverity.MEDIUM:
                summary.severity_breakdown.medium += 1
            elif finding.severity == FindingSeverity.LOW:
                summary.severity_breakdown.low += 1
            elif finding.severity == FindingSeverity.INFO:
                summary.severity_breakdown.info += 1
        
        # Count by category
        for finding in self.findings:
            category = finding.category.value
            summary.category_breakdown[category] = summary.category_breakdown.get(category, 0) + 1
        
        # Count by status
        for finding in self.findings:
            status = finding.status.value
            summary.status_breakdown[status] = summary.status_breakdown.get(status, 0) + 1
        
        # Collect unique identifiers
        for finding in self.findings:
            if finding.target_url:
                summary.unique_targets.add(finding.target_url)
            if finding.tenant_id:
                summary.unique_tenants.add(finding.tenant_id)
            if finding.app_id:
                summary.unique_apps.add(finding.app_id)
        
        # Count CWE occurrences
        cwe_counts = defaultdict(int)
        for finding in self.findings:
            for cwe in finding.cwe_ids:
                cwe_counts[cwe] += 1
        
        # Sort and get top CWEs
        summary.top_cwes = sorted(cwe_counts.items(), key=lambda x: x[1], reverse=True)
        
        # Calculate risk score
        summary.calculate_risk_score()
        
        return summary
    
    def get_report_data(
        self,
        include_evidence: bool = True,
        min_severity: Optional[FindingSeverity] = None,
    ) -> Dict[str, Any]:
        """
        Get complete report data as dictionary.
        
        Args:
            include_evidence: Whether to include full evidence in findings
            min_severity: Optional minimum severity filter
            
        Returns:
            Complete report data dictionary
        """
        if not self._finalized:
            self.finalize()
        
        # Filter findings if needed
        findings = self.findings
        if min_severity:
            findings = self.filter_findings(min_severity=min_severity)
        
        return {
            "metadata": self.metadata.to_dict(),
            "summary": self.summary.to_dict(),
            "findings": [f.to_dict(include_evidence=include_evidence) for f in findings],
        }
    
    def save_report(
        self,
        output_path: str,
        format: str = "json",
        min_severity: Optional[FindingSeverity] = None,
        include_evidence: bool = True,
    ) -> None:
        """
        Save report to file in specified format.
        
        Args:
            output_path: Path to save the report
            format: Output format (json, markdown, html, csv)
            min_severity: Optional minimum severity filter
            include_evidence: Whether to include full evidence
            
        Raises:
            ValueError: If format is not supported
        """
        if not self._finalized:
            self.finalize()
        
        format = format.lower()
        report_data = self.get_report_data(
            include_evidence=include_evidence,
            min_severity=min_severity
        )
        
        # Get appropriate formatter
        formatter = self._get_formatter(format)
        
        # Generate report content
        content = formatter.format(report_data)
        
        # Write to file
        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)
        
        if format == "json":
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(content)
        else:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(content)
        
        logger.info(f"Report saved to: {output_path} (format: {format})")
    
    def _get_formatter(self, format: str):
        """Get formatter instance for specified format"""
        formatters = {
            "json": JSONFormatter(),
            "markdown": MarkdownFormatter(),
            "md": MarkdownFormatter(),
            "html": HTMLFormatter(),
            "csv": CSVFormatter(),
        }
        
        if format not in formatters:
            raise ValueError(
                f"Unsupported format: {format}. "
                f"Supported formats: {', '.join(formatters.keys())}"
            )
        
        return formatters[format]
    
    def print_summary(self) -> None:
        """Print summary statistics to console"""
        if not self._finalized:
            self.finalize()
        
        print(f"\n{'='*60}")
        print(f"Security Scan Report Summary")
        print(f"{'='*60}")
        print(f"Scan ID: {self.metadata.scan_id}")
        print(f"Target: {self.metadata.target}")
        print(f"Duration: {self.metadata.duration_seconds:.2f} seconds")
        print(f"Risk Score: {self.summary.risk_score:.1f}/100")
        print(f"\n{'='*60}")
        print(f"Findings by Severity:")
        print(f"{'='*60}")
        print(f"  {FindingSeverity.CRITICAL.emoji} CRITICAL: {self.summary.severity_breakdown.critical}")
        print(f"  {FindingSeverity.HIGH.emoji} HIGH:     {self.summary.severity_breakdown.high}")
        print(f"  {FindingSeverity.MEDIUM.emoji} MEDIUM:   {self.summary.severity_breakdown.medium}")
        print(f"  {FindingSeverity.LOW.emoji} LOW:      {self.summary.severity_breakdown.low}")
        print(f"  {FindingSeverity.INFO.emoji} INFO:     {self.summary.severity_breakdown.info}")
        print(f"  {'─'*25}")
        print(f"  TOTAL:     {self.summary.total_findings}")
        print(f"\n{'='*60}")
        print(f"Findings by Category:")
        print(f"{'='*60}")
        for category, count in sorted(self.summary.category_breakdown.items(), key=lambda x: x[1], reverse=True):
            print(f"  {category:25s}: {count}")
        print(f"\n{'='*60}")
        print(f"Unique Targets:  {len(self.summary.unique_targets)}")
        print(f"Unique Tenants:  {len(self.summary.unique_tenants)}")
        print(f"Unique Apps:     {len(self.summary.unique_apps)}")
        print(f"{'='*60}\n")
    
    def get_critical_findings(self) -> List[Finding]:
        """Get all critical severity findings"""
        return self.filter_findings(min_severity=FindingSeverity.CRITICAL)
    
    def get_high_and_critical_findings(self) -> List[Finding]:
        """Get all high and critical severity findings"""
        return [
            f for f in self.findings
            if f.severity in [FindingSeverity.CRITICAL, FindingSeverity.HIGH]
        ]
    
    def get_findings_by_category(self, category: FindingCategory) -> List[Finding]:
        """Get all findings for a specific category"""
        return [f for f in self.findings if f.category == category]
    
    def deduplicate_findings(self) -> int:
        """
        Remove duplicate findings based on title and target.
        
        Returns:
            Number of duplicates removed
        """
        seen = set()
        unique_findings = []
        duplicates = 0
        
        for finding in self.findings:
            key = (finding.title, finding.target_url, finding.category.value)
            if key not in seen:
                seen.add(key)
                unique_findings.append(finding)
            else:
                duplicates += 1
        
        self.findings = unique_findings
        
        if duplicates > 0:
            logger.info(f"Removed {duplicates} duplicate findings")
        
        return duplicates
