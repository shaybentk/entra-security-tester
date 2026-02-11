"""
Entra ID Security Testing Reporting Module

This module provides comprehensive reporting capabilities for security findings
from all testing modules including discovery, token analysis, IDOR testing,
OAuth flow analysis, and fuzzing.

Modules:
    - finding: Finding data structures and severity classification
    - reporter: Main reporting engine for aggregating findings
    - formatters: Output formatters (JSON, Markdown, HTML, CSV)
"""

from .finding import (
    Finding,
    FindingSeverity,
    FindingCategory,
    FindingStatus,
    RemediationGuidance,
)

from .reporter import (
    SecurityReporter,
    ScanMetadata,
    ReportSummary,
    SeverityStatistics,
)

from .formatters import (
    ReportFormatter,
    JSONFormatter,
    MarkdownFormatter,
    HTMLFormatter,
    CSVFormatter,
)

__all__ = [
    # Finding classes
    "Finding",
    "FindingSeverity",
    "FindingCategory",
    "FindingStatus",
    "RemediationGuidance",
    # Reporter classes
    "SecurityReporter",
    "ScanMetadata",
    "ReportSummary",
    "SeverityStatistics",
    # Formatters
    "ReportFormatter",
    "JSONFormatter",
    "MarkdownFormatter",
    "HTMLFormatter",
    "CSVFormatter",
]
