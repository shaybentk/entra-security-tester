"""
Entra ID Security Tester - Complete Security Testing Framework

A comprehensive security testing framework for Microsoft Entra ID implementations,
including discovery, token analysis, validation, manipulation, and reporting capabilities.

Modules:
    - Discovery: Identify Entra ID-protected applications at scale
    - Token Analysis: Decode and inspect JWT tokens
    - Token Validation: Validate tokens with security checks
    - Token Manipulation: Manipulate tokens for security testing
    - Reporting: Aggregate findings and generate comprehensive reports
"""

# Discovery Module
from .discovery import (
    DiscoveryEngine,
    DiscoveryResult,
    DiscoverySummary,
    DetectionEvidence,
)
from .patterns import (
    EntraIDPatterns,
    DetectionPattern,
    DetectionConfidence,
    AuthenticationType,
)
from .http_client import (
    AsyncHTTPClient,
    HTTPResponse,
    RetryConfig,
    RateLimiter,
)

# Token Analysis Module
from .token_analyzer import (
    EntraTokenAnalyzer,
    TokenType,
    SecurityRisk,
    TokenHeader,
    TokenClaims,
    TenantContext,
    SecurityFinding,
    TokenAnalysisResult
)

# Token Validation Module
from .token_validator import (
    EntraTokenValidator,
    ValidationPolicy,
    ValidationResult,
    ValidationCheck,
    TokenValidationResult
)

# Token Manipulation Module
from .token_manipulator import (
    EntraTokenManipulator,
    ManipulationType,
    ManipulationResult,
    AttackVector
)

# IDOR Testing Module
from .idor_tester import (
    IDORTester,
    IDORSeverity,
    VulnerabilityType,
    TenantCredentials,
    IDORFinding,
    IDORTestResult,
    generate_markdown_report
)

# Tenant Isolation Module
from .tenant_isolation import (
    TenantIsolationValidator,
    TenantContext as IsolationTenantContext,
    IsolationViolation,
    IsolationLevel,
    ViolationType,
    TenantBoundaryAnalyzer
)

# Cross-Tenant Attacks Module
from .cross_tenant_attacks import (
    CrossTenantAttacker,
    AttackVector as CrossTenantAttackVector,
    AttackResult,
    AppIDManipulationAttack,
    TenantIDFuzzingAttack,
    ResourceIDManipulationAttack,
    TokenReplayAttack,
    generate_tenant_id_payloads,
    generate_resource_id_patterns
)

# Reporting Module
from .reporting import (
    SecurityReporter,
    ScanMetadata,
    ReportSummary,
    SeverityStatistics,
    Finding,
    FindingSeverity,
    FindingCategory,
    FindingStatus,
    RemediationGuidance,
    JSONFormatter,
    MarkdownFormatter,
    HTMLFormatter,
    CSVFormatter,
)

__version__ = "1.0.0"
__author__ = "Security Research Team"

__all__ = [
    # Discovery Engine
    "DiscoveryEngine",
    "DiscoveryResult",
    "DiscoverySummary",
    "DetectionEvidence",
    # Patterns
    "EntraIDPatterns",
    "DetectionPattern",
    "DetectionConfidence",
    "AuthenticationType",
    # HTTP Client
    "AsyncHTTPClient",
    "HTTPResponse",
    "RetryConfig",
    "RateLimiter",
    # Token Analyzer
    "EntraTokenAnalyzer",
    "TokenType",
    "SecurityRisk",
    "TokenHeader",
    "TokenClaims",
    "TenantContext",
    "SecurityFinding",
    "TokenAnalysisResult",
    # Token Validator
    "EntraTokenValidator",
    "ValidationPolicy",
    "ValidationResult",
    "ValidationCheck",
    "TokenValidationResult",
    # Token Manipulator
    "EntraTokenManipulator",
    "ManipulationType",
    "ManipulationResult",
    "AttackVector",
    # IDOR Tester
    "IDORTester",
    "IDORSeverity",
    "VulnerabilityType",
    "TenantCredentials",
    "IDORFinding",
    "IDORTestResult",
    "generate_markdown_report",
    # Tenant Isolation
    "TenantIsolationValidator",
    "IsolationTenantContext",
    "IsolationViolation",
    "IsolationLevel",
    "ViolationType",
    "TenantBoundaryAnalyzer",
    # Cross-Tenant Attacks
    "CrossTenantAttacker",
    "CrossTenantAttackVector",
    "AttackResult",
    "AppIDManipulationAttack",
    "TenantIDFuzzingAttack",
    "ResourceIDManipulationAttack",
    "TokenReplayAttack",
    "generate_tenant_id_payloads",
    "generate_resource_id_patterns",
    # Reporting
    "SecurityReporter",
    "ScanMetadata",
    "ReportSummary",
    "SeverityStatistics",
    "Finding",
    "FindingSeverity",
    "FindingCategory",
    "FindingStatus",
    "RemediationGuidance",
    "JSONFormatter",
    "MarkdownFormatter",
    "HTMLFormatter",
    "CSVFormatter",
]
