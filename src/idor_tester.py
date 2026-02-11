"""
IDOR (Insecure Direct Object Reference) Tester Module

This module provides comprehensive IDOR testing capabilities for multi-tenant
Entra ID applications, focusing on cross-tenant data access vulnerabilities
and tenant isolation bypass attacks.

Author: Security Testing Framework
License: MIT
"""

import asyncio
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Any, Set, Tuple
from enum import Enum

import httpx
from httpx import AsyncClient, Response

from .http_client import AsyncHTTPClient, HTTPResponse, RetryConfig
from .token_analyzer import EntraTokenAnalyzer, TenantContext as TokenTenantContext, SecurityRisk
from .tenant_isolation import TenantIsolationValidator, TenantContext as TenantCtx, IsolationViolation
from .cross_tenant_attacks import (
    CrossTenantAttacker,
    AttackVector,
    AttackResult,
    AppIDManipulationAttack,
    TenantIDFuzzingAttack,
    ResourceIDManipulationAttack,
    TokenReplayAttack
)

logger = logging.getLogger(__name__)


class IDORSeverity(Enum):
    """Severity levels for IDOR vulnerabilities."""
    CRITICAL = "CRITICAL"  # Successful cross-tenant data access
    HIGH = "HIGH"          # Authorization bypass detected
    MEDIUM = "MEDIUM"      # Weak isolation controls
    LOW = "LOW"            # Information disclosure
    INFO = "INFO"          # Configuration issues


class VulnerabilityType(Enum):
    """Types of IDOR vulnerabilities."""
    CROSS_TENANT_ACCESS = "cross_tenant_access"
    TENANT_ID_BYPASS = "tenant_id_bypass"
    APP_ID_MANIPULATION = "app_id_manipulation"
    RESOURCE_ID_LEAK = "resource_id_leak"
    TOKEN_REPLAY = "token_replay"
    AUTHORIZATION_CONTEXT_FAILURE = "authorization_context_failure"
    INSUFFICIENT_TENANT_VALIDATION = "insufficient_tenant_validation"


@dataclass
class TenantCredentials:
    """Credentials and context for a single tenant."""
    tenant_id: str
    tenant_name: str
    access_token: str
    app_id: Optional[str] = None
    resource_ids: List[str] = field(default_factory=list)
    api_base_url: Optional[str] = None
    user_id: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        """Validate and extract tenant context from token."""
        if not self.tenant_id:
            raise ValueError("tenant_id is required")
        if not self.access_token:
            raise ValueError("access_token is required")


@dataclass
class IDORTestCase:
    """Represents a single IDOR test case."""
    test_id: str
    name: str
    description: str
    attack_vector: AttackVector
    source_tenant: str
    target_tenant: str
    expected_result: str
    test_data: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class IDORFinding:
    """Represents an IDOR vulnerability finding."""
    finding_id: str
    severity: IDORSeverity
    vulnerability_type: VulnerabilityType
    title: str
    description: str
    evidence: Dict[str, Any]
    affected_tenants: List[str]
    attack_vector: AttackVector
    remediation: str
    cve_references: List[str] = field(default_factory=list)
    compliance_impact: List[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert finding to dictionary format."""
        return {
            "finding_id": self.finding_id,
            "severity": self.severity.value,
            "vulnerability_type": self.vulnerability_type.value,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
            "affected_tenants": self.affected_tenants,
            "attack_vector": self.attack_vector.value,
            "remediation": self.remediation,
            "cve_references": self.cve_references,
            "compliance_impact": self.compliance_impact,
            "timestamp": self.timestamp.isoformat()
        }


@dataclass
class IDORTestResult:
    """Results from IDOR testing."""
    test_id: str
    start_time: datetime
    end_time: datetime
    findings: List[IDORFinding]
    tests_executed: int
    tests_passed: int
    tests_failed: int
    tenants_tested: List[str]
    summary: Dict[str, Any] = field(default_factory=dict)
    
    def add_finding(self, finding: IDORFinding) -> None:
        """Add a finding to the results."""
        self.findings.append(finding)
    
    def get_critical_findings(self) -> List[IDORFinding]:
        """Get all critical severity findings."""
        return [f for f in self.findings if f.severity == IDORSeverity.CRITICAL]
    
    def get_findings_by_type(self, vuln_type: VulnerabilityType) -> List[IDORFinding]:
        """Get findings by vulnerability type."""
        return [f for f in self.findings if f.vulnerability_type == vuln_type]
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert results to dictionary format."""
        return {
            "test_id": self.test_id,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat(),
            "duration_seconds": (self.end_time - self.start_time).total_seconds(),
            "findings": [f.to_dict() for f in self.findings],
            "tests_executed": self.tests_executed,
            "tests_passed": self.tests_passed,
            "tests_failed": self.tests_failed,
            "tenants_tested": self.tenants_tested,
            "summary": {
                "total_findings": len(self.findings),
                "critical": len([f for f in self.findings if f.severity == IDORSeverity.CRITICAL]),
                "high": len([f for f in self.findings if f.severity == IDORSeverity.HIGH]),
                "medium": len([f for f in self.findings if f.severity == IDORSeverity.MEDIUM]),
                "low": len([f for f in self.findings if f.severity == IDORSeverity.LOW]),
                **self.summary
            }
        }


class IDORTester:
    """
    Main IDOR testing orchestrator for multi-tenant applications.
    
    This class coordinates all IDOR testing activities including:
    - App ID manipulation testing
    - Tenant ID fuzzing and enumeration
    - Resource ID manipulation across tenants
    - Token replay attacks
    - Authorization context validation
    """
    
    def __init__(
        self,
        tenant_credentials: List[TenantCredentials],
        api_base_url: str,
        timeout: float = 30.0,
        rate_limit: float = 10.0,
        verify_ssl: bool = True,
        custom_headers: Optional[Dict[str, str]] = None
    ):
        """
        Initialize IDOR tester.
        
        Args:
            tenant_credentials: List of tenant credentials for testing
            api_base_url: Base URL of the API to test
            timeout: Request timeout in seconds
            rate_limit: Maximum requests per second
            verify_ssl: Whether to verify SSL certificates
            custom_headers: Additional HTTP headers to include in requests
        """
        if len(tenant_credentials) < 2:
            raise ValueError("At least 2 tenant credentials required for cross-tenant testing")
        
        self.tenant_credentials = tenant_credentials
        self.api_base_url = api_base_url.rstrip('/')
        self.timeout = timeout
        self.rate_limit = rate_limit
        self.verify_ssl = verify_ssl
        self.custom_headers = custom_headers or {}
        
        # Initialize components
        self.http_client = AsyncHTTPClient(
            timeout=timeout,
            rate_limit=rate_limit,
            verify_ssl=verify_ssl,
            custom_headers=custom_headers
        )
        self.token_analyzer = EntraTokenAnalyzer()
        self.isolation_validator = TenantIsolationValidator()
        self.cross_tenant_attacker = CrossTenantAttacker(
            http_client=self.http_client,
            token_analyzer=self.token_analyzer
        )
        
        # Extract tenant contexts
        self._tenant_contexts: Dict[str, TenantCtx] = {}
        self._initialize_tenant_contexts()
        
        logger.info(f"Initialized IDOR tester with {len(tenant_credentials)} tenants")
    
    def _initialize_tenant_contexts(self) -> None:
        """Extract and store tenant contexts from credentials."""
        for cred in self.tenant_credentials:
            try:
                # Decode token to extract context
                token_data = self.token_analyzer.analyze(cred.access_token)
                
                context = TenantCtx(
                    tenant_id=cred.tenant_id,
                    tenant_name=cred.tenant_name,
                    app_id=token_data.claims.app_id or cred.app_id,
                    user_id=token_data.claims.object_id or cred.user_id,
                    access_token=cred.access_token,
                    resource_ids=cred.resource_ids,
                    api_base_url=cred.api_base_url or self.api_base_url,
                    roles=token_data.claims.roles,
                    scopes=token_data.claims.scopes
                )
                
                self._tenant_contexts[cred.tenant_id] = context
                logger.info(f"Initialized context for tenant: {cred.tenant_name} ({cred.tenant_id})")
                
            except Exception as e:
                logger.error(f"Failed to initialize tenant context for {cred.tenant_name}: {e}")
                raise
    
    async def run_full_test_suite(self) -> IDORTestResult:
        """
        Execute comprehensive IDOR test suite.
        
        Returns:
            IDORTestResult containing all findings and test statistics
        """
        test_id = str(uuid.uuid4())
        start_time = datetime.now(timezone.utc)
        
        logger.info(f"Starting IDOR test suite (ID: {test_id})")
        
        findings: List[IDORFinding] = []
        tests_executed = 0
        tests_passed = 0
        tests_failed = 0
        
        # Test 1: App ID Manipulation
        logger.info("Running App ID Manipulation tests...")
        app_id_results = await self.test_app_id_manipulation()
        findings.extend(app_id_results)
        tests_executed += len(app_id_results)
        
        # Test 2: Tenant ID Fuzzing
        logger.info("Running Tenant ID Fuzzing tests...")
        tenant_fuzz_results = await self.test_tenant_id_fuzzing()
        findings.extend(tenant_fuzz_results)
        tests_executed += len(tenant_fuzz_results)
        
        # Test 3: Resource ID Manipulation
        logger.info("Running Resource ID Manipulation tests...")
        resource_results = await self.test_resource_id_manipulation()
        findings.extend(resource_results)
        tests_executed += len(resource_results)
        
        # Test 4: Token Replay Across Tenants
        logger.info("Running Token Replay tests...")
        replay_results = await self.test_token_replay()
        findings.extend(replay_results)
        tests_executed += len(replay_results)
        
        # Test 5: Authorization Context Validation
        logger.info("Running Authorization Context tests...")
        authz_results = await self.test_authorization_context()
        findings.extend(authz_results)
        tests_executed += len(authz_results)
        
        end_time = datetime.now(timezone.utc)
        
        # Calculate pass/fail
        tests_passed = tests_executed - len([f for f in findings if f.severity in [IDORSeverity.CRITICAL, IDORSeverity.HIGH]])
        tests_failed = len([f for f in findings if f.severity in [IDORSeverity.CRITICAL, IDORSeverity.HIGH]])
        
        result = IDORTestResult(
            test_id=test_id,
            start_time=start_time,
            end_time=end_time,
            findings=findings,
            tests_executed=tests_executed,
            tests_passed=tests_passed,
            tests_failed=tests_failed,
            tenants_tested=[t.tenant_id for t in self.tenant_credentials]
        )
        
        logger.info(f"IDOR test suite completed. Found {len(findings)} findings ({tests_failed} critical/high)")
        
        return result
    
    async def test_app_id_manipulation(self) -> List[IDORFinding]:
        """
        Test App ID manipulation attacks.
        
        Submit app_id from Tenant A with access token from Tenant B.
        Check if data leaks across tenant boundaries.
        
        Returns:
            List of IDOR findings
        """
        findings: List[IDORFinding] = []
        
        # Get all tenant pairs for testing
        tenant_pairs = self._get_tenant_pairs()
        
        for source_tenant, target_tenant in tenant_pairs:
            try:
                attack = AppIDManipulationAttack(
                    source_context=source_tenant,
                    target_context=target_tenant,
                    api_base_url=self.api_base_url
                )
                
                result = await self.cross_tenant_attacker.execute_attack(attack)
                
                if result.success:
                    # Vulnerability found!
                    finding = IDORFinding(
                        finding_id=str(uuid.uuid4()),
                        severity=IDORSeverity.CRITICAL,
                        vulnerability_type=VulnerabilityType.APP_ID_MANIPULATION,
                        title="Cross-Tenant Data Access via App ID Manipulation",
                        description=(
                            f"Successfully accessed data from tenant '{target_tenant.tenant_name}' "
                            f"using app_id from '{source_tenant.tenant_name}' with mismatched token. "
                            f"This indicates the application does not properly validate tenant context."
                        ),
                        evidence={
                            "source_tenant": source_tenant.tenant_id,
                            "target_tenant": target_tenant.tenant_id,
                            "source_app_id": source_tenant.app_id,
                            "target_app_id": target_tenant.app_id,
                            "request": result.request_details,
                            "response": result.response_data,
                            "status_code": result.status_code,
                            "data_leaked": result.data_leaked
                        },
                        affected_tenants=[source_tenant.tenant_id, target_tenant.tenant_id],
                        attack_vector=AttackVector.APP_ID_MANIPULATION,
                        remediation=(
                            "1. Implement strict tenant context validation\n"
                            "2. Validate app_id matches the token's appid claim\n"
                            "3. Enforce tenant_id (tid) claim validation on every request\n"
                            "4. Use tenant-scoped database queries\n"
                            "5. Implement comprehensive audit logging"
                        ),
                        compliance_impact=["GDPR Article 32", "SOC 2 CC6.1", "ISO 27001 A.9.4.1"]
                    )
                    findings.append(finding)
                    logger.critical(f"CRITICAL: App ID Manipulation vulnerability found!")
                
            except Exception as e:
                logger.error(f"Error testing app ID manipulation: {e}")
        
        return findings
    
    async def test_tenant_id_fuzzing(self) -> List[IDORFinding]:
        """
        Test Tenant ID fuzzing and enumeration.
        
        Enumerate valid tenant IDs and test tenant context switching.
        
        Returns:
            List of IDOR findings
        """
        findings: List[IDORFinding] = []
        
        # Generate fuzzing payloads
        fuzz_payloads = self._generate_tenant_id_fuzz_payloads()
        
        for source_context in self._tenant_contexts.values():
            try:
                attack = TenantIDFuzzingAttack(
                    source_context=source_context,
                    fuzz_payloads=fuzz_payloads,
                    api_base_url=self.api_base_url
                )
                
                result = await self.cross_tenant_attacker.execute_attack(attack)
                
                if result.success and result.valid_tenant_ids:
                    # Found exploitable tenant ID enumeration
                    finding = IDORFinding(
                        finding_id=str(uuid.uuid4()),
                        severity=IDORSeverity.HIGH,
                        vulnerability_type=VulnerabilityType.TENANT_ID_BYPASS,
                        title="Tenant ID Enumeration and Context Switching",
                        description=(
                            f"Successfully enumerated {len(result.valid_tenant_ids)} valid tenant IDs "
                            f"and performed unauthorized context switching. This allows attackers to "
                            f"discover and potentially access other tenants' data."
                        ),
                        evidence={
                            "source_tenant": source_context.tenant_id,
                            "valid_tenant_ids": result.valid_tenant_ids,
                            "enumeration_method": result.enumeration_method,
                            "response_differences": result.response_patterns,
                            "total_attempts": len(fuzz_payloads)
                        },
                        affected_tenants=[source_context.tenant_id] + result.valid_tenant_ids,
                        attack_vector=AttackVector.TENANT_ID_FUZZING,
                        remediation=(
                            "1. Implement rate limiting on API endpoints\n"
                            "2. Return consistent error messages to prevent enumeration\n"
                            "3. Validate tenant_id against token claims\n"
                            "4. Use opaque tenant identifiers instead of GUIDs\n"
                            "5. Implement tenant isolation at database and API levels"
                        ),
                        compliance_impact=["GDPR Article 25", "SOC 2 CC6.6"]
                    )
                    findings.append(finding)
                    logger.warning(f"HIGH: Tenant ID enumeration vulnerability found!")
                
            except Exception as e:
                logger.error(f"Error testing tenant ID fuzzing: {e}")
        
        return findings
    
    async def test_resource_id_manipulation(self) -> List[IDORFinding]:
        """
        Test Resource ID manipulation across tenants.
        
        Use resource IDs from different tenants to test authorization.
        
        Returns:
            List of IDOR findings
        """
        findings: List[IDORFinding] = []
        
        tenant_pairs = self._get_tenant_pairs()
        
        for source_tenant, target_tenant in tenant_pairs:
            # Only test if target has resource IDs
            if not target_tenant.resource_ids:
                continue
            
            try:
                attack = ResourceIDManipulationAttack(
                    source_context=source_tenant,
                    target_context=target_tenant,
                    target_resource_ids=target_tenant.resource_ids,
                    api_base_url=self.api_base_url
                )
                
                result = await self.cross_tenant_attacker.execute_attack(attack)
                
                if result.success and result.accessible_resources:
                    # Vulnerability: accessed resources from another tenant
                    finding = IDORFinding(
                        finding_id=str(uuid.uuid4()),
                        severity=IDORSeverity.CRITICAL,
                        vulnerability_type=VulnerabilityType.RESOURCE_ID_LEAK,
                        title="Cross-Tenant Resource Access via Resource ID Manipulation",
                        description=(
                            f"Successfully accessed {len(result.accessible_resources)} resources "
                            f"from tenant '{target_tenant.tenant_name}' using credentials from "
                            f"'{source_tenant.tenant_name}'. This is a classic IDOR vulnerability "
                            f"allowing unauthorized cross-tenant data access."
                        ),
                        evidence={
                            "source_tenant": source_tenant.tenant_id,
                            "target_tenant": target_tenant.tenant_id,
                            "accessible_resources": result.accessible_resources,
                            "data_samples": result.data_samples,
                            "endpoints_tested": result.endpoints_tested
                        },
                        affected_tenants=[source_tenant.tenant_id, target_tenant.tenant_id],
                        attack_vector=AttackVector.RESOURCE_ID_MANIPULATION,
                        remediation=(
                            "1. Implement resource-level authorization checks\n"
                            "2. Validate resource ownership against tenant context\n"
                            "3. Use tenant-scoped resource IDs\n"
                            "4. Implement row-level security in database\n"
                            "5. Add comprehensive authorization middleware\n"
                            "6. Never trust client-provided resource IDs without validation"
                        ),
                        compliance_impact=["GDPR Article 32", "SOC 2 CC6.1", "PCI DSS 7.1", "HIPAA 164.308"]
                    )
                    findings.append(finding)
                    logger.critical(f"CRITICAL: Resource ID manipulation vulnerability found!")
                
            except Exception as e:
                logger.error(f"Error testing resource ID manipulation: {e}")
        
        return findings
    
    async def test_token_replay(self) -> List[IDORFinding]:
        """
        Test token replay attacks across tenants.
        
        Replay tokens against different tenant endpoints.
        
        Returns:
            List of IDOR findings
        """
        findings: List[IDORFinding] = []
        
        tenant_pairs = self._get_tenant_pairs()
        
        for source_tenant, target_tenant in tenant_pairs:
            try:
                attack = TokenReplayAttack(
                    source_context=source_tenant,
                    target_context=target_tenant,
                    api_base_url=self.api_base_url
                )
                
                result = await self.cross_tenant_attacker.execute_attack(attack)
                
                if result.success:
                    finding = IDORFinding(
                        finding_id=str(uuid.uuid4()),
                        severity=IDORSeverity.CRITICAL,
                        vulnerability_type=VulnerabilityType.TOKEN_REPLAY,
                        title="Successful Token Replay Across Tenant Boundaries",
                        description=(
                            f"Token from tenant '{source_tenant.tenant_name}' was successfully "
                            f"replayed against endpoints for tenant '{target_tenant.tenant_name}'. "
                            f"This indicates insufficient tenant context validation in token processing."
                        ),
                        evidence={
                            "source_tenant": source_tenant.tenant_id,
                            "target_tenant": target_tenant.tenant_id,
                            "token_claims": result.token_claims,
                            "successful_endpoints": result.successful_endpoints,
                            "response_data": result.response_data
                        },
                        affected_tenants=[source_tenant.tenant_id, target_tenant.tenant_id],
                        attack_vector=AttackVector.TOKEN_REPLAY,
                        remediation=(
                            "1. Validate token's tid claim matches requested tenant\n"
                            "2. Implement strict audience (aud) validation\n"
                            "3. Validate issuer (iss) claim\n"
                            "4. Implement token binding to specific tenant context\n"
                            "5. Use nonce or jti claims to prevent replay\n"
                            "6. Implement comprehensive token validation middleware"
                        ),
                        compliance_impact=["SOC 2 CC6.1", "ISO 27001 A.9.4.2"]
                    )
                    findings.append(finding)
                    logger.critical(f"CRITICAL: Token replay vulnerability found!")
                
            except Exception as e:
                logger.error(f"Error testing token replay: {e}")
        
        return findings
    
    async def test_authorization_context(self) -> List[IDORFinding]:
        """
        Test authorization context enforcement.
        
        Validate that tenant context is properly enforced at all levels.
        
        Returns:
            List of IDOR findings
        """
        findings: List[IDORFinding] = []
        
        for tenant_context in self._tenant_contexts.values():
            try:
                violations = await self.isolation_validator.validate_tenant_isolation(
                    tenant_context,
                    list(self._tenant_contexts.values())
                )
                
                for violation in violations:
                    if violation.severity in ["CRITICAL", "HIGH"]:
                        finding = IDORFinding(
                            finding_id=str(uuid.uuid4()),
                            severity=IDORSeverity[violation.severity],
                            vulnerability_type=VulnerabilityType.AUTHORIZATION_CONTEXT_FAILURE,
                            title=f"Authorization Context Failure: {violation.violation_type}",
                            description=violation.description,
                            evidence=violation.evidence,
                            affected_tenants=violation.affected_tenants,
                            attack_vector=AttackVector.AUTHORIZATION_CONTEXT_MANIPULATION,
                            remediation=violation.remediation,
                            compliance_impact=["SOC 2 CC6.1", "ISO 27001 A.9.4.1"]
                        )
                        findings.append(finding)
                
            except Exception as e:
                logger.error(f"Error testing authorization context: {e}")
        
        return findings
    
    def _get_tenant_pairs(self) -> List[Tuple[TenantCtx, TenantCtx]]:
        """
        Get all unique pairs of tenants for cross-tenant testing.
        
        Returns:
            List of (source_tenant, target_tenant) tuples
        """
        tenants = list(self._tenant_contexts.values())
        pairs = []
        
        for i, source in enumerate(tenants):
            for target in tenants[i+1:]:
                pairs.append((source, target))
                pairs.append((target, source))  # Test both directions
        
        return pairs
    
    def _generate_tenant_id_fuzz_payloads(self) -> List[str]:
        """
        Generate tenant ID fuzzing payloads.
        
        Returns:
            List of tenant ID payloads for fuzzing
        """
        payloads = []
        
        # Known tenant IDs from credentials
        for tenant in self._tenant_contexts.values():
            payloads.append(tenant.tenant_id)
        
        # Common GUID patterns
        payloads.extend([
            "00000000-0000-0000-0000-000000000000",
            "11111111-1111-1111-1111-111111111111",
            str(uuid.uuid4()),  # Random GUID
            str(uuid.uuid4()),
            str(uuid.uuid4()),
        ])
        
        # Variations of known tenant IDs
        for tenant in list(self._tenant_contexts.values())[:2]:
            tid = tenant.tenant_id
            # Increment last byte
            parts = tid.split('-')
            if len(parts) == 5:
                try:
                    last_part = int(parts[-1], 16)
                    parts[-1] = f"{(last_part + 1):012x}"
                    payloads.append('-'.join(parts))
                except ValueError:
                    pass
        
        return payloads
    
    async def close(self) -> None:
        """Close HTTP client and cleanup resources."""
        await self.http_client.close_session()


# Utility functions for report generation

def generate_markdown_report(result: IDORTestResult) -> str:
    """
    Generate a markdown report from test results.
    
    Args:
        result: IDOR test results
        
    Returns:
        Markdown formatted report
    """
    report = []
    report.append("# IDOR Security Test Report\n")
    report.append(f"**Test ID:** `{result.test_id}`\n")
    report.append(f"**Date:** {result.start_time.strftime('%Y-%m-%d %H:%M:%S UTC')}\n")
    report.append(f"**Duration:** {(result.end_time - result.start_time).total_seconds():.2f} seconds\n")
    report.append(f"**Tenants Tested:** {len(result.tenants_tested)}\n\n")
    
    report.append("## Summary\n\n")
    report.append(f"- **Total Findings:** {len(result.findings)}\n")
    report.append(f"- **Critical:** {result.summary['critical']}\n")
    report.append(f"- **High:** {result.summary['high']}\n")
    report.append(f"- **Medium:** {result.summary['medium']}\n")
    report.append(f"- **Low:** {result.summary['low']}\n")
    report.append(f"- **Tests Executed:** {result.tests_executed}\n")
    report.append(f"- **Tests Passed:** {result.tests_passed}\n")
    report.append(f"- **Tests Failed:** {result.tests_failed}\n\n")
    
    if result.get_critical_findings():
        report.append("## 🚨 Critical Findings\n\n")
        for finding in result.get_critical_findings():
            report.append(f"### {finding.title}\n\n")
            report.append(f"**Severity:** {finding.severity.value}\n\n")
            report.append(f"**Description:** {finding.description}\n\n")
            report.append(f"**Remediation:**\n{finding.remediation}\n\n")
            report.append("---\n\n")
    
    return "".join(report)
