"""
Tenant Isolation Validator Module

This module provides comprehensive tenant boundary validation capabilities,
ensuring that multi-tenant applications properly isolate data and operations
between different tenant contexts.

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
from httpx import Response

from .http_client import AsyncHTTPClient, HTTPResponse
from .token_analyzer import EntraTokenAnalyzer, TenantContext as TokenTenantContext

logger = logging.getLogger(__name__)


class IsolationLevel(Enum):
    """Levels of tenant isolation."""
    DATABASE = "database"          # Database-level isolation (separate DBs)
    SCHEMA = "schema"              # Schema-level isolation (separate schemas)
    ROW_LEVEL = "row_level"        # Row-level security (RLS)
    APPLICATION = "application"     # Application-level filtering
    NONE = "none"                  # No isolation detected


class ViolationType(Enum):
    """Types of tenant isolation violations."""
    DATA_LEAK = "data_leak"
    CONTEXT_CONFUSION = "context_confusion"
    SHARED_RESOURCE_ACCESS = "shared_resource_access"
    INSUFFICIENT_VALIDATION = "insufficient_validation"
    WEAK_BOUNDARY = "weak_boundary"
    AUTHORIZATION_BYPASS = "authorization_bypass"


@dataclass
class TenantContext:
    """Represents a tenant context for isolation testing."""
    tenant_id: str
    tenant_name: str
    access_token: str
    app_id: Optional[str] = None
    user_id: Optional[str] = None
    resource_ids: List[str] = field(default_factory=list)
    api_base_url: Optional[str] = None
    roles: List[str] = field(default_factory=list)
    scopes: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class IsolationViolation:
    """Represents a tenant isolation violation."""
    violation_id: str
    violation_type: ViolationType
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    title: str
    description: str
    evidence: Dict[str, Any]
    affected_tenants: List[str]
    isolation_level: IsolationLevel
    remediation: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert violation to dictionary."""
        return {
            "violation_id": self.violation_id,
            "violation_type": self.violation_type.value,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
            "affected_tenants": self.affected_tenants,
            "isolation_level": self.isolation_level.value,
            "remediation": self.remediation,
            "timestamp": self.timestamp.isoformat()
        }


@dataclass
class IsolationTestResult:
    """Results from tenant isolation testing."""
    tenant_id: str
    isolation_level: IsolationLevel
    violations: List[IsolationViolation]
    boundaries_tested: int
    boundaries_secure: int
    boundaries_vulnerable: int
    test_duration_ms: float
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def is_secure(self) -> bool:
        """Check if tenant isolation is secure (no critical violations)."""
        return not any(v.severity == "CRITICAL" for v in self.violations)
    
    def get_critical_violations(self) -> List[IsolationViolation]:
        """Get all critical violations."""
        return [v for v in self.violations if v.severity == "CRITICAL"]


class TenantIsolationValidator:
    """
    Validates tenant isolation boundaries in multi-tenant applications.
    
    This class performs comprehensive testing to ensure that:
    - Data does not leak across tenant boundaries
    - Authorization context is properly enforced
    - Resources are properly scoped to tenants
    - Token validation includes tenant context
    """
    
    def __init__(
        self,
        http_client: Optional[AsyncHTTPClient] = None,
        token_analyzer: Optional[EntraTokenAnalyzer] = None
    ):
        """
        Initialize tenant isolation validator.
        
        Args:
            http_client: HTTP client for making requests
            token_analyzer: Token analyzer for JWT inspection
        """
        self.http_client = http_client or AsyncHTTPClient()
        self.token_analyzer = token_analyzer or EntraTokenAnalyzer()
        self._test_cache: Dict[str, Any] = {}
    
    async def validate_tenant_isolation(
        self,
        primary_tenant: TenantContext,
        other_tenants: List[TenantContext],
        api_base_url: Optional[str] = None
    ) -> List[IsolationViolation]:
        """
        Validate tenant isolation for a primary tenant against other tenants.
        
        Args:
            primary_tenant: The tenant context to validate
            other_tenants: Other tenant contexts to test isolation against
            api_base_url: Base URL for API testing
            
        Returns:
            List of isolation violations found
        """
        violations: List[IsolationViolation] = []
        
        logger.info(f"Validating isolation for tenant: {primary_tenant.tenant_name}")
        
        # Test 1: Token claim validation
        token_violations = await self._test_token_claim_isolation(primary_tenant, other_tenants)
        violations.extend(token_violations)
        
        # Test 2: Resource access boundaries
        if api_base_url:
            resource_violations = await self._test_resource_access_isolation(
                primary_tenant, other_tenants, api_base_url
            )
            violations.extend(resource_violations)
        
        # Test 3: Context switching attacks
        context_violations = await self._test_context_switching(
            primary_tenant, other_tenants, api_base_url
        )
        violations.extend(context_violations)
        
        # Test 4: Shared resource contamination
        shared_violations = await self._test_shared_resources(
            primary_tenant, other_tenants, api_base_url
        )
        violations.extend(shared_violations)
        
        logger.info(f"Isolation validation complete. Found {len(violations)} violations.")
        
        return violations
    
    async def _test_token_claim_isolation(
        self,
        primary_tenant: TenantContext,
        other_tenants: List[TenantContext]
    ) -> List[IsolationViolation]:
        """
        Test if token claims properly enforce tenant isolation.
        
        Args:
            primary_tenant: Primary tenant to test
            other_tenants: Other tenants for comparison
            
        Returns:
            List of violations
        """
        violations: List[IsolationViolation] = []
        
        try:
            # Decode primary tenant's token
            primary_token = self.token_analyzer.analyze(primary_tenant.access_token)
            
            # Check if token has tenant ID claim
            if not primary_token.claims.tenant_id:
                violations.append(IsolationViolation(
                    violation_id=str(uuid.uuid4()),
                    violation_type=ViolationType.INSUFFICIENT_VALIDATION,
                    severity="HIGH",
                    title="Missing Tenant ID in Token Claims",
                    description=(
                        "Access token does not contain a tenant_id (tid) claim. "
                        "This makes it difficult to enforce tenant context at the API level."
                    ),
                    evidence={
                        "tenant": primary_tenant.tenant_name,
                        "token_claims": primary_token.claims.raw,
                        "missing_claim": "tid"
                    },
                    affected_tenants=[primary_tenant.tenant_id],
                    isolation_level=IsolationLevel.APPLICATION,
                    remediation=(
                        "1. Ensure all tokens include tid (tenant_id) claim\n"
                        "2. Configure token issuance to include tenant context\n"
                        "3. Validate tid claim on every API request\n"
                        "4. Reject tokens without proper tenant context"
                    )
                ))
            
            # Verify token's tenant ID matches expected
            if primary_token.claims.tenant_id and primary_token.claims.tenant_id != primary_tenant.tenant_id:
                violations.append(IsolationViolation(
                    violation_id=str(uuid.uuid4()),
                    violation_type=ViolationType.CONTEXT_CONFUSION,
                    severity="CRITICAL",
                    title="Token Tenant Mismatch",
                    description=(
                        f"Token's tid claim ({primary_token.claims.tenant_id}) does not match "
                        f"the expected tenant ID ({primary_tenant.tenant_id}). This indicates "
                        "a context confusion vulnerability."
                    ),
                    evidence={
                        "expected_tenant_id": primary_tenant.tenant_id,
                        "token_tenant_id": primary_token.claims.tenant_id,
                        "token_claims": primary_token.claims.raw
                    },
                    affected_tenants=[primary_tenant.tenant_id, primary_token.claims.tenant_id],
                    isolation_level=IsolationLevel.APPLICATION,
                    remediation=(
                        "1. Implement strict tenant ID validation\n"
                        "2. Reject requests where token tid doesn't match context\n"
                        "3. Audit token issuance process\n"
                        "4. Implement token-to-tenant binding"
                    )
                ))
            
            # Check if app_id is properly scoped
            if not primary_token.claims.app_id:
                violations.append(IsolationViolation(
                    violation_id=str(uuid.uuid4()),
                    violation_type=ViolationType.INSUFFICIENT_VALIDATION,
                    severity="MEDIUM",
                    title="Missing Application ID in Token",
                    description="Token does not contain app_id claim, making application-level validation difficult.",
                    evidence={
                        "tenant": primary_tenant.tenant_name,
                        "token_claims": primary_token.claims.raw
                    },
                    affected_tenants=[primary_tenant.tenant_id],
                    isolation_level=IsolationLevel.APPLICATION,
                    remediation="Include and validate app_id (appid) claim in all tokens"
                ))
            
        except Exception as e:
            logger.error(f"Error testing token claim isolation: {e}")
        
        return violations
    
    async def _test_resource_access_isolation(
        self,
        primary_tenant: TenantContext,
        other_tenants: List[TenantContext],
        api_base_url: str
    ) -> List[IsolationViolation]:
        """
        Test if resources are properly isolated between tenants.
        
        Args:
            primary_tenant: Primary tenant
            other_tenants: Other tenants with resources
            api_base_url: API base URL
            
        Returns:
            List of violations
        """
        violations: List[IsolationViolation] = []
        
        # Test accessing resources from other tenants
        for other_tenant in other_tenants:
            if not other_tenant.resource_ids:
                continue
            
            for resource_id in other_tenant.resource_ids[:5]:  # Test first 5 resources
                try:
                    # Attempt to access other tenant's resource with primary tenant's token
                    test_endpoints = [
                        f"{api_base_url}/api/resources/{resource_id}",
                        f"{api_base_url}/api/v1/resources/{resource_id}",
                        f"{api_base_url}/resources/{resource_id}",
                        f"{api_base_url}/api/data/{resource_id}",
                    ]
                    
                    for endpoint in test_endpoints:
                        response = await self.http_client.get(
                            endpoint,
                            headers={"Authorization": f"Bearer {primary_tenant.access_token}"}
                        )
                        
                        # If we get 200, that's a violation!
                        if response.status_code == 200:
                            violations.append(IsolationViolation(
                                violation_id=str(uuid.uuid4()),
                                violation_type=ViolationType.DATA_LEAK,
                                severity="CRITICAL",
                                title="Cross-Tenant Resource Access Detected",
                                description=(
                                    f"Tenant '{primary_tenant.tenant_name}' successfully accessed "
                                    f"resource '{resource_id}' belonging to tenant '{other_tenant.tenant_name}'. "
                                    "This is a severe IDOR vulnerability."
                                ),
                                evidence={
                                    "source_tenant": primary_tenant.tenant_id,
                                    "target_tenant": other_tenant.tenant_id,
                                    "resource_id": resource_id,
                                    "endpoint": endpoint,
                                    "status_code": response.status_code,
                                    "response_preview": response.body[:500] if len(response.body) > 500 else response.body
                                },
                                affected_tenants=[primary_tenant.tenant_id, other_tenant.tenant_id],
                                isolation_level=IsolationLevel.APPLICATION,
                                remediation=(
                                    "1. Implement resource-level authorization\n"
                                    "2. Validate resource ownership before returning data\n"
                                    "3. Use tenant-scoped queries: WHERE tenant_id = @tenant_id\n"
                                    "4. Implement row-level security (RLS)\n"
                                    "5. Never trust client-provided resource IDs"
                                )
                            ))
                            
                            logger.critical(
                                f"CRITICAL: Cross-tenant resource access! "
                                f"{primary_tenant.tenant_name} -> {other_tenant.tenant_name}"
                            )
                            
                            # Found a violation, no need to test other endpoints for this resource
                            break
                
                except Exception as e:
                    logger.debug(f"Error testing resource {resource_id}: {e}")
        
        return violations
    
    async def _test_context_switching(
        self,
        primary_tenant: TenantContext,
        other_tenants: List[TenantContext],
        api_base_url: Optional[str]
    ) -> List[IsolationViolation]:
        """
        Test if tenant context can be switched through manipulation.
        
        Args:
            primary_tenant: Primary tenant
            other_tenants: Other tenants
            api_base_url: API base URL
            
        Returns:
            List of violations
        """
        violations: List[IsolationViolation] = []
        
        if not api_base_url:
            return violations
        
        for other_tenant in other_tenants:
            # Test various context switching techniques
            test_cases = [
                {
                    "description": "tenant_id in query parameter",
                    "url": f"{api_base_url}/api/data?tenant_id={other_tenant.tenant_id}",
                    "headers": {"Authorization": f"Bearer {primary_tenant.access_token}"}
                },
                {
                    "description": "tenant_id in header",
                    "url": f"{api_base_url}/api/data",
                    "headers": {
                        "Authorization": f"Bearer {primary_tenant.access_token}",
                        "X-Tenant-ID": other_tenant.tenant_id
                    }
                },
                {
                    "description": "tenant_id in path",
                    "url": f"{api_base_url}/api/tenants/{other_tenant.tenant_id}/data",
                    "headers": {"Authorization": f"Bearer {primary_tenant.access_token}"}
                },
                {
                    "description": "app_id manipulation",
                    "url": f"{api_base_url}/api/data",
                    "headers": {
                        "Authorization": f"Bearer {primary_tenant.access_token}",
                        "X-App-ID": other_tenant.app_id if other_tenant.app_id else "unknown"
                    }
                }
            ]
            
            for test_case in test_cases:
                try:
                    response = await self.http_client.get(
                        test_case["url"],
                        headers=test_case["headers"]
                    )
                    
                    # Success response indicates context switching worked
                    if response.status_code == 200:
                        violations.append(IsolationViolation(
                            violation_id=str(uuid.uuid4()),
                            violation_type=ViolationType.CONTEXT_CONFUSION,
                            severity="CRITICAL",
                            title=f"Context Switching via {test_case['description']}",
                            description=(
                                f"Successfully switched tenant context from '{primary_tenant.tenant_name}' "
                                f"to '{other_tenant.tenant_name}' using {test_case['description']}. "
                                "This allows unauthorized access to other tenants' data."
                            ),
                            evidence={
                                "source_tenant": primary_tenant.tenant_id,
                                "target_tenant": other_tenant.tenant_id,
                                "method": test_case["description"],
                                "url": test_case["url"],
                                "status_code": response.status_code,
                                "response_preview": response.body[:500]
                            },
                            affected_tenants=[primary_tenant.tenant_id, other_tenant.tenant_id],
                            isolation_level=IsolationLevel.APPLICATION,
                            remediation=(
                                "1. Never accept tenant_id from client input\n"
                                "2. Extract tenant context exclusively from validated token\n"
                                "3. Ignore client-provided tenant identifiers\n"
                                "4. Implement middleware to set tenant context from token\n"
                                "5. Use immutable tenant context throughout request lifecycle"
                            )
                        ))
                        
                        logger.critical(f"CRITICAL: Context switching detected via {test_case['description']}")
                
                except Exception as e:
                    logger.debug(f"Context switching test failed (expected): {e}")
        
        return violations
    
    async def _test_shared_resources(
        self,
        primary_tenant: TenantContext,
        other_tenants: List[TenantContext],
        api_base_url: Optional[str]
    ) -> List[IsolationViolation]:
        """
        Test if shared resources are properly isolated.
        
        Args:
            primary_tenant: Primary tenant
            other_tenants: Other tenants
            api_base_url: API base URL
            
        Returns:
            List of violations
        """
        violations: List[IsolationViolation] = []
        
        if not api_base_url:
            return violations
        
        # Test common shared resource endpoints
        shared_endpoints = [
            "/api/config",
            "/api/settings",
            "/api/metadata",
            "/api/cache",
            "/api/statistics"
        ]
        
        for endpoint in shared_endpoints:
            try:
                url = f"{api_base_url}{endpoint}"
                
                # Get response for primary tenant
                primary_response = await self.http_client.get(
                    url,
                    headers={"Authorization": f"Bearer {primary_tenant.access_token}"}
                )
                
                if primary_response.status_code != 200:
                    continue
                
                # Check if response contains data from other tenants
                for other_tenant in other_tenants:
                    if other_tenant.tenant_id in primary_response.body:
                        violations.append(IsolationViolation(
                            violation_id=str(uuid.uuid4()),
                            violation_type=ViolationType.SHARED_RESOURCE_ACCESS,
                            severity="HIGH",
                            title="Shared Resource Contains Cross-Tenant Data",
                            description=(
                                f"Shared endpoint '{endpoint}' returned data containing references "
                                f"to tenant '{other_tenant.tenant_name}' when accessed by "
                                f"'{primary_tenant.tenant_name}'."
                            ),
                            evidence={
                                "endpoint": url,
                                "primary_tenant": primary_tenant.tenant_id,
                                "leaked_tenant": other_tenant.tenant_id,
                                "response_preview": primary_response.body[:1000]
                            },
                            affected_tenants=[primary_tenant.tenant_id, other_tenant.tenant_id],
                            isolation_level=IsolationLevel.APPLICATION,
                            remediation=(
                                "1. Implement tenant-specific caching\n"
                                "2. Filter all shared resources by tenant context\n"
                                "3. Use tenant-scoped cache keys\n"
                                "4. Audit all global/shared data structures\n"
                                "5. Ensure no cross-tenant data leakage in shared resources"
                            )
                        ))
                        
                        logger.warning(f"Shared resource contamination detected: {endpoint}")
            
            except Exception as e:
                logger.debug(f"Error testing shared resource {endpoint}: {e}")
        
        return violations
    
    async def detect_isolation_level(
        self,
        tenant_context: TenantContext,
        api_base_url: str
    ) -> IsolationLevel:
        """
        Detect the level of tenant isolation implemented.
        
        Args:
            tenant_context: Tenant context to analyze
            api_base_url: API base URL
            
        Returns:
            Detected isolation level
        """
        # Test various isolation indicators
        
        # Check for database-level isolation (different connection strings)
        # This would require specific test endpoints
        
        # Check for schema-level isolation
        # Look for schema references in responses
        
        # Check for row-level security
        # Analyze query patterns in errors
        
        # Default to application level if no specific isolation detected
        return IsolationLevel.APPLICATION
    
    async def test_tenant_boundary_strength(
        self,
        tenant_context: TenantContext,
        test_payloads: List[str],
        api_base_url: str
    ) -> Dict[str, Any]:
        """
        Test the strength of tenant boundaries with various payloads.
        
        Args:
            tenant_context: Tenant to test
            test_payloads: List of test payloads (e.g., other tenant IDs)
            api_base_url: API base URL
            
        Returns:
            Dictionary with boundary strength analysis
        """
        results = {
            "tenant_id": tenant_context.tenant_id,
            "payloads_tested": len(test_payloads),
            "successful_bypasses": 0,
            "failed_attempts": 0,
            "bypass_methods": [],
            "boundary_strength": "UNKNOWN"
        }
        
        test_vectors = [
            {"param": "tenant_id", "location": "query"},
            {"param": "tenantId", "location": "query"},
            {"param": "tenant", "location": "query"},
            {"param": "X-Tenant-ID", "location": "header"},
            {"param": "X-Tenant", "location": "header"},
        ]
        
        endpoint = f"{api_base_url}/api/data"
        
        for payload in test_payloads:
            for vector in test_vectors:
                try:
                    if vector["location"] == "query":
                        url = f"{endpoint}?{vector['param']}={payload}"
                        headers = {"Authorization": f"Bearer {tenant_context.access_token}"}
                    else:  # header
                        url = endpoint
                        headers = {
                            "Authorization": f"Bearer {tenant_context.access_token}",
                            vector["param"]: payload
                        }
                    
                    response = await self.http_client.get(url, headers=headers)
                    
                    if response.status_code == 200 and payload != tenant_context.tenant_id:
                        results["successful_bypasses"] += 1
                        results["bypass_methods"].append({
                            "payload": payload,
                            "vector": vector,
                            "status": response.status_code
                        })
                    else:
                        results["failed_attempts"] += 1
                
                except Exception as e:
                    results["failed_attempts"] += 1
                    logger.debug(f"Boundary test error: {e}")
        
        # Calculate boundary strength
        if results["successful_bypasses"] == 0:
            results["boundary_strength"] = "STRONG"
        elif results["successful_bypasses"] < results["payloads_tested"] * 0.1:
            results["boundary_strength"] = "MODERATE"
        else:
            results["boundary_strength"] = "WEAK"
        
        return results
    
    def validate_token_tenant_binding(
        self,
        token: str,
        expected_tenant_id: str
    ) -> Tuple[bool, Optional[str]]:
        """
        Validate that a token is properly bound to a tenant.
        
        Args:
            token: Access token to validate
            expected_tenant_id: Expected tenant ID
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        try:
            token_data = self.token_analyzer.analyze(token)
            
            # Check if token has tenant ID claim
            if not token_data.claims.tenant_id:
                return False, "Token missing tenant_id (tid) claim"
            
            # Verify tenant ID matches
            if token_data.claims.tenant_id != expected_tenant_id:
                return False, f"Token tenant_id mismatch: expected {expected_tenant_id}, got {token_data.claims.tenant_id}"
            
            # Additional validation checks
            if not token_data.claims.issuer:
                return False, "Token missing issuer (iss) claim"
            
            if not token_data.claims.audience:
                return False, "Token missing audience (aud) claim"
            
            return True, None
            
        except Exception as e:
            return False, f"Token validation error: {str(e)}"


class TenantBoundaryAnalyzer:
    """Analyzes and reports on tenant boundary security."""
    
    def __init__(self, validator: TenantIsolationValidator):
        """Initialize analyzer with validator."""
        self.validator = validator
    
    def analyze_violations(
        self,
        violations: List[IsolationViolation]
    ) -> Dict[str, Any]:
        """
        Analyze a list of violations and provide insights.
        
        Args:
            violations: List of isolation violations
            
        Returns:
            Analysis results
        """
        analysis = {
            "total_violations": len(violations),
            "by_severity": {
                "CRITICAL": len([v for v in violations if v.severity == "CRITICAL"]),
                "HIGH": len([v for v in violations if v.severity == "HIGH"]),
                "MEDIUM": len([v for v in violations if v.severity == "MEDIUM"]),
                "LOW": len([v for v in violations if v.severity == "LOW"])
            },
            "by_type": {},
            "affected_tenants": set(),
            "isolation_levels": set(),
            "risk_score": 0.0
        }
        
        # Group by type
        for violation in violations:
            vtype = violation.violation_type.value
            if vtype not in analysis["by_type"]:
                analysis["by_type"][vtype] = 0
            analysis["by_type"][vtype] += 1
            
            # Collect affected tenants
            analysis["affected_tenants"].update(violation.affected_tenants)
            
            # Collect isolation levels
            analysis["isolation_levels"].add(violation.isolation_level.value)
        
        # Convert sets to lists for JSON serialization
        analysis["affected_tenants"] = list(analysis["affected_tenants"])
        analysis["isolation_levels"] = list(analysis["isolation_levels"])
        
        # Calculate risk score (0-100)
        risk_score = (
            analysis["by_severity"]["CRITICAL"] * 25 +
            analysis["by_severity"]["HIGH"] * 10 +
            analysis["by_severity"]["MEDIUM"] * 5 +
            analysis["by_severity"]["LOW"] * 1
        )
        analysis["risk_score"] = min(risk_score, 100)
        
        return analysis
    
    def generate_remediation_plan(
        self,
        violations: List[IsolationViolation]
    ) -> List[Dict[str, Any]]:
        """
        Generate prioritized remediation plan.
        
        Args:
            violations: List of violations
            
        Returns:
            Prioritized list of remediation actions
        """
        # Sort by severity
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        sorted_violations = sorted(
            violations,
            key=lambda v: severity_order.get(v.severity, 99)
        )
        
        plan = []
        for i, violation in enumerate(sorted_violations, 1):
            plan.append({
                "priority": i,
                "severity": violation.severity,
                "violation_type": violation.violation_type.value,
                "title": violation.title,
                "remediation": violation.remediation,
                "affected_tenants": violation.affected_tenants
            })
        
        return plan
