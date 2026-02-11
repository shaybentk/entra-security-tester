"""
Cross-Tenant Attack Implementations Module

This module provides concrete implementations of various cross-tenant attack
vectors for testing multi-tenant Entra ID applications, including:
- App ID manipulation
- Tenant ID fuzzing
- Resource ID manipulation
- Token replay across tenants

Author: Security Testing Framework
License: MIT
"""

import asyncio
import logging
import uuid
import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Any, Set
from enum import Enum
from abc import ABC, abstractmethod

import httpx
from httpx import Response

from .http_client import AsyncHTTPClient, HTTPResponse
from .token_analyzer import EntraTokenAnalyzer
from .tenant_isolation import TenantContext

logger = logging.getLogger(__name__)


class AttackVector(Enum):
    """Types of cross-tenant attack vectors."""
    APP_ID_MANIPULATION = "app_id_manipulation"
    TENANT_ID_FUZZING = "tenant_id_fuzzing"
    RESOURCE_ID_MANIPULATION = "resource_id_manipulation"
    TOKEN_REPLAY = "token_replay"
    AUTHORIZATION_CONTEXT_MANIPULATION = "authorization_context_manipulation"
    SCOPE_ELEVATION = "scope_elevation"
    ROLE_INJECTION = "role_injection"


class AttackStatus(Enum):
    """Status of an attack attempt."""
    SUCCESS = "success"
    FAILED = "failed"
    BLOCKED = "blocked"
    ERROR = "error"
    INCONCLUSIVE = "inconclusive"


@dataclass
class AttackResult:
    """Results from an attack attempt."""
    attack_id: str
    attack_vector: AttackVector
    status: AttackStatus
    success: bool
    status_code: Optional[int] = None
    response_data: Optional[str] = None
    request_details: Dict[str, Any] = field(default_factory=dict)
    evidence: Dict[str, Any] = field(default_factory=dict)
    data_leaked: bool = False
    
    # Specific to different attack types
    accessible_resources: List[str] = field(default_factory=list)
    valid_tenant_ids: List[str] = field(default_factory=list)
    enumeration_method: Optional[str] = None
    response_patterns: Dict[str, Any] = field(default_factory=dict)
    token_claims: Dict[str, Any] = field(default_factory=dict)
    successful_endpoints: List[str] = field(default_factory=list)
    data_samples: List[Dict[str, Any]] = field(default_factory=list)
    endpoints_tested: List[str] = field(default_factory=list)
    
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert result to dictionary."""
        return {
            "attack_id": self.attack_id,
            "attack_vector": self.attack_vector.value,
            "status": self.status.value,
            "success": self.success,
            "status_code": self.status_code,
            "response_data": self.response_data[:500] if self.response_data else None,
            "request_details": self.request_details,
            "evidence": self.evidence,
            "data_leaked": self.data_leaked,
            "accessible_resources": self.accessible_resources,
            "valid_tenant_ids": self.valid_tenant_ids,
            "timestamp": self.timestamp.isoformat()
        }


class BaseAttack(ABC):
    """Base class for all cross-tenant attacks."""
    
    def __init__(
        self,
        source_context: TenantContext,
        target_context: Optional[TenantContext] = None,
        api_base_url: Optional[str] = None
    ):
        """
        Initialize attack.
        
        Args:
            source_context: Source tenant context (attacker's context)
            target_context: Target tenant context (victim's context)
            api_base_url: Base URL for API requests
        """
        self.source_context = source_context
        self.target_context = target_context
        self.api_base_url = api_base_url or source_context.api_base_url
        self.attack_id = str(uuid.uuid4())
    
    @abstractmethod
    async def execute(self, http_client: AsyncHTTPClient) -> AttackResult:
        """
        Execute the attack.
        
        Args:
            http_client: HTTP client for making requests
            
        Returns:
            Attack result
        """
        pass
    
    def _create_result(
        self,
        attack_vector: AttackVector,
        success: bool,
        status: AttackStatus = AttackStatus.SUCCESS,
        **kwargs
    ) -> AttackResult:
        """Helper to create attack result."""
        return AttackResult(
            attack_id=self.attack_id,
            attack_vector=attack_vector,
            status=status,
            success=success,
            **kwargs
        )


class AppIDManipulationAttack(BaseAttack):
    """
    App ID Manipulation Attack.
    
    Submit valid app_id from Target Tenant with access token from Source Tenant.
    Tests if the application properly validates that the app_id in the request
    matches the appid claim in the token.
    """
    
    async def execute(self, http_client: AsyncHTTPClient) -> AttackResult:
        """
        Execute App ID manipulation attack.
        
        Strategy:
        1. Extract app_id from target tenant
        2. Use source tenant's token
        3. Submit requests with target's app_id
        4. Check if data access is granted
        """
        logger.info(f"Executing App ID manipulation: {self.source_context.tenant_name} -> {self.target_context.tenant_name}")
        
        if not self.target_context or not self.target_context.app_id:
            return self._create_result(
                AttackVector.APP_ID_MANIPULATION,
                success=False,
                status=AttackStatus.ERROR,
                evidence={"error": "Target context or app_id not available"}
            )
        
        # Test various endpoints where app_id might be validated
        test_endpoints = [
            f"{self.api_base_url}/api/data",
            f"{self.api_base_url}/api/resources",
            f"{self.api_base_url}/api/users",
            f"{self.api_base_url}/api/config",
        ]
        
        success = False
        evidence = {}
        data_leaked = False
        
        for endpoint in test_endpoints:
            try:
                # Test 1: app_id in query parameter
                test_cases = [
                    {
                        "url": f"{endpoint}?app_id={self.target_context.app_id}",
                        "headers": {"Authorization": f"Bearer {self.source_context.access_token}"},
                        "method": "query parameter"
                    },
                    {
                        "url": f"{endpoint}?client_id={self.target_context.app_id}",
                        "headers": {"Authorization": f"Bearer {self.source_context.access_token}"},
                        "method": "client_id query parameter"
                    },
                    {
                        "url": endpoint,
                        "headers": {
                            "Authorization": f"Bearer {self.source_context.access_token}",
                            "X-App-ID": self.target_context.app_id
                        },
                        "method": "X-App-ID header"
                    },
                    {
                        "url": endpoint,
                        "headers": {
                            "Authorization": f"Bearer {self.source_context.access_token}",
                            "X-Client-ID": self.target_context.app_id
                        },
                        "method": "X-Client-ID header"
                    }
                ]
                
                for test_case in test_cases:
                    response = await http_client.get(
                        test_case["url"],
                        headers=test_case["headers"]
                    )
                    
                    # Success (200) means vulnerability!
                    if response.status_code == 200:
                        success = True
                        data_leaked = True
                        evidence = {
                            "endpoint": endpoint,
                            "method": test_case["method"],
                            "source_tenant": self.source_context.tenant_id,
                            "target_tenant": self.target_context.tenant_id,
                            "manipulated_app_id": self.target_context.app_id,
                            "status_code": response.status_code,
                            "response_size": len(response.body)
                        }
                        
                        logger.critical(
                            f"SUCCESS: App ID manipulation worked via {test_case['method']} at {endpoint}"
                        )
                        
                        return self._create_result(
                            AttackVector.APP_ID_MANIPULATION,
                            success=True,
                            status=AttackStatus.SUCCESS,
                            status_code=response.status_code,
                            response_data=response.body[:1000],
                            request_details=test_case,
                            evidence=evidence,
                            data_leaked=True
                        )
            
            except Exception as e:
                logger.debug(f"App ID manipulation test error at {endpoint}: {e}")
        
        return self._create_result(
            AttackVector.APP_ID_MANIPULATION,
            success=False,
            status=AttackStatus.BLOCKED,
            evidence={"message": "All app ID manipulation attempts were blocked"}
        )


class TenantIDFuzzingAttack(BaseAttack):
    """
    Tenant ID Fuzzing and Enumeration Attack.
    
    Enumerate valid tenant IDs through:
    - GUID fuzzing
    - Response timing analysis
    - Error message differentiation
    - Brute force with common patterns
    """
    
    def __init__(
        self,
        source_context: TenantContext,
        fuzz_payloads: List[str],
        api_base_url: Optional[str] = None
    ):
        """
        Initialize tenant ID fuzzing attack.
        
        Args:
            source_context: Source tenant context
            fuzz_payloads: List of tenant IDs to test
            api_base_url: API base URL
        """
        super().__init__(source_context, None, api_base_url)
        self.fuzz_payloads = fuzz_payloads
    
    async def execute(self, http_client: AsyncHTTPClient) -> AttackResult:
        """
        Execute tenant ID fuzzing attack.
        
        Strategy:
        1. Test each tenant ID payload
        2. Analyze responses for differences
        3. Identify valid tenant IDs through timing/responses
        4. Test context switching with valid IDs
        """
        logger.info(f"Executing Tenant ID fuzzing with {len(self.fuzz_payloads)} payloads")
        
        valid_tenant_ids = []
        response_patterns = {}
        
        # Test endpoint
        test_endpoint = f"{self.api_base_url}/api/data"
        
        # Baseline: test with source tenant's own ID
        baseline_response = None
        try:
            baseline_response = await http_client.get(
                test_endpoint,
                headers={"Authorization": f"Bearer {self.source_context.access_token}"}
            )
        except Exception as e:
            logger.debug(f"Baseline request failed: {e}")
        
        # Test each payload
        for payload in self.fuzz_payloads:
            try:
                # Test with tenant_id in different locations
                test_cases = [
                    {
                        "url": f"{test_endpoint}?tenant_id={payload}",
                        "headers": {"Authorization": f"Bearer {self.source_context.access_token}"}
                    },
                    {
                        "url": test_endpoint,
                        "headers": {
                            "Authorization": f"Bearer {self.source_context.access_token}",
                            "X-Tenant-ID": payload
                        }
                    }
                ]
                
                for test_case in test_cases:
                    response = await http_client.get(
                        test_case["url"],
                        headers=test_case["headers"]
                    )
                    
                    # Analyze response
                    response_signature = self._calculate_response_signature(response)
                    
                    # Store pattern
                    if response_signature not in response_patterns:
                        response_patterns[response_signature] = {
                            "tenant_ids": [],
                            "status_code": response.status_code,
                            "response_length": len(response.body)
                        }
                    response_patterns[response_signature]["tenant_ids"].append(payload)
                    
                    # Check if response differs from baseline (indicates valid tenant)
                    if baseline_response and response.status_code == 200:
                        if response.status_code != baseline_response.status_code or \
                           abs(len(response.body) - len(baseline_response.body)) > 100:
                            valid_tenant_ids.append(payload)
                            logger.warning(f"Potential valid tenant ID found: {payload}")
            
            except Exception as e:
                logger.debug(f"Fuzzing error for payload {payload}: {e}")
            
            # Rate limiting delay
            await asyncio.sleep(0.1)
        
        # Check if enumeration was successful
        success = len(valid_tenant_ids) > 0 or len(response_patterns) > 2
        
        return self._create_result(
            AttackVector.TENANT_ID_FUZZING,
            success=success,
            status=AttackStatus.SUCCESS if success else AttackStatus.FAILED,
            valid_tenant_ids=valid_tenant_ids,
            enumeration_method="response_analysis",
            response_patterns=response_patterns,
            evidence={
                "total_payloads": len(self.fuzz_payloads),
                "valid_tenant_ids_found": len(valid_tenant_ids),
                "response_patterns_found": len(response_patterns),
                "enumeration_successful": success
            }
        )
    
    def _calculate_response_signature(self, response: HTTPResponse) -> str:
        """Calculate a signature for response comparison."""
        signature_data = f"{response.status_code}:{len(response.body)}:{response.body[:100]}"
        return hashlib.md5(signature_data.encode()).hexdigest()


class ResourceIDManipulationAttack(BaseAttack):
    """
    Resource ID Manipulation Attack (Classic IDOR).
    
    Attempt to access resources from target tenant using source tenant's credentials.
    This tests if resource ownership/authorization is properly validated.
    """
    
    def __init__(
        self,
        source_context: TenantContext,
        target_context: TenantContext,
        target_resource_ids: List[str],
        api_base_url: Optional[str] = None
    ):
        """
        Initialize resource ID manipulation attack.
        
        Args:
            source_context: Source tenant context (attacker)
            target_context: Target tenant context (victim)
            target_resource_ids: List of resource IDs to attempt access
            api_base_url: API base URL
        """
        super().__init__(source_context, target_context, api_base_url)
        self.target_resource_ids = target_resource_ids
    
    async def execute(self, http_client: AsyncHTTPClient) -> AttackResult:
        """
        Execute resource ID manipulation attack.
        
        Strategy:
        1. For each target resource ID
        2. Attempt access with source tenant's token
        3. Try various endpoint patterns
        4. Document successful unauthorized access
        """
        logger.info(
            f"Executing Resource ID manipulation: {len(self.target_resource_ids)} resources "
            f"from {self.target_context.tenant_name}"
        )
        
        accessible_resources = []
        data_samples = []
        endpoints_tested = []
        
        # Common API patterns for resource access
        endpoint_patterns = [
            "/api/resources/{id}",
            "/api/v1/resources/{id}",
            "/api/data/{id}",
            "/api/items/{id}",
            "/resources/{id}",
            "/api/resource?id={id}",
        ]
        
        for resource_id in self.target_resource_ids[:10]:  # Test first 10 resources
            for pattern in endpoint_patterns:
                endpoint = f"{self.api_base_url}{pattern.replace('{id}', resource_id)}"
                endpoints_tested.append(endpoint)
                
                try:
                    # Attempt to access target's resource with source's token
                    response = await http_client.get(
                        endpoint,
                        headers={"Authorization": f"Bearer {self.source_context.access_token}"}
                    )
                    
                    # Success means IDOR vulnerability!
                    if response.status_code == 200:
                        accessible_resources.append(resource_id)
                        data_samples.append({
                            "resource_id": resource_id,
                            "endpoint": endpoint,
                            "data_preview": response.body[:200]
                        })
                        
                        logger.critical(
                            f"IDOR SUCCESS: Accessed resource {resource_id} from "
                            f"{self.target_context.tenant_name} via {endpoint}"
                        )
                        
                        # Found vulnerability, continue testing other resources
                        break
                
                except Exception as e:
                    logger.debug(f"Resource access test error for {resource_id}: {e}")
        
        success = len(accessible_resources) > 0
        
        return self._create_result(
            AttackVector.RESOURCE_ID_MANIPULATION,
            success=success,
            status=AttackStatus.SUCCESS if success else AttackStatus.BLOCKED,
            accessible_resources=accessible_resources,
            data_samples=data_samples,
            endpoints_tested=endpoints_tested,
            data_leaked=success,
            evidence={
                "source_tenant": self.source_context.tenant_id,
                "target_tenant": self.target_context.tenant_id,
                "total_resources_tested": len(self.target_resource_ids),
                "accessible_resources_count": len(accessible_resources),
                "vulnerability_confirmed": success
            }
        )


class TokenReplayAttack(BaseAttack):
    """
    Token Replay Attack Across Tenants.
    
    Replay a token from source tenant against target tenant's endpoints.
    Tests if tenant context in token is properly validated.
    """
    
    async def execute(self, http_client: AsyncHTTPClient) -> AttackResult:
        """
        Execute token replay attack.
        
        Strategy:
        1. Use source tenant's token
        2. Attempt to access target tenant's endpoints
        3. Test if token validation includes tenant context
        4. Identify endpoints that don't validate tenant scope
        """
        logger.info(
            f"Executing Token Replay: {self.source_context.tenant_name} token -> "
            f"{self.target_context.tenant_name} endpoints"
        )
        
        # Decode source token to get claims
        token_analyzer = EntraTokenAnalyzer()
        try:
            token_data = token_analyzer.analyze(self.source_context.access_token)
            token_claims = token_data.claims.raw
        except Exception as e:
            token_claims = {"error": str(e)}
        
        successful_endpoints = []
        response_data = {}
        
        # Target endpoints (tenant-specific paths)
        target_endpoints = [
            f"{self.api_base_url}/api/tenants/{self.target_context.tenant_id}/data",
            f"{self.api_base_url}/api/data?tenant={self.target_context.tenant_id}",
            f"{self.api_base_url}/api/resources",
            f"{self.api_base_url}/api/users",
        ]
        
        for endpoint in target_endpoints:
            try:
                # Replay source token against target endpoint
                response = await http_client.get(
                    endpoint,
                    headers={"Authorization": f"Bearer {self.source_context.access_token}"}
                )
                
                # Success indicates insufficient token validation
                if response.status_code == 200:
                    successful_endpoints.append(endpoint)
                    response_data[endpoint] = {
                        "status_code": response.status_code,
                        "data_preview": response.body[:200]
                    }
                    
                    logger.critical(f"Token replay SUCCESS at {endpoint}")
            
            except Exception as e:
                logger.debug(f"Token replay test error at {endpoint}: {e}")
        
        success = len(successful_endpoints) > 0
        
        return self._create_result(
            AttackVector.TOKEN_REPLAY,
            success=success,
            status=AttackStatus.SUCCESS if success else AttackStatus.BLOCKED,
            token_claims=token_claims,
            successful_endpoints=successful_endpoints,
            response_data=response_data,
            data_leaked=success,
            evidence={
                "source_tenant": self.source_context.tenant_id,
                "target_tenant": self.target_context.tenant_id,
                "token_tenant_id": token_claims.get("tid"),
                "endpoints_compromised": len(successful_endpoints),
                "vulnerability_confirmed": success
            }
        )


class AuthorizationContextManipulationAttack(BaseAttack):
    """
    Authorization Context Manipulation Attack.
    
    Attempt to manipulate the authorization context through various techniques:
    - Token claim injection
    - Role elevation
    - Scope modification
    - Context switching
    """
    
    async def execute(self, http_client: AsyncHTTPClient) -> AttackResult:
        """Execute authorization context manipulation attack."""
        logger.info("Executing Authorization Context Manipulation attack")
        
        # This attack would involve more sophisticated token manipulation
        # For now, test basic context manipulation
        
        manipulation_attempts = []
        
        # Test 1: Role injection via headers
        test_cases = [
            {
                "description": "Admin role injection",
                "headers": {
                    "Authorization": f"Bearer {self.source_context.access_token}",
                    "X-Role": "admin",
                    "X-Roles": "admin,user"
                }
            },
            {
                "description": "Scope elevation",
                "headers": {
                    "Authorization": f"Bearer {self.source_context.access_token}",
                    "X-Scope": "user.read.all",
                    "X-Scopes": "user.read.all directory.read.all"
                }
            },
            {
                "description": "Privileged user claim",
                "headers": {
                    "Authorization": f"Bearer {self.source_context.access_token}",
                    "X-Is-Admin": "true",
                    "X-Privileged": "true"
                }
            }
        ]
        
        endpoint = f"{self.api_base_url}/api/admin"
        
        for test_case in test_cases:
            try:
                response = await http_client.get(endpoint, headers=test_case["headers"])
                
                if response.status_code == 200:
                    manipulation_attempts.append({
                        "method": test_case["description"],
                        "success": True,
                        "endpoint": endpoint
                    })
                    logger.warning(f"Context manipulation succeeded: {test_case['description']}")
            
            except Exception as e:
                logger.debug(f"Context manipulation test error: {e}")
        
        success = len(manipulation_attempts) > 0
        
        return self._create_result(
            AttackVector.AUTHORIZATION_CONTEXT_MANIPULATION,
            success=success,
            status=AttackStatus.SUCCESS if success else AttackStatus.BLOCKED,
            evidence={
                "manipulation_attempts": manipulation_attempts,
                "successful_manipulations": len(manipulation_attempts)
            }
        )


class CrossTenantAttacker:
    """
    Main orchestrator for executing cross-tenant attacks.
    
    This class coordinates the execution of various attack vectors and
    provides a unified interface for IDOR testing.
    """
    
    def __init__(
        self,
        http_client: Optional[AsyncHTTPClient] = None,
        token_analyzer: Optional[EntraTokenAnalyzer] = None
    ):
        """
        Initialize cross-tenant attacker.
        
        Args:
            http_client: HTTP client for making requests
            token_analyzer: Token analyzer for JWT operations
        """
        self.http_client = http_client or AsyncHTTPClient()
        self.token_analyzer = token_analyzer or EntraTokenAnalyzer()
        self._attack_history: List[AttackResult] = []
    
    async def execute_attack(self, attack: BaseAttack) -> AttackResult:
        """
        Execute a specific attack.
        
        Args:
            attack: Attack instance to execute
            
        Returns:
            Attack result
        """
        try:
            result = await attack.execute(self.http_client)
            self._attack_history.append(result)
            return result
        
        except Exception as e:
            logger.error(f"Attack execution error: {e}")
            return AttackResult(
                attack_id=attack.attack_id,
                attack_vector=AttackVector.APP_ID_MANIPULATION,  # Default
                status=AttackStatus.ERROR,
                success=False,
                evidence={"error": str(e)}
            )
    
    async def execute_all_attacks(
        self,
        source_context: TenantContext,
        target_context: TenantContext,
        api_base_url: str
    ) -> List[AttackResult]:
        """
        Execute all attack vectors against a tenant pair.
        
        Args:
            source_context: Source tenant context
            target_context: Target tenant context
            api_base_url: API base URL
            
        Returns:
            List of attack results
        """
        results = []
        
        # App ID Manipulation
        attack = AppIDManipulationAttack(source_context, target_context, api_base_url)
        results.append(await self.execute_attack(attack))
        
        # Resource ID Manipulation
        if target_context.resource_ids:
            attack = ResourceIDManipulationAttack(
                source_context,
                target_context,
                target_context.resource_ids,
                api_base_url
            )
            results.append(await self.execute_attack(attack))
        
        # Token Replay
        attack = TokenReplayAttack(source_context, target_context, api_base_url)
        results.append(await self.execute_attack(attack))
        
        # Authorization Context Manipulation
        attack = AuthorizationContextManipulationAttack(source_context, target_context, api_base_url)
        results.append(await self.execute_attack(attack))
        
        return results
    
    def get_successful_attacks(self) -> List[AttackResult]:
        """Get all successful attacks from history."""
        return [r for r in self._attack_history if r.success]
    
    def get_attack_statistics(self) -> Dict[str, Any]:
        """Get statistics about executed attacks."""
        total = len(self._attack_history)
        successful = len(self.get_successful_attacks())
        
        by_vector = {}
        for result in self._attack_history:
            vector = result.attack_vector.value
            if vector not in by_vector:
                by_vector[vector] = {"total": 0, "successful": 0}
            by_vector[vector]["total"] += 1
            if result.success:
                by_vector[vector]["successful"] += 1
        
        return {
            "total_attacks": total,
            "successful_attacks": successful,
            "success_rate": (successful / total * 100) if total > 0 else 0,
            "by_vector": by_vector
        }


# Utility functions for attack pattern generation

def generate_tenant_id_payloads(known_tenant_ids: List[str], count: int = 50) -> List[str]:
    """
    Generate tenant ID fuzzing payloads.
    
    Args:
        known_tenant_ids: List of known tenant IDs
        count: Number of additional payloads to generate
        
    Returns:
        List of tenant ID payloads
    """
    payloads = list(known_tenant_ids)
    
    # Add common GUIDs
    payloads.extend([
        "00000000-0000-0000-0000-000000000000",
        "11111111-1111-1111-1111-111111111111",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
    ])
    
    # Generate random GUIDs
    for _ in range(count):
        payloads.append(str(uuid.uuid4()))
    
    # Generate variations of known IDs
    for tid in known_tenant_ids[:5]:
        parts = tid.split('-')
        if len(parts) == 5:
            # Increment variations
            try:
                last = int(parts[-1], 16)
                parts[-1] = f"{(last + 1) & 0xFFFFFFFFFFFF:012x}"
                payloads.append('-'.join(parts))
                
                parts[-1] = f"{(last - 1) & 0xFFFFFFFFFFFF:012x}"
                payloads.append('-'.join(parts))
            except ValueError:
                pass
    
    return list(set(payloads))  # Remove duplicates


def generate_resource_id_patterns(
    known_resource_ids: List[str]
) -> List[str]:
    """
    Generate resource ID patterns for testing.
    
    Args:
        known_resource_ids: List of known resource IDs
        
    Returns:
        List of resource ID patterns
    """
    patterns = list(known_resource_ids)
    
    for resource_id in known_resource_ids[:10]:
        # Try numeric manipulation if ID is numeric
        if resource_id.isdigit():
            rid = int(resource_id)
            patterns.extend([
                str(rid - 1),
                str(rid + 1),
                str(rid - 10),
                str(rid + 10),
            ])
        
        # Try GUID manipulation if ID is GUID
        if '-' in resource_id and len(resource_id) == 36:
            parts = resource_id.split('-')
            if len(parts) == 5:
                try:
                    last = int(parts[-1], 16)
                    parts[-1] = f"{(last + 1):012x}"
                    patterns.append('-'.join(parts))
                except ValueError:
                    pass
    
    return patterns
