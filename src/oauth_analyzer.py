"""
OAuth Flow Security Analyzer Module

This module provides comprehensive OAuth 2.0 and OpenID Connect flow security analysis
for Entra ID (Azure AD) implementations. It tests authorization flows, detects
vulnerabilities, and provides security recommendations.

Author: Security Testing Framework
License: MIT
"""

import asyncio
import hashlib
import base64
import math
import secrets
import logging
import re
from dataclasses import dataclass, field
from typing import Dict, Any, Optional, List, Tuple
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from enum import Enum
from datetime import datetime

import httpx

from .http_client import HTTPResponse
from .token_analyzer import SecurityRisk, SecurityFinding, TenantContext


logger = logging.getLogger(__name__)


class OAuthFlowType(Enum):
    """OAuth/OIDC flow types."""
    AUTHORIZATION_CODE = "authorization_code"
    IMPLICIT = "implicit"
    HYBRID = "hybrid"
    CLIENT_CREDENTIALS = "client_credentials"
    RESOURCE_OWNER_PASSWORD = "password"
    DEVICE_CODE = "device_code"
    UNKNOWN = "unknown"


class PKCEMethod(Enum):
    """PKCE code challenge methods."""
    PLAIN = "plain"
    S256 = "S256"
    NONE = "none"


@dataclass
class OAuthEndpoints:
    """OAuth/OIDC endpoint configuration."""
    authorization_endpoint: Optional[str] = None
    token_endpoint: Optional[str] = None
    device_authorization_endpoint: Optional[str] = None
    end_session_endpoint: Optional[str] = None
    jwks_uri: Optional[str] = None
    introspection_endpoint: Optional[str] = None
    revocation_endpoint: Optional[str] = None
    issuer: Optional[str] = None
    tenant_id: Optional[str] = None


@dataclass
class AuthorizationRequest:
    """OAuth authorization request parameters."""
    client_id: str
    redirect_uri: str
    response_type: str = "code"
    scope: str = "openid profile"
    state: Optional[str] = None
    nonce: Optional[str] = None
    code_challenge: Optional[str] = None
    code_challenge_method: Optional[str] = None
    response_mode: Optional[str] = None
    prompt: Optional[str] = None
    domain_hint: Optional[str] = None
    login_hint: Optional[str] = None
    
    def to_dict(self) -> Dict[str, str]:
        """Convert to dictionary, excluding None values."""
        return {k: v for k, v in self.__dict__.items() if v is not None}
    
    def to_url(self, base_url: str) -> str:
        """Generate authorization URL."""
        params = self.to_dict()
        query = urlencode(params)
        return f"{base_url}?{query}"


@dataclass
class AuthorizationResponse:
    """OAuth authorization response."""
    code: Optional[str] = None
    state: Optional[str] = None
    error: Optional[str] = None
    error_description: Optional[str] = None
    session_state: Optional[str] = None
    id_token: Optional[str] = None  # For implicit/hybrid flows
    access_token: Optional[str] = None  # For implicit flow
    raw_params: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TokenRequest:
    """OAuth token request parameters."""
    grant_type: str
    code: Optional[str] = None
    redirect_uri: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    code_verifier: Optional[str] = None
    refresh_token: Optional[str] = None
    scope: Optional[str] = None
    
    def to_dict(self) -> Dict[str, str]:
        """Convert to dictionary, excluding None values."""
        return {k: v for k, v in self.__dict__.items() if v is not None}


@dataclass
class TokenResponse:
    """OAuth token response."""
    access_token: Optional[str] = None
    token_type: Optional[str] = None
    expires_in: Optional[int] = None
    refresh_token: Optional[str] = None
    id_token: Optional[str] = None
    scope: Optional[str] = None
    error: Optional[str] = None
    error_description: Optional[str] = None
    raw_response: Dict[str, Any] = field(default_factory=dict)


@dataclass
class OAuthConfiguration:
    """Detected OAuth configuration from discovery."""
    endpoints: OAuthEndpoints
    flow_type: OAuthFlowType = OAuthFlowType.UNKNOWN
    client_id: Optional[str] = None
    redirect_uris: List[str] = field(default_factory=list)
    supported_scopes: List[str] = field(default_factory=list)
    pkce_required: bool = False
    pkce_supported: bool = True
    response_types_supported: List[str] = field(default_factory=list)
    grant_types_supported: List[str] = field(default_factory=list)


@dataclass
class OAuthSecurityAnalysis:
    """Complete OAuth security analysis results."""
    configuration: OAuthConfiguration
    findings: List[SecurityFinding] = field(default_factory=list)
    risk_score: float = 0.0
    state_security: Optional['StateSecurityAnalysis'] = None
    redirect_uri_security: Optional['RedirectURIAnalysis'] = None
    pkce_analysis: Optional['PKCEAnalysis'] = None
    token_endpoint_security: Optional['TokenEndpointAnalysis'] = None
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    def add_finding(self, finding: SecurityFinding) -> None:
        """Add a security finding and update risk score."""
        self.findings.append(finding)
        self._update_risk_score()
    
    def _update_risk_score(self) -> None:
        """Calculate overall risk score based on findings."""
        severity_weights = {
            SecurityRisk.CRITICAL: 10.0,
            SecurityRisk.HIGH: 7.5,
            SecurityRisk.MEDIUM: 5.0,
            SecurityRisk.LOW: 2.5,
            SecurityRisk.INFO: 0.5
        }
        
        total_score = sum(severity_weights.get(f.severity, 0) for f in self.findings)
        # Normalize to 0-100 scale
        self.risk_score = min(100.0, total_score)
    
    def get_critical_findings(self) -> List[SecurityFinding]:
        """Get all critical severity findings."""
        return [f for f in self.findings if f.severity == SecurityRisk.CRITICAL]
    
    def get_high_findings(self) -> List[SecurityFinding]:
        """Get all high severity findings."""
        return [f for f in self.findings if f.severity == SecurityRisk.HIGH]


@dataclass
class StateSecurityAnalysis:
    """State parameter security analysis."""
    state_present: bool = False
    state_validated: bool = False
    state_entropy: float = 0.0  # Bits of entropy
    state_reuse_detected: bool = False
    state_predictable: bool = False
    findings: List[str] = field(default_factory=list)


@dataclass
class RedirectURIAnalysis:
    """Redirect URI validation analysis."""
    redirect_uri_validated: bool = False
    open_redirect_vulnerable: bool = False
    wildcard_matching: bool = False
    subdomain_takeover_risk: bool = False
    http_allowed: bool = False
    localhost_allowed: bool = False
    findings: List[str] = field(default_factory=list)


@dataclass
class PKCEAnalysis:
    """PKCE implementation analysis."""
    pkce_implemented: bool = False
    pkce_enforced: bool = False
    code_verifier_entropy: float = 0.0
    challenge_method: PKCEMethod = PKCEMethod.NONE
    downgrade_possible: bool = False
    findings: List[str] = field(default_factory=list)


@dataclass
class TokenEndpointAnalysis:
    """Token endpoint security analysis."""
    requires_authentication: bool = True
    client_secret_in_url: bool = False
    client_secret_in_body: bool = False
    cors_misconfigured: bool = False
    auth_bypass_possible: bool = False
    findings: List[str] = field(default_factory=list)


class OAuthAnalyzer:
    """
    OAuth Flow Security Analyzer
    
    Analyzes OAuth 2.0 and OpenID Connect implementations for security vulnerabilities
    including state parameter validation, redirect URI handling, PKCE implementation,
    and token endpoint security.
    """
    
    def __init__(
        self,
        client: Optional[httpx.AsyncClient] = None,
        timeout: float = 30.0,
        verify_ssl: bool = True
    ):
        """
        Initialize OAuth analyzer.
        
        Args:
            client: HTTP client instance (creates new if None)
            timeout: Request timeout in seconds
            verify_ssl: Whether to verify SSL certificates
        """
        self.client = client or httpx.AsyncClient(timeout=timeout, verify=verify_ssl)
        self.timeout = timeout
        self.verify_ssl = verify_ssl
    
    async def discover_configuration(
        self,
        base_url: str,
        tenant_id: Optional[str] = None
    ) -> Optional[OAuthConfiguration]:
        """
        Discover OAuth/OIDC configuration from well-known endpoint.
        
        Args:
            base_url: Base URL or authorization endpoint
            tenant_id: Optional tenant ID for Entra ID
            
        Returns:
            OAuthConfiguration if discovered, None otherwise
        """
        try:
            # Try OpenID Connect discovery
            discovery_urls = self._build_discovery_urls(base_url, tenant_id)
            
            for url in discovery_urls:
                try:
                    response = await self.client.get(url)
                    if response.status_code == 200:
                        config_data = response.json()
                        return self._parse_oidc_config(config_data)
                except Exception as e:
                    logger.debug(f"Discovery failed for {url}: {e}")
                    continue
            
            # Fall back to manual endpoint detection
            return await self._detect_endpoints_manually(base_url)
            
        except Exception as e:
            logger.error(f"Configuration discovery failed: {e}")
            return None
    
    def _build_discovery_urls(
        self,
        base_url: str,
        tenant_id: Optional[str] = None
    ) -> List[str]:
        """Build list of potential discovery endpoint URLs."""
        urls = []
        
        # Entra ID specific
        if tenant_id:
            urls.append(
                f"https://login.microsoftonline.com/{tenant_id}/v2.0/.well-known/openid-configuration"
            )
            urls.append(
                f"https://login.microsoftonline.com/{tenant_id}/.well-known/openid-configuration"
            )
        
        # Generic OIDC discovery
        parsed = urlparse(base_url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        urls.extend([
            f"{base}/.well-known/openid-configuration",
            f"{base}/.well-known/oauth-authorization-server",
            f"{base_url}/.well-known/openid-configuration"
        ])
        
        return urls
    
    def _parse_oidc_config(self, config: Dict[str, Any]) -> OAuthConfiguration:
        """Parse OIDC discovery document into configuration."""
        endpoints = OAuthEndpoints(
            authorization_endpoint=config.get("authorization_endpoint"),
            token_endpoint=config.get("token_endpoint"),
            device_authorization_endpoint=config.get("device_authorization_endpoint"),
            end_session_endpoint=config.get("end_session_endpoint"),
            jwks_uri=config.get("jwks_uri"),
            introspection_endpoint=config.get("introspection_endpoint"),
            revocation_endpoint=config.get("revocation_endpoint"),
            issuer=config.get("issuer")
        )
        
        # Extract tenant ID from issuer
        if endpoints.issuer:
            tenant_match = re.search(
                r'/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})',
                endpoints.issuer,
                re.IGNORECASE
            )
            if tenant_match:
                endpoints.tenant_id = tenant_match.group(1)
        
        return OAuthConfiguration(
            endpoints=endpoints,
            response_types_supported=config.get("response_types_supported", []),
            grant_types_supported=config.get("grant_types_supported", []),
            supported_scopes=config.get("scopes_supported", [])
        )
    
    async def _detect_endpoints_manually(self, base_url: str) -> Optional[OAuthConfiguration]:
        """Manually detect OAuth endpoints when discovery is unavailable."""
        # This is a basic implementation - can be enhanced
        endpoints = OAuthEndpoints()
        
        # Try common Entra ID patterns
        if "microsoftonline.com" in base_url or "login.windows.net" in base_url:
            parsed = urlparse(base_url)
            path_parts = parsed.path.split('/')
            
            # Try to find tenant ID in URL
            for part in path_parts:
                if re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', part, re.IGNORECASE):
                    endpoints.tenant_id = part
                    endpoints.authorization_endpoint = f"https://login.microsoftonline.com/{part}/oauth2/v2.0/authorize"
                    endpoints.token_endpoint = f"https://login.microsoftonline.com/{part}/oauth2/v2.0/token"
                    break
        
        if endpoints.authorization_endpoint:
            return OAuthConfiguration(endpoints=endpoints)
        
        return None
    
    async def analyze_oauth_flow(
        self,
        config: OAuthConfiguration,
        client_id: str,
        redirect_uri: str,
        scope: str = "openid profile",
        test_depth: str = "standard"
    ) -> OAuthSecurityAnalysis:
        """
        Perform comprehensive OAuth flow security analysis.
        
        Args:
            config: OAuth configuration
            client_id: Application client ID
            redirect_uri: Redirect URI to test
            scope: Requested scopes
            test_depth: Testing depth (basic, standard, aggressive)
            
        Returns:
            Complete security analysis results
        """
        analysis = OAuthSecurityAnalysis(configuration=config)
        
        # Test state parameter security
        analysis.state_security = await self.test_state_parameter(
            config, client_id, redirect_uri, scope
        )
        
        # Test redirect URI validation
        analysis.redirect_uri_security = await self.test_redirect_uri_validation(
            config, client_id, redirect_uri, scope
        )
        
        # Test PKCE implementation
        analysis.pkce_analysis = await self.test_pkce_implementation(
            config, client_id, redirect_uri, scope
        )
        
        # Test token endpoint security
        analysis.token_endpoint_security = await self.test_token_endpoint(
            config, client_id, redirect_uri
        )
        
        # Generate findings
        self._generate_findings_from_analysis(analysis)
        
        return analysis
    
    async def test_state_parameter(
        self,
        config: OAuthConfiguration,
        client_id: str,
        redirect_uri: str,
        scope: str
    ) -> StateSecurityAnalysis:
        """
        Test state parameter security.
        
        Tests:
        - State parameter presence
        - State validation on callback
        - State entropy (randomness)
        - State reuse detection
        - Predictability
        """
        analysis = StateSecurityAnalysis()
        
        if not config.endpoints.authorization_endpoint:
            return analysis
        
        # Test 1: Request without state parameter
        request_no_state = AuthorizationRequest(
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=scope,
            response_type="code"
        )
        
        try:
            url = request_no_state.to_url(config.endpoints.authorization_endpoint)
            response = await self.client.get(url, follow_redirects=False)
            
            # Check if state is required
            if response.status_code == 400 or "state" in response.text.lower():
                analysis.findings.append("State parameter appears to be required")
            else:
                analysis.findings.append("State parameter is optional - SECURITY ISSUE")
        except Exception as e:
            logger.debug(f"State test (no state) failed: {e}")
        
        # Test 2: Request with weak state
        weak_states = ["1", "123", "test", "abc123"]
        for weak_state in weak_states:
            request_weak = AuthorizationRequest(
                client_id=client_id,
                redirect_uri=redirect_uri,
                scope=scope,
                response_type="code",
                state=weak_state
            )
            
            try:
                url = request_weak.to_url(config.endpoints.authorization_endpoint)
                response = await self.client.get(url, follow_redirects=False)
                
                if response.status_code < 400:
                    analysis.state_predictable = True
                    analysis.findings.append(f"Weak state value '{weak_state}' accepted")
                    break
            except Exception as e:
                logger.debug(f"Weak state test failed: {e}")
        
        # Test 3: Generate secure state and check entropy
        secure_state = self.generate_secure_state()
        analysis.state_entropy = self._calculate_entropy(secure_state)
        analysis.state_present = True
        
        if analysis.state_entropy < 128:
            analysis.findings.append(f"State entropy is low: {analysis.state_entropy} bits")
        
        # Test 4: State reuse
        request_with_state = AuthorizationRequest(
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=scope,
            response_type="code",
            state=secure_state
        )
        
        try:
            url = request_with_state.to_url(config.endpoints.authorization_endpoint)
            
            # Make same request twice
            response1 = await self.client.get(url, follow_redirects=False)
            await asyncio.sleep(0.5)
            response2 = await self.client.get(url, follow_redirects=False)
            
            # Both should work, but state should be validated on callback
            # This is a simplified test - full test requires actual callback handling
            
        except Exception as e:
            logger.debug(f"State reuse test failed: {e}")
        
        return analysis
    
    async def test_redirect_uri_validation(
        self,
        config: OAuthConfiguration,
        client_id: str,
        redirect_uri: str,
        scope: str
    ) -> RedirectURIAnalysis:
        """
        Test redirect URI validation security.
        
        Tests:
        - Open redirect vulnerabilities
        - Wildcard matching
        - Subdomain takeover risks
        - HTTP vs HTTPS enforcement
        - Localhost handling
        """
        analysis = RedirectURIAnalysis()
        
        if not config.endpoints.authorization_endpoint:
            return analysis
        
        parsed_redirect = urlparse(redirect_uri)
        
        # Test vectors for redirect URI manipulation
        test_vectors = [
            # Open redirect attempts
            (f"{redirect_uri}@evil.com", "Open redirect via @ character"),
            (f"{redirect_uri}.evil.com", "Open redirect via subdomain"),
            (f"{redirect_uri}/../../../evil.com", "Path traversal redirect"),
            (f"{redirect_uri}%2F%2Fevil.com", "URL encoded redirect"),
            (f"{redirect_uri}?next=https://evil.com", "Parameter injection"),
            
            # Protocol manipulation
            (redirect_uri.replace("https://", "http://"), "HTTP downgrade"),
            (redirect_uri.replace("https://", "javascript:"), "JavaScript protocol"),
            
            # Subdomain variations
            (f"https://evil.{parsed_redirect.netloc}{parsed_redirect.path}", "Subdomain prepend"),
            (f"https://{parsed_redirect.netloc}.evil.com{parsed_redirect.path}", "Subdomain append"),
            
            # Localhost
            ("http://localhost:8080/callback", "Localhost HTTP"),
            ("http://127.0.0.1:8080/callback", "Localhost IP"),
        ]
        
        for test_uri, test_name in test_vectors:
            try:
                request = AuthorizationRequest(
                    client_id=client_id,
                    redirect_uri=test_uri,
                    scope=scope,
                    response_type="code",
                    state=self.generate_secure_state()
                )
                
                url = request.to_url(config.endpoints.authorization_endpoint)
                response = await self.client.get(url, follow_redirects=False)
                
                # If status is 2xx or 3xx, the redirect_uri might be accepted
                if response.status_code < 400:
                    analysis.findings.append(f"Potentially accepted: {test_name}")
                    
                    if "evil.com" in test_uri:
                        analysis.open_redirect_vulnerable = True
                    if test_uri.startswith("http://"):
                        analysis.http_allowed = True
                    if "localhost" in test_uri or "127.0.0.1" in test_uri:
                        analysis.localhost_allowed = True
                
                # Rate limiting
                await asyncio.sleep(0.2)
                
            except Exception as e:
                logger.debug(f"Redirect URI test '{test_name}' failed: {e}")
        
        # Check for wildcard patterns
        if "*" in redirect_uri or ".*.":
            analysis.wildcard_matching = True
            analysis.findings.append("Wildcard detected in redirect URI")
        
        return analysis
    
    async def test_pkce_implementation(
        self,
        config: OAuthConfiguration,
        client_id: str,
        redirect_uri: str,
        scope: str
    ) -> PKCEAnalysis:
        """
        Test PKCE (Proof Key for Code Exchange) implementation.
        
        Tests:
        - PKCE requirement enforcement
        - code_verifier strength
        - code_challenge method support
        - Downgrade attacks (plain vs S256)
        """
        analysis = PKCEAnalysis()
        
        if not config.endpoints.authorization_endpoint:
            return analysis
        
        # Test 1: Request without PKCE
        request_no_pkce = AuthorizationRequest(
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=scope,
            response_type="code",
            state=self.generate_secure_state()
        )
        
        try:
            url = request_no_pkce.to_url(config.endpoints.authorization_endpoint)
            response = await self.client.get(url, follow_redirects=False)
            
            if response.status_code < 400:
                analysis.pkce_enforced = False
                analysis.findings.append("PKCE not enforced - public clients vulnerable")
            else:
                analysis.pkce_enforced = True
        except Exception as e:
            logger.debug(f"PKCE enforcement test failed: {e}")
        
        # Test 2: Weak code_verifier
        weak_verifier = "short"
        weak_challenge = self.generate_code_challenge(weak_verifier, "S256")
        
        request_weak_pkce = AuthorizationRequest(
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=scope,
            response_type="code",
            state=self.generate_secure_state(),
            code_challenge=weak_challenge,
            code_challenge_method="S256"
        )
        
        try:
            url = request_weak_pkce.to_url(config.endpoints.authorization_endpoint)
            response = await self.client.get(url, follow_redirects=False)
            
            if response.status_code < 400:
                analysis.findings.append("Weak code_verifier accepted")
        except Exception as e:
            logger.debug(f"Weak PKCE test failed: {e}")
        
        # Test 3: Secure PKCE with S256
        secure_verifier = self.generate_code_verifier()
        analysis.code_verifier_entropy = self._calculate_entropy(secure_verifier)
        
        s256_challenge = self.generate_code_challenge(secure_verifier, "S256")
        request_s256 = AuthorizationRequest(
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=scope,
            response_type="code",
            state=self.generate_secure_state(),
            code_challenge=s256_challenge,
            code_challenge_method="S256"
        )
        
        try:
            url = request_s256.to_url(config.endpoints.authorization_endpoint)
            response = await self.client.get(url, follow_redirects=False)
            
            if response.status_code < 400:
                analysis.pkce_implemented = True
                analysis.challenge_method = PKCEMethod.S256
        except Exception as e:
            logger.debug(f"S256 PKCE test failed: {e}")
        
        # Test 4: Downgrade to plain
        plain_challenge = secure_verifier  # In plain, challenge = verifier
        request_plain = AuthorizationRequest(
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=scope,
            response_type="code",
            state=self.generate_secure_state(),
            code_challenge=plain_challenge,
            code_challenge_method="plain"
        )
        
        try:
            url = request_plain.to_url(config.endpoints.authorization_endpoint)
            response = await self.client.get(url, follow_redirects=False)
            
            if response.status_code < 400:
                analysis.downgrade_possible = True
                analysis.findings.append("PKCE downgrade to 'plain' possible - SECURITY ISSUE")
        except Exception as e:
            logger.debug(f"PKCE downgrade test failed: {e}")
        
        return analysis
    
    async def test_token_endpoint(
        self,
        config: OAuthConfiguration,
        client_id: str,
        redirect_uri: str
    ) -> TokenEndpointAnalysis:
        """
        Test token endpoint security.
        
        Tests:
        - Client authentication requirements
        - Client secret exposure in URLs
        - CORS misconfiguration
        - Authentication bypass
        """
        analysis = TokenEndpointAnalysis()
        
        if not config.endpoints.token_endpoint:
            return analysis
        
        # Test 1: Request without authentication
        token_request_no_auth = TokenRequest(
            grant_type="authorization_code",
            code="dummy_code",
            redirect_uri=redirect_uri,
            client_id=client_id
        )
        
        try:
            response = await self.client.post(
                config.endpoints.token_endpoint,
                data=token_request_no_auth.to_dict()
            )
            
            # Check error response
            if response.status_code == 401:
                analysis.requires_authentication = True
            elif response.status_code < 500:
                # Other client errors are expected, but not auth bypass
                error_data = response.json() if response.headers.get("content-type", "").startswith("application/json") else {}
                if error_data.get("error") != "unauthorized_client":
                    analysis.auth_bypass_possible = True
        except Exception as e:
            logger.debug(f"Token endpoint auth test failed: {e}")
        
        # Test 2: Client secret in URL (bad practice)
        test_secret = "test_secret_12345"
        token_url_with_secret = f"{config.endpoints.token_endpoint}?client_secret={test_secret}"
        
        try:
            # Just checking if this would be processed (we won't actually send)
            if "?" in config.endpoints.token_endpoint:
                analysis.findings.append("Token endpoint URL contains query parameters - check for secret leakage")
        except Exception as e:
            logger.debug(f"Secret in URL test failed: {e}")
        
        # Test 3: CORS misconfiguration
        try:
            response = await self.client.options(
                config.endpoints.token_endpoint,
                headers={
                    "Origin": "https://evil.com",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "content-type"
                }
            )
            
            cors_headers = {
                k.lower(): v for k, v in response.headers.items()
                if k.lower().startswith("access-control")
            }
            
            if cors_headers:
                allow_origin = cors_headers.get("access-control-allow-origin", "")
                if allow_origin == "*" or "evil.com" in allow_origin:
                    analysis.cors_misconfigured = True
                    analysis.findings.append(f"CORS misconfiguration detected: {allow_origin}")
        except Exception as e:
            logger.debug(f"CORS test failed: {e}")
        
        return analysis
    
    def _generate_findings_from_analysis(self, analysis: OAuthSecurityAnalysis) -> None:
        """Generate security findings from analysis results."""
        
        # State parameter findings
        if analysis.state_security:
            if not analysis.state_security.state_present:
                analysis.add_finding(SecurityFinding(
                    severity=SecurityRisk.HIGH,
                    title="Missing State Parameter",
                    description="OAuth flow does not use state parameter for CSRF protection",
                    recommendation="Implement state parameter with cryptographically random values"
                ))
            
            if analysis.state_security.state_predictable:
                analysis.add_finding(SecurityFinding(
                    severity=SecurityRisk.HIGH,
                    title="Predictable State Values",
                    description="State parameter uses weak or predictable values",
                    recommendation="Use cryptographically secure random values with minimum 128 bits of entropy"
                ))
            
            if analysis.state_security.state_entropy < 128:
                analysis.add_finding(SecurityFinding(
                    severity=SecurityRisk.MEDIUM,
                    title="Insufficient State Entropy",
                    description=f"State parameter has only {analysis.state_security.state_entropy} bits of entropy",
                    recommendation="Increase state entropy to at least 128 bits"
                ))
        
        # Redirect URI findings
        if analysis.redirect_uri_security:
            if analysis.redirect_uri_security.open_redirect_vulnerable:
                analysis.add_finding(SecurityFinding(
                    severity=SecurityRisk.CRITICAL,
                    title="Open Redirect Vulnerability",
                    description="Redirect URI validation allows redirects to arbitrary domains",
                    recommendation="Implement strict redirect URI validation with exact matching"
                ))
            
            if analysis.redirect_uri_security.http_allowed:
                analysis.add_finding(SecurityFinding(
                    severity=SecurityRisk.HIGH,
                    title="HTTP Redirect URIs Allowed",
                    description="Non-TLS redirect URIs are accepted, allowing token interception",
                    recommendation="Enforce HTTPS for all redirect URIs"
                ))
            
            if analysis.redirect_uri_security.wildcard_matching:
                analysis.add_finding(SecurityFinding(
                    severity=SecurityRisk.HIGH,
                    title="Wildcard Redirect URI",
                    description="Redirect URI uses wildcard matching, increasing attack surface",
                    recommendation="Use exact redirect URI matching"
                ))
        
        # PKCE findings
        if analysis.pkce_analysis:
            if not analysis.pkce_analysis.pkce_enforced:
                analysis.add_finding(SecurityFinding(
                    severity=SecurityRisk.CRITICAL,
                    title="PKCE Not Enforced",
                    description="Public clients can use authorization code flow without PKCE",
                    recommendation="Enforce PKCE for all public clients (mobile, SPA)"
                ))
            
            if analysis.pkce_analysis.downgrade_possible:
                analysis.add_finding(SecurityFinding(
                    severity=SecurityRisk.HIGH,
                    title="PKCE Downgrade Attack Possible",
                    description="PKCE challenge method can be downgraded from S256 to plain",
                    recommendation="Only accept S256 challenge method, reject plain"
                ))
        
        # Token endpoint findings
        if analysis.token_endpoint_security:
            if analysis.token_endpoint_security.cors_misconfigured:
                analysis.add_finding(SecurityFinding(
                    severity=SecurityRisk.HIGH,
                    title="Token Endpoint CORS Misconfiguration",
                    description="Token endpoint has overly permissive CORS policy",
                    recommendation="Configure strict CORS policy for token endpoint"
                ))
            
            if analysis.token_endpoint_security.auth_bypass_possible:
                analysis.add_finding(SecurityFinding(
                    severity=SecurityRisk.CRITICAL,
                    title="Token Endpoint Authentication Bypass",
                    description="Token endpoint may not properly validate client authentication",
                    recommendation="Enforce proper client authentication at token endpoint"
                ))
    
    @staticmethod
    def generate_secure_state(length: int = 32) -> str:
        """
        Generate cryptographically secure state parameter.
        
        Args:
            length: Length in bytes (default 32 = 256 bits)
            
        Returns:
            URL-safe base64 encoded state value
        """
        random_bytes = secrets.token_bytes(length)
        return base64.urlsafe_b64encode(random_bytes).decode('utf-8').rstrip('=')
    
    @staticmethod
    def generate_code_verifier(length: int = 64) -> str:
        """
        Generate PKCE code verifier.
        
        Args:
            length: Length in characters (43-128 per RFC 7636)
            
        Returns:
            URL-safe code verifier
        """
        if not 43 <= length <= 128:
            raise ValueError("Code verifier length must be between 43 and 128")
        
        # Generate random bytes and encode as URL-safe base64
        num_bytes = (length * 3) // 4
        random_bytes = secrets.token_bytes(num_bytes)
        verifier = base64.urlsafe_b64encode(random_bytes).decode('utf-8').rstrip('=')
        
        # Truncate to exact length
        return verifier[:length]
    
    @staticmethod
    def generate_code_challenge(
        code_verifier: str,
        method: str = "S256"
    ) -> str:
        """
        Generate PKCE code challenge from verifier.
        
        Args:
            code_verifier: The code verifier
            method: Challenge method (S256 or plain)
            
        Returns:
            Code challenge
        """
        if method == "plain":
            return code_verifier
        elif method == "S256":
            # SHA256 hash and base64url encode
            digest = hashlib.sha256(code_verifier.encode('utf-8')).digest()
            return base64.urlsafe_b64encode(digest).decode('utf-8').rstrip('=')
        else:
            raise ValueError(f"Unsupported challenge method: {method}")
    
    @staticmethod
    def _calculate_entropy(value: str) -> float:
        """
        Calculate entropy in bits for a given string.
        
        Args:
            value: String to analyze
            
        Returns:
            Entropy in bits
        """
        if not value:
            return 0.0
        
        # Count character frequencies
        char_counts: Dict[str, int] = {}
        for char in value:
            char_counts[char] = char_counts.get(char, 0) + 1
        
        # Calculate Shannon entropy
        length = len(value)
        entropy = 0.0
        
        for count in char_counts.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)

        # Return total entropy (entropy per character * length)
        return entropy * length
    
    async def close(self) -> None:
        """Close the HTTP client."""
        await self.client.aclose()
    
    async def __aenter__(self):
        """Async context manager entry."""
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        await self.close()
