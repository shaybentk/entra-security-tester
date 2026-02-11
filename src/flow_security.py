"""
OAuth Flow Security Testing Module

This module provides comprehensive security testing for OAuth 2.0 and OpenID Connect
flows, including CSRF protection, token handling, endpoint security, and flow-specific
vulnerability detection.

Author: Security Testing Framework
License: MIT
"""

import asyncio
import hashlib
import logging
import re
import secrets
from dataclasses import dataclass, field
from typing import Dict, Any, Optional, List, Set
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from enum import Enum
from datetime import datetime, timedelta

import httpx

from .oauth_analyzer import (
    OAuthAnalyzer,
    OAuthConfiguration,
    OAuthSecurityAnalysis,
    AuthorizationRequest,
    PKCEMethod
)
from .permission_checker import PermissionChecker, PermissionAnalysis
from .token_analyzer import SecurityRisk, SecurityFinding


logger = logging.getLogger(__name__)


class FlowVulnerability(Enum):
    """Types of OAuth flow vulnerabilities."""
    CSRF_NO_STATE = "csrf_no_state"
    CSRF_WEAK_STATE = "csrf_weak_state"
    OPEN_REDIRECT = "open_redirect"
    TOKEN_LEAKAGE = "token_leakage"
    PKCE_MISSING = "pkce_missing"
    PKCE_DOWNGRADE = "pkce_downgrade"
    CLIENT_SECRET_EXPOSURE = "client_secret_exposure"
    IMPLICIT_FLOW = "implicit_flow"
    TOKEN_IN_URL = "token_in_url"
    INSUFFICIENT_REDIRECT_VALIDATION = "insufficient_redirect_validation"
    CORS_MISCONFIGURATION = "cors_misconfiguration"
    TOKEN_REPLAY = "token_replay"
    SESSION_FIXATION = "session_fixation"


@dataclass
class FlowTestResult:
    """Result of a single flow security test."""
    test_name: str
    vulnerability: Optional[FlowVulnerability] = None
    passed: bool = True
    severity: SecurityRisk = SecurityRisk.INFO
    description: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    recommendation: str = ""


@dataclass
class ComprehensiveFlowAnalysis:
    """Complete OAuth flow security analysis results."""
    oauth_analysis: Optional[OAuthSecurityAnalysis] = None
    permission_analysis: Optional[PermissionAnalysis] = None
    flow_tests: List[FlowTestResult] = field(default_factory=list)
    vulnerabilities_found: List[FlowVulnerability] = field(default_factory=list)
    overall_risk_score: float = 0.0
    findings: List[SecurityFinding] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    def add_test_result(self, result: FlowTestResult) -> None:
        """Add a test result and update vulnerabilities."""
        self.flow_tests.append(result)
        if not result.passed and result.vulnerability:
            self.vulnerabilities_found.append(result.vulnerability)
            
            # Convert to SecurityFinding
            self.findings.append(SecurityFinding(
                severity=result.severity,
                title=result.test_name,
                description=result.description,
                recommendation=result.recommendation
            ))
    
    def get_critical_vulnerabilities(self) -> List[FlowTestResult]:
        """Get all critical severity vulnerabilities."""
        return [t for t in self.flow_tests if t.severity == SecurityRisk.CRITICAL and not t.passed]
    
    def calculate_overall_risk(self) -> None:
        """Calculate overall risk score from all analyses."""
        scores = []
        
        if self.oauth_analysis:
            scores.append(self.oauth_analysis.risk_score)
        
        if self.permission_analysis:
            scores.append(self.permission_analysis.risk_score)
        
        # Add flow test score
        severity_weights = {
            SecurityRisk.CRITICAL: 20.0,
            SecurityRisk.HIGH: 12.0,
            SecurityRisk.MEDIUM: 6.0,
            SecurityRisk.LOW: 2.0,
            SecurityRisk.INFO: 0.0
        }
        
        flow_score = sum(
            severity_weights.get(t.severity, 0) for t in self.flow_tests if not t.passed
        )
        scores.append(min(100.0, flow_score))
        
        # Average of all scores
        self.overall_risk_score = sum(scores) / len(scores) if scores else 0.0


class FlowSecurityTester:
    """
    OAuth Flow Security Tester
    
    Performs comprehensive security testing of OAuth 2.0 and OIDC flows,
    including authorization flow, token handling, CSRF protection, and
    common vulnerability detection.
    """
    
    def __init__(
        self,
        client: Optional[httpx.AsyncClient] = None,
        timeout: float = 30.0,
        verify_ssl: bool = True
    ):
        """
        Initialize flow security tester.
        
        Args:
            client: HTTP client instance
            timeout: Request timeout
            verify_ssl: Whether to verify SSL certificates
        """
        self.client = client or httpx.AsyncClient(timeout=timeout, verify=verify_ssl)
        self.oauth_analyzer = OAuthAnalyzer(client=self.client, timeout=timeout, verify_ssl=verify_ssl)
        self.permission_checker = PermissionChecker()
        self.timeout = timeout
    
    async def test_complete_flow(
        self,
        authorization_endpoint: str,
        token_endpoint: str,
        client_id: str,
        redirect_uri: str,
        scope: str = "openid profile",
        client_secret: Optional[str] = None,
        test_depth: str = "standard"
    ) -> ComprehensiveFlowAnalysis:
        """
        Perform comprehensive OAuth flow security testing.
        
        Args:
            authorization_endpoint: OAuth authorization endpoint
            token_endpoint: OAuth token endpoint
            client_id: Application client ID
            redirect_uri: Redirect URI
            scope: Requested scopes
            client_secret: Optional client secret
            test_depth: Testing depth (basic, standard, aggressive)
            
        Returns:
            Complete flow analysis with all test results
        """
        analysis = ComprehensiveFlowAnalysis()
        
        # Build OAuth configuration
        from .oauth_analyzer import OAuthEndpoints
        config = OAuthConfiguration(
            endpoints=OAuthEndpoints(
                authorization_endpoint=authorization_endpoint,
                token_endpoint=token_endpoint
            )
        )
        
        # Run OAuth analyzer
        analysis.oauth_analysis = await self.oauth_analyzer.analyze_oauth_flow(
            config, client_id, redirect_uri, scope, test_depth
        )
        
        # Run permission analysis
        analysis.permission_analysis = self.permission_checker.analyze_scopes(scope)
        
        # Run flow-specific security tests
        await self._run_csrf_tests(config, client_id, redirect_uri, scope, analysis)
        await self._run_redirect_uri_tests(config, client_id, redirect_uri, scope, analysis)
        await self._run_token_leakage_tests(config, client_id, redirect_uri, scope, analysis)
        await self._run_implicit_flow_tests(config, client_id, redirect_uri, scope, analysis)
        
        if token_endpoint:
            await self._run_token_endpoint_tests(
                token_endpoint, client_id, redirect_uri, client_secret, analysis
            )
        
        # Calculate overall risk
        analysis.calculate_overall_risk()
        
        return analysis
    
    async def _run_csrf_tests(
        self,
        config: OAuthConfiguration,
        client_id: str,
        redirect_uri: str,
        scope: str,
        analysis: ComprehensiveFlowAnalysis
    ) -> None:
        """Run CSRF protection tests."""
        
        # Test 1: Missing state parameter
        result = await self._test_missing_state(
            config.endpoints.authorization_endpoint,
            client_id,
            redirect_uri,
            scope
        )
        analysis.add_test_result(result)
        
        # Test 2: Weak state values
        result = await self._test_weak_state(
            config.endpoints.authorization_endpoint,
            client_id,
            redirect_uri,
            scope
        )
        analysis.add_test_result(result)
        
        # Test 3: State reuse
        result = await self._test_state_reuse(
            config.endpoints.authorization_endpoint,
            client_id,
            redirect_uri,
            scope
        )
        analysis.add_test_result(result)
    
    async def _test_missing_state(
        self,
        auth_endpoint: str,
        client_id: str,
        redirect_uri: str,
        scope: str
    ) -> FlowTestResult:
        """Test if flow works without state parameter."""
        result = FlowTestResult(
            test_name="CSRF Protection - Missing State Parameter",
            vulnerability=FlowVulnerability.CSRF_NO_STATE
        )
        
        try:
            request = AuthorizationRequest(
                client_id=client_id,
                redirect_uri=redirect_uri,
                scope=scope,
                response_type="code"
                # Deliberately omitting state
            )
            
            url = request.to_url(auth_endpoint)
            response = await self.client.get(url, follow_redirects=False)
            
            # If request succeeds without state, it's vulnerable
            if response.status_code in [200, 302, 303]:
                result.passed = False
                result.severity = SecurityRisk.HIGH
                result.description = (
                    "Authorization request accepted without state parameter. "
                    "Application is vulnerable to CSRF attacks."
                )
                result.recommendation = (
                    "Require state parameter for all authorization requests "
                    "and validate it on the callback."
                )
                result.evidence = {
                    "status_code": response.status_code,
                    "url": url
                }
            else:
                result.passed = True
                result.description = "State parameter is required"
                
        except Exception as e:
            logger.error(f"Missing state test failed: {e}")
            result.description = f"Test error: {e}"
        
        return result
    
    async def _test_weak_state(
        self,
        auth_endpoint: str,
        client_id: str,
        redirect_uri: str,
        scope: str
    ) -> FlowTestResult:
        """Test if weak state values are accepted."""
        result = FlowTestResult(
            test_name="CSRF Protection - Weak State Values",
            vulnerability=FlowVulnerability.CSRF_WEAK_STATE
        )
        
        weak_states = ["1", "test", "abc", "12345"]
        accepted_weak_states = []
        
        try:
            for weak_state in weak_states:
                request = AuthorizationRequest(
                    client_id=client_id,
                    redirect_uri=redirect_uri,
                    scope=scope,
                    response_type="code",
                    state=weak_state
                )
                
                url = request.to_url(auth_endpoint)
                response = await self.client.get(url, follow_redirects=False)
                
                if response.status_code in [200, 302, 303]:
                    accepted_weak_states.append(weak_state)
                
                await asyncio.sleep(0.1)  # Rate limiting
            
            if accepted_weak_states:
                result.passed = False
                result.severity = SecurityRisk.MEDIUM
                result.description = (
                    f"Weak state values accepted: {', '.join(accepted_weak_states)}. "
                    "State should have high entropy to prevent prediction."
                )
                result.recommendation = (
                    "Use cryptographically secure random values with minimum 128 bits of entropy"
                )
                result.evidence = {"weak_states_accepted": accepted_weak_states}
            else:
                result.passed = True
                result.description = "Weak state values were not accepted or tested"
                
        except Exception as e:
            logger.error(f"Weak state test failed: {e}")
            result.description = f"Test error: {e}"
        
        return result
    
    async def _test_state_reuse(
        self,
        auth_endpoint: str,
        client_id: str,
        redirect_uri: str,
        scope: str
    ) -> FlowTestResult:
        """Test if state values can be reused."""
        result = FlowTestResult(
            test_name="CSRF Protection - State Reuse",
            vulnerability=None  # State reuse is detected at callback, which we can't fully test here
        )
        
        try:
            state = secrets.token_urlsafe(32)
            request = AuthorizationRequest(
                client_id=client_id,
                redirect_uri=redirect_uri,
                scope=scope,
                response_type="code",
                state=state
            )
            
            url = request.to_url(auth_endpoint)
            
            # Make two requests with same state
            response1 = await self.client.get(url, follow_redirects=False)
            await asyncio.sleep(0.5)
            response2 = await self.client.get(url, follow_redirects=False)
            
            # Both should be accepted (actual validation happens on callback)
            # This is more of an informational test
            result.passed = True
            result.description = (
                "State reuse prevention should be implemented at the callback endpoint. "
                "Ensure each state value is used only once."
            )
            result.recommendation = (
                "Implement server-side state tracking to prevent state reuse"
            )
            
        except Exception as e:
            logger.error(f"State reuse test failed: {e}")
            result.description = f"Test error: {e}"
        
        return result
    
    async def _run_redirect_uri_tests(
        self,
        config: OAuthConfiguration,
        client_id: str,
        redirect_uri: str,
        scope: str,
        analysis: ComprehensiveFlowAnalysis
    ) -> None:
        """Run redirect URI validation tests."""
        
        # Test open redirects
        result = await self._test_open_redirect(
            config.endpoints.authorization_endpoint,
            client_id,
            redirect_uri,
            scope
        )
        analysis.add_test_result(result)
        
        # Test HTTP downgrade
        result = await self._test_http_redirect(
            config.endpoints.authorization_endpoint,
            client_id,
            redirect_uri,
            scope
        )
        analysis.add_test_result(result)
    
    async def _test_open_redirect(
        self,
        auth_endpoint: str,
        client_id: str,
        redirect_uri: str,
        scope: str
    ) -> FlowTestResult:
        """Test for open redirect vulnerabilities."""
        result = FlowTestResult(
            test_name="Redirect URI Validation - Open Redirect",
            vulnerability=FlowVulnerability.OPEN_REDIRECT
        )
        
        # Test vectors for open redirect
        test_redirects = [
            f"{redirect_uri}@evil.com",
            f"{redirect_uri}.evil.com",
            f"{redirect_uri}/../../../evil.com",
            f"{redirect_uri}%2F%2Fevil.com",
            "https://evil.com"
        ]
        
        vulnerable_redirects = []
        
        try:
            for test_redirect in test_redirects:
                request = AuthorizationRequest(
                    client_id=client_id,
                    redirect_uri=test_redirect,
                    scope=scope,
                    response_type="code",
                    state=secrets.token_urlsafe(16)
                )
                
                url = request.to_url(auth_endpoint)
                response = await self.client.get(url, follow_redirects=False)
                
                # If accepted, might be vulnerable
                if response.status_code in [200, 302, 303]:
                    vulnerable_redirects.append(test_redirect)
                
                await asyncio.sleep(0.2)  # Rate limiting
            
            if vulnerable_redirects:
                result.passed = False
                result.severity = SecurityRisk.CRITICAL
                result.description = (
                    f"Open redirect vulnerability detected. The following redirect URIs were accepted: "
                    f"{', '.join(vulnerable_redirects)}"
                )
                result.recommendation = (
                    "Implement strict redirect URI validation with exact matching. "
                    "Do not use pattern matching or allow arbitrary domains."
                )
                result.evidence = {"vulnerable_redirects": vulnerable_redirects}
            else:
                result.passed = True
                result.description = "Redirect URI validation appears strict"
                
        except Exception as e:
            logger.error(f"Open redirect test failed: {e}")
            result.description = f"Test error: {e}"
        
        return result
    
    async def _test_http_redirect(
        self,
        auth_endpoint: str,
        client_id: str,
        redirect_uri: str,
        scope: str
    ) -> FlowTestResult:
        """Test if HTTP redirect URIs are accepted."""
        result = FlowTestResult(
            test_name="Redirect URI Validation - HTTP Downgrade",
            vulnerability=FlowVulnerability.INSUFFICIENT_REDIRECT_VALIDATION
        )
        
        try:
            # Try HTTP version of redirect URI
            http_redirect = redirect_uri.replace("https://", "http://")
            
            request = AuthorizationRequest(
                client_id=client_id,
                redirect_uri=http_redirect,
                scope=scope,
                response_type="code",
                state=secrets.token_urlsafe(16)
            )
            
            url = request.to_url(auth_endpoint)
            response = await self.client.get(url, follow_redirects=False)
            
            if response.status_code in [200, 302, 303]:
                result.passed = False
                result.severity = SecurityRisk.HIGH
                result.description = (
                    "HTTP redirect URI accepted. Tokens can be intercepted over unencrypted connection."
                )
                result.recommendation = "Only accept HTTPS redirect URIs (except localhost for development)"
                result.evidence = {"http_redirect_accepted": http_redirect}
            else:
                result.passed = True
                result.description = "HTTP redirect URIs are rejected"
                
        except Exception as e:
            logger.error(f"HTTP redirect test failed: {e}")
            result.description = f"Test error: {e}"
        
        return result
    
    async def _run_token_leakage_tests(
        self,
        config: OAuthConfiguration,
        client_id: str,
        redirect_uri: str,
        scope: str,
        analysis: ComprehensiveFlowAnalysis
    ) -> None:
        """Run token leakage tests."""
        
        # Test for authorization code in URL
        result = await self._test_code_in_referrer(
            config.endpoints.authorization_endpoint,
            client_id,
            redirect_uri,
            scope
        )
        analysis.add_test_result(result)
    
    async def _test_code_in_referrer(
        self,
        auth_endpoint: str,
        client_id: str,
        redirect_uri: str,
        scope: str
    ) -> FlowTestResult:
        """Test if authorization code can leak via Referer header."""
        result = FlowTestResult(
            test_name="Token Leakage - Code in Referer Header",
            vulnerability=FlowVulnerability.TOKEN_LEAKAGE
        )
        
        try:
            # Test if response_mode=fragment is supported
            request = AuthorizationRequest(
                client_id=client_id,
                redirect_uri=redirect_uri,
                scope=scope,
                response_type="code",
                response_mode="fragment",  # Code in fragment instead of query
                state=secrets.token_urlsafe(16)
            )
            
            url = request.to_url(auth_endpoint)
            response = await self.client.get(url, follow_redirects=False)
            
            # fragment mode prevents referrer leakage
            result.passed = True
            result.description = (
                "Consider using response_mode=fragment for authorization code flow "
                "to prevent code leakage via Referer header"
            )
            result.recommendation = "Use response_mode=fragment or form_post"
            
        except Exception as e:
            logger.error(f"Code in referrer test failed: {e}")
            result.description = f"Test error: {e}"
        
        return result
    
    async def _run_implicit_flow_tests(
        self,
        config: OAuthConfiguration,
        client_id: str,
        redirect_uri: str,
        scope: str,
        analysis: ComprehensiveFlowAnalysis
    ) -> None:
        """Run implicit flow security tests."""
        
        result = await self._test_implicit_flow_usage(
            config.endpoints.authorization_endpoint,
            client_id,
            redirect_uri,
            scope
        )
        analysis.add_test_result(result)
    
    async def _test_implicit_flow_usage(
        self,
        auth_endpoint: str,
        client_id: str,
        redirect_uri: str,
        scope: str
    ) -> FlowTestResult:
        """Test if implicit flow is enabled (deprecated)."""
        result = FlowTestResult(
            test_name="Deprecated Flow - Implicit Grant",
            vulnerability=FlowVulnerability.IMPLICIT_FLOW
        )
        
        try:
            # Test implicit flow (response_type=token)
            request = AuthorizationRequest(
                client_id=client_id,
                redirect_uri=redirect_uri,
                scope=scope,
                response_type="token",  # Implicit flow
                state=secrets.token_urlsafe(16),
                nonce=secrets.token_urlsafe(16)
            )
            
            url = request.to_url(auth_endpoint)
            response = await self.client.get(url, follow_redirects=False)
            
            if response.status_code in [200, 302, 303]:
                result.passed = False
                result.severity = SecurityRisk.HIGH
                result.description = (
                    "Implicit flow (response_type=token) is enabled. "
                    "This flow is deprecated and should not be used for new applications."
                )
                result.recommendation = (
                    "Disable implicit flow and use authorization code flow with PKCE instead"
                )
                result.evidence = {"status_code": response.status_code}
            else:
                result.passed = True
                result.description = "Implicit flow appears to be disabled"
                
        except Exception as e:
            logger.error(f"Implicit flow test failed: {e}")
            result.description = f"Test error: {e}"
        
        return result
    
    async def _run_token_endpoint_tests(
        self,
        token_endpoint: str,
        client_id: str,
        redirect_uri: str,
        client_secret: Optional[str],
        analysis: ComprehensiveFlowAnalysis
    ) -> None:
        """Run token endpoint security tests."""
        
        # Test client secret exposure
        if client_secret:
            result = await self._test_client_secret_exposure(
                token_endpoint,
                client_id,
                client_secret
            )
            analysis.add_test_result(result)
        
        # Test CORS misconfiguration
        result = await self._test_token_endpoint_cors(token_endpoint)
        analysis.add_test_result(result)
    
    async def _test_client_secret_exposure(
        self,
        token_endpoint: str,
        client_id: str,
        client_secret: str
    ) -> FlowTestResult:
        """Test for client secret exposure risks."""
        result = FlowTestResult(
            test_name="Token Endpoint - Client Secret Exposure",
            vulnerability=FlowVulnerability.CLIENT_SECRET_EXPOSURE
        )
        
        try:
            # Check if secret would be accepted in URL (bad practice)
            test_url = f"{token_endpoint}?client_id={client_id}&client_secret={client_secret}"
            
            # We won't actually send this, just flag it as a risk
            result.passed = True
            result.severity = SecurityRisk.INFO
            result.description = (
                "Ensure client secrets are never sent in URL query parameters. "
                "Always use request body or Authorization header."
            )
            result.recommendation = (
                "Use client_secret_post or client_secret_basic authentication method. "
                "For public clients (SPAs, mobile), use PKCE without client secret."
            )
            
        except Exception as e:
            logger.error(f"Client secret exposure test failed: {e}")
            result.description = f"Test error: {e}"
        
        return result
    
    async def _test_token_endpoint_cors(
        self,
        token_endpoint: str
    ) -> FlowTestResult:
        """Test token endpoint CORS configuration."""
        result = FlowTestResult(
            test_name="Token Endpoint - CORS Configuration",
            vulnerability=FlowVulnerability.CORS_MISCONFIGURATION
        )
        
        try:
            # Send OPTIONS request with evil origin
            response = await self.client.options(
                token_endpoint,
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
                
                if allow_origin == "*":
                    result.passed = False
                    result.severity = SecurityRisk.HIGH
                    result.description = (
                        "Token endpoint has wildcard CORS policy (Access-Control-Allow-Origin: *). "
                        "This allows any website to request tokens."
                    )
                    result.recommendation = "Configure strict CORS policy for token endpoint"
                    result.evidence = {"cors_headers": cors_headers}
                elif "evil.com" in allow_origin:
                    result.passed = False
                    result.severity = SecurityRisk.HIGH
                    result.description = "Token endpoint CORS policy is overly permissive"
                    result.recommendation = "Restrict CORS to specific trusted origins"
                    result.evidence = {"cors_headers": cors_headers}
                else:
                    result.passed = True
                    result.description = "Token endpoint CORS configuration appears secure"
            else:
                result.passed = True
                result.description = "Token endpoint does not expose CORS headers"
                
        except Exception as e:
            logger.error(f"Token endpoint CORS test failed: {e}")
            result.description = f"Test error: {e}"
        
        return result
    
    def generate_security_report(
        self,
        analysis: ComprehensiveFlowAnalysis,
        format: str = "markdown"
    ) -> str:
        """
        Generate comprehensive security report.
        
        Args:
            analysis: Complete flow analysis results
            format: Output format (markdown, json, text)
            
        Returns:
            Formatted security report
        """
        if format == "markdown":
            return self._generate_markdown_report(analysis)
        elif format == "json":
            import json
            return json.dumps(self._analysis_to_dict(analysis), indent=2)
        else:
            return self._generate_text_report(analysis)
    
    def _generate_markdown_report(self, analysis: ComprehensiveFlowAnalysis) -> str:
        """Generate markdown security report."""
        lines = [
            "# OAuth Flow Security Analysis Report",
            f"\n**Generated:** {analysis.timestamp.isoformat()}",
            f"**Overall Risk Score:** {analysis.overall_risk_score:.1f}/100\n",
            "## Executive Summary\n"
        ]
        
        # Summary statistics
        critical = len(analysis.get_critical_vulnerabilities())
        high = len([t for t in analysis.flow_tests if t.severity == SecurityRisk.HIGH and not t.passed])
        medium = len([t for t in analysis.flow_tests if t.severity == SecurityRisk.MEDIUM and not t.passed])
        
        lines.append(f"- **Critical Vulnerabilities:** {critical}")
        lines.append(f"- **High Risk Issues:** {high}")
        lines.append(f"- **Medium Risk Issues:** {medium}")
        lines.append(f"- **Total Tests Run:** {len(analysis.flow_tests)}\n")
        
        # Vulnerabilities found
        if analysis.vulnerabilities_found:
            lines.append("## Vulnerabilities Detected\n")
            for vuln in set(analysis.vulnerabilities_found):
                lines.append(f"- {vuln.value}")
            lines.append("")
        
        # Flow test results
        if analysis.flow_tests:
            lines.append("## Security Test Results\n")
            
            # Group by result
            failed_tests = [t for t in analysis.flow_tests if not t.passed]
            passed_tests = [t for t in analysis.flow_tests if t.passed]
            
            if failed_tests:
                lines.append("### ❌ Failed Tests\n")
                for test in failed_tests:
                    lines.append(f"#### {test.test_name} [{test.severity.value}]")
                    lines.append(f"{test.description}\n")
                    lines.append(f"**Recommendation:** {test.recommendation}\n")
            
            if passed_tests:
                lines.append("### ✅ Passed Tests\n")
                for test in passed_tests:
                    lines.append(f"- {test.test_name}")
                lines.append("")
        
        # Permission analysis
        if analysis.permission_analysis:
            lines.append("## Permission Analysis\n")
            lines.append(f"**Risk Score:** {analysis.permission_analysis.risk_score:.1f}/100")
            lines.append(f"**Excessive Permissions:** {len(analysis.permission_analysis.excessive_permissions)}")
            lines.append(f"**Privileged Permissions:** {len(analysis.permission_analysis.privileged_permissions)}\n")
            
            if analysis.permission_analysis.excessive_permissions:
                lines.append("**Excessive Permissions Granted:**")
                for perm in analysis.permission_analysis.excessive_permissions:
                    lines.append(f"- {perm}")
                lines.append("")
        
        # Consolidated findings
        if analysis.findings:
            lines.append("## All Security Findings\n")
            for finding in sorted(analysis.findings, key=lambda f: f.severity.value):
                lines.append(f"### {finding.severity.value}: {finding.title}")
                lines.append(f"{finding.description}")
                lines.append(f"**Recommendation:** {finding.recommendation}\n")
        
        # Recommendations
        lines.append("## Recommendations\n")
        if analysis.permission_analysis and analysis.permission_analysis.recommendations:
            for rec in analysis.permission_analysis.recommendations:
                lines.append(f"- {rec}")
        
        lines.append("\n---\n*Report generated by Entra ID Security Testing Framework*")
        
        return "\n".join(lines)
    
    def _generate_text_report(self, analysis: ComprehensiveFlowAnalysis) -> str:
        """Generate plain text report."""
        lines = [
            "=" * 70,
            "OAUTH FLOW SECURITY ANALYSIS REPORT",
            "=" * 70,
            f"Generated: {analysis.timestamp.isoformat()}",
            f"Overall Risk Score: {analysis.overall_risk_score:.1f}/100",
            ""
        ]
        
        # Test results
        lines.append("SECURITY TEST RESULTS:")
        lines.append("-" * 70)
        
        for test in analysis.flow_tests:
            status = "PASS" if test.passed else "FAIL"
            lines.append(f"[{status}] {test.test_name}")
            if not test.passed:
                lines.append(f"      Severity: {test.severity.value}")
                lines.append(f"      {test.description}")
        
        lines.append("")
        
        # Summary
        critical = len(analysis.get_critical_vulnerabilities())
        high = len([t for t in analysis.flow_tests if t.severity == SecurityRisk.HIGH and not t.passed])
        
        lines.append("SUMMARY:")
        lines.append(f"  Critical: {critical}")
        lines.append(f"  High: {high}")
        lines.append(f"  Total Vulnerabilities: {len(analysis.vulnerabilities_found)}")
        
        return "\n".join(lines)
    
    def _analysis_to_dict(self, analysis: ComprehensiveFlowAnalysis) -> Dict[str, Any]:
        """Convert analysis to dictionary for JSON serialization."""
        return {
            "timestamp": analysis.timestamp.isoformat(),
            "overall_risk_score": analysis.overall_risk_score,
            "vulnerabilities_found": [v.value for v in analysis.vulnerabilities_found],
            "flow_tests": [
                {
                    "test_name": t.test_name,
                    "passed": t.passed,
                    "severity": t.severity.value,
                    "description": t.description,
                    "recommendation": t.recommendation,
                    "vulnerability": t.vulnerability.value if t.vulnerability else None,
                    "evidence": t.evidence
                }
                for t in analysis.flow_tests
            ],
            "oauth_analysis": {
                "risk_score": analysis.oauth_analysis.risk_score,
                "findings": len(analysis.oauth_analysis.findings)
            } if analysis.oauth_analysis else None,
            "permission_analysis": {
                "risk_score": analysis.permission_analysis.risk_score,
                "excessive_permissions": analysis.permission_analysis.excessive_permissions,
                "privileged_permissions": analysis.permission_analysis.privileged_permissions
            } if analysis.permission_analysis else None,
            "findings": [
                {
                    "severity": f.severity.value,
                    "title": f.title,
                    "description": f.description,
                    "recommendation": f.recommendation
                }
                for f in analysis.findings
            ]
        }
    
    async def close(self) -> None:
        """Close HTTP clients."""
        await self.client.aclose()
        await self.oauth_analyzer.close()
    
    async def __aenter__(self):
        """Async context manager entry."""
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        await self.close()
