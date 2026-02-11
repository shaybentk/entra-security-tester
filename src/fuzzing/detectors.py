"""
Vulnerability Detectors for Entra ID Security Testing

This module analyzes execution results to detect successful exploits
and security vulnerabilities in Entra ID implementations.
"""

import re
import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Callable
import logging


logger = logging.getLogger(__name__)


class VulnerabilityType(Enum):
    """Types of vulnerabilities that can be detected"""
    
    # Token Manipulation
    TENANT_ISOLATION_BYPASS = "tenant_isolation_bypass"
    AUDIENCE_VALIDATION_BYPASS = "audience_validation_bypass"
    ISSUER_VALIDATION_BYPASS = "issuer_validation_bypass"
    SIGNATURE_BYPASS = "signature_bypass"
    ALGORITHM_CONFUSION = "algorithm_confusion"
    EXPIRATION_BYPASS = "expiration_bypass"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    SCOPE_ESCALATION = "scope_escalation"
    TOKEN_REPLAY = "token_replay"
    
    # Endpoint Fuzzing
    PATH_TRAVERSAL = "path_traversal"
    OPEN_REDIRECT = "open_redirect"
    XSS = "cross_site_scripting"
    CSRF = "cross_site_request_forgery"
    SQL_INJECTION = "sql_injection"
    SSRF = "server_side_request_forgery"
    XXE = "xml_external_entity"
    PARAMETER_POLLUTION = "parameter_pollution"
    HTTP_VERB_TAMPERING = "http_verb_tampering"
    CONTENT_TYPE_CONFUSION = "content_type_confusion"
    
    # Business Logic
    APP_ENUMERATION = "application_enumeration"
    TENANT_ENUMERATION = "tenant_enumeration"
    USER_ENUMERATION = "user_enumeration"
    IDOR = "insecure_direct_object_reference"
    CONSENT_PHISHING = "consent_phishing"
    CONSENT_ELEVATION = "consent_elevation"
    REFRESH_TOKEN_THEFT = "refresh_token_theft"
    TOKEN_EXCHANGE_ABUSE = "token_exchange_abuse"
    CLIENT_CREDENTIAL_LEAK = "client_credential_leak"
    PERMISSION_ESCALATION = "permission_escalation"
    
    # Information Disclosure
    INFO_DISCLOSURE = "information_disclosure"
    ERROR_MESSAGE_LEAK = "error_message_leak"


@dataclass
class DetectionResult:
    """Result of vulnerability detection"""
    
    vector_id: int
    vulnerability_type: VulnerabilityType
    detected: bool
    confidence: float  # 0.0 to 1.0
    
    # Evidence
    indicators: List[str] = field(default_factory=list)
    evidence: Dict[str, Any] = field(default_factory=dict)
    
    # Analysis
    description: str = ""
    impact: str = ""
    remediation: str = ""
    
    # Metadata
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization"""
        return {
            "vector_id": self.vector_id,
            "vulnerability_type": self.vulnerability_type.value,
            "detected": self.detected,
            "confidence": self.confidence,
            "indicators": self.indicators,
            "evidence": self.evidence,
            "description": self.description,
            "impact": self.impact,
            "remediation": self.remediation,
            "timestamp": self.timestamp.isoformat(),
        }


class VulnerabilityDetector:
    """
    Detects security vulnerabilities from fuzzing execution results
    
    Features:
    - Pattern-based detection
    - Response analysis
    - Behavioral anomaly detection
    - Confidence scoring
    - Evidence collection
    """
    
    # Detection patterns
    ERROR_PATTERNS = {
        "sql_injection": [
            r"SQL syntax.*MySQL",
            r"Warning.*mysql_.*",
            r"valid MySQL result",
            r"MySqlClient\.",
            r"PostgreSQL.*ERROR",
            r"Warning.*pg_.*",
            r"valid PostgreSQL result",
            r"Npgsql\.",
            r"ORA-\d{5}",
            r"Oracle error",
            r"Microsoft SQL Native Client error",
            r"ODBC SQL Server Driver",
            r"SQLServer JDBC Driver",
            r"SqlException"
        ],
        "xxe": [
            r"<!ENTITY",
            r"<!DOCTYPE",
            r"SYSTEM.*file:///",
            r"root:.*:0:0:",
            r"/etc/passwd",
            r"XML.*entity.*expansion"
        ],
        "path_traversal": [
            r"root:.*:0:0:",
            r"/etc/passwd",
            r"\[boot loader\]",
            r"system32",
            r"win\.ini"
        ],
        "info_disclosure": [
            r"tenant.*id.*:",
            r"client.*secret",
            r"subscription.*id",
            r"connection.*string",
            r"stack trace",
            r"Exception.*at.*line"
        ]
    }
    
    XSS_INDICATORS = [
        "<script>",
        "javascript:",
        "onerror=",
        "onload=",
        "alert(",
        "<img",
        "<iframe",
        "<svg"
    ]
    
    SUCCESS_INDICATORS = {
        "authentication": [200, 302, 303, 307, 308],
        "authorization": [200, 201, 202],
        "forbidden": [403],
        "unauthorized": [401],
        "not_found": [404],
        "error": [500, 502, 503, 504]
    }
    
    def __init__(self, custom_patterns: Optional[Dict[str, List[str]]] = None):
        """
        Initialize vulnerability detector
        
        Args:
            custom_patterns: Optional custom detection patterns
        """
        self.custom_patterns = custom_patterns or {}
        self.detections: List[DetectionResult] = []
    
    def detect(self, execution_result) -> DetectionResult:
        """
        Detect vulnerabilities from execution result
        
        Args:
            execution_result: ExecutionResult from executor
            
        Returns:
            DetectionResult with vulnerability analysis
        """
        vector_id = execution_result.vector_id
        
        # Map vector ID to vulnerability type and detector
        detector_map = self._get_detector_map()
        
        if vector_id in detector_map:
            vuln_type, detector_func = detector_map[vector_id]
            detection = detector_func(execution_result)
            self.detections.append(detection)
            return detection
        
        # Default detection for unmapped vectors
        return self._detect_generic(execution_result)
    
    def _get_detector_map(self) -> Dict[int, tuple]:
        """Get mapping of vector ID to vulnerability type and detector function"""
        return {
            # Token Manipulation (1-10)
            1: (VulnerabilityType.TENANT_ISOLATION_BYPASS, self._detect_tenant_isolation),
            2: (VulnerabilityType.AUDIENCE_VALIDATION_BYPASS, self._detect_audience_bypass),
            3: (VulnerabilityType.ISSUER_VALIDATION_BYPASS, self._detect_issuer_bypass),
            4: (VulnerabilityType.SIGNATURE_BYPASS, self._detect_signature_bypass),
            5: (VulnerabilityType.ALGORITHM_CONFUSION, self._detect_algorithm_confusion),
            6: (VulnerabilityType.EXPIRATION_BYPASS, self._detect_expiration_bypass),
            7: (VulnerabilityType.PRIVILEGE_ESCALATION, self._detect_privilege_escalation),
            8: (VulnerabilityType.SCOPE_ESCALATION, self._detect_scope_escalation),
            9: (VulnerabilityType.TOKEN_REPLAY, self._detect_cross_tenant_reuse),
            10: (VulnerabilityType.TOKEN_REPLAY, self._detect_expired_token_replay),
            
            # Endpoint Fuzzing (11-20)
            11: (VulnerabilityType.PATH_TRAVERSAL, self._detect_path_traversal),
            12: (VulnerabilityType.OPEN_REDIRECT, self._detect_open_redirect),
            13: (VulnerabilityType.XSS, self._detect_xss),
            14: (VulnerabilityType.CSRF, self._detect_csrf),
            15: (VulnerabilityType.SQL_INJECTION, self._detect_sql_injection),
            16: (VulnerabilityType.SSRF, self._detect_ssrf),
            17: (VulnerabilityType.XXE, self._detect_xxe),
            18: (VulnerabilityType.PARAMETER_POLLUTION, self._detect_parameter_pollution),
            19: (VulnerabilityType.HTTP_VERB_TAMPERING, self._detect_verb_tampering),
            20: (VulnerabilityType.CONTENT_TYPE_CONFUSION, self._detect_content_type_confusion),
            
            # Business Logic (21-30)
            21: (VulnerabilityType.APP_ENUMERATION, self._detect_app_enumeration),
            22: (VulnerabilityType.TENANT_ENUMERATION, self._detect_tenant_enumeration),
            23: (VulnerabilityType.USER_ENUMERATION, self._detect_user_enumeration),
            24: (VulnerabilityType.IDOR, self._detect_idor),
            25: (VulnerabilityType.CONSENT_PHISHING, self._detect_consent_phishing),
            26: (VulnerabilityType.CONSENT_ELEVATION, self._detect_consent_elevation),
            27: (VulnerabilityType.REFRESH_TOKEN_THEFT, self._detect_refresh_token_theft),
            28: (VulnerabilityType.TOKEN_EXCHANGE_ABUSE, self._detect_token_exchange_abuse),
            29: (VulnerabilityType.CLIENT_CREDENTIAL_LEAK, self._detect_client_credential_leak),
            30: (VulnerabilityType.PERMISSION_ESCALATION, self._detect_permission_escalation),
        }
    
    # Token Manipulation Detectors (Vectors 1-10)
    
    def _detect_tenant_isolation(self, result) -> DetectionResult:
        """Detect tenant isolation bypass (Vector 1)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        # Success indicators
        if result.status_code in self.SUCCESS_INDICATORS["authorization"]:
            indicators.append("Request accepted with modified tenant ID")
            confidence += 0.5
            detected = True
        
        # Response body analysis
        if result.response_body:
            # Look for data from wrong tenant
            if re.search(r'"tenant".*:.*"[a-f0-9-]{36}"', result.response_body, re.I):
                indicators.append("Tenant data present in response")
                confidence += 0.3
            
            # Check for successful data access
            if any(keyword in result.response_body.lower() 
                   for keyword in ["data", "users", "resources", "items"]):
                indicators.append("Data access indicators found")
                confidence += 0.2
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.TENANT_ISOLATION_BYPASS,
            detected=detected,
            confidence=min(confidence, 1.0),
            indicators=indicators,
            evidence={
                "status_code": result.status_code,
                "response_sample": result.response_body[:500] if result.response_body else None
            },
            description="Application may not properly validate tenant context",
            impact="Cross-tenant data access, tenant isolation breach",
            remediation="Validate 'tid' claim against expected tenant, implement strict tenant scoping"
        )
    
    def _detect_audience_bypass(self, result) -> DetectionResult:
        """Detect audience validation bypass (Vector 2)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        if result.status_code in self.SUCCESS_INDICATORS["authorization"]:
            indicators.append("Token accepted with modified audience")
            confidence = 0.8
            detected = True
        
        return self._create_token_detection_result(
            result,
            VulnerabilityType.AUDIENCE_VALIDATION_BYPASS,
            detected,
            confidence,
            indicators,
            "Token audience claim not properly validated",
            "Unauthorized API access, token misuse",
            "Validate 'aud' claim matches application ID"
        )
    
    def _detect_issuer_bypass(self, result) -> DetectionResult:
        """Detect issuer validation bypass (Vector 3)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        if result.status_code in self.SUCCESS_INDICATORS["authorization"]:
            indicators.append("Token accepted with modified issuer")
            confidence = 0.9
            detected = True
        
        return self._create_token_detection_result(
            result,
            VulnerabilityType.ISSUER_VALIDATION_BYPASS,
            detected,
            confidence,
            indicators,
            "Token issuer not validated against trusted authorities",
            "Complete authentication bypass, token forgery",
            "Validate 'iss' claim against login.microsoftonline.com"
        )
    
    def _detect_signature_bypass(self, result) -> DetectionResult:
        """Detect signature validation bypass (Vector 4)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        if result.status_code in self.SUCCESS_INDICATORS["authorization"]:
            indicators.append("Unsigned token accepted")
            confidence = 1.0
            detected = True
        
        return self._create_token_detection_result(
            result,
            VulnerabilityType.SIGNATURE_BYPASS,
            detected,
            confidence,
            indicators,
            "CRITICAL: Token signature not verified",
            "Complete authentication bypass, arbitrary token creation",
            "Always verify token signatures using Azure AD public keys"
        )
    
    def _detect_algorithm_confusion(self, result) -> DetectionResult:
        """Detect algorithm confusion (Vector 5)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        if result.status_code in self.SUCCESS_INDICATORS["authorization"]:
            indicators.append("Token with 'none' algorithm accepted")
            confidence = 1.0
            detected = True
        
        return self._create_token_detection_result(
            result,
            VulnerabilityType.ALGORITHM_CONFUSION,
            detected,
            confidence,
            indicators,
            "CRITICAL: Algorithm confusion vulnerability",
            "Complete authentication bypass",
            "Reject 'none' algorithm, enforce RS256/RS384/RS512"
        )
    
    def _detect_expiration_bypass(self, result) -> DetectionResult:
        """Detect expiration bypass (Vector 6)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        if result.status_code in self.SUCCESS_INDICATORS["authorization"]:
            indicators.append("Token with modified expiration accepted")
            confidence = 0.7
            detected = True
        
        return self._create_token_detection_result(
            result,
            VulnerabilityType.EXPIRATION_BYPASS,
            detected,
            confidence,
            indicators,
            "Token expiration not validated",
            "Token replay attacks, indefinite access",
            "Validate 'exp' claim against current UTC time"
        )
    
    def _detect_privilege_escalation(self, result) -> DetectionResult:
        """Detect privilege escalation (Vector 7)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        if result.status_code in self.SUCCESS_INDICATORS["authorization"]:
            indicators.append("Elevated roles accepted from token")
            confidence = 0.8
            detected = True
        
        # Check for admin access indicators
        if result.response_body:
            admin_indicators = ["admin", "administrator", "elevated", "privileged"]
            if any(ind in result.response_body.lower() for ind in admin_indicators):
                indicators.append("Admin access indicators in response")
                confidence += 0.1
        
        return self._create_token_detection_result(
            result,
            VulnerabilityType.PRIVILEGE_ESCALATION,
            detected,
            min(confidence, 1.0),
            indicators,
            "Application trusts roles claim without verification",
            "Unauthorized administrative access",
            "Verify token signature, validate roles server-side"
        )
    
    def _detect_scope_escalation(self, result) -> DetectionResult:
        """Detect scope escalation (Vector 8)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        if result.status_code in self.SUCCESS_INDICATORS["authorization"]:
            indicators.append("Elevated scopes accepted")
            confidence = 0.7
            detected = True
        
        return self._create_token_detection_result(
            result,
            VulnerabilityType.SCOPE_ESCALATION,
            detected,
            confidence,
            indicators,
            "OAuth scopes not properly validated",
            "Unauthorized data access beyond granted permissions",
            "Validate scopes match consented permissions"
        )
    
    def _detect_cross_tenant_reuse(self, result) -> DetectionResult:
        """Detect cross-tenant token reuse (Vector 9)"""
        return self._detect_tenant_isolation(result)  # Similar detection logic
    
    def _detect_expired_token_replay(self, result) -> DetectionResult:
        """Detect expired token replay (Vector 10)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        if result.status_code in self.SUCCESS_INDICATORS["authorization"]:
            indicators.append("Expired token accepted")
            confidence = 0.6
            detected = True
        
        return self._create_token_detection_result(
            result,
            VulnerabilityType.TOKEN_REPLAY,
            detected,
            confidence,
            indicators,
            "Expired tokens not rejected",
            "Token replay vulnerability",
            "Validate exp claim, implement token revocation"
        )
    
    # Endpoint Fuzzing Detectors (Vectors 11-20)
    
    def _detect_path_traversal(self, result) -> DetectionResult:
        """Detect path traversal (Vector 11)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        if result.response_body:
            for pattern in self.ERROR_PATTERNS["path_traversal"]:
                if re.search(pattern, result.response_body, re.I):
                    indicators.append(f"Path traversal signature: {pattern}")
                    confidence += 0.3
                    detected = True
        
        if result.status_code == 200 and detected:
            confidence = min(confidence + 0.4, 1.0)
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.PATH_TRAVERSAL,
            detected=detected,
            confidence=confidence,
            indicators=indicators,
            evidence={"status_code": result.status_code},
            description="Path traversal vulnerability detected",
            impact="File system access, sensitive file disclosure",
            remediation="Validate and sanitize file paths, use whitelist"
        )
    
    def _detect_open_redirect(self, result) -> DetectionResult:
        """Detect open redirect (Vector 12)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        # Check for redirect status codes
        if result.status_code in [301, 302, 303, 307, 308]:
            indicators.append(f"Redirect response: {result.status_code}")
            confidence += 0.3
            
            # Check redirect location
            if result.response_headers and "location" in result.response_headers:
                location = result.response_headers["location"]
                
                # Check if redirecting to external domain
                if any(domain in location.lower() 
                       for domain in ["evil.com", "attacker", "malicious"]):
                    indicators.append(f"Redirects to external domain: {location}")
                    confidence += 0.5
                    detected = True
                
                # Check for javascript: or data: URIs
                if location.startswith(("javascript:", "data:")):
                    indicators.append(f"Dangerous URI scheme: {location}")
                    confidence = 1.0
                    detected = True
        
        # Check redirect history
        if result.redirects and len(result.redirects) > 0:
            indicators.append(f"Redirect chain detected: {len(result.redirects)} redirects")
            confidence += 0.2
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.OPEN_REDIRECT,
            detected=detected,
            confidence=min(confidence, 1.0),
            indicators=indicators,
            evidence={
                "redirects": result.redirects,
                "location_header": result.response_headers.get("location") if result.response_headers else None
            },
            description="Open redirect vulnerability detected",
            impact="Phishing attacks, authorization code theft",
            remediation="Validate redirect_uri against pre-registered URIs"
        )
    
    def _detect_xss(self, result) -> DetectionResult:
        """Detect XSS (Vector 13)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        if result.response_body:
            # Check if XSS payload is reflected
            for xss_ind in self.XSS_INDICATORS:
                if xss_ind.lower() in result.response_body.lower():
                    indicators.append(f"XSS indicator reflected: {xss_ind}")
                    confidence += 0.2
                    detected = True
            
            # Check Content-Type
            if result.response_headers:
                content_type = result.response_headers.get("content-type", "")
                if "text/html" in content_type and detected:
                    indicators.append("HTML response with XSS payload")
                    confidence += 0.3
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.XSS,
            detected=detected,
            confidence=min(confidence, 1.0),
            indicators=indicators,
            evidence={"content_type": result.response_headers.get("content-type") if result.response_headers else None},
            description="Cross-site scripting vulnerability detected",
            impact="Session hijacking, credential theft",
            remediation="Encode/escape user input, use CSP headers"
        )
    
    def _detect_csrf(self, result) -> DetectionResult:
        """Detect CSRF (Vector 14)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        # If request succeeds without state parameter
        if result.status_code in self.SUCCESS_INDICATORS["authorization"]:
            indicators.append("OAuth flow succeeded without state parameter")
            confidence = 0.8
            detected = True
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.CSRF,
            detected=detected,
            confidence=confidence,
            indicators=indicators,
            evidence={"status_code": result.status_code},
            description="CSRF vulnerability - missing state validation",
            impact="Account takeover via CSRF",
            remediation="Make state parameter mandatory and validate it"
        )
    
    def _detect_sql_injection(self, result) -> DetectionResult:
        """Detect SQL injection (Vector 15)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        if result.response_body:
            for pattern in self.ERROR_PATTERNS["sql_injection"]:
                if re.search(pattern, result.response_body, re.I):
                    indicators.append(f"SQL error signature: {pattern}")
                    confidence += 0.3
                    detected = True
        
        if result.status_code == 500 and detected:
            indicators.append("500 error with SQL signature")
            confidence += 0.2
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.SQL_INJECTION,
            detected=detected,
            confidence=min(confidence, 1.0),
            indicators=indicators,
            evidence={"status_code": result.status_code},
            description="SQL injection vulnerability detected",
            impact="Database compromise, data breach",
            remediation="Use parameterized queries, never concatenate user input"
        )
    
    def _detect_ssrf(self, result) -> DetectionResult:
        """Detect SSRF (Vector 16)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        # Look for internal service responses
        if result.response_body:
            ssrf_indicators = [
                "169.254.169.254",  # AWS metadata
                "metadata.google.internal",  # GCP metadata
                "localhost",
                "127.0.0.1",
                "internal"
            ]
            
            for ind in ssrf_indicators:
                if ind in result.response_body.lower():
                    indicators.append(f"SSRF indicator: {ind}")
                    confidence += 0.3
                    detected = True
        
        # Unusual response times might indicate internal requests
        if result.response_time and result.response_time > 5.0:
            indicators.append(f"Long response time: {result.response_time}s")
            confidence += 0.1
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.SSRF,
            detected=detected,
            confidence=min(confidence, 1.0),
            indicators=indicators,
            evidence={"response_time": result.response_time},
            description="Server-side request forgery vulnerability",
            impact="Internal network access, metadata service exposure",
            remediation="Validate tenant_id format, use whitelist, disable file:// scheme"
        )
    
    def _detect_xxe(self, result) -> DetectionResult:
        """Detect XXE (Vector 17)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        if result.response_body:
            for pattern in self.ERROR_PATTERNS["xxe"]:
                if re.search(pattern, result.response_body, re.I):
                    indicators.append(f"XXE signature: {pattern}")
                    confidence += 0.3
                    detected = True
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.XXE,
            detected=detected,
            confidence=min(confidence, 1.0),
            indicators=indicators,
            evidence={"status_code": result.status_code},
            description="XML External Entity vulnerability",
            impact="File disclosure, SSRF, denial of service",
            remediation="Disable external entity processing in XML parser"
        )
    
    def _detect_parameter_pollution(self, result) -> DetectionResult:
        """Detect parameter pollution (Vector 18)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        # If request succeeds with duplicate parameters
        if result.status_code in self.SUCCESS_INDICATORS["authorization"]:
            indicators.append("Request accepted with duplicate parameters")
            confidence = 0.6
            detected = True
        
        # Look for inconsistent behavior indicators
        if result.response_body:
            if re.search(r"(tenant|client).*id", result.response_body, re.I):
                indicators.append("Parameter pollution may have affected processing")
                confidence += 0.2
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.PARAMETER_POLLUTION,
            detected=detected,
            confidence=min(confidence, 1.0),
            indicators=indicators,
            evidence={"status_code": result.status_code},
            description="HTTP parameter pollution vulnerability",
            impact="Security bypass, inconsistent validation",
            remediation="Reject requests with duplicate parameters"
        )
    
    def _detect_verb_tampering(self, result) -> DetectionResult:
        """Detect HTTP verb tampering (Vector 19)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        # If unexpected method succeeds
        if result.status_code in self.SUCCESS_INDICATORS["authorization"]:
            indicators.append(f"Unexpected HTTP method succeeded: {result.method}")
            confidence = 0.7
            detected = True
        elif result.status_code == 200:
            indicators.append(f"200 OK response for {result.method}")
            confidence = 0.5
            detected = True
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.HTTP_VERB_TAMPERING,
            detected=detected,
            confidence=confidence,
            indicators=indicators,
            evidence={"method": result.method, "status_code": result.status_code},
            description="HTTP verb tampering allowed",
            impact="Authorization bypass",
            remediation="Implement method-specific authorization checks"
        )
    
    def _detect_content_type_confusion(self, result) -> DetectionResult:
        """Detect content-type confusion (Vector 20)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        # If request succeeds with mismatched content-type
        if result.status_code in self.SUCCESS_INDICATORS["authorization"]:
            indicators.append("Request succeeded with alternate content-type")
            confidence = 0.5
            detected = True
        
        # Check for parser errors or unexpected behavior
        if result.response_body and result.status_code == 500:
            indicators.append("Server error may indicate parser confusion")
            confidence += 0.2
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.CONTENT_TYPE_CONFUSION,
            detected=detected,
            confidence=min(confidence, 1.0),
            indicators=indicators,
            evidence={"status_code": result.status_code},
            description="Content-type confusion vulnerability",
            impact="Validation bypass, security control evasion",
            remediation="Strictly validate Content-Type header"
        )
    
    # Business Logic Detectors (Vectors 21-30)
    
    def _detect_app_enumeration(self, result) -> DetectionResult:
        """Detect app enumeration (Vector 21)"""
        return self._detect_enumeration(
            result,
            VulnerabilityType.APP_ENUMERATION,
            "Application ID enumeration possible",
            "Aids reconnaissance for attacks",
            "Return consistent error messages"
        )
    
    def _detect_tenant_enumeration(self, result) -> DetectionResult:
        """Detect tenant enumeration (Vector 22)"""
        return self._detect_enumeration(
            result,
            VulnerabilityType.TENANT_ENUMERATION,
            "Tenant ID enumeration possible",
            "Reveals tenant existence",
            "Use generic error messages, constant-time responses"
        )
    
    def _detect_user_enumeration(self, result) -> DetectionResult:
        """Detect user enumeration (Vector 23)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        # Different status codes reveal user existence
        if result.status_code in [200, 401, 403]:
            indicators.append(f"Status code {result.status_code} may reveal user existence")
            confidence += 0.3
        
        # Check response body for differentiated messages
        if result.response_body:
            user_indicators = [
                "user not found",
                "invalid user",
                "user exists",
                "account locked",
                "password incorrect"
            ]
            
            for ind in user_indicators:
                if ind in result.response_body.lower():
                    indicators.append(f"User-specific message: {ind}")
                    confidence += 0.4
                    detected = True
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.USER_ENUMERATION,
            detected=detected,
            confidence=min(confidence, 1.0),
            indicators=indicators,
            evidence={"status_code": result.status_code},
            description="User enumeration via error messages",
            impact="Targeted attacks on valid accounts",
            remediation="Use identical error messages for all login failures"
        )
    
    def _detect_idor(self, result) -> DetectionResult:
        """Detect IDOR (Vector 24)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        # Successful access to manipulated resource ID
        if result.status_code == 200:
            indicators.append("Access granted to manipulated resource ID")
            confidence = 0.7
            detected = True
        
        # Check for data in response
        if result.response_body:
            try:
                data = json.loads(result.response_body)
                if isinstance(data, dict) and len(data) > 0:
                    indicators.append("Data returned for manipulated ID")
                    confidence += 0.2
            except:
                pass
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.IDOR,
            detected=detected,
            confidence=min(confidence, 1.0),
            indicators=indicators,
            evidence={"status_code": result.status_code},
            description="Insecure direct object reference",
            impact="Unauthorized access to other users' data",
            remediation="Implement authorization checks for every resource access"
        )
    
    def _detect_consent_phishing(self, result) -> DetectionResult:
        """Detect consent phishing (Vector 25)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        # If consent page loads
        if result.status_code == 200:
            indicators.append("Consent page accessible")
            confidence = 0.4
            detected = True
        
        if result.response_body:
            if "consent" in result.response_body.lower():
                indicators.append("Consent flow initiated")
                confidence += 0.3
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.CONSENT_PHISHING,
            detected=detected,
            confidence=min(confidence, 1.0),
            indicators=indicators,
            evidence={"status_code": result.status_code},
            description="Consent phishing attack possible",
            impact="Malicious apps gain user consent",
            remediation="Implement app verification, publisher attestation"
        )
    
    def _detect_consent_elevation(self, result) -> DetectionResult:
        """Detect consent elevation (Vector 26)"""
        return self._create_generic_detection(
            result,
            VulnerabilityType.CONSENT_ELEVATION,
            "Consent grant elevation possible",
            "Unauthorized permission escalation",
            "Validate permission changes, require admin consent"
        )
    
    def _detect_refresh_token_theft(self, result) -> DetectionResult:
        """Detect refresh token theft (Vector 27)"""
        return self._create_generic_detection(
            result,
            VulnerabilityType.REFRESH_TOKEN_THEFT,
            "Refresh token may be vulnerable to theft",
            "Token theft and replay",
            "Use httpOnly secure cookies, implement token rotation"
        )
    
    def _detect_token_exchange_abuse(self, result) -> DetectionResult:
        """Detect token exchange abuse (Vector 28)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        if result.status_code == 200:
            indicators.append("Token exchange succeeded")
            confidence = 0.6
            detected = True
        
        if result.response_body and "access_token" in result.response_body:
            indicators.append("Access token issued")
            confidence += 0.3
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.TOKEN_EXCHANGE_ABUSE,
            detected=detected,
            confidence=min(confidence, 1.0),
            indicators=indicators,
            evidence={"status_code": result.status_code},
            description="On-behalf-of token exchange abuse",
            impact="Lateral movement, unauthorized resource access",
            remediation="Validate requested resource in OBO flow"
        )
    
    def _detect_client_credential_leak(self, result) -> DetectionResult:
        """Detect client credential leak (Vector 29)"""
        indicators = []
        confidence = 0.0
        detected = False
        
        if result.status_code == 200:
            indicators.append("Client credentials accepted")
            confidence = 0.5
            detected = True
        
        if result.response_body and "access_token" in result.response_body:
            indicators.append("Token issued for client credentials")
            confidence += 0.4
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.CLIENT_CREDENTIAL_LEAK,
            detected=detected,
            confidence=min(confidence, 1.0),
            indicators=indicators,
            evidence={"status_code": result.status_code},
            description="Client credentials vulnerability",
            impact="Complete application access compromise",
            remediation="Use certificate-based auth, rotate secrets, use managed identities"
        )
    
    def _detect_permission_escalation(self, result) -> DetectionResult:
        """Detect permission escalation (Vector 30)"""
        return self._create_generic_detection(
            result,
            VulnerabilityType.PERMISSION_ESCALATION,
            "Delegated permission escalation possible",
            "Unauthorized privilege elevation",
            "Enforce separation between delegated and app permissions"
        )
    
    # Helper methods
    
    def _detect_enumeration(
        self,
        result,
        vuln_type: VulnerabilityType,
        description: str,
        impact: str,
        remediation: str
    ) -> DetectionResult:
        """Generic enumeration detection"""
        indicators = []
        confidence = 0.0
        detected = False
        
        # Different responses indicate enumeration possible
        if result.status_code in [200, 400, 401, 404]:
            indicators.append(f"Response code: {result.status_code}")
            confidence = 0.4
            detected = True
        
        # Check response time differences
        if result.response_time:
            if result.response_time > 1.0:
                indicators.append(f"Response time: {result.response_time}s")
                confidence += 0.2
            elif result.response_time < 0.1:
                indicators.append(f"Fast response: {result.response_time}s")
                confidence += 0.2
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=vuln_type,
            detected=detected,
            confidence=min(confidence, 1.0),
            indicators=indicators,
            evidence={
                "status_code": result.status_code,
                "response_time": result.response_time
            },
            description=description,
            impact=impact,
            remediation=remediation
        )
    
    def _create_token_detection_result(
        self,
        result,
        vuln_type: VulnerabilityType,
        detected: bool,
        confidence: float,
        indicators: List[str],
        description: str,
        impact: str,
        remediation: str
    ) -> DetectionResult:
        """Create token validation detection result"""
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=vuln_type,
            detected=detected,
            confidence=confidence,
            indicators=indicators,
            evidence={"status_code": result.status_code},
            description=description,
            impact=impact,
            remediation=remediation
        )
    
    def _create_generic_detection(
        self,
        result,
        vuln_type: VulnerabilityType,
        description: str,
        impact: str,
        remediation: str
    ) -> DetectionResult:
        """Create generic detection result"""
        indicators = []
        confidence = 0.0
        detected = False
        
        if result.status_code in self.SUCCESS_INDICATORS["authorization"]:
            indicators.append(f"Request succeeded: {result.status_code}")
            confidence = 0.5
            detected = True
        
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=vuln_type,
            detected=detected,
            confidence=confidence,
            indicators=indicators,
            evidence={"status_code": result.status_code},
            description=description,
            impact=impact,
            remediation=remediation
        )
    
    def _detect_generic(self, result) -> DetectionResult:
        """Generic detection for unmapped vectors"""
        return DetectionResult(
            vector_id=result.vector_id,
            vulnerability_type=VulnerabilityType.INFO_DISCLOSURE,
            detected=False,
            confidence=0.0,
            indicators=[],
            evidence={"status_code": result.status_code},
            description="Generic detection - no specific analyzer",
            impact="Unknown",
            remediation="Review manually"
        )
    
    def detect_all(self, execution_results: List) -> List[DetectionResult]:
        """
        Detect vulnerabilities from all execution results
        
        Args:
            execution_results: List of ExecutionResult objects
            
        Returns:
            List of DetectionResult objects
        """
        detections = []
        
        for result in execution_results:
            detection = self.detect(result)
            detections.append(detection)
        
        return detections
    
    def get_vulnerability_summary(self) -> Dict[str, Any]:
        """Get summary of detected vulnerabilities"""
        if not self.detections:
            return {"total": 0, "message": "No detections available"}
        
        total = len(self.detections)
        detected = sum(1 for d in self.detections if d.detected)
        
        by_type = {}
        by_confidence = {"high": 0, "medium": 0, "low": 0}
        
        for detection in self.detections:
            # Count by type
            vuln_type = detection.vulnerability_type.value
            by_type[vuln_type] = by_type.get(vuln_type, 0) + 1
            
            # Count by confidence
            if detection.detected:
                if detection.confidence >= 0.7:
                    by_confidence["high"] += 1
                elif detection.confidence >= 0.4:
                    by_confidence["medium"] += 1
                else:
                    by_confidence["low"] += 1
        
        return {
            "total_tests": total,
            "vulnerabilities_detected": detected,
            "detection_rate": f"{(detected/total*100):.2f}%" if total > 0 else "0%",
            "by_vulnerability_type": by_type,
            "by_confidence": by_confidence,
        }
    
    def get_critical_findings(self, min_confidence: float = 0.7) -> List[DetectionResult]:
        """Get high-confidence vulnerability detections"""
        return [
            d for d in self.detections
            if d.detected and d.confidence >= min_confidence
        ]
