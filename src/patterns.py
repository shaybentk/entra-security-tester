"""
Entra ID Detection Patterns Module

This module contains all detection patterns for identifying Microsoft Entra ID
protected applications including URL patterns, HTTP headers, and response body indicators.
"""

import re
from dataclasses import dataclass
from typing import Dict, List, Pattern, Set
from enum import Enum


class DetectionConfidence(Enum):
    """Confidence levels for Entra ID detection."""
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class AuthenticationType(Enum):
    """Types of authentication mechanisms."""
    OAUTH2 = "oauth2"
    OIDC = "openid-connect"
    SAML = "saml2"
    HYBRID = "hybrid"
    UNKNOWN = "unknown"


@dataclass
class DetectionPattern:
    """Represents a detection pattern with metadata."""
    pattern: str
    confidence: DetectionConfidence
    auth_type: AuthenticationType
    description: str


class EntraIDPatterns:
    """Collection of patterns for detecting Entra ID protected applications."""
    
    # URL path patterns that indicate Entra ID authentication
    URL_PATTERNS: List[DetectionPattern] = [
        DetectionPattern(
            pattern=r"/.well-known/openid-configuration",
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.OIDC,
            description="OpenID Connect configuration endpoint"
        ),
        DetectionPattern(
            pattern=r"/oauth2/authorize",
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.OAUTH2,
            description="OAuth 2.0 authorization endpoint"
        ),
        DetectionPattern(
            pattern=r"/oauth2/token",
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.OAUTH2,
            description="OAuth 2.0 token endpoint"
        ),
        DetectionPattern(
            pattern=r"/oauth2/v2\.0/authorize",
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.OAUTH2,
            description="OAuth 2.0 v2.0 authorization endpoint"
        ),
        DetectionPattern(
            pattern=r"/oauth2/v2\.0/token",
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.OAUTH2,
            description="OAuth 2.0 v2.0 token endpoint"
        ),
        DetectionPattern(
            pattern=r"/saml2/acs",
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.SAML,
            description="SAML 2.0 assertion consumer service"
        ),
        DetectionPattern(
            pattern=r"/saml2/metadata",
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.SAML,
            description="SAML 2.0 metadata endpoint"
        ),
        DetectionPattern(
            pattern=r"/.auth/login/aad",
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.OAUTH2,
            description="Azure App Service Easy Auth - AAD"
        ),
        DetectionPattern(
            pattern=r"/.auth/.*",
            confidence=DetectionConfidence.MEDIUM,
            auth_type=AuthenticationType.OAUTH2,
            description="Azure App Service Easy Auth"
        ),
        DetectionPattern(
            pattern=r"/api/auth/login",
            confidence=DetectionConfidence.MEDIUM,
            auth_type=AuthenticationType.OAUTH2,
            description="Common API authentication login endpoint"
        ),
        DetectionPattern(
            pattern=r"/api/auth/callback",
            confidence=DetectionConfidence.MEDIUM,
            auth_type=AuthenticationType.OAUTH2,
            description="Common API authentication callback"
        ),
        DetectionPattern(
            pattern=r"/api/auth/logout",
            confidence=DetectionConfidence.LOW,
            auth_type=AuthenticationType.UNKNOWN,
            description="Common API authentication logout"
        ),
        DetectionPattern(
            pattern=r"/oauth2/setup-auth",
            confidence=DetectionConfidence.MEDIUM,
            auth_type=AuthenticationType.OAUTH2,
            description="OAuth 2.0 setup endpoint"
        ),
    ]
    
    # HTTP header patterns
    HEADER_PATTERNS: Dict[str, List[DetectionPattern]] = {
        "www-authenticate": [
            DetectionPattern(
                pattern=r"Bearer\s+realm=",
                confidence=DetectionConfidence.HIGH,
                auth_type=AuthenticationType.OAUTH2,
                description="Bearer token authentication required"
            ),
        ],
        "location": [
            DetectionPattern(
                pattern=r"login\.microsoftonline\.com",
                confidence=DetectionConfidence.HIGH,
                auth_type=AuthenticationType.OAUTH2,
                description="Redirect to Microsoft login"
            ),
            DetectionPattern(
                pattern=r"login\.microsoft\.com",
                confidence=DetectionConfidence.HIGH,
                auth_type=AuthenticationType.OAUTH2,
                description="Redirect to Microsoft login (consumer)"
            ),
            DetectionPattern(
                pattern=r"\.okta\.com",
                confidence=DetectionConfidence.HIGH,
                auth_type=AuthenticationType.OIDC,
                description="Redirect to Okta login"
            ),
        ],
        "x-okta-request-id": [
            DetectionPattern(
                pattern=r".+",
                confidence=DetectionConfidence.HIGH,
                auth_type=AuthenticationType.OIDC,
                description="Okta request ID header present"
            ),
        ],
        "set-cookie": [
            DetectionPattern(
                pattern=r"\.AspNet\.Correlation\.",
                confidence=DetectionConfidence.MEDIUM,
                auth_type=AuthenticationType.OAUTH2,
                description="ASP.NET OAuth correlation cookie"
            ),
            DetectionPattern(
                pattern=r"AppServiceAuthSession",
                confidence=DetectionConfidence.HIGH,
                auth_type=AuthenticationType.OAUTH2,
                description="Azure App Service authentication session"
            ),
        ],
    }
    
    # Response body text patterns
    BODY_TEXT_PATTERNS: List[DetectionPattern] = [
        DetectionPattern(
            pattern=r"login\.microsoftonline\.com",
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.OAUTH2,
            description="Microsoft Online login URL in body"
        ),
        DetectionPattern(
            pattern=r"authorization_endpoint",
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.OIDC,
            description="OIDC authorization endpoint in metadata"
        ),
        DetectionPattern(
            pattern=r"token_endpoint",
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.OIDC,
            description="OIDC token endpoint in metadata"
        ),
        DetectionPattern(
            pattern=r'"tenant_id"\s*:\s*"[0-9a-f\-]{36}"',
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.OAUTH2,
            description="Tenant ID (GUID) in response"
        ),
        DetectionPattern(
            pattern=r'"client_id"\s*:\s*"[0-9a-f\-]{36}"',
            confidence=DetectionConfidence.MEDIUM,
            auth_type=AuthenticationType.OAUTH2,
            description="Client ID (application ID) in response"
        ),
        DetectionPattern(
            pattern=r'"tid"\s*:\s*"[0-9a-f\-]{36}"',
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.OAUTH2,
            description="Tenant ID claim in token/response"
        ),
        DetectionPattern(
            pattern=r"jwks_uri",
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.OIDC,
            description="JSON Web Key Set URI in metadata"
        ),
        DetectionPattern(
            pattern=r"https://sts\.windows\.net/",
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.OAUTH2,
            description="Azure AD STS endpoint"
        ),
        DetectionPattern(
            pattern=r"https://graph\.microsoft\.com",
            confidence=DetectionConfidence.MEDIUM,
            auth_type=AuthenticationType.OAUTH2,
            description="Microsoft Graph API reference"
        ),
        # Okta body patterns
        DetectionPattern(
            pattern=r"\.okta\.com",
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.OIDC,
            description="Okta domain reference in body"
        ),
        DetectionPattern(
            pattern=r"okta-signin-widget",
            confidence=DetectionConfidence.HIGH,
            auth_type=AuthenticationType.OIDC,
            description="Okta Sign-In Widget detected"
        ),
    ]
    
    # Compiled regex patterns for performance
    _compiled_url_patterns: List[Pattern] = []
    _compiled_header_patterns: Dict[str, List[Pattern]] = {}
    _compiled_body_patterns: List[Pattern] = []
    
    @classmethod
    def initialize(cls) -> None:
        """Compile all regex patterns for better performance."""
        cls._compiled_url_patterns = [
            re.compile(p.pattern, re.IGNORECASE) 
            for p in cls.URL_PATTERNS
        ]
        
        cls._compiled_header_patterns = {
            header: [re.compile(p.pattern, re.IGNORECASE) for p in patterns]
            for header, patterns in cls.HEADER_PATTERNS.items()
        }
        
        cls._compiled_body_patterns = [
            re.compile(p.pattern, re.IGNORECASE) 
            for p in cls.BODY_TEXT_PATTERNS
        ]
    
    @classmethod
    def get_probe_paths(cls) -> List[str]:
        """
        Get list of paths to probe for auth provider detection (Entra ID + Okta).

        Returns:
            List of URL paths to test
        """
        return [
            "/.well-known/openid-configuration",
            "/oauth2/authorize",
            "/oauth2/token",
            "/oauth2/v2.0/authorize",
            "/oauth2/v2.0/token",
            "/saml2/acs",
            "/saml2/metadata",
            "/.auth/login/aad",
            "/.auth/me",
            "/api/auth/login",
            "/api/auth/callback",
            "/metadata",
            # Okta probe paths
            "/oauth2/default/.well-known/openid-configuration",
            "/api/v1/authn",
        ]
    
    @classmethod
    def match_url_pattern(cls, url: str) -> List[DetectionPattern]:
        """
        Match URL against known Entra ID patterns.
        
        Args:
            url: URL to check
            
        Returns:
            List of matched patterns with metadata
        """
        if not cls._compiled_url_patterns:
            cls.initialize()
        
        matches = []
        for i, compiled_pattern in enumerate(cls._compiled_url_patterns):
            if compiled_pattern.search(url):
                matches.append(cls.URL_PATTERNS[i])
        
        return matches
    
    @classmethod
    def match_header_pattern(cls, header_name: str, header_value: str) -> List[DetectionPattern]:
        """
        Match HTTP header against known Entra ID patterns.
        
        Args:
            header_name: HTTP header name (case-insensitive)
            header_value: HTTP header value
            
        Returns:
            List of matched patterns with metadata
        """
        if not cls._compiled_header_patterns:
            cls.initialize()
        
        header_name_lower = header_name.lower()
        if header_name_lower not in cls._compiled_header_patterns:
            return []
        
        matches = []
        compiled_patterns = cls._compiled_header_patterns[header_name_lower]
        original_patterns = cls.HEADER_PATTERNS[header_name_lower]
        
        for i, compiled_pattern in enumerate(compiled_patterns):
            if compiled_pattern.search(header_value):
                matches.append(original_patterns[i])
        
        return matches
    
    @classmethod
    def match_body_pattern(cls, body: str) -> List[DetectionPattern]:
        """
        Match response body against known Entra ID patterns.
        
        Args:
            body: Response body text
            
        Returns:
            List of matched patterns with metadata
        """
        if not cls._compiled_body_patterns:
            cls.initialize()
        
        matches = []
        for i, compiled_pattern in enumerate(cls._compiled_body_patterns):
            if compiled_pattern.search(body):
                matches.append(cls.BODY_TEXT_PATTERNS[i])
        
        return matches
    
    @classmethod
    def extract_tenant_id(cls, text: str) -> Set[str]:
        """
        Extract tenant IDs (GUIDs) from text.
        
        Args:
            text: Text to search for tenant IDs
            
        Returns:
            Set of unique tenant IDs found
        """
        # Match both tenant_id and tid patterns
        patterns = [
            r'"tenant_id"\s*:\s*"([0-9a-f\-]{36})"',
            r'"tid"\s*:\s*"([0-9a-f\-]{36})"',
            r'[?&]tenant=([0-9a-f\-]{36})',
        ]
        
        tenant_ids = set()
        for pattern in patterns:
            matches = re.findall(pattern, text, re.IGNORECASE)
            tenant_ids.update(matches)
        
        return tenant_ids
    
    @classmethod
    def extract_client_id(cls, text: str) -> Set[str]:
        """
        Extract client/application IDs (GUIDs) from text.
        
        Args:
            text: Text to search for client IDs
            
        Returns:
            Set of unique client IDs found
        """
        patterns = [
            r'"client_id"\s*:\s*"([0-9a-f\-]{36})"',
            r'"appid"\s*:\s*"([0-9a-f\-]{36})"',
            r'[?&]client_id=([0-9a-f\-]{36})',
        ]
        
        client_ids = set()
        for pattern in patterns:
            matches = re.findall(pattern, text, re.IGNORECASE)
            client_ids.update(matches)
        
        return client_ids
    
    @classmethod
    def extract_endpoints(cls, text: str) -> Dict[str, str]:
        """
        Extract OAuth/OIDC endpoints from metadata.
        
        Args:
            text: Response body containing metadata (usually JSON)
            
        Returns:
            Dictionary of endpoint types to URLs
        """
        endpoints = {}
        
        endpoint_patterns = {
            "authorization_endpoint": r'"authorization_endpoint"\s*:\s*"([^"]+)"',
            "token_endpoint": r'"token_endpoint"\s*:\s*"([^"]+)"',
            "jwks_uri": r'"jwks_uri"\s*:\s*"([^"]+)"',
            "userinfo_endpoint": r'"userinfo_endpoint"\s*:\s*"([^"]+)"',
            "end_session_endpoint": r'"end_session_endpoint"\s*:\s*"([^"]+)"',
            "issuer": r'"issuer"\s*:\s*"([^"]+)"',
        }
        
        for endpoint_name, pattern in endpoint_patterns.items():
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                endpoints[endpoint_name] = match.group(1)
        
        return endpoints


# Initialize patterns on module load
EntraIDPatterns.initialize()
