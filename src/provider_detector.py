"""
Authentication Provider Detection Module

This module automatically detects authentication providers (Entra ID, Google OAuth,
OIDC, SAML, Azure AD B2C) and extracts metadata for automatic authentication.

Author: Security Testing Framework
License: MIT
"""

import asyncio
import json
import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Set, Any
from urllib.parse import urlparse, urljoin, parse_qs

import httpx

from .http_client import AsyncHTTPClient, HTTPResponse
from .discovery import DiscoveryEngine, DiscoveryResult
from .patterns import AuthenticationType


logger = logging.getLogger(__name__)


class AuthProvider(Enum):
    """Supported authentication providers."""
    ENTRA_ID = "entra_id"
    GOOGLE_OAUTH = "google_oauth"
    OIDC_GENERIC = "oidc_generic"
    SAML2 = "saml2"
    AZURE_AD_B2C = "azure_ad_b2c"
    OKTA = "okta"
    UNKNOWN = "unknown"


@dataclass
class ProviderMetadata:
    """Authentication provider metadata."""
    provider: AuthProvider
    confidence: float  # 0.0 to 1.0
    
    # OIDC/OAuth metadata
    authorization_endpoint: Optional[str] = None
    token_endpoint: Optional[str] = None
    device_authorization_endpoint: Optional[str] = None
    issuer: Optional[str] = None
    jwks_uri: Optional[str] = None
    
    # Entra ID specific
    tenant_id: Optional[str] = None
    client_id: Optional[str] = None
    
    # SAML specific
    sso_url: Optional[str] = None
    entity_id: Optional[str] = None
    
    # Additional endpoints
    userinfo_endpoint: Optional[str] = None
    revocation_endpoint: Optional[str] = None
    introspection_endpoint: Optional[str] = None
    
    # Supported features
    response_types_supported: List[str] = field(default_factory=list)
    grant_types_supported: List[str] = field(default_factory=list)
    scopes_supported: List[str] = field(default_factory=list)
    
    # Okta specific
    okta_org: Optional[str] = None              # e.g., "acme" from acme.okta.com
    okta_auth_server_id: Optional[str] = None   # e.g., "default" or custom AS ID

    # Raw metadata
    raw_metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to JSON-serializable dict."""
        return {
            "provider": self.provider.value,
            "confidence": self.confidence,
            "authorization_endpoint": self.authorization_endpoint,
            "token_endpoint": self.token_endpoint,
            "device_authorization_endpoint": self.device_authorization_endpoint,
            "issuer": self.issuer,
            "jwks_uri": self.jwks_uri,
            "tenant_id": self.tenant_id,
            "client_id": self.client_id,
            "sso_url": self.sso_url,
            "entity_id": self.entity_id,
            "okta_org": self.okta_org,
            "okta_auth_server_id": self.okta_auth_server_id,
            "userinfo_endpoint": self.userinfo_endpoint,
            "revocation_endpoint": self.revocation_endpoint,
            "introspection_endpoint": self.introspection_endpoint,
            "response_types_supported": self.response_types_supported,
            "grant_types_supported": self.grant_types_supported,
            "scopes_supported": self.scopes_supported,
            "raw_metadata": self.raw_metadata,
        }


class ProviderDetector:
    """
    Automatic authentication provider detector.
    
    Analyzes URLs, HTML content, and metadata endpoints to identify
    the authentication provider and extract configuration details.
    """
    
    # OIDC well-known paths
    OIDC_WELL_KNOWN_PATHS = [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
        "/oauth2/default/.well-known/openid-configuration",
    ]
    
    # Entra ID patterns
    ENTRA_PATTERNS = {
        "login_url": r"login\.microsoftonline\.com",
        "tenant_id": r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        "client_id": r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        "b2c_domain": r"\.b2clogin\.com",
    }
    
    # Google OAuth patterns
    GOOGLE_PATTERNS = {
        "oauth_url": r"accounts\.google\.com/o/oauth2",
        "gsi_client": r"accounts\.google\.com/gsi/client",
    }
    
    # SAML patterns
    SAML_PATTERNS = {
        "saml_request": r"SAMLRequest=",
        "saml_response": r"SAMLResponse=",
        "assertion_consumer": r"AssertionConsumerService",
    }
    
    def __init__(
        self,
        http_client: Optional[AsyncHTTPClient] = None,
        timeout: int = 10
    ):
        """
        Initialize provider detector.
        
        Args:
            http_client: Optional HTTP client for requests
            timeout: Request timeout in seconds
        """
        self.http_client = http_client or AsyncHTTPClient(
            rate_limit=5.0,
            timeout=timeout,
            verify_ssl=False,
            max_redirects=10,
        )
        self.timeout = timeout
    
    async def detect(self, url: str) -> ProviderMetadata:
        """
        Detect authentication provider for a URL.
        
        Args:
            url: Target URL to analyze
            
        Returns:
            Provider metadata with configuration details
        """
        logger.info(f"Detecting authentication provider for: {url}")
        
        # Step 1: Try OIDC discovery first (most reliable)
        oidc_metadata = await self._try_oidc_discovery(url)
        if oidc_metadata and oidc_metadata.confidence >= 0.7:
            return oidc_metadata

        # Step 2: Fetch the HTML page and analyze
        html_metadata = await self._analyze_html_page(url)
        if html_metadata and html_metadata.confidence >= 0.7:
            return html_metadata

        # Step 2b: Check for MSAL.js SPA (client-side auth in JS bundles)
        spa_metadata = await self._detect_msal_spa(url)
        if spa_metadata and spa_metadata.confidence >= 0.7:
            return spa_metadata

        # Step 2c: Check for Okta Auth JS SPA
        okta_spa_metadata = await self._detect_okta_spa(url)
        if okta_spa_metadata and okta_spa_metadata.confidence >= 0.7:
            return okta_spa_metadata

        # Step 3: Use existing discovery engine
        discovery_metadata = await self._use_discovery_engine(url)
        if discovery_metadata and discovery_metadata.confidence >= 0.7:
            return discovery_metadata

        # Return best result or unknown
        candidates = [m for m in [oidc_metadata, html_metadata, discovery_metadata, spa_metadata, okta_spa_metadata] if m]
        if candidates:
            return max(candidates, key=lambda m: m.confidence)
        
        return ProviderMetadata(
            provider=AuthProvider.UNKNOWN,
            confidence=0.0
        )
    
    async def _try_oidc_discovery(self, url: str) -> Optional[ProviderMetadata]:
        """Try OIDC discovery endpoints at root and under the user-supplied path."""
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        # Build list of base prefixes to try well-known paths under
        bases = [base_url]
        # If user gave a path like /nidp, also try /nidp/.well-known/...
        if parsed.path and parsed.path.rstrip("/") not in ("", "/"):
            path_base = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
            if path_base != base_url:
                bases.append(path_base)

        for base in bases:
            for well_known_path in self.OIDC_WELL_KNOWN_PATHS:
                discovery_url = base + well_known_path

                try:
                    response = await self.http_client.get(discovery_url)
                    if response.is_success() and response.body:
                        metadata = json.loads(response.body)
                        return await self._parse_oidc_metadata(metadata, base_url)
                except Exception as e:
                    logger.debug(f"OIDC discovery failed for {discovery_url}: {e}")
                    continue

        return None
    
    async def _parse_oidc_metadata(
        self,
        metadata: Dict[str, Any],
        base_url: str
    ) -> ProviderMetadata:
        """Parse OIDC metadata and determine provider."""
        issuer = metadata.get("issuer", "")
        
        # Detect Entra ID
        if "login.microsoftonline.com" in issuer or "sts.windows.net" in issuer:
            return await self._parse_entra_metadata(metadata, issuer)
        
        # Detect Azure AD B2C
        if ".b2clogin.com" in issuer:
            return await self._parse_b2c_metadata(metadata, issuer)
        
        # Detect Google
        if "accounts.google.com" in issuer:
            return await self._parse_google_metadata(metadata)
        
        # Detect Okta
        okta_domains = ["okta.com", "okta-emea.com", "oktapreview.com", "trexcloud.com"]
        if any(d in issuer for d in okta_domains):
            return await self._parse_okta_metadata(metadata, issuer)

        # Generic OIDC
        return ProviderMetadata(
            provider=AuthProvider.OIDC_GENERIC,
            confidence=0.9,
            authorization_endpoint=metadata.get("authorization_endpoint"),
            token_endpoint=metadata.get("token_endpoint"),
            device_authorization_endpoint=metadata.get("device_authorization_endpoint"),
            issuer=issuer,
            jwks_uri=metadata.get("jwks_uri"),
            userinfo_endpoint=metadata.get("userinfo_endpoint"),
            revocation_endpoint=metadata.get("revocation_endpoint"),
            introspection_endpoint=metadata.get("introspection_endpoint"),
            response_types_supported=metadata.get("response_types_supported", []),
            grant_types_supported=metadata.get("grant_types_supported", []),
            scopes_supported=metadata.get("scopes_supported", []),
            raw_metadata=metadata,
        )
    
    async def _parse_entra_metadata(
        self,
        metadata: Dict[str, Any],
        issuer: str
    ) -> ProviderMetadata:
        """Parse Entra ID specific metadata."""
        # Extract tenant ID from issuer
        tenant_id_match = re.search(self.ENTRA_PATTERNS["tenant_id"], issuer)
        tenant_id = tenant_id_match.group(0) if tenant_id_match else None
        
        return ProviderMetadata(
            provider=AuthProvider.ENTRA_ID,
            confidence=0.95,
            authorization_endpoint=metadata.get("authorization_endpoint"),
            token_endpoint=metadata.get("token_endpoint"),
            device_authorization_endpoint=metadata.get("device_authorization_endpoint"),
            issuer=issuer,
            jwks_uri=metadata.get("jwks_uri"),
            tenant_id=tenant_id,
            userinfo_endpoint=metadata.get("userinfo_endpoint"),
            response_types_supported=metadata.get("response_types_supported", []),
            grant_types_supported=metadata.get("grant_types_supported", []),
            scopes_supported=metadata.get("scopes_supported", []),
            raw_metadata=metadata,
        )
    
    async def _parse_b2c_metadata(
        self,
        metadata: Dict[str, Any],
        issuer: str
    ) -> ProviderMetadata:
        """Parse Azure AD B2C specific metadata."""
        # Extract tenant from B2C issuer
        tenant_match = re.search(r"https://([^/]+)\.b2clogin\.com/([^/]+)", issuer)
        tenant_id = tenant_match.group(2) if tenant_match else None
        
        return ProviderMetadata(
            provider=AuthProvider.AZURE_AD_B2C,
            confidence=0.95,
            authorization_endpoint=metadata.get("authorization_endpoint"),
            token_endpoint=metadata.get("token_endpoint"),
            issuer=issuer,
            jwks_uri=metadata.get("jwks_uri"),
            tenant_id=tenant_id,
            response_types_supported=metadata.get("response_types_supported", []),
            grant_types_supported=metadata.get("grant_types_supported", []),
            scopes_supported=metadata.get("scopes_supported", []),
            raw_metadata=metadata,
        )
    
    async def _parse_google_metadata(
        self,
        metadata: Dict[str, Any]
    ) -> ProviderMetadata:
        """Parse Google OAuth specific metadata."""
        return ProviderMetadata(
            provider=AuthProvider.GOOGLE_OAUTH,
            confidence=0.95,
            authorization_endpoint=metadata.get("authorization_endpoint"),
            token_endpoint=metadata.get("token_endpoint"),
            issuer=metadata.get("issuer"),
            jwks_uri=metadata.get("jwks_uri"),
            userinfo_endpoint=metadata.get("userinfo_endpoint"),
            revocation_endpoint=metadata.get("revocation_endpoint"),
            response_types_supported=metadata.get("response_types_supported", []),
            grant_types_supported=metadata.get("grant_types_supported", []),
            scopes_supported=metadata.get("scopes_supported", []),
            raw_metadata=metadata,
        )
    
    async def _parse_okta_metadata(
        self,
        metadata: Dict[str, Any],
        issuer: str
    ) -> ProviderMetadata:
        """Parse Okta-specific OIDC metadata."""
        # Extract org name from issuer like https://acme.okta.com or https://acme.okta.com/oauth2/default
        okta_org = None
        org_match = re.search(r'https?://([^.]+)\.(?:okta\.com|okta-emea\.com|oktapreview\.com|trexcloud\.com)', issuer)
        if org_match:
            okta_org = org_match.group(1)

        # Extract auth server ID from /oauth2/<id>
        okta_auth_server_id = None
        as_match = re.search(r'/oauth2/([^/]+)', issuer)
        if as_match:
            okta_auth_server_id = as_match.group(1)

        return ProviderMetadata(
            provider=AuthProvider.OKTA,
            confidence=0.95,
            authorization_endpoint=metadata.get("authorization_endpoint"),
            token_endpoint=metadata.get("token_endpoint"),
            device_authorization_endpoint=metadata.get("device_authorization_endpoint"),
            issuer=issuer,
            jwks_uri=metadata.get("jwks_uri"),
            userinfo_endpoint=metadata.get("userinfo_endpoint"),
            revocation_endpoint=metadata.get("revocation_endpoint"),
            introspection_endpoint=metadata.get("introspection_endpoint"),
            response_types_supported=metadata.get("response_types_supported", []),
            grant_types_supported=metadata.get("grant_types_supported", []),
            scopes_supported=metadata.get("scopes_supported", []),
            okta_org=okta_org,
            okta_auth_server_id=okta_auth_server_id,
            raw_metadata=metadata,
        )

    async def _analyze_html_page(self, url: str) -> Optional[ProviderMetadata]:
        """Analyze HTML page for auth provider indicators."""
        try:
            # Note: follow_redirects is set at client level, don't pass as kwarg
            response = await self.http_client.get(url)

            body = response.body or ""
            final_url_str = response.url or ""

            # If WAF-blocked (Cloudflare 403), retry with curl_cffi Chrome TLS impersonation
            if (
                response.status_code == 403
                and ("cloudflare" in body.lower() or "blocked" in body.lower())
            ):
                try:
                    from curl_cffi import requests as cffi_requests
                    import asyncio
                    loop = asyncio.get_event_loop()
                    cffi_resp = await loop.run_in_executor(
                        None,
                        lambda: cffi_requests.get(
                            url,
                            impersonate="chrome",
                            allow_redirects=True,
                            timeout=15,
                            verify=False,
                        ),
                    )
                    body = cffi_resp.text or ""
                    final_url_str = str(cffi_resp.url)
                    logger.info(f"curl_cffi bypassed WAF for HTML analysis: {url} → {final_url_str[:120]}")
                    # Treat as success if we got a response
                    if not body and cffi_resp.status_code >= 400:
                        return None
                except ImportError:
                    logger.debug("curl_cffi not installed, cannot bypass WAF")
                    return None
                except Exception as e:
                    logger.debug(f"curl_cffi fallback failed: {e}")
                    return None
            elif not response.is_success() or not body:
                return None

            # Check both the response body AND the final URL after redirects
            # (e.g. /.auth/login/aad redirects to login.microsoftonline.com)
            html = body.lower()
            final_url = final_url_str.lower() if final_url_str else ""
            check_text = html + " " + final_url

            # Check for Entra ID
            if any(pattern in check_text for pattern in [
                "login.microsoftonline.com",
                "aadcdn.msauth.net",
                "aadcdn.msftauth.net",
            ]):
                return await self._extract_entra_from_html(response.body, url)

            # Check for B2C
            if ".b2clogin.com" in check_text:
                return await self._extract_b2c_from_html(response.body, url)

            # Check for Google
            if any(pattern in check_text for pattern in [
                "accounts.google.com/gsi",
                "accounts.google.com/o/oauth2",
            ]):
                return await self._extract_google_from_html(response.body, url)

            # Check for generic SAML
            if any(pattern in check_text for pattern in [
                "samlrequest=",
                "samlresponse=",
                "assertionconsumerservice",
            ]):
                return await self._extract_saml_from_html(response.body, url)

            # Check for Okta
            if any(pattern in check_text for pattern in [
                ".okta.com",
                ".oktapreview.com",
                "okta-signin-widget",
                "x-okta-request-id",
            ]):
                return await self._extract_okta_from_html(body, url, final_url_str)

            return None
            
        except Exception as e:
            logger.debug(f"HTML analysis failed for {url}: {e}")
            return None
    
    async def _extract_entra_from_html(
        self,
        html: str,
        url: str
    ) -> ProviderMetadata:
        """Extract Entra ID metadata from HTML."""
        # Extract client_id
        client_id_match = re.search(
            r'client[_-]?id["\s:=]+([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})',
            html,
            re.IGNORECASE
        )
        client_id = client_id_match.group(1) if client_id_match else None
        
        # Extract tenant_id
        tenant_id_match = re.search(
            r'tenant[_-]?id["\s:=]+([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})',
            html,
            re.IGNORECASE
        )
        tenant_id = tenant_id_match.group(1) if tenant_id_match else None
        
        # Try to get metadata from well-known endpoint
        if tenant_id:
            well_known_url = f"https://login.microsoftonline.com/{tenant_id}/v2.0/.well-known/openid-configuration"
            metadata = await self._try_oidc_discovery(well_known_url)
            if metadata:
                metadata.client_id = client_id
                return metadata
        
        return ProviderMetadata(
            provider=AuthProvider.ENTRA_ID,
            confidence=0.7,
            client_id=client_id,
            tenant_id=tenant_id,
        )
    
    async def _extract_b2c_from_html(
        self,
        html: str,
        url: str
    ) -> ProviderMetadata:
        """Extract Azure AD B2C metadata from HTML."""
        # Extract B2C domain and tenant
        b2c_match = re.search(
            r'https://([^/]+)\.b2clogin\.com/([^/]+)',
            html,
            re.IGNORECASE
        )
        
        if b2c_match:
            domain = b2c_match.group(1)
            tenant = b2c_match.group(2)
            
            # Try to get metadata
            well_known_url = f"https://{domain}.b2clogin.com/{tenant}/v2.0/.well-known/openid-configuration"
            metadata = await self._try_oidc_discovery(well_known_url)
            if metadata:
                return metadata
        
        return ProviderMetadata(
            provider=AuthProvider.AZURE_AD_B2C,
            confidence=0.7,
        )
    
    async def _extract_google_from_html(
        self,
        html: str,
        url: str
    ) -> ProviderMetadata:
        """Extract Google OAuth metadata from HTML."""
        # Extract client_id
        client_id_match = re.search(
            r'client[_-]?id["\s:=]+([0-9]+-[a-zA-Z0-9]+\.apps\.googleusercontent\.com)',
            html,
            re.IGNORECASE
        )
        client_id = client_id_match.group(1) if client_id_match else None
        
        # Use Google's well-known endpoint
        well_known_url = "https://accounts.google.com/.well-known/openid-configuration"
        metadata = await self._try_oidc_discovery(well_known_url)
        if metadata:
            metadata.client_id = client_id
            return metadata
        
        return ProviderMetadata(
            provider=AuthProvider.GOOGLE_OAUTH,
            confidence=0.7,
            client_id=client_id,
        )
    
    async def _extract_saml_from_html(
        self,
        html: str,
        url: str
    ) -> ProviderMetadata:
        """Extract SAML metadata from HTML."""
        # Extract SSO URL
        sso_match = re.search(
            r'action=["\']([^"\']*SingleSignOn[^"\']*)["\']',
            html,
            re.IGNORECASE
        )
        sso_url = sso_match.group(1) if sso_match else None
        
        # Extract entity ID
        entity_match = re.search(
            r'entity[_-]?id["\s:=]+([^"\'<>\s]+)',
            html,
            re.IGNORECASE
        )
        entity_id = entity_match.group(1) if entity_match else None
        
        return ProviderMetadata(
            provider=AuthProvider.SAML2,
            confidence=0.6,
            sso_url=sso_url,
            entity_id=entity_id,
        )

    async def _extract_okta_from_html(
        self,
        html: str,
        url: str,
        final_url: str = ""
    ) -> ProviderMetadata:
        """Extract Okta metadata from HTML page or redirect URL."""
        # Try to find Okta domain from HTML or redirect URL
        okta_domain = None
        okta_org = None

        # Check final URL first (redirect to Okta login page)
        for text in [final_url, html]:
            domain_match = re.search(
                r'https?://([^/]+\.(?:okta\.com|okta-emea\.com|oktapreview\.com|trexcloud\.com))',
                text,
                re.IGNORECASE,
            )
            if domain_match:
                okta_domain = domain_match.group(1)
                org_match = re.match(r'([^.]+)\.', okta_domain)
                if org_match:
                    okta_org = org_match.group(1)
                break

        if not okta_domain:
            return ProviderMetadata(
                provider=AuthProvider.OKTA,
                confidence=0.75,
            )

        # Try OIDC discovery on the Okta domain
        well_known_url = f"https://{okta_domain}/oauth2/default/.well-known/openid-configuration"
        try:
            response = await self.http_client.get(well_known_url)
            if response.is_success() and response.body:
                import json
                metadata = json.loads(response.body)
                result = await self._parse_okta_metadata(metadata, metadata.get("issuer", ""))
                result.confidence = max(result.confidence, 0.85)
                return result
        except Exception:
            pass

        # Also try the org-level well-known
        well_known_url2 = f"https://{okta_domain}/.well-known/openid-configuration"
        try:
            response = await self.http_client.get(well_known_url2)
            if response.is_success() and response.body:
                import json
                metadata = json.loads(response.body)
                result = await self._parse_okta_metadata(metadata, metadata.get("issuer", ""))
                result.confidence = max(result.confidence, 0.85)
                return result
        except Exception:
            pass

        return ProviderMetadata(
            provider=AuthProvider.OKTA,
            confidence=0.75,
            okta_org=okta_org,
        )

    async def _detect_msal_spa(self, url: str) -> Optional[ProviderMetadata]:
        """Detect MSAL.js SPA apps that do client-side auth (no server-side redirect)."""
        try:
            # Fetch the HTML page
            response = await self.http_client.get(url)
            body = response.body or ""

            # If WAF-blocked, try curl_cffi
            if (
                response.status_code == 403
                and ("cloudflare" in body.lower() or "blocked" in body.lower())
            ):
                try:
                    from curl_cffi import requests as cffi_requests
                    import asyncio
                    loop = asyncio.get_event_loop()
                    cffi_resp = await loop.run_in_executor(
                        None,
                        lambda: cffi_requests.get(
                            url, impersonate="chrome",
                            allow_redirects=True, timeout=15, verify=False,
                        ),
                    )
                    body = cffi_resp.text or ""
                except Exception:
                    return None
            elif not body:
                return None

            # Extract <script src="..."> URLs from HTML
            script_urls = re.findall(
                r'<script[^>]+src\s*=\s*["\']([^"\']+)["\']',
                body, re.IGNORECASE,
            )
            if not script_urls:
                return None

            parsed = urlparse(url)
            base_url = f"{parsed.scheme}://{parsed.netloc}"

            # CDN libraries to skip (not app code)
            CDN_SKIP = [
                "jquery", "bootstrap", "angular.min", "react.production",
                "vue.min", "lodash", "moment.min", "d3.min",
                "cloudflareinsights", "beacon.min", "analytics",
                "gtag", "gtm", "google-analytics", "hotjar",
            ]

            # Fetch up to 5 app JS bundles, look for MSAL
            checked = 0
            for src in script_urls:
                if checked >= 5:
                    break
                # Skip CDN libraries
                src_lower = src.lower()
                if any(cdn in src_lower for cdn in CDN_SKIP):
                    continue
                # Resolve relative URLs
                if src.startswith("//"):
                    js_url = f"{parsed.scheme}:{src}"
                elif src.startswith("/"):
                    js_url = f"{base_url}{src}"
                elif not src.startswith("http"):
                    js_url = f"{base_url}/{src}"
                else:
                    js_url = src

                checked += 1
                try:
                    js_resp = await self.http_client.get(js_url)
                    js_text = js_resp.body or ""
                    if not js_text or len(js_text) < 100:
                        continue
                    # Cap at 2MB to avoid huge files
                    js_text = js_text[:2 * 1024 * 1024]
                except Exception:
                    continue

                # Check for MSAL.js indicators
                msal_indicators = [
                    "@azure/msal-browser" in js_text,
                    "@azure/msal-common" in js_text,
                    "PublicClientApplication" in js_text,
                    "ConfidentialClientApplication" in js_text,
                    "loginRedirect" in js_text and "microsoftonline" in js_text,
                    "acquireTokenRedirect" in js_text and "microsoftonline" in js_text,
                    "MSAL.JS" in js_text,
                ]
                if sum(msal_indicators) < 2:
                    continue

                logger.info(f"MSAL.js SPA detected in {js_url}")

                # Extract client_id from JS
                client_id = None
                cid_match = re.search(
                    r'clientId\s*[=:]\s*"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"',
                    js_text,
                )
                if cid_match:
                    client_id = cid_match.group(1)

                # Extract tenant_id from authority URL
                tenant_id = None
                authority_match = re.search(
                    r'(?:authority|sts\.windows\.net|login\.microsoftonline\.com)["\s:/]+([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})',
                    js_text,
                )
                if authority_match:
                    tenant_id = authority_match.group(1)

                # Extract authorization endpoint if present
                auth_endpoint = None
                if tenant_id:
                    auth_endpoint = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/authorize"

                return ProviderMetadata(
                    provider=AuthProvider.ENTRA_ID,
                    confidence=0.85,
                    client_id=client_id,
                    tenant_id=tenant_id,
                    authorization_endpoint=auth_endpoint,
                    token_endpoint=f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token" if tenant_id else None,
                )

            return None

        except Exception as e:
            logger.debug(f"MSAL SPA detection failed for {url}: {e}")
            return None

    async def _detect_okta_spa(self, url: str) -> Optional[ProviderMetadata]:
        """Detect Okta Auth JS SPA apps that do client-side auth."""
        try:
            response = await self.http_client.get(url)
            body = response.body or ""

            # If WAF-blocked, try curl_cffi
            if (
                response.status_code == 403
                and ("cloudflare" in body.lower() or "blocked" in body.lower())
            ):
                try:
                    from curl_cffi import requests as cffi_requests
                    loop = asyncio.get_event_loop()
                    cffi_resp = await loop.run_in_executor(
                        None,
                        lambda: cffi_requests.get(
                            url, impersonate="chrome",
                            allow_redirects=True, timeout=15, verify=False,
                        ),
                    )
                    body = cffi_resp.text or ""
                except Exception:
                    return None
            elif not body:
                return None

            # Extract <script src="..."> URLs from HTML
            script_urls = re.findall(
                r'<script[^>]+src\s*=\s*["\']([^"\']+)["\']',
                body, re.IGNORECASE,
            )
            if not script_urls:
                return None

            parsed = urlparse(url)
            base_url = f"{parsed.scheme}://{parsed.netloc}"

            CDN_SKIP = [
                "jquery", "bootstrap", "angular.min", "react.production",
                "vue.min", "lodash", "moment.min", "d3.min",
                "cloudflareinsights", "beacon.min", "analytics",
                "gtag", "gtm", "google-analytics", "hotjar",
                # Okta CDN (login widget framework — not app code)
                "global.oktacdn.com", "ok1static.oktacdn.com", "ok2static.oktacdn.com",
            ]

            checked = 0
            for src in script_urls:
                if checked >= 5:
                    break
                src_lower = src.lower()
                if any(cdn in src_lower for cdn in CDN_SKIP):
                    continue
                if src.startswith("//"):
                    js_url = f"{parsed.scheme}:{src}"
                elif src.startswith("/"):
                    js_url = f"{base_url}{src}"
                elif not src.startswith("http"):
                    js_url = f"{base_url}/{src}"
                else:
                    js_url = src

                checked += 1
                try:
                    js_resp = await self.http_client.get(js_url)
                    js_text = js_resp.body or ""
                    if not js_text or len(js_text) < 100:
                        continue
                    js_text = js_text[:2 * 1024 * 1024]
                except Exception:
                    continue

                # Check for Okta Auth JS indicators
                okta_indicators = [
                    "@okta/okta-auth-js" in js_text,
                    "@okta/okta-react" in js_text or "@okta/okta-angular" in js_text or "@okta/okta-vue" in js_text,
                    "OktaAuth" in js_text,
                    "OktaSignIn" in js_text,
                    "okta-signin-widget" in js_text,
                    "oktaAuth" in js_text and "issuer" in js_text,
                ]
                if sum(okta_indicators) < 2:
                    continue

                logger.info(f"Okta Auth JS SPA detected in {js_url}")

                # Extract issuer from JS config
                issuer = None
                issuer_match = re.search(
                    r'issuer\s*[=:]\s*["\']?(https?://[^"\'}\s,]+\.(?:okta\.com|okta-emea\.com|oktapreview\.com|trexcloud\.com)[^"\'}\s,]*)["\']?',
                    js_text,
                )
                if issuer_match:
                    issuer = issuer_match.group(1).rstrip("/")

                # Extract client_id
                client_id = None
                cid_match = re.search(
                    r'clientId\s*[=:]\s*["\']([a-zA-Z0-9]{10,})["\']',
                    js_text,
                )
                if cid_match:
                    client_id = cid_match.group(1)

                # Extract org name from issuer
                okta_org = None
                if issuer:
                    org_match = re.search(r'https?://([^.]+)\.', issuer)
                    if org_match:
                        okta_org = org_match.group(1)

                # Build endpoints from issuer
                auth_endpoint = None
                token_endpoint = None
                if issuer:
                    auth_endpoint = f"{issuer}/v1/authorize"
                    token_endpoint = f"{issuer}/v1/token"

                return ProviderMetadata(
                    provider=AuthProvider.OKTA,
                    confidence=0.85,
                    client_id=client_id,
                    issuer=issuer,
                    authorization_endpoint=auth_endpoint,
                    token_endpoint=token_endpoint,
                    okta_org=okta_org,
                )

            return None

        except Exception as e:
            logger.debug(f"Okta SPA detection failed for {url}: {e}")
            return None

    async def _use_discovery_engine(self, url: str) -> Optional[ProviderMetadata]:
        """Use existing discovery engine to detect provider."""
        try:
            from .patterns import DetectionConfidence
            discovery = DiscoveryEngine()
            result = await discovery.discover_url(url)

            if not result or not result.detected:
                return None

            # Convert DetectionConfidence enum to float
            confidence_map = {
                DetectionConfidence.HIGH: 0.9,
                DetectionConfidence.MEDIUM: 0.7,
                DetectionConfidence.LOW: 0.4,
            }
            confidence = confidence_map.get(result.confidence, 0.5)

            # Map auth type to provider — DiscoveryEngine is Entra-focused,
            # so all detected types map to ENTRA_ID (except SAML → SAML2)
            auth_type_to_provider = {
                AuthenticationType.OAUTH2: AuthProvider.ENTRA_ID,
                AuthenticationType.OIDC: AuthProvider.ENTRA_ID,
                AuthenticationType.HYBRID: AuthProvider.ENTRA_ID,
                AuthenticationType.SAML: AuthProvider.SAML2,
            }

            provider = auth_type_to_provider.get(result.auth_type)
            if not provider:
                return None

            tenant_ids = getattr(result.evidence, 'tenant_ids', set())
            client_ids = getattr(result.evidence, 'client_ids', set())

            return ProviderMetadata(
                provider=provider,
                confidence=confidence,
                tenant_id=next(iter(tenant_ids)) if tenant_ids else None,
                client_id=next(iter(client_ids)) if client_ids else None,
            )

        except Exception as e:
            logger.debug(f"Discovery engine failed for {url}: {e}")
            return None
    
    async def close(self):
        """Close HTTP client."""
        await self.http_client.close()
