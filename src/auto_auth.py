"""
Automatic Authentication Module

This module automatically attempts multiple authentication methods to obtain
access tokens from various OAuth/OIDC providers without manual intervention.

Supported Methods:
- Client Credentials Flow (app_id + secret)
- Device Code Flow (user clicks link)
- Browser Cookie Extraction (Chrome/Firefox/Edge)
- ROPC Flow (username + password)
- Interactive Browser (automated)
- Token Cache (previously obtained tokens)

Author: Security Testing Framework
License: MIT
"""

import asyncio
import base64
import json
import logging
import os
import platform
import sqlite3
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from urllib.parse import urlencode, parse_qs, urlparse

import httpx

from .provider_detector import ProviderMetadata, AuthProvider
from .http_client import AsyncHTTPClient


logger = logging.getLogger(__name__)


class AuthMethod(Enum):
    """Authentication methods."""
    CACHE = "cache"
    CLIENT_CREDENTIALS = "client_credentials"
    DEVICE_CODE = "device_code"
    BROWSER_COOKIE = "browser_cookie"
    ROPC = "ropc"
    INTERACTIVE_BROWSER = "interactive_browser"
    MANUAL = "manual"


@dataclass
class AuthCredentials:
    """Authentication credentials."""
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    tenant_id: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    scope: str = "openid profile email"
    
    def has_client_credentials(self) -> bool:
        """Check if client credentials are available."""
        return bool(self.client_id and self.client_secret)
    
    def has_user_credentials(self) -> bool:
        """Check if user credentials are available."""
        return bool(self.username and self.password)


@dataclass
class AuthToken:
    """Authentication token result."""
    access_token: str
    token_type: str = "Bearer"
    expires_in: int = 3600
    refresh_token: Optional[str] = None
    id_token: Optional[str] = None
    scope: Optional[str] = None
    
    # Metadata
    method: Optional[AuthMethod] = None
    obtained_at: datetime = field(default_factory=datetime.utcnow)
    
    def is_expired(self) -> bool:
        """Check if token is expired."""
        expiry_time = self.obtained_at + timedelta(seconds=self.expires_in)
        return datetime.utcnow() > expiry_time - timedelta(minutes=5)  # 5 min buffer
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to JSON-serializable dict."""
        return {
            "access_token": self.access_token,
            "token_type": self.token_type,
            "expires_in": self.expires_in,
            "refresh_token": self.refresh_token,
            "id_token": self.id_token,
            "scope": self.scope,
            "method": self.method.value if self.method else None,
            "obtained_at": self.obtained_at.isoformat(),
        }


class TokenCache:
    """Token cache for storing and retrieving tokens."""
    
    def __init__(self, cache_dir: Optional[Path] = None):
        """
        Initialize token cache.
        
        Args:
            cache_dir: Directory for token cache (default: ~/.entra-sec-test/cache)
        """
        if cache_dir is None:
            cache_dir = Path.home() / ".entra-sec-test" / "cache"
        
        self.cache_dir = cache_dir
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.cache_file = self.cache_dir / "tokens.json"
    
    def get(self, key: str) -> Optional[AuthToken]:
        """Get token from cache."""
        if not self.cache_file.exists():
            return None
        
        try:
            with open(self.cache_file, "r") as f:
                cache_data = json.load(f)
            
            token_data = cache_data.get(key)
            if not token_data:
                return None
            
            # Reconstruct token
            token = AuthToken(
                access_token=token_data["access_token"],
                token_type=token_data.get("token_type", "Bearer"),
                expires_in=token_data.get("expires_in", 3600),
                refresh_token=token_data.get("refresh_token"),
                id_token=token_data.get("id_token"),
                scope=token_data.get("scope"),
                method=AuthMethod(token_data["method"]) if token_data.get("method") else None,
                obtained_at=datetime.fromisoformat(token_data["obtained_at"]),
            )
            
            # Check if expired
            if token.is_expired():
                logger.debug(f"Cached token for {key} is expired")
                return None
            
            return token
            
        except Exception as e:
            logger.debug(f"Failed to load token from cache: {e}")
            return None
    
    def set(self, key: str, token: AuthToken):
        """Save token to cache."""
        try:
            cache_data = {}
            if self.cache_file.exists():
                with open(self.cache_file, "r") as f:
                    cache_data = json.load(f)
            
            cache_data[key] = token.to_dict()
            
            with open(self.cache_file, "w") as f:
                json.dump(cache_data, f, indent=2)
                
        except Exception as e:
            logger.warning(f"Failed to save token to cache: {e}")


class AutoAuthenticator:
    """
    Automatic authenticator that tries multiple methods.

    Attempts authentication using various methods in order of likelihood
    until a token is successfully obtained.
    """

    # Well-known Azure public client IDs that can be used for device-code / ROPC
    # flows without registering a custom app.  These are Microsoft first-party
    # application IDs that accept delegated user tokens.
    WELL_KNOWN_PUBLIC_CLIENTS = [
        {
            "client_id": "04b07795-ee38-4a98-8d2c-f1d7b9c011a7",
            "name": "Azure CLI",
            "scope": "openid profile email offline_access",
        },
        {
            "client_id": "1950a258-227b-4e31-a9cf-717495945fc2",
            "name": "Microsoft Azure PowerShell",
            "scope": "openid profile email offline_access",
        },
        {
            "client_id": "d3590ed6-52b3-4102-aeff-aad2292ab01c",
            "name": "Microsoft Office",
            "scope": "openid profile email offline_access",
        },
        {
            "client_id": "1fec8e78-bce4-4aaf-ab1b-5451cc387264",
            "name": "Microsoft Teams",
            "scope": "openid profile email offline_access",
        },
        {
            "client_id": "00000002-0000-0ff1-ce00-000000000000",
            "name": "Office 365 Exchange Online",
            "scope": "openid profile email",
        },
    ]

    def __init__(
        self,
        credentials: Optional[AuthCredentials] = None,
        cache_dir: Optional[Path] = None,
        http_client: Optional[AsyncHTTPClient] = None,
        interactive: bool = True,
    ):
        """
        Initialize auto authenticator.
        
        Args:
            credentials: Optional credentials for authentication
            cache_dir: Directory for token cache
            http_client: Optional HTTP client
            interactive: Allow interactive authentication methods
        """
        self.credentials = credentials or AuthCredentials()
        self.cache = TokenCache(cache_dir)
        self.http_client = http_client or AsyncHTTPClient(rate_limit=5.0)
        self.interactive = interactive
    
    async def authenticate(
        self,
        provider_metadata: ProviderMetadata,
        url: str,
    ) -> Optional[AuthToken]:
        """
        Attempt to authenticate using all available methods.
        
        Args:
            provider_metadata: Provider metadata from detection
            url: Target URL for cache key
            
        Returns:
            AuthToken if successful, None otherwise
        """
        logger.info("Starting automatic authentication")
        
        # Generate cache key
        cache_key = self._generate_cache_key(provider_metadata, url)
        
        # Method 1: Check cache
        logger.info("Method 1/6: Checking token cache...")
        token = self.cache.get(cache_key)
        if token:
            logger.info("✅ Found valid cached token")
            return token
        
        # Method 2: Client credentials flow
        if self.credentials.has_client_credentials():
            logger.info("Method 2/6: Trying client credentials flow...")
            token = await self._try_client_credentials(provider_metadata)
            if token:
                logger.info("✅ Client credentials flow successful")
                self.cache.set(cache_key, token)
                return token
        else:
            logger.info("Method 2/6: Client credentials not provided, skipping")
        
        # Method 3: Device code flow
        logger.info("Method 3/6: Trying device code flow...")
        token = await self._try_device_code(provider_metadata)
        if token:
            logger.info("✅ Device code flow successful")
            self.cache.set(cache_key, token)
            return token
        
        # Method 4: Browser cookie extraction
        logger.info("Method 4/6: Trying browser cookie extraction...")
        token = await self._try_browser_cookies(provider_metadata, url)
        if token:
            logger.info("✅ Browser cookie extraction successful")
            self.cache.set(cache_key, token)
            return token
        
        # Method 5: ROPC flow (if credentials provided)
        if self.credentials.has_user_credentials():
            logger.info("Method 5/7: Trying ROPC flow...")
            token = await self._try_ropc(provider_metadata)
            if token:
                logger.info("✅ ROPC flow successful")
                self.cache.set(cache_key, token)
                return token
        else:
            logger.info("Method 5/7: User credentials not provided, skipping ROPC")

        # Method 6: Try well-known Azure public client IDs (device code flow)
        # This allows the scanner to attempt auth without any user-provided credentials
        if provider_metadata.token_endpoint and provider_metadata.device_authorization_endpoint:
            logger.info("Method 6/7: Trying well-known Azure public client IDs...")
            for pub_client in self.WELL_KNOWN_PUBLIC_CLIENTS:
                logger.info(f"  Trying {pub_client['name']} ({pub_client['client_id'][:8]}...)...")
                try:
                    # Temporarily override client_id and scope for device code attempt
                    saved_client_id = self.credentials.client_id
                    saved_scope = self.credentials.scope
                    self.credentials.client_id = pub_client["client_id"]
                    self.credentials.scope = pub_client["scope"]

                    token = await self._try_device_code(provider_metadata)

                    # Restore original credentials
                    self.credentials.client_id = saved_client_id
                    self.credentials.scope = saved_scope

                    if token:
                        logger.info(f"✅ Auth via {pub_client['name']} successful")
                        self.cache.set(cache_key, token)
                        return token
                except Exception as e:
                    logger.debug(f"  {pub_client['name']} failed: {e}")
                    self.credentials.client_id = saved_client_id
                    self.credentials.scope = saved_scope
        else:
            logger.info("Method 6/7: No device code endpoint, skipping public client IDs")

        # Method 7: Interactive browser (if allowed)
        if self.interactive:
            logger.info("Method 7/7: Trying interactive browser...")
            token = await self._try_interactive_browser(provider_metadata)
            if token:
                logger.info("✅ Interactive browser successful")
                self.cache.set(cache_key, token)
                return token
        else:
            logger.info("Method 7/7: Interactive mode disabled, skipping")

        # All methods failed
        logger.warning("❌ All authentication methods failed")
        return None
    
    def _generate_cache_key(self, metadata: ProviderMetadata, url: str) -> str:
        """Generate cache key for token."""
        parts = []
        
        if metadata.tenant_id:
            parts.append(metadata.tenant_id)
        elif metadata.issuer:
            parts.append(metadata.issuer)
        
        if self.credentials.client_id or metadata.client_id:
            parts.append(self.credentials.client_id or metadata.client_id)
        
        if not parts:
            parts.append(urlparse(url).netloc)
        
        return ":".join(parts)
    
    async def _try_client_credentials(
        self,
        metadata: ProviderMetadata
    ) -> Optional[AuthToken]:
        """Try client credentials flow."""
        try:
            if not metadata.token_endpoint:
                logger.debug("No token endpoint available")
                return None
            
            data = {
                "client_id": self.credentials.client_id,
                "client_secret": self.credentials.client_secret,
                "grant_type": "client_credentials",
                "scope": self.credentials.scope,
            }
            
            async with httpx.AsyncClient(verify=False, timeout=30.0) as client:
                response = await client.post(
                    metadata.token_endpoint,
                    data=data,
                    timeout=30.0
                )
                
                if response.status_code == 200:
                    token_data = response.json()
                    return AuthToken(
                        access_token=token_data["access_token"],
                        token_type=token_data.get("token_type", "Bearer"),
                        expires_in=token_data.get("expires_in", 3600),
                        refresh_token=token_data.get("refresh_token"),
                        id_token=token_data.get("id_token"),
                        scope=token_data.get("scope"),
                        method=AuthMethod.CLIENT_CREDENTIALS,
                    )
                else:
                    logger.debug(f"Client credentials failed: {response.status_code}")
                    return None
                    
        except Exception as e:
            logger.debug(f"Client credentials flow error: {e}")
            return None
    
    async def _try_device_code(
        self,
        metadata: ProviderMetadata
    ) -> Optional[AuthToken]:
        """Try device code flow."""
        try:
            if not metadata.device_authorization_endpoint or not metadata.token_endpoint:
                logger.debug("Device code endpoints not available")
                return None
            
            client_id = self.credentials.client_id or metadata.client_id
            if not client_id:
                logger.debug("No client_id available for device code flow")
                return None
            
            # Request device code
            data = {
                "client_id": client_id,
                "scope": self.credentials.scope,
            }
            
            async with httpx.AsyncClient(verify=False, timeout=30.0) as client:
                response = await client.post(
                    metadata.device_authorization_endpoint,
                    data=data,
                    timeout=30.0
                )
                
                if response.status_code != 200:
                    logger.debug(f"Device code request failed: {response.status_code}")
                    return None
                
                device_data = response.json()
                
                # Display instructions to user
                print("\n" + "="*70)
                print("📱 DEVICE CODE AUTHENTICATION")
                print("="*70)
                print(f"\n1. Open this URL: {device_data['verification_uri']}")
                print(f"2. Enter this code: {device_data['user_code']}")
                print(f"\nWaiting for authentication (expires in {device_data.get('expires_in', 900)} seconds)...")
                print("="*70 + "\n")
                
                # Poll for token
                device_code = device_data["device_code"]
                interval = device_data.get("interval", 5)
                expires_in = device_data.get("expires_in", 900)
                
                start_time = time.time()
                while time.time() - start_time < expires_in:
                    await asyncio.sleep(interval)
                    
                    token_data = {
                        "client_id": client_id,
                        "device_code": device_code,
                        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    }
                    
                    token_response = await client.post(
                        metadata.token_endpoint,
                        data=token_data,
                        timeout=30.0
                    )
                    
                    if token_response.status_code == 200:
                        token_result = token_response.json()
                        print("✅ Authentication successful!\n")
                        return AuthToken(
                            access_token=token_result["access_token"],
                            token_type=token_result.get("token_type", "Bearer"),
                            expires_in=token_result.get("expires_in", 3600),
                            refresh_token=token_result.get("refresh_token"),
                            id_token=token_result.get("id_token"),
                            scope=token_result.get("scope"),
                            method=AuthMethod.DEVICE_CODE,
                        )
                    
                    error = token_response.json().get("error")
                    if error and error != "authorization_pending":
                        logger.debug(f"Device code error: {error}")
                        break
                
                logger.debug("Device code flow timed out")
                return None
                
        except Exception as e:
            logger.debug(f"Device code flow error: {e}")
            return None
    
    async def _try_browser_cookies(
        self,
        metadata: ProviderMetadata,
        url: str
    ) -> Optional[AuthToken]:
        """Try extracting tokens from browser cookies."""
        try:
            # Try each browser
            for browser in ["chrome", "firefox", "edge"]:
                token = await self._extract_from_browser(browser, metadata, url)
                if token:
                    return token
            
            return None
            
        except Exception as e:
            logger.debug(f"Browser cookie extraction error: {e}")
            return None
    
    async def _extract_from_browser(
        self,
        browser: str,
        metadata: ProviderMetadata,
        url: str
    ) -> Optional[AuthToken]:
        """Extract token from specific browser."""
        try:
            # Get browser cookie directory
            cookie_db = self._get_browser_cookie_db(browser)
            if not cookie_db or not cookie_db.exists():
                return None
            
            # Extract cookies from database
            cookies = self._read_cookies_from_db(cookie_db, urlparse(url).netloc)
            if not cookies:
                return None
            
            # Look for authentication cookies
            # This is a simplified version - real implementation would need
            # to reconstruct session and extract token
            logger.debug(f"Found {len(cookies)} cookies in {browser}, but token extraction not yet implemented")
            return None
            
        except Exception as e:
            logger.debug(f"Browser {browser} cookie extraction failed: {e}")
            return None
    
    def _get_browser_cookie_db(self, browser: str) -> Optional[Path]:
        """Get path to browser cookie database."""
        system = platform.system()
        home = Path.home()
        
        paths = {
            "chrome": {
                "Windows": home / "AppData/Local/Google/Chrome/User Data/Default/Cookies",
                "Darwin": home / "Library/Application Support/Google/Chrome/Default/Cookies",
                "Linux": home / ".config/google-chrome/Default/Cookies",
            },
            "firefox": {
                "Windows": home / "AppData/Roaming/Mozilla/Firefox/Profiles",
                "Darwin": home / "Library/Application Support/Firefox/Profiles",
                "Linux": home / ".mozilla/firefox",
            },
            "edge": {
                "Windows": home / "AppData/Local/Microsoft/Edge/User Data/Default/Cookies",
                "Darwin": home / "Library/Application Support/Microsoft Edge/Default/Cookies",
                "Linux": home / ".config/microsoft-edge/Default/Cookies",
            },
        }
        
        browser_paths = paths.get(browser, {})
        cookie_path = browser_paths.get(system)
        
        return cookie_path if cookie_path and cookie_path.exists() else None
    
    def _read_cookies_from_db(self, db_path: Path, domain: str) -> List[Dict[str, str]]:
        """Read cookies from SQLite database."""
        try:
            # Copy database to avoid locks
            import tempfile
            import shutil
            
            with tempfile.NamedTemporaryFile(delete=False) as tmp:
                shutil.copy2(db_path, tmp.name)
                tmp_path = tmp.name
            
            conn = sqlite3.connect(tmp_path)
            cursor = conn.cursor()
            
            cursor.execute(
                "SELECT name, value, host_key FROM cookies WHERE host_key LIKE ?",
                (f"%{domain}%",)
            )
            
            cookies = [
                {"name": row[0], "value": row[1], "domain": row[2]}
                for row in cursor.fetchall()
            ]
            
            conn.close()
            os.unlink(tmp_path)
            
            return cookies
            
        except Exception as e:
            logger.debug(f"Failed to read cookies from database: {e}")
            return []
    
    async def _try_ropc(self, metadata: ProviderMetadata) -> Optional[AuthToken]:
        """Try Resource Owner Password Credentials flow."""
        try:
            if not metadata.token_endpoint:
                logger.debug("No token endpoint available for ROPC")
                return None
            
            client_id = self.credentials.client_id or metadata.client_id
            if not client_id:
                logger.debug("No client_id available for ROPC")
                return None
            
            data = {
                "client_id": client_id,
                "grant_type": "password",
                "username": self.credentials.username,
                "password": self.credentials.password,
                "scope": self.credentials.scope,
            }
            
            if self.credentials.client_secret:
                data["client_secret"] = self.credentials.client_secret
            
            async with httpx.AsyncClient(verify=False, timeout=30.0) as client:
                response = await client.post(
                    metadata.token_endpoint,
                    data=data,
                    timeout=30.0
                )
                
                if response.status_code == 200:
                    token_data = response.json()
                    return AuthToken(
                        access_token=token_data["access_token"],
                        token_type=token_data.get("token_type", "Bearer"),
                        expires_in=token_data.get("expires_in", 3600),
                        refresh_token=token_data.get("refresh_token"),
                        id_token=token_data.get("id_token"),
                        scope=token_data.get("scope"),
                        method=AuthMethod.ROPC,
                    )
                else:
                    logger.debug(f"ROPC failed: {response.status_code}")
                    return None
                    
        except Exception as e:
            logger.debug(f"ROPC flow error: {e}")
            return None
    
    async def _try_interactive_browser(
        self,
        metadata: ProviderMetadata
    ) -> Optional[AuthToken]:
        """Try interactive browser authentication (requires Selenium/Playwright)."""
        try:
            # This would require Selenium or Playwright
            # For now, just show manual instructions
            logger.info("Interactive browser automation not yet implemented")
            logger.info("Falling back to manual authentication...")
            
            return await self._manual_auth(metadata)
            
        except Exception as e:
            logger.debug(f"Interactive browser error: {e}")
            return None
    
    async def _manual_auth(self, metadata: ProviderMetadata) -> Optional[AuthToken]:
        """Manual authentication fallback."""
        try:
            client_id = self.credentials.client_id or metadata.client_id
            if not client_id or not metadata.authorization_endpoint:
                logger.warning("Cannot provide manual auth URL - missing client_id or authorization endpoint")
                return None
            
            # Build authorization URL
            params = {
                "client_id": client_id,
                "response_type": "code",
                "redirect_uri": "http://localhost:8080/callback",
                "scope": self.credentials.scope,
                "state": base64.b64encode(os.urandom(32)).decode(),
            }
            
            auth_url = f"{metadata.authorization_endpoint}?{urlencode(params)}"
            
            print("\n" + "="*70)
            print("🔐 MANUAL AUTHENTICATION REQUIRED")
            print("="*70)
            print("\n1. Open this URL in your browser:")
            print(f"\n   {auth_url}")
            print("\n2. Complete the authentication")
            print("3. Copy the full redirect URL after authentication")
            print("4. Paste it below")
            print("\n" + "="*70 + "\n")
            
            redirect_url = input("Enter the redirect URL: ").strip()
            
            # Extract authorization code
            parsed = urlparse(redirect_url)
            params = parse_qs(parsed.query)
            code = params.get("code", [None])[0]
            
            if not code:
                logger.warning("No authorization code found in redirect URL")
                return None
            
            # Exchange code for token
            if not metadata.token_endpoint:
                logger.warning("No token endpoint available")
                return None
            
            token_data = {
                "client_id": client_id,
                "code": code,
                "grant_type": "authorization_code",
                "redirect_uri": "http://localhost:8080/callback",
            }
            
            if self.credentials.client_secret:
                token_data["client_secret"] = self.credentials.client_secret
            
            async with httpx.AsyncClient(verify=False, timeout=30.0) as client:
                response = await client.post(
                    metadata.token_endpoint,
                    data=token_data,
                    timeout=30.0
                )
                
                if response.status_code == 200:
                    result = response.json()
                    print("\n✅ Authentication successful!\n")
                    return AuthToken(
                        access_token=result["access_token"],
                        token_type=result.get("token_type", "Bearer"),
                        expires_in=result.get("expires_in", 3600),
                        refresh_token=result.get("refresh_token"),
                        id_token=result.get("id_token"),
                        scope=result.get("scope"),
                        method=AuthMethod.MANUAL,
                    )
                else:
                    logger.warning(f"Token exchange failed: {response.status_code}")
                    return None
                    
        except KeyboardInterrupt:
            logger.info("\nAuthentication cancelled by user")
            return None
        except Exception as e:
            logger.debug(f"Manual auth error: {e}")
            return None
    
    async def close(self):
        """Close HTTP client."""
        await self.http_client.close()
