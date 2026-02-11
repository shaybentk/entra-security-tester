"""
Entra ID Discovery Engine Module

This module provides the main discovery engine for identifying Microsoft Entra ID
protected applications at scale using URL patterns, HTTP headers, and response analysis.
"""

import asyncio
import json
import logging
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional, Set, Any
from urllib.parse import urljoin, urlparse

from .patterns import (
    EntraIDPatterns,
    DetectionPattern,
    DetectionConfidence,
    AuthenticationType,
)
from .http_client import AsyncHTTPClient, HTTPResponse


logger = logging.getLogger(__name__)


@dataclass
class DetectionEvidence:
    """Evidence of Entra ID detection from various sources."""
    url_patterns: List[str] = field(default_factory=list)
    header_patterns: List[str] = field(default_factory=list)
    body_patterns: List[str] = field(default_factory=list)
    tenant_ids: Set[str] = field(default_factory=set)
    client_ids: Set[str] = field(default_factory=set)
    endpoints: Dict[str, str] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to JSON-serializable dict."""
        return {
            "url_patterns": self.url_patterns,
            "header_patterns": self.header_patterns,
            "body_patterns": self.body_patterns,
            "tenant_ids": list(self.tenant_ids),
            "client_ids": list(self.client_ids),
            "endpoints": self.endpoints,
        }


@dataclass
class DiscoveryResult:
    """Result of Entra ID discovery for a single target."""
    url: str
    detected: bool
    confidence: DetectionConfidence
    auth_type: AuthenticationType
    evidence: DetectionEvidence
    http_status: int
    redirect_url: Optional[str] = None
    error: Optional[str] = None
    scan_timestamp: datetime = field(default_factory=datetime.utcnow)
    response_time_ms: float = 0.0
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to JSON-serializable dict."""
        return {
            "url": self.url,
            "detected": self.detected,
            "confidence": self.confidence.value if self.detected else None,
            "auth_type": self.auth_type.value,
            "evidence": self.evidence.to_dict(),
            "http_status": self.http_status,
            "redirect_url": self.redirect_url,
            "error": self.error,
            "scan_timestamp": self.scan_timestamp.isoformat(),
            "response_time_ms": self.response_time_ms,
        }


@dataclass
class DiscoverySummary:
    """Summary of discovery scan across multiple targets."""
    total_scanned: int = 0
    total_detected: int = 0
    high_confidence: int = 0
    medium_confidence: int = 0
    low_confidence: int = 0
    errors: int = 0
    auth_types: Dict[str, int] = field(default_factory=dict)
    unique_tenants: Set[str] = field(default_factory=set)
    unique_clients: Set[str] = field(default_factory=set)
    scan_duration_seconds: float = 0.0
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to JSON-serializable dict."""
        return {
            "total_scanned": self.total_scanned,
            "total_detected": self.total_detected,
            "high_confidence": self.high_confidence,
            "medium_confidence": self.medium_confidence,
            "low_confidence": self.low_confidence,
            "errors": self.errors,
            "auth_types": self.auth_types,
            "unique_tenants": list(self.unique_tenants),
            "unique_clients": list(self.unique_clients),
            "scan_duration_seconds": self.scan_duration_seconds,
            "detection_rate": f"{(self.total_detected / self.total_scanned * 100) if self.total_scanned > 0 else 0:.2f}%",
        }


class DiscoveryEngine:
    """
    Main discovery engine for identifying Entra ID protected applications.
    
    Features:
    - Single URL and bulk URL scanning
    - Multi-path probing (/.well-known/openid-configuration, etc.)
    - Pattern-based detection (URL, headers, body)
    - Metadata extraction (tenant IDs, client IDs, endpoints)
    - Concurrent scanning with rate limiting
    - JSON export of results
    """
    
    def __init__(
        self,
        rate_limit: float = 10.0,
        timeout: float = 30.0,
        max_retries: int = 3,
        verify_ssl: bool = True,
        user_agent: Optional[str] = None,
        probe_paths: bool = True,
    ):
        """
        Initialize discovery engine.
        
        Args:
            rate_limit: Maximum requests per second
            timeout: Request timeout in seconds
            max_retries: Maximum retry attempts per request
            verify_ssl: Whether to verify SSL certificates
            user_agent: Custom user agent string
            probe_paths: Whether to probe common authentication paths
        """
        self.http_client = AsyncHTTPClient(
            rate_limit=rate_limit,
            timeout=timeout,
            max_retries=max_retries,
            verify_ssl=verify_ssl,
            user_agent=user_agent,
        )
        self.probe_paths = probe_paths
        self.results: List[DiscoveryResult] = []
    
    async def __aenter__(self):
        """Async context manager entry."""
        await self.http_client.start_session()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        await self.http_client.close_session()
    
    def _analyze_response(self, response: HTTPResponse) -> DetectionEvidence:
        """
        Analyze HTTP response for Entra ID indicators.
        
        Args:
            response: HTTP response to analyze
            
        Returns:
            Detection evidence gathered from response
        """
        evidence = DetectionEvidence()
        
        # Check URL patterns
        url_matches = EntraIDPatterns.match_url_pattern(response.url)
        evidence.url_patterns = [p.description for p in url_matches]
        
        # Check header patterns
        for header_name, header_value in response.headers.items():
            header_matches = EntraIDPatterns.match_header_pattern(header_name, header_value)
            evidence.header_patterns.extend([p.description for p in header_matches])
        
        # Check redirect URL patterns
        if response.redirect_url:
            redirect_matches = EntraIDPatterns.match_url_pattern(response.redirect_url)
            evidence.url_patterns.extend([f"Redirect: {p.description}" for p in redirect_matches])
        
        # Check body patterns (only for successful responses with content)
        if response.is_success() and response.body:
            body_matches = EntraIDPatterns.match_body_pattern(response.body)
            evidence.body_patterns = [p.description for p in body_matches]
            
            # Extract tenant IDs
            evidence.tenant_ids = EntraIDPatterns.extract_tenant_id(response.body)
            
            # Extract client IDs
            evidence.client_ids = EntraIDPatterns.extract_client_id(response.body)
            
            # Extract endpoints
            evidence.endpoints = EntraIDPatterns.extract_endpoints(response.body)
        
        return evidence
    
    def _determine_confidence(self, evidence: DetectionEvidence) -> DetectionConfidence:
        """
        Determine detection confidence based on evidence.
        
        Args:
            evidence: Detection evidence
            
        Returns:
            Confidence level
        """
        # High confidence indicators
        high_confidence_indicators = [
            len(evidence.tenant_ids) > 0,
            len(evidence.endpoints) > 0,
            any("openid-configuration" in p.lower() for p in evidence.url_patterns),
            any("Microsoft" in p for p in evidence.header_patterns),
        ]
        
        # Medium confidence indicators
        medium_confidence_indicators = [
            len(evidence.body_patterns) > 0,
            len(evidence.header_patterns) > 0,
            len(evidence.client_ids) > 0,
        ]
        
        # Low confidence indicators
        low_confidence_indicators = [
            len(evidence.url_patterns) > 0,
        ]
        
        if sum(high_confidence_indicators) >= 1:
            return DetectionConfidence.HIGH
        elif sum(medium_confidence_indicators) >= 2:
            return DetectionConfidence.MEDIUM
        elif sum(low_confidence_indicators) >= 1 or sum(medium_confidence_indicators) >= 1:
            return DetectionConfidence.LOW
        else:
            return DetectionConfidence.LOW
    
    def _determine_auth_type(self, evidence: DetectionEvidence) -> AuthenticationType:
        """
        Determine authentication type based on evidence.
        
        Args:
            evidence: Detection evidence
            
        Returns:
            Authentication type
        """
        # Check for OIDC indicators
        oidc_indicators = [
            "openid-configuration" in " ".join(evidence.url_patterns).lower(),
            "authorization_endpoint" in evidence.endpoints,
            any("oidc" in p.lower() for p in evidence.body_patterns),
        ]
        
        # Check for SAML indicators
        saml_indicators = [
            "saml" in " ".join(evidence.url_patterns).lower(),
            any("saml" in p.lower() for p in evidence.body_patterns),
        ]
        
        # Check for OAuth indicators
        oauth_indicators = [
            "oauth" in " ".join(evidence.url_patterns).lower(),
            any("oauth" in p.lower() for p in evidence.body_patterns),
            "token_endpoint" in evidence.endpoints,
        ]
        
        if sum(oidc_indicators) >= 1:
            return AuthenticationType.OIDC
        elif sum(saml_indicators) >= 1:
            return AuthenticationType.SAML
        elif sum(oauth_indicators) >= 1:
            return AuthenticationType.OAUTH2
        else:
            return AuthenticationType.UNKNOWN
    
    async def discover_url(self, url: str) -> DiscoveryResult:
        """
        Discover Entra ID authentication for a single URL.
        
        Args:
            url: Target URL to scan
            
        Returns:
            Discovery result with detection evidence
        """
        logger.info(f"Scanning URL: {url}")
        
        # Normalize URL
        parsed = urlparse(url)
        if not parsed.scheme:
            url = f"https://{url}"
        
        base_url = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme else f"https://{url}"

        # Build path-aware base URL: if user gave /nidp, probe /nidp/saml2/metadata too
        path_base_url = url.rstrip("/") if parsed.path and parsed.path != "/" else None

        all_evidence = DetectionEvidence()

        # Scan the main URL
        response = await self.http_client.get(url)
        main_evidence = self._analyze_response(response)

        # Merge evidence
        all_evidence.url_patterns.extend(main_evidence.url_patterns)
        all_evidence.header_patterns.extend(main_evidence.header_patterns)
        all_evidence.body_patterns.extend(main_evidence.body_patterns)
        all_evidence.tenant_ids.update(main_evidence.tenant_ids)
        all_evidence.client_ids.update(main_evidence.client_ids)
        all_evidence.endpoints.update(main_evidence.endpoints)

        # Probe common authentication paths
        if self.probe_paths:
            probe_paths = EntraIDPatterns.get_probe_paths()
            # Probe at root: https://host/saml2/metadata
            probe_urls = [urljoin(base_url, path) for path in probe_paths]
            # Also probe under the user-supplied path: https://host/nidp/saml2/metadata
            if path_base_url and path_base_url != base_url:
                for path in probe_paths:
                    probe_urls.append(path_base_url + path)
            
            # Probe with limited concurrency
            probe_responses = await self.http_client.batch_get(probe_urls, concurrency=5)
            
            for probe_response in probe_responses:
                if probe_response.is_success() or probe_response.is_redirect():
                    probe_evidence = self._analyze_response(probe_response)
                    
                    all_evidence.url_patterns.extend(probe_evidence.url_patterns)
                    all_evidence.header_patterns.extend(probe_evidence.header_patterns)
                    all_evidence.body_patterns.extend(probe_evidence.body_patterns)
                    all_evidence.tenant_ids.update(probe_evidence.tenant_ids)
                    all_evidence.client_ids.update(probe_evidence.client_ids)
                    all_evidence.endpoints.update(probe_evidence.endpoints)
        
        # Determine if Entra ID was detected
        detected = (
            len(all_evidence.url_patterns) > 0 or
            len(all_evidence.header_patterns) > 0 or
            len(all_evidence.body_patterns) > 0 or
            len(all_evidence.tenant_ids) > 0 or
            len(all_evidence.endpoints) > 0
        )
        
        # Determine confidence and auth type
        confidence = self._determine_confidence(all_evidence) if detected else DetectionConfidence.LOW
        auth_type = self._determine_auth_type(all_evidence) if detected else AuthenticationType.UNKNOWN
        
        result = DiscoveryResult(
            url=url,
            detected=detected,
            confidence=confidence,
            auth_type=auth_type,
            evidence=all_evidence,
            http_status=response.status_code,
            redirect_url=response.redirect_url,
            error=response.error,
            response_time_ms=response.elapsed_ms,
        )
        
        self.results.append(result)
        
        if detected:
            logger.info(f"✓ Entra ID detected at {url} (confidence: {confidence.value}, type: {auth_type.value})")
        else:
            logger.info(f"✗ No Entra ID detected at {url}")
        
        return result
    
    async def discover_bulk(self, urls: List[str], concurrency: int = 10) -> List[DiscoveryResult]:
        """
        Discover Entra ID authentication for multiple URLs concurrently.
        
        Args:
            urls: List of target URLs
            concurrency: Maximum concurrent scans
            
        Returns:
            List of discovery results
        """
        logger.info(f"Starting bulk scan of {len(urls)} URLs with concurrency={concurrency}")
        
        semaphore = asyncio.Semaphore(concurrency)
        
        async def scan_with_semaphore(url: str) -> DiscoveryResult:
            async with semaphore:
                return await self.discover_url(url)
        
        tasks = [scan_with_semaphore(url) for url in urls]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Handle exceptions
        final_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error(f"Exception scanning {urls[i]}: {result}")
                # Create error result
                error_result = DiscoveryResult(
                    url=urls[i],
                    detected=False,
                    confidence=DetectionConfidence.LOW,
                    auth_type=AuthenticationType.UNKNOWN,
                    evidence=DetectionEvidence(),
                    http_status=0,
                    error=str(result),
                )
                final_results.append(error_result)
            else:
                final_results.append(result)
        
        logger.info(f"Bulk scan complete. Detected: {sum(1 for r in final_results if r.detected)}/{len(urls)}")
        
        return final_results
    
    async def discover_from_file(
        self,
        file_path: str,
        concurrency: int = 10,
    ) -> List[DiscoveryResult]:
        """
        Discover Entra ID authentication for URLs listed in a file.
        
        Args:
            file_path: Path to file containing URLs (one per line)
            concurrency: Maximum concurrent scans
            
        Returns:
            List of discovery results
        """
        logger.info(f"Loading URLs from file: {file_path}")
        
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        
        # Read URLs from file
        urls = []
        with path.open('r') as f:
            for line in f:
                line = line.strip()
                # Skip empty lines and comments
                if line and not line.startswith('#'):
                    urls.append(line)
        
        logger.info(f"Loaded {len(urls)} URLs from file")
        
        return await self.discover_bulk(urls, concurrency=concurrency)
    
    def generate_summary(self, results: Optional[List[DiscoveryResult]] = None) -> DiscoverySummary:
        """
        Generate summary statistics for discovery results.
        
        Args:
            results: List of results to summarize (defaults to all results)
            
        Returns:
            Summary statistics
        """
        results = results or self.results
        
        summary = DiscoverySummary()
        summary.total_scanned = len(results)
        summary.total_detected = sum(1 for r in results if r.detected)
        summary.errors = sum(1 for r in results if r.error)
        
        # Count by confidence
        for result in results:
            if not result.detected:
                continue
            
            if result.confidence == DetectionConfidence.HIGH:
                summary.high_confidence += 1
            elif result.confidence == DetectionConfidence.MEDIUM:
                summary.medium_confidence += 1
            elif result.confidence == DetectionConfidence.LOW:
                summary.low_confidence += 1
        
        # Count by auth type
        auth_type_counts: Dict[str, int] = {}
        for result in results:
            if result.detected:
                auth_type = result.auth_type.value
                auth_type_counts[auth_type] = auth_type_counts.get(auth_type, 0) + 1
        summary.auth_types = auth_type_counts
        
        # Collect unique tenants and clients
        for result in results:
            summary.unique_tenants.update(result.evidence.tenant_ids)
            summary.unique_clients.update(result.evidence.client_ids)
        
        return summary
    
    def export_json(
        self,
        output_path: str,
        results: Optional[List[DiscoveryResult]] = None,
        include_summary: bool = True,
    ) -> None:
        """
        Export discovery results to JSON file.
        
        Args:
            output_path: Path to output JSON file
            results: List of results to export (defaults to all results)
            include_summary: Whether to include summary statistics
        """
        results = results or self.results
        
        output_data = {
            "results": [r.to_dict() for r in results],
        }
        
        if include_summary:
            summary = self.generate_summary(results)
            output_data["summary"] = summary.to_dict()
        
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        
        with path.open('w') as f:
            json.dump(output_data, f, indent=2, default=str)
        
        logger.info(f"Results exported to {output_path}")
    
    def clear_results(self) -> None:
        """Clear all stored results."""
        self.results.clear()
