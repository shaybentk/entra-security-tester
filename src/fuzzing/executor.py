"""
Fuzzing Executor for Entra ID Security Testing

This module executes fuzzing payloads against target applications
and collects results for vulnerability detection.
"""

import asyncio
import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Callable
from urllib.parse import urljoin, urlparse
import httpx
import logging


logger = logging.getLogger(__name__)


class ExecutionStatus(Enum):
    """Execution status for payload tests"""
    SUCCESS = "success"
    FAILED = "failed"
    ERROR = "error"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"


@dataclass
class ExecutionConfig:
    """Configuration for fuzzing execution"""
    
    # Connection settings
    timeout: int = 30
    max_retries: int = 3
    retry_delay: float = 1.0
    follow_redirects: bool = True
    max_redirects: int = 5
    verify_ssl: bool = True
    
    # Rate limiting
    rate_limit: int = 10  # requests per second
    delay_between_tests: float = 0.1  # seconds
    
    # Request settings
    user_agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    custom_headers: Dict[str, str] = field(default_factory=dict)
    
    # Execution control
    parallel_requests: int = 5
    fail_fast: bool = False
    aggressive_mode: bool = False
    
    # Filtering
    vector_ids: Optional[List[int]] = None  # None = all vectors
    categories: Optional[List[str]] = None  # None = all categories
    severity_threshold: Optional[str] = None  # Minimum severity to execute
    
    # Logging and output
    verbose: bool = False
    capture_responses: bool = True
    max_response_size: int = 1024 * 100  # 100KB


@dataclass
class ExecutionResult:
    """Result of a single payload execution"""
    
    vector_id: int
    name: str
    category: str
    severity: str
    status: ExecutionStatus
    
    # Request details
    url: str
    method: str
    request_headers: Dict[str, str]
    request_body: Optional[str] = None
    
    # Response details
    status_code: Optional[int] = None
    response_headers: Optional[Dict[str, str]] = None
    response_body: Optional[str] = None
    response_time: Optional[float] = None
    
    # Analysis
    error_message: Optional[str] = None
    redirects: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    # Timestamps
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization"""
        return {
            "vector_id": self.vector_id,
            "name": self.name,
            "category": self.category,
            "severity": self.severity,
            "status": self.status.value,
            "url": self.url,
            "method": self.method,
            "request_headers": self.request_headers,
            "request_body": self.request_body,
            "status_code": self.status_code,
            "response_headers": self.response_headers,
            "response_body": self.response_body,
            "response_time": self.response_time,
            "error_message": self.error_message,
            "redirects": self.redirects,
            "metadata": self.metadata,
            "timestamp": self.timestamp.isoformat(),
        }


class FuzzingExecutor:
    """
    Executes fuzzing payloads against target applications
    
    Features:
    - Async HTTP request execution
    - Rate limiting and retry logic
    - Response capture and analysis
    - Error handling and timeout management
    - Parallel execution with concurrency control
    """
    
    def __init__(self, config: Optional[ExecutionConfig] = None, http_client: Optional[httpx.AsyncClient] = None):
        """
        Initialize fuzzing executor

        Args:
            config: Execution configuration (uses defaults if None)
            http_client: Optional existing httpx.AsyncClient to reuse (avoids httpcore[asyncio] issues)
        """
        self.config = config or ExecutionConfig()
        self.results: List[ExecutionResult] = []
        self._semaphore: Optional[asyncio.Semaphore] = None
        self._rate_limiter: Optional[asyncio.Semaphore] = None
        self._shared_client = http_client
        
    async def execute_payload(
        self,
        payload_result,  # PayloadResult from payloads.py
        target_url: str,
        method: str = "GET",
        custom_headers: Optional[Dict[str, str]] = None
    ) -> ExecutionResult:
        """
        Execute a single fuzzing payload
        
        Args:
            payload_result: PayloadResult containing the attack vector
            target_url: Target URL to test against
            method: HTTP method to use
            custom_headers: Additional headers to include
            
        Returns:
            ExecutionResult with execution details and response
        """
        start_time = time.time()
        
        # Prepare request headers
        headers = {
            "User-Agent": self.config.user_agent,
            **self.config.custom_headers,
            **(custom_headers or {})
        }
        
        # Initialize result
        result = ExecutionResult(
            vector_id=payload_result.vector_id,
            name=payload_result.name,
            category=payload_result.category,
            severity=payload_result.severity.value,
            status=ExecutionStatus.SUCCESS,
            url=target_url,
            method=method,
            request_headers=headers,
        )
        
        try:
            # Rate limiting
            if self._rate_limiter:
                async with self._rate_limiter:
                    pass
            
            # Prepare request based on payload type
            request_kwargs = self._prepare_request(
                payload_result,
                target_url,
                method,
                headers
            )
            
            # Execute HTTP request with retry logic
            # Reuse shared client if available, otherwise create a new one
            async def _do_request(client):
                for attempt in range(self.config.max_retries):
                    try:
                        response = await client.request(**request_kwargs)

                        # Capture response details
                        result.status_code = response.status_code
                        result.response_headers = dict(response.headers)
                        result.response_time = time.time() - start_time

                        # Capture redirects
                        if hasattr(response, 'history'):
                            result.redirects = [
                                str(r.url) for r in response.history
                            ]

                        # Capture response body if enabled
                        if self.config.capture_responses:
                            content = response.content
                            if len(content) <= self.config.max_response_size:
                                try:
                                    result.response_body = response.text
                                except Exception:
                                    result.response_body = f"<binary data: {len(content)} bytes>"
                            else:
                                result.response_body = f"<truncated: {len(content)} bytes>"

                        # Store request body for reference
                        if 'data' in request_kwargs:
                            result.request_body = str(request_kwargs['data'])
                        elif 'json' in request_kwargs:
                            result.request_body = str(request_kwargs['json'])

                        result.status = ExecutionStatus.SUCCESS
                        break

                    except httpx.TimeoutException:
                        if attempt < self.config.max_retries - 1:
                            await asyncio.sleep(self.config.retry_delay * (attempt + 1))
                        else:
                            result.status = ExecutionStatus.TIMEOUT
                            result.error_message = "Request timeout"

                    except httpx.RequestError as e:
                        if attempt < self.config.max_retries - 1:
                            await asyncio.sleep(self.config.retry_delay * (attempt + 1))
                        else:
                            result.status = ExecutionStatus.ERROR
                            result.error_message = str(e)

            if self._shared_client:
                await _do_request(self._shared_client)
            else:
                async with httpx.AsyncClient(
                    timeout=self.config.timeout,
                    follow_redirects=self.config.follow_redirects,
                    max_redirects=self.config.max_redirects,
                    verify=self.config.verify_ssl
                ) as client:
                    await _do_request(client)
                            
        except Exception as e:
            result.status = ExecutionStatus.ERROR
            result.error_message = str(e)
            logger.error(f"Error executing vector {payload_result.vector_id}: {e}")
        
        finally:
            result.response_time = time.time() - start_time
            
        return result
    
    def _prepare_request(
        self,
        payload_result,
        target_url: str,
        method: str,
        headers: Dict[str, str]
    ) -> Dict[str, Any]:
        """
        Prepare HTTP request parameters based on payload type
        
        Args:
            payload_result: PayloadResult containing the attack vector
            target_url: Target URL
            method: HTTP method
            headers: Request headers
            
        Returns:
            Dictionary of request parameters for httpx
        """
        request_kwargs = {
            "method": method,
            "url": target_url,
            "headers": headers
        }
        
        payload_data = payload_result.payload
        
        # Token manipulation payloads - add to Authorization header
        if payload_result.category == "Token Manipulation" and "token" in payload_data:
            request_kwargs["headers"]["Authorization"] = f"Bearer {payload_data['token']}"
        
        # Endpoint fuzzing payloads
        elif payload_result.category == "Endpoint Fuzzing":
            
            # Path traversal - modify URL
            if "redirect_uri_variations" in payload_data:
                request_kwargs["url"] = payload_data["redirect_uri_variations"][0]
            
            # OAuth parameters - add as query params or body
            elif "redirect_uri_attacks" in payload_data:
                request_kwargs["params"] = {
                    "redirect_uri": payload_data["redirect_uri_attacks"][0],
                    "response_type": "code",
                    "client_id": "test-client"
                }
            
            # State parameter testing
            elif "state_variations" in payload_data:
                request_kwargs["params"] = {
                    "state": payload_data["state_variations"][0],
                    "redirect_uri": payload_data.get("redirect_uri", target_url)
                }
            
            # Parameter pollution
            elif "polluted_request" in payload_data:
                # httpx handles multiple values via tuples
                params = []
                for key, values in payload_data["polluted_request"].items():
                    if isinstance(values, list):
                        for value in values:
                            params.append((key, value))
                    else:
                        params.append((key, values))
                request_kwargs["params"] = params
            
            # HTTP verb tampering
            elif "verb_variations" in payload_data:
                tampered_verbs = payload_data["verb_variations"].get("tampered", [])
                if tampered_verbs:
                    request_kwargs["method"] = tampered_verbs[0]
            
            # Content-type confusion
            elif "content_type_variations" in payload_data:
                content_type = payload_data["content_type_variations"][0]
                request_kwargs["headers"]["Content-Type"] = content_type
                
                # Send appropriate data format
                test_data = payload_data.get("test_data", {})
                if "json" in content_type:
                    request_kwargs["content"] = test_data.get("json", "{}")
                elif "xml" in content_type:
                    request_kwargs["content"] = test_data.get("xml", "<root/>")
                else:
                    request_kwargs["content"] = test_data.get("form", "")
            
            # SQL injection, XSS - send as query params
            elif "claim_injection_points" in payload_data:
                request_kwargs["params"] = payload_data["claim_injection_points"]
            
            # SSRF payloads
            elif "tenant_id_ssrf_attempts" in payload_data:
                request_kwargs["params"] = {
                    "tenant_id": payload_data["tenant_id_ssrf_attempts"][0]
                }
            
            # XXE payloads
            elif "xxe_payloads" in payload_data:
                request_kwargs["headers"]["Content-Type"] = "application/xml"
                request_kwargs["content"] = payload_data["xxe_payloads"][0]
        
        # Business logic payloads
        elif payload_result.category == "Business Logic":
            
            # Enumeration attacks - use first value
            if "enumeration_targets" in payload_data:
                request_kwargs["params"] = {
                    "client_id": payload_data["enumeration_targets"][0]
                }
            
            elif "tenant_enumeration" in payload_data:
                request_kwargs["params"] = {
                    "tenant_id": payload_data["tenant_enumeration"][0]
                }
            
            elif "test_usernames" in payload_data:
                request_kwargs["json"] = {
                    "username": payload_data["test_usernames"][0]
                }
            
            # Resource ID testing
            elif "resource_id_patterns" in payload_data:
                sequential_ids = payload_data["resource_id_patterns"].get("sequential", [])
                if sequential_ids:
                    # Modify URL to include resource ID
                    request_kwargs["url"] = f"{target_url}/{sequential_ids[0]}"
            
            # Consent phishing
            elif "consent_url" in payload_data:
                request_kwargs["url"] = payload_data["consent_url"]
            
            # OBO token exchange
            elif "obo_flow" in payload_data:
                request_kwargs["method"] = "POST"
                request_kwargs["headers"]["Content-Type"] = "application/x-www-form-urlencoded"
                request_kwargs["data"] = {
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": payload_data["obo_flow"]["original_token"],
                    "requested_token_use": "on_behalf_of",
                    "scope": payload_data["obo_flow"]["target_resource"]
                }
            
            # Client credentials
            elif "test_credentials" in payload_data:
                creds = payload_data["test_credentials"]
                request_kwargs["method"] = "POST"
                request_kwargs["headers"]["Content-Type"] = "application/x-www-form-urlencoded"
                request_kwargs["data"] = {
                    "grant_type": "client_credentials",
                    "client_id": creds["client_id"],
                    "client_secret": creds["client_secret"],
                    "scope": "https://graph.microsoft.com/.default"
                }
        
        return request_kwargs
    
    async def execute_all(
        self,
        payloads: List,  # List[PayloadResult]
        target_url: str,
        progress_callback: Optional[Callable[[int, int], None]] = None
    ) -> List[ExecutionResult]:
        """
        Execute all fuzzing payloads
        
        Args:
            payloads: List of PayloadResult objects to execute
            target_url: Target URL for testing
            progress_callback: Optional callback for progress updates (current, total)
            
        Returns:
            List of ExecutionResult objects
        """
        # Filter payloads based on configuration
        filtered_payloads = self._filter_payloads(payloads)
        
        if not filtered_payloads:
            logger.warning("No payloads to execute after filtering")
            return []
        
        logger.info(f"Executing {len(filtered_payloads)} payloads against {target_url}")
        
        # Initialize rate limiter and semaphore
        self._rate_limiter = asyncio.Semaphore(self.config.rate_limit)
        self._semaphore = asyncio.Semaphore(self.config.parallel_requests)
        
        # Execute payloads
        results = []
        completed = 0
        
        for i, payload in enumerate(filtered_payloads):
            async with self._semaphore:
                # Execute payload
                result = await self.execute_payload(
                    payload_result=payload,
                    target_url=target_url
                )
                
                results.append(result)
                completed += 1
                
                # Progress callback
                if progress_callback:
                    progress_callback(completed, len(filtered_payloads))
                
                # Delay between tests
                if self.config.delay_between_tests > 0:
                    await asyncio.sleep(self.config.delay_between_tests)
                
                # Fail fast on critical errors
                if (self.config.fail_fast and 
                    result.status == ExecutionStatus.ERROR):
                    logger.warning(f"Fail-fast triggered on vector {payload.vector_id}")
                    break
                
                if self.config.verbose:
                    logger.info(
                        f"[{completed}/{len(filtered_payloads)}] "
                        f"Vector {payload.vector_id}: {result.status.value}"
                    )
        
        self.results.extend(results)
        return results
    
    def _filter_payloads(self, payloads: List) -> List:
        """
        Filter payloads based on configuration
        
        Args:
            payloads: List of PayloadResult objects
            
        Returns:
            Filtered list of payloads
        """
        filtered = payloads
        
        # Filter by vector IDs
        if self.config.vector_ids:
            filtered = [p for p in filtered if p.vector_id in self.config.vector_ids]
        
        # Filter by categories
        if self.config.categories:
            filtered = [p for p in filtered if p.category in self.config.categories]
        
        # Filter by severity threshold
        if self.config.severity_threshold:
            severity_order = {
                "info": 0,
                "low": 1,
                "medium": 2,
                "high": 3,
                "critical": 4
            }
            threshold = severity_order.get(self.config.severity_threshold.lower(), 0)
            filtered = [
                p for p in filtered
                if severity_order.get(p.severity.value, 0) >= threshold
            ]
        
        return filtered
    
    def get_summary(self) -> Dict[str, Any]:
        """
        Get execution summary statistics
        
        Returns:
            Dictionary with summary statistics
        """
        if not self.results:
            return {"total": 0, "message": "No results available"}
        
        total = len(self.results)
        by_status = {}
        by_category = {}
        by_severity = {}
        
        for result in self.results:
            # Count by status
            status = result.status.value
            by_status[status] = by_status.get(status, 0) + 1
            
            # Count by category
            category = result.category
            by_category[category] = by_category.get(category, 0) + 1
            
            # Count by severity
            severity = result.severity
            by_severity[severity] = by_severity.get(severity, 0) + 1
        
        # Calculate success rate
        success_count = by_status.get("success", 0)
        success_rate = (success_count / total * 100) if total > 0 else 0
        
        return {
            "total": total,
            "by_status": by_status,
            "by_category": by_category,
            "by_severity": by_severity,
            "success_rate": f"{success_rate:.2f}%",
            "avg_response_time": self._calculate_avg_response_time(),
        }
    
    def _calculate_avg_response_time(self) -> Optional[float]:
        """Calculate average response time"""
        response_times = [
            r.response_time for r in self.results
            if r.response_time is not None
        ]
        
        if not response_times:
            return None
        
        return sum(response_times) / len(response_times)
    
    def get_results_by_status(self, status: ExecutionStatus) -> List[ExecutionResult]:
        """Get results filtered by execution status"""
        return [r for r in self.results if r.status == status]
    
    def get_results_by_category(self, category: str) -> List[ExecutionResult]:
        """Get results filtered by category"""
        return [r for r in self.results if r.category == category]
    
    def get_results_by_severity(self, severity: str) -> List[ExecutionResult]:
        """Get results filtered by severity"""
        return [r for r in self.results if r.severity == severity]
    
    def clear_results(self):
        """Clear stored results"""
        self.results.clear()


async def execute_fuzzing_campaign(
    target_url: str,
    payloads: List,  # List[PayloadResult]
    config: Optional[ExecutionConfig] = None,
    progress_callback: Optional[Callable[[int, int], None]] = None
) -> List[ExecutionResult]:
    """
    Convenience function to execute a complete fuzzing campaign
    
    Args:
        target_url: Target URL to test
        payloads: List of PayloadResult objects
        config: Optional execution configuration
        progress_callback: Optional progress callback
        
    Returns:
        List of execution results
    """
    executor = FuzzingExecutor(config)
    results = await executor.execute_all(payloads, target_url, progress_callback)
    
    if config and config.verbose:
        summary = executor.get_summary()
        logger.info(f"Execution summary: {summary}")
    
    return results
