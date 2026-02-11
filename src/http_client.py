"""
Async HTTP Client Module with Rate Limiting and Retry Logic

This module provides a robust async HTTP client for probing URLs
with built-in rate limiting, exponential backoff retries, and error handling.
"""

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Dict, Optional, List, Any
from datetime import datetime, timedelta
from enum import Enum

import httpx
from httpx import AsyncClient, Response, HTTPError, RequestError, HTTPStatusError


logger = logging.getLogger(__name__)


class RequestMethod(Enum):
    """HTTP request methods."""
    GET = "GET"
    POST = "POST"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"


@dataclass
class HTTPResponse:
    """Structured HTTP response data."""
    url: str
    status_code: int
    headers: Dict[str, str]
    body: str
    redirect_url: Optional[str] = None
    elapsed_ms: float = 0.0
    error: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    def is_success(self) -> bool:
        """Check if response indicates success (2xx status code)."""
        return 200 <= self.status_code < 300
    
    def is_redirect(self) -> bool:
        """Check if response is a redirect (3xx status code)."""
        return 300 <= self.status_code < 400
    
    def is_client_error(self) -> bool:
        """Check if response is a client error (4xx status code)."""
        return 400 <= self.status_code < 500
    
    def is_server_error(self) -> bool:
        """Check if response is a server error (5xx status code)."""
        return 500 <= self.status_code < 600


@dataclass
class RetryConfig:
    """Configuration for retry logic."""
    max_retries: int = 3
    initial_backoff: float = 1.0
    max_backoff: float = 30.0
    backoff_multiplier: float = 2.0
    retry_on_status_codes: List[int] = field(default_factory=lambda: [429, 500, 502, 503, 504])
    
    def get_backoff_delay(self, retry_attempt: int) -> float:
        """
        Calculate backoff delay using exponential backoff.
        
        Args:
            retry_attempt: Current retry attempt number (0-indexed)
            
        Returns:
            Delay in seconds
        """
        delay = self.initial_backoff * (self.backoff_multiplier ** retry_attempt)
        return min(delay, self.max_backoff)


class RateLimiter:
    """Token bucket rate limiter for controlling request rate."""
    
    def __init__(self, requests_per_second: float = 10.0, burst_size: Optional[int] = None):
        """
        Initialize rate limiter.
        
        Args:
            requests_per_second: Maximum sustained request rate
            burst_size: Maximum burst size (defaults to requests_per_second)
        """
        self.rate = requests_per_second
        self.burst_size = burst_size or int(requests_per_second)
        self.tokens = float(self.burst_size)
        self.last_update = datetime.utcnow()
        self._lock = asyncio.Lock()
    
    async def acquire(self) -> None:
        """
        Acquire a token from the rate limiter.
        Blocks if rate limit is exceeded.
        """
        async with self._lock:
            now = datetime.utcnow()
            elapsed = (now - self.last_update).total_seconds()
            
            # Refill tokens based on elapsed time
            self.tokens = min(
                self.burst_size,
                self.tokens + elapsed * self.rate
            )
            self.last_update = now
            
            # Wait if no tokens available
            if self.tokens < 1:
                wait_time = (1 - self.tokens) / self.rate
                await asyncio.sleep(wait_time)
                self.tokens = 0.0
            else:
                self.tokens -= 1


class AsyncHTTPClient:
    """
    Async HTTP client with rate limiting, retries, and comprehensive error handling.
    
    Features:
    - Async request execution using httpx
    - Token bucket rate limiting
    - Exponential backoff retry logic
    - Configurable timeouts
    - Custom headers and user agent
    - SSL verification control
    - Redirect handling
    """
    
    def __init__(
        self,
        rate_limit: float = 10.0,
        timeout: float = 30.0,
        max_retries: int = 3,
        user_agent: Optional[str] = None,
        verify_ssl: bool = True,
        follow_redirects: bool = True,
        max_redirects: int = 5,
        custom_headers: Optional[Dict[str, str]] = None,
    ):
        """
        Initialize async HTTP client.
        
        Args:
            rate_limit: Maximum requests per second
            timeout: Request timeout in seconds
            max_retries: Maximum number of retry attempts
            user_agent: Custom user agent string
            verify_ssl: Whether to verify SSL certificates
            follow_redirects: Whether to follow HTTP redirects
            max_redirects: Maximum number of redirects to follow
            custom_headers: Additional headers to include in all requests
        """
        self.rate_limiter = RateLimiter(requests_per_second=rate_limit)
        self.timeout = timeout
        self.retry_config = RetryConfig(max_retries=max_retries)
        self.verify_ssl = verify_ssl
        self.follow_redirects = follow_redirects
        self.max_redirects = max_redirects
        
        # Default headers
        self.headers = {
            "User-Agent": user_agent or "EntraIDSecurityTester/1.0 (Security Research)",
            "Accept": "*/*",
            "Accept-Encoding": "gzip, deflate",
        }
        
        if custom_headers:
            self.headers.update(custom_headers)
        
        self._client: Optional[AsyncClient] = None
        self._session_active = False
    
    async def __aenter__(self):
        """Async context manager entry."""
        await self.start_session()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        await self.close_session()
    
    async def start_session(self) -> None:
        """Initialize the HTTP client session."""
        if self._client is None:
            self._client = AsyncClient(
                timeout=self.timeout,
                verify=self.verify_ssl,
                follow_redirects=self.follow_redirects,
                max_redirects=self.max_redirects,
                headers=self.headers,
            )
            self._session_active = True
            logger.info("HTTP client session started")
    
    async def close_session(self) -> None:
        """Close the HTTP client session."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None
            self._session_active = False
            logger.info("HTTP client session closed")

    async def close(self) -> None:
        """Alias for close_session() for compatibility."""
        await self.close_session()

    async def request(
        self,
        url: str,
        method: RequestMethod = RequestMethod.GET,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, str]] = None,
        data: Optional[Dict[str, Any]] = None,
        json_data: Optional[Dict[str, Any]] = None,
    ) -> HTTPResponse:
        """
        Make an HTTP request with rate limiting and retry logic.
        
        Args:
            url: Target URL
            method: HTTP method
            headers: Additional headers for this request
            params: URL query parameters
            data: Form data
            json_data: JSON request body
            
        Returns:
            HTTPResponse object with response data
        """
        if not self._session_active:
            await self.start_session()
        
        # Merge headers
        request_headers = self.headers.copy()
        if headers:
            request_headers.update(headers)
        
        # Rate limiting
        await self.rate_limiter.acquire()
        
        # Retry loop
        last_error = None
        for attempt in range(self.retry_config.max_retries + 1):
            try:
                start_time = datetime.utcnow()
                
                response = await self._client.request(
                    method=method.value,
                    url=url,
                    headers=request_headers,
                    params=params,
                    data=data,
                    json=json_data,
                )
                
                elapsed = (datetime.utcnow() - start_time).total_seconds() * 1000
                
                # Extract redirect URL if applicable
                redirect_url = None
                if response.is_redirect and "location" in response.headers:
                    redirect_url = response.headers["location"]
                
                # Convert headers to dict
                response_headers = dict(response.headers)
                
                # Get response body (handle encoding errors)
                try:
                    body = response.text
                except UnicodeDecodeError:
                    body = response.content.decode('utf-8', errors='replace')
                
                http_response = HTTPResponse(
                    url=str(response.url),
                    status_code=response.status_code,
                    headers=response_headers,
                    body=body,
                    redirect_url=redirect_url,
                    elapsed_ms=elapsed,
                )
                
                # Check if we should retry based on status code
                if (
                    attempt < self.retry_config.max_retries and
                    response.status_code in self.retry_config.retry_on_status_codes
                ):
                    backoff_delay = self.retry_config.get_backoff_delay(attempt)
                    logger.warning(
                        f"Request to {url} returned status {response.status_code}. "
                        f"Retrying in {backoff_delay:.2f}s (attempt {attempt + 1}/{self.retry_config.max_retries})"
                    )
                    await asyncio.sleep(backoff_delay)
                    continue
                
                return http_response
                
            except RequestError as e:
                # Network errors, connection errors, etc.
                last_error = str(e)
                logger.warning(f"Request error for {url}: {last_error}")
                
                if attempt < self.retry_config.max_retries:
                    backoff_delay = self.retry_config.get_backoff_delay(attempt)
                    logger.info(
                        f"Retrying in {backoff_delay:.2f}s (attempt {attempt + 1}/{self.retry_config.max_retries})"
                    )
                    await asyncio.sleep(backoff_delay)
                else:
                    # Return error response
                    return HTTPResponse(
                        url=url,
                        status_code=0,
                        headers={},
                        body="",
                        error=f"Request failed after {self.retry_config.max_retries} retries: {last_error}",
                    )
            
            except Exception as e:
                # Unexpected errors
                last_error = str(e)
                logger.error(f"Unexpected error for {url}: {last_error}", exc_info=True)
                return HTTPResponse(
                    url=url,
                    status_code=0,
                    headers={},
                    body="",
                    error=f"Unexpected error: {last_error}",
                )
        
        # Should not reach here, but handle it anyway
        return HTTPResponse(
            url=url,
            status_code=0,
            headers={},
            body="",
            error=f"Request failed after retries: {last_error}",
        )
    
    async def get(self, url: str, **kwargs) -> HTTPResponse:
        """Make a GET request."""
        return await self.request(url, method=RequestMethod.GET, **kwargs)
    
    async def head(self, url: str, **kwargs) -> HTTPResponse:
        """Make a HEAD request."""
        return await self.request(url, method=RequestMethod.HEAD, **kwargs)
    
    async def options(self, url: str, **kwargs) -> HTTPResponse:
        """Make an OPTIONS request."""
        return await self.request(url, method=RequestMethod.OPTIONS, **kwargs)
    
    async def post(self, url: str, **kwargs) -> HTTPResponse:
        """Make a POST request."""
        return await self.request(url, method=RequestMethod.POST, **kwargs)
    
    async def batch_get(self, urls: List[str], concurrency: int = 10) -> List[HTTPResponse]:
        """
        Make multiple GET requests concurrently with controlled concurrency.
        
        Args:
            urls: List of URLs to fetch
            concurrency: Maximum number of concurrent requests
            
        Returns:
            List of HTTPResponse objects in the same order as input URLs
        """
        semaphore = asyncio.Semaphore(concurrency)
        
        async def fetch_with_semaphore(url: str) -> HTTPResponse:
            async with semaphore:
                return await self.get(url)
        
        tasks = [fetch_with_semaphore(url) for url in urls]
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Handle exceptions in responses
        results = []
        for i, response in enumerate(responses):
            if isinstance(response, Exception):
                logger.error(f"Exception for {urls[i]}: {response}")
                results.append(HTTPResponse(
                    url=urls[i],
                    status_code=0,
                    headers={},
                    body="",
                    error=str(response),
                ))
            else:
                results.append(response)
        
        return results
