# Entra ID Discovery Module

A production-ready Python module for identifying Microsoft Entra ID (formerly Azure AD) protected applications at scale using pattern matching, HTTP probing, and metadata extraction.

## Features

- 🔍 **Pattern-Based Detection**: Identifies Entra ID authentication via URL patterns, HTTP headers, and response body analysis
- 🚀 **High Performance**: Async HTTP with httpx for concurrent scanning
- 🛡️ **Robust**: Built-in rate limiting, retry logic with exponential backoff, and comprehensive error handling
- 📊 **Rich Metadata Extraction**: Extracts tenant IDs, client IDs, and OAuth/OIDC endpoints
- 📁 **Bulk Scanning**: Supports single URLs, multiple URLs, or file-based input
- 💾 **JSON Export**: Export results in machine-readable JSON format
- 🎯 **Confidence Scoring**: HIGH/MEDIUM/LOW confidence levels for detections
- 🔐 **Auth Type Detection**: Identifies OAuth 2.0, OIDC, SAML 2.0, or hybrid implementations

## Installation

```bash
# Install dependencies
pip install -r requirements.txt

# Or manually install required packages
pip install httpx>=0.27.0 anyio>=4.0.0
```

## Quick Start

### Single URL Scan

```python
import asyncio
from discovery import DiscoveryEngine

async def scan_url():
    async with DiscoveryEngine() as engine:
        result = await engine.discover_url("https://app.example.com")
        
        if result.detected:
            print(f"✓ Entra ID detected!")
            print(f"Confidence: {result.confidence.value}")
            print(f"Auth Type: {result.auth_type.value}")
            print(f"Tenant IDs: {result.evidence.tenant_ids}")
            print(f"Client IDs: {result.evidence.client_ids}")
        else:
            print("✗ No Entra ID detected")

asyncio.run(scan_url())
```

### Bulk URL Scanning

```python
import asyncio
from discovery import DiscoveryEngine

async def scan_multiple():
    urls = [
        "https://app1.example.com",
        "https://app2.example.com",
        "https://app3.example.com",
    ]
    
    async with DiscoveryEngine(rate_limit=20, concurrency=10) as engine:
        results = await engine.discover_bulk(urls, concurrency=10)
        
        # Generate summary
        summary = engine.generate_summary(results)
        print(f"Detected: {summary.total_detected}/{summary.total_scanned}")
        print(f"Unique Tenants: {len(summary.unique_tenants)}")

asyncio.run(scan_multiple())
```

### Scan from File

```python
import asyncio
from discovery import DiscoveryEngine

async def scan_from_file():
    async with DiscoveryEngine() as engine:
        results = await engine.discover_from_file("urls.txt", concurrency=15)
        
        # Export to JSON
        engine.export_json("results.json", include_summary=True)
        print("Results exported to results.json")

asyncio.run(scan_from_file())
```

## CLI Usage

The module includes an example CLI script for easy command-line usage:

```bash
# Scan a single URL
python example_cli.py --url https://app.example.com

# Scan multiple URLs
python example_cli.py --urls https://app1.com https://app2.com https://app3.com

# Scan URLs from file
python example_cli.py --file urls.txt

# Export to JSON with custom output path
python example_cli.py --file urls.txt --json --output my_results.json

# Custom rate limit and concurrency
python example_cli.py --file urls.txt --rate-limit 20 --concurrency 15

# Show only detected applications
python example_cli.py --file urls.txt --detected-only

# Verbose output with all tenant/client IDs
python example_cli.py --file urls.txt --verbose

# Skip SSL verification (for testing only)
python example_cli.py --url https://test.local --no-verify-ssl

# Disable path probing (only scan the main URL)
python example_cli.py --url https://app.com --no-probe
```

### URL File Format

Create a text file with one URL per line:

```
# urls.txt - Comments are supported
https://app1.example.com
https://app2.example.com/api
https://portal.contoso.com

# Blank lines are ignored
https://myapp.azurewebsites.net
```

## Configuration

### DiscoveryEngine Parameters

```python
DiscoveryEngine(
    rate_limit=10.0,          # Max requests per second
    timeout=30.0,             # Request timeout in seconds
    max_retries=3,            # Max retry attempts
    verify_ssl=True,          # SSL certificate verification
    user_agent=None,          # Custom user agent (optional)
    probe_paths=True,         # Probe common auth paths
)
```

### Detection Patterns

The module detects Entra ID through multiple indicators:

**URL Patterns:**
- `/.well-known/openid-configuration`
- `/oauth2/authorize`
- `/oauth2/token`
- `/saml2/acs`
- `/.auth/*` (Azure App Service Easy Auth)
- `/api/auth/login`, `/api/auth/callback`

**HTTP Headers:**
- `WWW-Authenticate: Bearer realm="..."`
- `Location: login.microsoftonline.com`
- `Set-Cookie: AppServiceAuthSession`, `.AspNet.Correlation.*`

**Response Body Indicators:**
- `login.microsoftonline.com`
- `authorization_endpoint`, `token_endpoint`
- JSON fields: `tenant_id`, `client_id`, `tid`, `appid`
- `https://sts.windows.net/`

## Output Format

### JSON Export Structure

```json
{
  "results": [
    {
      "url": "https://app.example.com",
      "detected": true,
      "confidence": "high",
      "auth_type": "openid-connect",
      "evidence": {
        "url_patterns": [
          "OpenID Connect configuration endpoint"
        ],
        "header_patterns": [],
        "body_patterns": [
          "OIDC authorization endpoint in metadata"
        ],
        "tenant_ids": [
          "12345678-1234-1234-1234-123456789012"
        ],
        "client_ids": [
          "abcdef00-1111-2222-3333-444444444444"
        ],
        "endpoints": {
          "authorization_endpoint": "https://login.microsoftonline.com/.../oauth2/v2.0/authorize",
          "token_endpoint": "https://login.microsoftonline.com/.../oauth2/v2.0/token"
        }
      },
      "http_status": 200,
      "redirect_url": null,
      "error": null,
      "scan_timestamp": "2026-02-09T12:34:56.789012",
      "response_time_ms": 145.23
    }
  ],
  "summary": {
    "total_scanned": 10,
    "total_detected": 7,
    "high_confidence": 5,
    "medium_confidence": 2,
    "low_confidence": 0,
    "errors": 0,
    "auth_types": {
      "openid-connect": 4,
      "oauth2": 2,
      "saml2": 1
    },
    "unique_tenants": [
      "12345678-1234-1234-1234-123456789012"
    ],
    "unique_clients": [
      "abcdef00-1111-2222-3333-444444444444"
    ],
    "detection_rate": "70.00%"
  }
}
```

## Advanced Usage

### Custom Pattern Matching

```python
from patterns import EntraIDPatterns

# Match URL patterns
url = "https://example.com/.well-known/openid-configuration"
patterns = EntraIDPatterns.match_url_pattern(url)
for pattern in patterns:
    print(f"Matched: {pattern.description} (confidence: {pattern.confidence.value})")

# Extract tenant IDs from text
text = '{"tenant_id": "12345678-1234-1234-1234-123456789012"}'
tenant_ids = EntraIDPatterns.extract_tenant_id(text)
print(f"Found tenant IDs: {tenant_ids}")

# Extract OAuth endpoints
metadata = '{"authorization_endpoint": "https://login.microsoftonline.com/..."}'
endpoints = EntraIDPatterns.extract_endpoints(metadata)
print(f"Endpoints: {endpoints}")
```

### Custom HTTP Client Configuration

```python
from http_client import AsyncHTTPClient, RetryConfig

# Create custom retry configuration
retry_config = RetryConfig(
    max_retries=5,
    initial_backoff=2.0,
    max_backoff=60.0,
    backoff_multiplier=2.5,
    retry_on_status_codes=[429, 500, 502, 503, 504]
)

# Create client with custom headers
async with AsyncHTTPClient(
    rate_limit=20.0,
    timeout=60.0,
    verify_ssl=True,
    custom_headers={
        "X-Custom-Header": "value",
        "Authorization": "Bearer token"
    }
) as client:
    response = await client.get("https://api.example.com")
    print(f"Status: {response.status_code}")
```

### Parallel Scanning with Progress Tracking

```python
import asyncio
from discovery import DiscoveryEngine

async def scan_with_progress():
    urls = [f"https://app{i}.example.com" for i in range(100)]
    
    async with DiscoveryEngine(rate_limit=20) as engine:
        results = []
        for i in range(0, len(urls), 20):
            batch = urls[i:i+20]
            batch_results = await engine.discover_bulk(batch, concurrency=10)
            results.extend(batch_results)
            
            detected = sum(1 for r in results if r.detected)
            print(f"Progress: {len(results)}/{len(urls)} scanned, {detected} detected")
        
        engine.export_json("results.json")

asyncio.run(scan_with_progress())
```

## Performance Considerations

- **Rate Limiting**: Default is 10 requests/second. Adjust based on target infrastructure tolerance
- **Concurrency**: Default is 10 concurrent scans. Higher values increase speed but use more resources
- **Timeouts**: Default is 30 seconds. Increase for slow endpoints
- **Path Probing**: When enabled, tests ~12 common auth paths per URL. Disable with `probe_paths=False` for faster scans

### Performance Tips

1. **Balance rate limit and concurrency**: Higher concurrency with appropriate rate limiting
2. **Disable path probing** if you only need to test specific URLs
3. **Use batch processing** for very large URL lists (1000+)
4. **Enable JSON export** instead of printing results for large scans

## Security & Ethics

⚠️ **WARNING**: This tool is for authorized security testing only.

**Before using:**
1. Obtain written permission from target system owners
2. Define clear scope boundaries
3. Follow responsible disclosure practices
4. Comply with local laws and regulations
5. Avoid production disruption

**Do NOT use for:**
- Unauthorized access attempts
- Data exfiltration
- Service disruption (DoS)
- Any malicious purposes

## Architecture

### Module Structure

```
src/
├── __init__.py         # Package initialization and exports
├── discovery.py        # Main discovery engine
├── patterns.py         # Detection patterns and matching logic
├── http_client.py      # Async HTTP client with retries
└── example_cli.py      # Example CLI implementation
```

### Class Hierarchy

```
DiscoveryEngine
├── Uses: AsyncHTTPClient (rate limiting, retries)
├── Uses: EntraIDPatterns (pattern matching)
└── Produces: DiscoveryResult, DiscoverySummary

EntraIDPatterns
├── URL pattern matching
├── Header pattern matching
├── Body pattern matching
└── Metadata extraction

AsyncHTTPClient
├── RateLimiter (token bucket)
├── RetryConfig (exponential backoff)
└── HTTPResponse (structured responses)
```

## Logging

The module uses Python's standard logging. Configure as needed:

```python
import logging

# Enable debug logging
logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

# Or configure specific loggers
logging.getLogger('discovery').setLevel(logging.INFO)
logging.getLogger('http_client').setLevel(logging.WARNING)
```

## Testing

### Unit Tests

```python
import asyncio
from discovery import DiscoveryEngine

async def test_discovery():
    async with DiscoveryEngine(verify_ssl=False) as engine:
        # Test single URL
        result = await engine.discover_url("https://example.com")
        assert result.url == "https://example.com"
        
        # Test pattern matching
        from patterns import EntraIDPatterns
        patterns = EntraIDPatterns.match_url_pattern("/.well-known/openid-configuration")
        assert len(patterns) > 0

asyncio.run(test_discovery())
```

## Troubleshoname

### Common Issues

**SSL Certificate Errors:**
```python
# Disable SSL verification (for testing only)
engine = DiscoveryEngine(verify_ssl=False)
```

**Rate Limiting:**
```python
# Reduce rate limit
engine = DiscoveryEngine(rate_limit=5.0)
```

**Timeouts:**
```python
# Increase timeout
engine = DiscoveryEngine(timeout=60.0)
```

**Connection Errors:**
```python
# Increase retry attempts
engine = DiscoveryEngine(max_retries=5)
```

## Future Enhancements

- Certificate Transparency log integration
- DNS-based discovery (TXT records)
- Graph API metadata extraction
- Multi-tenant application detection
- Advanced fingerprinting techniques
- Integration with security scanning tools (Burp, ZAP)

## License

See LICENSE file in project root.

## Contributing

Contributions welcome! Please follow secure coding practices and include tests.

## Support

For issues or questions, please refer to the main project documentation.
