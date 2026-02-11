# Automatic Scanner Architecture & Flow

## System Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         CLI Interface                            │
│                    (entra_sec_test.py)                          │
│                                                                  │
│  $ entra-sec-test scan --url https://app.example.com           │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                      AutoScanner                                 │
│                   (auto_scanner.py)                             │
│                                                                  │
│  Main orchestrator - coordinates all 7 stages                   │
└───┬──────────────┬──────────────┬──────────────┬────────────────┘
    │              │              │              │
    ▼              ▼              ▼              ▼
┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐
│Provider  │  │  Auto    │  │  Scan    │  │Existing  │
│Detector  │  │  Auth    │  │ Manager  │  │ Modules  │
└──────────┘  └──────────┘  └──────────┘  └──────────┘
```

## 7-Stage Scan Pipeline

```
                        Scan URL Input
                              │
                              ▼
        ┌─────────────────────────────────────────┐
        │  Stage 1: DISCOVERY                     │
        │  - Detect auth provider (Entra/Google)  │
        │  - Extract metadata (endpoints, IDs)    │
        │  - Save: 1-discovery.json               │
        └──────────────┬──────────────────────────┘
                       │
                       ▼
        ┌─────────────────────────────────────────┐
        │  Stage 2: AUTHENTICATION                │
        │  - Try cache → client creds → device    │
        │  - Try cookies → ROPC → interactive     │
        │  - Save: 2-authentication.json          │
        └──────────────┬──────────────────────────┘
                       │
                       ▼
        ┌─────────────────────────────────────────┐
        │  Stage 3: TOKEN ANALYSIS                │
        │  - Decode access & ID tokens            │
        │  - Analyze claims & security            │
        │  - Save: 3-token-analysis.json          │
        └──────────────┬──────────────────────────┘
                       │
                       ▼
        ┌─────────────────────────────────────────┐
        │  Stage 4: OAUTH FLOW SECURITY           │
        │  - Test PKCE, state, redirect           │
        │  - Check response types                 │
        │  - Save: 4-oauth-flow.json              │
        └──────────────┬──────────────────────────┘
                       │
                       ▼
        ┌─────────────────────────────────────────┐
        │  Stage 5: IDOR TESTING                  │
        │  - Test cross-tenant access             │
        │  - Test tenant isolation                │
        │  - Save: 5-idor-testing.json            │
        └──────────────┬──────────────────────────┘
                       │
                       ▼
        ┌─────────────────────────────────────────┐
        │  Stage 6: FUZZING                       │
        │  - Generate attack payloads             │
        │  - Test all vectors                     │
        │  - Save: 6-fuzzing.json                 │
        └──────────────┬──────────────────────────┘
                       │
                       ▼
        ┌─────────────────────────────────────────┐
        │  Stage 7: REPORT GENERATION             │
        │  - Aggregate all findings               │
        │  - Generate HTML report                 │
        │  - Save: final-report.html              │
        └──────────────┬──────────────────────────┘
                       │
                       ▼
                 Scan Complete!
                 Results saved to:
                 scan-results/app-com_timestamp/
```

## Authentication Flow Diagram

```
                    Start Authentication
                            │
                            ▼
        ┌────────────────────────────────────────┐
        │ 1. Check Token Cache                   │
        │    ~/.entra-sec-test/cache/tokens.json │
        └───┬────────────────────────────────────┘
            │ Not Found / Expired
            ▼
        ┌────────────────────────────────────────┐
        │ 2. Try Client Credentials Flow         │
        │    - Requires: client_id + secret      │
        │    - POST to token_endpoint            │
        └───┬────────────────────────────────────┘
            │ Failed
            ▼
        ┌────────────────────────────────────────┐
        │ 3. Try Device Code Flow                │
        │    - Display URL + code to user        │
        │    - Poll token_endpoint               │
        └───┬────────────────────────────────────┘
            │ Failed / Timeout
            ▼
        ┌────────────────────────────────────────┐
        │ 4. Try Browser Cookie Extraction       │
        │    - Chrome: ~/.../Chrome/.../Cookies  │
        │    - Firefox: ~/.../Firefox/.../       │
        │    - Edge: ~/.../Edge/.../Cookies      │
        └───┬────────────────────────────────────┘
            │ No valid cookies
            ▼
        ┌────────────────────────────────────────┐
        │ 5. Try ROPC Flow                       │
        │    - Requires: username + password     │
        │    - POST with grant_type=password     │
        └───┬────────────────────────────────────┘
            │ Not supported / Failed
            ▼
        ┌────────────────────────────────────────┐
        │ 6. Try Interactive Browser             │
        │    - Launch automated browser          │
        │    - Navigate OAuth flow               │
        │    - Requires: Selenium/Playwright     │
        └───┬────────────────────────────────────┘
            │ Not available / Failed
            ▼
        ┌────────────────────────────────────────┐
        │ 7. Manual Fallback                     │
        │    - Display authorization URL         │
        │    - User authenticates manually       │
        │    - Paste redirect URL                │
        │    - Extract auth code                 │
        │    - Exchange for token                │
        └───┬────────────────────────────────────┘
            │
            ▼
        Token Obtained!
        Save to cache for future use
```

## Provider Detection Flow

```
                    Input: URL
                        │
                        ▼
    ┌────────────────────────────────────────────┐
    │ Strategy 1: OIDC Discovery                 │
    │ Try: /.well-known/openid-configuration     │
    │ Try: /.well-known/oauth-authorization-...  │
    └────┬───────────────────────────────────────┘
         │ Success? → Parse metadata
         │ Failed? → Try next strategy
         ▼
    ┌────────────────────────────────────────────┐
    │ Strategy 2: HTML Analysis                  │
    │ - Fetch HTML page                          │
    │ - Search for auth patterns:                │
    │   • login.microsoftonline.com → Entra ID   │
    │   • .b2clogin.com → Azure AD B2C           │
    │   • accounts.google.com → Google OAuth     │
    │   • SAMLRequest= → SAML                    │
    │ - Extract client_id, tenant_id from HTML   │
    └────┬───────────────────────────────────────┘
         │ Success? → Return provider
         │ Failed? → Try next strategy
         ▼
    ┌────────────────────────────────────────────┐
    │ Strategy 3: Use Discovery Engine           │
    │ - Use existing EntraDiscovery module       │
    │ - Legacy detection logic                   │
    └────┬───────────────────────────────────────┘
         │
         ▼
    Return ProviderMetadata
    - Provider type (Entra/Google/OIDC/SAML)
    - Confidence score (0.0 - 1.0)
    - Endpoints (auth, token, device)
    - IDs (tenant, client)
    - Supported flows & scopes
```

## Scan Session Management

```
Create Scan Session
│
├── Generate scan_id: "app-com_20260209_143055"
│
├── Create directory: scan-results/app-com_20260209_143055/
│
├── Initialize metadata:
│   - scan_id
│   - url
│   - start_time
│   - status = "in_progress"
│
└── Save: scan-metadata.json

During Scan (each stage)
│
├── Execute stage logic
│
├── Save stage result: N-stage-name.json
│
├── Update metadata:
│   - completed_stages.append(stage)
│   - current_stage = stage
│   - update finding counts
│
└── Save: scan-metadata.json (overwrite)

End Scan
│
├── Set status = "completed" or "failed"
│
├── Set end_time
│
└── Final save: scan-metadata.json
```

## Parallel Execution

```
Input: List of URLs
│
├── Create Semaphore(max_parallel)
│
├── For each URL:
│   │
│   ├── Acquire semaphore
│   │
│   ├── Create scan session
│   │
│   ├── Run full scan (7 stages)
│   │   │
│   │   ├── Progress displayed
│   │   ├── Results saved incrementally
│   │   └── Release semaphore on completion
│   │
│   └── Handle errors gracefully
│
└── Aggregate results
    │
    ├── Count: completed, failed
    ├── Sum: findings by severity
    └── Generate summary table
```

## Module Interactions

```
┌──────────────────────────────────────────────────────────┐
│                     auto_scanner.py                       │
│  Main orchestrator for all 7 stages                      │
└─────┬──────────────┬──────────────┬─────────────┬────────┘
      │              │              │             │
      ▼              ▼              ▼             ▼
┌──────────┐   ┌──────────┐   ┌──────────┐  ┌──────────┐
│Provider  │   │   Auto   │   │   Scan   │  │  HTTP    │
│Detector  │   │   Auth   │   │  Manager │  │  Client  │
└────┬─────┘   └────┬─────┘   └────┬─────┘  └────┬─────┘
     │              │              │             │
     │              │              │             └─────┐
     │              │              │                   │
     ▼              ▼              ▼                   ▼
┌──────────┐   ┌──────────┐   ┌──────────┐      All HTTP
│Discovery │   │  Token   │   │  Token   │      requests
│Engine    │   │  Cache   │   │Analyzer  │
└──────────┘   └──────────┘   └────┬─────┘
                                    │
                              ┌─────┴─────┐
                              ▼           ▼
                        ┌──────────┐  ┌──────────┐
                        │   Flow   │  │   IDOR   │
                        │ Security │  │  Tester  │
                        └──────────┘  └──────────┘
                                           │
                                           ▼
                                      ┌──────────┐
                                      │ Fuzzing  │
                                      │  Engine  │
                                      └──────────┘
```

## Data Flow Through Stages

```
URL String
    ↓
[Discovery]
    ↓
ProviderMetadata {
  provider: "entra_id",
  endpoints: {...},
  tenant_id: "...",
  client_id: "..."
}
    ↓
[Authentication]
    ↓
AuthToken {
  access_token: "eyJ...",
  method: "device_code",
  expires_in: 3600
}
    ↓
[Token Analysis]
    ↓
TokenAnalysisResult {
  access_token_claims: {...},
  id_token_claims: {...},
  findings: [...]
}
    ↓
[OAuth Flow]
    ↓
OAuthFlowResult {
  pkce_supported: true,
  findings: [...]
}
    ↓
[IDOR Testing]
    ↓
IDORResult {
  vulnerabilities: [...],
  findings: [...]
}
    ↓
[Fuzzing]
    ↓
FuzzingResult {
  payloads_tested: 30,
  findings: [...]
}
    ↓
[Report Generation]
    ↓
final-report.html
scan-metadata.json
```

## Error Handling Strategy

```
Stage Execution
│
├── Try:
│   │
│   ├── Execute stage logic
│   │
│   ├── Save successful result
│   │
│   └── Update metadata
│
├── Catch Exception:
│   │
│   ├── Log error with details
│   │
│   ├── Save error to stage file:
│   │   {"error": "error message"}
│   │
│   ├── Update metadata:
│   │   status = "failed"
│   │   error_message = "..."
│   │
│   └── Decide: Continue or Stop?
│       │
│       ├── Critical stage (auth)? → Stop scan
│       │
│       └── Optional stage? → Continue to next
│
└── Finally:
    └── Save final metadata
```

## Token Cache Structure

```
~/.entra-sec-test/
└── cache/
    └── tokens.json

{
  "tenant-id:client-id": {
    "access_token": "eyJ...",
    "token_type": "Bearer",
    "expires_in": 3600,
    "refresh_token": "...",
    "id_token": "eyJ...",
    "method": "device_code",
    "obtained_at": "2026-02-09T14:30:55Z"
  },
  "another-tenant:another-client": {
    ...
  }
}
```

## Scan Results Directory Structure

```
scan-results/
├── app-example-com_20260209_143055/
│   ├── 1-discovery.json
│   ├── 2-authentication.json
│   ├── 3-token-analysis.json
│   ├── 4-oauth-flow.json
│   ├── 5-idor-testing.json
│   ├── 6-fuzzing.json
│   ├── scan-metadata.json
│   └── final-report.html
│
├── app-example-com_20260209_150122/
│   └── [same structure]
│
└── another-app-com_20260209_151500/
    └── [same structure]

Each scan is completely independent
All intermediate results preserved
Can re-analyze or resume later
```

## Class Hierarchy

```
AutoScanner
├── ProviderDetector
│   └── AsyncHTTPClient
│
├── AutoAuthenticator
│   ├── AsyncHTTPClient
│   └── TokenCache
│
└── ScanManager
    └── ScanSession
        ├── ScanMetadata
        └── ProgressTracker

Supporting Classes:
├── ProviderMetadata (dataclass)
├── AuthToken (dataclass)
├── AuthCredentials (dataclass)
└── ScanStage (enum)
```
