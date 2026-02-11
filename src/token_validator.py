"""
Entra ID Token Validator Module

This module provides comprehensive validation checks for Entra ID JWT tokens,
including signature verification, claim validation, and security policy enforcement.

Author: Security Testing Framework
License: MIT
"""

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List, Set
from enum import Enum

import jwt
import requests
from jwt import PyJWKClient
from jwt.exceptions import (
    InvalidTokenError,
    InvalidSignatureError,
    ExpiredSignatureError,
    InvalidAudienceError,
    InvalidIssuerError,
    ImmatureSignatureError
)

from .token_analyzer import (
    SecurityRisk, SecurityFinding, TokenClaims, TokenHeader
)

# Configure logging
logger = logging.getLogger(__name__)


class ValidationResult(Enum):
    """Validation check result."""
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    SKIPPED = "SKIPPED"


@dataclass
class ValidationCheck:
    """Represents a single validation check result."""
    name: str
    result: ValidationResult
    severity: SecurityRisk
    message: str
    details: Dict[str, Any] = field(default_factory=dict)
    recommendation: Optional[str] = None


@dataclass
class ValidationPolicy:
    """Token validation policy configuration."""
    verify_signature: bool = True
    verify_issuer: bool = True
    verify_audience: bool = True
    verify_expiration: bool = True
    verify_not_before: bool = True
    verify_tenant_id: bool = True
    allow_none_algorithm: bool = False
    allow_symmetric_algorithms: bool = False
    allowed_algorithms: List[str] = field(default_factory=lambda: ["RS256", "RS384", "RS512"])
    expected_issuers: List[str] = field(default_factory=list)
    expected_audiences: List[str] = field(default_factory=list)
    expected_tenant_ids: List[str] = field(default_factory=list)
    max_token_age_seconds: Optional[int] = None  # Maximum age from 'iat' claim
    clock_skew_seconds: int = 60  # Allow 60 seconds clock skew


@dataclass
class TokenValidationResult:
    """Complete validation result."""
    is_valid: bool
    checks: List[ValidationCheck] = field(default_factory=list)
    security_findings: List[SecurityFinding] = field(default_factory=list)
    validation_errors: List[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    def get_failed_checks(self) -> List[ValidationCheck]:
        """Get list of failed validation checks."""
        return [c for c in self.checks if c.result == ValidationResult.FAIL]
    
    def get_warnings(self) -> List[ValidationCheck]:
        """Get list of warning checks."""
        return [c for c in self.checks if c.result == ValidationResult.WARNING]
    
    def get_critical_findings(self) -> List[SecurityFinding]:
        """Get critical security findings."""
        return [f for f in self.security_findings if f.severity == SecurityRisk.CRITICAL]


class EntraTokenValidator:
    """
    Comprehensive validator for Entra ID JWT tokens.
    
    This class performs thorough validation including:
    - Signature verification using JWKS
    - Issuer validation
    - Audience validation
    - Tenant ID validation
    - Expiration and timing checks
    - Algorithm security checks
    - Custom policy enforcement
    
    Example:
        >>> policy = ValidationPolicy(
        ...     expected_audiences=["api://my-app"],
        ...     expected_tenant_ids=["tenant-guid"]
        ... )
        >>> validator = EntraTokenValidator(policy)
        >>> result = validator.validate(token)
        >>> if not result.is_valid:
        ...     print(f"Validation failed: {result.validation_errors}")
    """
    
    # Common Entra ID issuer patterns
    ENTRA_ISSUER_PATTERNS = [
        r"https://login\.microsoftonline\.com/[a-f0-9-]+/v2\.0",
        r"https://login\.microsoftonline\.com/[a-f0-9-]+/",
        r"https://sts\.windows\.net/[a-f0-9-]+/",
        r"https://login\.microsoftonline\.us/[a-f0-9-]+/",  # US Gov
        r"https://login\.partner\.microsoftonline\.cn/[a-f0-9-]+/",  # China
    ]
    
    # JWKS endpoints for different environments
    JWKS_ENDPOINTS = {
        "global": "https://login.microsoftonline.com/common/discovery/v2.0/keys",
        "usgov": "https://login.microsoftonline.us/common/discovery/v2.0/keys",
        "china": "https://login.partner.microsoftonline.cn/common/discovery/v2.0/keys",
    }
    
    def __init__(
        self,
        policy: Optional[ValidationPolicy] = None,
        jwks_uri: Optional[str] = None,
        cache_jwks: bool = True
    ):
        """
        Initialize the token validator.
        
        Args:
            policy: Validation policy (uses default if not provided)
            jwks_uri: Custom JWKS URI (auto-detected if not provided)
            cache_jwks: Whether to cache JWKS keys
        """
        self.policy = policy or ValidationPolicy()
        self.jwks_uri = jwks_uri
        self.cache_jwks = cache_jwks
        self._jwks_client: Optional[PyJWKClient] = None
        
        logger.info("EntraTokenValidator initialized")
    
    def validate(
        self,
        token: str,
        custom_checks: Optional[List[callable]] = None
    ) -> TokenValidationResult:
        """
        Perform comprehensive token validation.
        
        Args:
            token: JWT token string
            custom_checks: Optional list of custom validation functions
        
        Returns:
            TokenValidationResult with all validation results
        """
        logger.info("Starting token validation")
        
        result = TokenValidationResult(is_valid=True)
        
        # Strip 'Bearer ' prefix if present
        token = token.strip()
        if token.lower().startswith('bearer '):
            token = token[7:].strip()
        
        try:
            # Decode token for inspection
            header = jwt.get_unverified_header(token)
            payload = jwt.decode(token, options={"verify_signature": False})
            
            # Perform validation checks in order
            self._validate_structure(token, header, payload, result)
            self._validate_algorithm(header, result)
            self._validate_signature(token, header, result)
            self._validate_issuer(payload, result)
            self._validate_audience(payload, result)
            self._validate_tenant_id(payload, result)
            self._validate_expiration(payload, result)
            self._validate_not_before(payload, result)
            self._validate_issued_at(payload, result)
            self._check_missing_claims(payload, result)
            self._detect_security_risks(header, payload, result)
            
            # Run custom checks if provided
            if custom_checks:
                self._run_custom_checks(token, header, payload, custom_checks, result)
            
            # Determine overall validity
            failed_critical_checks = [
                c for c in result.checks 
                if c.result == ValidationResult.FAIL and 
                c.severity in [SecurityRisk.CRITICAL, SecurityRisk.HIGH]
            ]
            
            if failed_critical_checks:
                result.is_valid = False
                result.validation_errors = [
                    f"{c.name}: {c.message}" for c in failed_critical_checks
                ]
            
            logger.info(
                f"Validation complete: valid={result.is_valid}, "
                f"checks={len(result.checks)}, findings={len(result.security_findings)}"
            )
            
        except Exception as e:
            logger.error(f"Validation error: {e}", exc_info=True)
            result.is_valid = False
            result.validation_errors.append(f"Validation exception: {str(e)}")
            result.checks.append(ValidationCheck(
                name="Validation Exception",
                result=ValidationResult.FAIL,
                severity=SecurityRisk.CRITICAL,
                message=str(e)
            ))
        
        return result
    
    def _validate_structure(
        self,
        token: str,
        header: Dict[str, Any],
        payload: Dict[str, Any],
        result: TokenValidationResult
    ) -> None:
        """Validate JWT structure."""
        parts = token.split('.')
        
        if len(parts) != 3:
            result.checks.append(ValidationCheck(
                name="Token Structure",
                result=ValidationResult.FAIL,
                severity=SecurityRisk.CRITICAL,
                message=f"Invalid JWT structure: expected 3 parts, got {len(parts)}",
                recommendation="Ensure token is valid JWT format: header.payload.signature"
            ))
        else:
            result.checks.append(ValidationCheck(
                name="Token Structure",
                result=ValidationResult.PASS,
                severity=SecurityRisk.INFO,
                message="Token has valid JWT structure"
            ))
    
    def _validate_algorithm(
        self,
        header: Dict[str, Any],
        result: TokenValidationResult
    ) -> None:
        """Validate token algorithm."""
        algorithm = header.get('alg', '').upper()
        
        # Check for 'none' algorithm
        if algorithm.lower() == 'none':
            if not self.policy.allow_none_algorithm:
                result.checks.append(ValidationCheck(
                    name="Algorithm - None",
                    result=ValidationResult.FAIL,
                    severity=SecurityRisk.CRITICAL,
                    message="Token uses 'none' algorithm (no signature)",
                    recommendation="Reject tokens with 'none' algorithm",
                    details={"algorithm": algorithm}
                ))
                result.security_findings.append(SecurityFinding(
                    severity=SecurityRisk.CRITICAL,
                    title="Algorithm 'none' Vulnerability",
                    description="Token bypasses signature verification",
                    recommendation="Configure validation to reject 'none' algorithm",
                    affected_claim="alg"
                ))
            return
        
        # Check for symmetric algorithms (potential confusion attack)
        symmetric_algorithms = ['HS256', 'HS384', 'HS512']
        if algorithm in symmetric_algorithms:
            if not self.policy.allow_symmetric_algorithms:
                result.checks.append(ValidationCheck(
                    name="Algorithm - Symmetric",
                    result=ValidationResult.FAIL,
                    severity=SecurityRisk.HIGH,
                    message=f"Token uses symmetric algorithm {algorithm} (expected asymmetric)",
                    recommendation="Entra ID tokens should use RS256/RS384/RS512",
                    details={"algorithm": algorithm}
                ))
                result.security_findings.append(SecurityFinding(
                    severity=SecurityRisk.HIGH,
                    title="Algorithm Confusion Risk",
                    description=f"Symmetric algorithm {algorithm} detected",
                    recommendation="Validate algorithm is RS256 or RS384",
                    affected_claim="alg"
                ))
            return
        
        # Check if algorithm is in allowed list
        if self.policy.allowed_algorithms and algorithm not in self.policy.allowed_algorithms:
            result.checks.append(ValidationCheck(
                name="Algorithm - Allowed List",
                result=ValidationResult.FAIL,
                severity=SecurityRisk.HIGH,
                message=f"Algorithm {algorithm} not in allowed list: {self.policy.allowed_algorithms}",
                recommendation="Use only approved algorithms",
                details={"algorithm": algorithm, "allowed": self.policy.allowed_algorithms}
            ))
        else:
            result.checks.append(ValidationCheck(
                name="Algorithm Validation",
                result=ValidationResult.PASS,
                severity=SecurityRisk.INFO,
                message=f"Algorithm {algorithm} is valid",
                details={"algorithm": algorithm}
            ))
    
    def _validate_signature(
        self,
        token: str,
        header: Dict[str, Any],
        result: TokenValidationResult
    ) -> None:
        """Validate token signature using JWKS."""
        if not self.policy.verify_signature:
            result.checks.append(ValidationCheck(
                name="Signature Verification",
                result=ValidationResult.SKIPPED,
                severity=SecurityRisk.INFO,
                message="Signature verification skipped by policy"
            ))
            return
        
        try:
            # Get JWKS client
            if not self._jwks_client:
                jwks_uri = self._get_jwks_uri(token)
                if jwks_uri:
                    self._jwks_client = PyJWKClient(
                        jwks_uri,
                        cache_keys=self.cache_jwks,
                        timeout=10
                    )
            
            if not self._jwks_client:
                result.checks.append(ValidationCheck(
                    name="Signature Verification",
                    result=ValidationResult.FAIL,
                    severity=SecurityRisk.HIGH,
                    message="Cannot verify signature: JWKS URI not available",
                    recommendation="Provide JWKS URI for signature verification"
                ))
                return
            
            # Get signing key
            signing_key = self._jwks_client.get_signing_key_from_jwt(token)
            
            # Verify signature
            jwt.decode(
                token,
                signing_key.key,
                algorithms=self.policy.allowed_algorithms,
                options={
                    "verify_signature": True,
                    "verify_exp": False,  # We check this separately
                    "verify_nbf": False,
                    "verify_iat": False,
                    "verify_aud": False,
                    "verify_iss": False
                }
            )
            
            result.checks.append(ValidationCheck(
                name="Signature Verification",
                result=ValidationResult.PASS,
                severity=SecurityRisk.INFO,
                message="Token signature is valid",
                details={"kid": header.get('kid')}
            ))
            
        except InvalidSignatureError as e:
            result.checks.append(ValidationCheck(
                name="Signature Verification",
                result=ValidationResult.FAIL,
                severity=SecurityRisk.CRITICAL,
                message=f"Invalid signature: {str(e)}",
                recommendation="Token signature verification failed - token may be forged"
            ))
            result.security_findings.append(SecurityFinding(
                severity=SecurityRisk.CRITICAL,
                title="Invalid Token Signature",
                description="Token signature verification failed",
                recommendation="Reject token - possible forgery attempt"
            ))
        except Exception as e:
            logger.error(f"Signature verification error: {e}")
            result.checks.append(ValidationCheck(
                name="Signature Verification",
                result=ValidationResult.FAIL,
                severity=SecurityRisk.HIGH,
                message=f"Signature verification error: {str(e)}",
                recommendation="Check JWKS configuration and connectivity"
            ))
    
    def _validate_issuer(
        self,
        payload: Dict[str, Any],
        result: TokenValidationResult
    ) -> None:
        """Validate issuer claim."""
        issuer = payload.get('iss')
        
        if not issuer:
            result.checks.append(ValidationCheck(
                name="Issuer - Presence",
                result=ValidationResult.FAIL,
                severity=SecurityRisk.HIGH,
                message="Missing 'iss' (issuer) claim",
                recommendation="Token must contain issuer claim",
                affected_claim="iss"
            ))
            return
        
        if not self.policy.verify_issuer:
            result.checks.append(ValidationCheck(
                name="Issuer Validation",
                result=ValidationResult.SKIPPED,
                severity=SecurityRisk.INFO,
                message="Issuer validation skipped by policy"
            ))
            return
        
        # Check if issuer matches Entra ID patterns
        is_entra_issuer = any(
            re.match(pattern, issuer) 
            for pattern in self.ENTRA_ISSUER_PATTERNS
        )
        
        if not is_entra_issuer:
            result.checks.append(ValidationCheck(
                name="Issuer - Entra Pattern",
                result=ValidationResult.WARNING,
                severity=SecurityRisk.MEDIUM,
                message=f"Issuer does not match Entra ID patterns: {issuer}",
                recommendation="Verify issuer is from Microsoft Entra ID",
                details={"issuer": issuer}
            ))
        
        # Check against expected issuers if provided
        if self.policy.expected_issuers:
            if issuer not in self.policy.expected_issuers:
                result.checks.append(ValidationCheck(
                    name="Issuer - Expected Value",
                    result=ValidationResult.FAIL,
                    severity=SecurityRisk.HIGH,
                    message=f"Issuer {issuer} not in expected list",
                    recommendation="Validate issuer matches your tenant",
                    details={
                        "actual": issuer,
                        "expected": self.policy.expected_issuers
                    }
                ))
            else:
                result.checks.append(ValidationCheck(
                    name="Issuer Validation",
                    result=ValidationResult.PASS,
                    severity=SecurityRisk.INFO,
                    message="Issuer is valid",
                    details={"issuer": issuer}
                ))
        else:
            result.checks.append(ValidationCheck(
                name="Issuer Validation",
                result=ValidationResult.PASS,
                severity=SecurityRisk.INFO,
                message="Issuer claim present",
                details={"issuer": issuer}
            ))
    
    def _validate_audience(
        self,
        payload: Dict[str, Any],
        result: TokenValidationResult
    ) -> None:
        """Validate audience claim."""
        audience = payload.get('aud')
        
        if not audience:
            result.checks.append(ValidationCheck(
                name="Audience - Presence",
                result=ValidationResult.FAIL,
                severity=SecurityRisk.HIGH,
                message="Missing 'aud' (audience) claim",
                recommendation="Token must contain audience claim",
                affected_claim="aud"
            ))
            return
        
        if not self.policy.verify_audience:
            result.checks.append(ValidationCheck(
                name="Audience Validation",
                result=ValidationResult.SKIPPED,
                severity=SecurityRisk.INFO,
                message="Audience validation skipped by policy"
            ))
            return
        
        # Normalize audience to list
        audiences = [audience] if isinstance(audience, str) else audience
        
        # Check against expected audiences if provided
        if self.policy.expected_audiences:
            matching_audiences = set(audiences) & set(self.policy.expected_audiences)
            
            if not matching_audiences:
                result.checks.append(ValidationCheck(
                    name="Audience - Expected Value",
                    result=ValidationResult.FAIL,
                    severity=SecurityRisk.HIGH,
                    message=f"Audience {audiences} not in expected list",
                    recommendation="Token audience must match your application",
                    details={
                        "actual": audiences,
                        "expected": self.policy.expected_audiences
                    }
                ))
                result.security_findings.append(SecurityFinding(
                    severity=SecurityRisk.HIGH,
                    title="Audience Mismatch",
                    description="Token audience does not match application",
                    recommendation="Reject token - may be intended for different application",
                    affected_claim="aud"
                ))
            else:
                result.checks.append(ValidationCheck(
                    name="Audience Validation",
                    result=ValidationResult.PASS,
                    severity=SecurityRisk.INFO,
                    message="Audience is valid",
                    details={"audience": audiences}
                ))
        else:
            result.checks.append(ValidationCheck(
                name="Audience Validation",
                result=ValidationResult.PASS,
                severity=SecurityRisk.INFO,
                message="Audience claim present",
                details={"audience": audiences}
            ))
    
    def _validate_tenant_id(
        self,
        payload: Dict[str, Any],
        result: TokenValidationResult
    ) -> None:
        """Validate tenant ID claim."""
        tenant_id = payload.get('tid')
        
        if not tenant_id:
            result.checks.append(ValidationCheck(
                name="Tenant ID - Presence",
                result=ValidationResult.WARNING,
                severity=SecurityRisk.MEDIUM,
                message="Missing 'tid' (tenant ID) claim",
                recommendation="Validate tenant context for multi-tenant apps",
                affected_claim="tid"
            ))
            return
        
        if not self.policy.verify_tenant_id:
            result.checks.append(ValidationCheck(
                name="Tenant ID Validation",
                result=ValidationResult.SKIPPED,
                severity=SecurityRisk.INFO,
                message="Tenant ID validation skipped by policy"
            ))
            return
        
        # Check against expected tenant IDs if provided
        if self.policy.expected_tenant_ids:
            if tenant_id not in self.policy.expected_tenant_ids:
                result.checks.append(ValidationCheck(
                    name="Tenant ID - Expected Value",
                    result=ValidationResult.FAIL,
                    severity=SecurityRisk.HIGH,
                    message=f"Tenant ID {tenant_id} not in expected list",
                    recommendation="Enforce tenant isolation in multi-tenant applications",
                    details={
                        "actual": tenant_id,
                        "expected": self.policy.expected_tenant_ids
                    }
                ))
                result.security_findings.append(SecurityFinding(
                    severity=SecurityRisk.HIGH,
                    title="Tenant ID Mismatch",
                    description="Token from unexpected tenant",
                    recommendation="Reject token - possible cross-tenant attack",
                    affected_claim="tid"
                ))
            else:
                result.checks.append(ValidationCheck(
                    name="Tenant ID Validation",
                    result=ValidationResult.PASS,
                    severity=SecurityRisk.INFO,
                    message="Tenant ID is valid",
                    details={"tenant_id": tenant_id}
                ))
        else:
            result.checks.append(ValidationCheck(
                name="Tenant ID Validation",
                result=ValidationResult.PASS,
                severity=SecurityRisk.INFO,
                message="Tenant ID claim present",
                details={"tenant_id": tenant_id}
            ))
    
    def _validate_expiration(
        self,
        payload: Dict[str, Any],
        result: TokenValidationResult
    ) -> None:
        """Validate token expiration."""
        exp = payload.get('exp')
        
        if not exp:
            result.checks.append(ValidationCheck(
                name="Expiration - Presence",
                result=ValidationResult.FAIL,
                severity=SecurityRisk.HIGH,
                message="Missing 'exp' (expiration) claim",
                recommendation="Token must have expiration time",
                affected_claim="exp"
            ))
            return
        
        if not self.policy.verify_expiration:
            result.checks.append(ValidationCheck(
                name="Expiration Validation",
                result=ValidationResult.SKIPPED,
                severity=SecurityRisk.INFO,
                message="Expiration validation skipped by policy"
            ))
            return
        
        current_time = datetime.now(timezone.utc).timestamp()
        
        # Apply clock skew
        if current_time > (exp + self.policy.clock_skew_seconds):
            time_expired = int(current_time - exp)
            result.checks.append(ValidationCheck(
                name="Expiration Check",
                result=ValidationResult.FAIL,
                severity=SecurityRisk.HIGH,
                message=f"Token expired {time_expired} seconds ago",
                recommendation="Reject expired tokens",
                details={"expired_seconds_ago": time_expired}
            ))
            result.security_findings.append(SecurityFinding(
                severity=SecurityRisk.HIGH,
                title="Expired Token",
                description=f"Token expired {time_expired} seconds ago",
                recommendation="Reject token and reauthenticate",
                affected_claim="exp"
            ))
        else:
            time_to_expiry = int(exp - current_time)
            result.checks.append(ValidationCheck(
                name="Expiration Check",
                result=ValidationResult.PASS,
                severity=SecurityRisk.INFO,
                message=f"Token valid for {time_to_expiry} more seconds",
                details={"seconds_to_expiry": time_to_expiry}
            ))
    
    def _validate_not_before(
        self,
        payload: Dict[str, Any],
        result: TokenValidationResult
    ) -> None:
        """Validate not-before claim."""
        nbf = payload.get('nbf')
        
        if not nbf:
            result.checks.append(ValidationCheck(
                name="Not Before - Presence",
                result=ValidationResult.WARNING,
                severity=SecurityRisk.LOW,
                message="Missing 'nbf' (not before) claim",
                recommendation="Consider validating not-before time",
                affected_claim="nbf"
            ))
            return
        
        if not self.policy.verify_not_before:
            result.checks.append(ValidationCheck(
                name="Not Before Validation",
                result=ValidationResult.SKIPPED,
                severity=SecurityRisk.INFO,
                message="Not-before validation skipped by policy"
            ))
            return
        
        current_time = datetime.now(timezone.utc).timestamp()
        
        # Apply clock skew
        if current_time < (nbf - self.policy.clock_skew_seconds):
            time_until_valid = int(nbf - current_time)
            result.checks.append(ValidationCheck(
                name="Not Before Check",
                result=ValidationResult.FAIL,
                severity=SecurityRisk.MEDIUM,
                message=f"Token not valid for {time_until_valid} more seconds",
                recommendation="Token used before its valid time",
                details={"seconds_until_valid": time_until_valid}
            ))
        else:
            result.checks.append(ValidationCheck(
                name="Not Before Check",
                result=ValidationResult.PASS,
                severity=SecurityRisk.INFO,
                message="Token is within valid time range"
            ))
    
    def _validate_issued_at(
        self,
        payload: Dict[str, Any],
        result: TokenValidationResult
    ) -> None:
        """Validate issued-at claim and token age."""
        iat = payload.get('iat')
        
        if not iat:
            return
        
        if not self.policy.max_token_age_seconds:
            return
        
        current_time = datetime.now(timezone.utc).timestamp()
        token_age = int(current_time - iat)
        
        if token_age > self.policy.max_token_age_seconds:
            result.checks.append(ValidationCheck(
                name="Token Age Check",
                result=ValidationResult.WARNING,
                severity=SecurityRisk.MEDIUM,
                message=f"Token age ({token_age}s) exceeds maximum ({self.policy.max_token_age_seconds}s)",
                recommendation="Use shorter token lifetimes",
                details={
                    "token_age_seconds": token_age,
                    "max_age_seconds": self.policy.max_token_age_seconds
                }
            ))
    
    def _check_missing_claims(
        self,
        payload: Dict[str, Any],
        result: TokenValidationResult
    ) -> None:
        """Check for missing important claims."""
        important_claims = {
            'iss': ('Issuer', SecurityRisk.HIGH),
            'aud': ('Audience', SecurityRisk.HIGH),
            'exp': ('Expiration', SecurityRisk.HIGH),
            'sub': ('Subject', SecurityRisk.MEDIUM),
            'tid': ('Tenant ID', SecurityRisk.MEDIUM),
        }
        
        for claim, (name, severity) in important_claims.items():
            if claim not in payload:
                result.checks.append(ValidationCheck(
                    name=f"Missing Claim - {name}",
                    result=ValidationResult.WARNING,
                    severity=severity,
                    message=f"Token missing '{claim}' claim",
                    recommendation=f"Include {name.lower()} claim for proper validation",
                    details={"missing_claim": claim}
                ))
    
    def _detect_security_risks(
        self,
        header: Dict[str, Any],
        payload: Dict[str, Any],
        result: TokenValidationResult
    ) -> None:
        """Detect additional security risks."""
        # Check for overly broad scopes
        scopes = payload.get('scp', '').split() if isinstance(payload.get('scp'), str) else []
        risky_scopes = ['User.Read.All', 'Directory.Read.All', 'Directory.ReadWrite.All']
        detected_risky = [s for s in scopes if s in risky_scopes]
        
        if detected_risky:
            result.security_findings.append(SecurityFinding(
                severity=SecurityRisk.MEDIUM,
                title="Broad Permission Scopes",
                description=f"Token has broad scopes: {', '.join(detected_risky)}",
                recommendation="Apply principle of least privilege",
                affected_claim="scp",
                details={"risky_scopes": detected_risky}
            ))
        
        # Check for admin roles
        roles = payload.get('roles', [])
        admin_roles = [r for r in roles if 'admin' in r.lower()]
        if admin_roles:
            result.security_findings.append(SecurityFinding(
                severity=SecurityRisk.HIGH,
                title="Administrative Roles Detected",
                description=f"Token contains admin roles: {', '.join(admin_roles)}",
                recommendation="Carefully validate admin token usage",
                affected_claim="roles",
                details={"admin_roles": admin_roles}
            ))
    
    def _run_custom_checks(
        self,
        token: str,
        header: Dict[str, Any],
        payload: Dict[str, Any],
        custom_checks: List[callable],
        result: TokenValidationResult
    ) -> None:
        """Run custom validation checks."""
        for check_func in custom_checks:
            try:
                check_result = check_func(token, header, payload)
                if isinstance(check_result, ValidationCheck):
                    result.checks.append(check_result)
                elif isinstance(check_result, list):
                    result.checks.extend(check_result)
            except Exception as e:
                logger.error(f"Custom check error: {e}", exc_info=True)
                result.checks.append(ValidationCheck(
                    name="Custom Check Error",
                    result=ValidationResult.FAIL,
                    severity=SecurityRisk.MEDIUM,
                    message=f"Custom check failed: {str(e)}"
                ))
    
    def _get_jwks_uri(self, token: str) -> Optional[str]:
        """Get JWKS URI from token issuer or configuration."""
        if self.jwks_uri:
            return self.jwks_uri
        
        try:
            payload = jwt.decode(token, options={"verify_signature": False})
            issuer = payload.get('iss', '')
            
            # Determine environment
            if 'microsoftonline.us' in issuer:
                return self.JWKS_ENDPOINTS['usgov']
            elif 'microsoftonline.cn' in issuer:
                return self.JWKS_ENDPOINTS['china']
            else:
                return self.JWKS_ENDPOINTS['global']
        except Exception as e:
            logger.error(f"Failed to get JWKS URI: {e}")
            return None
    
    def validate_against_expected_values(
        self,
        token: str,
        expected_issuer: Optional[str] = None,
        expected_audience: Optional[str] = None,
        expected_tenant_id: Optional[str] = None
    ) -> TokenValidationResult:
        """
        Convenience method to validate token against specific expected values.
        
        Args:
            token: JWT token string
            expected_issuer: Expected issuer value
            expected_audience: Expected audience value
            expected_tenant_id: Expected tenant ID
        
        Returns:
            TokenValidationResult
        """
        # Create temporary policy
        temp_policy = ValidationPolicy(
            verify_signature=self.policy.verify_signature,
            verify_issuer=bool(expected_issuer),
            verify_audience=bool(expected_audience),
            verify_tenant_id=bool(expected_tenant_id),
            expected_issuers=[expected_issuer] if expected_issuer else [],
            expected_audiences=[expected_audience] if expected_audience else [],
            expected_tenant_ids=[expected_tenant_id] if expected_tenant_id else [],
        )
        
        # Temporarily swap policy
        original_policy = self.policy
        self.policy = temp_policy
        
        try:
            return self.validate(token)
        finally:
            self.policy = original_policy
