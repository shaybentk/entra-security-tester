"""
Entra ID Token Analyzer Module

This module provides comprehensive JWT token analysis capabilities for Entra ID tokens,
including decoding, inspection, and extraction of tenant context information.

Author: Security Testing Framework
License: MIT
"""

import base64
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List, Union
from enum import Enum

import jwt
from jwt.exceptions import (
    DecodeError,
    InvalidTokenError,
    InvalidSignatureError,
    ExpiredSignatureError,
    ImmatureSignatureError
)

# Configure logging
logger = logging.getLogger(__name__)


class TokenType(Enum):
    """Enumeration of token types."""
    ACCESS_TOKEN = "access_token"
    ID_TOKEN = "id_token"
    REFRESH_TOKEN = "refresh_token"
    UNKNOWN = "unknown"


class SecurityRisk(Enum):
    """Security risk severity levels."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class TokenHeader:
    """Represents the JWT header."""
    algorithm: str
    token_type: str = "JWT"
    key_id: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TokenClaims:
    """Represents JWT claims/payload."""
    issuer: Optional[str] = None
    audience: Optional[Union[str, List[str]]] = None
    subject: Optional[str] = None
    issued_at: Optional[int] = None
    expiration: Optional[int] = None
    not_before: Optional[int] = None
    tenant_id: Optional[str] = None
    object_id: Optional[str] = None
    app_id: Optional[str] = None
    roles: List[str] = field(default_factory=list)
    scopes: List[str] = field(default_factory=list)
    upn: Optional[str] = None
    email: Optional[str] = None
    name: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TenantContext:
    """Extracted tenant context information."""
    tenant_id: Optional[str] = None
    tenant_region: Optional[str] = None
    issuer: Optional[str] = None
    app_id: Optional[str] = None
    object_id: Optional[str] = None
    user_principal: Optional[str] = None
    email: Optional[str] = None
    roles: List[str] = field(default_factory=list)
    scopes: List[str] = field(default_factory=list)
    is_guest: bool = False
    raw_claims: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SecurityFinding:
    """Represents a security finding."""
    severity: SecurityRisk
    title: str
    description: str
    recommendation: str
    affected_claim: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TokenAnalysisResult:
    """Complete token analysis result."""
    token_type: TokenType
    header: TokenHeader
    claims: TokenClaims
    signature: str
    tenant_context: TenantContext
    is_valid_structure: bool
    is_expired: bool
    is_not_yet_valid: bool
    time_to_expiry: Optional[int] = None  # seconds
    security_findings: List[SecurityFinding] = field(default_factory=list)
    raw_token: str = ""
    analysis_timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class EntraTokenAnalyzer:
    """
    Main token analyzer for Entra ID JWT tokens.
    
    This class provides comprehensive analysis of JWT tokens including:
    - Token structure decoding
    - Claim extraction
    - Tenant context identification
    - Initial security assessment
    
    Example:
        >>> analyzer = EntraTokenAnalyzer()
        >>> result = analyzer.analyze(jwt_token)
        >>> print(f"Tenant ID: {result.tenant_context.tenant_id}")
        >>> print(f"Expires in: {result.time_to_expiry} seconds")
    """
    
    def __init__(self, strict_mode: bool = False):
        """
        Initialize the token analyzer.
        
        Args:
            strict_mode: If True, performs stricter validation checks
        """
        self.strict_mode = strict_mode
        logger.info(f"EntraTokenAnalyzer initialized (strict_mode={strict_mode})")
    
    def analyze(self, token: str) -> TokenAnalysisResult:
        """
        Perform comprehensive analysis of a JWT token.
        
        Args:
            token: JWT token string (Bearer prefix will be stripped)
        
        Returns:
            TokenAnalysisResult containing all analysis data
        
        Raises:
            ValueError: If token format is invalid
        """
        # Strip 'Bearer ' prefix if present
        token = token.strip()
        if token.lower().startswith('bearer '):
            token = token[7:].strip()
        
        logger.info("Starting token analysis")
        
        result = TokenAnalysisResult(
            token_type=TokenType.UNKNOWN,
            header=TokenHeader(algorithm="unknown"),
            claims=TokenClaims(),
            signature="",
            tenant_context=TenantContext(),
            is_valid_structure=False,
            is_expired=False,
            is_not_yet_valid=False,
            raw_token=token
        )
        
        try:
            # Decode token structure
            result.header = self._decode_header(token)
            result.claims = self._decode_claims(token)
            result.signature = self._extract_signature(token)
            result.is_valid_structure = True
            
            # Determine token type
            result.token_type = self._determine_token_type(result.claims)
            
            # Extract tenant context
            result.tenant_context = self._extract_tenant_context(result.claims)
            
            # Check expiration
            result.is_expired = self._check_expired(result.claims)
            result.is_not_yet_valid = self._check_not_yet_valid(result.claims)
            result.time_to_expiry = self._calculate_time_to_expiry(result.claims)
            
            # Perform initial security checks
            result.security_findings = self._initial_security_checks(
                result.header, result.claims
            )
            
            logger.info(
                f"Token analysis complete: type={result.token_type.value}, "
                f"expired={result.is_expired}, findings={len(result.security_findings)}"
            )
            
        except DecodeError as e:
            logger.error(f"Token decode error: {e}")
            result.security_findings.append(SecurityFinding(
                severity=SecurityRisk.CRITICAL,
                title="Invalid Token Structure",
                description=f"Token cannot be decoded: {str(e)}",
                recommendation="Ensure the token is a valid JWT format"
            ))
        except Exception as e:
            logger.error(f"Unexpected error during analysis: {e}", exc_info=True)
            result.security_findings.append(SecurityFinding(
                severity=SecurityRisk.HIGH,
                title="Analysis Error",
                description=f"Unexpected error: {str(e)}",
                recommendation="Check token format and try again"
            ))
        
        return result
    
    def _decode_header(self, token: str) -> TokenHeader:
        """
        Decode JWT header without verification.
        
        Args:
            token: JWT token string
        
        Returns:
            TokenHeader object
        """
        try:
            # Get the unverified header
            header = jwt.get_unverified_header(token)
            
            return TokenHeader(
                algorithm=header.get('alg', 'unknown'),
                token_type=header.get('typ', 'JWT'),
                key_id=header.get('kid'),
                raw=header
            )
        except Exception as e:
            logger.error(f"Failed to decode header: {e}")
            raise DecodeError(f"Invalid token header: {e}")
    
    def _decode_claims(self, token: str) -> TokenClaims:
        """
        Decode JWT claims/payload without verification.
        
        Args:
            token: JWT token string
        
        Returns:
            TokenClaims object
        """
        try:
            # Decode without verification to inspect claims
            payload = jwt.decode(
                token,
                options={
                    "verify_signature": False,
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                    "verify_aud": False
                }
            )
            
            # Extract scopes from 'scp' claim (space-separated)
            scopes = []
            if 'scp' in payload:
                scopes = payload['scp'].split() if isinstance(payload['scp'], str) else []
            
            # Extract roles
            roles = payload.get('roles', [])
            if not isinstance(roles, list):
                roles = [roles] if roles else []
            
            return TokenClaims(
                issuer=payload.get('iss'),
                audience=payload.get('aud'),
                subject=payload.get('sub'),
                issued_at=payload.get('iat'),
                expiration=payload.get('exp'),
                not_before=payload.get('nbf'),
                tenant_id=payload.get('tid'),
                object_id=payload.get('oid'),
                app_id=payload.get('appid') or payload.get('azp'),
                roles=roles,
                scopes=scopes,
                upn=payload.get('upn'),
                email=payload.get('email') or payload.get('preferred_username'),
                name=payload.get('name'),
                raw=payload
            )
        except Exception as e:
            logger.error(f"Failed to decode claims: {e}")
            raise DecodeError(f"Invalid token claims: {e}")
    
    def _extract_signature(self, token: str) -> str:
        """
        Extract the signature portion of the JWT.
        
        Args:
            token: JWT token string
        
        Returns:
            Base64-encoded signature string
        """
        parts = token.split('.')
        if len(parts) != 3:
            logger.warning(f"Token has {len(parts)} parts (expected 3)")
            return ""
        return parts[2]
    
    def _determine_token_type(self, claims: TokenClaims) -> TokenType:
        """
        Determine the type of token based on claims.
        
        Args:
            claims: TokenClaims object
        
        Returns:
            TokenType enum value
        """
        raw = claims.raw
        
        # ID tokens typically have 'ver' claim and authentication-related claims
        if 'ver' in raw and 'auth_time' in raw:
            return TokenType.ID_TOKEN
        
        # Access tokens typically have 'scp' or 'roles'
        if 'scp' in raw or 'roles' in raw:
            return TokenType.ACCESS_TOKEN
        
        # Refresh tokens are typically opaque, but if we can decode it...
        if 'refresh_token' in raw.get('token_type', '').lower():
            return TokenType.REFRESH_TOKEN
        
        return TokenType.UNKNOWN
    
    def _extract_tenant_context(self, claims: TokenClaims) -> TenantContext:
        """
        Extract comprehensive tenant context from token claims.
        
        Args:
            claims: TokenClaims object
        
        Returns:
            TenantContext object
        """
        raw = claims.raw
        
        # Determine tenant region from issuer
        tenant_region = None
        if claims.issuer:
            if 'microsoftonline.com' in claims.issuer:
                tenant_region = 'Global'
            elif 'microsoftonline.us' in claims.issuer:
                tenant_region = 'USGovernment'
            elif 'microsoftonline.cn' in claims.issuer:
                tenant_region = 'China'
        
        # Check if user is guest
        is_guest = False
        if claims.upn and '#EXT#' in claims.upn:
            is_guest = True
        if raw.get('idtyp') == 'guest':
            is_guest = True
        
        return TenantContext(
            tenant_id=claims.tenant_id,
            tenant_region=tenant_region,
            issuer=claims.issuer,
            app_id=claims.app_id,
            object_id=claims.object_id,
            user_principal=claims.upn,
            email=claims.email,
            roles=claims.roles,
            scopes=claims.scopes,
            is_guest=is_guest,
            raw_claims=raw
        )
    
    def _check_expired(self, claims: TokenClaims) -> bool:
        """
        Check if token is expired.
        
        Args:
            claims: TokenClaims object
        
        Returns:
            True if token is expired, False otherwise
        """
        if not claims.expiration:
            return False
        
        current_time = datetime.now(timezone.utc).timestamp()
        return current_time > claims.expiration
    
    def _check_not_yet_valid(self, claims: TokenClaims) -> bool:
        """
        Check if token is not yet valid (nbf check).
        
        Args:
            claims: TokenClaims object
        
        Returns:
            True if token is not yet valid, False otherwise
        """
        if not claims.not_before:
            return False
        
        current_time = datetime.now(timezone.utc).timestamp()
        return current_time < claims.not_before
    
    def _calculate_time_to_expiry(self, claims: TokenClaims) -> Optional[int]:
        """
        Calculate seconds until token expiration.
        
        Args:
            claims: TokenClaims object
        
        Returns:
            Seconds until expiration, or None if no expiration
        """
        if not claims.expiration:
            return None
        
        current_time = datetime.now(timezone.utc).timestamp()
        time_to_expiry = int(claims.expiration - current_time)
        return max(0, time_to_expiry)  # Return 0 if already expired
    
    def _initial_security_checks(
        self, 
        header: TokenHeader, 
        claims: TokenClaims
    ) -> List[SecurityFinding]:
        """
        Perform initial security checks on the token.
        
        Args:
            header: TokenHeader object
            claims: TokenClaims object
        
        Returns:
            List of SecurityFinding objects
        """
        findings: List[SecurityFinding] = []
        
        # Check for 'none' algorithm (critical vulnerability)
        if header.algorithm.lower() == 'none':
            findings.append(SecurityFinding(
                severity=SecurityRisk.CRITICAL,
                title="Algorithm 'none' Detected",
                description="Token uses 'none' algorithm, bypassing signature verification",
                recommendation="Reject tokens with 'none' algorithm",
                affected_claim="alg",
                details={"algorithm": header.algorithm}
            ))
        
        # Check for weak symmetric algorithms when asymmetric expected (RS256->HS256 confusion)
        if header.algorithm.upper() in ['HS256', 'HS384', 'HS512']:
            findings.append(SecurityFinding(
                severity=SecurityRisk.CRITICAL,
                title="Algorithm Confusion: RS256->HS256 Attack Risk",
                description=(
                    f"Token uses symmetric algorithm {header.algorithm}. Entra ID tokens "
                    "should always use asymmetric algorithms (RS256/RS384/RS512). A symmetric "
                    "algorithm may indicate an algorithm confusion attack where the attacker "
                    "signs the token with the public RSA key as an HMAC secret."
                ),
                recommendation=(
                    "1. Reject all tokens using HS256/HS384/HS512 algorithms. "
                    "2. Enforce an algorithm whitelist: only RS256, RS384, RS512. "
                    "3. Configure JWT libraries to specify expected algorithm explicitly. "
                    "4. Never allow the token header alone to dictate the verification algorithm."
                ),
                affected_claim="alg",
                details={"algorithm": header.algorithm, "attack": "RS256_to_HS256_confusion"}
            ))
        
        # Check for missing issuer
        if not claims.issuer:
            findings.append(SecurityFinding(
                severity=SecurityRisk.HIGH,
                title="Missing Issuer Claim",
                description="Token does not contain 'iss' (issuer) claim",
                recommendation="Always validate issuer claim",
                affected_claim="iss"
            ))
        
        # Check for missing audience
        if not claims.audience:
            findings.append(SecurityFinding(
                severity=SecurityRisk.HIGH,
                title="Missing Audience Claim",
                description="Token does not contain 'aud' (audience) claim",
                recommendation="Always validate audience claim",
                affected_claim="aud"
            ))
        
        # Check for missing tenant ID
        if not claims.tenant_id:
            findings.append(SecurityFinding(
                severity=SecurityRisk.MEDIUM,
                title="Missing Tenant ID",
                description="Token does not contain 'tid' (tenant ID) claim",
                recommendation="Validate tenant context for multi-tenant applications",
                affected_claim="tid"
            ))
        
        # Check for missing expiration
        if not claims.expiration:
            findings.append(SecurityFinding(
                severity=SecurityRisk.HIGH,
                title="Missing Expiration Claim",
                description="Token does not contain 'exp' (expiration) claim",
                recommendation="Always validate token expiration",
                affected_claim="exp"
            ))
        
        # Check for overly long validity period (> 24 hours)
        if claims.issued_at and claims.expiration:
            validity_period = claims.expiration - claims.issued_at
            if validity_period > 86400:  # 24 hours in seconds
                findings.append(SecurityFinding(
                    severity=SecurityRisk.MEDIUM,
                    title="Long Token Validity Period",
                    description=f"Token valid for {validity_period // 3600} hours",
                    recommendation="Use shorter token lifetimes for better security",
                    affected_claim="exp",
                    details={"validity_hours": validity_period // 3600}
                ))
        
        # Check for broad scopes that might indicate excessive permissions
        risky_scopes = ['User.Read.All', 'Directory.Read.All', 'Directory.ReadWrite.All']
        detected_risky_scopes = [s for s in claims.scopes if s in risky_scopes]
        if detected_risky_scopes:
            findings.append(SecurityFinding(
                severity=SecurityRisk.MEDIUM,
                title="Broad Permission Scopes Detected",
                description=f"Token contains broad scopes: {', '.join(detected_risky_scopes)}",
                recommendation="Use least privilege principle, request only necessary scopes",
                affected_claim="scp",
                details={"risky_scopes": detected_risky_scopes}
            ))

        # nOAuth check: email claim used without email_verified (CVE-2024-38021)
        raw = claims.raw
        if raw.get('email') and not raw.get('email_verified'):
            findings.append(SecurityFinding(
                severity=SecurityRisk.HIGH,
                title="nOAuth Risk: Email Claim Without Verification",
                description=(
                    f"Token contains 'email' claim ({raw.get('email')}) but lacks "
                    "'email_verified' claim. If the application uses email for authorization, "
                    "an attacker could modify their email in a federated IdP to impersonate "
                    "another user (nOAuth attack)."
                ),
                recommendation=(
                    "Never use the email claim for authorization without checking email_verified=true. "
                    "Use 'sub' or 'oid' claims as stable user identifiers instead."
                ),
                affected_claim="email",
                details={"email": raw.get('email'), "email_verified": raw.get('email_verified')}
            ))

        # Check for missing Token Protection (cnf claim for proof-of-possession)
        if not raw.get('cnf'):
            findings.append(SecurityFinding(
                severity=SecurityRisk.LOW,
                title="No Token Binding (Proof-of-Possession)",
                description=(
                    "Token lacks 'cnf' (confirmation) claim for proof-of-possession binding. "
                    "Tokens without binding can be replayed from any machine if intercepted."
                ),
                recommendation=(
                    "Enable Token Protection in Conditional Access policies to bind tokens "
                    "to the requesting device's cryptographic key."
                ),
                affected_claim="cnf"
            ))

        # Check for xms_cc (client capabilities) - indicates CAE support
        if raw.get('xms_cc') and 'cp1' in str(raw.get('xms_cc', '')):
            findings.append(SecurityFinding(
                severity=SecurityRisk.INFO,
                title="Continuous Access Evaluation (CAE) Enabled",
                description="Token indicates CAE support via xms_cc claim with cp1 capability.",
                recommendation="CAE is a positive security feature. Ensure all clients support it.",
                affected_claim="xms_cc",
                details={"xms_cc": raw.get('xms_cc')}
            ))

        return findings
    
    def decode_without_verification(self, token: str) -> Dict[str, Any]:
        """
        Decode token without any verification (for inspection only).
        
        Args:
            token: JWT token string
        
        Returns:
            Dictionary containing header and payload
        
        Warning:
            This method does not verify the token signature. Use only for inspection.
        """
        token = token.strip()
        if token.lower().startswith('bearer '):
            token = token[7:].strip()
        
        try:
            header = jwt.get_unverified_header(token)
            payload = jwt.decode(
                token,
                options={"verify_signature": False}
            )
            
            return {
                "header": header,
                "payload": payload,
                "signature": self._extract_signature(token)
            }
        except Exception as e:
            logger.error(f"Failed to decode token: {e}")
            raise DecodeError(f"Cannot decode token: {e}")
