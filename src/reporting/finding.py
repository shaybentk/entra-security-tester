"""
Security Finding Data Structures

This module provides data structures for security findings discovered during
Entra ID security testing, including severity classification and remediation guidance.
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from typing import Dict, Any, Optional, List


class FindingSeverity(Enum):
    """
    Finding severity levels based on potential impact.
    
    CRITICAL: Immediate action required - active exploitation possible
    HIGH: Significant risk - should be addressed urgently
    MEDIUM: Moderate risk - should be addressed in normal cycle
    LOW: Minor risk or best practice violation
    INFO: Informational - no direct security impact
    """
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    
    @property
    def priority(self) -> int:
        """Return numeric priority for sorting (higher = more severe)"""
        return {
            FindingSeverity.CRITICAL: 5,
            FindingSeverity.HIGH: 4,
            FindingSeverity.MEDIUM: 3,
            FindingSeverity.LOW: 2,
            FindingSeverity.INFO: 1,
        }[self]
    
    @property
    def color(self) -> str:
        """Return color code for UI rendering"""
        return {
            FindingSeverity.CRITICAL: "#DC143C",  # Crimson
            FindingSeverity.HIGH: "#FF4500",      # Orange Red
            FindingSeverity.MEDIUM: "#FFA500",    # Orange
            FindingSeverity.LOW: "#FFD700",       # Gold
            FindingSeverity.INFO: "#4169E1",      # Royal Blue
        }[self]
    
    @property
    def emoji(self) -> str:
        """Return emoji for terminal rendering"""
        return {
            FindingSeverity.CRITICAL: "🔴",
            FindingSeverity.HIGH: "🟠",
            FindingSeverity.MEDIUM: "🟡",
            FindingSeverity.LOW: "🟢",
            FindingSeverity.INFO: "🔵",
        }[self]


class FindingCategory(Enum):
    """Category of security finding by testing module"""
    DISCOVERY = "discovery"
    TOKEN_VALIDATION = "token_validation"
    TOKEN_MANIPULATION = "token_manipulation"
    IDOR = "idor"
    OAUTH_FLOW = "oauth_flow"
    FUZZING = "fuzzing"
    PERMISSION_AUDIT = "permission_audit"
    TENANT_ISOLATION = "tenant_isolation"
    CONFIGURATION = "configuration"
    INFORMATION_DISCLOSURE = "information_disclosure"


class FindingStatus(Enum):
    """Status of finding"""
    NEW = "new"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    MITIGATED = "mitigated"
    ACCEPTED_RISK = "accepted_risk"


@dataclass
class RemediationGuidance:
    """Remediation guidance for a security finding"""
    
    summary: str
    """Brief remediation summary"""
    
    detailed_steps: List[str] = field(default_factory=list)
    """Step-by-step remediation instructions"""
    
    code_examples: Dict[str, str] = field(default_factory=dict)
    """Code examples for remediation (language -> code)"""
    
    references: List[str] = field(default_factory=list)
    """External references and documentation links"""
    
    estimated_effort: Optional[str] = None
    """Estimated effort to remediate (e.g., "1-2 hours", "1 day")"""
    
    prerequisites: List[str] = field(default_factory=list)
    """Prerequisites for remediation"""
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization"""
        return asdict(self)


@dataclass
class Finding:
    """
    A security finding from Entra ID security testing.
    
    This aggregates findings from all testing modules into a unified structure
    for comprehensive reporting.
    """
    
    # Core identification
    id: str
    """Unique finding identifier"""
    
    title: str
    """Brief title of the finding"""
    
    description: str
    """Detailed description of the finding"""
    
    severity: FindingSeverity
    """Severity level of the finding"""
    
    category: FindingCategory
    """Category/module that generated this finding"""
    
    # Classification
    status: FindingStatus = FindingStatus.NEW
    """Current status of the finding"""
    
    confidence: float = 1.0
    """Confidence level (0.0 to 1.0)"""
    
    cvss_score: Optional[float] = None
    """CVSS score if applicable"""
    
    cwe_ids: List[str] = field(default_factory=list)
    """Related CWE identifiers"""
    
    # Target information
    target_url: Optional[str] = None
    """Target URL where finding was discovered"""
    
    target_endpoint: Optional[str] = None
    """Specific endpoint affected"""
    
    tenant_id: Optional[str] = None
    """Affected tenant ID"""
    
    app_id: Optional[str] = None
    """Affected application ID"""
    
    # Evidence
    evidence: Dict[str, Any] = field(default_factory=dict)
    """Supporting evidence (requests, responses, tokens, etc.)"""
    
    proof_of_concept: Optional[str] = None
    """Proof of concept demonstrating the issue"""
    
    affected_components: List[str] = field(default_factory=list)
    """List of affected components or claims"""
    
    # Impact assessment
    impact_description: Optional[str] = None
    """Description of potential impact"""
    
    attack_complexity: Optional[str] = None
    """Attack complexity (LOW, MEDIUM, HIGH)"""
    
    privileges_required: Optional[str] = None
    """Privileges required to exploit (NONE, LOW, HIGH)"""
    
    # Remediation
    remediation: Optional[RemediationGuidance] = None
    """Remediation guidance"""
    
    # Metadata
    discovered_at: datetime = field(default_factory=datetime.utcnow)
    """When the finding was discovered"""
    
    module_version: Optional[str] = None
    """Version of the module that found this issue"""
    
    scanner_info: Dict[str, Any] = field(default_factory=dict)
    """Additional scanner metadata"""
    
    tags: List[str] = field(default_factory=list)
    """Custom tags for filtering/organizing"""
    
    def __post_init__(self):
        """Validate and normalize finding data"""
        # Ensure id is set
        if not self.id:
            import hashlib
            import json
            content = f"{self.title}{self.category.value}{self.target_url}{self.discovered_at}"
            self.id = hashlib.sha256(content.encode()).hexdigest()[:16]
        
        # Ensure confidence is in valid range
        if not 0.0 <= self.confidence <= 1.0:
            self.confidence = max(0.0, min(1.0, self.confidence))
    
    def to_dict(self, include_evidence: bool = True) -> Dict[str, Any]:
        """
        Convert finding to dictionary for serialization.
        
        Args:
            include_evidence: Whether to include full evidence (may be large)
            
        Returns:
            Dictionary representation of the finding
        """
        data = {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "category": self.category.value,
            "status": self.status.value,
            "confidence": self.confidence,
            "cvss_score": self.cvss_score,
            "cwe_ids": self.cwe_ids,
            "target_url": self.target_url,
            "target_endpoint": self.target_endpoint,
            "tenant_id": self.tenant_id,
            "app_id": self.app_id,
            "proof_of_concept": self.proof_of_concept,
            "affected_components": self.affected_components,
            "impact_description": self.impact_description,
            "attack_complexity": self.attack_complexity,
            "privileges_required": self.privileges_required,
            "discovered_at": self.discovered_at.isoformat(),
            "module_version": self.module_version,
            "scanner_info": self.scanner_info,
            "tags": self.tags,
        }
        
        if include_evidence:
            data["evidence"] = self.evidence
        
        if self.remediation:
            data["remediation"] = self.remediation.to_dict()
        
        return data
    
    def matches_severity(self, min_severity: FindingSeverity) -> bool:
        """
        Check if finding meets minimum severity threshold.
        
        Args:
            min_severity: Minimum severity level
            
        Returns:
            True if finding severity >= min_severity
        """
        return self.severity.priority >= min_severity.priority
    
    def matches_category(self, categories: List[FindingCategory]) -> bool:
        """
        Check if finding matches any of the specified categories.
        
        Args:
            categories: List of categories to match
            
        Returns:
            True if finding category in categories
        """
        return self.category in categories
    
    def matches_tags(self, tags: List[str]) -> bool:
        """
        Check if finding has any of the specified tags.
        
        Args:
            tags: List of tags to match
            
        Returns:
            True if finding has any matching tag
        """
        return any(tag in self.tags for tag in tags)
    
    @classmethod
    def from_discovery_result(cls, result: Any) -> "Finding":
        """
        Create Finding from DiscoveryResult.
        
        Args:
            result: DiscoveryResult from discovery module
            
        Returns:
            Finding object
        """
        severity = FindingSeverity.INFO
        if result.detected and result.confidence.value == "HIGH":
            severity = FindingSeverity.MEDIUM
        
        return cls(
            id="",  # Will be auto-generated
            title=f"Entra ID Authentication Detected: {result.auth_type.value}",
            description=f"Detected Entra ID protected application at {result.url}",
            severity=severity,
            category=FindingCategory.DISCOVERY,
            confidence=0.9 if result.confidence.value == "HIGH" else 0.7,
            target_url=result.url,
            evidence={
                "url_patterns": result.evidence.url_patterns,
                "header_patterns": result.evidence.header_patterns,
                "body_patterns": result.evidence.body_patterns,
                "http_status": result.http_status,
                "redirect_url": result.redirect_url,
            },
            tags=["discovery", result.auth_type.value.lower()],
        )
    
    @classmethod
    def from_security_finding(cls, sec_finding: Any, token_data: Dict[str, Any]) -> "Finding":
        """
        Create Finding from SecurityFinding (token analyzer).
        
        Args:
            sec_finding: SecurityFinding from token analyzer
            token_data: Additional token context
            
        Returns:
            Finding object
        """
        return cls(
            id="",
            title=sec_finding.title,
            description=sec_finding.description,
            severity=sec_finding.severity,
            category=FindingCategory.TOKEN_VALIDATION,
            target_url=token_data.get("target_url"),
            tenant_id=token_data.get("tenant_id"),
            app_id=token_data.get("app_id"),
            evidence={"token_claims": token_data.get("claims", {})},
            remediation=RemediationGuidance(
                summary=sec_finding.recommendation,
                detailed_steps=[sec_finding.recommendation],
            ),
            tags=["token", "analysis"],
        )
    
    @classmethod
    def from_validation_check(cls, check: Any, token_data: Dict[str, Any]) -> Optional["Finding"]:
        """
        Create Finding from ValidationCheck (token validator).
        
        Args:
            check: ValidationCheck from token validator
            token_data: Additional token context
            
        Returns:
            Finding object if check failed, None otherwise
        """
        if check.passed:
            return None
        
        # Map validation failures to severities
        severity_map = {
            "signature_valid": FindingSeverity.CRITICAL,
            "issuer_valid": FindingSeverity.HIGH,
            "audience_valid": FindingSeverity.HIGH,
            "not_expired": FindingSeverity.HIGH,
            "tenant_valid": FindingSeverity.HIGH,
            "algorithm_secure": FindingSeverity.CRITICAL,
        }
        
        severity = severity_map.get(check.check_name, FindingSeverity.MEDIUM)
        
        return cls(
            id="",
            title=f"Token Validation Failed: {check.check_name}",
            description=check.message or f"Token failed {check.check_name} validation",
            severity=severity,
            category=FindingCategory.TOKEN_VALIDATION,
            target_url=token_data.get("target_url"),
            tenant_id=token_data.get("tenant_id"),
            evidence=check.details or {},
            remediation=RemediationGuidance(
                summary=f"Ensure proper validation of {check.check_name} in token verification logic",
                detailed_steps=[
                    f"Implement strict {check.check_name} validation",
                    "Use a well-tested JWT validation library",
                    "Follow OIDC/OAuth 2.0 best practices",
                ],
                references=[
                    "https://learn.microsoft.com/en-us/azure/active-directory/develop/access-tokens",
                    "https://tools.ietf.org/html/rfc7519",
                ],
            ),
            tags=["token", "validation", check.check_name],
        )
    
    @classmethod
    def from_manipulation_result(cls, result: Any) -> "Finding":
        """
        Create Finding from ManipulationResult (token manipulator).
        
        Args:
            result: ManipulationResult from token manipulator
            
        Returns:
            Finding object
        """
        # Token manipulation findings are always high severity
        # as they indicate potential exploitation vectors
        severity_map = {
            "REMOVE_SIGNATURE": FindingSeverity.CRITICAL,
            "ALGORITHM_NONE": FindingSeverity.CRITICAL,
            "MODIFY_CLAIMS": FindingSeverity.HIGH,
            "EXTEND_EXPIRATION": FindingSeverity.HIGH,
            "ELEVATE_PRIVILEGES": FindingSeverity.CRITICAL,
        }
        
        severity = severity_map.get(result.manipulation_type.name, FindingSeverity.HIGH)
        
        return cls(
            id="",
            title=f"Token Manipulation Vector: {result.manipulation_type.value}",
            description=result.description or f"Successfully manipulated token using {result.manipulation_type.value}",
            severity=severity,
            category=FindingCategory.TOKEN_MANIPULATION,
            evidence={
                "original_token": result.original_token[:50] + "..." if result.original_token else None,
                "manipulated_token": result.manipulated_token[:50] + "..." if result.manipulated_token else None,
                "changes": result.changes,
            },
            impact_description="Token manipulation may allow privilege escalation or unauthorized access",
            attack_complexity="LOW" if result.success else "MEDIUM",
            tags=["token", "manipulation", result.manipulation_type.value.lower()],
        )
    
    @classmethod
    def from_fuzzing_result(cls, result: Any) -> Optional["Finding"]:
        """
        Create Finding from ExecutionResult (fuzzing).
        
        Args:
            result: ExecutionResult from fuzzing executor
            
        Returns:
            Finding object if vulnerability detected, None otherwise
        """
        # Only create findings for suspicious or successful fuzzing results
        if result.status.value not in ["success", "failed"]:
            return None
        
        # Analyze response to determine if it's a finding
        is_finding = cls._analyze_fuzzing_response(result)
        if not is_finding:
            return None
        
        # Map fuzzing severity to Finding severity
        severity_map = {
            "CRITICAL": FindingSeverity.CRITICAL,
            "HIGH": FindingSeverity.HIGH,
            "MEDIUM": FindingSeverity.MEDIUM,
            "LOW": FindingSeverity.LOW,
            "INFO": FindingSeverity.INFO,
        }
        
        severity = severity_map.get(result.severity, FindingSeverity.MEDIUM)
        
        return cls(
            id="",
            title=f"Fuzzing Vector {result.vector_id}: {result.name}",
            description=f"Fuzzing payload in category '{result.category}' produced suspicious response",
            severity=severity,
            category=FindingCategory.FUZZING,
            target_url=result.url,
            target_endpoint=result.url,
            evidence={
                "vector_id": result.vector_id,
                "method": result.method,
                "status_code": result.status_code,
                "response_time": result.response_time,
                "request_headers": result.request_headers,
                "response_headers": result.response_headers,
                "response_body_preview": result.response_body[:500] if result.response_body else None,
            },
            proof_of_concept=result.request_body,
            attack_complexity="MEDIUM",
            tags=["fuzzing", result.category.lower(), f"vector-{result.vector_id}"],
        )
    
    @staticmethod
    def _analyze_fuzzing_response(result: Any) -> bool:
        """
        Analyze fuzzing response to determine if it indicates a vulnerability.
        
        Args:
            result: ExecutionResult from fuzzing
            
        Returns:
            True if response suggests vulnerability
        """
        # Indicators of potential vulnerability:
        # 1. 200 OK with error payload (weak validation)
        # 2. 500 errors (potential injection)
        # 3. Unexpected redirects
        # 4. Different response from baseline
        # 5. Security headers missing
        
        if result.status_code == 200 and result.category in ["endpoint_fuzzing", "business_logic"]:
            return True
        
        if result.status_code >= 500:
            return True
        
        if result.redirects and len(result.redirects) > 0:
            return True
        
        # Check for security errors in response
        if result.response_body:
            error_indicators = [
                "error", "exception", "stack trace", "sql", "syntax",
                "unauthorized", "forbidden", "invalid"
            ]
            body_lower = result.response_body.lower()
            if any(indicator in body_lower for indicator in error_indicators):
                return True
        
        return False
