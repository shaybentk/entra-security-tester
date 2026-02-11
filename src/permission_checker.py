"""
Permission Enumeration and Risk Assessment Module

This module analyzes OAuth scopes and permissions granted to Entra ID applications,
identifying excessive permissions, risky scope combinations, and potential privilege
escalation vectors.

Author: Security Testing Framework
License: MIT
"""

import logging
import re
from dataclasses import dataclass, field
from typing import Dict, Any, Optional, List, Set, Tuple, Union
from enum import Enum
from datetime import datetime

from .token_analyzer import SecurityRisk, SecurityFinding


logger = logging.getLogger(__name__)


class PermissionType(Enum):
    """Types of permissions in Entra ID."""
    DELEGATED = "delegated"  # User context
    APPLICATION = "application"  # App-only context
    UNKNOWN = "unknown"


class ScopeCategory(Enum):
    """Categories of permission scopes."""
    USER = "user"
    MAIL = "mail"
    CALENDAR = "calendar"
    CONTACTS = "contacts"
    FILES = "files"
    DIRECTORY = "directory"
    GROUP = "group"
    DEVICE = "device"
    IDENTITY = "identity"
    SECURITY = "security"
    REPORTS = "reports"
    SITES = "sites"
    TEAMS = "teams"
    APPLICATION_ADMIN = "application_admin"
    OFFLINE_ACCESS = "offline_access"
    OPENID = "openid"
    PROFILE = "profile"
    EMAIL = "email"
    OTHER = "other"


class RiskLevel(Enum):
    """Risk levels for permissions."""
    CRITICAL = "CRITICAL"  # Can lead to tenant takeover
    HIGH = "HIGH"  # Sensitive data access or admin capabilities
    MEDIUM = "MEDIUM"  # Broad read access
    LOW = "LOW"  # Basic read-only
    INFO = "INFO"  # Standard OAuth scopes


@dataclass
class PermissionDefinition:
    """Definition of a single permission/scope."""
    name: str
    category: ScopeCategory
    permission_type: PermissionType
    risk_level: RiskLevel
    description: str
    requires_admin_consent: bool = False
    allows_data_access: bool = False
    allows_modification: bool = False
    is_privileged: bool = False


@dataclass
class GrantedPermission:
    """A permission that has been granted to an application."""
    scope: str
    definition: Optional[PermissionDefinition] = None
    granted_by: Optional[str] = None  # user or admin
    granted_at: Optional[datetime] = None
    consent_type: Optional[str] = None  # AllPrincipals, Principal, Admin


@dataclass
class PermissionAnalysis:
    """Analysis results for permission grants."""
    granted_permissions: List[GrantedPermission] = field(default_factory=list)
    excessive_permissions: List[str] = field(default_factory=list)
    privileged_permissions: List[str] = field(default_factory=list)
    offline_access_granted: bool = False
    admin_consent_required: bool = False
    risk_score: float = 0.0
    findings: List[SecurityFinding] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    
    def add_finding(self, finding: SecurityFinding) -> None:
        """Add a security finding."""
        self.findings.append(finding)
    
    def get_critical_findings(self) -> List[SecurityFinding]:
        """Get critical severity findings."""
        return [f for f in self.findings if f.severity == SecurityRisk.CRITICAL]
    
    def get_high_risk_permissions(self) -> List[GrantedPermission]:
        """Get permissions with high or critical risk."""
        return [
            p for p in self.granted_permissions
            if p.definition and p.definition.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
        ]


@dataclass
class ScopePattern:
    """Pattern for matching and categorizing scopes."""
    pattern: str
    category: ScopeCategory
    risk_level: RiskLevel
    permission_type: PermissionType = PermissionType.DELEGATED
    requires_admin: bool = False
    is_privileged: bool = False
    description: str = ""


class PermissionChecker:
    """
    Permission Enumeration and Risk Assessment
    
    Analyzes granted permissions and scopes to identify excessive privileges,
    security risks, and compliance issues in Entra ID applications.
    """
    
    # Comprehensive permission database
    PERMISSION_PATTERNS: List[ScopePattern] = [
        # === CRITICAL RISK - Administrative & Privileged ===
        ScopePattern(
            pattern=r"^Directory\.ReadWrite\.All$",
            category=ScopeCategory.DIRECTORY,
            risk_level=RiskLevel.CRITICAL,
            permission_type=PermissionType.APPLICATION,
            requires_admin=True,
            is_privileged=True,
            description="Full access to directory data - can modify all users, groups, and directory settings"
        ),
        ScopePattern(
            pattern=r"^RoleManagement\.ReadWrite\.Directory$",
            category=ScopeCategory.DIRECTORY,
            risk_level=RiskLevel.CRITICAL,
            permission_type=PermissionType.APPLICATION,
            requires_admin=True,
            is_privileged=True,
            description="Manage directory roles - can grant admin privileges"
        ),
        ScopePattern(
            pattern=r"^Application\.ReadWrite\.All$",
            category=ScopeCategory.APPLICATION_ADMIN,
            risk_level=RiskLevel.CRITICAL,
            permission_type=PermissionType.APPLICATION,
            requires_admin=True,
            is_privileged=True,
            description="Create and manage applications - can create backdoor apps"
        ),
        ScopePattern(
            pattern=r"^AppRoleAssignment\.ReadWrite\.All$",
            category=ScopeCategory.APPLICATION_ADMIN,
            risk_level=RiskLevel.CRITICAL,
            permission_type=PermissionType.APPLICATION,
            requires_admin=True,
            is_privileged=True,
            description="Manage app role assignments - can grant permissions to apps"
        ),
        ScopePattern(
            pattern=r"^Domain\.ReadWrite\.All$",
            category=ScopeCategory.DIRECTORY,
            risk_level=RiskLevel.CRITICAL,
            requires_admin=True,
            is_privileged=True,
            description="Full domain management capabilities"
        ),
        ScopePattern(
            pattern=r"^IdentityProvider\.ReadWrite\.All$",
            category=ScopeCategory.IDENTITY,
            risk_level=RiskLevel.CRITICAL,
            requires_admin=True,
            is_privileged=True,
            description="Manage identity providers - can modify authentication flows"
        ),
        
        # === HIGH RISK - Broad Access & Sensitive Data ===
        ScopePattern(
            pattern=r"^User\.ReadWrite\.All$",
            category=ScopeCategory.USER,
            risk_level=RiskLevel.HIGH,
            requires_admin=True,
            description="Read and update all users' profiles"
        ),
        ScopePattern(
            pattern=r"^Directory\.Read\.All$",
            category=ScopeCategory.DIRECTORY,
            risk_level=RiskLevel.HIGH,
            requires_admin=True,
            description="Read all directory data including users, groups, and apps"
        ),
        ScopePattern(
            pattern=r"^Group\.ReadWrite\.All$",
            category=ScopeCategory.GROUP,
            risk_level=RiskLevel.HIGH,
            requires_admin=True,
            description="Create, read, update and delete all groups"
        ),
        ScopePattern(
            pattern=r"^Mail\.ReadWrite$",
            category=ScopeCategory.MAIL,
            risk_level=RiskLevel.HIGH,
            description="Read and write access to user mailboxes"
        ),
        ScopePattern(
            pattern=r"^Mail\.ReadWrite\.All$",
            category=ScopeCategory.MAIL,
            risk_level=RiskLevel.HIGH,
            permission_type=PermissionType.APPLICATION,
            requires_admin=True,
            description="Read and write access to all mailboxes"
        ),
        ScopePattern(
            pattern=r"^Mail\.Send$",
            category=ScopeCategory.MAIL,
            risk_level=RiskLevel.HIGH,
            description="Send mail as any user"
        ),
        ScopePattern(
            pattern=r"^Files\.ReadWrite\.All$",
            category=ScopeCategory.FILES,
            risk_level=RiskLevel.HIGH,
            description="Full access to all files user can access"
        ),
        ScopePattern(
            pattern=r"^Sites\.ReadWrite\.All$",
            category=ScopeCategory.SITES,
            risk_level=RiskLevel.HIGH,
            description="Edit or delete items in all site collections"
        ),
        ScopePattern(
            pattern=r"^Calendars\.ReadWrite$",
            category=ScopeCategory.CALENDAR,
            risk_level=RiskLevel.HIGH,
            description="Full access to user calendars"
        ),
        ScopePattern(
            pattern=r"^SecurityEvents\.ReadWrite\.All$",
            category=ScopeCategory.SECURITY,
            risk_level=RiskLevel.HIGH,
            requires_admin=True,
            description="Read and update security events"
        ),
        ScopePattern(
            pattern=r"^Reports\.Read\.All$",
            category=ScopeCategory.REPORTS,
            risk_level=RiskLevel.HIGH,
            requires_admin=True,
            description="Read all usage reports"
        ),
        
        # === MEDIUM RISK - Selective Read Access ===
        ScopePattern(
            pattern=r"^User\.Read\.All$",
            category=ScopeCategory.USER,
            risk_level=RiskLevel.MEDIUM,
            requires_admin=True,
            description="Read all users' full profiles"
        ),
        ScopePattern(
            pattern=r"^Group\.Read\.All$",
            category=ScopeCategory.GROUP,
            risk_level=RiskLevel.MEDIUM,
            description="Read all group properties and memberships"
        ),
        ScopePattern(
            pattern=r"^Mail\.Read$",
            category=ScopeCategory.MAIL,
            risk_level=RiskLevel.MEDIUM,
            description="Read user mail"
        ),
        ScopePattern(
            pattern=r"^Calendars\.Read$",
            category=ScopeCategory.CALENDAR,
            risk_level=RiskLevel.MEDIUM,
            description="Read user calendars"
        ),
        ScopePattern(
            pattern=r"^Contacts\.Read$",
            category=ScopeCategory.CONTACTS,
            risk_level=RiskLevel.MEDIUM,
            description="Read user contacts"
        ),
        ScopePattern(
            pattern=r"^Files\.Read\.All$",
            category=ScopeCategory.FILES,
            risk_level=RiskLevel.MEDIUM,
            description="Read all files user can access"
        ),
        ScopePattern(
            pattern=r"^Sites\.Read\.All$",
            category=ScopeCategory.SITES,
            risk_level=RiskLevel.MEDIUM,
            description="Read items in all site collections"
        ),
        ScopePattern(
            pattern=r"^Device\.Read\.All$",
            category=ScopeCategory.DEVICE,
            risk_level=RiskLevel.MEDIUM,
            requires_admin=True,
            description="Read all devices"
        ),
        
        # === LOW RISK - Basic User Scopes ===
        ScopePattern(
            pattern=r"^User\.Read$",
            category=ScopeCategory.USER,
            risk_level=RiskLevel.LOW,
            description="Sign in and read user profile"
        ),
        ScopePattern(
            pattern=r"^User\.ReadBasic\.All$",
            category=ScopeCategory.USER,
            risk_level=RiskLevel.LOW,
            description="Read basic profiles of all users"
        ),
        ScopePattern(
            pattern=r"^Files\.Read$",
            category=ScopeCategory.FILES,
            risk_level=RiskLevel.LOW,
            description="Read user files"
        ),
        ScopePattern(
            pattern=r"^Calendars\.Read\.Shared$",
            category=ScopeCategory.CALENDAR,
            risk_level=RiskLevel.LOW,
            description="Read user and shared calendars"
        ),
        
        # === INFO - Standard OAuth Scopes ===
        ScopePattern(
            pattern=r"^openid$",
            category=ScopeCategory.OPENID,
            risk_level=RiskLevel.INFO,
            description="OpenID Connect sign-in"
        ),
        ScopePattern(
            pattern=r"^profile$",
            category=ScopeCategory.PROFILE,
            risk_level=RiskLevel.INFO,
            description="View user's basic profile"
        ),
        ScopePattern(
            pattern=r"^email$",
            category=ScopeCategory.EMAIL,
            risk_level=RiskLevel.INFO,
            description="View user's email address"
        ),
        ScopePattern(
            pattern=r"^offline_access$",
            category=ScopeCategory.OFFLINE_ACCESS,
            risk_level=RiskLevel.MEDIUM,  # Can be risky if combined with high-risk scopes
            description="Maintain access to data - grants refresh tokens"
        ),
    ]
    
    # High-risk scope combinations
    RISKY_COMBINATIONS: List[Tuple[List[str], str, RiskLevel]] = [
        (
            ["offline_access", r".*\.ReadWrite\.All"],
            "Long-lived access with write permissions to all resources",
            RiskLevel.CRITICAL
        ),
        (
            ["offline_access", r"Directory\..*\.All"],
            "Long-lived directory access - potential for persistent backdoor",
            RiskLevel.CRITICAL
        ),
        (
            [r"User\.ReadWrite\.All", r"Group\.ReadWrite\.All"],
            "Can modify all users and groups - privilege escalation risk",
            RiskLevel.CRITICAL
        ),
        (
            [r"Application\.ReadWrite\.All", r"AppRoleAssignment\.ReadWrite\.All"],
            "Can create apps and assign permissions - tenant takeover risk",
            RiskLevel.CRITICAL
        ),
        (
            [r"Mail\..*\.All", "offline_access"],
            "Persistent access to email - data exfiltration risk",
            RiskLevel.HIGH
        ),
        (
            [r"Files\.ReadWrite\.All", "offline_access"],
            "Persistent file modification access",
            RiskLevel.HIGH
        ),
    ]
    
    def __init__(self):
        """Initialize permission checker with pattern database."""
        self._load_permission_patterns()
    
    def _load_permission_patterns(self) -> None:
        """Compile regex patterns for efficient matching."""
        self._compiled_patterns: List[Tuple[re.Pattern, ScopePattern]] = [
            (re.compile(pattern.pattern, re.IGNORECASE), pattern)
            for pattern in self.PERMISSION_PATTERNS
        ]
    
    def analyze_scopes(self, scopes: Union[str, List[str]]) -> PermissionAnalysis:
        """
        Analyze OAuth scopes for security risks.
        
        Args:
            scopes: Space-separated scope string or list of scopes
            
        Returns:
            PermissionAnalysis with findings and recommendations
        """
        # Parse scopes
        if isinstance(scopes, str):
            scope_list = [s.strip() for s in scopes.split() if s.strip()]
        else:
            scope_list = scopes
        
        analysis = PermissionAnalysis()
        
        # Analyze each scope
        for scope in scope_list:
            granted_perm = self._analyze_single_scope(scope)
            analysis.granted_permissions.append(granted_perm)
            
            # Check for specific risks
            if scope.lower() == "offline_access":
                analysis.offline_access_granted = True
            
            if granted_perm.definition:
                if granted_perm.definition.requires_admin_consent:
                    analysis.admin_consent_required = True
                
                if granted_perm.definition.is_privileged:
                    analysis.privileged_permissions.append(scope)
                
                # Check for excessive permissions
                if granted_perm.definition.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
                    analysis.excessive_permissions.append(scope)
        
        # Check for risky combinations
        self._check_risky_combinations(scope_list, analysis)
        
        # Calculate risk score
        self._calculate_risk_score(analysis)
        
        # Generate findings
        self._generate_findings(analysis, scope_list)
        
        # Generate recommendations
        self._generate_recommendations(analysis)
        
        return analysis
    
    def _analyze_single_scope(self, scope: str) -> GrantedPermission:
        """Analyze a single scope and match to permission definition."""
        granted = GrantedPermission(scope=scope)
        
        # Try to match against known patterns
        for pattern, scope_pattern in self._compiled_patterns:
            if pattern.match(scope):
                granted.definition = PermissionDefinition(
                    name=scope,
                    category=scope_pattern.category,
                    permission_type=scope_pattern.permission_type,
                    risk_level=scope_pattern.risk_level,
                    description=scope_pattern.description,
                    requires_admin_consent=scope_pattern.requires_admin,
                    is_privileged=scope_pattern.is_privileged,
                    allows_modification=".Write" in scope or ".ReadWrite" in scope,
                    allows_data_access=True
                )
                break
        
        # If no match, create basic definition
        if not granted.definition:
            granted.definition = self._infer_permission_definition(scope)
        
        return granted
    
    def _infer_permission_definition(self, scope: str) -> PermissionDefinition:
        """Infer permission definition from scope name when no pattern matches."""
        # Determine category from scope name
        category = ScopeCategory.OTHER
        if "user" in scope.lower():
            category = ScopeCategory.USER
        elif "mail" in scope.lower():
            category = ScopeCategory.MAIL
        elif "calendar" in scope.lower():
            category = ScopeCategory.CALENDAR
        elif "file" in scope.lower():
            category = ScopeCategory.FILES
        elif "directory" in scope.lower():
            category = ScopeCategory.DIRECTORY
        elif "group" in scope.lower():
            category = ScopeCategory.GROUP
        
        # Determine risk level from scope name
        risk_level = RiskLevel.LOW
        if ".All" in scope:
            risk_level = RiskLevel.HIGH
        if "ReadWrite" in scope:
            risk_level = RiskLevel.MEDIUM if risk_level == RiskLevel.LOW else risk_level
        if "Directory" in scope or "RoleManagement" in scope:
            risk_level = RiskLevel.CRITICAL
        
        return PermissionDefinition(
            name=scope,
            category=category,
            permission_type=PermissionType.UNKNOWN,
            risk_level=risk_level,
            description=f"Unknown scope: {scope}",
            requires_admin_consent=".All" in scope,
            is_privileged=risk_level == RiskLevel.CRITICAL,
            allows_modification=".Write" in scope or ".ReadWrite" in scope,
            allows_data_access=True
        )
    
    def _check_risky_combinations(
        self,
        scopes: List[str],
        analysis: PermissionAnalysis
    ) -> None:
        """Check for risky combinations of scopes."""
        for patterns, description, risk_level in self.RISKY_COMBINATIONS:
            matched_patterns = []
            
            for pattern_str in patterns:
                pattern = re.compile(pattern_str, re.IGNORECASE)
                for scope in scopes:
                    if pattern.match(scope):
                        matched_patterns.append(scope)
                        break
            
            # If all patterns in the combination matched
            if len(matched_patterns) == len(patterns):
                severity_map = {
                    RiskLevel.CRITICAL: SecurityRisk.CRITICAL,
                    RiskLevel.HIGH: SecurityRisk.HIGH,
                    RiskLevel.MEDIUM: SecurityRisk.MEDIUM,
                    RiskLevel.LOW: SecurityRisk.LOW,
                    RiskLevel.INFO: SecurityRisk.INFO
                }
                
                analysis.add_finding(SecurityFinding(
                    severity=severity_map[risk_level],
                    title="Risky Permission Combination Detected",
                    description=f"{description}. Matched scopes: {', '.join(matched_patterns)}",
                    recommendation="Review if all permissions are necessary and implement least privilege"
                ))
    
    def _calculate_risk_score(self, analysis: PermissionAnalysis) -> None:
        """Calculate overall risk score for granted permissions."""
        risk_weights = {
            RiskLevel.CRITICAL: 25.0,
            RiskLevel.HIGH: 15.0,
            RiskLevel.MEDIUM: 8.0,
            RiskLevel.LOW: 3.0,
            RiskLevel.INFO: 0.5
        }
        
        total_score = 0.0
        
        for perm in analysis.granted_permissions:
            if perm.definition:
                total_score += risk_weights.get(perm.definition.risk_level, 0)
        
        # Multiply by offline_access factor if present
        if analysis.offline_access_granted:
            total_score *= 1.5
        
        # Normalize to 0-100
        analysis.risk_score = min(100.0, total_score)
    
    def _generate_findings(
        self,
        analysis: PermissionAnalysis,
        scopes: List[str]
    ) -> None:
        """Generate security findings from permission analysis."""
        
        # Check for offline_access with high-risk permissions
        if analysis.offline_access_granted and analysis.excessive_permissions:
            analysis.add_finding(SecurityFinding(
                severity=SecurityRisk.HIGH,
                title="Offline Access with Excessive Permissions",
                description=f"Application has offline_access (refresh tokens) combined with high-risk permissions: {', '.join(analysis.excessive_permissions)}",
                recommendation="Remove offline_access if not required, or reduce scope permissions to minimum necessary"
            ))
        
        # Check for privileged permissions
        if analysis.privileged_permissions:
            analysis.add_finding(SecurityFinding(
                severity=SecurityRisk.CRITICAL,
                title="Privileged Permissions Granted",
                description=f"Application has privileged administrative permissions: {', '.join(analysis.privileged_permissions)}",
                recommendation="Ensure these permissions are absolutely necessary and implement strong security controls"
            ))
        
        # Check for .All scopes
        all_scopes = [s for s in scopes if ".All" in s]
        if len(all_scopes) > 3:
            analysis.add_finding(SecurityFinding(
                severity=SecurityRisk.HIGH,
                title="Excessive .All Scope Grants",
                description=f"Application has {len(all_scopes)} '.All' scopes which grant broad access",
                recommendation="Replace .All scopes with more specific permissions where possible"
            ))
        
        # Check for write permissions
        write_scopes = [s for s in scopes if "Write" in s]
        if len(write_scopes) > 5:
            analysis.add_finding(SecurityFinding(
                severity=SecurityRisk.MEDIUM,
                title="Multiple Write Permissions",
                description=f"Application has {len(write_scopes)} write permissions",
                recommendation="Review if all write permissions are necessary"
            ))
        
        # Check for Mail.Send
        if any("Mail.Send" in s for s in scopes):
            analysis.add_finding(SecurityFinding(
                severity=SecurityRisk.MEDIUM,
                title="Mail Sending Permission",
                description="Application can send email on behalf of users - potential for phishing",
                recommendation="Ensure proper validation of email content and recipients"
            ))
        
        # Check for Application vs Delegated
        app_perms = [
            p for p in analysis.granted_permissions
            if p.definition and p.definition.permission_type == PermissionType.APPLICATION
        ]
        if app_perms:
            analysis.add_finding(SecurityFinding(
                severity=SecurityRisk.HIGH,
                title="Application Permissions Granted",
                description=f"Application has app-only permissions that work without user context: {', '.join(p.scope for p in app_perms)}",
                recommendation="Ensure application is properly secured and service principal is monitored"
            ))
    
    def _generate_recommendations(self, analysis: PermissionAnalysis) -> None:
        """Generate security recommendations based on analysis."""
        
        if analysis.offline_access_granted:
            analysis.recommendations.append(
                "Consider using short-lived tokens instead of refresh tokens if real-time access is not required"
            )
        
        if analysis.excessive_permissions:
            analysis.recommendations.append(
                "Implement least privilege principle - request only the minimum permissions necessary"
            )
        
        if analysis.admin_consent_required:
            analysis.recommendations.append(
                "Permissions require admin consent - ensure proper approval process is in place"
            )
        
        if analysis.privileged_permissions:
            analysis.recommendations.append(
                "Implement additional security controls for privileged applications: "
                "conditional access, IP restrictions, certificate-based authentication"
            )
        
        # Check for overly broad scopes
        all_scopes = [
            p.scope for p in analysis.granted_permissions
            if ".All" in p.scope
        ]
        if all_scopes:
            analysis.recommendations.append(
                f"Consider replacing broad '.All' scopes with more specific alternatives: {', '.join(all_scopes)}"
            )
        
        # Always recommend monitoring
        analysis.recommendations.append(
            "Implement audit logging and monitoring for all API calls using these permissions"
        )
        
        analysis.recommendations.append(
            "Regularly review and recertify granted permissions (at least quarterly)"
        )
    
    def check_permission_escalation_paths(
        self,
        scopes: List[str]
    ) -> List[Dict[str, Any]]:
        """
        Identify potential permission escalation paths.
        
        Args:
            scopes: List of granted scopes
            
        Returns:
            List of escalation path descriptions
        """
        escalation_paths = []
        
        # Directory.ReadWrite.All + User access = Can modify any user including admins
        if any(re.match(r"Directory\.ReadWrite\.All", s, re.IGNORECASE) for s in scopes):
            escalation_paths.append({
                "path": "Directory Write → Admin Escalation",
                "description": "Can modify directory objects including admin users and groups",
                "risk": "CRITICAL",
                "mitigation": "Use Directory.AccessAsUser.All with proper user validation instead"
            })
        
        # RoleManagement.ReadWrite.Directory = Direct admin role assignment
        if any(re.match(r"RoleManagement\.ReadWrite", s, re.IGNORECASE) for s in scopes):
            escalation_paths.append({
                "path": "Role Management → Direct Admin Grant",
                "description": "Can assign administrative roles including Global Administrator",
                "risk": "CRITICAL",
                "mitigation": "Use read-only role permissions or require multi-party approval"
            })
        
        # Application.ReadWrite.All = Can create backdoor applications
        if any(re.match(r"Application\.ReadWrite\.All", s, re.IGNORECASE) for s in scopes):
            escalation_paths.append({
                "path": "Application Management → Backdoor Creation",
                "description": "Can create new applications with any permissions",
                "risk": "CRITICAL",
                "mitigation": "Monitor application registrations and require approval workflow"
            })
        
        # AppRoleAssignment.ReadWrite.All = Can grant permissions to any app
        if any(re.match(r"AppRoleAssignment\.ReadWrite\.All", s, re.IGNORECASE) for s in scopes):
            escalation_paths.append({
                "path": "App Role Assignment → Permission Escalation",
                "description": "Can grant higher permissions to any application",
                "risk": "CRITICAL",
                "mitigation": "Implement approval workflow for permission grants"
            })
        
        # Group.ReadWrite.All + privileged groups = Can add users to admin groups
        if any(re.match(r"Group\.ReadWrite\.All", s, re.IGNORECASE) for s in scopes):
            escalation_paths.append({
                "path": "Group Write → Privileged Group Addition",
                "description": "Can add users to privileged security groups",
                "risk": "HIGH",
                "mitigation": "Protect privileged groups and monitor membership changes"
            })
        
        return escalation_paths
    
    def suggest_minimal_scopes(
        self,
        current_scopes: List[str],
        use_case: str = ""
    ) -> Dict[str, List[str]]:
        """
        Suggest minimal scopes for common use cases.
        
        Args:
            current_scopes: Currently granted scopes
            use_case: Description of application use case
            
        Returns:
            Dictionary with suggested minimal scopes and removed scopes
        """
        suggestions = {
            "minimal_scopes": [],
            "removed_scopes": [],
            "reasoning": []
        }
        
        # Common replacements
        replacements = {
            "User.ReadWrite.All": "User.Read.All",
            "Directory.ReadWrite.All": "Directory.Read.All",
            "Group.ReadWrite.All": "Group.Read.All",
            "Mail.ReadWrite.All": "Mail.Read",
            "Files.ReadWrite.All": "Files.Read.All",
        }
        
        for scope in current_scopes:
            # Check if there's a less privileged alternative
            if scope in replacements:
                suggestions["minimal_scopes"].append(replacements[scope])
                suggestions["removed_scopes"].append(scope)
                suggestions["reasoning"].append(
                    f"Replaced {scope} with {replacements[scope]} for read-only access"
                )
            else:
                # Keep necessary scopes
                if scope in ["openid", "profile", "email"]:
                    suggestions["minimal_scopes"].append(scope)
                elif ".Read" in scope and ".All" not in scope:
                    suggestions["minimal_scopes"].append(scope)
                elif scope == "offline_access":
                    # Only keep if explicitly needed
                    suggestions["reasoning"].append(
                        "Consider removing offline_access if real-time access is not required"
                    )
                else:
                    # Scope might be necessary - flag for review
                    suggestions["minimal_scopes"].append(scope)
                    suggestions["reasoning"].append(
                        f"Review if {scope} is necessary for your use case"
                    )
        
        return suggestions
    
    def generate_permission_report(
        self,
        analysis: PermissionAnalysis,
        format: str = "markdown"
    ) -> str:
        """
        Generate a formatted permission report.
        
        Args:
            analysis: Permission analysis results
            format: Output format (markdown, json, text)
            
        Returns:
            Formatted report string
        """
        if format == "markdown":
            return self._generate_markdown_report(analysis)
        elif format == "json":
            import json
            return json.dumps(self._analysis_to_dict(analysis), indent=2)
        else:
            return self._generate_text_report(analysis)
    
    def _generate_markdown_report(self, analysis: PermissionAnalysis) -> str:
        """Generate markdown formatted report."""
        lines = [
            "# Permission Analysis Report",
            f"\n**Risk Score:** {analysis.risk_score:.1f}/100",
            f"\n**Total Permissions:** {len(analysis.granted_permissions)}",
            f"**Excessive Permissions:** {len(analysis.excessive_permissions)}",
            f"**Privileged Permissions:** {len(analysis.privileged_permissions)}",
            f"**Offline Access:** {'Yes' if analysis.offline_access_granted else 'No'}",
            "\n## Granted Permissions\n"
        ]
        
        for perm in analysis.granted_permissions:
            if perm.definition:
                lines.append(
                    f"- **{perm.scope}** "
                    f"[{perm.definition.risk_level.value}] "
                    f"- {perm.definition.description}"
                )
        
        if analysis.findings:
            lines.append("\n## Security Findings\n")
            for finding in analysis.findings:
                lines.append(f"### {finding.severity.value}: {finding.title}")
                lines.append(f"{finding.description}")
                lines.append(f"**Recommendation:** {finding.recommendation}\n")
        
        if analysis.recommendations:
            lines.append("\n## Recommendations\n")
            for rec in analysis.recommendations:
                lines.append(f"- {rec}")
        
        return "\n".join(lines)
    
    def _generate_text_report(self, analysis: PermissionAnalysis) -> str:
        """Generate plain text report."""
        lines = [
            "=" * 60,
            "PERMISSION ANALYSIS REPORT",
            "=" * 60,
            f"Risk Score: {analysis.risk_score:.1f}/100",
            f"Total Permissions: {len(analysis.granted_permissions)}",
            f"Excessive Permissions: {len(analysis.excessive_permissions)}",
            f"Privileged Permissions: {len(analysis.privileged_permissions)}",
            "\nGRANTED PERMISSIONS:",
            "-" * 60
        ]
        
        for perm in analysis.granted_permissions:
            if perm.definition:
                lines.append(
                    f"{perm.scope} [{perm.definition.risk_level.value}]"
                )
        
        if analysis.findings:
            lines.append("\nSECURITY FINDINGS:")
            lines.append("-" * 60)
            for finding in analysis.findings:
                lines.append(f"\n{finding.severity.value}: {finding.title}")
                lines.append(f"  {finding.description}")
                lines.append(f"  Fix: {finding.recommendation}")
        
        return "\n".join(lines)
    
    def _analysis_to_dict(self, analysis: PermissionAnalysis) -> Dict[str, Any]:
        """Convert analysis to dictionary for JSON serialization."""
        return {
            "risk_score": analysis.risk_score,
            "offline_access_granted": analysis.offline_access_granted,
            "admin_consent_required": analysis.admin_consent_required,
            "granted_permissions": [
                {
                    "scope": p.scope,
                    "risk_level": p.definition.risk_level.value if p.definition else "UNKNOWN",
                    "category": p.definition.category.value if p.definition else "UNKNOWN",
                    "description": p.definition.description if p.definition else ""
                }
                for p in analysis.granted_permissions
            ],
            "excessive_permissions": analysis.excessive_permissions,
            "privileged_permissions": analysis.privileged_permissions,
            "findings": [
                {
                    "severity": f.severity.value,
                    "title": f.title,
                    "description": f.description,
                    "recommendation": f.recommendation
                }
                for f in analysis.findings
            ],
            "recommendations": analysis.recommendations
        }
