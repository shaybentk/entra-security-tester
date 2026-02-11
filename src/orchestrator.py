"""
Orchestrator Module for Entra ID Security Tester

This module orchestrates multiple security testing modules together to provide
comprehensive security assessment workflows.

Author: Security Testing Framework
License: MIT
"""

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Dict, Any, List, Optional, Set, Union
import json

from .config import AppConfig, TargetConfig
from .discovery import DiscoveryEngine, DiscoveryResult, DetectionConfidence
from .token_analyzer import EntraTokenAnalyzer, TokenAnalysisResult, SecurityRisk
from .token_validator import EntraTokenValidator, TokenValidationResult, ValidationPolicy
from .http_client import AsyncHTTPClient


logger = logging.getLogger(__name__)


class AssessmentPhase(Enum):
    """Security assessment phases."""
    DISCOVERY = "discovery"
    FINGERPRINT = "fingerprint"
    TOKEN_ANALYSIS = "token_analysis"
    VALIDATION = "validation"
    FUZZING = "fuzzing"
    IDOR_TESTING = "idor_testing"
    REPORTING = "reporting"


@dataclass
class AssessmentResult:
    """Complete security assessment result for a target."""
    target_url: str
    target_name: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    # Discovery results
    is_entra_protected: bool = False
    confidence: Optional[str] = None
    discovered_app: Optional[DiscoveryResult] = None
    
    # Token analysis
    token_analysis: Optional[TokenAnalysisResult] = None
    token_validation: Optional[TokenValidationResult] = None
    
    # Fuzzing results
    fuzzing_results: List[Dict[str, Any]] = field(default_factory=list)
    
    # IDOR testing
    idor_vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)
    
    # Summary
    total_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    medium_findings: int = 0
    low_findings: int = 0
    info_findings: int = 0
    
    # Metadata
    phases_completed: List[str] = field(default_factory=list)
    phases_failed: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        result = {
            'target_url': self.target_url,
            'target_name': self.target_name,
            'timestamp': self.timestamp.isoformat(),
            'is_entra_protected': self.is_entra_protected,
            'confidence': self.confidence,
            'total_findings': self.total_findings,
            'findings_by_severity': {
                'critical': self.critical_findings,
                'high': self.high_findings,
                'medium': self.medium_findings,
                'low': self.low_findings,
                'info': self.info_findings,
            },
            'phases_completed': self.phases_completed,
            'phases_failed': self.phases_failed,
            'errors': self.errors,
        }
        
        if self.discovered_app:
            result['discovered_app'] = self.discovered_app.to_dict()
        
        if self.token_analysis:
            result['token_analysis'] = self._serialize_token_analysis(self.token_analysis)
        
        if self.token_validation:
            result['token_validation'] = self._serialize_token_validation(self.token_validation)
        
        if self.fuzzing_results:
            result['fuzzing_results'] = self.fuzzing_results
        
        if self.idor_vulnerabilities:
            result['idor_vulnerabilities'] = self.idor_vulnerabilities
        
        return result
    
    def _serialize_token_analysis(self, analysis: TokenAnalysisResult) -> Dict[str, Any]:
        """Serialize token analysis result."""
        return {
            'token_type': analysis.token_type.value if analysis.token_type else None,
            'is_valid_format': analysis.is_valid_format,
            'tenant_context': {
                'tenant_id': analysis.tenant_context.tenant_id if analysis.tenant_context else None,
                'app_id': analysis.tenant_context.app_id if analysis.tenant_context else None,
                'roles': analysis.tenant_context.roles if analysis.tenant_context else [],
                'scopes': analysis.tenant_context.scopes if analysis.tenant_context else [],
            } if analysis.tenant_context else None,
            'security_findings': [
                {
                    'severity': f.severity.value,
                    'title': f.title,
                    'description': f.description,
                }
                for f in analysis.security_findings
            ],
        }
    
    def _serialize_token_validation(self, validation: TokenValidationResult) -> Dict[str, Any]:
        """Serialize token validation result."""
        return {
            'is_valid': validation.is_valid,
            'failed_checks': [
                {
                    'name': c.name,
                    'severity': c.severity.value,
                    'message': c.message,
                }
                for c in validation.get_failed_checks()
            ],
            'warnings': [
                {
                    'name': c.name,
                    'message': c.message,
                }
                for c in validation.get_warnings()
            ],
        }


@dataclass
class BatchAssessmentResult:
    """Results from batch assessment of multiple targets."""
    targets_tested: int = 0
    targets_succeeded: int = 0
    targets_failed: int = 0
    results: List[AssessmentResult] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.utcnow)
    total_duration_seconds: float = 0.0
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            'summary': {
                'targets_tested': self.targets_tested,
                'targets_succeeded': self.targets_succeeded,
                'targets_failed': self.targets_failed,
                'timestamp': self.timestamp.isoformat(),
                'total_duration_seconds': self.total_duration_seconds,
            },
            'results': [r.to_dict() for r in self.results],
        }


class SecurityOrchestrator:
    """
    Orchestrates comprehensive security testing workflows.
    
    This class coordinates multiple testing modules to perform complete
    security assessments of Entra ID protected applications.
    """
    
    def __init__(self, config: AppConfig):
        """
        Initialize the orchestrator.
        
        Args:
            config: Application configuration
        """
        self.config = config
        self.http_client = None
        self.discovery_engine = None
        self.token_analyzer = None
        self.token_validator = None
        
        logger.info("Security orchestrator initialized")
    
    async def __aenter__(self):
        """Async context manager entry."""
        await self._initialize_components()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        await self._cleanup_components()
    
    async def _initialize_components(self):
        """Initialize all testing components."""
        # Initialize HTTP client
        self.http_client = AsyncHTTPClient(
            timeout=self.config.testing.timeout,
            verify_ssl=not self.config.testing.skip_ssl_verify,
            follow_redirects=self.config.testing.follow_redirects,
            max_redirects=self.config.testing.max_redirects,
        )
        
        # Initialize discovery engine
        self.discovery_engine = DiscoveryEngine()
        
        # Initialize token analyzer
        self.token_analyzer = EntraTokenAnalyzer()
        
        # Initialize token validator
        validation_policy = ValidationPolicy(
            verify_signature=self.config.validation.verify_signature,
            verify_issuer=self.config.validation.verify_issuer,
            verify_audience=self.config.validation.verify_audience,
            verify_expiration=self.config.validation.verify_expiration,
            verify_not_before=self.config.validation.verify_not_before,
            verify_tenant_id=self.config.validation.verify_tenant_id,
            allow_none_algorithm=self.config.validation.allow_none_algorithm,
            allowed_algorithms=self.config.validation.allowed_algorithms,
            expected_issuers=self.config.validation.expected_issuers,
            expected_audiences=self.config.validation.expected_audiences,
            expected_tenant_ids=self.config.validation.expected_tenant_ids,
            clock_skew_seconds=self.config.validation.clock_skew_seconds,
        )
        self.token_validator = EntraTokenValidator(validation_policy)
        
        logger.info("All components initialized")
    
    async def _cleanup_components(self):
        """Clean up testing components."""
        if self.http_client:
            await self.http_client.close()
        logger.info("Components cleaned up")
    
    async def discover_targets(self, urls: List[str]) -> List[DiscoveryResult]:
        """
        Discover Entra ID protected applications from URL list.
        
        Args:
            urls: List of URLs to scan
            
        Returns:
            List of discovered applications
        """
        logger.info(f"Starting discovery for {len(urls)} URLs")
        
        discovered = []
        tasks = []
        
        for url in urls:
            task = self.discovery_engine.discover_url(url)
            tasks.append(task)
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for url, result in zip(urls, results):
            if isinstance(result, Exception):
                logger.error(f"Discovery failed for {url}: {result}")
                continue
            
            if result and result.detected:
                discovered.append(result)
                logger.info(f"Discovered Entra ID app: {url} (confidence: {result.confidence.value})")
        
        logger.info(f"Discovery complete: {len(discovered)}/{len(urls)} apps use Entra ID")
        return discovered
    
    async def fingerprint_target(self, url: str) -> Optional[DiscoveryResult]:
        """
        Fingerprint a single target to identify authentication type.
        
        Args:
            url: Target URL
            
        Returns:
            DiscoveredApp if Entra ID is detected, None otherwise
        """
        logger.info(f"Fingerprinting target: {url}")
        
        try:
            result = await self.discovery_engine.discover_url(url)
            
            if result and result.detected:
                logger.info(f"Target uses {result.auth_type.value} authentication")
                return result
            else:
                logger.info(f"Target does not appear to use Entra ID")
                return None
        
        except Exception as e:
            logger.error(f"Fingerprinting failed: {e}")
            return None
    
    async def assess_target(
        self,
        url: str,
        token: Optional[str] = None,
        target_config: Optional[TargetConfig] = None,
    ) -> AssessmentResult:
        """
        Perform comprehensive security assessment of a target.
        
        Args:
            url: Target URL
            token: Optional JWT token for analysis
            target_config: Optional target-specific configuration
            
        Returns:
            Complete assessment result
        """
        logger.info(f"Starting comprehensive assessment: {url}")
        
        result = AssessmentResult(
            target_url=url,
            target_name=target_config.name if target_config else None,
        )
        
        # Phase 1: Discovery
        try:
            logger.info("Phase 1: Discovery and fingerprinting")
            discovered = await self.fingerprint_target(url)
            
            if discovered:
                result.is_entra_protected = True
                result.confidence = discovered.confidence.value
                result.discovered_app = discovered
                result.phases_completed.append(AssessmentPhase.DISCOVERY.value)
            else:
                result.is_entra_protected = False
                logger.warning("Target does not use Entra ID, assessment limited")
                return result
        
        except Exception as e:
            logger.error(f"Discovery phase failed: {e}")
            result.errors.append(f"Discovery failed: {str(e)}")
            result.phases_failed.append(AssessmentPhase.DISCOVERY.value)
        
        # Phase 2: Token Analysis (if token provided)
        if token:
            try:
                logger.info("Phase 2: Token analysis")
                analysis = self.token_analyzer.analyze(token)
                result.token_analysis = analysis
                result.phases_completed.append(AssessmentPhase.TOKEN_ANALYSIS.value)
                
                # Count security findings
                for finding in analysis.security_findings:
                    result.total_findings += 1
                    if finding.severity == SecurityRisk.CRITICAL:
                        result.critical_findings += 1
                    elif finding.severity == SecurityRisk.HIGH:
                        result.high_findings += 1
                    elif finding.severity == SecurityRisk.MEDIUM:
                        result.medium_findings += 1
                    elif finding.severity == SecurityRisk.LOW:
                        result.low_findings += 1
                    else:
                        result.info_findings += 1
                
            except Exception as e:
                logger.error(f"Token analysis failed: {e}")
                result.errors.append(f"Token analysis failed: {str(e)}")
                result.phases_failed.append(AssessmentPhase.TOKEN_ANALYSIS.value)
            
            # Phase 3: Token Validation
            try:
                logger.info("Phase 3: Token validation")
                validation = self.token_validator.validate_token(token)
                result.token_validation = validation
                result.phases_completed.append(AssessmentPhase.VALIDATION.value)
                
                # Count failed checks as findings
                for check in validation.get_failed_checks():
                    result.total_findings += 1
                    if check.severity == SecurityRisk.CRITICAL:
                        result.critical_findings += 1
                    elif check.severity == SecurityRisk.HIGH:
                        result.high_findings += 1
                    elif check.severity == SecurityRisk.MEDIUM:
                        result.medium_findings += 1
                    elif check.severity == SecurityRisk.LOW:
                        result.low_findings += 1
                
            except Exception as e:
                logger.error(f"Token validation failed: {e}")
                result.errors.append(f"Token validation failed: {str(e)}")
                result.phases_failed.append(AssessmentPhase.VALIDATION.value)
        
        logger.info(f"Assessment complete: {result.total_findings} findings")
        return result
    
    async def test_idor(
        self,
        app_id: str,
        token_a: str,
        token_b: str,
        test_endpoints: Optional[List[str]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Test for IDOR vulnerabilities (tenant isolation bypass).
        
        Args:
            app_id: Application ID to test
            token_a: Token from tenant A
            token_b: Token from tenant B
            test_endpoints: Optional list of endpoints to test
            
        Returns:
            List of IDOR vulnerabilities found
        """
        logger.info(f"Starting IDOR testing for app: {app_id}")
        
        vulnerabilities = []
        
        # Analyze both tokens
        analysis_a = self.token_analyzer.analyze(token_a)
        analysis_b = self.token_analyzer.analyze(token_b)
        
        tenant_a = analysis_a.tenant_context.tenant_id if analysis_a.tenant_context else None
        tenant_b = analysis_b.tenant_context.tenant_id if analysis_b.tenant_context else None
        
        if tenant_a == tenant_b:
            logger.warning("Both tokens from same tenant, IDOR test may not be effective")
        
        logger.info(f"Testing cross-tenant access: {tenant_a} -> {tenant_b}")
        
        # Test cases would go here - this is a placeholder for the actual implementation
        # In a real implementation, you would:
        # 1. Make requests with token_a to get baseline
        # 2. Make same requests with token_b
        # 3. Compare responses for data leakage
        
        logger.info(f"IDOR testing complete: {len(vulnerabilities)} vulnerabilities found")
        return vulnerabilities
    
    async def batch_assess(
        self,
        targets: Optional[List[TargetConfig]] = None,
    ) -> BatchAssessmentResult:
        """
        Perform batch assessment of multiple targets.
        
        Args:
            targets: List of targets to assess (uses config if None)
            
        Returns:
            Batch assessment results
        """
        if targets is None:
            targets = [t for t in self.config.targets if t.enabled]
        
        logger.info(f"Starting batch assessment: {len(targets)} targets")
        
        start_time = datetime.utcnow()
        batch_result = BatchAssessmentResult(targets_tested=len(targets))
        
        # Limit parallelism
        semaphore = asyncio.Semaphore(self.config.batch.parallel)
        
        async def assess_with_semaphore(target: TargetConfig):
            async with semaphore:
                try:
                    result = await self.assess_target(
                        url=target.url,
                        token=target.token,
                        target_config=target,
                    )
                    batch_result.targets_succeeded += 1
                    return result
                except Exception as e:
                    logger.error(f"Assessment failed for {target.url}: {e}")
                    batch_result.targets_failed += 1
                    
                    # Create error result
                    error_result = AssessmentResult(
                        target_url=target.url,
                        target_name=target.name,
                    )
                    error_result.errors.append(str(e))
                    return error_result
        
        # Execute assessments in parallel (with limit)
        tasks = [assess_with_semaphore(target) for target in targets]
        results = await asyncio.gather(*tasks)
        
        batch_result.results = results
        batch_result.total_duration_seconds = (datetime.utcnow() - start_time).total_seconds()
        
        logger.info(
            f"Batch assessment complete: {batch_result.targets_succeeded}/{len(targets)} succeeded"
        )
        
        return batch_result
    
    def export_results(
        self,
        results: Union[AssessmentResult, BatchAssessmentResult],
        output_path: Path,
        format: str = "json",
    ) -> None:
        """
        Export results to file.
        
        Args:
            results: Assessment results to export
            output_path: Output file path
            format: Output format (json, markdown, html, csv)
        """
        logger.info(f"Exporting results to {output_path} ({format} format)")
        
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        if format == "json":
            with open(output_path, 'w') as f:
                json.dump(results.to_dict(), f, indent=2)
        
        elif format == "markdown":
            self._export_markdown(results, output_path)
        
        elif format == "html":
            self._export_html(results, output_path)
        
        elif format == "csv":
            self._export_csv(results, output_path)
        
        else:
            raise ValueError(f"Unsupported format: {format}")
        
        logger.info(f"Results exported successfully")
    
    def _export_markdown(self, results: Any, output_path: Path) -> None:
        """Export results as Markdown."""
        with open(output_path, 'w') as f:
            f.write("# Entra ID Security Assessment Report\n\n")
            f.write(f"Generated: {datetime.utcnow().isoformat()}\n\n")
            
            if isinstance(results, BatchAssessmentResult):
                f.write(f"## Summary\n\n")
                f.write(f"- Targets tested: {results.targets_tested}\n")
                f.write(f"- Succeeded: {results.targets_succeeded}\n")
                f.write(f"- Failed: {results.targets_failed}\n\n")
                
                for result in results.results:
                    self._write_assessment_markdown(f, result)
            else:
                self._write_assessment_markdown(f, results)
    
    def _write_assessment_markdown(self, f, result: AssessmentResult) -> None:
        """Write single assessment result as Markdown."""
        f.write(f"## {result.target_name or result.target_url}\n\n")
        f.write(f"- URL: {result.target_url}\n")
        f.write(f"- Entra ID Protected: {result.is_entra_protected}\n")
        f.write(f"- Total Findings: {result.total_findings}\n")
        f.write(f"  - Critical: {result.critical_findings}\n")
        f.write(f"  - High: {result.high_findings}\n")
        f.write(f"  - Medium: {result.medium_findings}\n")
        f.write(f"  - Low: {result.low_findings}\n\n")
    
    def _export_html(self, results: Any, output_path: Path) -> None:
        """Export results as HTML."""
        # Placeholder - full HTML export would be more complex
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Entra ID Security Assessment Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .critical {{ color: #d32f2f; }}
        .high {{ color: #f57c00; }}
        .medium {{ color: #fbc02d; }}
        .low {{ color: #388e3c; }}
    </style>
</head>
<body>
    <h1>Entra ID Security Assessment Report</h1>
    <pre>{json.dumps(results.to_dict(), indent=2)}</pre>
</body>
</html>"""
        
        with open(output_path, 'w') as f:
            f.write(html)
    
    def _export_csv(self, results: Any, output_path: Path) -> None:
        """Export results as CSV."""
        import csv
        
        with open(output_path, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Target', 'Entra Protected', 'Total Findings', 
                           'Critical', 'High', 'Medium', 'Low'])
            
            if isinstance(results, BatchAssessmentResult):
                for result in results.results:
                    writer.writerow([
                        result.target_url,
                        result.is_entra_protected,
                        result.total_findings,
                        result.critical_findings,
                        result.high_findings,
                        result.medium_findings,
                        result.low_findings,
                    ])
            else:
                writer.writerow([
                    results.target_url,
                    results.is_entra_protected,
                    results.total_findings,
                    results.critical_findings,
                    results.high_findings,
                    results.medium_findings,
                    results.low_findings,
                ])
