"""
Scan Session Manager Module

This module manages scan sessions, including folder creation, intermediate result
storage, and parallel execution of security scans.

Author: Security Testing Framework
License: MIT
"""

import asyncio
import json
import logging
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Any
from urllib.parse import urlparse


logger = logging.getLogger(__name__)


class ScanStage(Enum):
    """Scan execution stages."""
    DISCOVERY = "1-discovery"
    AUTHENTICATION = "2-authentication"
    TOKEN_ANALYSIS = "3-token-analysis"
    OAUTH_FLOW = "4-oauth-flow"
    IDOR_TESTING = "5-idor-testing"
    FUZZING = "6-fuzzing"
    REPORT = "7-report"


@dataclass
class ScanMetadata:
    """Metadata for a scan session."""
    scan_id: str
    url: str
    start_time: datetime
    end_time: Optional[datetime] = None
    status: str = "in_progress"  # in_progress, completed, failed
    current_stage: Optional[str] = None
    completed_stages: List[str] = field(default_factory=list)
    
    # Results summary
    total_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    medium_findings: int = 0
    low_findings: int = 0
    
    # Additional info
    provider: Optional[str] = None
    auth_method: Optional[str] = None
    error_message: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to JSON-serializable dict."""
        return {
            "scan_id": self.scan_id,
            "url": self.url,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "status": self.status,
            "current_stage": self.current_stage,
            "completed_stages": self.completed_stages,
            "total_findings": self.total_findings,
            "critical_findings": self.critical_findings,
            "high_findings": self.high_findings,
            "medium_findings": self.medium_findings,
            "low_findings": self.low_findings,
            "provider": self.provider,
            "auth_method": self.auth_method,
            "error_message": self.error_message,
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ScanMetadata":
        """Create from dict."""
        return cls(
            scan_id=data["scan_id"],
            url=data["url"],
            start_time=datetime.fromisoformat(data["start_time"]),
            end_time=datetime.fromisoformat(data["end_time"]) if data.get("end_time") else None,
            status=data.get("status", "in_progress"),
            current_stage=data.get("current_stage"),
            completed_stages=data.get("completed_stages", []),
            total_findings=data.get("total_findings", 0),
            critical_findings=data.get("critical_findings", 0),
            high_findings=data.get("high_findings", 0),
            medium_findings=data.get("medium_findings", 0),
            low_findings=data.get("low_findings", 0),
            provider=data.get("provider"),
            auth_method=data.get("auth_method"),
            error_message=data.get("error_message"),
        )


@dataclass
class ScanSession:
    """A scan session with its directory and metadata."""
    scan_id: str
    url: str
    scan_dir: Path
    metadata: ScanMetadata
    
    def get_stage_file(self, stage: ScanStage) -> Path:
        """Get path to stage result file."""
        return self.scan_dir / f"{stage.value}.json"
    
    def get_metadata_file(self) -> Path:
        """Get path to metadata file."""
        return self.scan_dir / "scan-metadata.json"
    
    def get_report_file(self) -> Path:
        """Get path to final report file."""
        return self.scan_dir / "final-report.html"
    
    def save_metadata(self):
        """Save metadata to disk."""
        with open(self.get_metadata_file(), "w") as f:
            json.dump(self.metadata.to_dict(), f, indent=2)
    
    def save_stage_result(self, stage: ScanStage, data: Any):
        """Save stage result to disk."""
        stage_file = self.get_stage_file(stage)
        
        # Convert to dict if dataclass
        if hasattr(data, "to_dict"):
            data = data.to_dict()
        elif hasattr(data, "__dict__") and not isinstance(data, dict):
            data = asdict(data)
        
        with open(stage_file, "w") as f:
            json.dump(data, f, indent=2, default=str)
        
        # Update metadata
        if stage.value not in self.metadata.completed_stages:
            self.metadata.completed_stages.append(stage.value)
        self.metadata.current_stage = stage.value
        self.save_metadata()
    
    def load_stage_result(self, stage: ScanStage) -> Optional[Dict[str, Any]]:
        """Load stage result from disk."""
        stage_file = self.get_stage_file(stage)
        
        if not stage_file.exists():
            return None
        
        try:
            with open(stage_file, "r") as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Failed to load stage {stage.value}: {e}")
            return None
    
    def has_stage_result(self, stage: ScanStage) -> bool:
        """Check if stage result exists."""
        return self.get_stage_file(stage).exists()


class ScanManager:
    """
    Manages scan sessions and parallel execution.
    
    Handles:
    - Creating scan directories
    - Saving/loading intermediate results
    - Parallel execution of multiple scans
    - Session recovery
    """
    
    def __init__(self, output_dir: Optional[Path] = None):
        """
        Initialize scan manager.
        
        Args:
            output_dir: Base directory for scan results (default: ./scan-results)
        """
        if output_dir is None:
            output_dir = Path.cwd() / "scan-results"
        
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def create_session(self, url: str) -> ScanSession:
        """
        Create a new scan session.
        
        Args:
            url: Target URL
            
        Returns:
            ScanSession object
        """
        # Generate scan ID from URL and timestamp
        parsed = urlparse(url)
        domain = parsed.netloc.replace(".", "-").replace(":", "-")
        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        scan_id = f"{domain}_{timestamp}"
        
        # Create scan directory
        scan_dir = self.output_dir / scan_id
        scan_dir.mkdir(parents=True, exist_ok=True)
        
        # Create metadata
        metadata = ScanMetadata(
            scan_id=scan_id,
            url=url,
            start_time=datetime.utcnow(),
        )
        
        # Create session
        session = ScanSession(
            scan_id=scan_id,
            url=url,
            scan_dir=scan_dir,
            metadata=metadata,
        )
        
        # Save initial metadata
        session.save_metadata()
        
        logger.info(f"Created scan session: {scan_id}")
        logger.info(f"Scan directory: {scan_dir}")
        
        return session
    
    def load_session(self, scan_dir: Path) -> Optional[ScanSession]:
        """
        Load an existing scan session.
        
        Args:
            scan_dir: Path to scan directory
            
        Returns:
            ScanSession if found, None otherwise
        """
        metadata_file = scan_dir / "scan-metadata.json"
        
        if not metadata_file.exists():
            logger.error(f"No metadata file found in {scan_dir}")
            return None
        
        try:
            with open(metadata_file, "r") as f:
                metadata_dict = json.load(f)
            
            metadata = ScanMetadata.from_dict(metadata_dict)
            
            session = ScanSession(
                scan_id=metadata.scan_id,
                url=metadata.url,
                scan_dir=scan_dir,
                metadata=metadata,
            )
            
            logger.info(f"Loaded scan session: {metadata.scan_id}")
            return session
            
        except Exception as e:
            logger.error(f"Failed to load session from {scan_dir}: {e}")
            return None
    
    def list_sessions(self) -> List[ScanSession]:
        """
        List all scan sessions.
        
        Returns:
            List of ScanSession objects
        """
        sessions = []
        
        for scan_dir in self.output_dir.iterdir():
            if scan_dir.is_dir():
                session = self.load_session(scan_dir)
                if session:
                    sessions.append(session)
        
        return sorted(sessions, key=lambda s: s.metadata.start_time, reverse=True)
    
    async def execute_parallel_scans(
        self,
        urls: List[str],
        scanner_func,
        max_parallel: int = 5,
        **scanner_kwargs
    ) -> List[ScanSession]:
        """
        Execute multiple scans in parallel.
        
        Args:
            urls: List of URLs to scan
            scanner_func: Async function to execute for each URL
            max_parallel: Maximum number of parallel scans
            **scanner_kwargs: Additional kwargs for scanner function
            
        Returns:
            List of completed scan sessions
        """
        logger.info(f"Starting {len(urls)} scans with parallelism={max_parallel}")
        
        # Create semaphore for limiting parallelism
        semaphore = asyncio.Semaphore(max_parallel)
        
        async def scan_with_semaphore(url: str) -> ScanSession:
            """Execute scan with semaphore."""
            async with semaphore:
                try:
                    session = self.create_session(url)
                    await scanner_func(url, session, **scanner_kwargs)
                    return session
                except Exception as e:
                    logger.error(f"Scan failed for {url}: {e}")
                    # Create error session
                    session = self.create_session(url)
                    session.metadata.status = "failed"
                    session.metadata.error_message = str(e)
                    session.save_metadata()
                    return session
        
        # Execute all scans
        tasks = [scan_with_semaphore(url) for url in urls]
        sessions = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Filter out exceptions
        valid_sessions = [s for s in sessions if isinstance(s, ScanSession)]
        
        logger.info(f"Completed {len(valid_sessions)} scans")
        return valid_sessions
    
    def get_summary(self) -> Dict[str, Any]:
        """
        Get summary of all scans.
        
        Returns:
            Summary statistics
        """
        sessions = self.list_sessions()
        
        total = len(sessions)
        completed = sum(1 for s in sessions if s.metadata.status == "completed")
        failed = sum(1 for s in sessions if s.metadata.status == "failed")
        in_progress = sum(1 for s in sessions if s.metadata.status == "in_progress")
        
        total_findings = sum(s.metadata.total_findings for s in sessions)
        critical = sum(s.metadata.critical_findings for s in sessions)
        high = sum(s.metadata.high_findings for s in sessions)
        medium = sum(s.metadata.medium_findings for s in sessions)
        low = sum(s.metadata.low_findings for s in sessions)
        
        return {
            "total_scans": total,
            "completed": completed,
            "failed": failed,
            "in_progress": in_progress,
            "total_findings": total_findings,
            "findings_by_severity": {
                "critical": critical,
                "high": high,
                "medium": medium,
                "low": low,
            },
            "sessions": [s.metadata.to_dict() for s in sessions],
        }
    
    def cleanup_old_scans(self, days: int = 30):
        """
        Clean up scans older than specified days.
        
        Args:
            days: Number of days to keep
        """
        cutoff = datetime.utcnow().timestamp() - (days * 86400)
        removed = 0
        
        for session in self.list_sessions():
            if session.metadata.start_time.timestamp() < cutoff:
                try:
                    import shutil
                    shutil.rmtree(session.scan_dir)
                    removed += 1
                    logger.info(f"Removed old scan: {session.scan_id}")
                except Exception as e:
                    logger.error(f"Failed to remove {session.scan_id}: {e}")
        
        logger.info(f"Cleaned up {removed} old scans")


class ProgressTracker:
    """Track and display scan progress."""
    
    def __init__(self, session: ScanSession):
        """
        Initialize progress tracker.
        
        Args:
            session: Scan session to track
        """
        self.session = session
        self.stages = list(ScanStage)
        self.current_index = 0
    
    def update_stage(self, stage: ScanStage, progress: float = 0.0, message: str = ""):
        """
        Update current stage progress.
        
        Args:
            stage: Current stage
            progress: Progress percentage (0.0 to 1.0)
            message: Status message
        """
        self.current_index = self.stages.index(stage)
        
        # Print progress
        self._print_progress(stage, progress, message)
    
    def _print_progress(self, stage: ScanStage, progress: float, message: str):
        """Print progress to console."""
        stage_num = self.current_index + 1
        total_stages = len(self.stages)
        
        # Progress bar
        bar_length = 20
        filled = int(bar_length * progress)
        bar = "█" * filled + "░" * (bar_length - filled)
        
        # Status emoji
        if progress >= 1.0:
            status = "✅"
        elif progress > 0:
            status = "🔄"
        else:
            status = "⏳"
        
        # Print
        stage_name = stage.value.split("-", 1)[1].replace("-", " ").title()
        print(f"{status} Stage {stage_num}/{total_stages}: {stage_name:<20} [{bar}] {int(progress*100):3d}%")
        
        if message:
            print(f"   └─ {message}")
    
    def print_summary(self):
        """Print final summary."""
        print("\n" + "="*70)
        print("📊 SCAN SUMMARY")
        print("="*70)
        print(f"URL: {self.session.url}")
        print(f"Scan ID: {self.session.scan_id}")
        print(f"Status: {self.session.metadata.status}")
        print(f"Completed Stages: {len(self.session.metadata.completed_stages)}/{len(self.stages)}")
        
        if self.session.metadata.total_findings > 0:
            print(f"\nFindings:")
            print(f"  Critical: {self.session.metadata.critical_findings}")
            print(f"  High: {self.session.metadata.high_findings}")
            print(f"  Medium: {self.session.metadata.medium_findings}")
            print(f"  Low: {self.session.metadata.low_findings}")
            print(f"  Total: {self.session.metadata.total_findings}")
        
        print(f"\nResults saved to: {self.session.scan_dir}")
        print("="*70 + "\n")
