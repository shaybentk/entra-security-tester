"""
Configuration Management for Entra ID Security Tester

This module handles configuration loading, validation, and management from YAML files,
environment variables, and command-line arguments.

Author: Security Testing Framework
License: MIT
"""

import os
import logging
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Dict, Any, List, Optional
import yaml


logger = logging.getLogger(__name__)


@dataclass
class DiscoveryConfig:
    """Discovery engine configuration."""
    timeout: int = 30
    user_agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    threads: int = 10
    rate_limit: int = 100  # requests per second
    follow_redirects: bool = True
    max_redirects: int = 5
    verify_ssl: bool = True
    subdomain_enumeration: bool = False
    passive_recon: bool = True


@dataclass
class TestingConfig:
    """General testing configuration."""
    skip_ssl_verify: bool = False
    follow_redirects: bool = True
    max_redirects: int = 5
    retry_attempts: int = 3
    timeout: int = 30
    user_agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    custom_headers: Dict[str, str] = field(default_factory=dict)


@dataclass
class FuzzingConfig:
    """Fuzzing module configuration."""
    vectors: str = "all"  # "all" or list of vector IDs
    aggressive: bool = False
    delay_between_tests: float = 1.0  # seconds
    parallel_requests: int = 5
    categories: Optional[List[str]] = None
    severity_threshold: str = "LOW"  # minimum severity to execute
    capture_responses: bool = True
    fail_fast: bool = False


@dataclass
class ValidationConfig:
    """Token validation configuration."""
    verify_signature: bool = True
    verify_issuer: bool = True
    verify_audience: bool = True
    verify_expiration: bool = True
    verify_not_before: bool = True
    verify_tenant_id: bool = True
    allow_none_algorithm: bool = False
    allowed_algorithms: List[str] = field(default_factory=lambda: ["RS256", "RS384", "RS512"])
    expected_issuers: List[str] = field(default_factory=list)
    expected_audiences: List[str] = field(default_factory=list)
    expected_tenant_ids: List[str] = field(default_factory=list)
    clock_skew_seconds: int = 60


@dataclass
class ReportingConfig:
    """Reporting configuration."""
    format: str = "json"  # json, markdown, html, csv
    severity_filter: str = "LOW"  # minimum severity to report
    output_file: Optional[str] = None
    include_raw_responses: bool = False
    include_recommendations: bool = True
    group_by: str = "severity"  # severity, category, target


@dataclass
class LoggingConfig:
    """Logging configuration."""
    level: str = "INFO"
    format: str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    file: Optional[str] = None
    console: bool = True


@dataclass
class TargetConfig:
    """Configuration for a single target."""
    url: str
    name: Optional[str] = None
    tenant_id: Optional[str] = None
    app_id: Optional[str] = None
    token: Optional[str] = None
    custom_headers: Dict[str, str] = field(default_factory=dict)
    skip_tests: List[str] = field(default_factory=list)
    enabled: bool = True


@dataclass
class BatchConfig:
    """Batch execution configuration."""
    parallel: int = 10
    fail_on_error: bool = False
    continue_on_failure: bool = True
    output_dir: str = "./results"
    combine_results: bool = True


@dataclass
class AppConfig:
    """Main application configuration."""
    discovery: DiscoveryConfig = field(default_factory=DiscoveryConfig)
    testing: TestingConfig = field(default_factory=TestingConfig)
    fuzzing: FuzzingConfig = field(default_factory=FuzzingConfig)
    validation: ValidationConfig = field(default_factory=ValidationConfig)
    reporting: ReportingConfig = field(default_factory=ReportingConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    batch: BatchConfig = field(default_factory=BatchConfig)
    targets: List[TargetConfig] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert configuration to dictionary."""
        return asdict(self)
    
    def save(self, filepath: Path) -> None:
        """Save configuration to YAML file."""
        with open(filepath, 'w') as f:
            yaml.dump(self.to_dict(), f, default_flow_style=False, sort_keys=False)
        logger.info(f"Configuration saved to {filepath}")


class ConfigLoader:
    """Configuration loader and validator."""
    
    DEFAULT_CONFIG_PATHS = [
        Path("entra-sec-test.yaml"),
        Path("entra-sec-test.yml"),
        Path("config/entra-sec-test.yaml"),
        Path.home() / ".entra-sec-test" / "config.yaml",
    ]
    
    @staticmethod
    def load_from_file(filepath: Path) -> AppConfig:
        """
        Load configuration from YAML file.
        
        Args:
            filepath: Path to YAML configuration file
            
        Returns:
            AppConfig instance
            
        Raises:
            FileNotFoundError: If file doesn't exist
            yaml.YAMLError: If YAML parsing fails
        """
        if not filepath.exists():
            raise FileNotFoundError(f"Configuration file not found: {filepath}")
        
        logger.info(f"Loading configuration from {filepath}")
        
        with open(filepath, 'r') as f:
            data = yaml.safe_load(f)
        
        if not data:
            logger.warning(f"Empty configuration file: {filepath}, using defaults")
            return AppConfig()
        
        return ConfigLoader._parse_config(data)
    
    @staticmethod
    def _parse_config(data: Dict[str, Any]) -> AppConfig:
        """Parse configuration dictionary into AppConfig."""
        config = AppConfig()
        
        # Parse discovery configuration
        if 'discovery' in data:
            config.discovery = DiscoveryConfig(**data['discovery'])
        
        # Parse testing configuration
        if 'testing' in data:
            config.testing = TestingConfig(**data['testing'])
        
        # Parse fuzzing configuration
        if 'fuzzing' in data:
            fuzz_data = data['fuzzing'].copy()
            # Handle vectors as list or "all"
            if isinstance(fuzz_data.get('vectors'), list):
                fuzz_data['vectors'] = ','.join(map(str, fuzz_data['vectors']))
            config.fuzzing = FuzzingConfig(**fuzz_data)
        
        # Parse validation configuration
        if 'validation' in data:
            config.validation = ValidationConfig(**data['validation'])
        
        # Parse reporting configuration
        if 'reporting' in data:
            config.reporting = ReportingConfig(**data['reporting'])
        
        # Parse logging configuration
        if 'logging' in data:
            config.logging = LoggingConfig(**data['logging'])
        
        # Parse batch configuration
        if 'batch' in data:
            config.batch = BatchConfig(**data['batch'])
        
        # Parse targets
        if 'targets' in data:
            config.targets = [
                TargetConfig(**target) for target in data['targets']
            ]
        
        return config
    
    @staticmethod
    def find_and_load() -> Optional[AppConfig]:
        """
        Find and load configuration from default locations.
        
        Returns:
            AppConfig if found, None otherwise
        """
        for path in ConfigLoader.DEFAULT_CONFIG_PATHS:
            if path.exists():
                try:
                    return ConfigLoader.load_from_file(path)
                except Exception as e:
                    logger.warning(f"Failed to load config from {path}: {e}")
                    continue
        
        logger.info("No configuration file found, using defaults")
        return None
    
    @staticmethod
    def load_or_default(filepath: Optional[Path] = None) -> AppConfig:
        """
        Load configuration from file or use defaults.
        
        Args:
            filepath: Optional path to configuration file
            
        Returns:
            AppConfig instance
        """
        if filepath:
            return ConfigLoader.load_from_file(filepath)
        
        config = ConfigLoader.find_and_load()
        return config if config else AppConfig()
    
    @staticmethod
    def create_example_config(filepath: Path) -> None:
        """
        Create an example configuration file.
        
        Args:
            filepath: Path where to create the example config
        """
        example_config = {
            'discovery': {
                'timeout': 30,
                'user_agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
                'threads': 10,
                'rate_limit': 100,
                'verify_ssl': True,
            },
            'testing': {
                'skip_ssl_verify': False,
                'follow_redirects': True,
                'max_redirects': 5,
                'retry_attempts': 3,
                'timeout': 30,
            },
            'fuzzing': {
                'vectors': 'all',
                'aggressive': False,
                'delay_between_tests': 1.0,
                'parallel_requests': 5,
                'severity_threshold': 'MEDIUM',
            },
            'validation': {
                'verify_signature': True,
                'verify_issuer': True,
                'verify_audience': True,
                'verify_expiration': True,
                'allowed_algorithms': ['RS256', 'RS384', 'RS512'],
            },
            'reporting': {
                'format': 'json',
                'severity_filter': 'MEDIUM',
                'output_file': 'report.json',
                'include_raw_responses': False,
            },
            'logging': {
                'level': 'INFO',
                'console': True,
            },
            'batch': {
                'parallel': 10,
                'output_dir': './results',
                'combine_results': True,
            },
            'targets': [
                {
                    'url': 'https://app1.example.com',
                    'name': 'Example App 1',
                    'tenant_id': 'optional-guid',
                    'enabled': True,
                },
                {
                    'url': 'https://app2.example.com',
                    'name': 'Example App 2',
                    'enabled': False,
                },
            ],
        }
        
        filepath.parent.mkdir(parents=True, exist_ok=True)
        with open(filepath, 'w') as f:
            yaml.dump(example_config, f, default_flow_style=False, sort_keys=False)
        
        logger.info(f"Example configuration created at {filepath}")


def setup_logging(config: LoggingConfig) -> None:
    """
    Configure logging based on configuration.
    
    Args:
        config: Logging configuration
    """
    # Parse log level
    log_level = getattr(logging, config.level.upper(), logging.INFO)
    
    # Create formatters
    formatter = logging.Formatter(config.format)
    
    # Configure root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)
    
    # Remove existing handlers
    root_logger.handlers.clear()
    
    # Console handler
    if config.console:
        console_handler = logging.StreamHandler()
        console_handler.setLevel(log_level)
        console_handler.setFormatter(formatter)
        root_logger.addHandler(console_handler)
    
    # File handler
    if config.file:
        file_path = Path(config.file)
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(config.file)
        file_handler.setLevel(log_level)
        file_handler.setFormatter(formatter)
        root_logger.addHandler(file_handler)
    
    # Set third-party loggers to WARNING to reduce noise
    logging.getLogger('httpx').setLevel(logging.WARNING)
    logging.getLogger('httpcore').setLevel(logging.WARNING)
    logging.getLogger('urllib3').setLevel(logging.WARNING)


def get_env_config() -> Dict[str, Any]:
    """
    Get configuration overrides from environment variables.
    
    Environment variables:
    - ENTRA_SEC_TEST_CONFIG: Path to config file
    - ENTRA_SEC_TEST_TIMEOUT: Request timeout
    - ENTRA_SEC_TEST_THREADS: Number of threads
    - ENTRA_SEC_TEST_LOG_LEVEL: Logging level
    - ENTRA_SEC_TEST_VERIFY_SSL: Verify SSL certificates
    
    Returns:
        Dictionary of configuration overrides
    """
    overrides = {}
    
    # Timeout
    if timeout := os.getenv('ENTRA_SEC_TEST_TIMEOUT'):
        overrides['timeout'] = int(timeout)
    
    # Threads
    if threads := os.getenv('ENTRA_SEC_TEST_THREADS'):
        overrides['threads'] = int(threads)
    
    # Log level
    if log_level := os.getenv('ENTRA_SEC_TEST_LOG_LEVEL'):
        overrides['log_level'] = log_level
    
    # SSL verification
    if verify_ssl := os.getenv('ENTRA_SEC_TEST_VERIFY_SSL'):
        overrides['verify_ssl'] = verify_ssl.lower() in ('true', '1', 'yes')
    
    return overrides
