"""
Entra ID Security Testing Framework - Fuzzing Module

This module provides comprehensive security testing capabilities for Microsoft Entra ID
implementations through 30 attack vectors organized in 3 categories:
- Token Manipulation (10 vectors)
- Endpoint Fuzzing (10 vectors)
- Business Logic (10 vectors)
"""

from .payloads import (
    PayloadGenerator,
    TokenManipulationPayloads,
    EndpointFuzzingPayloads,
    BusinessLogicPayloads,
    PayloadResult,
    Severity,
)
from .executor import FuzzingExecutor, ExecutionResult, ExecutionConfig
from .detectors import VulnerabilityDetector, DetectionResult, VulnerabilityType

__all__ = [
    "PayloadGenerator",
    "TokenManipulationPayloads",
    "EndpointFuzzingPayloads",
    "BusinessLogicPayloads",
    "PayloadResult",
    "Severity",
    "FuzzingExecutor",
    "ExecutionResult",
    "ExecutionConfig",
    "VulnerabilityDetector",
    "DetectionResult",
    "VulnerabilityType",
]

__version__ = "1.0.0"
