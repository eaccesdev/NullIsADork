"""
pipeline/__init__.py - MadyDorker v7.1 Pipeline Package

Main entry point and public API for the modularized pipeline.
This package coordinates dorking, scanning, and exploitation operations.

Structure:
- orchestrator: MadyDorkerPipeline main class
- stages: Processing stage helpers  
- reporting: Telegram bot and reporting
- utilities: Helper functions, constants, caching
"""

import sys
from pathlib import Path

__version__ = "7.1.0"
__all__ = [
    "MadyDorkerPipeline",
    "DorketConfig",
    "ResponseCache",
    "MemoryMonitor",
    "normalize_url",
    "get_pipeline",
    "logger",
    "VERSION",
]

VERSION = __version__

# Lazy imports to avoid circular dependencies
_pipeline_module = None
_utilities_module = None
_reporting_module = None

def _get_pipeline_module():
    """Lazy load pipeline.orchestrator."""
    global _pipeline_module
    if _pipeline_module is None:
        from . import orchestrator as _pipeline_module
    return _pipeline_module

def _get_utilities_module():
    """Lazy load pipeline.utilities."""
    global _utilities_module
    if _utilities_module is None:
        from . import utilities as _utilities_module
    return _utilities_module

def _get_reporting_module():
    """Lazy load pipeline.reporting."""
    global _reporting_module
    if _reporting_module is None:
        from . import reporting as _reporting_module
    return _reporting_module

# Expose main classes
def __getattr__(name: str):
    """Lazy attribute loading for backward compatibility."""
    if name == "MadyDorkerPipeline":
        return _get_pipeline_module().MadyDorkerPipeline
    elif name == "ResponseCache":
        return _get_utilities_module().ResponseCache
    elif name == "MemoryMonitor":
        return _get_utilities_module().MemoryMonitor
    elif name == "normalize_url":
        return _get_utilities_module().normalize_url
    elif name == "get_pipeline":
        return _get_utilities_module().get_pipeline
    elif name == "logger":
        return _get_utilities_module().logger
    elif name == "DorkerConfig":
        # From config_v3
        from config_v3 import DorkerConfig
        return DorkerConfig
    elif name == "VERSION":
        return __version__
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

# Support import paths like: from pipeline import MadyDorkerPipeline
__dir__ = lambda: __all__
