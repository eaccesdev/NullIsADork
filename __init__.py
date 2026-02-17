"""
MadyDorker v7.0 — Autonomous Web Security Scanner
"""

from engines import MultiSearch

# v3+ modules (import lazily to avoid hard failures)
try:
    from config_v3 import DorkerConfig, DorkerConfig as PipelineConfig  # PipelineConfig is legacy alias
except ImportError:
    DorkerConfig = None  # type: ignore
    PipelineConfig = None  # type: ignore

try:
    from reporter import TelegramReporter
except ImportError:
    TelegramReporter = None  # type: ignore

try:
    from persistence import DorkerDB
except ImportError:
    DorkerDB = None  # type: ignore

# Legacy aliases (backwards compat)
try:
    from notifier import TelegramNotifier
except ImportError:
    TelegramNotifier = None  # type: ignore

try:
    from validator import SiteValidator, SiteInfo
except ImportError:
    SiteValidator = None  # type: ignore
    SiteInfo = None  # type: ignore

# v7.0 Phase 4 modules
try:
    from nuclei_runner import NucleiRunner, NucleiScanResult
except ImportError:
    NucleiRunner = None  # type: ignore
    NucleiScanResult = None  # type: ignore

try:
    from recon_pipeline import ReconPipeline, ReconConfig, DomainReconResult
except ImportError:
    ReconPipeline = None  # type: ignore
    ReconConfig = None  # type: ignore
    DomainReconResult = None  # type: ignore

try:
    from ai_dorker import AIDorkGenerator, AIDorkConfig
except ImportError:
    AIDorkGenerator = None  # type: ignore
    AIDorkConfig = None  # type: ignore

try:
    from credential_tester import CredentialTester, BreachResult, CredentialPair
except ImportError:
    CredentialTester = None  # type: ignore
    BreachResult = None  # type: ignore
    CredentialPair = None  # type: ignore

__all__ = [
    "MultiSearch",
    "DorkerConfig",
    "PipelineConfig",
    "TelegramReporter",
    "DorkerDB",
    "TelegramNotifier",
    "SiteValidator",
    "SiteInfo",
    "NucleiRunner",
    "NucleiScanResult",
    "ReconPipeline",
    "ReconConfig",
    "DomainReconResult",
    "AIDorkGenerator",
    "AIDorkConfig",
    "CredentialTester",
    "BreachResult",
    "CredentialPair",
]
