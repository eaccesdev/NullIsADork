"""
pipeline/orchestrator.py - Re-export MadyDorkerPipeline from main_v3

The canonical MadyDorkerPipeline class lives in main_v3.py.  This module
provides a stable import path so that ``pipeline.reporting`` and
``pipeline.utilities`` can write::

    from pipeline.orchestrator import MadyDorkerPipeline

without creating circular-import issues (main_v3 imports from pipeline.*
at module level).

The previous 1,200-line duplicate class was removed in the Phase 3
architecture cleanup — it had drifted from the production class and was
never used at runtime.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    # For static analysis / IDE support only.  At runtime the lazy
    # ``__getattr__`` below resolves it.
    from main_v3 import MadyDorkerPipeline  # noqa: F401

__all__ = ["MadyDorkerPipeline"]


def __getattr__(name: str):
    """Lazy-import MadyDorkerPipeline from main_v3 on first access."""
    if name == "MadyDorkerPipeline":
        mod = importlib.import_module("main_v3")
        cls = getattr(mod, "MadyDorkerPipeline")
        globals()["MadyDorkerPipeline"] = cls  # cache for future accesses
        return cls
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
