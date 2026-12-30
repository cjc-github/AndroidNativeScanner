"""Analyzer metadata and categories."""

from dataclasses import dataclass
from enum import Enum


class AnalyzerKind(str, Enum):
    COLLECTOR = "collector"
    TRANSFORMER = "transformer"
    DETECTOR = "detector"
    ASSISTANT = "assistant"


@dataclass(frozen=True)
class AnalyzerMetadata:
    id: str
    name: str
    version: str
    description: str = ""
    api_version: int = 1
    kind: AnalyzerKind = AnalyzerKind.COLLECTOR
    requires: tuple[str, ...] = ()
    optional_requires: tuple[str, ...] = ()
    default_enabled: bool = True
    cacheable: bool = True
    timeout_seconds: int = 60
    supported_formats: tuple[str, ...] = ()
    """Input formats this analyzer can process (``elf`` / ``pe``).

    An empty tuple means the analyzer is format-agnostic (raw bytes, strings,
    generic file properties). The planner filters analyzers whose list does
    not contain the resolved target format so an ELF-only analyzer never
    cascades ``INVALID_ELF`` errors on a PE/DLL target (and vice versa).
    """
