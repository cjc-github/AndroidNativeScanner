"""Deterministic crash-corpus clustering for ``automation.crash-cluster``.

The input is an external directory of crash reports (plain text, stack traces
or small JSON records). The cluster key is the crash signal plus the first
stack frame, which is the same evidence a triager groups by before reading the
full report. Nothing here executes a crash input.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

__all__ = ["cluster_crashes"]

_MAX_FILES = 500
_MAX_BYTES = 1 << 20
_REPORT_SUFFIXES = {".txt", ".log", ".json", ".crash", ".stack", ".out"}

_SIGNAL_RE = re.compile(
    r"(?:\b(?:signal|sig|exception|exc)\b[\s:=#-]*)?"
    r"(SIG(?:SEGV|ABRT|ILL|FPE|BUS|TRAP|KILL|TERM|SYS|PIPE|ALRM)\b|"
    r"EXCEPTION_[A-Z0-9_]+|0x[89A-Fa-f][0-9A-Fa-f]{7}|signal\s+\d+)",
    re.IGNORECASE,
)
_FRAME_PATTERNS = (
    re.compile(r"^\s*#\d+\s+(?:0x[0-9a-fA-F]+\s+)?(?:in\s+)?([A-Za-z_?$@][\w:@<>~.$]*)\s*(?:\+0x[0-9a-fA-F]+)?"),
    re.compile(r"^\s*at\s+([A-Za-z_$][\w.$<>]*)\s*(?:\(|$)"),
    re.compile(r"\b([A-Za-z_][\w]*)\s*\+0x[0-9a-fA-F]+\b"),
)


def _extract_signal(text: str) -> str:
    match = _SIGNAL_RE.search(text)
    if not match:
        return "unknown"
    value = match.group(1).strip()
    return re.sub(r"\s+", " ", value)


def _extract_frames(text: str) -> list[str]:
    frames: list[str] = []
    for line in text.splitlines():
        for pattern in _FRAME_PATTERNS:
            match = pattern.search(line)
            if match:
                frame = match.group(1).strip()
                if frame and frame not in frames:
                    frames.append(frame)
                break
        if len(frames) >= 8:
            break
    return frames


def _parse_report(text: str) -> tuple[str, list[str]]:
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        parsed = None
    if isinstance(parsed, dict):
        signal = str(
            parsed.get("signal")
            or parsed.get("exception")
            or parsed.get("crash_type")
            or "unknown"
        ).strip()
        raw_frames = parsed.get("frames") or parsed.get("stack") or []
        frames: list[str] = []
        if isinstance(raw_frames, str):
            frames = _extract_frames(raw_frames)
            if not frames:
                first = raw_frames.strip().splitlines()
                if first:
                    frames = [first[0].strip()]
        elif isinstance(raw_frames, list):
            for item in raw_frames:
                if isinstance(item, dict):
                    name = (
                        item.get("function")
                        or item.get("symbol")
                        or item.get("name")
                        or item.get("module")
                    )
                    if name:
                        frames.append(str(name).strip())
                elif item:
                    frames.append(str(item).strip())
                if len(frames) >= 8:
                    break
        if not frames:
            frames = _extract_frames(text)
        return _extract_signal(signal) if signal else "unknown", frames
    signal = _extract_signal(text)
    frames = _extract_frames(text)
    return signal, frames


def cluster_crashes(directory: Path, *, max_files: int = _MAX_FILES) -> dict:
    """Cluster crash reports under ``directory`` by signal + top frame."""
    root = Path(directory)
    if not root.is_dir():
        return {
            "corpus_dir": str(root),
            "corpus_found": False,
            "file_count": 0,
            "crash_count": 0,
            "clusters": [],
        }
    files = []
    try:
        for path in sorted(root.rglob("*")):
            if path.is_file() and path.suffix.lower() in _REPORT_SUFFIXES:
                files.append(path)
                if len(files) >= max_files:
                    break
    except OSError:
        files = []
    clusters: dict[str, dict] = {}
    for path in files:
        try:
            raw = path.read_bytes()[:_MAX_BYTES]
        except OSError:
            continue
        text = raw.decode("utf-8", errors="replace")
        signal, frames = _parse_report(text)
        top_frame = frames[0] if frames else "unknown"
        key = f"{signal}|{top_frame}"
        cluster = clusters.get(key)
        if cluster is None:
            cluster = {
                "signal": signal,
                "top_frame": top_frame,
                "frames": frames[:5],
                "count": 0,
                "files": [],
            }
            clusters[key] = cluster
        cluster["count"] += 1
        if len(cluster["files"]) < 20:
            cluster["files"].append(path.name)
    ordered = sorted(
        clusters.values(),
        key=lambda item: (-item["count"], item["signal"], item["top_frame"]),
    )
    for index, cluster in enumerate(ordered, 1):
        cluster["id"] = f"cluster-{index:03d}"
    return {
        "corpus_dir": str(root),
        "corpus_found": True,
        "file_count": len(files),
        "crash_count": sum(item["count"] for item in ordered),
        "cluster_count": len(ordered),
        "clusters": ordered,
    }
