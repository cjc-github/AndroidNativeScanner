"""Reference dynamic collector driver (used only under an explicit sandbox run).

Invoked as ``python -m soinsight.infrastructure.dynamic.driver`` by the
dynamic analyzers when ``dynamic_execution.execute: true`` is configured and a
sandbox is available. It loads the target with ``ctypes`` and emits JSONL
events: module load, entrypoint resolution, optional no-argument call, and
memory-map changes observed through ``/proc/self/maps``.

The driver is intentionally small and conservative. It is a working reference
for the trace/memory/arguments event format; syscall interception and native
block-coverage still need an external collector driver (configure
``capability_options.<dynamic-id>.driver`` / ``driver_argv``).
"""

from __future__ import annotations

import argparse
import ctypes
import json
from pathlib import Path


def _maps() -> dict[str, str]:
    try:
        lines = Path("/proc/self/maps").read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    return {line.split(None, 5)[-1] if len(line.split(None, 5)) > 5 else "": line for line in lines if line.strip()}


def _emit(event: dict, output: str | None) -> None:
    line = json.dumps(event, ensure_ascii=False)
    print(line, flush=True)
    if output:
        try:
            with open(output, "a", encoding="utf-8") as stream:
                stream.write(line + "\n")
        except OSError:
            pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SOInsight reference dynamic collector")
    parser.add_argument("--kind", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--entrypoint", default="")
    parser.add_argument("--output", default="")
    parser.add_argument("--call", action="store_true")
    parser.add_argument("--arguments", nargs="*", default=[])
    args = parser.parse_args(argv)

    target = str(Path(args.target).resolve())
    _emit({"event": "start", "kind": args.kind, "target": target}, args.output)
    before = _maps()
    try:
        library = ctypes.CDLL(target)
    except OSError as exc:
        _emit({"event": "error", "stage": "load", "message": str(exc)}, args.output)
        return 2
    _emit({"event": "module-loaded", "path": target}, args.output)

    if args.kind == "arguments" and args.entrypoint:
        try:
            function = getattr(library, args.entrypoint)
            _emit(
                {"event": "entrypoint-resolved", "name": args.entrypoint, "found": True},
                args.output,
            )
            if args.call:
                function.restype = ctypes.c_int
                result = function()
                _emit(
                    {
                        "event": "entrypoint-called",
                        "name": args.entrypoint,
                        "arguments": args.arguments,
                        "return_value": int(result),
                    },
                    args.output,
                )
            else:
                _emit(
                    {
                        "event": "arguments-capture",
                        "name": args.entrypoint,
                        "arguments": [],
                        "note": "call disabled; pass --call or configure arguments to invoke",
                    },
                    args.output,
                )
        except AttributeError as exc:
            _emit(
                {"event": "entrypoint-resolved", "name": args.entrypoint, "found": False, "message": str(exc)},
                args.output,
            )
        except Exception as exc:  # pragma: no cover - target-dependent
            _emit({"event": "error", "stage": "call", "message": str(exc)}, args.output)

    after = _maps()
    added = [line for key, line in after.items() if key not in before]
    for line in added[:200]:
        _emit({"event": "memory-mapping", "line": line}, args.output)
    _emit(
        {
            "event": "completed",
            "kind": args.kind,
            "new_mapping_count": len(added),
            "reference_driver": True,
        },
        args.output,
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
