"""Compatibility shim for setuptools-based builds."""

from pathlib import Path

from setuptools import setup

README = Path(__file__).resolve().parent.parent / "README.md"

setup(
    long_description=README.read_text(encoding="utf-8") if README.is_file() else "",
    long_description_content_type="text/markdown",
)
