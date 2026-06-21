#!/usr/bin/env python3
"""Static redaction checks for Mori browser automation read paths."""

from __future__ import annotations

from pathlib import Path
import re
import sys


REPO_ROOT = Path(__file__).resolve().parents[1]
BROWSER_AUTOMATION = (
    REPO_ROOT
    / "ungoogled-chromium-macos/build/src/chrome/browser/ui/mori/BrowserAutomation.swift"
)


def require(pattern: str, source: str, description: str) -> None:
    if not re.search(pattern, source, re.MULTILINE | re.DOTALL):
        raise AssertionError(f"missing invariant: {description}")


def forbid(pattern: str, source: str, description: str) -> None:
    if re.search(pattern, source, re.MULTILINE | re.DOTALL):
        raise AssertionError(f"forbidden pattern still present: {description}")


def main() -> int:
    source = BROWSER_AUTOMATION.read_text(encoding="utf-8")

    require(
        r'"url":\s*redactedURLString\(tab\.urlString\)',
        source,
        "tab snapshots redact tab.urlString",
    )
    require(
        r"components\.query\s*=\s*nil\s+components\.fragment\s*=\s*nil",
        source,
        "Swift URL sanitizer strips query and fragment",
    )
    require(
        r"components\.user\s*=\s*nil\s+components\.password\s*=\s*nil",
        source,
        "Swift URL sanitizer strips credentials",
    )
    require(
        r"url:\s*safeURL\(location\.href\)",
        source,
        "page/action JavaScript redacts location.href before returning it",
    )
    require(
        r"href:\s*safeURL\(el\.href\)",
        source,
        "link metadata redacts href before returning it",
    )
    require(
        r"visibleText:\s*visiblePageText\(\)",
        source,
        "visible page text is extracted separately from form/control metadata",
    )
    require(
        r"\.map\(controlMetadata\)",
        source,
        "controls are returned as metadata objects",
    )
    require(
        r"autocompleteTokens\(el\)\.some\(\(token\) => sensitiveAutocompleteTokens\.has\(token\)\)",
        source,
        "sensitive autocomplete tokens are treated as sensitive",
    )
    require(
        r"!knownInputTypes\.has\(type\)",
        source,
        "unknown input types fail closed",
    )

    forbid(
        r'"url":\s*tab\.urlString',
        source,
        "raw tab.urlString in tab payload",
    )
    forbid(
        r"url:\s*location\.href",
        source,
        "raw location.href in JavaScript result payload",
    )
    forbid(
        r"href:\s*el\.href",
        source,
        "raw link href in page payload",
    )
    forbid(
        r"innerText\s*\|\|\s*el\.value",
        source,
        "control/action descriptions falling back to form values",
    )
    forbid(
        r"text:\s*clean\([^\\n)]*el\.value",
        source,
        "returned text field built from form values",
    )

    print("BrowserAutomation redaction invariants passed")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as error:
        print(error, file=sys.stderr)
        raise SystemExit(1)
