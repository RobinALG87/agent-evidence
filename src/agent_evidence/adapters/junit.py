"""Adapter for standard JUnit XML test reports (stdlib-only, safe XML parsing)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET  # nosec B405
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ..errors import TraceValidationError
from ..normalizer import contains_secret, normalize_events
from ..validation import DEFAULT_MAX_FILE_BYTES, safe_read_text
from ._types import ImportResult

_FORBIDDEN_XML_DECLARATION = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
MAX_XML_ELEMENTS: int = 50_000
MAX_XML_DEPTH: int = 64


class _BoundedTreeBuilder(ET.TreeBuilder):
    """TreeBuilder that enforces strict element count and nesting depth caps during parsing."""

    def __init__(self, *, max_elements: int = MAX_XML_ELEMENTS, max_depth: int = MAX_XML_DEPTH) -> None:
        super().__init__()
        self._max_elements = max_elements
        self._max_depth = max_depth
        self._element_count = 0
        self._current_depth = 0

    def start(self, tag: str, attrs: dict[str, str]) -> ET.Element:
        self._element_count += 1
        if self._element_count > self._max_elements:
            raise TraceValidationError(
                f"JUnit XML exceeds maximum allowed element count ({self._max_elements})"
            )
        self._current_depth += 1
        if self._current_depth > self._max_depth:
            raise TraceValidationError(
                f"JUnit XML exceeds maximum allowed nesting depth ({self._max_depth})"
            )
        return super().start(tag, attrs)

    def end(self, tag: str) -> ET.Element:
        self._current_depth = max(0, self._current_depth - 1)
        return super().end(tag)


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _parse_non_negative_int(raw: str | None, field: str, suite_name: str) -> int | None:
    if raw is None or not raw.strip():
        return None
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise TraceValidationError(
            f"JUnit suite '{suite_name}': {field} must be a non-negative integer"
        ) from exc
    if value < 0:
        raise TraceValidationError(
            f"JUnit suite '{suite_name}': {field} must be a non-negative integer"
        )
    return value


def _safe_parse_xml(
    xml_text: str,
    *,
    max_elements: int = MAX_XML_ELEMENTS,
    max_depth: int = MAX_XML_DEPTH,
) -> ET.Element:
    if not xml_text or not xml_text.strip():
        raise TraceValidationError("JUnit XML input is empty")
    if _FORBIDDEN_XML_DECLARATION.search(xml_text):
        raise TraceValidationError("XML DTD/ENTITY declarations are not allowed")
    builder = _BoundedTreeBuilder(max_elements=max_elements, max_depth=max_depth)
    # Safe: DTD/ENTITY declarations are rejected above, Expat does not fetch external entities,
    # and _BoundedTreeBuilder caps element count and nesting depth during streaming parse.
    parser = ET.XMLParser(target=builder)  # nosec B314
    try:
        parser.feed(xml_text)
        root = parser.close()
    except ET.ParseError as exc:
        raise TraceValidationError(f"invalid JUnit XML: {exc}") from exc
    if root is None:
        raise TraceValidationError("JUnit XML input is empty")
    return root


def _collect_suites(root: ET.Element) -> list[ET.Element]:
    root_tag = _strip_ns(root.tag).lower()
    if root_tag == "testsuite":
        return [root]
    if root_tag == "testsuites":
        suites = [elem for elem in root.iter() if _strip_ns(elem.tag).lower() == "testsuite"]
        return suites
    raise TraceValidationError(f"unexpected JUnit XML root element: <{root.tag}>")


def _child_by_local_name(element: ET.Element, name: str) -> ET.Element | None:
    for child in element:
        if _strip_ns(child.tag).lower() == name:
            return child
    return None


def _summarize_suite(
    suite: ET.Element,
    *,
    index: int,
) -> tuple[str, dict[str, Any], str, str]:
    suite_name = (suite.attrib.get("name") or f"suite-{index}").strip() or f"suite-{index}"
    testcases = [child for child in suite if _strip_ns(child.tag).lower() == "testcase"]

    attr_tests = _parse_non_negative_int(suite.attrib.get("tests"), "tests", suite_name)
    attr_failures = _parse_non_negative_int(suite.attrib.get("failures"), "failures", suite_name)
    attr_errors = _parse_non_negative_int(suite.attrib.get("errors"), "errors", suite_name)
    attr_skipped = _parse_non_negative_int(suite.attrib.get("skipped"), "skipped", suite_name)

    failure_details: list[str] = []
    if testcases:
        tc_failures = 0
        tc_errors = 0
        tc_skipped = 0
        for tc in testcases:
            tc_name = (tc.attrib.get("name") or "unnamed").strip()
            failure_el = _child_by_local_name(tc, "failure")
            error_el = _child_by_local_name(tc, "error")
            skipped_el = _child_by_local_name(tc, "skipped")
            if failure_el is not None:
                tc_failures += 1
                msg = (failure_el.attrib.get("message") or (failure_el.text or "")).strip()
                failure_details.append(f"{tc_name}: {msg}" if msg else tc_name)
            elif error_el is not None:
                tc_errors += 1
                msg = (error_el.attrib.get("message") or (error_el.text or "")).strip()
                failure_details.append(f"{tc_name}: {msg}" if msg else tc_name)
            elif skipped_el is not None:
                tc_skipped += 1

        failures = max(tc_failures, attr_failures or 0)
        errors = max(tc_errors, attr_errors or 0)
        skipped = max(tc_skipped, attr_skipped or 0)
        # Only <testcase> elements prove a test ran; a larger tests="N" attribute cannot add passes.
        total = max(len(testcases), failures + errors + skipped)
    else:
        # Attribute counts alone may report failures, never passes: tests="100" with no
        # <testcase> elements is 0 passed.
        failures = attr_failures or 0
        errors = attr_errors or 0
        skipped = attr_skipped or 0
        total = failures + errors + skipped
    del attr_tests  # parsed for validation only

    passed = max(0, total - failures - errors - skipped)
    total_failed = failures + errors

    if total_failed > 0:
        status = "failed"
        summary = (
            f"suite '{suite_name}': {passed} passed, {total_failed} failed "
            f"({failures} failures, {errors} errors, {skipped} skipped)"
        )
        if failure_details:
            summary = f"{summary}; FAILURES: " + "; ".join(failure_details)
    elif total == 0:
        status = "ok"
        summary = f"suite '{suite_name}': 0 passed, 0 failed, 0 errors, 0 skipped (ran 0 tests)"
    elif passed == 0:
        status = "ok"
        summary = (
            f"suite '{suite_name}': 0 passed, 0 failed, 0 errors, {skipped} skipped (all tests skipped)"
        )
    else:
        status = "passed"
        summary = f"suite '{suite_name}': {passed} passed, 0 failed, 0 errors, {skipped} skipped"

    input_payload: dict[str, Any] = {
        "suite": suite_name,
        "tests": total,
        "passed": passed,
        "failures": failures,
        "errors": errors,
        "skipped": skipped,
    }
    return suite_name, input_payload, status, summary


def parse_junit_xml(
    xml_text: str,
    *,
    run_id: str | None = None,
    tool_name: str = "pytest",
    suggest_claims: bool = True,
) -> ImportResult:
    """Parse JUnit XML into normalized test_result events and deterministic test_passed claims."""
    root = _safe_parse_xml(xml_text)
    suites = _collect_suites(root)

    effective_run_id = (
        run_id.strip()
        if isinstance(run_id, str) and run_id.strip()
        else (root.attrib.get("name") or "").strip() or "junit"
    )
    effective_tool = tool_name.strip() if isinstance(tool_name, str) and tool_name.strip() else "pytest"

    raw_events: list[dict[str, Any]] = []
    suite_names: list[str] = []

    if not suites:
        suite_names.append("empty")
        raw_events.append(
            {
                "run_id": effective_run_id,
                "sequence": 1,
                "event_type": "test_result",
                "tool_name": effective_tool,
                "status": "ok",
                "approval_state": "unknown",
                "input": {
                    "suite": "empty",
                    "tests": 0,
                    "passed": 0,
                    "failures": 0,
                    "errors": 0,
                    "skipped": 0,
                },
                "output": "suite 'empty': 0 passed, 0 failed, 0 errors, 0 skipped (ran 0 tests)",
            }
        )
    else:
        for index, suite in enumerate(suites, 1):
            suite_name, input_payload, status, summary = _summarize_suite(suite, index=index)
            suite_names.append(suite_name)
            raw_events.append(
                {
                    "run_id": effective_run_id,
                    "sequence": index,
                    "event_type": "test_result",
                    "tool_name": effective_tool,
                    "status": status,
                    "approval_state": "unknown",
                    "input": input_payload,
                    "output": summary,
                }
            )

    events = normalize_events(raw_events)
    claims: list[dict[str, Any]] = []
    if suggest_claims:
        for event, suite_name in zip(events, suite_names, strict=True):
            safe_name = "[REDACTED]" if contains_secret(suite_name) else suite_name
            claims.append(
                {
                    "id": f"junit-{event.sequence}",
                    "kind": "test_passed",
                    "run_id": event.run_id,
                    "tool_name": event.tool_name or effective_tool,
                    "event_sequence": event.sequence,
                    "statement": f"JUnit test suite '{safe_name}' passed",
                }
            )

    return ImportResult(events=events, claims=claims)


def load_junit_xml(
    path: str | Path,
    *,
    run_id: str | None = None,
    tool_name: str = "pytest",
    suggest_claims: bool = True,
    allowed_roots: Sequence[str | Path] | None = None,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ImportResult:
    """Load and parse a JUnit XML report file safely."""
    content = safe_read_text(path, allowed_roots=allowed_roots, max_bytes=max_bytes)
    return parse_junit_xml(
        content,
        run_id=run_id,
        tool_name=tool_name,
        suggest_claims=suggest_claims,
    )
