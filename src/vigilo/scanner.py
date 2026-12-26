"""Scanner orchestrator for executing detectors across discovered files in Vigilo."""

from __future__ import annotations

import ast
import tokenize
import warnings
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from vigilo.detectors import (
    ALL_DETECTORS,
    JS_DETECTORS,
    PYTHON_DETECTORS,
    PYTHON_SECURITY_DETECTORS,
    BaseDetector,
    BaseJSDetector,
)
from vigilo.detectors.config_secrets import scan_config_content
from vigilo.detectors.syntax_error import SyntaxErrorDetector
from vigilo.discovery import discover_files, get_file_language
from vigilo.models import Finding, ScanError, Severity
from vigilo.parsers.js_parser import find_first_syntax_error, parse_js_ts
from vigilo.redaction import redact_finding, redact_text


@dataclass
class ScanConfig:
    """Configuration options for a scan run."""

    paths: Sequence[Path | str]
    exclude_patterns: Sequence[str] | None = None
    min_severity: Severity = Severity.LOW
    detectors: Sequence[type[BaseDetector] | type[BaseJSDetector]] | None = None
    follow_symlinks: bool = False
    include_correctness: bool = True
    categories: Sequence[str] | None = None


class Scanner:
    """Orchestrates file discovery, multi-language AST parsing, and detector execution."""

    def __init__(self, config: ScanConfig) -> None:
        if not config.paths:
            raise ValueError("Scan paths must contain at least one target")
        if config.categories is not None and (
            not config.categories
            or any(cat not in ("security", "correctness") for cat in config.categories)
        ):
            raise ValueError("Scan categories must contain only security or correctness")
        self.config = config

        self.py_detectors: list[BaseDetector] = []
        self.js_detectors: list[BaseJSDetector] = []

        if config.detectors is not None:
            if not config.detectors or not all(
                isinstance(cls, type) and issubclass(cls, (BaseDetector, BaseJSDetector))
                for cls in config.detectors
            ):
                raise ValueError("Scan detectors must contain supported detector classes")
            for cls in config.detectors:
                if issubclass(cls, BaseJSDetector):
                    self.js_detectors.append(cls())
                elif issubclass(cls, BaseDetector):
                    self.py_detectors.append(cls())
        elif config.categories is not None:
            self.py_detectors = [
                d() for d in PYTHON_DETECTORS if d.meta.category in config.categories
            ]
            self.js_detectors = [d() for d in JS_DETECTORS if d.meta.category in config.categories]
        elif config.include_correctness:
            self.py_detectors = [d() for d in ALL_DETECTORS]
            self.js_detectors = [d() for d in JS_DETECTORS]
        else:
            self.py_detectors = [d() for d in PYTHON_SECURITY_DETECTORS]
            self.js_detectors = [d() for d in JS_DETECTORS if d.meta.category == "security"]

        # Maintain legacy property self.detectors for backwards compatibility
        self.detectors: list[BaseDetector] = self.py_detectors
        self.errors: list[ScanError] = []

    @property
    def incomplete(self) -> bool:
        """Return True if any read, parse, or detector errors occurred."""
        return bool(self.errors)

    def _record_error(
        self,
        file_path: Path,
        stage: str,
        message: str,
        detector_id: str | None = None,
    ) -> None:
        self.errors.append(
            ScanError(
                file=file_path,
                stage=stage,
                message=redact_text(message),
                detector_id=detector_id,
            )
        )

    @staticmethod
    def parse_python_file(
        file_path: Path,
    ) -> tuple[ast.Module | None, str, SyntaxError | str | None]:
        """Safely read and parse a Python source file into an AST module."""
        try:
            # Honor Python source encoding declarations and UTF-8 BOMs.
            with tokenize.open(file_path) as source_file:
                source = source_file.read()
        except (OSError, UnicodeError, SyntaxError, LookupError) as e:
            return None, "", f"Failed to read file: {e}"

        try:
            # Parsing alone accepts scope-invalid constructs (e.g. return outside a function).
            # Compile the AST without running it to validate the full Python syntax.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(source, filename=str(file_path))
                compile(tree, str(file_path), "exec", dont_inherit=True)
            return tree, source, None
        except SyntaxError as e:
            return None, source, e
        except Exception as e:
            return None, source, f"Failed to parse AST: {e}"

    # Alias for backward compatibility
    parse_file = parse_python_file

    def scan_python_file(self, file_path: Path) -> list[Finding]:
        """Scan a single Python file using configured Python detectors."""
        tree, source, error = self.parse_python_file(file_path)
        if tree is None:
            if isinstance(error, SyntaxError):
                self._record_error(file_path, "parse", "Invalid Python syntax")
                for detector in self.py_detectors:
                    if isinstance(detector, SyntaxErrorDetector):
                        return [detector.check_syntax_error(error, file_path, source)]
            elif error is not None:
                stage = "read" if str(error).startswith("Failed to read file") else "parse"
                self._record_error(file_path, stage, str(error))
            return []

        findings: list[Finding] = []
        for detector in self.py_detectors:
            try:
                results = detector.run(tree, file_path, source)
                findings.extend(results)
            except Exception as e:
                det_id = getattr(detector.meta, "id", detector.__class__.__name__)
                self._record_error(
                    file_path,
                    "detector",
                    f"Detector {det_id} failed: {e}",
                    detector_id=det_id,
                )

        return findings

    def scan_js_file(self, file_path: Path) -> list[Finding]:
        """Scan a JavaScript or TypeScript file using Tree-Sitter detectors."""
        try:
            source_bytes = file_path.read_bytes()
        except Exception as e:
            self._record_error(file_path, "read", f"Failed to read file: {e}")
            return []

        tree, source_str, raw_bytes, error = parse_js_ts(source_bytes, file_path)
        lang = get_file_language(file_path)

        syntax_detector = next(
            (d for d in self.py_detectors if isinstance(d, SyntaxErrorDetector)), None
        )

        # 1. Total parse failure (tree is None)
        if tree is None:
            err_msg = error or "Failed to parse JS/TS syntax tree"
            if err_msg == "Invalid UTF-8 source encoding":
                self._record_error(file_path, "read", err_msg)
                return []
            self._record_error(file_path, "parse", err_msg)
            if syntax_detector is not None:
                return [
                    syntax_detector.check_js_syntax_error(
                        file_path=file_path,
                        source=source_str,
                        error_msg=err_msg,
                        line=1,
                        col=1,
                        language=lang,
                    )
                ]
            return []

        findings: list[Finding] = []

        # 2. Syntax / structural parse errors detected by Tree-Sitter
        if tree.root_node.has_error:
            err_info = find_first_syntax_error(tree, raw_bytes)
            if err_info is not None:
                self._record_error(file_path, "parse", "Invalid JavaScript or TypeScript syntax")
            if err_info is not None and syntax_detector is not None:
                err_line, err_col, err_txt = err_info
                err_desc = (
                    f"unexpected or malformed syntax near '{err_txt}'"
                    if err_txt
                    else "malformed syntax"
                )
                findings.append(
                    syntax_detector.check_js_syntax_error(
                        file_path=file_path,
                        source=source_str,
                        error_msg=err_desc,
                        line=err_line,
                        col=err_col,
                        language=lang,
                    )
                )

        for detector in self.js_detectors:
            try:
                results = detector.run(tree, file_path, source_str, raw_bytes)
                findings.extend(results)
            except Exception as e:
                det_id = getattr(detector.meta, "id", detector.__class__.__name__)
                self._record_error(
                    file_path,
                    "detector",
                    f"Detector {det_id} failed: {e}",
                    detector_id=det_id,
                )

        return findings

    def _scan_config_file(self, file_path: Path) -> list[Finding]:
        try:
            content = file_path.read_text(encoding="utf-8-sig")
        except Exception as e:
            self._record_error(file_path, "read", f"Failed to read file: {e}")
            return []
        try:
            return scan_config_content(file_path, content)
        except Exception as e:
            self._record_error(
                file_path,
                "detector",
                f"Config scanner failed: {e}",
                detector_id="VIGILO-006",
            )
            return []

    def scan_file(self, file_path: Path) -> list[Finding]:
        """Route file to appropriate language scanner based on extension."""
        lang = get_file_language(file_path)
        if lang == "python":
            return self.scan_python_file(file_path)
        if lang in ("javascript", "typescript"):
            return self.scan_js_file(file_path)
        if lang == "config":
            # Only scan config files when the secrets detector (VIGILO-006) is active
            if any(getattr(d.meta, "id", "") == "VIGILO-006" for d in self.py_detectors):
                return self._scan_config_file(file_path)
        return []

    def scan(self) -> list[Finding]:
        """Run the full scanning pipeline across all target paths.

        Returns:
            Sorted and filtered list of findings.
        """
        self.errors = []
        all_files: dict[Path, Path] = {}
        for target in self.config.paths:

            def record_discovery_error(error: OSError, root: Path = Path(target)) -> None:
                self._record_error(
                    Path(error.filename) if error.filename else root,
                    "read",
                    "Directory discovery failed",
                )

            discovered = discover_files(
                target=target,
                exclude_patterns=self.config.exclude_patterns,
                follow_symlinks=self.config.follow_symlinks,
                on_error=record_discovery_error,
            )
            for file_path in discovered:
                try:
                    identity = file_path.resolve()
                except (OSError, RuntimeError) as error:
                    self._record_error(file_path, "read", str(error))
                    continue
                all_files.setdefault(identity, file_path)

        all_findings: list[Finding] = []
        for file_path in sorted(all_files.values()):
            findings = self.scan_file(file_path)
            all_findings.extend(findings)

        # Filter by minimum severity threshold and redact sensitive evidence
        filtered_findings = [
            redact_finding(f) for f in all_findings if f.severity >= self.config.min_severity
        ]

        # Sort findings deterministically, then deduplicate by rule + location + message
        filtered_findings.sort(
            key=lambda f: (
                -f.severity.rank,
                str(f.location.file),
                f.location.line,
                f.location.col,
                f.detector.id,
                f.message,
            )
        )

        deduped: list[Finding] = []
        seen_keys: set[tuple[str, str, int, int, str]] = set()
        for f in filtered_findings:
            key = (f.detector.id, str(f.location.file), f.location.line, f.location.col, f.message)
            if key not in seen_keys:
                seen_keys.add(key)
                deduped.append(f)

        return deduped
