# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Fixed
- Reject unsupported report format names in the Python formatter instead of silently producing text; supported names remain case-insensitive.
- Clarify the human-readable empty scan message so it does not imply coverage outside the selected scan mode, and correct singular/plural counts. JSON fields are unchanged.

---

## [0.3.5] - 2026-12-22

### Security
- **Secret Evidence Redaction (`VIGILO-006`, `VIGILO-JS-005`, Cross-Rule):** Added shared redaction (`src/vigilo/redaction.py`) so matched credentials, private keys, database credentials, and inline secret literals are replaced with `[REDACTED]` in findings, text output, JSON output, and error messages before truncation or serialization.
- **Incomplete Scan & Error Reporting:** Surfaced unreadable files, parse failures, and detector exceptions via `ScanError`, `Scanner.errors`, and `Scanner.incomplete` instead of silently returning clean results. Added additive `"complete"`, `"errors"`, and `"summary.errors"` fields to JSON output, suppressed clean messages on incomplete scans, and returned CLI exit code `2` on scan errors.
- **Symlink & Scope Enforcement:** Applied `follow_symlinks=False` consistently to explicitly supplied file/directory targets and traversed entries, keeping traversal inside the authorized scan root.
- **Hardcoded Secret Detection Hardening:**
  - Recognized unqualified PKCS#8 (`-----BEGIN PRIVATE KEY-----`) and encrypted (`-----BEGIN ENCRYPTED PRIVATE KEY-----`) private-key headers across Python, config, and JS/TS.
  - Detected sensitive attribute assignments (`self.api_key`, `this.apiKey`, `config.db_password`) in Python and JS/TS.
  - Inspected bounded compile-time constant string concatenation (max depth 16, max length 4096) without executing scanned code.
  - Parsed compact JSON with `json.loads()` and inspected all key/value pairs per line across YAML, TOML, and `.env` files.
  - Preserved multiple distinct secret occurrences on a single line using stable `(rule, file, line, col, message)` deduplication.
  - Tightened placeholder suppression so broad prefixes (`test_`, `demo_`, `mock_`, `fake_`, `sample_`, `your`, `example`) do not hide credential-like values.
- **Expanded Command & Deserialization Detection:**
  - Resolved import aliases and local shadowing per lexical scope across code-injection (`VIGILO-003`), command-injection (`VIGILO-002`), and deserialization (`VIGILO-004`) detectors.
  - Inspected keyword-specified command arguments (`args=`, `command=`, `cmd=`).
  - Covered unsafe PyYAML APIs (`unsafe_load`, `unsafe_load_all`, `load_all`, `stream=`) and removed `FullLoader` from `SAFE_YAML_LOADERS` (matching Bandit B506).

### Fixed
- **Flow Analysis (`vigilo.flow`):** Replaced flat branch ordering with conservative branch joining and preserved prior dynamic taint across augmented assignments (`+=`, etc.).
- **API & Exclusion Handling:** Raised `FileNotFoundError` for missing scan paths in the Python API, normalized exclusions relative to the scan root (preventing ancestor directory false exclusions and supporting absolute patterns), and gated config scanning strictly on active `VIGILO-006`.
- **Correctness Diagnostics (`VIGILO-C02`, `VIGILO-C03`, `VIGILO-C04`):**
  - Enforced module binding order and caught self-referential/augmented unbound assignments.
  - Cleared exception-handler alias bindings after the `except` block.
  - Excluded class namespaces from nested method, lambda, and class lexical scopes.
  - Evaluated decorators, default expressions, base classes, and annotations in their defining scope before binding parameters.
  - Modeled wildcard-import uncertainty explicitly (`confidence="low"`, `Severity.LOW`) instead of disabling checks globally.
  - Stopped treating arbitrary string literals as import references while retaining `__all__` exports.
  - Recognized `try...finally: f.close()`, `contextlib.closing()`, and `ExitStack.enter_context()`, and distinguished potential (`confidence="medium"`) from definite (`confidence="high"`) resource leaks.

### Changed
- **Breaking (API / CLI safety):** `vigilo.scan()` / `Scanner.scan()` now raise `FileNotFoundError` for missing paths instead of returning `[]`. CLI exits `2` when scan errors make results incomplete. JSON output adds `"complete"`, `"errors"`, and `"summary.errors"`.

---

## [0.3.4] - 2026-10-01

### Added
- **Expanded Path Traversal (`VIGILO-005`) Sink Coverage:**
  - Added framework file-response functions and stdlib sinks to dangerous sink detection:
    - Flask / Werkzeug: `flask.send_file()`, `send_file()` (bare import), `werkzeug.wsgi.wrap_file()`.
    - FastAPI / Starlette: `starlette.responses.FileResponse()`, `fastapi.responses.FileResponse()`.
    - Django: `django.http.FileResponse()`, `django.views.static.serve()`.
    - Standard library: `open()`, `os.open()`, `io.open()`, `pathlib.Path().read_bytes()`, `pathlib.Path().read_text()`.
  - Added tailored Flask remediation guidance recommending `send_from_directory` or `secure_filename`.
  - Added permanent regression fixture `tests/fixtures/path_traversal_bug_hunt.py`.
  - Confirmed existence checks (`os.path.exists`) do not neutralize traversal findings.

---

## [0.3.3] - 2026-09-30

### Fixed
- **Critical Segmentation Fault (SIGSEGV) in Tree-Sitter Traversal & Parse Error Nodes:**
  - Resolved native memory corruption and segmentation faults (`EXC_BAD_ACCESS` in `_PyObject_ClearFreeLists` during garbage collection and process exit) when scanning real-world JavaScript/TypeScript files containing Tree-Sitter `ERROR` or missing nodes.
  - Implemented safe `find_first_syntax_error()` using `TreeCursor` without constructing flat lists of tens of thousands of `tree_sitter.Node` wrapper objects.
  - Computed 1-indexed line and column numbers safely from byte offsets (`node.start_byte`), completely avoiding unstable C-level tuple allocator/freelist corruption from `tree_sitter.Point` under Python 3.14.
  - Pruned tree traversal in `walk_tree()` to never descend into the broken children of `ERROR` or `MISSING` nodes.
  - Added regression test `test_jsx_parse_error_nodes_no_crash_and_accurate_line` and validated against real-world production JSX (`ERP_PORTAL/client`).

---

## [0.3.2] - 2026-09-30

### Fixed
- **Eliminated False Positives ("Hallucinations") across Detectors:**
  - **SQL Injection (`VIGILO-001`):** Verified that dynamic f-strings and string concatenations actually contain SQL keywords (`SELECT`, `INSERT`, `UPDATE`, etc.) before flagging, eliminating false positives on non-SQL `execute()` calls (e.g. `executor.execute(...)`) and UI methods (`widget.text(...)`).
  - **JS Prototype Pollution (`VIGILO-JS-004`):** Excluded 2D array and matrix indexing (`grid[row][col] = val`, `table[i][j] = 0`) from prototype pollution alerts.
  - **JS Hardcoded Secrets (`VIGILO-JS-005`):** Excluded URLs, file paths, and standard environment strings (`production`, `development`, `localhost`, etc.) from variable assignment checks.
  - **Path Traversal (`VIGILO-005`):** Recognized sanitized path expressions using `os.path.basename`, `Path.name`, and `secure_filename`.
  - **Undefined Name (`VIGILO-C02`):** Recursively pre-populated all module-level definitions including `AnnAssign`, conditional imports inside `try/except` and `if`, and expanded standard builtins.
  - **Unused Import (`VIGILO-C03`):** Supported `AnnAssign` and `AugAssign` for `__all__`, and recognized forward-reference type annotations in string literals.
  - **JS/TS Parser Fallback:** Added automatic TSX grammar fallback when parsing `.js`/`.ts` files that encounter syntax errors, ensuring JSX in `.js` files parses cleanly without false syntax errors.

---

## [0.3.1] - 2026-09-06

### Fixed
- **JS/TS Parse & Syntax Error Reporting:**
  - Resolved silently-discarded parse failures in `scan_js_file()` by actively surfacing Tree-Sitter syntax errors and unparseable source files as `VIGILO-C01` (`Syntax & Indentation Error`) findings rather than skipping the file.
  - Added test fixtures (`js_syntax_malformed.ts`, `jsx_syntax_unclosed.tsx`) and verified syntax error reporting across all supported file extensions.
- **Reporter Formatting & Spacing Inconsistencies:**
  - Standardized CLI text reporter formatting to guarantee consistent spacing: `VIGILO-JS-002 Code Injection` and `[CORRECTNESS] VIGILO-C02`.
  - Standardized rule `VIGILO-C03` detector metadata name to `"Unused Import / Variable"` across all modules and tests.

---

## [0.3.0] - 2026-09-06

### Added
- **JavaScript & TypeScript Support (Node.js & React/JSX/TSX included):**
  - Integrated fast, robust AST parsing using `tree-sitter`, `tree-sitter-javascript`, and `tree-sitter-typescript` (see `DECISIONS.md` ADR-011).
  - Multi-language discovery supporting `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`.
  - Added 5 new JS/TS security detectors:
    - `VIGILO-JS-001`: Cross-Site Scripting (XSS) — flags `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`, and `eval`-like contexts with dynamic inputs.
    - `VIGILO-JS-002`: Code Injection — flags dynamic `eval()`, `new Function()`, `setTimeout(string)`, and `setInterval(string)`.
    - `VIGILO-JS-003`: Command Injection — flags Node.js `child_process` methods (`exec`, `execSync`, `spawn`, `fork`) called with dynamic command strings or shell interpolations.
    - `VIGILO-JS-004`: Prototype Pollution — flags unvalidated writes to `__proto__`, `constructor.prototype`, and vulnerable recursive merge patterns.
    - `VIGILO-JS-005`: Hardcoded Secrets — detects API keys, JWT tokens, AWS access keys, private keys, and sensitive database connection strings.
- **Tracking & Architecture Documentation:**
  - Added all 5 required documentation files: `DECISIONS.md` (ADR-001 through ADR-013), `WORKFLOW.md`, `TECH_STACK.md`, `TIMELINE.md`, and `ROADMAP.md`.

### Fixed
- **CLI Mode Configuration (ADR-012):**
  - Replaced dead `--correctness` flag with explicit `--mode {all,security,correctness}` selector (default: `all`) and `--security-only` / `-S` shortcut.
- **Reporter Line Truncation & Terminal DoS Protection (ADR-013):**
  - Enforced `MAX_SNIPPET_LENGTH = 200` characters in text and JSON reporters with clean `... [truncated, N chars total]` indicator on long lines.

---

## [0.2.2] - 2026-09-05

### Security & Hardening (20-Technique Audit)
- **Terminal Escape Injection Mitigation (CWE-150):**
  - Added `sanitize_terminal_text()` in `src/vigilo/reporter.py` to sanitize ANSI escape codes and dangerous non-printable control characters from user source snippets, file paths, and messages before CLI rendering.
- **Symlink Loop & Special Device Protection:**
  - Added inode cycle detection (`visited_dirs`) in `discover_files()` to prevent infinite loops during symlink traversal, correctly skip non-regular files (`/dev/null`, fifos, character devices), and enforce non-traversal when `follow_symlinks=False`.
- **Compiler Directive & Scope Hardening:**
  - `UnusedCodeDetector` now ignores `from __future__ import ...` compiler directives.
  - `ScopeVisitor` pre-populates module top-level function/class symbols and supports `ast.Lambda` arguments to avoid false-positive undefined name warnings on lambdas and module forward references.
- **Bounded Dev Dependency Pins:**
  - Pinned upper bounds on dev dependencies in `pyproject.toml` to guard against supply chain vulnerabilities.
- **Continuous Security Integration:**
  - Added CodeQL automated SAST workflow (`.github/workflows/codeql.yml`).
  - Added property-based fuzz test suite (`tests/test_fuzz.py`) using `hypothesis`.
  - Wired `mypy --strict`, expanded `ruff`, `bandit`, and `pip-audit` into CI gates.

---

## [0.2.1] - 2026-09-05

### Fixed
- **Pipeline Wiring & Default Invocation:**
  - Correctness diagnostics are now executed by default in `vigilo scan` and `vigilo.scan()` without requiring explicit opt-in flags, ensuring syntax errors, indentation errors, and typos like `PRint(...)` are immediately surfaced. Added `--security-only` (`-S`) flag to allow running only security detectors when desired.
- **Unused Local Variables (VIGILO-C03):**
  - Implemented missing unused local variable detection inside functions (previously only unused imports were checked).
- **Undefined Name Scope Resolution (VIGILO-C02):**
  - Added `visit_ExceptHandler` and pattern matching visitor methods (`MatchAs`, `MatchStar`, `MatchMapping`) to `ScopeVisitor` to prevent false positives on exception bindings (e.g. `except Exception as e:`).
- **Indentation Error Messaging (VIGILO-C01):**
  - Differentiated `IndentationError` and `TabError` with specific messages and fix hints rather than generic syntax error text.
- **Permanent Fixtures:**
  - Added comprehensive fixture test suite in `tests/fixtures/diagnostics/` covering all 6 diagnostic and security categories.

---

## [0.2.0] - 2026-09-05

### Added
- **Code Correctness Diagnostics (Opt-In):**
  - Added `--correctness` / `-c` flag to `vigilo scan` and dedicated `vigilo diagnose` subcommand.
  - Default `vigilo scan .` remains strictly security-focused (zero false alarms from style/formatting).
- **Correctness Detectors:**
  - `VIGILO-C01`: Syntax & Indentation Error detector (captures parse failures and bad indentation).
  - `VIGILO-C02`: Undefined Name Usage detector (catches variable/function typos and unbound names).
  - `VIGILO-C03`: Unused Import / Variable detector (flags dead imports and assigned but unused local variables).
  - `VIGILO-C04`: Unclosed File Resource detector (identifies raw `open()` calls without `with` context management).
  - `VIGILO-C05`: Bare `except:` Clause detector (flags blanket exception catching that masks errors).
- **API & Reporting Enhancements:**
  - Added `category` field (`"security"` | `"correctness"`) to `DetectorMeta` and `Finding`.
  - Added `include_correctness` and `categories` parameters to `vigilo.scan()` and `ScanConfig`.
  - Enhanced text reporter with category headers when multiple categories are scanned.

---

## [0.1.1] - 2026-09-05

### Fixed
- Fixed ruff per-file-ignore glob not matching nested test paths, causing false lint failures on Ubuntu/macOS CI runners.
- Fixed `Sequence` import from `collections.abc` and sorted imports across test suite.
- Gated release pipeline to require 100% success of the full cross-platform test matrix before building or publishing packages.

---

## [0.1.0] - 2026-09-05

### Added
- **Core Engine:**
  - Fast AST parsing and safe file discovery with default exclude rules.
  - `FlowAnalyzer` providing local scope tracking, constant evaluation, and parameter taint discrimination.
  - Extensible `BaseDetector` architecture.
- **Vulnerability Detectors:**
  - `VIGILO-001` (CWE-89): SQL Injection detector for raw, formatted, and unparameterized SQL queries.
  - `VIGILO-002` (CWE-78): OS Command Injection detector for `subprocess.*(shell=True)` and `os.system`/`os.popen`.
  - `VIGILO-003` (CWE-94): Code Injection detector for `eval()`, `exec()`, and `compile()`.
  - `VIGILO-004` (CWE-502): Unsafe Deserialization detector for `pickle`, `marshal`, and unsafe `yaml.load()`.
  - `VIGILO-005` (CWE-22): Path Traversal detector for dynamic file opening and filesystem access.
- **Command-Line Interface:**
  - `vigilo scan <path>` and `vigilo <path>` alias commands.
  - ANSI colored text output report with line markers, confidence tags, and fix guidance.
  - Structured `--format json` output option for CI/CD integrations.
  - Severity threshold filtering (`--min-severity`).
  - Glob exclusion flags (`--exclude`).
  - Standard exit codes (0 = clean, 1 = vulnerabilities found, 2 = error).
- **Public Python API:**
  - `vigilo.scan(path, min_severity, exclude_patterns)` convenience function.
  - Re-exported data models: `Scanner`, `ScanConfig`, `Finding`, `Severity`, `Location`, `DetectorMeta`.
