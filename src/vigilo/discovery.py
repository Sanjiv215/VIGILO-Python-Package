"""File discovery and filtering utilities for Vigilo."""

from __future__ import annotations

import fnmatch
import os
import stat
from collections.abc import Callable, Sequence
from pathlib import Path

DEFAULT_EXCLUDES: tuple[str, ...] = (
    "__pycache__",
    ".git",
    ".hg",
    ".svn",
    ".bzr",
    ".tox",
    ".nox",
    ".venv",
    "venv",
    "env",
    ".eggs",
    "*.egg-info",
    "*.egg",
    "build",
    "dist",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "node_modules",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
)

SUPPORTED_EXTENSIONS: tuple[str, ...] = (
    ".py",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".env",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
)

PYTHON_EXTENSIONS: tuple[str, ...] = (".py",)
JS_EXTENSIONS: tuple[str, ...] = (".js", ".jsx", ".mjs", ".cjs")
TS_EXTENSIONS: tuple[str, ...] = (".ts", ".tsx")
CONFIG_EXTENSIONS: tuple[str, ...] = (".env", ".json", ".yaml", ".yml", ".toml")


def is_supported_file(file_path: Path) -> bool:
    """Check if file matches supported code or config formats (including dot-env files)."""
    name = file_path.name.lower()
    if name == ".env" or name.startswith(".env."):
        return True
    return file_path.suffix.lower() in SUPPORTED_EXTENSIONS


def get_file_language(file_path: Path) -> str:
    """Return language identifier ('python', 'javascript', 'typescript', 'config')."""
    name = file_path.name.lower()
    if name == ".env" or name.startswith(".env."):
        return "config"
    suffix = file_path.suffix.lower()
    if suffix in PYTHON_EXTENSIONS:
        return "python"
    if suffix in TS_EXTENSIONS:
        return "typescript"
    if suffix in JS_EXTENSIONS:
        return "javascript"
    if suffix in CONFIG_EXTENSIONS:
        return "config"
    return "unknown"


def _relative_to_root(path: Path, root: Path) -> Path:
    try:
        return path.relative_to(root)
    except ValueError:
        try:
            return path.resolve().relative_to(root.resolve())
        except (ValueError, OSError):
            return path


def should_exclude(
    path: Path,
    exclude_patterns: Sequence[str],
    root: Path | None = None,
) -> bool:
    """Check if a path matches any exclusion pattern.

    When ``root`` is provided, relative patterns are matched against the path
    relative to ``root`` so ancestor directory names outside the scan root do
    not accidentally trigger exclusions. Absolute patterns are matched against
    the full/resolved path.
    """
    target_rel = _relative_to_root(path, root) if root is not None else path
    rel_posix = target_rel.as_posix()
    rel_parts = target_rel.parts
    abs_posix = path.as_posix()
    resolved_posix: str | None = None

    for raw_pattern in exclude_patterns:
        pattern = raw_pattern.replace("\\", "/")
        if pattern != "/":
            pattern = pattern.rstrip("/")
        if pattern.startswith("./"):
            pattern = pattern[2:]
        if not pattern:
            continue

        if Path(pattern).is_absolute():
            if resolved_posix is None:
                try:
                    resolved_posix = path.resolve().as_posix()
                except (OSError, RuntimeError):
                    resolved_posix = abs_posix
            candidates = (abs_posix, resolved_posix)
            if any(
                fnmatch.fnmatch(c, pattern) or c == pattern or c.startswith(pattern + "/")
                for c in candidates
            ):
                return True
            continue

        # Check against any component inside the scan root
        if any(fnmatch.fnmatch(part, pattern) for part in rel_parts):
            return True
        # Check against relative path string, directory prefixes, and file name
        if (
            fnmatch.fnmatch(rel_posix, pattern)
            or fnmatch.fnmatch(target_rel.name, pattern)
            or rel_posix.startswith(pattern + "/")
        ):
            return True
        if "/" in pattern and any(
            fnmatch.fnmatch(parent.as_posix(), pattern) for parent in target_rel.parents
        ):
            return True
    return False


def discover_files(
    target: Path | str,
    exclude_patterns: Sequence[str] | None = None,
    follow_symlinks: bool = False,
    extensions: Sequence[str] | None = None,
    on_error: Callable[[OSError], None] | None = None,
) -> list[Path]:
    """Discover all supported source files under target path.

    Args:
        target: A file or directory path to scan.
        exclude_patterns: Patterns to exclude (defaults to DEFAULT_EXCLUDES).
        follow_symlinks: Whether to follow symbolic links during traversal.
        extensions: Allowed file extensions (defaults to SUPPORTED_EXTENSIONS).
        on_error: Optional callback for directory traversal errors.

    Returns:
        Sorted list of resolved/normalized file paths.
    """
    target_path = Path(target)
    excludes = tuple(exclude_patterns) if exclude_patterns is not None else DEFAULT_EXCLUDES
    allowed_exts = tuple(ext.lower() for ext in extensions) if extensions is not None else None

    if not follow_symlinks and target_path.is_symlink():
        return []

    if not target_path.exists():
        raise FileNotFoundError(f"Target path does not exist: {target_path}")

    def _file_matches(fp: Path) -> bool:
        if allowed_exts is None:
            return is_supported_file(fp)
        name = fp.name.lower()
        if ".env" in allowed_exts and (name == ".env" or name.startswith(".env.")):
            return True
        return fp.suffix.lower() in allowed_exts

    if target_path.is_file():
        if _file_matches(target_path) and not should_exclude(
            target_path, excludes, root=target_path.parent
        ):
            return [target_path]
        return []

    if not target_path.is_dir():
        raise ValueError("Scan target must be a regular file or directory")

    discovered: list[Path] = []
    visited_dirs: set[tuple[int, int]] = set()
    root_resolved = target_path.resolve()

    # Track root directory inode to avoid cyclic descent
    try:
        root_stat = target_path.stat()
        visited_dirs.add((root_stat.st_dev, root_stat.st_ino))
    except OSError:
        pass

    def _is_within_root(p: Path) -> bool:
        try:
            return p.resolve().is_relative_to(root_resolved)
        except OSError:
            return False

    for root, dirs, files in os.walk(target_path, followlinks=follow_symlinks, onerror=on_error):
        root_path = Path(root)

        # Prevent symlink directory loops when followlinks=True
        if follow_symlinks:
            pruned_dirs: list[str] = []
            # Prefer the real location when a sibling symlink aliases a directory.
            for d in sorted(dirs, key=lambda name: ((root_path / name).is_symlink(), name)):
                dir_path = root_path / d
                if should_exclude(dir_path, excludes, root=target_path):
                    continue
                try:
                    st = dir_path.stat()
                    key = (st.st_dev, st.st_ino)
                    if key in visited_dirs:
                        continue  # Cycle detected, skip
                    visited_dirs.add(key)
                    pruned_dirs.append(d)
                except OSError as error:
                    if on_error is not None:
                        on_error(error)
                    continue
            dirs[:] = pruned_dirs
        else:
            dirs[:] = [
                d
                for d in dirs
                if not (root_path / d).is_symlink()
                and not should_exclude(root_path / d, excludes, root=target_path)
                and _is_within_root(root_path / d)
            ]

        for file_name in files:
            file_path = root_path / file_name
            if _file_matches(file_path):
                # If follow_symlinks is False, do not follow file symlinks or leave root
                if not follow_symlinks and (
                    file_path.is_symlink() or not _is_within_root(file_path)
                ):
                    continue
                if not should_exclude(file_path, excludes, root=target_path):
                    try:
                        # Ensure it is a regular file (not a fifo/device)
                        if stat.S_ISREG(file_path.stat().st_mode):
                            discovered.append(file_path)
                    except OSError as error:
                        if on_error is not None:
                            on_error(error)
                        continue

    return sorted(discovered)
