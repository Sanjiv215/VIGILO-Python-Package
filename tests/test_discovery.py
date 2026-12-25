"""Unit tests for file discovery and exclusion logic."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vigilo.discovery import discover_files, should_exclude


class TestDiscovery(unittest.TestCase):
    def test_absolute_exclusions_tolerate_symlink_loops(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            link = Path(root) / "loop.py"
            try:
                link.symlink_to(link)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            self.assertFalse(should_exclude(link, [str(Path(root) / "other.py")]))

    def test_file_metadata_error_reaches_discovery_callback(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            parent = Path(root)
            file = parent / "fixture.py"
            file.write_text("x = 1")
            original_stat = Path.stat

            def stat_fixture(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
                if path == file and follow_symlinks:
                    raise PermissionError(13, "denied", str(file))
                return original_stat(path, follow_symlinks=follow_symlinks)

            errors: list[OSError] = []
            with patch.object(Path, "stat", stat_fixture):
                self.assertEqual(
                    discover_files(parent, follow_symlinks=True, on_error=errors.append), []
                )
            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0].filename, str(file))

    def test_should_exclude(self) -> None:
        self.assertTrue(should_exclude(Path(".git/config"), [".git"]))
        self.assertTrue(
            should_exclude(Path("src/__pycache__/module.cpython-310.pyc"), ["__pycache__"])
        )
        self.assertTrue(should_exclude(Path("venv/lib/python3.10/site-packages/pkg.py"), ["venv"]))
        self.assertTrue(should_exclude(Path("tests/test_file.pyc"), ["*.pyc"]))
        self.assertFalse(should_exclude(Path("src/main.py"), [".git", "venv", "__pycache__"]))

    def test_discover_files_in_temp_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)

            # Create sample folder hierarchy
            (tmp_path / "src").mkdir()
            (tmp_path / "src" / "app.py").write_text("print('hello')")
            (tmp_path / "src" / "util.py").write_text("x = 1")
            (tmp_path / "src" / "readme.txt").write_text("info")

            # Create ignored directory
            (tmp_path / ".git").mkdir()
            (tmp_path / ".git" / "hook.py").write_text("# hook")

            (tmp_path / "venv").mkdir()
            (tmp_path / "venv" / "lib.py").write_text("# lib")

            discovered = discover_files(tmp_path)
            discovered_rel = [p.relative_to(tmp_path).as_posix() for p in discovered]

            self.assertEqual(discovered_rel, ["src/app.py", "src/util.py"])

    def test_discover_single_file(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".py") as tmp:
            discovered = discover_files(Path(tmp.name))
            self.assertEqual(len(discovered), 1)
            self.assertEqual(discovered[0], Path(tmp.name))

    def test_discover_non_existent_file(self) -> None:
        with self.assertRaises(FileNotFoundError):
            discover_files(Path("/non/existent/path/for/vigilo/testing"))

    def test_symlink_policy_explicit_and_traversed(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as root:
            outer_path = Path(outer)
            root_path = Path(root)
            secret_file = outer_path / "outside.py"
            secret_file.write_text("eval(x)\n")

            file_link = root_path / "link.py"
            dir_link = root_path / "linked_dir"
            try:
                os.symlink(secret_file, file_link)
                os.symlink(outer_path, dir_link, target_is_directory=True)
            except (OSError, NotImplementedError):
                return

            # Explicit symlink file/dir targets must be skipped when follow_symlinks=False
            self.assertEqual(discover_files(file_link, follow_symlinks=False), [])
            self.assertEqual(discover_files(dir_link, follow_symlinks=False), [])

            # Traversed symlinks must be skipped when follow_symlinks=False
            self.assertEqual(discover_files(root_path, follow_symlinks=False), [])

            # Explicitly enabling follow_symlinks allows traversal
            self.assertEqual(discover_files(file_link, follow_symlinks=True), [file_link])
            self.assertIn(file_link, discover_files(root_path, follow_symlinks=True))

    def test_root_relative_and_absolute_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            # Ancestor directory named 'build' must NOT exclude files inside the scan root
            root = Path(tmpdir) / "build" / "myproj"
            (root / "src" / "generated").mkdir(parents=True)
            (root / "src" / "app.py").write_text("x = 1\n")
            (root / "src" / "generated" / "gen.py").write_text("y = 2\n")
            (root / "secret.py").write_text("z = 3\n")

            # Default excludes must keep src/app.py even though ancestor contains 'build'
            found = discover_files(root)
            rel_found = [p.relative_to(root).as_posix() for p in found]
            self.assertIn("src/app.py", rel_found)

            # Relative pattern works with absolute scan root
            found_rel = discover_files(root, exclude_patterns=["src/generated/*"])
            rel_filtered = [p.relative_to(root).as_posix() for p in found_rel]
            self.assertEqual(rel_filtered, ["secret.py", "src/app.py"])

            # Absolute pattern excludes exact target
            found_abs = discover_files(root, exclude_patterns=[str(root / "secret.py")])
            abs_filtered = [p.relative_to(root).as_posix() for p in found_abs]
            self.assertNotIn("secret.py", abs_filtered)
            self.assertIn("src/app.py", abs_filtered)

            # Explicit single file inside ancestor named 'build' is not excluded
            single = discover_files(root / "src" / "app.py")
            self.assertEqual(single, [root / "src" / "app.py"])


if __name__ == "__main__":
    unittest.main()
