"""Regressions for explicit scanner configuration."""

from collections.abc import Sequence
from pathlib import Path
from typing import cast

import pytest

from vigilo.detectors.bare_except import BareExceptDetector
from vigilo.detectors.base import BaseDetector
from vigilo.detectors.js.base import BaseJSDetector
from vigilo.scanner import ScanConfig, Scanner


def test_explicit_detectors_must_not_silently_select_no_rules(tmp_path: Path) -> None:
    for detectors in ([], [object], [42], [BareExceptDetector, object]):
        configured = cast(Sequence[type[BaseDetector] | type[BaseJSDetector]], detectors)
        with pytest.raises(ValueError, match="detectors must contain supported detector classes"):
            Scanner(ScanConfig(paths=[tmp_path], detectors=configured))
    selected = Scanner(ScanConfig(paths=[tmp_path], detectors=[BareExceptDetector]))
    assert len(selected.py_detectors) == 1
    assert isinstance(selected.py_detectors[0], BareExceptDetector)
