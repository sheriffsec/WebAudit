"""Common tool wrapper interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from shutil import which

from vibeaudit.scope import ScopeTarget


class ToolWrapper(ABC):
    name: str
    min_level: int = 1
    executable: str

    def is_available(self) -> bool:
        return which(self.executable) is not None

    @abstractmethod
    def build_command(self, target: ScopeTarget, raw_output_path: Path, timeout_seconds: int) -> list[str]:
        """Return arguments only; the runner supplies the allow-listed program."""

    @abstractmethod
    def parse(self, output: str | bytes) -> list[dict[str, object]]:
        """Parse the wrapper's structured output into safe, typed records."""
