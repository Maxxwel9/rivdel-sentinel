from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class ReportArtifacts:
    """Paths to generated report files; JSON and CSV are optional."""

    json_path: Path | None
    csv_path: Path | None
    chart_path: Path
