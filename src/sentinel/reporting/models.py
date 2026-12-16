from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class ReportArtifacts:
    """Paths to generated report files."""

    json_path: Path
    csv_path: Path
    chart_path: Path
