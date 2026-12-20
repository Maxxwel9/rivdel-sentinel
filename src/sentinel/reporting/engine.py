import csv
import json
from collections import Counter
from dataclasses import asdict, is_dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any
from uuid import UUID

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

from sentinel.incidents.models import Incident
from sentinel.models.behavioral import BehavioralActivity
from sentinel.models.correlation import CorrelatedActivity
from sentinel.pipeline.models import PipelineResult
from sentinel.reporting.models import ReportArtifacts
from sentinel.response.models import ResponseResult
from sentinel.risk.models import RiskLevel


class ReportingError(Exception):
    """Raised when report generation fails."""


class ReportingEngine:
    """Generate JSON, CSV and PNG reports from analysis results."""

    def __init__(self, reports_dir: Path) -> None:
        self.reports_dir = Path(reports_dir)

    def generate(
        self,
        pipeline_result: PipelineResult,
        incidents: tuple[Incident, ...] | list[Incident] = (),
        responses: tuple[ResponseResult, ...] | list[ResponseResult] = (),
        filename_prefix: str = "sentinel-report",
        report_format: str = "both",
    ) -> ReportArtifacts:
        """Generate selected tabular reports and an always-on PNG chart."""

        if report_format not in {"json", "csv", "both"}:
            raise ValueError("Report format must be one of: json, csv, both")

        if not filename_prefix.strip():
            raise ValueError("Filename prefix cannot be empty")

        if Path(filename_prefix).name != filename_prefix:
            raise ValueError("Filename prefix must not contain directory paths")

        incident_list = list(incidents)
        response_list = list(responses)

        self.reports_dir.mkdir(parents=True, exist_ok=True)

        payload = self._build_payload(
            pipeline_result,
            incident_list,
            response_list,
        )

        json_path = (
            self.reports_dir / f"{filename_prefix}.json"
            if report_format in {"json", "both"}
            else None
        )
        csv_path = (
            self.reports_dir / f"{filename_prefix}.csv"
            if report_format in {"csv", "both"}
            else None
        )
        chart_path = self.reports_dir / f"{filename_prefix}-risk.png"

        if json_path is not None:
            self._write_json(json_path, payload)

        if csv_path is not None:
            self._write_csv(
                csv_path,
                pipeline_result,
                incident_list,
                response_list,
            )

        self._write_risk_chart(chart_path, pipeline_result)

        return ReportArtifacts(
            json_path=json_path,
            csv_path=csv_path,
            chart_path=chart_path,
        )

    @staticmethod
    def _to_jsonable(value: Any) -> Any:
        """Convert application models and standard Python values to JSON data."""

        if hasattr(value, "model_dump"):
            return value.model_dump(mode="json")

        if is_dataclass(value) and not isinstance(value, type):
            return ReportingEngine._to_jsonable(asdict(value))

        if isinstance(value, Enum):
            return value.value

        if isinstance(value, (UUID, datetime, Path)):
            return str(value)

        if isinstance(value, dict):
            return {str(key): ReportingEngine._to_jsonable(item) for key, item in value.items()}

        if isinstance(value, (list, tuple, set)):
            return [ReportingEngine._to_jsonable(item) for item in value]

        return value

    def _build_payload(
        self,
        pipeline_result: PipelineResult,
        incidents: list[Incident],
        responses: list[ResponseResult],
    ) -> dict[str, Any]:
        """Build a complete report while preserving all analysis evidence."""

        incidents_by_activity: dict[UUID, list[Incident]] = {}
        for incident in incidents:
            incidents_by_activity.setdefault(incident.activity_id, []).append(incident)

        responses_by_incident: dict[UUID, list[ResponseResult]] = {}
        for response in responses:
            responses_by_incident.setdefault(response.incident_id, []).append(response)

        activities = []

        for analysis in pipeline_result.activities:
            activity_incidents = incidents_by_activity.get(analysis.activity.activity_id, [])

            activity_responses = [
                response
                for incident in activity_incidents
                for response in responses_by_incident.get(incident.incident_id, [])
            ]

            activities.append(
                {
                    "activity": self._to_jsonable(analysis.activity),
                    "threat_intel_factor": self._to_jsonable(analysis.threat_intel_factor),
                    "risk_assessment": self._to_jsonable(analysis.risk_assessment),
                    "errors": self._to_jsonable(analysis.errors),
                    "incidents": self._to_jsonable(activity_incidents),
                    "responses": self._to_jsonable(activity_responses),
                }
            )
        vulnerability_count = sum(
            len(audit.vulnerabilities) for audit in pipeline_result.vulnerability_audits
        )
        return {
            "schema_version": "1.0",
            "generated_at": datetime.now(UTC).isoformat(),
            "summary": {
                "input_event_count": pipeline_result.input_event_count,
                "uncorrelated_event_count": (pipeline_result.uncorrelated_event_count),
                "finding_count": len(pipeline_result.findings),
                "activity_count": pipeline_result.activity_count,
                "correlated_activity_count": (pipeline_result.correlated_activity_count),
                "behavioral_activity_count": (pipeline_result.behavioral_activity_count),
                "assessed_activity_count": (pipeline_result.assessed_activity_count),
                "unassessed_activity_count": (pipeline_result.unassessed_activity_count),
                "incident_count": len(incidents),
                "response_count": len(responses),
                "software_observation_count": len(pipeline_result.software_observations),
                "vulnerability_audit_count": len(pipeline_result.vulnerability_audits),
                "vulnerability_assessment_count": len(pipeline_result.vulnerability_assessments),
                "vulnerability_count": vulnerability_count,
            },
            "events": self._to_jsonable(pipeline_result.events),
            "findings": self._to_jsonable(pipeline_result.findings),
            "activities": activities,
            "incidents": self._to_jsonable(incidents),
            "responses": self._to_jsonable(responses),
            "software_inventory": self._to_jsonable(pipeline_result.software_observations),
            "vulnerability_audits": self._to_jsonable(pipeline_result.vulnerability_audits),
            "vulnerability_assessments": self._to_jsonable(
                pipeline_result.vulnerability_assessments
            ),
        }

    def _write_json(
        self,
        path: Path,
        payload: dict[str, Any],
    ) -> None:
        try:
            path.write_text(
                json.dumps(
                    payload,
                    ensure_ascii=False,
                    indent=2,
                    allow_nan=False,
                )
                + "\n",
                encoding="utf-8",
            )
        except (OSError, TypeError, ValueError) as exc:
            raise ReportingError(f"Failed to write JSON report: {exc}") from exc

    def _write_csv(
        self,
        path: Path,
        pipeline_result: PipelineResult,
        incidents: list[Incident],
        responses: list[ResponseResult],
    ) -> None:
        """Write one CSV row per analyzed activity."""

        incidents_by_activity: dict[UUID, list[Incident]] = {}
        for incident in incidents:
            incidents_by_activity.setdefault(incident.activity_id, []).append(incident)

        responses_by_incident: dict[UUID, list[ResponseResult]] = {}
        for response in responses:
            responses_by_incident.setdefault(response.incident_id, []).append(response)

        fieldnames = [
            "activity_id",
            "activity_type",
            "correlation_method",
            "correlation_window_seconds",
            "pattern_ids",
            "event_count",
            "event_ids",
            "finding_ids",
            "match_reasons",
            "time_delta_seconds",
            "threat_intel_status",
            "threat_intel_score",
            "threat_intel_evidence",
            "risk_score",
            "risk_level",
            "data_completeness",
            "formula_version",
            "risk_factors",
            "incident_ids",
            "incident_statuses",
            "incident_status_history",
            "response_actions",
            "response_outcomes",
            "response_audit_entries",
            "errors",
            "record_type",
            "host",
            "software_type",
            "software_name",
            "software_version",
            "audit_status",
            "provider",
            "cpe",
            "match_confidence",
            "vulnerability_count",
            "vulnerabilities",
            "assessment_status",
            "vulnerability_risk_score",
            "vulnerability_risk_level",
            "vulnerability_data_completeness",
            "vulnerability_formula_version",
        ]

        try:
            with path.open(
                "w",
                encoding="utf-8-sig",
                newline="",
            ) as file:
                writer = csv.DictWriter(file, fieldnames=fieldnames)
                writer.writeheader()

                for analysis in pipeline_result.activities:
                    activity = analysis.activity
                    assessment = analysis.risk_assessment

                    activity_incidents = incidents_by_activity.get(activity.activity_id, [])

                    activity_responses = [
                        response
                        for incident in activity_incidents
                        for response in responses_by_incident.get(incident.incident_id, [])
                    ]

                    response_entries = [
                        entry for response in activity_responses for entry in response.audit_entries
                    ]

                    factor = analysis.threat_intel_factor

                    writer.writerow(
                        {
                            "activity_id": str(activity.activity_id),
                            "activity_type": (
                                "behavioral"
                                if isinstance(activity, BehavioralActivity)
                                else "correlated"
                            ),
                            "correlation_method": (
                                str(activity.method)
                                if isinstance(activity, CorrelatedActivity)
                                else ""
                            ),
                            "correlation_window_seconds": (
                                activity.correlation_window_seconds
                                if isinstance(activity, CorrelatedActivity)
                                else ""
                            ),
                            "pattern_ids": self._json_cell(
                                activity.pattern_ids
                                if isinstance(activity, BehavioralActivity)
                                else []
                            ),
                            "event_count": len(activity.events),
                            "event_ids": self._json_cell(
                                [str(event.event_id) for event in activity.events]
                            ),
                            "finding_ids": self._json_cell(
                                [str(finding.finding_id) for finding in activity.findings]
                            ),
                            "match_reasons": self._json_cell(activity.match_reasons),
                            "time_delta_seconds": activity.time_delta_seconds,
                            "threat_intel_status": str(factor.status),
                            "threat_intel_score": (
                                factor.score if factor.score is not None else ""
                            ),
                            "threat_intel_evidence": self._json_cell(factor.evidence),
                            "risk_score": (assessment.risk_score if assessment is not None else ""),
                            "risk_level": (
                                assessment.risk_level.value if assessment is not None else ""
                            ),
                            "data_completeness": (
                                assessment.data_completeness if assessment is not None else ""
                            ),
                            "formula_version": (
                                assessment.formula_version if assessment is not None else ""
                            ),
                            "risk_factors": self._json_cell(
                                assessment.factors if assessment is not None else []
                            ),
                            "incident_ids": self._json_cell(
                                [str(item.incident_id) for item in activity_incidents]
                            ),
                            "incident_statuses": self._json_cell(
                                [item.status.value for item in activity_incidents]
                            ),
                            "incident_status_history": self._json_cell(
                                [
                                    {
                                        "incident_id": item.incident_id,
                                        "history": item.status_history,
                                    }
                                    for item in activity_incidents
                                ]
                            ),
                            "response_actions": self._json_cell(
                                [entry.action.value for entry in response_entries]
                            ),
                            "response_outcomes": self._json_cell(
                                [entry.outcome.value for entry in response_entries]
                            ),
                            "response_audit_entries": self._json_cell(response_entries),
                            "errors": self._json_cell(analysis.errors),
                            "record_type": "network_activity",
                        }
                    )
                audits_by_observation = {
                    audit.observation_id: audit for audit in pipeline_result.vulnerability_audits
                }
                assessments_by_host = {
                    str(assessment.host): assessment
                    for assessment in pipeline_result.vulnerability_assessments
                }

                for observation in pipeline_result.software_observations:
                    audit = audits_by_observation.get(observation.observation_id)
                    assessment = assessments_by_host.get(str(observation.host))

                    vulnerabilities = audit.vulnerabilities if audit else []

                    writer.writerow(
                        {
                            "record_type": "software_audit",
                            "host": str(observation.host),
                            "software_type": observation.software_type,
                            "software_name": observation.name,
                            "software_version": observation.version or "",
                            "audit_status": (
                                audit.status.value if audit is not None else "unknown"
                            ),
                            "provider": audit.provider if audit is not None else "",
                            "cpe": audit.cpe if audit is not None and audit.cpe else "",
                            "match_confidence": (
                                audit.match_confidence
                                if audit is not None and audit.match_confidence is not None
                                else ""
                            ),
                            "vulnerability_count": len(vulnerabilities),
                            "vulnerabilities": self._json_cell(vulnerabilities),
                            "assessment_status": (
                                assessment.status.value if assessment is not None else "unknown"
                            ),
                            "vulnerability_risk_score": (
                                assessment.risk_score
                                if assessment is not None and assessment.risk_score is not None
                                else ""
                            ),
                            "vulnerability_risk_level": (
                                assessment.risk_level.value
                                if assessment is not None and assessment.risk_level is not None
                                else ""
                            ),
                            "vulnerability_data_completeness": (
                                assessment.data_completeness if assessment is not None else ""
                            ),
                            "vulnerability_formula_version": (
                                assessment.formula_version if assessment is not None else ""
                            ),
                        }
                    )

        except (OSError, csv.Error, TypeError, ValueError) as exc:
            raise ReportingError(f"Failed to write CSV report: {exc}") from exc

    @classmethod
    def _json_cell(cls, value: Any) -> str:
        return json.dumps(
            cls._to_jsonable(value),
            ensure_ascii=False,
            allow_nan=False,
        )

    def _write_risk_chart(
        self,
        path: Path,
        pipeline_result: PipelineResult,
    ) -> None:
        """Generate a risk distribution chart, including empty risk levels."""

        counts = Counter(
            analysis.risk_assessment.risk_level
            for analysis in pipeline_result.activities
            if analysis.risk_assessment is not None
        )

        levels = list(RiskLevel)
        labels = [level.value.upper() for level in levels]
        values = [counts[level] for level in levels]

        figure, axis = plt.subplots(figsize=(9, 5))

        try:
            bars = axis.bar(labels, values)

            axis.set_title("Risk Level Distribution")
            axis.set_xlabel("Risk level")
            axis.set_ylabel("Number of activities")
            axis.set_ylim(0, max(values, default=0) + 1)
            axis.set_yticks(range(0, max(values, default=0) + 2))
            axis.grid(axis="y", alpha=0.25)

            for bar, value in zip(bars, values, strict=True):
                axis.annotate(
                    str(value),
                    xy=(bar.get_x() + bar.get_width() / 2, bar.get_height()),
                    xytext=(0, 4),
                    textcoords="offset points",
                    ha="center",
                    va="bottom",
                )

            if sum(values) == 0:
                axis.text(
                    0.5,
                    0.5,
                    "No assessed activities",
                    transform=axis.transAxes,
                    ha="center",
                    va="center",
                )

            figure.tight_layout()
            figure.savefig(path, format="png", dpi=150)

        except (OSError, ValueError) as exc:
            raise ReportingError(f"Failed to generate risk chart: {exc}") from exc
        finally:
            plt.close(figure)
