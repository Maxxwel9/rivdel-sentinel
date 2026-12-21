"""Web dashboard for browsing generated Sentinel reports."""

import json
import re
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from sentinel.config import get_settings

PACKAGE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = PACKAGE_DIR / "templates"
STATIC_DIR = PACKAGE_DIR / "static"

REPORT_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def _read_report(path: Path) -> dict[str, Any]:
    """Read and minimally validate a generated JSON report."""

    with path.open(encoding="utf-8") as report_file:
        payload = json.load(report_file)

    if not isinstance(payload, dict):
        raise ValueError("Report root must be a JSON object")

    if not isinstance(payload.get("summary"), dict):
        raise ValueError("Report does not contain a valid summary")

    if not isinstance(payload.get("activities", []), list):
        raise ValueError("Report activities must be a list")

    return payload


def _get_report_name(name: str) -> str:
    """Validate a report filename stem."""

    if not REPORT_NAME_PATTERN.fullmatch(name) or name in {".", ".."}:
        raise HTTPException(status_code=404, detail="Report not found")

    return name


def _risk_distribution(activities: list[dict[str, Any]]) -> dict[str, int]:
    """Count assessed activities by risk level."""

    levels = ("low", "medium", "high", "critical")
    distribution = dict.fromkeys(levels, 0)

    for item in activities:
        assessment = item.get("risk_assessment")
        if not isinstance(assessment, dict):
            continue

        level = assessment.get("risk_level")
        if isinstance(level, str) and level.lower() in distribution:
            distribution[level.lower()] += 1

    return distribution



def _threat_intel_summary(activities: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate threat intelligence results by provider and IP address."""

    unique_results: dict[tuple[str, str], dict[str, Any]] = {}

    for item in activities:
        if not isinstance(item, dict):
            continue

        factor = item.get("threat_intel_factor")
        if not isinstance(factor, dict):
            continue

        evidence = factor.get("evidence")
        if not isinstance(evidence, dict):
            continue

        providers = evidence.get("providers")
        if not isinstance(providers, dict):
            continue

        for provider_name, provider_data in providers.items():
            if not isinstance(provider_name, str) or not isinstance(provider_data, dict):
                continue

            provider_results = provider_data.get("results")
            if not isinstance(provider_results, list):
                continue

            for result in provider_results:
                if not isinstance(result, dict):
                    continue

                ip_address = result.get("ip_address")
                if not isinstance(ip_address, str) or not ip_address:
                    continue

                provider = result.get("provider")
                if not isinstance(provider, str) or not provider:
                    provider = provider_name

                key = (provider, ip_address)
                previous = unique_results.get(key)

                if previous is None or str(result.get("checked_at", "")) > str(
                    previous.get("checked_at", "")
                ):
                    unique_results[key] = result

    results = sorted(
        unique_results.values(),
        key=lambda result: (
            str(result.get("ip_address", "")),
            str(result.get("provider", "")),
        ),
    )
    providers = sorted({
        str(result["provider"])
        for result in results
        if isinstance(result.get("provider"), str)
    })
    ip_addresses = {
        result["ip_address"]
        for result in results
        if isinstance(result.get("ip_address"), str)
    }

    return {
        "ip_count": len(ip_addresses),
        "provider_count": len(providers),
        "providers": providers,
        "successful_checks": sum(
            result.get("status") in {"checked", "no_data"} for result in results
        ),
        "failed_checks": sum(
            result.get("status") == "unknown" for result in results
        ),
        "results": results,
    }


def create_app(reports_dir: Path | None = None) -> FastAPI:
    """Create a dashboard application."""

    if reports_dir is None:
        reports_dir = get_settings().reports_dir

    reports_dir = Path(reports_dir).expanduser().resolve()
    reports_dir.mkdir(parents=True, exist_ok=True)

    app = FastAPI(
        title="RivDel Sentinel",
        description="Read-only security analysis dashboard",
        version="0.1.0",
    )
    app.state.reports_dir = reports_dir

    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    app.mount(
        "/static",
        StaticFiles(directory=str(STATIC_DIR)),
        name="static",
    )

    @app.get("/", name="dashboard")
    def dashboard(request: Request):
        reports = []

        for path in sorted(
            reports_dir.glob("*.json"),
            key=lambda item: item.stat().st_mtime,
            reverse=True,
        ):
            try:
                payload = _read_report(path)
                summary = payload["summary"]

                reports.append(
                    {
                        "name": path.stem,
                        "generated_at": payload.get("generated_at", "Unknown"),
                        "summary": summary,
                        "valid": True,
                    }
                )
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                reports.append(
                    {
                        "name": path.stem,
                        "valid": False,
                        "error": str(exc),
                    }
                )

        valid_reports = [item for item in reports if item["valid"]]

        totals = {
            "reports": len(valid_reports),
            "events": sum(item["summary"].get("input_event_count", 0) for item in valid_reports),
            "incidents": sum(item["summary"].get("incident_count", 0) for item in valid_reports),
            "activities": sum(
                item["summary"].get("assessed_activity_count", 0) for item in valid_reports
            ),
        }

        return templates.TemplateResponse(
            request=request,
            name="dashboard.html",
            context={
                "request": request,
                "reports": reports,
                "totals": totals,
            },
        )

    @app.get("/reports/{report_name}", name="report_detail")
    def report_detail(request: Request, report_name: str):
        name = _get_report_name(report_name)
        path = reports_dir / f"{name}.json"

        if not path.is_file():
            raise HTTPException(status_code=404, detail="Report not found")

        try:
            payload = _read_report(path)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            raise HTTPException(
                status_code=422,
                detail=f"Unable to read report: {exc}",
            ) from exc

        activities = payload.get("activities", [])

        return templates.TemplateResponse(
            request=request,
            name="report.html",
            context={
                "request": request,
                "report_name": name,
                "report": payload,
                "summary": payload["summary"],
                "activities": activities,
                "risk_distribution": _risk_distribution(activities),
                "threat_intel_summary": _threat_intel_summary(activities),
            },
        )

    @app.get("/reports/{report_name}/files/{kind}", name="report_file")
    def report_file(report_name: str, kind: str):
        name = _get_report_name(report_name)

        filenames = {
            "json": f"{name}.json",
            "csv": f"{name}.csv",
            "chart": f"{name}-risk.png",
        }

        if kind not in filenames:
            raise HTTPException(status_code=404, detail="File type not found")

        path = reports_dir / filenames[kind]

        if not path.is_file():
            raise HTTPException(status_code=404, detail="Report file not found")

        media_types = {
            "json": "application/json",
            "csv": "text/csv; charset=utf-8",
            "chart": "image/png",
        }

        return FileResponse(
            path,
            media_type=media_types[kind],
            filename=path.name,
        )

    @app.get("/api/reports", name="api_reports")
    def api_reports():
        result = []

        for path in sorted(
            reports_dir.glob("*.json"),
            key=lambda item: item.stat().st_mtime,
            reverse=True,
        ):
            try:
                payload = _read_report(path)
                result.append(
                    {
                        "name": path.stem,
                        "generated_at": payload.get("generated_at"),
                        "summary": payload["summary"],
                    }
                )
            except (OSError, ValueError, json.JSONDecodeError):
                continue

        return {"reports": result}

    return app
