import argparse
import asyncio
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path

from sentinel import __version__
from sentinel.config import Settings, get_settings
from sentinel.correlation import CorrelationEngine
from sentinel.detection import DetectionEngine, RuleRegistry
from sentinel.incidents import IncidentManager
from sentinel.ingestion import IngestionResult, ingest_files
from sentinel.models.software import SoftwareObservation
from sentinel.pipeline import AnalysisPipeline, PipelineResult
from sentinel.reporting import ReportingEngine
from sentinel.response import ResponseEngine
from sentinel.risk import RiskEngine, ThreatIntelAnalyzer
from sentinel.threat_intel import AbuseIPDBClient, VirusTotalClient
from sentinel.threat_intel.models import ThreatIntelStatus
from sentinel.vulnerability_intel.analyzer import VulnerabilityAnalyzer
from sentinel.vulnerability_intel.models import VulnerabilityAuditStatus
from sentinel.vulnerability_intel.vulners import VulnersClient

logger = logging.getLogger("sentinel")


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="RivDel Sentinel — Network Security Monitoring Platform",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser(
        "config-check",
        help="Validate application configuration",
    )

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Analyze Suricata and Zeek log files",
    )

    analyze_parser.add_argument(
        "--suricata",
        action="append",
        type=Path,
        default=[],
        metavar="FILE",
        help="Suricata EVE JSON file; may be supplied multiple times",
    )
    analyze_parser.add_argument(
        "--zeek-json",
        action="append",
        type=Path,
        default=[],
        metavar="FILE",
        help="Zeek JSON log file; may be supplied multiple times",
    )
    analyze_parser.add_argument(
        "--zeek-tsv",
        action="append",
        type=Path,
        default=[],
        metavar="FILE",
        help="Zeek TSV log file; may be supplied multiple times",
    )
    analyze_parser.add_argument(
        "--zeek-software-json",
        action="append",
        type=Path,
        default=[],
        metavar="FILE",
        help="Zeek software.log JSON file; may be supplied multiple times",
    )
    analyze_parser.add_argument(
        "--zeek-software-tsv",
        action="append",
        type=Path,
        default=[],
        metavar="FILE",
        help="Zeek software.log TSV file; may be supplied multiple times",
    )
    analyze_parser.add_argument(
        "--rules",
        type=Path,
        default=Path(__file__).resolve().parent / "detection" / "default_rules.toml",
        help="Path to TOML detection rules",
    )
    analyze_parser.add_argument(
        "--output-dir",
        type=Path,
        help="Report output directory; defaults to configured reports directory",
    )
    analyze_parser.add_argument(
        "--output-prefix",
        default="sentinel-report",
        help="Report filename prefix (default: sentinel-report)",
    )
    analyze_parser.add_argument(
        "--min-cvss",
        type=float,
        default=0.0,
        metavar="SCORE",
        help="Minimum CVSS score included in host risk assessment (0.0-10.0; default: 0.0)",
    )
    analyze_parser.add_argument(
        "--report-format",
        choices=("json", "csv", "both"),
        default="both",
        help="Tabular report format (default: both); PNG chart is always generated",
    )
    analyze_parser.add_argument(
        "--block-candidate",
        action="append",
        default=[],
        metavar="IP",
        help="Explicit IP candidate for simulated blocking; may be supplied multiple times",
    )
    analyze_parser.add_argument(
        "--actor",
        default="system",
        help="Actor recorded in incident and response audit (default: system)",
    )

    web_parser = subparsers.add_parser(
        "web",
        help="Start the read-only web dashboard",
    )
    web_parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Dashboard bind address (default: 127.0.0.1)",
    )
    web_parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Dashboard port (default: 8765)",
    )

    api_parser = subparsers.add_parser(
        "api-check",
        help="Check configured external threat intelligence APIs",
    )
    api_parser.add_argument(
        "--ip",
        required=True,
        help="IP address to check with AbuseIPDB and VirusTotal",
    )
    api_parser.add_argument(
        "--software-name",
        required=True,
        help="Software name to audit with Vulners",
    )
    api_parser.add_argument(
        "--software-version",
        required=True,
        help="Software version to audit with Vulners",
    )

    return parser


def _configure_logging(settings: Settings) -> None:
    logging.basicConfig(
        level=settings.log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )



async def _check_external_apis(args: argparse.Namespace, settings: Settings) -> int:
    clients = {}
    results = []
    failures = 0

    try:
        if getattr(settings, "abuseipdb_enabled", False):
            clients["abuseipdb"] = AbuseIPDBClient(settings)

        if getattr(settings, "virustotal_enabled", False):
            clients["virustotal"] = VirusTotalClient(settings)

        if getattr(settings, "vulners_enabled", False):
            clients["vulners"] = VulnersClient(settings)

        if not clients:
            print("No external API providers are enabled in configuration.")
            return 1

        print("RivDel Sentinel — external API check")
        print(f"IP address: {args.ip}")
        print(f"Software: {args.software_name} {args.software_version}")
        print()

        for name in ("abuseipdb", "virustotal"):
            client = clients.get(name)
            if client is None:
                print(f"{name}: SKIPPED (disabled)")
                continue

            try:
                result = await client.check_ip(args.ip)
                status = result.status
                print(f"{name}: {status.value.upper()}")

                if status == ThreatIntelStatus.CHECKED:
                    print(f"  Confidence: {result.confidence_score}")
                    if result.total_reports is not None:
                        print(f"  Reports: {result.total_reports}")
                elif status == ThreatIntelStatus.UNKNOWN:
                    print(f"  Error: {result.error_code or 'unknown'}")
                    if result.error_message:
                        print(f"  Details: {result.error_message}")

                failed = status == ThreatIntelStatus.UNKNOWN
            except Exception as exc:
                print(f"{name}: ERROR ({type(exc).__name__})")
                failed = True

            results.append((name, not failed))
            failures += int(failed)

        vulners = clients.get("vulners")
        if vulners is None:
            print("vulners: SKIPPED (disabled)")
        else:
            observation = SoftwareObservation(
                observed_at=datetime.now(UTC),
                host=args.ip,
                software_type="application",
                name=args.software_name,
                version=args.software_version,
                sensor="api-check",
            )

            try:
                result = await vulners.audit_software(observation)
                status = result.status
                print(f"vulners: {status.value.upper()}")

                if result.cpe:
                    print(f"  CPE: {result.cpe}")
                if result.match_confidence is not None:
                    print(f"  Match confidence: {result.match_confidence}%")

                if status == VulnerabilityAuditStatus.CHECKED:
                    vulnerabilities = result.vulnerabilities
                    print(f"  Vulnerabilities found: {len(vulnerabilities)}")

                    ranked = sorted(
                        vulnerabilities,
                        key=lambda item: (
                            item.cvss_score is not None,
                            item.cvss_score or 0,
                        ),
                        reverse=True,
                    )
                    for item in ranked[:5]:
                        score = (
                            f"CVSS {item.cvss_score:.1f}"
                            if item.cvss_score is not None
                            else "CVSS n/a"
                        )
                        print(f"  - {item.vulnerability_id}: {score}")
                elif status == VulnerabilityAuditStatus.UNKNOWN:
                    print(f"  Error: {result.error_code or 'unknown'}")
                    if result.error_message:
                        print(f"  Details: {result.error_message}")

                failed = status == VulnerabilityAuditStatus.UNKNOWN
            except Exception as exc:
                print(f"vulners: ERROR ({type(exc).__name__})")
                failed = True

            results.append(("vulners", not failed))
            failures += int(failed)

    finally:
        close_results = await asyncio.gather(
            *(client.aclose() for client in clients.values()),
            return_exceptions=True,
        )
        for name, result in zip(clients, close_results, strict=True):
            if isinstance(result, BaseException):
                logger.warning(
                    "Failed to close %s client (%s)",
                    name,
                    type(result).__name__,
                )

    passed = sum(success for _, success in results)
    print()
    print(f"API check summary: {passed} passed, {failures} failed")
    return 1 if failures else 0


def _run_api_check(args: argparse.Namespace, settings: Settings) -> int:
    _configure_logging(settings)
    return asyncio.run(_check_external_apis(args, settings))


def _build_pipeline(
    settings: Settings,
    rules_path: Path,
    min_cvss_score: float = 0.0,
) -> AnalysisPipeline:
    registry = RuleRegistry.from_file(rules_path)
    detection_engine = DetectionEngine(registry)
    correlation_engine = CorrelationEngine(
        correlation_window_seconds=settings.correlation_window_seconds,
    )
    risk_engine = RiskEngine()

    providers = []

    if getattr(settings, "abuseipdb_enabled", False):
        providers.append(AbuseIPDBClient(settings))

    if getattr(settings, "virustotal_enabled", False):
        providers.append(VirusTotalClient(settings))

    threat_intel_analyzer = ThreatIntelAnalyzer(providers) if providers else None

    vulners_client = (
        VulnersClient(settings) if getattr(settings, "vulners_enabled", False) else None
    )

    vulnerability_analyzer = VulnerabilityAnalyzer(
        min_match_confidence=getattr(settings, "vulners_min_match_confidence", 70),
        min_cvss_score=min_cvss_score,
    )

    return AnalysisPipeline(
        detection_engine=detection_engine,
        correlation_engine=correlation_engine,
        risk_engine=risk_engine,
        threat_intel_analyzer=threat_intel_analyzer,
        vulners_client=vulners_client,
        vulnerability_analyzer=vulnerability_analyzer,
    )


async def _analyze_and_close(
    pipeline: AnalysisPipeline,
    events,
    software_observations=(),
) -> PipelineResult:
    try:
        if software_observations:
            return await pipeline.analyze(
                events,
                software_observations=software_observations,
            )

        return await pipeline.analyze(events)
    finally:
        analyzer = pipeline.threat_intel_analyzer

        if analyzer is not None:
            providers = [
                provider
                for provider in analyzer.providers
                if callable(getattr(provider, "aclose", None))
            ]
            results = await asyncio.gather(
                *(provider.aclose() for provider in providers),
                return_exceptions=True,
            )

            for provider, result in zip(providers, results, strict=True):
                if isinstance(result, BaseException):
                    logger.warning(
                        "Failed to close threat intelligence provider %s: %s",
                        provider.name,
                        result,
                    )

        vulners_client = getattr(pipeline, "vulners_client", None)

        if vulners_client is not None:
            try:
                await pipeline.vulners_client.aclose()
            except Exception:
                logger.exception("Failed to close Vulners client")


def _print_ingestion_summary(result: IngestionResult) -> None:
    print("\nIngestion")
    print(f"  Files attempted:          {result.files_attempted}")
    print(f"  Files processed:          {result.files_processed}")
    print(f"  Files failed:             {result.files_failed}")
    print(f"  Events collected: {result.events_collected}")
    print(f"  Software observations:   {result.software_observations_collected}")

    for error in result.errors:
        logger.warning(
            "Failed to ingest %s file %s: %s",
            error.source,
            error.path,
            error.message,
        )


def _print_analysis_summary(
    result: PipelineResult,
    incident_count: int,
    response_count: int,
) -> None:
    print("\nAnalysis")
    print(f"  Input events:          {result.input_event_count}")
    print(f"  Detection findings:    {len(result.findings)}")
    print(f"  Correlated activities: {result.correlated_activity_count}")
    print(f"  Assessed activities:   {result.assessed_activity_count}")
    print(f"  Unassessed activities: {result.unassessed_activity_count}")
    print(f"  Incidents created:     {incident_count}")
    print(f"  Responses executed:    {response_count}")
    print(f"  Software observations: {len(result.software_observations)}")
    print(f"  Vulnerability audits:  {len(result.vulnerability_audits)}")
    print(f"  Host assessments:      {len(result.vulnerability_assessments)}")

    if result.activities:
        print("\nNetwork risk distribution")
        for level in ("low", "medium", "high", "critical"):
            count = sum(
                analysis.risk_assessment is not None
                and analysis.risk_assessment.risk_level.value == level
                for analysis in result.activities
            )
            print(f"  {level.upper():10} {count}")

    if result.vulnerability_assessments:
        print("\nVulnerability risk by host")
        for assessment in result.vulnerability_assessments:
            score = (
                f"{assessment.risk_score:.1f}" if assessment.risk_score is not None else "UNKNOWN"
            )
            level = (
                assessment.risk_level.value.upper()
                if assessment.risk_level is not None
                else "UNKNOWN"
            )
            print(
                f"  {assessment.host}: {score} / {level} "
                f"({assessment.vulnerability_count} vulnerabilities)"
            )


def _run_analysis(args: argparse.Namespace, settings: Settings) -> int:
    settings.prepare_directories()
    _configure_logging(settings)

    ingestion = ingest_files(
        suricata_files=args.suricata,
        zeek_json_files=args.zeek_json,
        zeek_tsv_files=args.zeek_tsv,
        zeek_software_json_files=args.zeek_software_json,
        zeek_software_tsv_files=args.zeek_software_tsv,
    )
    _print_ingestion_summary(ingestion)

    if not ingestion.events and not ingestion.software_observations:
        logger.error("No events were collected: no network events or software observations.")
        return 1

    if not 0 <= args.min_cvss <= 10:
        logger.error("--min-cvss must be between 0.0 and 10.0")
        return 2

    pipeline = _build_pipeline(settings, args.rules, min_cvss_score=args.min_cvss)

    pipeline_result = asyncio.run(
        _analyze_and_close(
            pipeline,
            ingestion.events,
            ingestion.software_observations,
        )
    )

    incident_manager = IncidentManager()
    response_engine = ResponseEngine()

    incidents = []
    responses = []

    for analysis in pipeline_result.activities:
        if analysis.risk_assessment is None:
            continue

        incident = incident_manager.create(
            analysis,
            actor=args.actor,
        )
        incidents.append(incident)

        response = response_engine.execute(
            incident,
            block_candidates=args.block_candidate,
            actor=args.actor,
        )
        responses.append(response)

    output_dir = args.output_dir or settings.reports_dir
    reporting = ReportingEngine(output_dir)
    artifacts = reporting.generate(
        pipeline_result,
        incidents=incidents,
        responses=responses,
        filename_prefix=args.output_prefix,
        report_format=args.report_format,
    )

    _print_analysis_summary(
        pipeline_result,
        incident_count=len(incidents),
        response_count=len(responses),
    )

    print("\nReports")
    if artifacts.json_path is not None:
        print(f"  JSON: {artifacts.json_path}")
    if artifacts.csv_path is not None:
        print(f"  CSV:  {artifacts.csv_path}")
    print(f"  PNG:  {artifacts.chart_path}")

    if ingestion.files_failed:
        print(f"\nWarning: {ingestion.files_failed} input file(s) could not be processed.")

    return 0


def _run_web(args: argparse.Namespace, settings: Settings) -> int:
    try:
        import uvicorn

        from sentinel.web import create_app
    except ImportError as exc:
        print(
            'Web dependencies are missing. Install them with: python -m pip install -e ".[web]"',
            file=sys.stderr,
        )
        logger.debug("Failed to import web dependencies: %s", exc)
        return 1

    settings.prepare_directories()
    _configure_logging(settings)

    print(f"RivDel Sentinel Dashboard: http://{args.host}:{args.port}")
    print("Mode: read-only")
    print("Press CTRL+C to stop the server.")

    uvicorn.run(
        create_app(settings.reports_dir),
        host=args.host,
        port=args.port,
        access_log=False,
    )
    return 0


def main() -> int:
    parser = create_parser()
    args = parser.parse_args()

    if args.command == "config-check":
        try:
            settings = get_settings()
            settings.prepare_directories()
            _configure_logging(settings)

            logger.info("Configuration loaded successfully")
            print(f"Application: {settings.app_name}")
            print(f"Environment: {settings.app_env}")
            print("Configuration: OK")
            return 0
        except Exception as exc:
            print(f"Configuration error: {exc}", file=sys.stderr)
            return 1

    if args.command == "api-check":
        try:
            settings = get_settings()
            return _run_api_check(args, settings)
        except Exception as exc:
            print(f"API check configuration error: {type(exc).__name__}", file=sys.stderr)
            return 1

    if args.command == "web":
        try:
            settings = get_settings()
            return _run_web(args, settings)
        except KeyboardInterrupt:
            print("\nDashboard stopped.")
            return 0
        except Exception as exc:
            logger.exception("Dashboard failed")
            print(f"Dashboard error: {exc}", file=sys.stderr)
            return 1

    if args.command == "analyze":
        if not (
            args.suricata
            or args.zeek_json
            or args.zeek_tsv
            or args.zeek_software_json
            or args.zeek_software_tsv
        ):
            parser.error(
                "analyze requires at least one input file: "
                "--suricata, --zeek-json, --zeek-tsv, "
                "--zeek-software-json or --zeek-software-tsv"
            )

        try:
            settings = get_settings()
            return _run_analysis(args, settings)
        except Exception as exc:
            logger.exception("Analysis failed")
            print(f"Analysis error: {exc}", file=sys.stderr)
            return 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
