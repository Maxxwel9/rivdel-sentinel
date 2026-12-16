import argparse
import asyncio
import logging
import sys
from pathlib import Path

from sentinel import __version__
from sentinel.config import Settings, get_settings
from sentinel.correlation import CorrelationEngine
from sentinel.detection import DetectionEngine, RuleRegistry
from sentinel.incidents import IncidentManager
from sentinel.ingestion import IngestionResult, ingest_files
from sentinel.pipeline import AnalysisPipeline, PipelineResult
from sentinel.reporting import ReportingEngine
from sentinel.response import ResponseEngine
from sentinel.risk import RiskEngine, ThreatIntelAnalyzer
from sentinel.threat_intel import AbuseIPDBClient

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
        "--block-candidate",
        action="append",
        default=[],
        metavar="IP",
        help=(
            "Explicit IP candidate for simulated blocking; "
            "may be supplied multiple times"
        ),
    )
    analyze_parser.add_argument(
        "--actor",
        default="system",
        help="Actor recorded in incident and response audit (default: system)",
    )

    return parser


def _configure_logging(settings: Settings) -> None:
    logging.basicConfig(
        level=settings.log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def _build_pipeline(
    settings: Settings,
    rules_path: Path,
) -> AnalysisPipeline:
    registry = RuleRegistry.from_file(rules_path)
    detection_engine = DetectionEngine(registry)
    correlation_engine = CorrelationEngine(
        correlation_window_seconds=settings.correlation_window_seconds,
    )
    risk_engine = RiskEngine()

    threat_intel_analyzer = None
    if settings.abuseipdb_enabled:
        provider = AbuseIPDBClient(settings)
        threat_intel_analyzer = ThreatIntelAnalyzer(provider)

    return AnalysisPipeline(
        detection_engine=detection_engine,
        correlation_engine=correlation_engine,
        risk_engine=risk_engine,
        threat_intel_analyzer=threat_intel_analyzer,
    )


def _print_ingestion_summary(result: IngestionResult) -> None:
    print("\nIngestion")
    print(f"  Files attempted:  {result.files_attempted}")
    print(f"  Files processed:  {result.files_processed}")
    print(f"  Files failed:     {result.files_failed}")
    print(f"  Events collected: {result.events_collected}")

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

    if result.activities:
        print("\nRisk distribution")
        for level in ("low", "medium", "high", "critical"):
            count = sum(
                analysis.risk_assessment is not None
                and analysis.risk_assessment.risk_level.value == level
                for analysis in result.activities
            )
            print(f"  {level.upper():10} {count}")


def _run_analysis(args: argparse.Namespace, settings: Settings) -> int:
    settings.prepare_directories()
    _configure_logging(settings)

    ingestion = ingest_files(
        suricata_files=args.suricata,
        zeek_json_files=args.zeek_json,
        zeek_tsv_files=args.zeek_tsv,
    )
    _print_ingestion_summary(ingestion)

    if not ingestion.events:
        logger.error(
            "No events were collected. Analysis cannot continue."
        )
        return 1

    pipeline = _build_pipeline(settings, args.rules)
    pipeline_result = asyncio.run(pipeline.analyze(ingestion.events))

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
    )

    _print_analysis_summary(
        pipeline_result,
        incident_count=len(incidents),
        response_count=len(responses),
    )

    print("\nReports")
    print(f"  JSON: {artifacts.json_path}")
    print(f"  CSV:  {artifacts.csv_path}")
    print(f"  PNG:  {artifacts.chart_path}")

    if ingestion.files_failed:
        print(
            f"\nWarning: {ingestion.files_failed} input file(s) "
            "could not be processed."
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
            print(f"Database: {settings.database_url}")
            print("Configuration: OK")
            return 0
        except Exception as exc:
            print(f"Configuration error: {exc}", file=sys.stderr)
            return 1

    if args.command == "analyze":
        if not (args.suricata or args.zeek_json or args.zeek_tsv):
            parser.error(
                "analyze requires at least one input file: "
                "--suricata, --zeek-json or --zeek-tsv"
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
