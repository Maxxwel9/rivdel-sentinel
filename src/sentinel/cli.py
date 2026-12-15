
import argparse
import logging
import sys

from sentinel import __version__
from sentinel.config import get_settings


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="RivDel Sentinel — Network Security Monitoring Platform",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser(
        "config-check",
        help="Validate application configuration",
    )

    return parser


def main() -> int:
    parser = create_parser()
    args = parser.parse_args()

    if args.command == "config-check":
        try:
            settings = get_settings()
            settings.prepare_directories()

            logging.basicConfig(
                level=settings.log_level,
                format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            )

            logging.getLogger("sentinel").info(
                "Configuration loaded successfully"
            )

            print(f"Application: {settings.app_name}")
            print(f"Environment: {settings.app_env}")
            print(f"Database: {settings.database_url}")
            print("Configuration: OK")

            return 0

        except Exception as exc:
            print(f"Configuration error: {exc}", file=sys.stderr)
            return 1

    parser.print_help()
    return 0

