import argparse
import asyncio
import json
import sys

from .database import IOCStore
from .iocs import parse_ioc_file
from .scanner import scan_file, scan_directory
from .virustotal import VirusTotalClient, VirusTotalError


def main():
    parser = argparse.ArgumentParser(
        prog="vtinspect",
        description="VT Inspector security intelligence scanner"
    )

    commands = parser.add_subparsers(
        dest="command", required=True
    )

    imp = commands.add_parser("ioc-import")
    imp.add_argument("file")

    scan = commands.add_parser("scan")
    scan.add_argument("path")
    scan.add_argument("--json", action="store_true")

    lookup = commands.add_parser("lookup")
    lookup.add_argument(
        "kind", choices=["hash", "url", "ip", "domain"]
    )
    lookup.add_argument("indicator")

    args = parser.parse_args()
    store = IOCStore()

    try:
        if args.command == "ioc-import":
            added = 0
            rejected = 0

            for item in parse_ioc_file(args.file):
                try:
                    added += store.add(
                        item["value"],
                        item["type"],
                        item["source"],
                        item["severity"]
                    )
                except ValueError as exc:
                    rejected += 1
                    print(f"[!] Rejected IOC: {exc}", file=sys.stderr)

            print(json.dumps({
                "added": added,
                "rejected": rejected,
                "total": store.count()
            }, indent=2))

        elif args.command == "scan":
            from pathlib import Path
            path = Path(args.path)

            if path.is_dir():
                result = scan_directory(path, store)
            else:
                result = scan_file(path, store)

            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(json.dumps(result, indent=2))

            if (
                result.get("status") == "malicious"
                or result.get("detections", 0) > 0
            ):
                sys.exit(2)

        elif args.command == "lookup":
            result = asyncio.run(
                VirusTotalClient().lookup(
                    args.kind, args.indicator
                )
            )
            print(json.dumps(result, indent=2))

    except (OSError, ValueError, VirusTotalError) as exc:
        print(f"[-] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
