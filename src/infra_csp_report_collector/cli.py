"""CLI for infra-csp-report-collector."""

from __future__ import annotations

import argparse
import json

import uvicorn

from . import __version__
from .app import create_app
from .store import CspStore


def build_parser():
    p = argparse.ArgumentParser(
        prog="infra-csp-report-collector",
        description="Collect, deduplicate, and summarise browser CSP violation reports.",
    )
    sub = p.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="run the collector API")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    serve.add_argument("--db", default="csp_reports.db")
    stats = sub.add_parser("stats", help="print stored summary counts")
    stats.add_argument("--db", default="csp_reports.db")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    store = CspStore(args.db)
    if args.command == "stats":
        print(json.dumps(store.summary(), indent=2))
        return 0
    uvicorn.run(create_app(store), host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
