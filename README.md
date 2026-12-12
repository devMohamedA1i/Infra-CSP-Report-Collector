# infra-csp-report-collector

Lightweight endpoint ingesting, deduplicating, and summarising browser CSP violation reports in SQLite.

Built in Python for DevOps, application security, and backend infrastructure—container-ready, auditable, and tested offline.

## Problem

CSP reports arrive from real browsers with duplicates and envelope variations. This collector normalises legacy and Reporting API payloads, deduplicates by fingerprint, and exposes compact summaries.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Run the collector:

```bash
infra-csp-report-collector serve --db csp_reports.db --port 8080
```

3. Send a report and read the summary:

```bash
curl -s localhost:8080/csp-report -H 'Content-Type: application/csp-report' -d '{"csp-report":{"document-uri":"https://example.com/","blocked-uri":"https://evil.test/x.js","violated-directive":"script-src"}}'
curl -s localhost:8080/summary
```

## Architecture

`normalize_report` accepts legacy `csp-report` objects, bare reports, arrays, and Reporting API envelopes with `body`. Fingerprints hash blocked URI, directive, and document URI; repeats increment one SQLite row. Summary endpoints group counts by blocked URI and directive.

## Usage

```python
from infra_csp_report_collector import CspStore

store = CspStore("csp_reports.db")
store.ingest([{"blocked-uri": "https://evil.test/x.js"}])
print(store.summary())
```

CLI commands: `serve [--host HOST] [--port PORT] [--db PATH]` and `stats [--db PATH]`.

## License

Apache-2.0. See [LICENSE](LICENSE).
