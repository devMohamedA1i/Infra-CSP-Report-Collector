from fastapi.testclient import TestClient

from infra_csp_report_collector import CspStore, create_app, fingerprint, normalize_report
from infra_csp_report_collector.cli import build_parser

REPORT = {
    "document-uri": "https://example.com/page",
    "blocked-uri": "https://evil.test/x.js",
    "violated-directive": "script-src",
    "effective-directive": "script-src",
}


def test_normalize_and_fingerprint():
    normalized = normalize_report({"csp-report": REPORT})
    assert normalized["blocked_uri"] == "https://evil.test/x.js"
    assert fingerprint(REPORT) == fingerprint(REPORT)


def test_dedupe_and_summary():
    store = CspStore()
    assert store.ingest([REPORT, REPORT])["inserted"] == 1
    summary = store.summary()
    assert summary["total_reports"] == 2
    assert summary["unique_reports"] == 1
    assert summary["by_blocked_uri"][0][0] == "https://evil.test/x.js"


def test_api_ingest_forms():
    app = create_app(CspStore())
    with TestClient(app) as client:
        assert client.post("/csp-report", json={"csp-report": REPORT}).status_code == 200
        assert (
            client.post("/csp-report", json=[{"type": "csp-violation", "body": REPORT}]).status_code
            == 200
        )
        summary = client.get("/summary").json()
        assert summary["unique_reports"] == 1
        assert summary["total_reports"] == 2
        assert client.post("/csp-report", json=42).status_code == 400


def test_cli_parser():
    args = build_parser().parse_args(["stats"])
    assert args.command == "stats"
