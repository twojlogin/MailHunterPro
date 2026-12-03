
from core.report_generator import ReportGenerator


def test_generate_html_escapes_untrusted_fields(tmp_path):
    rg = ReportGenerator(output_dir=str(tmp_path))
    payload = "<script>alert(1)</script>"
    analyzed_email = {
        "headers": {
            "From": payload,
            "To": "victim@example.com",
            "Subject": payload,
            "Date": payload,
            "Return-Path": payload,
            "Reply-To": payload,
        },
        "analysis": {
            "suspicious_score": 90,
            "flags": [payload],
        },
        "attachments": [],
        "links": [],
    }

    path = rg.generate_html(
        analyzed_email,
        iocs={"defanged": [{"type": payload, "defanged": payload}]},
        header_analysis=(10, [{"type": payload, "weight": 5, "detail": payload}]),
        url_results={"http://evil.example/<script>": {"score": 1, "findings": []}},
        brand_analysis=(10, [{"type": payload, "brand": payload, "detail": payload}]),
    )

    content = open(path, encoding="utf-8").read()
    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in content
