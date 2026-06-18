from pathlib import Path
from datetime import datetime, timezone
import argparse
import html
import json


SEVERITY_POINTS = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Info": 1,
}


REMEDIATION_GUIDANCE = {
    "missing_security_header": "Implement the missing HTTP security header and validate the response after deployment.",
    "weak_ssh_configuration": "Harden SSH configuration by disabling root login, disabling password authentication where possible, and allowing only required users.",
    "public_admin_panel": "Restrict access to the admin panel using authentication, IP allowlisting, VPN, or zero-trust access controls.",
    "outdated_software": "Update the affected software to a supported version and apply the latest security patches.",
    "excessive_permissions": "Review permissions and apply the principle of least privilege.",
    "insecure_configuration": "Review the configuration and apply security hardening best practices.",
    "generic": "Review the affected component, reduce exposure, and apply security best practices.",
}


TEMPLATES = {
    "bug_bounty": {
        "default_status": "Open",
        "report_title": "Bug Bounty Security Finding Report",
    },
    "internal_security": {
        "default_status": "Open",
        "report_title": "Internal Security Finding Report",
    },
    "executive": {
        "default_status": "Open",
        "report_title": "Executive Security Finding Summary",
    },
}


def calculate_risk_score(severity: str, likelihood: str, impact: str) -> int:
    severity_score = SEVERITY_POINTS.get(severity, 1)
    likelihood_score = SEVERITY_POINTS.get(likelihood, 1)
    impact_score = SEVERITY_POINTS.get(impact, 1)

    return severity_score + likelihood_score + impact_score


def risk_level_from_score(score: int) -> str:
    if score >= 13:
        return "Critical"
    if score >= 11:
        return "High"
    if score >= 8:
        return "Medium"
    if score >= 5:
        return "Low"
    return "Info"


def get_recommendation(finding_type: str, custom_recommendation: str) -> str:
    if custom_recommendation:
        return custom_recommendation

    return REMEDIATION_GUIDANCE.get(
        finding_type,
        REMEDIATION_GUIDANCE["generic"],
    )


def build_finding(args) -> dict:
    generated_at = datetime.now(timezone.utc).isoformat()
    template_data = TEMPLATES.get(args.template, TEMPLATES["internal_security"])

    risk_score = calculate_risk_score(
        args.severity,
        args.likelihood,
        args.impact,
    )

    calculated_risk_level = risk_level_from_score(risk_score)

    recommendation = get_recommendation(
        args.finding_type,
        args.recommendation,
    )

    return {
        "tool_name": "Security Finding Report Generator",
        "template": args.template,
        "report_title": template_data["report_title"],
        "generated_at": generated_at,
        "finding": {
            "title": args.title,
            "finding_type": args.finding_type,
            "affected_asset": args.asset,
            "severity": args.severity,
            "likelihood": args.likelihood,
            "impact": args.impact,
            "risk_score": risk_score,
            "calculated_risk_level": calculated_risk_level,
            "description": args.description,
            "evidence": args.evidence,
            "business_impact": args.business_impact,
            "recommendation": recommendation,
            "status": args.status,
            "owner": args.owner,
        },
    }


def write_json_report(finding_data: dict, output_dir: Path) -> None:
    output_file = output_dir / "finding_report.json"

    with output_file.open("w", encoding="utf-8") as file:
        json.dump(finding_data, file, indent=2)


def write_txt_summary(finding_data: dict, output_dir: Path) -> None:
    finding = finding_data["finding"]
    output_file = output_dir / "finding_summary.txt"

    content = f"""Security Finding Summary
========================

Report Title: {finding_data["report_title"]}
Template: {finding_data["template"]}
Generated At: {finding_data["generated_at"]}

Title: {finding["title"]}
Finding Type: {finding["finding_type"]}
Affected Asset: {finding["affected_asset"]}
Severity: {finding["severity"]}
Likelihood: {finding["likelihood"]}
Impact: {finding["impact"]}
Risk Score: {finding["risk_score"]}
Calculated Risk Level: {finding["calculated_risk_level"]}
Status: {finding["status"]}
Owner: {finding["owner"]}

Description:
{finding["description"]}

Evidence:
{finding["evidence"]}

Business Impact:
{finding["business_impact"]}

Recommendation:
{finding["recommendation"]}
"""

    output_file.write_text(content, encoding="utf-8")


def write_markdown_report(finding_data: dict, output_dir: Path) -> None:
    finding = finding_data["finding"]
    output_file = output_dir / "finding_report.md"

    content = f"""# {finding_data["report_title"]}

## Finding Overview

| Field | Value |
|---|---|
| Title | {finding["title"]} |
| Finding Type | {finding["finding_type"]} |
| Affected Asset | {finding["affected_asset"]} |
| Severity | {finding["severity"]} |
| Likelihood | {finding["likelihood"]} |
| Impact | {finding["impact"]} |
| Risk Score | {finding["risk_score"]} |
| Calculated Risk Level | {finding["calculated_risk_level"]} |
| Status | {finding["status"]} |
| Owner | {finding["owner"]} |

## Description

{finding["description"]}

## Evidence

```text
{finding["evidence"]}
```

## Business Impact

{finding["business_impact"]}

## Recommendation

{finding["recommendation"]}

## Metadata

| Field | Value |
|---|---|
| Tool | {finding_data["tool_name"]} |
| Template | {finding_data["template"]} |
| Generated At | {finding_data["generated_at"]} |
"""

    output_file.write_text(content, encoding="utf-8")


def write_html_report(finding_data: dict, output_dir: Path) -> None:
    finding = finding_data["finding"]
    output_file = output_dir / "finding_report.html"

    def esc(value: str) -> str:
        return html.escape(str(value))

    content = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>{esc(finding_data["report_title"])}</title>
  <style>
    body {{
      font-family: Arial, sans-serif;
      margin: 40px;
      line-height: 1.6;
      color: #222;
      background: #f7f7f7;
    }}
    .container {{
      max-width: 980px;
      margin: auto;
      background: #fff;
      padding: 32px;
      border-radius: 12px;
      border: 1px solid #ddd;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      margin-bottom: 24px;
    }}
    th, td {{
      border: 1px solid #ddd;
      padding: 10px;
      text-align: left;
      vertical-align: top;
    }}
    th {{
      background: #f0f0f0;
    }}
    pre {{
      background: #f4f4f4;
      padding: 12px;
      border-radius: 8px;
      overflow-x: auto;
    }}
    .risk {{
      font-weight: bold;
    }}
  </style>
</head>
<body>
  <div class="container">
    <h1>{esc(finding_data["report_title"])}</h1>

    <h2>Finding Overview</h2>
    <table>
      <tr><th>Field</th><th>Value</th></tr>
      <tr><td>Title</td><td>{esc(finding["title"])}</td></tr>
      <tr><td>Finding Type</td><td>{esc(finding["finding_type"])}</td></tr>
      <tr><td>Affected Asset</td><td>{esc(finding["affected_asset"])}</td></tr>
      <tr><td>Severity</td><td>{esc(finding["severity"])}</td></tr>
      <tr><td>Likelihood</td><td>{esc(finding["likelihood"])}</td></tr>
      <tr><td>Impact</td><td>{esc(finding["impact"])}</td></tr>
      <tr><td>Risk Score</td><td>{esc(finding["risk_score"])}</td></tr>
      <tr><td>Calculated Risk Level</td><td class="risk">{esc(finding["calculated_risk_level"])}</td></tr>
      <tr><td>Status</td><td>{esc(finding["status"])}</td></tr>
      <tr><td>Owner</td><td>{esc(finding["owner"])}</td></tr>
    </table>

    <h2>Description</h2>
    <p>{esc(finding["description"])}</p>

    <h2>Evidence</h2>
    <pre>{esc(finding["evidence"])}</pre>

    <h2>Business Impact</h2>
    <p>{esc(finding["business_impact"])}</p>

    <h2>Recommendation</h2>
    <p>{esc(finding["recommendation"])}</p>

    <h2>Metadata</h2>
    <table>
      <tr><th>Field</th><th>Value</th></tr>
      <tr><td>Tool</td><td>{esc(finding_data["tool_name"])}</td></tr>
      <tr><td>Template</td><td>{esc(finding_data["template"])}</td></tr>
      <tr><td>Generated At</td><td>{esc(finding_data["generated_at"])}</td></tr>
    </table>
  </div>
</body>
</html>
"""

    output_file.write_text(content, encoding="utf-8")


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Generate professional security finding reports."
    )

    parser.add_argument("--title", required=True, help="Finding title")
    parser.add_argument("--finding-type", default="generic", help="Finding type")
    parser.add_argument("--asset", required=True, help="Affected asset")

    parser.add_argument(
        "--severity",
        choices=["Critical", "High", "Medium", "Low", "Info"],
        default="Medium",
        help="Finding severity",
    )
    parser.add_argument(
        "--likelihood",
        choices=["Critical", "High", "Medium", "Low", "Info"],
        default="Medium",
        help="Likelihood rating",
    )
    parser.add_argument(
        "--impact",
        choices=["Critical", "High", "Medium", "Low", "Info"],
        default="Medium",
        help="Impact rating",
    )

    parser.add_argument("--description", required=True, help="Finding description")
    parser.add_argument(
        "--evidence", default="No evidence provided.", help="Evidence text"
    )
    parser.add_argument(
        "--business-impact",
        default="This issue may increase security risk if left unresolved.",
        help="Business impact",
    )
    parser.add_argument("--recommendation", default="", help="Custom recommendation")

    parser.add_argument(
        "--status",
        choices=["Open", "In Progress", "Resolved", "Accepted Risk"],
        default="Open",
        help="Finding status",
    )
    parser.add_argument("--owner", default="Security Team", help="Finding owner")
    parser.add_argument(
        "--template",
        choices=["bug_bounty", "internal_security", "executive"],
        default="internal_security",
        help="Report template",
    )
    parser.add_argument(
        "--format",
        choices=["all", "md", "json", "txt", "html"],
        default="all",
        help="Output format",
    )
    parser.add_argument("--output", default="reports", help="Output directory")

    return parser.parse_args()


def main():
    args = parse_arguments()
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    finding_data = build_finding(args)

    if args.format in ["all", "json"]:
        write_json_report(finding_data, output_dir)

    if args.format in ["all", "txt"]:
        write_txt_summary(finding_data, output_dir)

    if args.format in ["all", "md"]:
        write_markdown_report(finding_data, output_dir)

    if args.format in ["all", "html"]:
        write_html_report(finding_data, output_dir)

    print("Security finding report generated successfully.")
    print(f"Template: {args.template}")
    print(f"Format: {args.format}")
    print(f"Output directory: {output_dir}")


if __name__ == "__main__":
    main()
