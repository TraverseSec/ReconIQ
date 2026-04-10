def _format_label(key):
    return key.replace("_", " ").title()


def _format_value(value):
    if value is None or value == "":
        return "Not available"

    if isinstance(value, bool):
        return "Yes" if value else "No"

    return str(value)


def _format_line(label, value):
    return f"{label:<14}: {_format_value(value)}"


def format_invalid_input(value):
    lines = [
        "=" * 60,
        "ReconIQ Report",
        "=" * 60,
        "",
        "Status",
        "-" * 60,
        "Input validation failed.",
        "",
        "Artifact",
        "-" * 60,
        _format_line("Value", value),
        "",
        "Message",
        "-" * 60,
        "Please enter a valid IP address, domain, URL, or file hash.",
    ]

    return "\n".join(lines)


def format_report(artifact_value, artifact_type, enrichment_result, risk_result, ai_summary=None):
    if not isinstance(enrichment_result, dict):
        enrichment_result = {}

    if not isinstance(risk_result, dict):
        risk_result = {}

    report_value = enrichment_result.get("value", artifact_value)
    report_type = enrichment_result.get("artifact_type", artifact_type)
    score = risk_result.get("score", "Not available")
    severity = risk_result.get("severity", "Not available")
    reasons = risk_result.get("reasons", [])
    summary_text = ai_summary or "AI summary unavailable."

    if not reasons:
        reasons = ["No reasons available."]

    lines = [
        "=" * 60,
        "ReconIQ Report",
        "=" * 60,
        "",
        "Artifact",
        "-" * 60,
        _format_line("Value", report_value),
        _format_line("Type", report_type),
        "",
        "Enrichment Data",
        "-" * 60,
    ]

    enrichment_fields_found = False

    for key, value in enrichment_result.items():
        if key in ("artifact_type", "value"):
            continue

        lines.append(_format_line(_format_label(key), value))
        enrichment_fields_found = True

    if not enrichment_fields_found:
        lines.append("No enrichment data available.")

    lines.extend([
        "",
        "Risk",
        "-" * 60,
        _format_line("Score", score),
        _format_line("Severity", severity),
        "",
        "Reasons",
        "-" * 60,
    ])

    for reason in reasons:
        lines.append(f"- {reason}")

    lines.extend([
        "",
        "AI Summary",
        "-" * 60,
        summary_text,
    ])

    return "\n".join(lines)
