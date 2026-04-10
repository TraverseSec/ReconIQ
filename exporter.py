import json
import csv

def build_output_data(artifact_value, artifact_type, enrichment_result, risk_result, ai_summary=None):
    return {
        "artifact_value": artifact_value,
        "artifact_type": artifact_type,
        "enrichment": enrichment_result,
        "risk": risk_result,
        "ai_summary": ai_summary,
    }


def save_json_report(output_data, filename):
    with open(filename, "w", encoding="utf-8") as file:
        json.dump(output_data, file, indent=4)

    return filename

def save_text_report(report_text, filename):
    with open(filename, "w", encoding="utf-8") as file:
        file.write(report_text)

    return filename

def save_report(output_data, report_text, file_format, filename):
    file_format = file_format.lower()

    if file_format == "json":
        return save_json_report(output_data, filename)

    if file_format in ("text", "txt"):
        return save_text_report(report_text, filename)

    if file_format == "csv":
        return save_csv_report(output_data, filename)

    raise ValueError("Unsupported file format. Use 'json', 'text', or 'csv'.")

def save_csv_report(output_data, filename):
    enrichment = output_data.get("enrichment", {})
    risk = output_data.get("risk", {})
    reasons = risk.get("reasons", [])

    row = {
        "artifact_value": output_data.get("artifact_value", ""),
        "artifact_type": output_data.get("artifact_type", ""),
        "risk_score": risk.get("score", ""),
        "severity": risk.get("severity", ""),
        "reasons": "; ".join(reasons),
        "ai_summary": output_data.get("ai_summary", ""),
    }

    for key, value in enrichment.items():
        row[f"enrichment_{key}"] = value

    with open(filename, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=row.keys())
        writer.writeheader()
        writer.writerow(row)

    return filename
