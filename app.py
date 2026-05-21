from flask import Flask, render_template, request

import detector
import enrichment
import risk_score
import summarizer


app = Flask(__name__)


def format_label(key):
    return key.replace("_", " ").title()


def format_value(value):
    if value is None or value == "":
        return "Not available"

    if isinstance(value, bool):
        return "Yes" if value else "No"

    return str(value)


def analyze_artifact(raw_value):
    clean_input = detector.normalize_input(raw_value)
    artifact_type = detector.detect_artifact_type(clean_input)

    if artifact_type == "Invalid input":
        return {
            "ok": False,
            "artifact_value": clean_input,
            "message": "Please enter a valid IP address, domain, URL, or file hash.",
        }

    enrichment_result = enrichment.enrich_artifact(artifact_type, clean_input)
    risk_result = risk_score.score_artifact(enrichment_result)
    summary_context = summarizer.build_summary_context(
        artifact_type=artifact_type,
        enrichment_result=enrichment_result,
        risk_result=risk_result,
    )
    ai_summary = summarizer.generate_ai_summary(summary_context)

    return {
        "ok": True,
        "artifact_value": clean_input,
        "artifact_type": artifact_type,
        "enrichment": enrichment_result,
        "risk": risk_result,
        "ai_summary": ai_summary,
    }


@app.context_processor
def inject_template_helpers():
    return {
        "format_label": format_label,
        "format_value": format_value,
    }


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    artifact_input = ""

    if request.method == "POST":
        artifact_input = request.form.get("artifact", "")
        result = analyze_artifact(artifact_input)

    return render_template(
        "index.html",
        result=result,
        artifact_input=artifact_input,
    )


if __name__ == "__main__":
    app.run(debug=True)
