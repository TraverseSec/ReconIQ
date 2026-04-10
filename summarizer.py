import os

from dotenv import load_dotenv
from openai import OpenAI
def build_summary_context(artifact_type, enrichment_result, risk_result):
    if not isinstance(enrichment_result, dict):
        enrichment_result = {}

    if not isinstance(risk_result, dict):
        risk_result = {}

    return {
        "artifact_type": artifact_type,
        "artifact_value": enrichment_result.get("value", "Unknown"),
        "score": risk_result.get("score", 0),
        "severity": risk_result.get("severity", "Informational"),
        "reasons": risk_result.get("reasons", []),
        "enrichment": {
            key: value
            for key, value in enrichment_result.items()
            if key not in ("artifact_type", "value")
        },
    }

def build_summary_prompt(summary_context):
    artifact_type = summary_context.get("artifact_type", "Unknown")
    artifact_value = summary_context.get("artifact_value", "Unknown")
    score = summary_context.get("score", 0)
    severity = summary_context.get("severity", "Informational")
    reasons = summary_context.get("reasons", [])
    enrichment = summary_context.get("enrichment", {})

    reasons_text = "\n".join(f"- {reason}" for reason in reasons) or "- No reasons provided"
    enrichment_text = "\n".join(
        f"- {key}: {value}" for key, value in enrichment.items()
    ) or "- No enrichment data provided"

    return f"""
You are writing a short security summary for a CLI tool called ReconIQ.

Write a concise summary in plain English.
Keep it to 2 to 4 sentences.
Explain the overall risk level using the provided score and severity.
Mention the main reasons that influenced the score.
End with practical next steps.
Do not invent facts.
Do not mention any data that is not provided below.

Artifact Type: {artifact_type}
Artifact Value: {artifact_value}
Risk Score: {score}
Severity: {severity}

Reasons:
{reasons_text}

Enrichment Data:
{enrichment_text}
""".strip()

def get_openai_client():
    load_dotenv()

    api_key = os.getenv("OPENAI_API_KEY")

    if not api_key:
        raise ValueError("OPENAI_API_KEY not found in the environment.")

    return OpenAI(api_key=api_key)


def generate_ai_summary(summary_context, model="gpt-5"):
    prompt = build_summary_prompt(summary_context)

    try:
        client = get_openai_client()
        response = client.responses.create(
            model=model,
            input=prompt,
        )

        summary = response.output_text.strip()

        if not summary:
            return "AI summary unavailable."

        return summary

    except Exception:
        return "AI summary unavailable."
