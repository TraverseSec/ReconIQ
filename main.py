import detector
import enrichment
import risk_score
import reporter

def main():
    user_input = input("Enter your artifact: ")
    clean_input = detector.normalize_input(user_input)
    artifact_type = detector.detect_artifact_type(clean_input)
    
    if artifact_type == "Invalid input":
        print(reporter.format_invalid_input(clean_input))
        return

    enrichment_result = enrichment.enrich_artifact(artifact_type, clean_input)

    risk_result = risk_score.score_artifact(enrichment_result)

    report = reporter.format_report(
        artifact_value=clean_input,
        artifact_type=artifact_type,
        enrichment_result=enrichment_result,
        risk_result=risk_result,
    )

    print(report)

if __name__ == "__main__":
    main()