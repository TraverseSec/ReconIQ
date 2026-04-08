import detector
import enrichment
import risk_score

def main():
    user_input = input("Enter your artifact: ")
    clean_input = detector.normalize_input(user_input)
    artifact_type = detector.detect_artifact_type(clean_input)
    
    if artifact_type == "Invalid input":
        print("Result: Invalid input")
        return

    enrichment_result = enrichment.enrich_artifact(artifact_type, clean_input)

    risk = risk_score.score_artifact(enrichment_result)

    print("Enrichment Result:")
    print(enrichment_result)
    print("\nRisk Result:")
    print(risk)

if __name__ == "__main__":
    main()