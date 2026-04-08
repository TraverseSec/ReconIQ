import detector
import enrichment

def main():
    user_input = input("Enter your artifact: ")
    clean_input = detector.normalize_input(user_input)
    artifact_type = detector.detect_artifact_type(clean_input)
    
    if artifact_type == "Invalid input":
        print("Result: Invalid input")
        return

    enrichment_result = enrichment.enrich_artifact(artifact_type, clean_input)
    print(f"Result: {enrichment_result}")


if __name__ == "__main__":
    main()