import detector
import enrichment
import risk_score
import reporter
import exporter
import summarizer

def main():
    user_input = input("Enter your artifact: ")
    clean_input = detector.normalize_input(user_input)
    artifact_type = detector.detect_artifact_type(clean_input)
    
    if artifact_type == "Invalid input":
        print(reporter.format_invalid_input(clean_input))
        return

    enrichment_result = enrichment.enrich_artifact(artifact_type, clean_input)

    risk_result = risk_score.score_artifact(enrichment_result)
    summary_context = summarizer.build_summary_context(
        artifact_type=artifact_type,
        enrichment_result=enrichment_result,
        risk_result=risk_result,
    )
    ai_summary = summarizer.generate_ai_summary(summary_context)

    report = reporter.format_report(
        artifact_value=clean_input,
        artifact_type=artifact_type,
        enrichment_result=enrichment_result,
        risk_result=risk_result,
        ai_summary=ai_summary,
    )

    print(report)

    output_data = exporter.build_output_data(
        artifact_value=clean_input,
        artifact_type=artifact_type,
        enrichment_result=enrichment_result,
        risk_result=risk_result,
        ai_summary=ai_summary,
    )

    save_choice = input("\nDo you want to save the report? (y/n): ").strip().lower()

    if save_choice == "y":
        file_format = input("Choose format (json, text, csv): ").strip().lower()
        filename = input("Enter filename: ").strip()

        if not filename:
            print("No filename provided. Report was not saved.")
            return

        try:
            saved_file = exporter.save_report(output_data, report, file_format, filename)
            print(f"Report saved to: {saved_file}")
        except ValueError as error:
            print(f"Could not save report: {error}")

if __name__ == "__main__":
    main()
