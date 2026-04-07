import detector

def main():
    user_input = input("Enter your artifact: ")
    result = detector.detect_artifact_type(user_input)
    print(f"Detected type: {result}")


if __name__ == "__main__":
    main()