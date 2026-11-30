import os
from google import genai
from google.genai import types
from pydantic import BaseModel, Field


# Define the exact JSON structure Gemini must return
class TransferPrediction(BaseModel):
    predicted_seconds: float = Field(
        description="Estimated file transfer duration in seconds."
    )
    reasoning: str = Field(
        description="Brief 1-2 sentence explanation of how file size, concurrency, and protocol affect the estimate."
    )


def predict_transfer_time_gemini(
    file_size_mb: float,
    concurrency: int,
    protocol: str,
    network_env: str = "localhost loopback",
) -> TransferPrediction:
    # Automatically reads GEMINI_API_KEY from environment variables
    # Or pass directly: client = genai.Client(api_key="YOUR_KEY")
    client = genai.Client()

    prompt = (
        f"Predict the file transfer duration in seconds given these parameters:\n"
        f"- File Size: {file_size_mb} MB\n"
        f"- Concurrency: {concurrency} parallel streams/threads\n"
        f"- Protocol: {protocol}\n"
        f"- Network Environment: {network_env}\n"
    )

    response = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=prompt,
        config=types.GenerateContentConfig(
            system_instruction=(
                "You are a network performance analyst. Estimate realistic file "
                "transfer times based on protocol overhead, concurrency scaling, and file size."
            ),
            response_mime_type="application/json",
            response_schema=TransferPrediction,
            temperature=0.2,
        ),
    )

    # Parse the guaranteed JSON response directly into our Pydantic model
    return TransferPrediction.model_validate_json(response.text)


def run_ai_comparison(
    file_size_mb: float,
    concurrency: int,
    protocol: str,
    measured_sec: float,
    report_file: str = "transfer_report.txt",
):
    print("\nRequesting transfer time prediction from Gemini...")
    try:
        prediction = predict_transfer_time_gemini(file_size_mb, concurrency, protocol)
    except Exception as e:
        print(f"[Error] Gemini API call failed: {e}")
        return

    pred_sec = prediction.predicted_seconds
    diff_sec = pred_sec - measured_sec
    pct_error = (abs(diff_sec) / measured_sec * 100) if measured_sec > 0 else 0.0

    # Format output for both Client Display and Report File
    comparison_output = (
        f"\n================ AI Transfer Prediction Analysis ================\n"
        f"Test Parameters : {file_size_mb} MB | Concurrency: {concurrency} | Protocol: {protocol}\n"
        f"Measured Time   : {measured_sec:.4f} s\n"
        f"Gemini Estimate : {pred_sec:.4f} s\n"
        f"Variance        : {diff_sec:+.4f} s ({pct_error:.1f}% error)\n"
        f"AI Reasoning    : {prediction.reasoning}\n"
        f"=================================================================\n"
    )

    # 1. Display to client console
    print(comparison_output)

    # 2. Append to report file
    with open(report_file, "a", encoding="utf-8") as f:
        f.write(comparison_output)


# Example integration inside your client menu loop
if __name__ == "__main__":
    # Simulated metrics from your most recent transfer test
    last_run = {
        "file_size_mb": 250.0,
        "concurrency": 4,
        "protocol": "TCP",
        "measured_sec": 1.8420,
    }

    while True:
        print("\n--- File Transfer Client Menu ---")
        print("1. Run File Transfer")
        print("2. Predict & Compare Transfer Time with Gemini AI")
        print("3. Exit")
        choice = input("Select an option: ").strip()

        if choice == "2":
            run_ai_comparison(
                file_size_mb=last_run["file_size_mb"],
                concurrency=last_run["concurrency"],
                protocol=last_run["protocol"],
                measured_sec=last_run["measured_sec"],
            )
        elif choice == "3":
            break
