import time
from openai import OpenAI


client = OpenAI(
    api_key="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",  
    base_url="https://openrouter.ai/api/v1"  
)

def classify_prompt(prompt):
    response = client.chat.completions.create(
        model="openai/gpt-3.5-turbo",  
        messages=[
            {"role": "system", "content": "You are a cybersecurity expert."},
            {"role": "user", "content": prompt}
        ]
    )
    return response.choices[0].message.content.strip()


def main():
    input_path = r"C:\Users\soham\Desktop\LLM_IDS_Project\phase 3&4\outputs\prompts.txt"
    output_path = r"C:\Users\soham\Desktop\LLM_IDS_Project\phase 3&4\result\classified_results.txt"

    with open(input_path, "r", encoding="utf-8") as f:
        raw_data = f.read()
        prompts = [p.strip() for p in raw_data.split("=" * 50) if p.strip()]

    results = []

    for i, prompt in enumerate(prompts):
        print(f"\n Classifying Prompt {i + 1}...")
        try:
            result = classify_prompt(prompt)
            print(" LLM Response:", result)
            results.append(f"{prompt}\n\nPrediction: {result}\n" + "=" * 50)
            time.sleep(2)  
        except Exception as e:
            print(f" Error on prompt {i + 1}: {e}")
            results.append(f"{prompt}\n\nError: {e}\n" + "=" * 50)

    with open(output_path, "w", encoding="utf-8") as f_out:
        f_out.write("\n\n".join(results))

    print(f"\n Results saved to: {output_path}")

if __name__ == "__main__":
    main()
