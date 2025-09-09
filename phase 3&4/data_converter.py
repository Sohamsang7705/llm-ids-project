import pandas as pd
import os

def convert_log_to_prompt(log):
    prompt = (
        f"Network Traffic Analysis:\n"
        f"- Destination Port: {log[' Destination Port']}\n"
        f"- Connection Duration: {log[' Flow Duration']} microseconds\n"
        f"- Forward Packets: {log[' Total Fwd Packets']}\n"
        f"- Backward Packets: {log[' Total Backward Packets']}\n"
        f"- Data Rate: {float(log['Flow Bytes/s']):.2f} bytes/second\n"
        f"- Packet Rate: {float(log[' Flow Packets/s']):.2f} packets/second\n\n"
        f"Based on these network characteristics, is this traffic pattern:\n"
        f"A) Safe - Normal network communication\n"
        f"B) Suspicious - Potential security threat or attack"
    )
    return prompt

def main():
    input_csv  = r"C:\Users\soham\Desktop\LLM_IDS_Project\phase 3&4\data\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
    output_txt = r"C:\Users\soham\Desktop\LLM_IDS_Project\phase 3&4\outputs\prompts.txt"
    os.makedirs(os.path.dirname(output_txt), exist_ok=True)

    df = pd.read_csv(input_csv)  # <-- entire dataset
    prompts = [convert_log_to_prompt(row) for _, row in df.iterrows()]

    with open(output_txt, "w", encoding="utf-8") as f:
        f.write(("\n\n" + "="*50 + "\n\n").join(prompts))

    print(f" Wrote {len(prompts)} prompts to {output_txt}")

if __name__ == "__main__":
    main()
