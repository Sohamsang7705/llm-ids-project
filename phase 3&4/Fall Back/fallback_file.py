import os
import pandas as pd
import math
import numpy as np

def rule_based_classify(row):
    def f(x):
        try:
            if isinstance(x, str) and x.strip() in ["Infinity","NaN","inf","Inf"]:
                return float("inf") if "inf" in x.lower() else float("nan")
            return float(x)
        except:
            return float("nan")
    def i(x):
        try:
            return int(float(x))
        except:
            return 0

    data_rate = f(row['Flow Bytes/s'])
    packet_rate = f(row[' Flow Packets/s'])
    flow_duration = i(row[' Flow Duration'])
    backward_packets = i(row[' Total Backward Packets'])

    if math.isnan(data_rate): data_rate = 0.0
    if math.isnan(packet_rate): packet_rate = 0.0

    if (data_rate > 1_000_000) or (packet_rate > 100_000) or (flow_duration < 10) or (backward_packets == 0):
        return "Suspicious"
    return "Safe"

def main():
    input_csv = r"C:\Users\soham\Desktop\LLM_IDS_Project\phase 3&4\data\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
    out_csv   = r"C:\Users\soham\Desktop\LLM_IDS_Project\phase 3&4\result\fallback_results.csv"
    os.makedirs(os.path.dirname(out_csv), exist_ok=True)

    df = pd.read_csv(input_csv)
    df['Prediction'] = df.apply(rule_based_classify, axis=1)
    keep_cols = [
        ' Destination Port', ' Flow Duration', ' Total Fwd Packets',
        ' Total Backward Packets', 'Flow Bytes/s', ' Flow Packets/s', 'Prediction'
    ]
    df[keep_cols].to_csv(out_csv, index=False)
    print(f" Saved fallback predictions: {out_csv} (rows: {len(df)})")

if __name__ == "__main__":
    main()

