import os
import re
import json
import math
import pandas as pd
import numpy as np
from typing import List
from sklearn.metrics import (
    accuracy_score,
    precision_recall_fscore_support,
    confusion_matrix,
)
import matplotlib.pyplot as plt


# PATHS

CSV_PATH = r"C:\Users\soham\Desktop\LLM_IDS_Project\phase 3&4\data\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
LLM_RESULTS_TXT = r"C:\Users\soham\Desktop\LLM_IDS_Project\phase 3&4\result\classified_results.txt"
FALLBACK_RESULTS_CSV = r"C:\Users\soham\Desktop\LLM_IDS_Project\phase 3&4\result\fallback_results.csv"

OUTPUT_DIR = r"C:\Users\soham\Desktop\LLM_IDS_Project\phase 5&6\result"
os.makedirs(OUTPUT_DIR, exist_ok=True)


# LABEL MAPPING

SAFE_LABELS = {"BENIGN", "NORMAL", "Benign", "Normal"}

def map_label(x: str) -> str:
    if isinstance(x, str) and x.strip().upper() in SAFE_LABELS:
        return "Safe"
    return "Suspicious"


# LOAD GROUND TRUTH

def load_ground_truth(csv_path: str) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    for c in [" Label", "Label", "label"]:
        if c in df.columns:
            df["y_true"] = df[c].apply(map_label)
            return df
    raise ValueError("No label column found in dataset!")


#  LLM RESULTS (text file)

def parse_llm_results(txt_file) -> list:
    raw = txt_file.read()
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="ignore")
    else:
        text = raw 

    preds = []
    blocks = re.split(r"Classifying Prompt \d+...", text)
    for b in blocks:
        if not b.strip():
            continue
        if re.search(r"\bSafe\b", b, flags=re.IGNORECASE):
            preds.append("Safe")
        elif re.search(r"\bSuspicious\b", b, flags=re.IGNORECASE):
            preds.append("Suspicious")
        else:
            preds.append("Unknown")
    return preds



#  CLASSIFIER (fallback)

def safe_float(x):
    try:
        if isinstance(x, str) and x.strip() in {"Infinity", "NaN", "inf", "Inf"}:
            return float("inf") if "inf" in x.lower() else float("nan")
        return float(x)
    except:
        return float("nan")

def safe_int(x):
    try:
        return int(float(x))
    except:
        return 0

def rule_based_classify_row(row) -> str:
    data_rate = safe_float(row.get("Flow Bytes/s", np.nan))
    packet_rate = safe_float(row.get(" Flow Packets/s", np.nan))
    flow_duration = safe_int(row.get(" Flow Duration", 0))
    backward_packets = safe_int(row.get(" Total Backward Packets", 0))

    if math.isnan(data_rate): data_rate = 0
    if math.isnan(packet_rate): packet_rate = 0

    if (data_rate > 1_000_000 or packet_rate > 100_000
        or flow_duration < 10 or backward_packets == 0):
        return "Suspicious"
    return "Safe"

def load_or_compute_fallback(df: pd.DataFrame, csv_path: str) -> List[str]:
    if os.path.exists(csv_path):
        fb = pd.read_csv(csv_path)
        for c in ["Prediction", " prediction", "Pred", " pred"]:
            if c in fb.columns:
                return [str(v).capitalize() for v in fb[c].tolist()]
    return [rule_based_classify_row(row) for _, row in df.iterrows()]


# METRICS 

def compute_metrics(y_true: List[str], y_pred: List[str]) -> dict:
    n = min(len(y_true), len(y_pred))
    y_true, y_pred = y_true[:n], y_pred[:n]

    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="weighted", zero_division=0
    )
    acc = accuracy_score(y_true, y_pred)
    cm = confusion_matrix(y_true, y_pred, labels=["Safe", "Suspicious"])

    return {
        "accuracy": acc,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "confusion_matrix": cm.tolist(),
        "n_samples": n,
    }


#  PLOTS

def plot_bar_metrics(results, out_path):
    models = list(results.keys())
    metrics = ["accuracy", "precision", "recall", "f1"]
    values = [[results[m][k] for k in metrics] for m in models]

    x = np.arange(len(metrics))
    width = 0.35
    plt.figure(figsize=(8,5))
    for i, model in enumerate(models):
        plt.bar(x + i*width, values[i], width, label=model)
    plt.xticks(x + width/2, [m.capitalize() for m in metrics])
    plt.ylim(0, 1.05)
    plt.legend()
    plt.tight_layout()
    plt.savefig(out_path, dpi=150)
    plt.close()

def plot_confusion_matrix(cm, labels, title, out_path):
    cm = np.array(cm)
    plt.imshow(cm, cmap="Blues")
    plt.title(title)
    plt.colorbar()
    tick_marks = np.arange(len(labels))
    plt.xticks(tick_marks, labels, rotation=45)
    plt.yticks(tick_marks, labels)
    thresh = cm.max()/2
    for i, j in np.ndindex(cm.shape):
        plt.text(j, i, cm[i, j], ha="center",
                 color="white" if cm[i, j] > thresh else "black")
    plt.ylabel("True")
    plt.xlabel("Predicted")
    plt.tight_layout()
    plt.savefig(out_path, dpi=150)
    plt.close()


#  MAIN

def main():
    print("Loading ground truth...")
    df = load_ground_truth(CSV_PATH)
    y_true = df["y_true"].tolist()[:428]  
    print(f"✔ Loaded {len(y_true)} ground-truth labels.")

    print("\nLoading LLM predictions...")
    y_pred_llm = parse_llm_results(LLM_RESULTS_TXT)[:428]
    print(f"✔ Parsed {len(y_pred_llm)} LLM predictions.")

    print("\nLoading fallback predictions...")
    y_pred_fallback = load_or_compute_fallback(df, FALLBACK_RESULTS_CSV)[:428]
    print(f"✔ Loaded/computed {len(y_pred_fallback)} fallback predictions.")

    results = {}
    results["LLM"] = compute_metrics(y_true, y_pred_llm)
    results["Fallback"] = compute_metrics(y_true, y_pred_fallback)

    # Save metrics
    with open(os.path.join(OUTPUT_DIR, "metrics_summary.json"), "w") as f:
        json.dump(results, f, indent=2)

    pd.DataFrame([
        {"Model": k, "Samples": v["n_samples"], "Accuracy": v["accuracy"],
         "Precision": v["precision"], "Recall": v["recall"], "F1": v["f1"]}
        for k,v in results.items()
    ]).to_csv(os.path.join(OUTPUT_DIR, "metrics_summary.csv"), index=False)

    # Plots
    plot_bar_metrics(results, os.path.join(OUTPUT_DIR, "metrics_bar.png"))
    plot_confusion_matrix(results["LLM"]["confusion_matrix"],
                          ["Safe", "Suspicious"], "LLM Confusion",
                          os.path.join(OUTPUT_DIR, "cm_llm.png"))
    plot_confusion_matrix(results["Fallback"]["confusion_matrix"],
                          ["Safe", "Suspicious"], "Fallback Confusion",
                          os.path.join(OUTPUT_DIR, "cm_fallback.png"))

    print("\n===== SUMMARY =====")
    for model, m in results.items():
        print(f"\n{model}:")
        print(f" Samples   : {m['n_samples']}")
        print(f" Accuracy  : {m['accuracy']:.4f}")
        print(f" Precision : {m['precision']:.4f}")
        print(f" Recall    : {m['recall']:.4f}")
        print(f" F1-score  : {m['f1']:.4f}")
    print("\nDone ")

if __name__ == "__main__":
    main()

