import os
import re
import time
import json
import math
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import streamlit as st
from io import StringIO
from openai import OpenAI
from sklearn.metrics import (
    accuracy_score, precision_recall_fscore_support,
    confusion_matrix
)


API_KEY = ""  # <-- put your API key here
client = OpenAI(api_key=API_KEY)
SAFE_LABELS = {"BENIGN", "NORMAL", "Benign", "Normal"}



def convert_log_to_prompt(log):
    return (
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

def classify_prompt(prompt):
    response = client.chat.completions.create(
        model="gpt-3.5-turbo",
        messages=[
            {"role": "system", "content": "You are a cybersecurity expert."},
            {"role": "user", "content": prompt}
        ]
    )
    return response.choices[0].message.content.strip()

def rule_based_classify_row(row) -> str:
    def safe_float(x):
        try:
            if isinstance(x, str) and x.strip() in {"Infinity", "NaN", "inf", "Inf"}:
                return float("inf") if "inf" in x.lower() else float("nan")
            return float(x)
        except Exception:
            return float("nan")

    def safe_int(x):
        try:
            return int(float(x))
        except Exception:
            return 0

    data_rate = safe_float(row.get("Flow Bytes/s", np.nan))
    packet_rate = safe_float(row.get(" Flow Packets/s", np.nan))
    flow_duration = safe_int(row.get(" Flow Duration", 0))
    backward_packets = safe_int(row.get(" Total Backward Packets", 0))

    if math.isnan(data_rate): data_rate = 0.0
    if math.isnan(packet_rate): packet_rate = 0.0

    if (data_rate > 1_000_000 or packet_rate > 100_000 or flow_duration < 10 or backward_packets == 0):
        return "Suspicious"
    return "Safe"

def parse_llm_results(llm_text: str):
    preds = []
    blocks = [b.strip() for b in re.split(r"Classifying Prompt \d+", llm_text) if b.strip()]
    for b in blocks:
        if "Safe" in b and "Suspicious" not in b:
            preds.append("Safe")
        elif "Suspicious" in b:
            preds.append("Suspicious")
    return preds

def compute_metrics(y_true, y_pred):
    n = min(len(y_true), len(y_pred))
    y_true, y_pred = y_true[:n], y_pred[:n]

    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, labels=["Safe", "Suspicious"], average="macro", zero_division=0
    )
    acc = accuracy_score(y_true, y_pred)
    cm = confusion_matrix(y_true, y_pred, labels=["Safe", "Suspicious"])
    return {"accuracy": acc, "precision": precision, "recall": recall, "f1": f1, "cm": cm.tolist()}


# STREAMLIT APP

st.title(" LLM-based IDS Project ")

tab1, tab2, tab3 = st.tabs(["  Convert Logs", "  Classify", "  Evaluate"])


# TAB 1: Convert Logs

with tab1:
    st.header(" Convert Logs to Prompts")
    csv_file = st.file_uploader("Upload CICIDS Dataset (CSV)", type=["csv"])
    if csv_file:
        df = pd.read_csv(csv_file)
        prompts = [convert_log_to_prompt(row) for _, row in df.iterrows()]
        prompts_txt = ("\n\n" + "="*50 + "\n\n").join(prompts)
        st.download_button("Download prompts.txt", prompts_txt, file_name="prompts.txt")


# TAB 2: Classify Prompts

with tab2:
    st.header(" Classify Prompts with LLM")
    txt_file = st.file_uploader("Upload prompts.txt", type=["txt"])
    if txt_file:
        text_data = txt_file.read().decode("utf-8")
        prompts = [p.strip() for p in text_data.split("="*50) if p.strip()]
        results = []
        for i, p in enumerate(prompts, 1):
            with st.spinner(f"Classifying Prompt {i}..."):
                try:
                    result = classify_prompt(p)
                except Exception as e:
                    result = f"Error: {e}"
                results.append(f"Prompt {i}\n\n{p}\n\nPrediction: {result}\n" + "="*50)
                time.sleep(1)

        final_txt = "\n\n".join(results)
        st.text_area("Classification Results", final_txt[:2000] + "...\n\n(Truncated)", height=300)
        st.download_button("Download classified_results.txt", final_txt, file_name="classified_results.txt")


# TAB 3: Evaluation

with tab3:
    st.header(" Evaluate IDS Performance")
    col1, col2 = st.columns(2)
    with col1:
        csv_eval = st.file_uploader("Upload Ground Truth Dataset (CSV)", type=["csv"])
    with col2:
        llm_eval = st.file_uploader("Upload classified_results.txt", type=["txt"])

    if csv_eval and llm_eval:
        df = pd.read_csv(csv_eval)
        label_col = [c for c in df.columns if "Label" in c][0]
        df["y_true"] = df[label_col].apply(lambda x: "Safe" if str(x).strip().upper() in SAFE_LABELS else "Suspicious")
        y_true = df["y_true"].tolist()

        llm_text = llm_eval.read().decode("utf-8")
        y_pred_llm = parse_llm_results(llm_text)
        y_pred_fallback = [rule_based_classify_row(row) for _, row in df.iterrows()]

        m_llm = compute_metrics(y_true, y_pred_llm)
        m_fb = compute_metrics(y_true, y_pred_fallback)

        st.subheader(" Results Summary")
        st.json({"LLM": m_llm, "Fallback": m_fb})




        # streamlit run "C:/Users/soham/Desktop/LLM_IDS_Project/phase 3&4/app.py"
