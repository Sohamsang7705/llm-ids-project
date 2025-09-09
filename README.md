
# LLM-based Intrusion Detection System (IDS)

##  Project Overview
This project implements a **multi-phase Intrusion Detection System (IDS)** using:
- **Data preprocessing** (log → natural language prompts)
- **LLM classification** (Safe vs Suspicious traffic)
- **Rule-based fallback classifier**
- **Evaluation and comparison** of LLM vs rule-based methods
- **Interactive Streamlit GUI**

The system analyzes **CICIDS dataset network logs** and classifies them into:
-  **Safe (Normal communication)**
-  **Suspicious (Potential attack/abnormal activity)**

---

  Project Phases
 **Phase 1: Dataset Preparation**
- Collected CICIDS dataset (CSV).
- Identified key columns (Flow Duration, Packets, Data Rate, etc.).
- Stored raw dataset in `/phase 1`.

 **Phase 2: Log → Prompt Conversion**
- Converted numerical logs into **natural language prompts**.
- Saved prompts to `outputs/prompts.txt`.

 **Phase 3: LLM Classification**
- Used **OpenAI / OpenRouter LLMs** for classifying logs into *Safe* / *Suspicious*.
- Saved results to `result/classified_results.txt`.
- Included **error handling + fallback** when LLM unavailable.

 **Phase 4: Fallback Classifier**
- Implemented **rule-based thresholds**:
  - Data rate > 1,000,000 bytes/s
  - Packet rate > 100,000 packets/s
  - Flow duration < 10 microseconds
  - Zero backward packets  
- Saved fallback results to `result/fallback_results.csv`.

 **Phase 5: Evaluation**
- Compared **LLM vs Fallback vs Ground Truth**.
- Metrics: Accuracy, Precision, Recall, F1-score.
- Plots: Confusion Matrices + Bar Chart.
- Outputs saved to `/phase 5&6/result/phase5_eval`.

 **Phase 6: GUI (Streamlit App)**
- Built **Streamlit dashboard** (`app.py`).
- Features:
  - **Convert CSV → Prompts**
  - **Classify data with LLM**
  - **Run Fallback classifier**
  - **Evaluate and visualize results**
- User uploads files (`.csv` or `.txt`) and gets results instantly.

# Installation
Clone the repo:
```bash
git clone https://github.com/<your-username>/llm-ids-project.git
cd llm-ids-project
```

Create a virtual environment:
```bash
conda create -n llm_ids python=3.10 -y
conda activate llm_ids
```

Install dependencies:
```bash
pip install -r requirements.txt
```

Example `requirements.txt`:
```
pandas
numpy
scikit-learn
matplotlib
streamlit
openai
```

---

# Running the Project

1. Preprocessing**
```bash
python phase\ 3&4\data_converter.py
```
Generates prompts from dataset.

2. Classify with LLM**
```bash
python phase\ 3&4\data_classifier.py
```
Requires your **API key** in `.env`.

3. Run Fallback**
```bash
python phase\ 3&4 fallback_classifier.py
```

 4. Evaluate
```bash
python "phase 5&6/evaluate.py"
```
Saves metrics + charts to `/phase 5&6/result/phase5_eval`.

 5. Run GUI
```bash
streamlit run app.py
```
- Navigate to: [http://localhost:8501](http://localhost:8501)  
- Use tabs to **upload dataset, classify, evaluate, and view results**.

---

##  Project Structure
```
LLM_IDS_Project/
│── phase 1&2/                      # Raw dataset
│── phase 3&4/
│   ├── data_converter.py         # Convert CSV → prompts
│   ├── data_classifier.py        # LLM classification
│   ├── fallback_classifier.py    # Rule-based fallback
│   ├── outputs/                  # Prompts
│   └── result/                   # Classification results
│── phase 5&6/
│   ├── evaluate.py               # Evaluation script
│   └── result/phase5_eval/       # Metrics + plots
│── app.py                        # Streamlit GUI
│── README.md                     # Documentation
│── requirements.txt              # Dependencies
└── Final_Report_Phases_1_to_6.docx  # Detailed report
```

---

##  API Keys
- Store your API key in `.env` file:
```
OPENAI_API_KEY=your_api_key_here
```

---

##  Outputs
-  `classified_results.txt` → LLM classifications  
-  `fallback_results.csv` → Rule-based results  
-  `metrics_summary.csv` → Accuracy, Precision, Recall, F1  
-  `cm_llm.png`, `cm_fallback.png` → Confusion matrices  
-  `metrics_bar.png` → Comparison chart  
-  GUI results displayed in Streamlit  

---

##  Future Work
- Add more ML baselines (Random Forest, XGBoost).
- Support real-time packet analysis.
- Deploy GUI as a cloud app (Streamlit Cloud / AWS).

---

##  Authors
- Soham (Manipal University Jaipur, B.Tech Data Science)  
- Varun (Kinben Innovation)
- Nidhi (Kinben Innovation)
