import pandas as pd
from sklearn.preprocessing import MinMaxScaler
from sklearn.model_selection import train_test_split
import joblib
import numpy as np

#  Loading the dataset
print(" Loading dataset...")
df = pd.read_csv(r"C:\Users\soham\Desktop\LLM_IDS_Project\data\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")

# Check column names
print(" Columns in the dataset:", df.columns.tolist())

# Cleaning data
print("Cleaning data...")
df = df.loc[:, ~df.columns.str.contains('^Unnamed')]
df.columns = df.columns.str.strip()
df.replace([np.inf, -np.inf], np.nan, inplace=True)  # Replace inf/-inf with NaN
df.dropna(inplace=True)

# Find correct 'Label' column
label_col = None
for col in df.columns:
    if col.lower() == 'label':
        label_col = col
        break

if not label_col:
    raise ValueError(" No 'Label' column found in the dataset.")

# Encode the labels
print(" Encoding target labels...")
df[label_col] = df[label_col].apply(lambda x: 0 if str(x).strip().upper() == 'BENIGN' else 1)

# Split features and labels
X = df.drop(columns=[label_col])
y = df[label_col]

# Normalize features
print(" Scaling features...")
scaler = MinMaxScaler()
X_scaled = scaler.fit_transform(X)

# Train-test split
print(" Splitting data into train and test sets...")
X_train, X_test, y_train, y_test = train_test_split(
    X_scaled, y, test_size=0.2, random_state=42, stratify=y
)

# Saving the data
print("💾 Saving preprocessed data...")
joblib.dump(X_train, "X_train.pkl")
joblib.dump(X_test, "X_test.pkl")
joblib.dump(y_train, "y_train.pkl")
joblib.dump(y_test, "y_test.pkl")

print(" Done! Data cleaned, scaled, split, and saved.")
