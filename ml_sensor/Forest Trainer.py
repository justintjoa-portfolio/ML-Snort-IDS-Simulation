import glob
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
import time
from sklearn.model_selection import GridSearchCV

# ==========================================
# 1. Configuration & Scapy Feature Schema
# ==========================================
MODEL_OUTPUT_PATH = "ids_random_forest.joblib"

# The 14 Scapy per-packet features expected by your sniffer
FEATURE_COLUMNS = [
    "ip_len",
    "ttl",
    "proto",
    #"src_port",
    #"dst_port",
    "is_well_known_port",
    "tcp_flags_syn",
    "tcp_flags_ack",
    "tcp_flags_rst",
    "tcp_window",
    "has_payload",
    "payload_len",
    "payload_entropy",
    "printable_ratio",
]

# ==========================================
# 2. Load & Merge CIC-IDS2017 CSVs
# ==========================================
print("[*] Finding CSV files in archive/...")
csv_files = glob.glob("./training_data/**/*.csv", recursive=True)

if not csv_files:
    raise FileNotFoundError(
        "No CSV files found in 'archive/'. Check your folder structure!"
    )

df_list = []
for file in csv_files:
    print(f"[*] Reading {file}...")
    temp_df = pd.read_csv(file, low_memory=False)
    df_list.append(temp_df)

df = pd.concat(df_list, ignore_index=True)
df.columns = df.columns.str.strip()
print(f"[+] Concatenated {len(df):,} total raw rows.")

# ==========================================
# 3. Engineer CIC-IDS Columns to Scapy Schema
# ==========================================
print("[*] Mapping CIC-IDS metrics to Scapy packet features...")

def get_series(dataframe, col_name, default_val=0):
    """Safely retrieves a column as a numeric Series or creates one if missing."""
    if col_name in dataframe.columns:
        return pd.to_numeric(dataframe[col_name], errors="coerce").fillna(default_val)
    return pd.Series(default_val, index=dataframe.index)

# Protocol & Ports
df["proto"] = get_series(df, "Protocol")
# df["src_port"] = get_series(df, "Source Port")
df["dst_port"] = get_series(df, "Destination Port")
df["is_well_known_port"] = (df["dst_port"] < 1024).astype(int)

# Flags (Convert count/flag columns to binary 0/1 presence)
df["tcp_flags_syn"] = (get_series(df, "SYN Flag Count") > 0).astype(int)
df["tcp_flags_ack"] = (get_series(df, "ACK Flag Count") > 0).astype(int)
df["tcp_flags_rst"] = (get_series(df, "RST Flag Count") > 0).astype(int)

# Lengths & Windows
df["payload_len"] = get_series(df, "Fwd Packet Length Max")
df["ip_len"] = get_series(df, "Total Length of Fwd Packets") + 40
df["tcp_window"] = get_series(df, "Init_Win_bytes_forward")
df["has_payload"] = (df["payload_len"] > 0).astype(int)

# Packet-level fields missing from flow logs (populate with uniform defaults)
df["ttl"] = 64
df["payload_entropy"] = 0.0
df["printable_ratio"] = 0.0

# Clean infinite/missing values across all selected features
df.replace([np.inf, -np.inf, "Infinity", "inf"], np.nan, inplace=True)
df.dropna(subset=FEATURE_COLUMNS + ["Label"], inplace=True)

# Target labels (0 = BENIGN, 1 = ATTACK)
df["Label"] = df["Label"].astype(str).str.strip()
df["target"] = df["Label"].apply(lambda x: 0 if x.upper() == "BENIGN" else 1)

# ==========================================
# 4. Downsample Benign Traffic & Split
# ==========================================
# CIC-IDS2017 is majority Benign (~80%). Downsample so the model doesn't overfit.
benign_df = df[df["target"] == 0]
attack_df = df[df["target"] == 1]

print(f"[*] Raw Benign: {len(benign_df):,}, Raw Attack: {len(attack_df):,}")

# Keep equal number of Benign and Attack samples (or cap at 150k each for speed)
sample_size = min(len(benign_df), len(attack_df), 150000)
balanced_df = pd.concat(
    [
        benign_df.sample(n=sample_size, random_state=42),
        attack_df.sample(n=sample_size, random_state=42),
    ]
).sample(frac=1, random_state=42)

X = balanced_df[FEATURE_COLUMNS]
y = balanced_df["target"]

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)


# ==========================================
# 5. Grid Search Tuning & Export
# ==========================================
import time
from sklearn.model_selection import GridSearchCV

print("[*] Tuning Random Forest (Testing tree depth vs. forest size)...")

# Define the hyperparameter search space
param_grid = {
    "n_estimators": [10, 25, 50], #number of trees
    "max_depth": [5, 10, 15], #number of levels in each tree
}

# Base estimator
rf_base = RandomForestClassifier(
    min_samples_split=5, random_state=42, n_jobs=-1
)

# Set up 5-fold Cross-Validation
grid_search = GridSearchCV(
    estimator=rf_base,
    param_grid=param_grid,
    cv=5,
    scoring="f1_weighted",  # Best metric for security classification
    n_jobs=-1,
    verbose=0,
)

t0 = time.time()
grid_search.fit(X_train, y_train)
total_time = time.time() - t0

print(f"[+] Grid search completed in {total_time:.2f} seconds.")
print(f"[+] Optimal Parameters: {grid_search.best_params_}\n")

# --- Performance Matrix ---
results_df = pd.DataFrame(grid_search.cv_results_)
summary = results_df[
    [
        "param_max_depth",
        "param_n_estimators",
        "mean_test_score",
        "std_test_score",
        "mean_fit_time",
        "mean_score_time",
    ]
].copy()

summary.columns = [
    "Max Depth",
    "Trees",
    "Mean F1",
    "Std Dev",
    "Fit Time (s)",
    "Inference Time (s)",
]

# Sort matrix by performance
summary = summary.sort_values(by="Mean F1", ascending=False)

print("--- Depth vs. Forest Size Performance Comparison ---")
print(summary.to_string(index=False))

# --- Final Evaluation of Best Model ---
best_rf = grid_search.best_estimator_
y_pred = best_rf.predict(X_test)

print("\n--- Model Evaluation on Test Set (Best Model) ---")
print(classification_report(y_test, y_pred, target_names=["BENIGN", "ATTACK"]))

# Export the winning model for your Scapy sniffer
joblib.dump(best_rf, MODEL_OUTPUT_PATH)
print(
    f"[+] Saved optimal trained model successfully to '{MODEL_OUTPUT_PATH}'"
)