# XMalGuard: Explainable & Threat-Aware Static Malware Detection Platform

[![Python](https://img.shields.io/badge/Python-3.12-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.104+-009688.svg)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-18.2-61dafb.svg)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-5.4-646cff.svg)](https://vitejs.dev/)
[![Scikit-Learn](https://img.shields.io/badge/ML-RandomForest_(EMBER_2018)-orange.svg)](https://scikit-learn.org/)
[![SHAP](https://img.shields.io/badge/XAI-SHAP_TreeExplainer-red.svg)](https://shap.readthedocs.io/)

---

## 📋 Project Details
* **Department:** Computer Science & Engineering (CSE)
* **Academic Year:** 2026–2027
* **Team ID:** 20
* **Phase Status:** **Review-3 Verified & Retrained (Leak-Free EMBER 2018)**
* **Project Title:** XMalGuard: Explainable AI and Threat Intelligence-Driven Static Malware Detection Framework for Portable Executable Binaries
* **Supervisor:** Dr. K. Swapnika

### 👥 Team Members
1. **Mattam Venkata Sesha Bharat (2320030109)** – *Team Lead:* Static PE parser pipeline, FastAPI backend architecture, SHAP TreeExplainer integration, and system orchestration.
2. **Palle Siddharth Reddy (2320030436)** – *Machine Learning Engineer:* EMBER 2018 preprocessing, 35-feature extraction vectorization, model training & comparison, hyperparameter tuning, and metric evaluation.
3. **Sai Balaji Singh Chungadala (2320030494)** – *Full-Stack & Threat Intel Engineer:* React/Vite dashboard, Plotly SHAP visualization, VirusTotal / mock threat intelligence integration, and SQLite persistence.

---

## 🛠️ Actual Tech Stack
* **Backend:** Python 3.12, FastAPI, SQLAlchemy (SQLite), `pefile`, `scikit-learn`, `xgboost`, `shap`, `httpx`
* **Frontend:** React 18, Vite 5.4, `axios`, `plotly.js-dist-min` + `react-plotly.js`, custom CSS (`App.css`)
* **Active ML Model:** `RandomForestClassifier` (200 trees, `max_depth=20`, `min_samples_leaf=2`) selected via `model_selection.py` (F1 → ROC-AUC → lowest FPR) over `LogisticRegression`, `HistGradientBoostingClassifier`, and `XGBClassifier`

---

## 🎯 Verified Leak-Free Evaluation (EMBER 2018)

Trained via [`src/backend/app/models/train_ember_clean.py`](src/backend/app/models/train_ember_clean.py) using the shared zero-leakage mapper [`ember_mapper.py`](src/backend/app/models/ember_mapper.py) (exact Win32 PE bitmasks/constants, Shannon entropy from EMBER's 256-bin byte histogram, real imported API names—**never reads `label`**).

* **Training Split:** `48,000` balanced real EMBER 2018 PE samples (`train_features_0..5.jsonl`)
* **Validation Split:** `12,000` stratified samples
* **Official Temporal Test Split:** **`20,000`** balanced samples from `test_features.jsonl` (`10,000` benign, `10,000` malicious)

### Model Comparison (Official EMBER 2018 Temporal Test, N = 20,000)

| Model | Val F1 | Test Accuracy | Precision | Recall | Test F1 | ROC-AUC | FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| LogisticRegression | 75.62% | 74.44% | 71.05% | 82.50% | 76.35% | 0.8381 | 33.62% |
| HistGradientBoostingClassifier | 93.53% | 90.72% | 87.95% | 94.36% | 91.04% | 0.9709 | 12.93% |
| XGBClassifier | 94.18% | 91.53% | 89.21% | 94.48% | 91.77% | 0.9756 | 11.43% |
| **RandomForestClassifier *(Active)*** | **95.14%** | **92.93%** | **91.93%** | **94.12%** | **93.01%** | **0.9818** | **8.26%** |

*Active model Confusion Matrix (official test, N = 20,000):* `TN = 9,174`, `FP = 826`, `FN = 588`, `TP = 9,412` (`PR-AUC = 0.9833`, `FNR = 5.88%`).  
*Full metadata:* [`models/training_metadata.json`](models/training_metadata.json) (synced with `src/backend/app/models/training_metadata.json`).

### Top 10 Feature Importances (Active RandomForestClassifier)
1. `characteristics` (`0.07586`)
2. `section_max_entropy` (`0.07131`)
3. `num_imported_functions` (`0.05517`)
4. `avg_string_length` (`0.05493`)
5. `url_count` (`0.05418`)
6. `timestamp` (`0.05318`)
7. `file_entropy` (`0.04631`)
8. `subsystem` (`0.04131`)
9. `file_size` (`0.03875`)
10. `virtual_raw_size_ratio` (`0.03731`)

> **Note on Review-3 Documents & Images:** The historical Review-3 poster, manuscript, DOCX paper, and comparative PNGs under `docs/images/` and `reports/` reflect earlier Review-3 benchmark drafts prior to the leak-free EMBER 2018 retraining above. Current live metrics are always served by `GET /api/model-info`.

---

## 🎯 Novelty Feature: Calibrated Conformal 3-Way Triage

Instead of forcing risky binary guesses on ambiguous executables, XMalGuard applies **Isotonic Probability Calibration + Class-Conditional (Mondrian) Split Conformal Prediction** ([`calibrate_conformal.py`](src/backend/app/models/calibrate_conformal.py)):

* **`{BENIGN}` → `BENIGN` (Auto-Allow)**
* **`{MALICIOUS}` → `MALICIOUS` (Auto-Quarantine)**
* **`{BENIGN, MALICIOUS}` or `∅` (OOD) → `UNCERTAIN` (Escalate to Dynamic Sandbox)**

![Calibrated Conformal 3-Way Triage Evaluation](docs/images/conformal_triage_evaluation.png)

### Calibration Comparison (Unseen Validation & Official Temporal Test)
* **Uncalibrated RF:** `conf_cal` Brier `0.04321`, ECE `0.05095` | Test Brier `0.06091`, ECE `0.07372`
* **Platt / Sigmoid:** `conf_cal` Brier `0.03784`, ECE `0.01173` | Test Brier `0.05248`, ECE `0.02048`
* **Isotonic *(Active)*:** `conf_cal` Brier **`0.03751`**, ECE **`0.00987`** (**−80.6% ECE**) | Test Brier `0.05310`, ECE **`0.02242`** (**−69.6% ECE**)

### Official EMBER 2018 Temporal Test Sweep (N = 20,000)

| Operating Point | Auto Coverage | Escalated (Sandbox) | Auto Accuracy | Overall FPR | Overall FNR |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Baseline Binary RF (`τ = 0.50`) | 100.0% | 0.0% | 92.93% | 8.26% | 5.88% |
| **Conformal `α = 0.02` *(Default)*** | **80.0%** | **20.0%** | **97.36%** | **3.28%** | **0.95%** |
| Conformal `α = 0.01` | 70.5% | 29.5% | 98.50% | 1.60% | 0.51% |
| Conformal `α = 0.005` | 53.4% | 46.6% | 99.45% | 0.52% | 0.07% |

---

## 🚀 Setup & Execution Guide

### Prerequisites
* Python 3.10+ (tested on Python 3.12)
* Node.js v18+ & npm v9+

### Optional: Live VirusTotal Integration
Copy [`src/backend/.env.example`](src/backend/.env.example) to `src/backend/.env` and set your API key:
```env
VT_API_KEY=your_virustotal_api_key
```
When `VT_API_KEY` is omitted, XMalGuard uses `MockThreatIntelProvider` (known demo hashes return simulated results; unknown hashes return neutral `0` detections so risk scores are not distorted).

### ⚡ One-Click Startup (Windows)
```cmd
start_servers.bat
```
* **Frontend Dashboard:** [http://localhost:3000](http://localhost:3000)
* **Backend Swagger Docs:** [http://localhost:8000/docs](http://localhost:8000/docs)
* **Model Info:** [http://localhost:8000/api/model-info](http://localhost:8000/api/model-info)

### Manual Setup

#### 1. Backend
```bash
cd src/backend
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

#### 2. Frontend
```bash
cd src/frontend
npm install
npm run dev -- --host 0.0.0.0 --port 3000
```

#### 3. Retrain (Leak-Free EMBER 2018)
```bash
cd src/backend
.\.venv\Scripts\python.exe app/models/train_ember_clean.py
```

#### 4. Run Backend Test Suite
```bash
cd src/backend
.\.venv\Scripts\python.exe -m pytest -v
```

---

## 📁 Repository Directory Structure

```
XMalGuard/
├── docs/                                          # Documentation, Review-3 manuscript & figures
│   └── images/                                    # Architecture & Review-3 comparison graphics
├── reports/                                       # Review-3 report, poster, HTML dashboard & DOCX files
├── src/
│   ├── backend/
│   │   ├── .env.example                           # Environment config template (VT_API_KEY, limits)
│   │   ├── app/
│   │   │   ├── api/                               # analyze, batch, history, health, reports routers
│   │   │   ├── explainability/                    # SHAP TreeExplainer & 35-feature descriptions
│   │   │   ├── features/                          # PE headers, sections, imports, strings, entropy
│   │   │   ├── models/                            # ember_mapper, train_ember_clean, predictor, weights
│   │   │   ├── reports/                           # Escaped HTML report generator
│   │   │   ├── risk/                              # Composite 0-100 RiskScorer
│   │   │   └── threat_intel/                      # VirusTotalProvider & neutral MockThreatIntelProvider
│   │   └── tests/                                 # Pytest unit & API integration tests
│   └── frontend/                                  # React 18 + Vite 5.4 + Plotly + CSS dashboard
├── models/                                        # Synced active model, baselines & training_metadata.json
├── test_samples/                                  # benign_calculator.exe & simulated_malware.exe
├── start_servers.bat                              # Dual-server launcher
└── README.md
```

---

## 📄 License & Academic Integrity
Developed for the Capstone Mini-Project under the Department of Computer Science & Engineering, KL University Hyderabad. Benchmark evaluations use the EMBER 2018 dataset in accordance with its licensing terms.
