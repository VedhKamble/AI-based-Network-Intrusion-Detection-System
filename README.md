# AI-Based Network Intrusion Detection System (AI-NIDS)

An AI-powered Network Intrusion Detection System built as a cybersecurity internship project.  
The system uses **Machine Learning (Random Forest)** to classify network traffic and a **Groq LLM** to generate human-readable explanations for detected packets.

---

## 🔍 Features

- Detects **BENIGN vs ATTACK (DDoS)** network traffic
- Trained on **CICIDS2017 dataset**
- Interactive **Streamlit dashboard**
- AI-generated packet analysis using **Groq LLM**
- Real-time packet simulation
- Clean, student-friendly explanations

---

## 🧠 Technologies Used

- Python
- Streamlit
- Pandas, NumPy
- Scikit-learn (Random Forest)
- Groq API (LLM explanations)
- CIC-IDS2017 Dataset

---

## 📊 Machine Learning Model

- Algorithm: **Random Forest Classifier**
- Features include:
  - Flow Duration
  - Total Forward/Backward Packets
  - Packet Length Statistics
  - Flow IAT Metrics
- Stratified train-test split
- Accuracy-based evaluation

---

## 🚀 How to Use
1. **Enter API Key:** Get a free Groq API key from https://console.groq.com then enter the key via the Streamlit sidebar
2. **Train Model:** Click the "Train AI Model" button. The system loads the `Friday-WorkingHours...` dataset automatically.
3. **Simulate:** Click "Simulate Random Packet" to pick a real network packet from the test set.
4. **Analyze:** See if the model flags it as **BENIGN** or **DDoS**, and ask Grok to explain why.

---

## 🖥️ Application Workflow

1. Load and preprocess network traffic dataset
2. Train Random Forest model
3. Simulate live packet capture
4. Predict packet class (BENIGN / ATTACK)
5. Generate AI explanation using Groq LLM

---

## 🎓 About
Created for a university cybersecurity project to demonstrate the integration of traditional ML and LLMs in security operations.

---