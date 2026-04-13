# Behavioural Security Analysis Tool for Android APKs

**Institute:** Manipal Institute of Technology\
**Authors:** Ahmed Sahigara, Deeptanshu Shekhawat, Shrihari NG

---

## Project Overview

A hybrid and explainable security analysis system for Android applications.  
Combines **static** and **dynamic** analysis to detect suspicious behaviors through sequence modeling and anomaly detection.

---

## Features

- Static analysis via **Androguard**
- Dynamic log collection from emulator / Frida
- Sequence modeling (n-gram)
- Lightweight anomaly detection (Isolation Forest)
- Explainable alerts with actionable insights

---

## CLI Usage

1. Activate virtual environment

2. Install python dependencies

```bash
pip install -r requirements.txt
```

3. Explore available commands

```bash
python main.py --help # Lists available commands
python main.py analyze data/sample_apks/FastClean.apk
python main.py report
python main.py version
```

## TODO

| **Module**                                 | **Objective**                                                                                                 | **Tools / Frameworks**                                                   | **Current Status**                                    | **Next Steps (Next 2–3 Weeks)**                                                                                               |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ | ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| **1. Static Analysis Module**              | Extract app metadata (permissions, intents, activities) and identify potential risks.                         | Python, **Androguard**, JSON parser                                      | [ ] Concept finalized<br> Scripts not yet implemented | - Implement permission & intent parser.<br>- Correlate static data with runtime traces.                                       |
| **2. Dynamic Analysis Module**             | Execute APKs in a controlled environment and capture behavioral logs (API calls, network access, sensor use). | **ADB**, **Android Emulator (AVD / Genymotion)**, **Frida**, Bash/Python | [ ] Setup understood<br> Emulator testing pending     | - Set up emulator + ADB connection.<br>- Automate app execution (`adb monkey`).<br>- Collect `logcat` traces for sample apps. |
| **3. Sequence Extraction & Preprocessing** | Convert raw logs into structured API call sequences and short n-grams to preserve temporal order.             | Python, Regex, Pandas/Numpy                                              | [ ] Pending                                           | - Write log parser.<br>- Generate n-gram sequences.<br>- Prepare training data for ML model.                                  |
| **4. Anomaly Detection & Modeling**        | Detect suspicious behavioral patterns using unsupervised learning.                                            | **Scikit-learn** (Isolation Forest, One-Class SVM)                       | [ ] Pending                                           | - Implement anomaly detection pipeline.<br>- Train on small benign dataset.<br>- Test with known malware APKs.                |
| **5. Explainability & Alert System**       | Provide clear, human-readable explanations and suggested actions for each detection.                          | Python (Rule-based engine), Simple CLI/UI                                | [ ] Concept ready                                     | - Implement rule-based templates.<br>- Integrate with detection output.<br>- Generate example alert messages.                 |
| **6. Evaluation & Testing**                | Validate detection accuracy, false positives, and runtime overhead.                                           | Public / curated APK datasets (e.g. AndroZoo)                            | [ ] Planned                                           | - Collect 10 benign + 10 malicious APKs.<br>- Measure detection precision, recall, and CPU overhead.                          |
