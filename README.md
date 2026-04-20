# 🛡️ Behavioural Security Analysis Tool (Kali Elite Edition)

**Project Maturity:** 9/10 (Professional Research Grade)  
**Platform:** Kali Linux / Android (Physical & Emulator)

---

## 🚀 Overview
A high-powered, hybrid security analysis suite for Android applications. This tool combines static decompilation, deep API hooking, and live network forensics to detect suspicious behaviors that standard scanners miss.

Originally built for PowerShell, this **Elite Edition** has been re-engineered for Kali Linux to leverage professional-grade security tooling.

---

## ✨ Key Features

### 1. 🔍 Deep Static Analysis
*   **Apktool Integration:** Automatically decompiles APKs to scan resource files and Smali code.
*   **Secret Scanning:** Pattern-matching engine to detect hardcoded **AWS Keys, Google API Keys, Firebase URLs, and Slack Webhooks**.
*   **Manifest Auditing:** Automated risk scoring based on permission combinations.

### 2. 🧠 Dynamic Behavioral Interrogation
*   **Frida Instrumentation:** Hooks directly into the Android Runtime (ART) to monitor SMS, Cryptography, and File System calls in real-time.
*   **SSL Pinning Bypass:** Automatically disables certificate pinning, allowing you to intercept and read encrypted HTTPS traffic.
*   **Stealth Mode:** Implements anti-analysis evasion by hiding root access, Frida strings, and debug properties from the malware.

### 3. 🌐 Global Threat Intelligence
*   **The Global Brain:** Integrated with **VirusTotal API** for file hash reputation.
*   **Infrastructure Check:** Cross-references extracted IP addresses with **AbuseIPDB** to identify known malicious Command & Control (C2) servers.

### 4. ⚡ Intelligent Automation
*   **Intelligent UI Fuzzer:** Replaces random clicking with a UI-aware engine that targets "Allow," "Accept," and "Login" buttons to trigger payloads.
*   **Live PCAP Capture:** Triggers `tcpdump` on the device to capture raw network traffic for forensic analysis.
*   **Doctor Command:** A built-in diagnostic tool (`python main.py doctor`) to verify environment and device readiness.

---

## 🛠️ Installation & Setup

### 1. Prerequisites (Kali Linux)
```bash
sudo apt update && sudo apt install apktool jadx tcpdump aapt -y
pip install -r requirements.txt
```

### 2. Device Setup
1. Connect your Android device via USB (with Root access).
2. Start the Frida server on the device:
   ```bash
   adb push frida-server /data/local/tmp/
   adb shell "su -c /data/local/tmp/frida-server &"
   ```

### 3. API Keys (Optional but Recommended)
```bash
export VIRUSTOTAL_API_KEY="your_key"
export ABUSEIPDB_API_KEY="your_key"
```

---

## 📖 Usage

### Run System Check
Ensure your environment and device are correctly configured:
```bash
python main.py doctor
```

### Analyze an APK
```bash
python main.py analyze path/to/malware.apk
```

### View Latest Report
```bash
python main.py report --detailed
```

---

## 📊 Risk Scoring Logic
The tool generates a **Static Risk Score** (0-100) and a **Behavioral Verdict** based on:
*   **Sensitive API Patterns:** (e.g., Reading Contacts + Connecting to Network).
*   **Frida Hooks:** Detection of hidden shell executions or encryption.
*   **Reputation:** Known malicious hashes or IP addresses.
*   **Secrets:** Presence of leaked developer credentials.

---

**Authors:** Ahmed Sahigara, Deeptanshu Shekhawat, Shrihari NG  
**Institute:** Manipal Institute of Technology
