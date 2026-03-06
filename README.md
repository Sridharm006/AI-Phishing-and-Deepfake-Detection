# 🛡️ AEGIS AI — Threat & Phishing Detection System

**AI-Powered Threat and Phishing Detection System** — Cybersecurity Academic Project

---

## 📌 Overview

AEGIS AI is a web-based cybersecurity tool that uses rule-based and pattern-matching AI techniques to detect:
- **Phishing emails** — Sender spoofing, urgency manipulation, credential harvesting
- **Malicious URLs** — Typosquatting, IP-based URLs, brand impersonation
- **Threat content** — Social engineering, malware indicators, data exfiltration attempts

---

## 🚀 Features

| Feature | Description |
|---|---|
| Email Phishing Scanner | Analyzes sender, subject, and body for phishing indicators |
| URL Threat Analyzer | Detects malicious URLs, typosquats, suspicious TLDs |
| Text Threat Engine | Scans any text for social engineering patterns |
| Dashboard | Real-time threat stats, confidence scores, history |
| Risk Levels | CRITICAL / HIGH / MEDIUM / LOW / SAFE with visual indicators |

---

## 🛠️ Tech Stack

- **Backend**: Python 3.x, Flask
- **Frontend**: HTML5, CSS3, JavaScript (Vanilla)
- **Detection**: Rule-based ML scoring engine (no external ML libraries required)
- **Fonts**: Share Tech Mono, Rajdhani, Exo 2

---

## 📦 Installation & Setup

### 1. Clone / Extract the project
```bash
cd phishing_detector
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Run the application
```bash
python app.py
```

### 4. Open in browser
```
http://localhost:5000
```

---

## 📁 Project Structure

```
phishing_detector/
│
├── app.py                    # Main Flask application + routes
├── requirements.txt          # Python dependencies
├── README.md                 # Project documentation
│
├── utils/
│   ├── __init__.py
│   ├── email_analyzer.py     # Email phishing detection engine
│   ├── url_analyzer.py       # URL threat analysis engine
│   └── threat_engine.py      # General text threat engine
│
├── templates/
│   └── index.html            # Main dashboard (Jinja2 template)
│
└── static/
    ├── css/
    │   └── style.css         # Full cybersecurity-themed stylesheet
    └── js/
        └── app.js            # Frontend logic & API calls
```

---

## 🔬 Detection Methodology

### Email Analysis
- Keyword scoring (urgency, financial lures, threats, credential harvesting)
- Sender spoofing detection (display name vs actual domain mismatch)
- Embedded URL extraction and analysis
- Generic greeting detection
- Pattern-based personal information request detection

### URL Analysis
- HTTPS validation
- IP-based URL detection
- Brand typosquatting (paypa1.com, g00gle.com, etc.)
- Brand impersonation via subdomains
- Malicious TLD detection (.tk, .ml, .xyz, etc.)
- URL shortener detection
- Excessive subdomain analysis

### Text Analysis
- Social engineering pattern detection
- Malware indicator keywords
- Data exfiltration request patterns
- Authority impersonation detection

---

## 📊 Risk Scoring

| Level | Score Range | Meaning |
|---|---|---|
| 🔴 CRITICAL | 20+ | Definite phishing/threat |
| 🟠 HIGH | 12–19 | Very likely malicious |
| 🟡 MEDIUM | 6–11 | Suspicious, exercise caution |
| 🔵 LOW | 2–5 | Slightly suspicious |
| 🟢 SAFE | 0–1 | Appears legitimate |

---

## 👥 Team / Submission

> Academic Project — Cybersecurity Course
> AI-Powered Threat and Phishing Detection System
> Submitted: 2024

---

## ⚠️ Disclaimer

This tool is for educational purposes. It uses heuristic/rule-based scoring and is not a replacement for professional cybersecurity tools. Always verify with official sources.
