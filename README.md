<div align="center">

# 🎣 PhishGuard ML

**Python Lexical ML Classifier & TypeScript URL Phishing Intelligence Workbench**

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-5.x-3178C6?style=for-the-badge&logo=typescript&logoColor=white)
![React](https://img.shields.io/badge/React-19-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)
![Machine Learning](https://img.shields.io/badge/ML_Model-Feature_Logistic-A855F7?style=for-the-badge)](#)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)

</div>

---

## 🎯 Overview
PhishGuard ML combines a **Python feature-engineering & logistic URL scorer (`engine/phishguard.py`)** with a **TypeScript + React** real-time detector supporting single-URL inspection, batch threat triage, and JSON/CSV export.

### ✨ Key Signals Analyzed
- **Raw IPv4 Hosts & Obfuscation**: Flags raw IPv4 URLs, `@` authority hijacking, and excessive subdomain depth.
- **IDN Homoglyph & Typosquatting**: Checks `xn--` punycode domains and Levenshtein edit distance against protected banking/cloud brands (`paypal`, `microsoft`, `amazon`, `hdfc`, `sbi`, etc.).
- **Entropy & TLD Reputation**: Evaluates hostname Shannon entropy and high-abuse TLDs (`.tk`, `.ml`, `.xyz`, `.click`).

---

## 💻 Quick Start

### Python CLI & CSV Batch Mode
```bash
python3 -m engine.phishguard scan "http://paypa1-secure-verify.xyz/login?id=8842"
python3 -m engine.phishguard batch urls.txt --csv-out verdict.csv
python3 -m unittest discover -s tests -v
```

### Web Dashboard (TypeScript + React)
```bash
git clone https://github.com/ChampOP008/phishguard-ml.git
cd phishguard-ml
npm install
npm run dev
```

---

## 👤 Author
**Abhay Dinesh Naik** — [github.com/ChampOP008](https://github.com/ChampOP008) · `nabhay858@gmail.com`
