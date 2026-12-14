# PhishLens 🔍

**A lightweight, heuristic-based phishing URL detection tool built with Python and FastAPI.**

PhishLens analyzes submitted URLs and identifies potentially suspicious characteristics using a weighted rule-based detection system. It assigns a risk score, categorizes the URL, and explains which indicators were detected.

## 🚀 Live Demo

**Try PhishLens:** https://phishlens-hqu8.onrender.com

The application is deployed on Render and supports desktop and mobile browsers.

## Features

- **URL Validation & Normalization** – Validates URL structure, supports HTTP and HTTPS, and normalizes URLs without an explicitly provided scheme.
- **Weighted Risk Scoring** – Assigns a risk score from 0 to 100 based on detected indicators.
- **Nine Detection Checks:**
  - Missing HTTPS
  - IP address usage
  - Excessive subdomains
  - Suspicious keywords
  - `@` symbol in URL authority
  - Unusually long URLs
  - Punycode and non-ASCII domain characters
  - Known URL shorteners
  - Protected brand impersonation
- **Risk Classification** – Categorizes results as Low, Medium, or High.
- **Detailed Warnings** – Explains the suspicious indicators found.
- **Interactive Dashboard** – Displays risk scores, findings, and URL analysis details.
- **REST API** – Provides URL analysis through a FastAPI endpoint.
- **Automated Tests** – Includes unit tests for detection logic and API behaviour.

## Tech Stack

| Component         | Technology            |
| ----------------- | --------------------- |
| Backend           | Python, FastAPI       |
| Frontend          | HTML, CSS, JavaScript |
| URL Parsing       | Python `urllib.parse` |
| Domain Extraction | tldextract            |
| Data Validation   | Pydantic              |
| API Server        | Uvicorn               |
| Testing           | unittest, httpx       |

## How It Works

1. The user submits a URL.
2. PhishLens validates and normalizes the URL.
3. Nine independent heuristic checks examine its characteristics.
4. Each triggered check contributes a predefined weight to the risk score.
5. The final score is capped at 100.
6. The application returns a risk classification and corresponding warnings.

### Risk Classification

| Risk Score | Classification |
| ---------- | -------------- |
| 0–24       | Low            |
| 25–59      | Medium         |
| 60–100     | High           |

The detection weights are predefined and manually configured.

## Project Structure

```text
PhishLens/
├── app/
│   ├── __init__.py
│   ├── checks.py
│   ├── detector.py
│   ├── main.py
│   └── schemas.py
├── static/
│   ├── images/
│   ├── script.js
│   └── style.css
├── tests/
│   ├── test_api.py
│   └── test_detector.py
├── index.html
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation & Setup

### Prerequisites

- Python 3.13
- Git (optional, for cloning the repository)

### 1. Clone the repository

```bash
git clone https://github.com/rohann-max/PhishLens.git
cd PhishLens
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

Activate it:

**Windows PowerShell:**

```powershell
.\venv\Scripts\Activate.ps1
```

**Linux / macOS:**

```bash
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Start the application

```bash
uvicorn app.main:app --reload
```

### 5. Open PhishLens

Visit:

```text
http://127.0.0.1:8000
```

The interactive API documentation is available at:

```text
http://127.0.0.1:8000/docs
```

## API Reference

### `GET /health`

Checks whether the application is running.

Example response:

```json
{
  "status": "ok"
}
```

### `POST /api/analyze`

Analyzes a submitted URL.

**Request body:**

```json
{
  "url": "http://example.com/login"
}
```

**Example response:**

```json
{
  "url": "http://example.com/login",
  "normalized_url": "http://example.com/login",
  "risk_score": 25,
  "risk_level": "Medium",
  "warnings": [
    "Website does not use HTTPS",
    "Suspicious keywords in URL: login"
  ]
}
```

The response above illustrates the expected structure and scoring logic.

## Running Tests

Run the complete test suite from the project root:

```bash
python -m unittest discover -s tests -v
```

The tests cover URL validation, normalization, detection rules, risk scoring, and API responses.

## Limitations

PhishLens is an experimental heuristic-based detection tool. It has the following limitations:

- It analyzes URL characteristics only; it does not visit or fetch the destination website.
- It does not use machine learning or external threat-intelligence databases.
- Detection depends on predefined rules, keywords, domain lists, and manually assigned weights.
- Brand impersonation checks currently cover six protected brands: Google, Microsoft, PayPal, Apple, Amazon, and Facebook.
- The suspicious keyword list and known URL shortener list are limited and manually maintained.
- Sophisticated phishing URLs may evade detection.
- Legitimate URLs may sometimes trigger suspicious indicators.
- A Low-risk result does not guarantee that a website is safe.

Risk scores are heuristic indicators, not statistically calibrated probabilities of phishing.

## Future Improvements

Potential areas for further development include:

- Expanding protected brand and domain coverage.
- Improving detection of domain spoofing and obfuscation.
- Adding optional threat-intelligence integrations.
- Building a larger benchmark dataset for evaluating detection accuracy.
- Improving automated frontend testing.

## Disclaimer

PhishLens is developed for educational, research, and demonstration purposes. It should not be used as the sole basis for determining whether a website is safe.

---

**Built as a cybersecurity learning and portfolio project.**
