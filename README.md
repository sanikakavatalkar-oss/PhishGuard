# 🛡️ PhishGuard – Intelligent Phishing URL Detection System

PhishGuard is a Python-Flask based cybersecurity application designed to analyze URLs and identify potentially suspicious characteristics using heuristic-based detection and risk scoring.

It provides an interactive security dashboard where users can analyze URLs, inspect suspicious indicators, monitor risk classifications, review previous scans, and export security reports.

## 🚀 Features

- **URL Security Scanner:** Analyzes URLs for potentially suspicious characteristics.
- **Heuristic-Based Detection:** Identifies indicators such as IP-based hostnames, suspicious keywords, excessive subdomains, URL shorteners, and missing HTTPS.
- **Risk Scoring Engine:** Assigns a risk score between 0 and 100.
- **Threat Classification:** Categorizes analyzed URLs into Low, Medium, and High risk levels.
- **Explainable Analysis:** Displays the indicators contributing to each risk assessment.
- **Security Dashboard:** Provides an interactive dashboard with scan statistics and threat distribution.
- **Scan History:** Stores previous scan results using SQLite.
- **Report Export:** Allows users to download individual scan reports in JSON format.

## 🛠️ Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Backend Framework | Flask |
| Frontend | HTML5, CSS3, JavaScript |
| Database | SQLite |
| URL Analysis | urllib.parse, re, ipaddress |
| Visualization | Dynamic CSS-based analytics |
| Development Environment | Visual Studio Code |

## ⚙️ Detection Methodology

PhishGuard uses heuristic-based URL analysis.

The scanner extracts URL characteristics and assigns risk points based on configured indicators.

### Indicators analyzed

- IP address instead of domain name
- Missing HTTPS
- Suspicious keywords
- Excessive subdomains
- URL shortening services
- Presence of the @ symbol
- Multiple hyphens in hostnames
- Punycode hostnames
- Encoded URL characters
- Unusual port numbers
- Unusually long URLs

### Risk Classification

| Risk Score | Classification |
|---|---|
| 0–24 | Low Risk |
| 25–49 | Medium Risk |
| 50–100 | High Risk |

The score is a heuristic assessment based on configured rules. It is not a probability of phishing or a guarantee of website safety.

## 🏗️ Project Structure

```text
PhishGuard/
│
├── app.py
├── scanner.py
├── database.py
├── requirements.txt
├── README.md
│
├── templates/
│   └── index.html
│
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── script.js
│
└── .gitignore
```

The SQLite database is created automatically when the application initializes.

## 💻 Installation and Setup

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd Phishing
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

### 3. Activate the environment

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Run the application

```bash
python app.py
```

### 6. Open in browser

```text
http://127.0.0.1:5000
```

## 🔍 API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/` | GET | Loads the dashboard |
| `/api/scan` | POST | Analyzes a submitted URL |
| `/api/history` | GET | Retrieves previous scan records |
| `/api/stats` | GET | Retrieves scan statistics |

## 🔐 Security and Limitations

- The scanner analyzes URL strings without visiting the submitted websites.
- No external threat intelligence APIs are required.
- Detection is based on predefined heuristic rules.
- Legitimate URLs may produce false positives.
- New or sophisticated phishing URLs may not trigger any configured indicators.
- A Low Risk classification does not establish that a website is safe.

## 🔮 Future Enhancements

- Integration with threat intelligence platforms.
- Machine learning-based phishing URL classification.
- Domain reputation and DNS-based analysis.
- Advanced threat analytics and visualizations.
- User authentication and role-based access control.
- PDF report generation.

## 👩‍💻 Author

Developed as a practical cybersecurity project to explore URL analysis, heuristic threat detection, risk scoring, and security dashboard development.

## 📸 Application Screenshots

### 1. Security Dashboard
The main dashboard provides an overview of URL scans, risk classifications and security statistics.

![PhishGuard Dashboard](screenshots/dashboard.png)

### 2. Medium Risk URL Analysis
Displays suspicious URL characteristics, identified security indicators and the calculated risk score.

![Medium Risk Analysis](screenshots/medium-risk.png)

### 3. Low Risk URL Analysis
Shows the analysis of URLs with fewer suspicious characteristics.

![Low Risk Analysis](screenshots/low-risk.png)

### 4. Threat Distribution Analytics
Visualizes the distribution of analyzed URLs across different risk categories.

![Threat Analytics](screenshots/threat-analytics.png)


## 🏗️ System Architecture

```text
                  USER
                    |
                    v
           PHISHGUARD DASHBOARD
             HTML / CSS / JS
                    |
                    v
              FLASK BACKEND
                  app.py
                    |
          +---------+---------+
          |                   |
          v                   v
      URL SCANNER         DATABASE
      scanner.py         database.py
          |                   |
          v                   v
    FEATURE EXTRACTION      SQLITE
          |
          v
    HEURISTIC ANALYSIS
          |
          v
     RISK SCORING
          |
          v
   THREAT CLASSIFICATION
          |
          v
    SECURITY RESULTS
          |
          v
    DASHBOARD DISPLAY
          |
          v
      JSON REPORT
```
