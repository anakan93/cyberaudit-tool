# 🛡️ CyberAudit — Security Assessment Tool

A lightweight web-based cybersecurity audit tool built with Python and Flask. Designed to help developers and IT professionals quickly assess the security posture of web applications and systems.

![Python](https://img.shields.io/badge/Python-3.8+-blue?style=flat-square&logo=python)
![Flask](https://img.shields.io/badge/Flask-3.0-green?style=flat-square&logo=flask)
![Security](https://img.shields.io/badge/Focus-Cybersecurity-red?style=flat-square)

---

## Features

| Module | Description |
|---|---|
| 🔍 **Port Scanner** | Scans 15 common ports (HTTP, HTTPS, SSH, FTP, MySQL, RDP...) and flags high-risk open ports |
| 🔒 **SSL Certificate Checker** | Validates SSL certs, checks expiry dates, and detects configuration issues |
| 📋 **HTTP Security Headers** | Audits 7 critical headers (HSTS, CSP, X-Frame-Options, etc.) with severity ratings |
| 🔑 **Password Strength Analyzer** | Real-time analysis of password strength, entropy, and improvement suggestions |

Each module returns a 0–100 security score with actionable recommendations.

---

## Tech Stack

- **Backend:** Python 3, Flask
- **Frontend:** Vanilla JS, HTML5, CSS3 (no frameworks)
- **Libraries:** `socket`, `ssl`, `urllib` (all standard library — no heavy dependencies)

---

## Getting Started

### Prerequisites
- Python 3.8+
- pip

### Installation

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/cyberaudit-tool.git
cd cyberaudit-tool

# Install dependencies
pip install -r requirements.txt

# Run the app
python app.py
```

Then open your browser at: **http://localhost:5050**

---

## Usage

### Port Scanner
Enter a domain (`example.com`) or IP address (`192.168.1.1`) and click **SCAN**. The tool checks 15 common ports and highlights high-risk open ports like Telnet, FTP, SMB, and RDP.

### SSL Certificate Checker
Enter a hostname (without `https://`) to validate the SSL certificate, check the issuer, and see how many days until expiry.

### HTTP Security Headers
Enter a full URL (e.g. `https://example.com`) to audit which security headers are present or missing, with severity ratings for each.

### Password Strength
Type any password to get real-time feedback on strength, character diversity, entropy, and specific improvement recommendations.

---

## Security Scoring

Each module generates a score from 0–100:

| Score | Rating |
|---|---|
| 75–100 | ✅ Secure |
| 50–74 | ⚠️ Moderate |
| 25–49 | 🔶 At Risk |
| 0–24 | 🔴 Critical |

---

## Project Structure

```
cyberaudit-tool/
├── app.py              # Flask backend + all security check logic
├── requirements.txt    # Python dependencies
├── templates/
│   └── index.html      # Frontend UI (single-file, no build step)
└── README.md
```

---

## Learning Outcomes

This project was built to develop practical skills in:
- Network security fundamentals (port scanning, protocol awareness)
- SSL/TLS certificate validation
- HTTP security headers (OWASP recommendations)
- Password security and entropy analysis
- Python backend development with Flask
- Building security tooling from scratch

---

## Disclaimer

This tool is for **educational and authorized testing purposes only**. Only scan systems and domains you own or have explicit permission to test. Unauthorized port scanning may be illegal in your jurisdiction.

---

## Author

**Andres Vargas**  
Master of Information Technology — ICMS, Sydney (2026)  
Specialization: Cybersecurity & Data Visualization

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-blue?style=flat-square&logo=linkedin)](https://linkedin.com/in/andres-vargas)
[![GitHub](https://img.shields.io/badge/GitHub-Profile-black?style=flat-square&logo=github)](https://github.com/YOUR_USERNAME)
