# Linux Log Analyzer & Brute Force Detection System

**Developed by:** Avi Maurya

## About the Project

Linux Log Analyzer is a Python-based cybersecurity project designed to analyze Linux authentication logs and identify suspicious login activities.

It detects brute-force attacks, password spraying, and successful logins after multiple failed attempts. It also maps detected activities to the MITRE ATT&CK framework.

## Features

- Linux authentication log analysis
- Brute-force attack detection
- Password spraying detection
- Successful login after multiple failures detection
- Five-minute rolling detection window
- HIGH and CRITICAL severity levels
- MITRE ATT&CK technique mapping
- Flask-based security dashboard
- SQLite database for alert history
- Live dashboard updates
- IP-wise attack analysis
- Search and CSV export
- PDF security report generation
- Custom `.log` and `.txt` file upload
- Automated detection tests

## Technologies Used

- Python
- Flask
- SQLite
- HTML
- CSS
- JavaScript
- Chart.js
- ReportLab
- MITRE ATT&CK Framework

## Project Structure

```text
Linux-Log-Analyzer/
│
├── logs/
├── reports/
├── static/
├── templates/
├── app.py
├── database.py
├── database_viewer.py
├── detection_engine.py
├── log_analyzer.py
├── report_generator.py
├── requirements.txt
├── test_detection.py
└── README.md
```

## Installation

1. Clone the repository:

```bash
git clone https://github.com/YOUR-USERNAME/Linux-Log-Analyzer.git
```

2. Open the project folder:

```bash
cd Linux-Log-Analyzer
```

3. Create a virtual environment:

```bash
python -m venv venv
```

4. Activate it on Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

5. Install dependencies:

```bash
pip install -r requirements.txt
```

## Run the Project

```bash
python app.py
```

Open your browser and visit:

```text
http://127.0.0.1:5000
```

## Run Automated Tests

```bash
python -m unittest test_detection.py -v
```

**Current test status:** 11 automated tests passed.

## MITRE ATT&CK Mapping

The project maps relevant detection alerts to:

- T1110 – Brute Force
- T1110.003 – Password Spraying

Official reference: https://attack.mitre.org/

## Security Note

This project is developed for educational and defensive cybersecurity purposes. Test log files are simulated and should not be interpreted as evidence of real attacks.

## Author

**Avi Maurya**

GitHub: https://github.com/Avicoder10