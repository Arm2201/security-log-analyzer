# Security Log Analyzer

A Python-based cybersecurity tool that analyzes authentication logs, detects suspicious login activity, and generates security reports.


## Features

- Brute-force attack detection
- Targeted account attack detection
- Risk level classification
- Authentication log parsing
- Security report generation
- TXT, JSON, and CSV report export
- Command-line interface (CLI)


## Architecture

The analyzer follows this pipeline:

Logs
 ↓
Parser
 ↓
Detection Engine
 ↓
Risk Assessment
 ↓
Report Generator


## Technologies

- Python 3
- File parsing
- Data structures
- Command-line interface
- Git/GitHub


## Installation

Clone the repository:

```bash
git clone <your-repository-url>
```

Navigate into the project:

```bash
cd security-log-analyzer
```

Create a virtual environment:

```bash
python -m venv venv
```

Activate it:

```bash
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run the analyzer:

```bash
python analyzer.py sample_logs/auth.log
```

## Example Output

SECURITY LOG ANALYSIS REPORT

Total Events      : 10
Successful Logins : 4
Failed Logins     : 6

Alert:
Type: Brute Force Attack
IP: 185.10.1.4
Attempts: 5
Risk: HIGH


## Future Improvements

- Support real Linux authentication logs
- Add web dashboard
- Add more detection rules
- Integrate with SIEM platforms
- Add automated testing



<img width="363" height="348" alt="Screenshot 2026-07-11 213350" src="https://github.com/user-attachments/assets/f6582513-5289-4fe6-a481-0974f8fb980b" />
