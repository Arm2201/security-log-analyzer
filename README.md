# Security Log Analyzer

A Python-based command-line tool that parses authentication logs, detects suspicious login activity (brute-force attacks and targeted account attacks), classifies risk, and generates security reports — either as a one-shot analysis or as a live, real-time monitor.

Built to reflect how a blue-team analyst actually works with SSH/auth logs: parse real Linux log formats, flag the events that matter, and surface them fast.

## Features

- **Brute-force attack detection** — flags any IP with 5+ failed login attempts
- **Targeted account attack detection** — flags any username with 3+ failed login attempts across one or more IPs
- **Risk level classification** — LOW / MEDIUM / HIGH / CRITICAL based on attempt volume
- **Dual log format support**:
  - Custom demo format (`sample_logs/auth.log`)
  - Real Linux authentication log / syslog format, e.g. `/var/log/auth.log` (`Failed password for...`, `Accepted password for...`, `Invalid user...`)
- **Live log monitoring** — watch a log file in real time (`tail -f` style) and get alerted the instant a threshold is crossed, instead of waiting to re-run the tool
- **Report generation** — TXT, JSON, and CSV export
- **Command-line interface**, with a `--watch` flag to switch between one-shot and live modes

## Architecture

```
              Logs (custom format or real Linux auth.log)
                          |
                          v
                   parser.py
        (auto-detects format, normalizes to events)
                          |
             +------------+------------+
             |                         |
             v                         v
     One-shot mode              Live monitor mode (--watch)
    detector.py runs           monitor.py tails the file,
    over the full file          feeds each new line through
             |                  detector logic as it arrives
             v                         |
      report.py                       v
  (console + TXT/JSON/CSV)     Alerts printed instantly,
                                color-coded by risk level
```

## Installation

Clone the repository:

```bash
git clone https://github.com/Arm2201/security-log-analyzer.git
cd security-log-analyzer
```

Create a virtual environment:

```bash
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

### One-shot analysis

Analyze a complete log file and generate a report:

```bash
python analyzer.py sample_logs/auth.log
```

Works with real Linux auth logs too:

```bash
python analyzer.py sample_logs/real_auth.log
python analyzer.py /var/log/auth.log
```

Reports are written to `reports/security_report.{txt,json,csv}`.

### Live monitoring

Watch a log file continuously and get alerted the moment a threshold is crossed:

```bash
python analyzer.py --watch /var/log/auth.log
```

Optional polling interval (default: 1 second):

```bash
python analyzer.py --watch /var/log/auth.log --interval 0.5
```

Stop with `Ctrl+C`.

## Example Output

### One-shot analysis

```
python3 analyzer.py sample_logs/auth.log
```

![Terminal analysis output](screenshots/terminal_analysis.png)

### Live monitoring

```
python3 analyzer.py --watch sample_logs/real_auth.log
```

![Live monitor output](screenshots/live_monitor.png)

### Generated report file

![Report file output](screenshots/report_output.png)

## Detection Logic

| Alert type          | Trigger                                   | Risk levels                              |
|----------------------|--------------------------------------------|-------------------------------------------|
| Brute Force Attack   | 5+ failed logins from the same IP          | HIGH (5-9), CRITICAL (10+)                |
| Targeted Account     | 3+ failed logins against the same username  | MEDIUM (3-4), HIGH (5-9), CRITICAL (10+)  |

## Testing

Unit tests cover the parser (both log formats, edge cases, malformed lines) and the detection engine (thresholds, risk levels, multi-IP/multi-user tracking).

```bash
pip install -r requirements-dev.txt
pytest tests/ -v
```

## Project Structure

```
security-log-analyzer/
├── analyzer.py           # CLI entry point (one-shot + --watch)
├── parser.py             # Log parsing (custom format + real Linux syslog format)
├── detector.py           # Brute-force / targeted-account detection, risk scoring
├── monitor.py            # Live log-watching (tail -f style) + real-time alerting
├── report.py             # Console output + TXT/JSON/CSV report generation
├── requirements.txt
├── requirements-dev.txt
├── sample_logs/
│   ├── auth.log          # Custom demo format sample
│   └── real_auth.log     # Real Linux auth.log / syslog format sample
├── screenshots/
├── tests/
│   ├── test_parser.py
│   └── test_detector.py
└── reports/              # Generated at runtime (gitignored)
```

## Technologies Used

- Python 3
- `argparse` for the CLI
- `colorama` for color-coded live alerts
- `pytest` for unit testing
- Regex-based log parsing
- Git/GitHub

## Future Improvements

- Web dashboard for visualizing alerts over time
- Additional detection rules (impossible travel, off-hours logins)
- SIEM integration (Splunk, Elastic)
- Log rotation-aware monitoring across multiple files
