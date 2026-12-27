# Security Log Dashboard

A Python dashboard for investigating suspicious SSH password authentication activity. Built as a portfolio project demonstrating log parsing, time-window detection, visualization and reporting.

## Features

- Parse timezone-aware ISO 8601 OpenSSH password log entries, including invalid usernames and IPv4/IPv6 addresses.
- Flag repeated failures from one source IP within a configurable time window.
- Flag a successful login after repeated failures for the same user and IP within the window.
- Explore activity charts, source IPs and alert details.
- Upload a supported log file or use the included synthetic demonstration data.
- Export alerts as CSV.

## Run locally

Requires Python 3.10 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 -m streamlit run app.py
```

On Windows, activate the environment with `.venv\Scripts\activate`.

Open the local URL printed in the terminal. The sample data loads automatically. Adjust the sidebar settings to explore how thresholds affect alerts.

## Supported log format

```text
2026-12-20T14:00:00+00:00 server sshd[1234]: Failed password for invalid user admin from 192.0.2.1 port 51234 ssh2
2026-12-20T14:01:00+00:00 server sshd[1234]: Accepted password for admin from 192.0.2.1 port 51234 ssh2
```

Traditional syslog timestamps without a year or timezone and public-key authentication are currently unsupported. Unsupported lines are counted and skipped. Uploads are limited to 5 MB. Only upload logs you have permission to process. The hosted app processes uploads on the hosting server, so use synthetic or sanitized data for public demos.

## Detection logic

The default threshold is five failed passwords from an IP in five minutes. A medium alert is emitted when the threshold is reached. A high alert is emitted when an accepted password follows at least five failures for the same user and IP in that window. The threshold and window are adjustable. Alerts are indicators for investigation and cannot establish compromise. Shared IPs, retries and legitimate users can cause false positives.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Project structure

```text
app.py                  Streamlit dashboard
analyzer.py             Parsing and detection logic
data/sample_auth.log    Synthetic demonstration events
tests/test_analyzer.py  Unit tests
.streamlit/config.toml  Dashboard theme
```

## Deploy

Push this folder's contents to a GitHub repository. In Streamlit Community Cloud, connect GitHub, select the repository and set the entrypoint to `app.py`. Follow the deployment prompts. If the project is in a subfolder, specify its path to `app.py` instead.

## Limitations and future work

This is a batch analysis demo. It does not collect live logs or block connections. Future improvements include traditional syslog support, more detection rules, and evaluation against labeled datasets.
