
# Entra ID Attack Detection & Investigation System

A Python-based Security Operations Center (SOC) project designed to analyze Microsoft Entra ID sign-in logs, detect suspicious authentication activities, classify security alerts, and support structured security investigations.

## Project Overview

This project simulates an identity-focused SOC detection and investigation workflow using synthetic Microsoft Entra ID sign-in logs.

It identifies suspicious authentication patterns, generates security alerts, maps detections to the MITRE ATT&CK framework, and provides investigation management capabilities through a command-line interface and interactive Streamlit dashboard.

**Note:** This project uses synthetic authentication logs. It does not connect to a live Microsoft Entra ID tenant or Microsoft Graph API.

## Key Features

- CSV-based authentication log ingestion using Pandas.
- Brute-force attack detection.
- Possible password-spraying detection.
- Successful login following repeated failures detection.
- Automated security alert classification and severity assignment.
- Evidence completeness assessment.
- MITRE ATT&CK technique mapping.
- Unique SOC alert ID generation.
- Investigation status and lifecycle management.
- Analyst investigation notes and status history.
- Alert escalation and resolution with closure reasons.
- SOC summary and investigation evidence reporting.
- Command-line alert management.
- Interactive Streamlit SOC dashboard.
- Searchable alerts with severity, status, and detection filters.
- Security analytics using Plotly visualizations.
- Investigation workspace with alert evidence.
- Automated unit testing using Pytest.

## Detection Capabilities

| Detection | Description | MITRE ATT&CK |
|---|---|---|
| Brute Force | Identifies repeated failed login attempts against an account from the same IP. | T1110 |
| Possible Password Spray | Identifies one source IP attempting authentication against multiple accounts. | T1110.003 |
| Failure Followed by Success | Identifies a successful login after repeated failures for the same account and IP. | T1110 |

These detections identify suspicious authentication patterns and do not independently establish account compromise.

## Alert Classification

The system assigns severity based on detection type:

- **Medium:** Brute-force login attempts.
- **Medium:** Possible password-spraying activity.
- **High:** Successful login following repeated failures.

An evidence completeness score measures the availability of expected evidence fields. It is not an attack probability or confidence score.

## Investigation Management

The investigation workflow supports five statuses:

1. Pending
2. In Progress
3. Escalated
4. Resolved
5. False Positive

Additional capabilities:

- Add analyst investigation notes.
- Maintain investigation status history.
- Require closure reasons for resolved and false-positive alerts.
- Preserve investigation information when reports are regenerated.
- Prevent invalid status transitions and reopening of closed alerts.

## SOC Reporting

The system generates three reports:

**1. SOC Summary Report**
- Total alerts.
- Severity distribution.
- Investigation status distribution.
- Detection type distribution.

**2. Unresolved Alert Report**
- Pending and escalated alerts.
- Alert identification details.
- Recommended investigation actions.

**3. Investigation Evidence Report**
- Detection evidence.
- Severity reasoning.
- Evidence completeness.
- Analyst notes and investigation history.
- Recommended actions.

Generated reports are stored in `data/processed/`.

## Dashboard Screenshots

The interactive dashboard provides security monitoring, alert analysis, and investigation management.

### 1. Security Overview

![Security Overview](docs/images/security-overview.png)

### 2. Alert Management

![Alert Management](docs/images/alert-management.png)

### 3. Investigation Workspace

![Investigation Workspace](docs/images/investigation-workspace.png)

All dashboard screenshots use synthetic authentication data.

## Technology Stack

- **Programming Language:** Python 3.12
- **Data Analysis:** Pandas
- **Dashboard:** Streamlit
- **Data Visualization:** Plotly
- **Data Formats:** CSV, JSON
- **Testing:** Pytest
- **Version Control:** Git and GitHub

## Project Structure

```text
entra-id-attack-detector/
├── data/
│   ├── raw/
│   │   └── signin_logs.csv
│   └── processed/
├── docs/
│   └── images/
│       ├── security-overview.png
│       ├── alert-management.png
│       └── investigation-workspace.png
├── src/
│   ├── ingestion/
│   ├── detectors/
│   ├── reports/
│   ├── cli/
│   ├── dashboard/
│   └── detection_engine.py
├── tests/
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/toby-sudo/entra-id-attack-detector.git
cd entra-id-attack-detector
```

### 2. Create a Virtual Environment

```bash
python3 -m venv venv
```

### 3. Activate the Virtual Environment

**macOS / Linux:**

```bash
source venv/bin/activate
```

**Windows:**

```bash
venv\Scripts\activate
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

## Running the Project

### Run the Detection Engine

```bash
python -m src.detection_engine
```

Loads synthetic sign-in logs, executes detection modules, classifies alerts, and generates reports.

### Launch the SOC Management CLI

```bash
python -m src.cli.alert_manager
```

Supports alert viewing, investigation notes, status updates, escalation, resolution, and report management.

### Launch the SOC Dashboard

```bash
streamlit run src/dashboard/app.py
```

Open `http://localhost:8501` in your browser.

### Run Automated Tests

```bash
python -m pytest -v
```

**Verified Test Results:** 44 tests passed.

## Sample Detection Scenarios

The synthetic dataset demonstrates:

- Five failed authentication attempts against one account from a single IP.
- Failed authentication attempts against three different accounts from one IP.
- A successful login following repeated failures for the same account and IP.

The dataset uses documentation-only IP addresses and fictional user accounts.

## Project Limitations

- Uses synthetic authentication logs rather than live Entra ID telemetry.
- Does not integrate with Microsoft Graph API.
- Does not perform automatic account blocking or remediation.
- Does not include MFA, device-risk, geolocation-risk, or post-login activity analysis.
- Detection results require analyst validation.

## Future Enhancements

- Microsoft Graph API integration for real Entra ID sign-in logs.
- Additional identity-based attack detection rules.
- MFA fatigue and suspicious MFA activity detection.
- Risk-based alert prioritization.
- SIEM integration and automated incident response.

## Author

Developed as a cybersecurity portfolio project focused on identity threat detection, SOC operations, security monitoring, and investigation workflows.
