# GHOSTPINE

### Autonomous Defensive Security Monitor

GhostPine is a Python-based defensive security monitoring tool designed to inspect local system activity and identify potentially unusual resource and network behaviour.

## Features

- Continuous process monitoring
- CPU anomaly detection
- Memory usage monitoring
- Process inventory
- Passive network connection inspection
- Severity scoring
- Automated incident creation
- JSONL evidence logging
- JSON incident exports
- Terminal monitoring dashboard

## Requirements

- Kali Linux or another Linux distribution
- Python 3.10+
- pip
- psutil

## Installation

Clone the repository:

    git clone https://github.com/drickkamande-tech/GhostPine.git

Enter the directory:

    cd GhostPine

Create a virtual environment:

    python3 -m venv .venv

Activate it:

    source .venv/bin/activate

Install dependencies:

    python -m pip install -r requirements.txt

## Usage

Start GhostPine:

    python3 ghostpine.py

Run a single monitoring cycle:

    python3 ghostpine.py --once

Set a custom monitoring interval:

    python3 ghostpine.py --interval 5

## Data Storage

GhostPine automatically creates:

    ghostpine_data/
        logs/
            events.jsonl
        incidents/

Monitoring reports are exported as JSON files.

## Security Notice

GhostPine is intended for defensive monitoring of systems you own or are authorized to administer.

It does not perform exploitation, vulnerability attacks, or remote system scanning.

Process and network information may contain sensitive system metadata. Protect generated reports and logs.

## License

MIT License
