# Automated Vulnerability Scanner

A Python-based network vulnerability scanner that performs comprehensive security assessments and generates professional PDF reports.

## Features

- **Network Port Scanning**: Uses Nmap to detect open ports and running services
- **Vulnerability Detection**: Integrates with NIST NVD API to identify known CVEs
- **Risk Assessment**: Calculates priority scores based on severity and service risk
- **Professional Reports**: Generates color-coded PDF reports with remediation advice
- **Optimized Scanning**: Focuses on top 1000 most common ports for faster results

## Requirements

```bash
pip install python-nmap requests fpdf2
```

**System Requirements:**
- Python 3.6+
- Nmap installed on system
- Internet connection for CVE lookups

## Installation

1. Clone the repository:
```bash
git clone https://github.com/yourusername/vulnerability-scanner.git
cd vulnerability-scanner
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Ensure Nmap is installed:
```bash
# Ubuntu/Debian
sudo apt-get install nmap

# macOS
brew install nmap

# Windows - Download from https://nmap.org/download.html
```

## Usage

```bash
python scanner.py -t <target> -o <output_filename>
```

**Examples:**
```bash
# Scan single host
python scanner.py -t 192.168.1.1

# Scan with custom output filename
python scanner.py -t example.com -o security_audit.pdf

# Scan subnet
python scanner.py -t 192.168.1.0/24
```

## Report Features

- **Executive Summary**: High-level risk assessment and statistics
- **Priority Rankings**: Issues sorted by calculated risk scores
- **Vulnerability Details**: CVE information with CVSS scores
- **Remediation Guidance**: Actionable security recommendations
- **Color-coded Severity**: Visual indicators for risk levels

## Sample Output

The scanner generates professional PDF reports containing:
- Host and service discovery results
- Identified vulnerabilities with CVSS scores
- Risk-based priority rankings
- Step-by-step remediation instructions

## Security Considerations

- Use only on networks you own or have explicit permission to test
- Scanner queries public NVD database - no sensitive data transmitted
- Results are saved locally in PDF format
- Consider rate limiting when scanning large networks

## Author

**Sufrizan Dawing**  
*Aspiring Cybersecurity Analyst*

## Disclaimer

This tool is for authorized security testing only. Users are responsible for compliance with applicable laws and obtaining proper authorization before scanning networks.

## License

MIT License - See LICENSE file for details