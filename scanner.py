# Import libraries - these are pre-built code packages we need
import nmap          # For scanning network ports (like checking which doors are open)
import textwrap      # For formatting long text to fit nicely on pages
import requests      # For making web requests to get vulnerability data
import time          # For adding delays between requests (to be polite to servers)
from fpdf import FPDF # For creating PDF reports
import argparse      # For handling command line arguments (when you type commands)
from datetime import datetime # For adding timestamps to reports
import csv           # NEW: For creating CSV files

# --- Main functions (the actual work gets done here) ---

def get_vulnerabilities_from_nvd(product_name, product_version):
    """
    This function asks the National Vulnerability Database if a specific software
    has any known security problems. Think of it like asking "Is this software safe?"
    """
    if not product_name:  # If we don't have a product name, skip this step
        return []         # Return empty list (no vulnerabilities to report)

    # The web address where we can ask about vulnerabilities
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    vulnerabilities = []  # Start with an empty list to store what we find

    # Try different ways to search - sometimes we need to be less specific
    search_terms = [
        f"{product_name} {product_version}",  # Try exact match first (like "Apache 2.4.1")
        f"{product_name}",                    # Then try just the name (like "Apache")
        product_name.split()[0] if ' ' in product_name else product_name  # Just first word
    ]

    # Go through each search term until we find something
    for search_term in search_terms:
        if vulnerabilities:  # If we already found some vulnerabilities, stop searching
            break

        params = {"keywordSearch": search_term}  # What we want to search for
        print(f"🔍 Searching NVD for: '{search_term}'")  # Tell user what we're doing

        try:  # Try to do this, but be ready if something goes wrong
            time.sleep(6)  # Wait 6 seconds to be polite to the server (don't spam requests)
            response = requests.get(url, params=params, timeout=30)  # Ask the server for data
            response.raise_for_status()  # Check if the request worked
            data = response.json()       # Convert the response to data we can use

            # Tell user how many vulnerabilities we found
            print(f"📊 Found {data.get('totalResults', 0)} CVEs for '{search_term}'")

            # If we found vulnerabilities, process them
            if "vulnerabilities" in data and data["vulnerabilities"]:
                for vuln_entry in data["vulnerabilities"][:5]:  # Only take first 5 (don't overwhelm)
                    cve_id = vuln_entry["cve"]["id"]  # The official ID (like CVE-2023-1234)
                    description = vuln_entry["cve"]["descriptions"][0]["value"]  # What the problem is

                    # Try to get the severity score (how dangerous it is, 1-10 scale)
                    cvss_data = (vuln_entry["cve"]["metrics"].get("cvssMetricV31") or
                               vuln_entry["cve"]["metrics"].get("cvssMetricV30") or
                               vuln_entry["cve"]["metrics"].get("cvssMetricV2"))

                    cvss_score = "N/A"  # Default if we can't find a score
                    if cvss_data:        # If we found score data
                        cvss_score = cvss_data[0]['cvssData']['baseScore']  # Get the actual number

                    # Add this vulnerability to our list
                    vulnerabilities.append({
                        "id": cve_id,           # The official vulnerability ID
                        "description": description,  # What the problem is
                        "cvss_score": cvss_score,   # How dangerous it is (1-10)
                        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"  # Web link for more info
                    })

                print(f"✅ Added {len(vulnerabilities)} vulnerabilities for '{search_term}'")

        except requests.exceptions.RequestException as e:  # If web request fails
            print(f"❌ Error querying NVD for '{search_term}': {e}")
            continue  # Try the next search term
        except Exception as e:  # If any other error happens
            print(f"❌ Unexpected error for '{search_term}': {e}")
            continue  # Try the next search term

    return vulnerabilities  # Send back the list of vulnerabilities we found


def get_remediation_advice(service, product, version, vulnerabilities):
    """
    This function gives advice on how to fix security problems.
    Think of it like a doctor giving treatment recommendations.
    """
    remediation = []  # Start with empty list of recommendations

    # Different advice for different types of software/services
    service_remediation = {
        'ssh': [  # SSH is for secure remote access to computers
            "Update SSH to the latest version",                    # Get newest, safer version
            "Disable root login (PermitRootLogin no)",            # Don't allow admin login
            "Use key-based authentication instead of passwords",   # Use digital keys, not passwords
            "Change default SSH port if possible",                # Use different door number
            "Implement fail2ban or similar intrusion prevention"  # Block repeated failed attempts
        ],
        'http': [  # HTTP is regular web traffic (not encrypted)
            "Update web server to the latest version",        # Get newest version
            "Disable unnecessary HTTP methods",              # Turn off unused features
            "Configure proper security headers",             # Add security settings
            "Use HTTPS with strong TLS configuration",       # Switch to encrypted web traffic
            "Regular security updates and patches"           # Keep updating regularly
        ],
        'https': [  # HTTPS is encrypted web traffic (safer than HTTP)
            "Update web server and SSL/TLS libraries",           # Update encryption software
            "Use strong cipher suites and disable weak ones",    # Use strong encryption methods
            "Implement HSTS (HTTP Strict Transport Security)",   # Force encryption always
            "Regular certificate renewal and monitoring",        # Keep security certificates fresh
            "Configure proper security headers"                  # Add security settings
        ],
        'ftp': [  # FTP is for file transfers (old and insecure)
            "Consider replacing FTP with SFTP or FTPS",       # Use secure file transfer instead
            "Update FTP server to latest version",           # If you must use FTP, update it
            "Disable anonymous FTP access if not needed",    # Don't allow unknown users
            "Use strong authentication mechanisms",          # Require strong login methods
            "Monitor and log FTP access"                     # Keep track of who uses it
        ],
        'telnet': [  # Telnet is very old remote access (very insecure)
            "CRITICAL: Replace Telnet with SSH immediately",     # This is urgent!
            "Telnet transmits credentials in plain text",        # Anyone can see passwords
            "Disable Telnet service if not absolutely necessary", # Turn it off if possible
            "Use encrypted alternatives for remote access"       # Use safer methods
        ],
        'smtp': [  # SMTP is for sending email
            "Update mail server to latest version",              # Get newest version
            "Configure proper authentication mechanisms",        # Require proper login
            "Implement SPF, DKIM, and DMARC records",           # Anti-spam/forgery protection
            "Use encrypted connections (SMTPS/STARTTLS)",       # Encrypt email traffic
            "Regular monitoring for spam/abuse"                 # Watch for misuse
        ],
        'mysql': [  # MySQL is a database system
            "Update MySQL to the latest version",            # Get newest version
            "Remove default/test databases and users",       # Delete example/test accounts
            "Use strong passwords and limit user privileges", # Strong passwords, limited access
            "Enable SSL/TLS for connections",               # Encrypt database connections
            "Regular backup and security audits"            # Backup data, check security regularly
        ],
        'postgresql': [  # PostgreSQL is another database system
            "Update PostgreSQL to the latest version",       # Get newest version
            "Configure proper authentication (pg_hba.conf)", # Set up secure login rules
            "Use SSL connections",                           # Encrypt database connections
            "Regular security updates and monitoring",       # Keep updated and monitored
            "Limit user privileges and access"              # Give users minimum needed access
        ]
    }

    # Add advice specific to the type of service we found
    if service.lower() in service_remediation:
        remediation.extend(service_remediation[service.lower()])  # Add the advice to our list

    # If we found vulnerabilities, add urgent advice
    if vulnerabilities:
        # Count how many are high severity (dangerous ones, score 7-10)
        high_severity_count = len([v for v in vulnerabilities
                                 if v.get('cvss_score') != 'N/A' and
                                 float(str(v.get('cvss_score', 0))) >= 7.0])

        if high_severity_count > 0:  # If we found dangerous vulnerabilities
            # Add urgent warnings at the top of the list
            remediation.insert(0, f"URGENT: {high_severity_count} high/critical severity vulnerabilities found")
            remediation.insert(1, "Prioritize patching this service immediately")

        # Add general vulnerability advice
        remediation.append("Review all CVE details and apply relevant patches")  # Read about each problem and fix
        remediation.append("Monitor vendor security advisories for updates")     # Watch for security news

    # Add specific advice based on what software we detected
    if product:  # If we know what specific software is running
        if 'apache' in product.lower():  # Apache web server
            remediation.extend([
                "Update Apache HTTP Server to latest stable version",  # Get newest Apache
                "Review and secure Apache configuration files",        # Check Apache settings
                "Disable unnecessary modules and features"             # Turn off unused parts
            ])
        elif 'nginx' in product.lower():  # Nginx web server
            remediation.extend([
                "Update Nginx to latest stable version",         # Get newest Nginx
                "Review Nginx security configuration",           # Check Nginx settings
                "Implement rate limiting and access controls"    # Limit how fast people can access
            ])
        elif 'openssh' in product.lower():  # OpenSSH (secure remote access)
            remediation.extend([
                "Update OpenSSH to latest version",                    # Get newest version
                "Review SSH configuration for security best practices", # Check settings
                "Consider implementing SSH key rotation"                # Change security keys regularly
            ])

    # Remove duplicate advice (don't repeat the same thing twice)
    seen = set()           # Keep track of what we've already added
    unique_remediation = [] # List of unique recommendations
    for item in remediation:
        if item not in seen:          # If we haven't seen this advice before
            seen.add(item)            # Remember that we've seen it
            unique_remediation.append(item)  # Add it to our final list

    return unique_remediation[:8]  # Return only the top 8 most important recommendations


def calculate_priority_score(port_data):
    """
    Calculate a priority score for remediation based on multiple factors.
    Higher score = higher priority to fix. Think of it like a danger level calculator.
    """
    score = 0  # Start with zero risk points
    explanations = []  # Keep track of why this score is what it is

    # Factor 1: Vulnerability Severity (most important factor)
    vulnerabilities = port_data.get('vulnerabilities', [])  # Get list of security problems
    if vulnerabilities:  # If there are vulnerabilities
        max_cvss = 0  # Track the highest danger score
        critical_count = 0  # Count critical vulnerabilities (9-10 score)
        high_count = 0     # Count high vulnerabilities (7-8.9 score)

        for vuln in vulnerabilities:  # Check each vulnerability
            cvss_score = vuln.get('cvss_score', 0)  # Get danger level (0-10)
            if cvss_score != 'N/A':  # If we have a valid score
                try:
                    score_float = float(cvss_score)  # Convert to number
                    max_cvss = max(max_cvss, score_float)  # Keep track of highest score

                    if score_float >= 9.0:    # Critical vulnerability (extremely dangerous)
                        critical_count += 1
                    elif score_float >= 7.0:  # High vulnerability (very dangerous)
                        high_count += 1
                except (ValueError, TypeError):  # If score isn't valid
                    pass  # Skip this one

        # Add points based on severity
        score += max_cvss * 10        # Multiply highest CVSS by 10 (0-100 points)
        score += critical_count * 50  # Add 50 points per critical vulnerability
        score += high_count * 25      # Add 25 points per high vulnerability

        # Add explanations for the score
        if critical_count > 0:
            explanations.append(f"Contains {critical_count} critical vulnerabilities (CVSS 9.0+)")
        if high_count > 0:
            explanations.append(f"Contains {high_count} high severity vulnerabilities (CVSS 7.0+)")
        if max_cvss > 0:
            explanations.append(f"Highest CVSS score: {max_cvss}")

    # Factor 2: Port/Service Risk (some services are naturally riskier)
    port = port_data.get('port', 0)      # Get port number
    service = port_data.get('service', '').lower()  # Get service type

    # High-risk services get extra points
    high_risk_services = {
        'telnet': 80,      # Telnet is extremely insecure (sends passwords in plain text)
        'ftp': 60,         # FTP is old and often insecure
        'ssh': 40,         # SSH is critical for server access
        'rdp': 40,         # Remote Desktop Protocol - high value target
        'mysql': 35,       # Database access is very sensitive
        'postgresql': 35,  # Another database system
        'mssql': 35,       # Microsoft SQL Server
        'smtp': 30,        # Email server can be abused for spam
        'http': 25,        # Web server - common attack target
        'https': 20,       # Secure web - still a target but better than HTTP
        'dns': 15,         # Domain Name Service
        'snmp': 30         # Network management - often has weak security
    }

    if service in high_risk_services:  # If this is a risky service
        score += high_risk_services[service]  # Add risk points
        explanations.append(f"High-risk service: {service.upper()}")

    # Factor 3: Common vulnerable ports get extra attention
    vulnerable_ports = {
        21: 30,    # FTP
        22: 25,    # SSH
        23: 80,    # Telnet (extremely dangerous)
        25: 20,    # SMTP
        53: 15,    # DNS
        80: 20,    # HTTP
        110: 15,   # POP3
        143: 15,   # IMAP
        443: 15,   # HTTPS
        993: 10,   # IMAPS
        995: 10,   # POP3S
        3389: 40,  # RDP (Remote Desktop)
        3306: 35,  # MySQL
        5432: 35,  # PostgreSQL
        1433: 35,  # MSSQL
    }

    if port in vulnerable_ports:  # If this is a commonly attacked port
        score += vulnerable_ports[port]  # Add extra points
        explanations.append(f"Commonly targeted port: {port}")

    # Factor 4: Software age and patch status
    product = port_data.get('product', '').lower()  # Get software name
    version = port_data.get('version', '')          # Get version number

    # Flag old/known vulnerable software
    if 'apache' in product and version:  # Apache web server
        if '2.2' in version:  # Very old version
            score += 40
            explanations.append("Running very old Apache version (2.2.x)")
        elif '2.4' in version:  # Newer but could still be old
            score += 15
            explanations.append("Apache version may be outdated")

    if 'openssh' in product and version:  # SSH server
        if any(old_ver in version for old_ver in ['5.', '6.', '7.0', '7.1', '7.2']):
            score += 30  # Old SSH versions have known problems
            explanations.append("Running outdated OpenSSH version")

    if 'nginx' in product and version:  # Nginx web server
        if '1.0' in version or '1.1' in version:  # Very old versions
            score += 35
            explanations.append("Running very old Nginx version")

    # Factor 5: No vulnerabilities found but risky service
    if not vulnerabilities and service in ['telnet', 'ftp', 'http']:  # Risky services
        score += 20  # Still needs attention even without known CVEs
        explanations.append("Inherently insecure service protocol")

    return min(score, 1000), explanations  # Cap at 1000 points to keep scores reasonable


def run_nmap_scan(target):
    """
    This function scans a computer/website to see what services are running.
    Think of it like checking which doors and windows are open on a house.
    """
    nm = nmap.PortScanner()  # Create our scanning tool
    try:  # Try to do the scan, but be ready if something goes wrong
        print(f"🚀 Running Nmap service detection on {target}...")  # Tell user what we're doing
        # Run a scan on top 1000 most common ports for faster scanning
        nm.scan(target, arguments="-sV -sC --top-ports 1000 --version-all")
        print(f"✅ Nmap scan completed for {target}")  # Tell user we're done scanning
    except nmap.nmap.PortScannerError as e:  # If the scan fails
        print(f"❌ Nmap scan failed: {e}")
        return {}  # Return empty result
    except Exception as e:  # If any other error happens
        print(f"❌ An error occurred during the scan: {e}")
        return {}  # Return empty result

    results = {}  # Dictionary to store all our findings
    for host in nm.all_hosts():  # Go through each computer/website we scanned
        print(f"\n📍 Processing host: {host}")  # Tell user which host we're looking at
        host_results = []  # List to store findings for this specific host

        for proto in nm[host].all_protocols():  # Check both TCP and UDP protocols (different types of connections)
            ports = nm[host][proto].keys()  # Get list of open ports (door numbers)
            print(f"  Found {len(ports)} {proto.upper()} ports")  # Tell user how many ports found

            for port in sorted(ports):  # Go through each open port
                port_data = nm[host][proto][port]  # Get detailed info about this port
                service = port_data.get("name", "unknown")      # What service is running (like "web server")
                product = port_data.get("product", "")          # Specific software name (like "Apache")
                version = port_data.get("version", "")          # Software version (like "2.4.1")
                extrainfo = port_data.get("extrainfo", "")      # Any extra information

                # Show user what we found on this port
                print(f"    Port {port}/{proto}: {service} - {product} {version} {extrainfo}".strip())

                # Try to find vulnerabilities for this software
                vulns = []  # Start with empty vulnerability list
                if product:  # If we identified specific software
                    print(f"      🔍 Looking up vulnerabilities for: {product} {version}")
                    vulns = get_vulnerabilities_from_nvd(product, version)  # Ask NVD about vulnerabilities
                    if vulns:  # If we found some vulnerabilities
                        print(f"      🚨 Found {len(vulns)} vulnerabilities!")
                    else:  # If no vulnerabilities found
                        print(f"      ✅ No vulnerabilities found in NVD")

                # Get advice on how to fix any problems
                remediation = get_remediation_advice(
                    service, product, version, vulns
                )

                # Store all information about this port
                port_info = {
                    "port": port,                    # Port number (like 80, 443, 22)
                    "protocol": proto,               # TCP or UDP
                    "service": service,              # Type of service (web, ssh, etc.)
                    "state": port_data["state"],     # Open, closed, filtered
                    "product": product,              # Software name
                    "version": version,              # Software version
                    "extrainfo": extrainfo,          # Additional details
                    "vulnerabilities": vulns,        # List of security problems found
                    "remediation": remediation       # List of how to fix problems
                }

                # Calculate priority score and explanations
                priority_score, priority_explanations = calculate_priority_score(port_info)
                port_info["priority_score"] = priority_score
                port_info["priority_explanations"] = priority_explanations

                host_results.append(port_info)

        results[host] = host_results  # Store all findings for this host
    return results  # Return all findings for all hosts


class VulnReportPDF(FPDF):
    """
    This is a custom class for creating nice-looking PDF reports.
    Think of it as a template for making professional-looking documents.
    """

    def __init__(self):
        super().__init__()  # Initialize the basic PDF functionality
        self.set_auto_page_break(auto=True, margin=15)  # Automatically start new pages when needed

    def sanitize_text(self, text):
        """Remove or replace characters that can't be encoded in PDF."""
        if not isinstance(text, str):
            text = str(text)
        # Replace common problematic Unicode characters with ASCII equivalents
        replacements = {
            '\u2022': '-',  # Bullet point
            '\u2013': '-',  # En dash
            '\u2014': '-',  # Em dash
            '\u201c': '"',  # Left double quotation mark
            '\u201d': '"',  # Right double quotation mark
            '\u2018': "'",  # Left single quotation mark
            '\u2019': "'",  # Right single quotation mark
            '\u2026': '...',  # Horizontal ellipsis
        }
        for unicode_char, replacement in replacements.items():
            text = text.replace(unicode_char, replacement)

        # Remove any remaining non-ASCII characters
        text = ''.join(char if ord(char) < 128 else '?' for char in text)
        return text

    def header(self):
        """Add a header to the top of each page."""
        self.set_font('Arial', 'B', 12)    # Use Arial Bold, size 12
        self.set_text_color(60, 60, 60)    # Set text to dark gray
        self.cell(0, 8, self.sanitize_text('Vulnerability Scan Report'), 0, 1, 'C')  # Add centered title
        self.set_text_color(0, 0, 0)       # Reset text to black
        self.ln(5)                         # Add some space after header

    def footer(self):
        """Add a footer to the bottom of each page."""
        self.set_y(-15)                    # Move to 15mm from bottom
        self.set_font('Arial', 'I', 8)     # Use Arial Italic, size 8
        self.set_text_color(128, 128, 128) # Set text to light gray
        # Add watermark and page number
        self.cell(0, 10, self.sanitize_text(f'Sufrizan - Page {self.page_no()}'), 0, 0, 'C')  # Add centered page number with watermark
        self.set_text_color(0, 0, 0)       # Reset text to black

    def chapter_title(self, title):
        """Add a major section title with gray background."""
        self.ln(5)                         # Add space before title
        self.set_font('Arial', 'B', 14)    # Use Arial Bold, size 14
        self.set_fill_color(230, 230, 230) # Set light gray background
        self.cell(0, 10, self.sanitize_text(title), 0, 1, 'L', fill=True)  # Add title with background
        self.ln(3)                         # Add space after title

    def section_title(self, title):
        """Add a smaller section title."""
        self.ln(3)                         # Add space before title
        self.set_font('Arial', 'B', 12)    # Use Arial Bold, size 12
        self.set_text_color(40, 40, 40)    # Set text to dark gray
        self.cell(0, 8, self.sanitize_text(title), 0, 1, 'L')  # Add left-aligned title
        self.set_text_color(0, 0, 0)       # Reset text to black
        self.ln(2)                         # Add space after title

    def add_key_value(self, key, value, width_key=50):
        """Add a key-value pair (like 'Product: Apache') with fixed width for better alignment."""
        self.set_font('Arial', 'B', 10)    # Use bold for the key
        self.cell(width_key, 6, self.sanitize_text(f"{key}:"), 0, 0, 'L')  # Add the key (like "Product:")
        self.set_font('Arial', '', 10)     # Use regular font for the value
        self.cell(0, 6, self.sanitize_text(str(value)), 0, 1, 'L')  # Add the value (like "Apache")

    def add_vulnerability_box(self, vuln):
        """Add a vulnerability with color-coded severity."""
        # Determine background color based on how dangerous the vulnerability is
        cvss_score = vuln.get('cvss_score', 'N/A')  # Get the danger score (1-10)
        if cvss_score != 'N/A':  # If we have a score
            try:
                score = float(cvss_score)  # Convert to number
                if score >= 9.0:           # 9-10 = Critical (very dangerous)
                    color = (220, 53, 69)  # Red background
                elif score >= 7.0:         # 7-8.9 = High (dangerous)
                    color = (255, 193, 7)  # Orange background
                elif score >= 4.0:         # 4-6.9 = Medium (somewhat dangerous)
                    color = (255, 235, 59) # Yellow background
                else:                      # 0-3.9 = Low (not very dangerous)
                    color = (76, 175, 80)  # Green background
            except (ValueError, TypeError):  # If score isn't a valid number
                color = (108, 117, 125)     # Gray background
        else:  # If no score available
            color = (108, 117, 125)         # Gray background

        self.ln(3)  # Add some space before the vulnerability box

        # Add the CVE ID with colored background to show severity
        self.set_fill_color(*color)  # Set the background color
        self.set_font('Arial', 'B', 11)  # Use bold font
        self.cell(0, 8, self.sanitize_text(f"  {vuln['id']} - CVSS Score: {cvss_score}"), 0, 1, 'L', fill=True)

        # Add the description of what the vulnerability is
        self.set_font('Arial', '', 9)  # Use smaller, regular font
        description = vuln.get('description', 'No description available.')
        # Sanitize and wrap the description
        description = self.sanitize_text(description)
        wrapped_desc = textwrap.fill(description, width=90)  # Break long text into lines

        # Add each line of the description
        for line in wrapped_desc.split('\n'):
            self.cell(0, 5, self.sanitize_text(f"  {line}"), 0, 1, 'L')

        # Add a web link for more information
        if 'url' in vuln:
            self.set_font('Arial', 'I', 8)     # Use italic, small font
            self.set_text_color(0, 0, 255)     # Set text to blue (like web links)
            self.cell(0, 5, self.sanitize_text(f"  Reference: {vuln['url']}"), 0, 1, 'L')
            self.set_text_color(0, 0, 0)       # Reset text to black

        self.ln(2)  # Add space after the vulnerability box

    def add_remediation_section(self, remediation_list):
        """Add a section with step-by-step fix instructions."""
        if not remediation_list:  # If no remediation advice, skip this
            return

        self.ln(5)  # Add space before remediation section
        self.set_font('Arial', 'B', 11)    # Use bold font
        self.set_text_color(25, 135, 84)   # Set text to green (positive action)
        self.cell(0, 8, self.sanitize_text("[ACTION] Recommended Remediation Steps:"), 0, 1, 'L')
        self.set_text_color(0, 0, 0)       # Reset text to black

        self.set_font('Arial', '', 9)      # Use regular, small font for steps
        for i, step in enumerate(remediation_list, 1):  # Number each step (1, 2, 3...)
            # Sanitize and break long text into multiple lines
            step = self.sanitize_text(step)
            wrapped_step = textwrap.fill(f"{i}. {step}", width=85)
            for line in wrapped_step.split('\n'):  # Add each line
                prefix = "   " if not line.startswith(f"{i}.") else ""  # Indent continuation lines
                self.cell(0, 5, self.sanitize_text(f"{prefix}{line}"), 0, 1, 'L')
        self.ln(3)  # Add space after remediation section

    def add_priority_indicator(self, rank, score, explanations):
        """Add a priority indicator box showing how urgent this issue is."""
        # Determine color based on priority score
        if score >= 200:           # Extremely urgent
            color = (139, 0, 0)    # Dark red
            priority_text = "CRITICAL PRIORITY"
        elif score >= 100:         # High priority
            color = (220, 53, 69)  # Red
            priority_text = "HIGH PRIORITY"
        elif score >= 50:          # Medium priority
            color = (255, 193, 7)  # Orange
            priority_text = "MEDIUM PRIORITY"
        else:                      # Lower priority
            color = (40, 167, 69)  # Green
            priority_text = "LOW PRIORITY"

        self.ln(3)  # Add space before priority box

        # Priority header with colored background
        self.set_fill_color(*color)  # Set background color based on urgency
        self.set_font('Arial', 'B', 11)  # Bold font
        self.set_text_color(255, 255, 255)  # White text for contrast
        self.cell(0, 8, self.sanitize_text(f"  REMEDIATION RANK #{rank} - {priority_text} (Score: {score})"), 0, 1, 'L', fill=True)
        self.set_text_color(0, 0, 0)  # Reset text to black

        # Add explanations
        if explanations:  # If we have reasons for this priority
            self.set_font('Arial', 'I', 9)  # Italic, smaller font
            for explanation in explanations:  # Add each reason
                # Use simple dash instead of bullet character for PDF compatibility
                explanation = self.sanitize_text(explanation)
                wrapped_explanation = textwrap.fill(f"- {explanation}", width=90)
                for line in wrapped_explanation.split('\n'):  # Handle long explanations
                    prefix = "  " if not line.startswith("-") else ""
                    self.cell(0, 5, self.sanitize_text(f"{prefix}{line}"), 0, 1, 'L')

        self.ln(2)  # Add space after priority box


def generate_pdf_report(results, filename):
    """
    This function takes all our scan results and creates a nice PDF report.
    Think of it like taking notes and turning them into a professional presentation.
    """
    pdf = VulnReportPDF()  # Create our PDF report object

    # Create title page
    pdf.add_page()         # Start a new page
    pdf.set_font("Arial", "B", 20)  # Use big, bold font for title
    pdf.ln(30)             # Move down from top of page
    pdf.cell(0, 15, pdf.sanitize_text("Vulnerability Scan Report"), ln=True, align="C")  # Add centered title

    pdf.set_font("Arial", "", 12)  # Use regular font for date
    pdf.ln(20)             # Add more space
    # Add the current date and time
    pdf.cell(0, 8, pdf.sanitize_text(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"), ln=True, align="C")

    # Add prepared by section
    pdf.ln(15)             # Add more space
    pdf.set_font("Arial", "B", 14)  # Use bold font
    pdf.cell(0, 8, pdf.sanitize_text("Prepared by:"), ln=True, align="C")
    pdf.set_font("Arial", "", 12)  # Use regular font
    pdf.cell(0, 8, pdf.sanitize_text("Sufrizan Dawing"), ln=True, align="C")
    pdf.set_font("Arial", "I", 10)  # Use italic font
    pdf.cell(0, 8, pdf.sanitize_text("Aspiring Cybersecurity Analyst"), ln=True, align="C")

    # Create Executive Summary page with proper priority rankings
    pdf.add_page()         # Start a new page
    pdf.chapter_title("Executive Summary")  # Add section title

    # Calculate summary statistics from our scan results
    total_hosts = len(results)  # How many computers/websites we scanned
    total_ports = sum(len(ports) for ports in results.values())  # Total open ports found
    # Count total vulnerabilities across all hosts and ports
    total_vulns = sum(len([v for port in ports for v in port.get('vulnerabilities', [])])
                     for ports in results.values())

    # Count vulnerabilities by severity
    critical_vulns = 0
    high_vulns = 0
    medium_vulns = 0
    low_vulns = 0

    all_ports = []  # Collect all ports for priority ranking

    for host, ports in results.items():
        for port in ports:
            all_ports.append((host, port))  # Store host and port info together

            # Count vulnerabilities by severity
            for vuln in port.get('vulnerabilities', []):
                cvss_score = vuln.get('cvss_score', 'N/A')
                if cvss_score != 'N/A':
                    try:
                        score = float(cvss_score)
                        if score >= 9.0:
                            critical_vulns += 1
                        elif score >= 7.0:
                            high_vulns += 1
                        elif score >= 4.0:
                            medium_vulns += 1
                        else:
                            low_vulns += 1
                    except (ValueError, TypeError):
                        pass

    # Sort ports by priority score (highest first)
    all_ports.sort(key=lambda x: x[1].get('priority_score', 0), reverse=True)

    # Add the summary statistics to the report with proper spacing
    pdf.add_key_value("Scanned Hosts", total_hosts, 60)     # Number of hosts scanned
    pdf.add_key_value("Total Open Ports", total_ports, 60)  # Number of open ports found
    pdf.add_key_value("Total Vulnerabilities Found", total_vulns, 60)  # Number of vulnerabilities found

    # Add vulnerability breakdown by severity
    if total_vulns > 0:
        pdf.ln(5)
        pdf.section_title("Vulnerability Severity Breakdown")
        if critical_vulns > 0:
            pdf.add_key_value("Critical (CVSS 9.0-10.0)", critical_vulns, 60)
        if high_vulns > 0:
            pdf.add_key_value("High (CVSS 7.0-8.9)", high_vulns, 60)
        if medium_vulns > 0:
            pdf.add_key_value("Medium (CVSS 4.0-6.9)", medium_vulns, 60)
        if low_vulns > 0:
            pdf.add_key_value("Low (CVSS 0.1-3.9)", low_vulns, 60)

    # Add Top Priority Issues section
    pdf.ln(5)
    pdf.section_title("Top Priority Remediation Items")

    if all_ports:
        top_priorities = all_ports[:5]  # Show top 5 highest priority items

        for i, (host, port) in enumerate(top_priorities, 1):
            priority_score = port.get('priority_score', 0)
            priority_explanations = port.get('priority_explanations', [])

            if priority_score > 0:  # Only show items with actual priority
                pdf.ln(3)
                service_info = f"{host}:{port['port']} ({port['service']})"
                if port.get('product'):
                    service_info += f" - {port['product']}"
                if port.get('version'):
                    service_info += f" {port['version']}"

                pdf.add_priority_indicator(i, priority_score, priority_explanations)
                pdf.add_key_value("Service", service_info, 60)

                # Show vulnerability count for this service
                vuln_count = len(port.get('vulnerabilities', []))
                if vuln_count > 0:
                    pdf.add_key_value("Vulnerabilities", vuln_count, 60)
    else:
        pdf.set_font('Arial', 'I', 10)
        pdf.cell(0, 6, pdf.sanitize_text("No priority issues identified."), 0, 1, 'L')

    # Risk Assessment Summary
    pdf.ln(5)
    pdf.section_title("Risk Assessment Summary")

    if critical_vulns > 0 or high_vulns > 0:
        pdf.set_font('Arial', 'B', 10)
        pdf.set_text_color(220, 53, 69)  # Red text
        pdf.cell(0, 6, pdf.sanitize_text("HIGH RISK: Critical or high severity vulnerabilities detected"), 0, 1, 'L')
        pdf.set_text_color(0, 0, 0)
        pdf.set_font('Arial', '', 9)
        pdf.cell(0, 5, pdf.sanitize_text("Immediate action required to address security vulnerabilities."), 0, 1, 'L')
    elif medium_vulns > 0:
        pdf.set_font('Arial', 'B', 10)
        pdf.set_text_color(255, 193, 7)  # Orange text
        pdf.cell(0, 6, pdf.sanitize_text("MEDIUM RISK: Medium severity vulnerabilities detected"), 0, 1, 'L')
        pdf.set_text_color(0, 0, 0)
        pdf.set_font('Arial', '', 9)
        pdf.cell(0, 5, pdf.sanitize_text("Plan remediation activities within reasonable timeframe."), 0, 1, 'L')
    elif total_vulns > 0:
        pdf.set_font('Arial', 'B', 10)
        pdf.set_text_color(40, 167, 69)  # Green text
        pdf.cell(0, 6, pdf.sanitize_text("LOW RISK: Only low severity vulnerabilities detected"), 0, 1, 'L')
        pdf.set_text_color(0, 0, 0)
        pdf.set_font('Arial', '', 9)
        pdf.cell(0, 5, pdf.sanitize_text("Monitor and address during regular maintenance windows."), 0, 1, 'L')
    else:
        pdf.set_font('Arial', 'B', 10)
        pdf.set_text_color(40, 167, 69)  # Green text
        pdf.cell(0, 6, pdf.sanitize_text("GOOD: No known vulnerabilities detected"), 0, 1, 'L')
        pdf.set_text_color(0, 0, 0)
        pdf.set_font('Arial', '', 9)
        pdf.cell(0, 5, pdf.sanitize_text("Continue regular security monitoring and updates."), 0, 1, 'L')

    # Create detailed results for each host
    for host, ports in results.items():  # Go through each computer/website we scanned
        pdf.add_page()      # Start a new page for each host
        pdf.chapter_title(f"Host: {host}")  # Add host name as title

        if not ports:  # If no open ports found on this host
            pdf.set_font('Arial', 'I', 11)  # Use italic font
            pdf.cell(0, 8, pdf.sanitize_text("No open ports found on this host."), 0, 1, 'L')
            continue  # Move to next host

        # Sort ports by priority for this host
        sorted_ports = sorted(ports, key=lambda x: x.get('priority_score', 0), reverse=True)

        # Go through each open port on this host (in priority order)
        for rank, port_data in enumerate(sorted_ports, 1):
            # Create a title for this port (like "Port 80/TCP - HTTP")
            port_info = f"Port {port_data['port']}/{port_data['protocol'].upper()}"
            if port_data.get('service'):  # If we know what service is running
                port_info += f" - {port_data['service'].title()}"  # Add service name

            pdf.section_title(port_info)  # Add the port title

            # Add priority information
            priority_score = port_data.get('priority_score', 0)
            priority_explanations = port_data.get('priority_explanations', [])
            if priority_score > 0:
                pdf.add_priority_indicator(rank, priority_score, priority_explanations)

            # Add service details
            if port_data.get('product'):   # If we identified the software
                pdf.add_key_value("Product", port_data['product'], 60)
            if port_data.get('version'):   # If we identified the version
                pdf.add_key_value("Version", port_data['version'], 60)
            if port_data.get('extrainfo'): # If we have extra information
                pdf.add_key_value("Extra Info", port_data['extrainfo'], 60)
            pdf.add_key_value("State", port_data['state'].upper(), 60)  # Port status (OPEN/CLOSED)

            # Add vulnerability information
            vulnerabilities = port_data.get("vulnerabilities", [])  # Get list of vulnerabilities
            if vulnerabilities:  # If we found vulnerabilities
                pdf.ln(5)  # Add space
                pdf.set_font('Arial', 'B', 11)    # Use bold font
                pdf.set_text_color(220, 53, 69)   # Set text to red (danger)
                pdf.cell(0, 8, pdf.sanitize_text(f"[!] {len(vulnerabilities)} Vulnerabilities Found:"), 0, 1, 'L')
                pdf.set_text_color(0, 0, 0)       # Reset text to black

                # Add each vulnerability with color-coded severity
                for vuln in vulnerabilities:
                    pdf.add_vulnerability_box(vuln)
            else:  # If no vulnerabilities found
                pdf.ln(3)  # Add space
                pdf.set_font('Arial', 'I', 10)    # Use italic font
                pdf.set_text_color(76, 175, 80)   # Set text to green (safe)
                pdf.cell(0, 6, pdf.sanitize_text("[OK] No known vulnerabilities found for this service version."), 0, 1, 'L')
                pdf.set_text_color(0, 0, 0)       # Reset text to black

            # Add remediation advice (how to fix problems)
            remediation = port_data.get("remediation", [])  # Get list of fix recommendations
            if remediation:  # If we have recommendations
                pdf.add_remediation_section(remediation)  # Add them to the report

            pdf.ln(8)  # Add space between different ports

    # Save the PDF file
    pdf.output(filename)  # Write the PDF to disk
    print(f"✅ Scan complete. Professional report saved as {filename}")  # Tell user we're done

def generate_csv_report(results, filename):
    """
    Generates a CSV report of scan results, useful for Power BI visualization.
    Each row represents a unique (Host, Port, Vulnerability) combination.
    If a port has no vulnerabilities, it still gets a row.
    """
    fieldnames = [
        "Host",
        "Port",
        "Protocol",
        "Service",
        "Product",
        "Version",
        "State",
        "Priority Score",
        "Priority Explanations",
        "Remediation Advice", # This will be per-port advice
        "CVE ID",
        "CVE Description",
        "CVSS Score",
        "CVE URL"
    ]

    try:
        with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()

            for host, ports_data in results.items():
                for port_info in ports_data:
                    base_row = {
                        "Host": host,
                        "Port": port_info.get("port", ""),
                        "Protocol": port_info.get("protocol", ""),
                        "Service": port_info.get("service", ""),
                        "Product": port_info.get("product", ""),
                        "Version": port_info.get("version", ""),
                        "State": port_info.get("state", ""),
                        "Priority Score": port_info.get("priority_score", 0),
                        "Priority Explanations": "; ".join(port_info.get("priority_explanations", [])),
                        "Remediation Advice": "; ".join(port_info.get("remediation", [])),
                    }

                    vulnerabilities = port_info.get("vulnerabilities", [])

                    if vulnerabilities:
                        for vuln in vulnerabilities:
                            row = base_row.copy()
                            row["CVE ID"] = vuln.get("id", "")
                            row["CVE Description"] = vuln.get("description", "")
                            row["CVSS Score"] = vuln.get("cvss_score", "N/A")
                            row["CVE URL"] = vuln.get("url", "")
                            writer.writerow(row)
                    else:
                        # If no specific vulnerabilities, still report the port/service
                        row = base_row.copy()
                        row["CVE ID"] = "N/A"
                        row["CVE Description"] = "No specific CVEs found for this version."
                        row["CVSS Score"] = "N/A"
                        row["CVE URL"] = "N/A"
                        writer.writerow(row)
        print(f"✅ CSV report saved as {filename}")
    except IOError as e:
        print(f"❌ Error writing CSV file {filename}: {e}")
    except Exception as e:
        print(f"❌ An unexpected error occurred during CSV generation: {e}")


# --- Main execution block (this runs when you start the program) ---
if __name__ == "__main__":  # This only runs if you start this file directly
    # Set up command line argument parsing (so you can type commands like "python scanner.py -t google.com")
    parser = argparse.ArgumentParser(description="Automated Vulnerability Scanner with Clean PDF Reports.")
    parser.add_argument("-t", "--target", required=True, help="Target IP address, hostname, or subnet.")  # Required: what to scan
    parser.add_argument("-o", "--pdf-output", default="vulnerability_report.pdf", help="Output filename for the PDF report.")  # Optional: PDF report name
    parser.add_argument("-c", "--csv-output", default=None, help="Output filename for the CSV report. If not specified, no CSV report will be generated.") # NEW: Optional CSV report name

    args = parser.parse_args()  # Read the command line arguments

    print(f"🔍 Starting vulnerability scan for {args.target}...")  # Tell user what we're doing
    all_results = run_nmap_scan(args.target)  # Do the actual scanning
    if all_results:  # If we got some results
        # Generate PDF report
        generate_pdf_report(all_results, args.pdf_output)

        # Generate CSV report if requested
        if args.csv_output:
            generate_csv_report(all_results, args.csv_output)
        else:
            print("ℹ️ CSV report generation skipped (no --csv-output specified).")
    else:  # If no results
        print("❌ No results to generate reports from. Please check your target and try again.")