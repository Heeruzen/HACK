### Methodology

The penetration test was conducted using the Heeruzen framework, employing an automated workflow that included:
- **Reconnaissance:** OSINT gathering, passive scanning.
- **Scanning:** Initial active scanning (Nmap), service enumeration, vulnerability scanning (Nuclei), web application scanning (Gobuster, Nikto).
- **Exploitation:** Automated attempts based on identified vulnerabilities.
- **Privilege Escalation:** Attempts to elevate privileges on compromised systems.
- **Lateral Movement:** Exploration of the network to identify and compromise additional systems.
- **Data Exfiltration:** Transfer of identified sensitive data.
- **Reporting:** Automated generation of findings.
