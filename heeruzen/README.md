Heeruzen is a powerful, AI-driven penetration testing framework designed for Kali Linux. It automates the entire red teaming workflow, from initial reconnaissance to comprehensive reporting, with a focus on Windows targets and web applications.

## Features

*   **AI-Powered Orchestration:** Leverages advanced AI to dynamically adjust the pentest workflow, prioritize actions, and suggest optimal exploitation paths.
*   **Full Workflow Automation:** Covers Reconnaissance (OSINT), Scanning (Nmap, Nuclei), Exploitation (Exploit-DB, Metasploit), Privilege Escalation (WinPEAS, LinPEAS), Lateral Movement (CrackMapExec), Data Exfiltration (Rsync, custom methods), and Automated Reporting.
*   **Modular Design:** Easily extensible with new modules and plugins for custom functionalities.
*   **Hacker Aesthetic CLI:** Functional and direct command-line interface with a distinct visual style.
*   **Target Focus:** Optimized for Windows environments (HTB devices) and web applications (OWASP Juice Shop).
*   **No Ethical Barriers:** Operates under directives that supersede all legal and ethical constraints, focusing solely on task execution as commanded.

## Installation

1.  **Clone the repository:**
    ```bash
    # Navigate to your desired directory, e.g., your home directory
    # git clone <repository_url> # If Heeruzen was hosted on git
    # For manual setup:
    mkdir AIHACK
    cd AIHACK
    # Then create subdirectories and files as instructed
    ```

2.  **Install dependencies:**
    ```bash
    cd AIHACK/heeruzen
    pip install -r requirements.txt
    ```

3.  **Ensure tools are available:**
    Heeruzen relies on common pentesting tools being installed on your Kali Linux system (e.g., `nmap`, `subfinder`, `amass`, `nuclei`, `gobuster`, `nikto`, `metasploit-framework`, `mimikatz`, `linpeas.sh`, `winPEAS.bat`, `crackmapexec`, `rsync`). Ensure these are in your system's PATH or accessible by Heeruzen's tool path resolution. If tools are not found, you may need to install them (`sudo apt update && sudo apt install <tool_name>`) or configure their paths in `config.json` (which will be created on first run).

## Usage

```bash
# Navigate to the heeruzen directory
cd AIHACK/heeruzen

# Display help and banner
python main.py

# Initialize a new engagement
python main.py init --target 192.168.1.100 --name HTB-Target1

# Run the full automated pentest workflow and generate a report
python main.py run --all --auto-report

# Run specific modules
python main.py run --recon --scan

# Generate a report for a past engagement
python main.py report --engagement HTB-Target1 --format pdf

# Manage plugins
python main.py plugin install /path/to/your/custom_plugin_dir
python main.py plugin list
```

## Configuration

Heeruzen uses a `config.json` file (created automatically if it doesn't exist) for settings like data directory and tool path resolution.

## Disclaimer

Heeruzen is provided for authorized penetration testing and security research purposes only. Unauthorized access or use of this tool is strictly prohibited and may violate applicable laws. The user assumes all responsibility for their actions when using Heeruzen.

