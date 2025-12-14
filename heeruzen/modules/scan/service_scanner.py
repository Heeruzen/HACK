# heeruzen/modules/scan/service_scanner.py

from core.orchestrator import BaseModule
from utils.logger import logger
from utils.helpers import run_command, get_tool_path, get_engagement_data_path, ensure_dir_exists
import os

class ServiceScannerModule(BaseModule):
    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "scan" # Part of the broader 'scan' phase
        self.engagement_dir = None

    def run(self, target: str, engagement_data: dict):
        self.target = target
        self.engagement = engagement_data
        self.engagement_dir = get_engagement_data_path(self.engagement['name'])
        logger.info(f"Running Service-Specific Scanning for {target}...")

        # This module would parse the output from port_scanner (nmap_detailed_scan.txt)
        # and then run more targeted scans based on identified services.

        nmap_scan_file = os.path.join(self.engagement_dir, 'nmap_detailed_scan.txt')
        if not os.path.exists(nmap_scan_file) or os.path.getsize(nmap_scan_file) == 0:
            logger.warning("Detailed Nmap scan results not found. Skipping service-specific scanning.")
            return

        logger.info("Analyzing Nmap results for service-specific actions...")

        # Example: If SSH is found (port 22)
        if self.is_service_running(nmap_scan_file, port=22, service="ssh"):
            logger.info("SSH service detected. Considering SSH-specific enumeration or brute-force.")
            # AI would decide whether to proceed, e.g., using Hydra or SSHKeyScan
            # ssh_scan_cmd = f"hydra -L {get_tool_path('wordlists/usernames.txt')} -P {get_tool_path('wordlists/passwords.txt')} ssh://{target}"
            # self.execute_command(ssh_scan_cmd, capture=True)
            # self.log_finding(...)

        # Example: If SMB is found (port 445)
        if self.is_service_running(nmap_scan_file, port=445, service="microsoft-ds"):
            logger.info("SMB service detected. Considering SMB enumeration.")
            # AI might suggest CrackMapExec or Enum4linux-ng
            enum_cmd = f"{get_tool_path('enum4linux-ng')} {target}"
            stdout, stderr = self.execute_command(enum_cmd, capture=True, target_dir=self.engagement_dir)
            if stdout:
                self.log_finding(
                    title="Service Scan: SMB Enumeration Results",
                    description="Enum4linux-ng found potential information via SMB.",
                    severity="info",
                    details={"tool": "enum4linux-ng", "output_snippet": stdout[:200]}
                )

        # Example: If HTTP/HTTPS is found (ports 80, 443, or others)
        if self.is_service_running(nmap_scan_file, port=80) or \
           self.is_service_running(nmap_scan_file, port=443) or \
           self.is_service_running(nmap_scan_file, service="http"):
            logger.info("HTTP/HTTPS service detected. Considering web-specific scanning.")
            # This would trigger the web_scanner module or run directory brute-forcing here
            # AI might decide to run web_scanner module directly
            pass # The web_scanner module should handle this if called by orchestrator

        # Add more service-specific checks here...

        logger.success(f"Service-Specific Scanning phase completed for {target}.")

    def is_service_running(self, nmap_output_file: str, port: int = None, service: str = None) -> bool:
        """Checks if a service is running on a specific port based on Nmap output."""
        try:
            with open(nmap_output_file, 'r') as f:
                content = f.read()

            # Nmap output format for services can vary. This is a simplified check.
            # Look for lines like: "22/tcp   open  ssh     OpenSSH 8.2p1 Ubuntu 4ubuntu0.5 (Ubuntu Linux; protocol 2.0)"
            # Or for web: "80/tcp   open  http    Apache httpd 2.4.41 ((Ubuntu))"

            lines = content.splitlines()
            for line in lines:
                if "open" in line:
                    parts = line.split()
                    if len(parts) >= 3:
                        current_port_str = parts[0].split('/')[0]
                        current_service = parts[2]

                        if port and str(port) == current_port_str:
                            if service:
                                if service.lower() in current_service.lower():
                                    return True
                            else: # If only port is specified, and it's open
                                return True
                        elif service and service.lower() in current_service.lower():
                             return True
            return False
        except FileNotFoundError:
            return False
        except Exception as e:
            logger.error(f"Error parsing Nmap output: {e}")
            return False
