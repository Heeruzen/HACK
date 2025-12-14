# heeruzen/modules/scan/web_scanner.py

from core.orchestrator import BaseModule
from utils.logger import logger
from utils.helpers import run_command, get_tool_path, get_engagement_data_path, ensure_dir_exists
import os

class WebScannerModule(BaseModule):
    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "scan" # Part of the broader 'scan' phase
        self.engagement_dir = None

    def run(self, target: str, engagement_data: dict):
        self.target = target
        self.engagement = engagement_data
        self.engagement_dir = get_engagement_data_path(self.engagement['name'])
        ensure_dir_exists(self.engagement_dir)
        logger.info(f"Running Web Application Scanning for {target}...")

        # This module focuses on web-specific enumeration and vulnerability checks.
        # It might run after initial port scanning identifies web servers.

        # Example: Directory busting with Gobuster
        gobuster_path = get_tool_path("gobuster")
        if gobuster_path:
            logger.info("Running Gobuster for directory brute-forcing...")
            # AI could choose wordlists based on target type or discovered tech
            # Using a common wordlist for demonstration
            wordlist_path = get_tool_path("wordlists/dirbuster/dirbuster.txt") # Assuming this path exists
            if not wordlist_path:
                wordlist_path = get_tool_path("wordlists/directory-list-2.3-medium.txt") # Fallback

            if wordlist_path:
                gobuster_output_file = os.path.join(self.engagement_dir, 'gobuster_dir.txt')
                gobuster_output_name = os.path.basename(gobuster_output_file)
                gobuster_command = f"{gobuster_path} dir -u {target} -w {wordlist_path} -o {gobuster_output_name} -t 50"
                stdout, stderr = self.execute_command(gobuster_command, capture=True, target_dir=self.engagement_dir)   

                if os.path.exists(gobuster_output_file) and os.path.getsize(gobuster_output_file) > 0:
                    hits = self._parse_gobuster(gobuster_output_file)
                    if hits:
                        self.log_finding(
                            title="Web Scan: Discovered Directories/Files",
                            description=f"Gobuster found {len(hits)} candidate paths.",
                            severity="info",
                            details={"tool": "gobuster", "output_file": os.path.basename(gobuster_output_file), "paths": hits}
                        )
                    else:
                        logger.info("Gobuster output present but no valid entries parsed.")
                else:
                    logger.info("Gobuster scan completed without significant findings.")
            else:
                logger.warning("Gobuster wordlist not found. Skipping directory brute-forcing.")
        else:
            logger.warning("Gobuster tool not found. Skipping directory brute-forcing.")

        # Example: Nikto scan (can be noisy, AI might decide when to run)
        nikto_path = get_tool_path("nikto")
        if nikto_path:
            logger.info("Running Nikto for web server vulnerability scanning...")
            nikto_output_file = os.path.join(self.engagement_dir, 'nikto_scan.txt')
            nikto_output_name = os.path.basename(nikto_output_file)
            nikto_command = f"{nikto_path} -h {target} -o {nikto_output_name}"
            stdout, stderr = self.execute_command(nikto_command, capture=True, target_dir=self.engagement_dir)

            if os.path.exists(nikto_output_file) and os.path.getsize(nikto_output_file) > 0:
                self.log_finding(
                    title="Web Scan: Nikto Vulnerability Scan",
                    description="Nikto scan identified potential web server vulnerabilities.",
                    severity="medium", # Nikto can flag medium/high severity issues
                    details={"tool": "nikto", "output_file": os.path.basename(nikto_output_file)}
                )
            else:
                logger.info("Nikto scan completed without significant findings.")
        else:
            logger.warning("Nikto tool not found. Skipping Nikto web scanning.")

        # Add more web scanning tools (e.g., SQLMap integration, specific app scanners)

        logger.success(f"Web Application Scanning phase completed for {target}.")

    def _parse_gobuster(self, file_path: str) -> list:
        """Parse Gobuster output file and return discovered paths with status codes."""
        results = []
        try:
            with open(file_path, 'r') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    # Typical gobuster line: /admin (Status: 301) [Size: 0]
                    parts = line.split()
                    path = parts[0] if parts else None
                    status = None
                    size = None
                    if "Status:" in line:
                        try:
                            status = line.split("Status:")[1].split(")")[0].strip()
                        except Exception:
                            status = None
                    if "Size:" in line:
                        try:
                            size = line.split("Size:")[1].split("]")[0].strip()
                        except Exception:
                            size = None
                    if path:
                        results.append({"path": path, "status": status, "size": size})
        except Exception as e:
            logger.error(f"Failed to parse Gobuster output {file_path}: {e}")
        return results
