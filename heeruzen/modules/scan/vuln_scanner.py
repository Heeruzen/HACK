# heeruzen/modules/scan/vuln_scanner.py

from core.orchestrator import BaseModule
from utils.logger import logger
from utils.helpers import run_command, get_tool_path, get_engagement_data_path, ensure_dir_exists
import os

class VulnScannerModule(BaseModule):
    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "scan" # Part of the broader 'scan' phase
        self.engagement_dir = None

    def run(self, target: str, engagement_data: dict):
        self.target = target
        self.engagement = engagement_data
        self.engagement_dir = get_engagement_data_path(self.engagement['name'])
        ensure_dir_exists(self.engagement_dir)
        logger.info(f"Running Vulnerability Scanning for {target}...")

        # Use tools like Nuclei for template-based vulnerability detection
        nuclei_path = get_tool_path("nuclei")
        if nuclei_path:
            # AI could select specific templates or scan types based on target info
            # For now, a general web scan and common templates
            logger.info("Running Nuclei for vulnerability detection...")
            # Example: Scan web targets, run common templates
            # This command might need adjustment based on target type (web vs host)
            nuclei_output_file = os.path.join(self.engagement_dir, 'nuclei_scan.txt')
            nuclei_output_name = os.path.basename(nuclei_output_file)
            nuclei_command = f"{nuclei_path} -target {target} -silent -o {nuclei_output_name}"
            stdout, stderr = self.execute_command(nuclei_command, capture=True, target_dir=self.engagement_dir)

            if os.path.exists(nuclei_output_file) and os.path.getsize(nuclei_output_file) > 0:
                with open(nuclei_output_file, 'r') as f:
                    scan_output = f.read()

                if scan_output:
                    logger.info("Nuclei found potential vulnerabilities.")
                    # Parse Nuclei output and log findings
                    # Nuclei output typically lists the vulnerability ID and target
                    for line in scan_output.splitlines():
                        if line.strip():
                            try:
                                # Basic parsing: assuming format like 'http://target.com/path - CVE-XXXX-XXXX'
                                vulns = line.split(' - ')
                                if len(vulns) > 1:
                                    vuln_title = vulns[1].strip()
                                    vuln_url = vulns[0].strip()
                                    self.log_finding(
                                        title=f"Vulnerability Found (Nuclei): {vuln_title}",
                                        description=f"Nuclei detected '{vuln_title}' on {vuln_url}.",
                                        severity="high", # Nuclei often flags critical/high
                                        details={"tool": "nuclei", "vulnerability_id": vuln_title, "target_url": vuln_url}
                                    )
                            except Exception as e:
                                logger.warning(f"Could not parse Nuclei output line: '{line}'. Error: {e}")
                else:
                    logger.info("Nuclei scan completed with no critical findings reported.")
            else:
                logger.warning("Nuclei scan command executed, but output file not found or empty.")
        else:
            logger.warning("Nuclei tool not found. Skipping vulnerability scanning.")

        logger.success(f"Vulnerability Scanning phase completed for {target}.")
