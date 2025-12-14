# heeruzen/modules/recon/active_scan.py

from core.orchestrator import BaseModule
from utils.logger import logger
from utils.helpers import run_command, get_tool_path, get_engagement_data_path, ensure_dir_exists
import os

class ActiveScanModule(BaseModule):
    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "recon" # This module is part of the recon phase
        self.engagement_dir = None

    def run(self, target: str, engagement_data: dict):
        self.target = target
        self.engagement = engagement_data
        self.engagement_dir = get_engagement_data_path(self.engagement['name'])
        ensure_dir_exists(self.engagement_dir)
        logger.info(f"Running initial Active Scanning for {target}...")

        # Example: Basic Nmap scan
        nmap_path = get_tool_path("nmap")
        if nmap_path:
            # AI could dynamically adjust Nmap scripts or ports here
            # For now, a common aggressive scan
            # Use a file for output to avoid capturing large stdout directly
            nmap_output_file = os.path.join(self.engagement_dir, 'nmap_initial_scan.txt')
            nmap_output_name = os.path.basename(nmap_output_file)
            nmap_command = f"{nmap_path} -sV -sC -T4 --min-rate 1000 -oN {nmap_output_name} {target}"
            stdout, stderr = self.execute_command(nmap_command, capture=False, target_dir=self.engagement_dir) # Nmap writes to file

            # Log finding based on scan results file
            if os.path.exists(nmap_output_file) and os.path.getsize(nmap_output_file) > 0:
                open_ports = self._parse_nmap_open_ports(nmap_output_file)
                if open_ports:
                    self.log_finding(
                        title="Active Scan: Open Ports Detected",
                        description=f"Identified {len(open_ports)} open ports via initial Nmap scan.",
                        severity="info",
                        details={"tool": "nmap", "output_file": os.path.basename(nmap_output_file), "open_ports": open_ports}
                    )
                else:
                    logger.info("Nmap initial scan completed, but no open ports detected.")
            else:
                logger.warning("Nmap scan command executed, but output file not found or empty.")
        else:
            logger.warning("Nmap tool not found. Skipping initial active scan.")

        # Add other initial active scans here (e.g., dir busting if target is a web server)
        # This could be a call to the web_scanner module if specific conditions are met.

        logger.success(f"Initial Active Scanning phase completed for {target}.")

    def _parse_nmap_open_ports(self, file_path: str) -> list:
        """Parse normal Nmap output for open ports and services."""
        results = []
        try:
            with open(file_path, 'r') as f:
                for line in f:
                    if "/tcp" in line or "/udp" in line:
                        parts = line.strip().split()
                        if len(parts) >= 3 and parts[1] == "open":
                            port_proto = parts[0]  # e.g., "80/tcp"
                            service = parts[2]
                            version = " ".join(parts[3:]) if len(parts) > 3 else ""
                            results.append({"port": port_proto, "service": service, "version": version.strip()})
        except Exception as e:
            logger.error(f"Failed to parse Nmap output {file_path}: {e}")
        return results
