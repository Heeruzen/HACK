# heeruzen/modules/scan/port_scanner.py

from core.orchestrator import BaseModule
from utils.logger import logger
from utils.helpers import run_command, get_tool_path, get_engagement_data_path, ensure_dir_exists
import os

class PortScannerModule(BaseModule):
    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "scan" # This module is part of the broader 'scan' phase
        self.engagement_dir = None

    def run(self, target: str, engagement_data: dict):
        self.target = target
        self.engagement = engagement_data
        self.engagement_dir = get_engagement_data_path(self.engagement['name'])
        ensure_dir_exists(self.engagement_dir)
        logger.info(f"Running Port Scanning for {target}...")

        # AI would determine scan intensity, ports to scan, and scripts to run
        # For now, a default aggressive scan if not already done by recon/active_scan

        nmap_path = get_tool_path("nmap")
        if not nmap_path:
            logger.warning("Nmap tool not found. Cannot perform port scanning.")
            return

        # Check if a scan already exists from recon/active_scan
        scan_file = os.path.join(self.engagement_dir, 'nmap_initial_scan.txt')
        if os.path.exists(scan_file) and os.path.getsize(scan_file) > 0:
            logger.info("Initial Nmap scan results already exist. Analyzing existing data.")
            # AI analysis of existing scan results would happen here
            # For now, we just acknowledge it.
            return

        # If no scan exists, perform one
        logger.info("Performing detailed port scan...")
        # Example command: Intense scan with service version detection and default scripts
        detailed_scan_file = os.path.join(self.engagement_dir, 'nmap_detailed_scan.txt')
        detailed_scan_name = os.path.basename(detailed_scan_file)
        nmap_command = f"{nmap_path} -sV -sC -p- -T4 --min-rate 1000 -oN {detailed_scan_name} {target}"
        stdout, stderr = self.execute_command(nmap_command, capture=False, target_dir=self.engagement_dir)

        if os.path.exists(detailed_scan_file) and os.path.getsize(detailed_scan_file) > 0:
            open_ports = self._parse_nmap_open_ports(detailed_scan_file)
            if open_ports:
                self.log_finding(
                    title="Port Scan: Open Ports Detected",
                    description=f"Identified {len(open_ports)} open ports via Nmap.",
                    severity="info",
                    details={"tool": "nmap", "output_file": os.path.basename(detailed_scan_file), "open_ports": open_ports}
                )
            else:
                logger.info("Nmap detailed scan completed, but no open ports detected.")
        else:
            logger.error("Nmap detailed scan command executed, but output file not found or empty.")

        logger.success(f"Port Scanning phase completed for {target}.")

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
