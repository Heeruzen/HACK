# heeruzen/modules/recon/osint.py
from core.orchestrator import BaseModule
from utils.logger import logger
from utils.helpers import run_command, get_tool_path, get_engagement_data_path, ensure_dir_exists
import os
import json # For potential JSON output parsing
import ipaddress

class ReconModule(BaseModule):
    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "recon"
        # Tools and their commands. AI can dynamically adjust these.
        self.osint_tools = {
            "subfinder": {"cmd": "subfinder -d {target} -silent", "enabled": True, "output_parser": self.parse_subfinder},
            "amass": {"cmd": "amass enum -d {target} -silent", "enabled": True, "output_parser": self.parse_amass},     
            "dnsrecon": {"cmd": "dnsrecon -d {target} -t std", "enabled": True, "output_parser": self.parse_dnsrecon},  
        }
        self.passive_scan_tools = {
            "whatweb": {"cmd": "whatweb {target}", "enabled": True, "output_parser": self.parse_whatweb},
            "nikto": {"cmd": "nikto -h {target}", "enabled": False, "output_parser": self.parse_nikto}, # More active, might move to scan
        }
        self.engagement_dir = None

    def run(self, target: str, engagement_data: dict):
        self.target = target
        self.engagement = engagement_data
        self.engagement_dir = get_engagement_data_path(self.engagement['name'])
        ensure_dir_exists(self.engagement_dir)
        logger.info(f"Running OSINT and Passive Reconnaissance for {target}...")

        discovered_domains = set()
        discovered_ips = set()
        technologies = []
        is_ip_target = self._is_ip(target)

        # --- OSINT Phase ---
        logger.info("Starting OSINT gathering...")
        for tool_name, tool_info in self.osint_tools.items():
            if not tool_info.get("enabled"): continue

            # Subdomain-focused tools are pointless (and noisy) against raw IPs
            if is_ip_target and tool_name in {"subfinder", "amass", "dnsrecon"}:
                logger.info(f"Skipping {tool_name} for IP target {target}.")
                continue

            tool_path = get_tool_path(tool_name)
            if not tool_path:
                logger.warning(f"Tool '{tool_name}' not found. Skipping OSINT phase for this tool.")
                continue

            command = tool_info["cmd"].format(target=target)
            stdout, stderr = self.execute_command(command, target_dir=self.engagement_dir)

            if stdout:
                logger.debug(f"Output from {tool_name}:\n{stdout[:200]}...") # Log snippet
                parser = tool_info.get("output_parser") or (self.parse_whatweb if tool_name == "whatweb" else None)
                if parser:
                    parsed_data = parser(stdout)
                    if parsed_data:
                        if 'domains' in parsed_data: discovered_domains.update(parsed_data['domains'])
                        if 'ips' in parsed_data: discovered_ips.update(parsed_data['ips'])
                        if 'findings' in parsed_data: # For findings logged directly by parser
                            for finding in parsed_data['findings']:
                                self.log_finding(**finding)
                else:
                    logger.warning(f"No output parser defined for {tool_name}.")

            if stderr:
                logger.debug(f"Stderr from {tool_name}:\n{stderr[:200]}...")

        # --- Passive Scanning Phase ---
        logger.info("Starting Passive Scanning...")
        for tool_name, tool_info in self.passive_scan_tools.items():
            if not tool_info.get("enabled"): continue

            tool_path = get_tool_path(tool_name)
            if not tool_path:
                logger.warning(f"Tool '{tool_name}' not found. Skipping passive scan phase for this tool.")
                continue

            scan_target = target # For web scanners, target is usually the main domain/IP
            command = tool_info["cmd"].format(target=scan_target)
            stdout, stderr = self.execute_command(command, target_dir=self.engagement_dir)

            if stdout:
                logger.debug(f"Output from {tool_name}:\n{stdout[:200]}...")
                parser = tool_info.get("output_parser")
                if parser:
                    parsed_data = parser(stdout)
                    if parsed_data:
                        if 'technologies' in parsed_data: technologies.extend(parsed_data['technologies'])
                        if 'findings' in parsed_data:
                            for finding in parsed_data['findings']:
                                self.log_finding(**finding)
            else:
                logger.warning(f"No output parser defined for {tool_name}.")
            if stderr:
                logger.debug(f"Stderr from {tool_name}:\n{stderr[:200]}...")

        # Consolidate findings
        if discovered_domains:
            self.log_finding(title="OSINT: Discovered Domains", description=f"Found {len(discovered_domains)} potential domains.", details={"domains": list(discovered_domains)})
        if discovered_ips:
            self.log_finding(title="OSINT: Discovered IP Addresses", description=f"Found {len(discovered_ips)} potential IP addresses.", details={"ips": list(discovered_ips)})
        if technologies:
            self.log_finding(title="Passive Scan: Identified Technologies", description=f"Found {len(technologies)} technologies.", details={"technologies": technologies})

        # AI analysis of recon findings
        current_state = {'current_module': self.module_name}
        self.ai_engine.analyze_findings(self.data_manager.get_current_findings(), current_state)

        logger.success(f"Reconnaissance phase completed for {target}.")

    def _is_ip(self, value: str) -> bool:
        """Returns True if the target string is an IP address."""
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False

    # --- Output Parsers ---
    def parse_subfinder(self, output: str) -> dict:
        domains = set()
        for line in output.splitlines():
            if line.strip() and '.' in line: domains.add(line.strip())
        return {"domains": list(domains)}

    def parse_amass(self, output: str) -> dict:
        domains = set()
        for line in output.splitlines():
            if line.strip() and '.' in line: domains.add(line.strip())
        return {"domains": list(domains)}

    def parse_dnsrecon(self, output: str) -> dict:
        domains = set()
        ips = set()
        findings = []
        # Basic parsing for dnsrecon output - requires more robust logic
        # Example line: 'example.com.              IN      A       1.2.3.4'
        for line in output.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] in ['A', 'AAAA']:
                domain = parts[0].rstrip('.')
                ip = parts[2]
                if '.' in domain: domains.add(domain)
                if '.' in ip: ips.add(ip)

        if domains: findings.append({"title": "DNS Recon: Discovered Domains", "description": "Found domains via DNS Recon.", "severity": "info", "details": {"domains": list(domains)}})
        if ips: findings.append({"title": "DNS Recon: Discovered IPs", "description": "Found IP addresses via DNS Recon.", "severity": "info", "details": {"ips": list(ips)}})
        return {"findings": findings}

    def parse_whatweb(self, output: str) -> dict:
        technologies = []
        findings = []
        # Example output lines:
        # 'http://target.com/ [200 OK]'
        # 'Apache/2.4.41 (Ubuntu)'
        # 'PHP/7.4.3-4ubuntu2.1'

        target_url = None
        for line in output.splitlines():
            line = line.strip()
            if line.startswith('http://') or line.startswith('https://'):
                target_url = line.split(' ')[0] # Get the URL part
            elif line and "whatweb" not in line.lower(): # Avoid header/footer lines
                tech_info = line.split(maxsplit=1)
                if len(tech_info) > 0:
                    tech_name = tech_info[0]
                    tech_version = tech_info[1] if len(tech_info) > 1 else "N/A"
                    technologies.append({"name": tech_name, "version": tech_version, "source_target": target_url})      

        if technologies:
            findings.append({"title": "Passive Scan: Identified Technologies", "description": "Identified technologies using WhatWeb.", "severity": "info", "details": {"technologies": technologies, "target_url": target_url}})
        return {"findings": findings}

    def parse_nikto(self, output: str) -> dict:
        # Nikto output is extensive. For simplicity, we'll just log that it ran and found *something*.
        # A real parser would extract CVEs, specific vulnerabilities, etc.
        findings = []
        if "Server:" in output or "Vulnerable." in output or "GET" in output: # Heuristic for findings
             findings.append({
                "title": "Passive Scan: Nikto Scan Results",
                "description": "Nikto scan completed. See logs for details.",
                "severity": "info", # Severity would be determined by Nikto's findings
                "details": {"tool": "nikto", "output_snippet": output[:200]} # Log snippet
            })
        return {"findings": findings}
