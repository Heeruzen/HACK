# heeruzen/modules/scan/scan_module.py

from core.orchestrator import BaseModule
from utils.logger import logger
from modules.scan.port_scanner import PortScannerModule
from modules.scan.service_scanner import ServiceScannerModule
from modules.scan.vuln_scanner import VulnScannerModule
from modules.scan.web_scanner import WebScannerModule


class ScanModule(BaseModule):
    """
    Wrapper module that coordinates the individual scan phases:
    port scanning -> service-specific enumeration -> vuln scanning -> web scans.
    """

    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "scan"
        self.port_scanner = PortScannerModule(data_manager, ai_engine, plugin_manager)
        self.service_scanner = ServiceScannerModule(data_manager, ai_engine, plugin_manager)
        self.vuln_scanner = VulnScannerModule(data_manager, ai_engine, plugin_manager)
        self.web_scanner = WebScannerModule(data_manager, ai_engine, plugin_manager)

    def run(self, target: str, engagement_data: dict):
        self.target = target
        self.engagement = engagement_data
        logger.info(f"SCAN module activated for target: {target}")

        # Baseline port scan
        self.port_scanner.run(target, engagement_data)

        # Service-specific enumeration based on Nmap output
        self.service_scanner.run(target, engagement_data)

        # Template-based vuln scanning
        self.vuln_scanner.run(target, engagement_data)

        # Web-focused scanning if applicable
        self.web_scanner.run(target, engagement_data)

        logger.success(f"Scanning phases completed for {target}.")
