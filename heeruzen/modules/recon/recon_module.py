from core.orchestrator import BaseModule
from utils.logger import logger
from modules.recon.active_scan import ActiveScanModule
from modules.recon.osint import ReconModule as OSINTModule


class ReconModule(BaseModule):
    """
    Entry point for the recon phase. It orchestrates OSINT/passive recon and
    active scanning using the underlying recon submodules.
    """

    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "recon"
        self.osint_module = OSINTModule(data_manager, ai_engine, plugin_manager)
        self.active_scan_module = ActiveScanModule(data_manager, ai_engine, plugin_manager)

    def run(self, target: str, engagement_data: dict):
        self.target = target
        self.engagement = engagement_data

        logger.info(f"Recon module activated for target: {target}")

        # Passive/OSINT first to map the surface
        self.osint_module.run(target, engagement_data)

        # Follow up with active scanning to confirm and expand on OSINT results
        self.active_scan_module.run(target, engagement_data)

        logger.success(f"Reconnaissance phase completed for {target}.")
