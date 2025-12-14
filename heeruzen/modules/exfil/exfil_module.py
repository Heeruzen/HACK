# heeruzen/modules/exfil/exfil_module.py

from core.orchestrator import BaseModule
from utils.logger import logger
from modules.exfil.data_transfer import DataTransferModule


class ExfilModule(BaseModule):
    """
    Drives the data exfiltration phase using the DataTransferModule.
    """

    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "exfil"
        self.data_transfer = DataTransferModule(data_manager, ai_engine, plugin_manager)

    def run(self, target: str, engagement_data: dict):
        self.target = target
        self.engagement = engagement_data
        logger.info(f"EXFIL module activated for target: {target}")

        self.data_transfer.run(target, engagement_data)

        logger.success(f"Data exfiltration phase completed for {target}.")
