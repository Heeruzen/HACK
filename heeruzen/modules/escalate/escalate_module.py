# heeruzen/modules/escalate/escalate_module.py

from core.orchestrator import BaseModule
from utils.logger import logger
from modules.escalate.win_escalation import WinEscalationModule
from modules.escalate.lin_escalation import LinEscalationModule
from modules.escalate.cred_dump import CredDumpModule


class EscalateModule(BaseModule):
    """
    Coordinates privilege escalation for the target host (Windows/Linux)
    and performs credential harvesting to feed later stages.
    """

    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "escalate"
        self.win_escalation = WinEscalationModule(data_manager, ai_engine, plugin_manager)
        self.lin_escalation = LinEscalationModule(data_manager, ai_engine, plugin_manager)
        self.cred_dump = CredDumpModule(data_manager, ai_engine, plugin_manager)

    def run(self, target: str, engagement_data: dict):
        self.target = target
        self.engagement = engagement_data
        logger.info(f"ESCALATE module activated for target: {target}")

        os_type = engagement_data.get("os_type", "unknown").lower()

        if "win" in os_type:
            self.win_escalation.run(target, engagement_data)
        elif "lin" in os_type:
            self.lin_escalation.run(target, engagement_data)
        else:
            # Unknown OS: try both paths in a safe order
            self.win_escalation.run(target, engagement_data)
            self.lin_escalation.run(target, engagement_data)

        # Attempt credential dumping after escalation attempts
        self.cred_dump.run(target, engagement_data)

        logger.success(f"Escalation phase completed for {target}.")
