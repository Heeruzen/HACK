# heeruzen/modules/move/lateral_movement.py
from core.orchestrator import BaseModule
from utils.logger import logger
from utils.helpers import run_command, get_tool_path, get_engagement_data_path, ensure_dir_exists
import os

class LateralMovementModule(BaseModule):
    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "move"
        self.engagement_dir = None

    def run(self, target: str, engagement_data: dict):
        self.target = target
        self.engagement = engagement_data
        self.engagement_dir = get_engagement_data_path(self.engagement['name'])
        logger.info(f"Running Lateral Movement for {target}...")

        current_privilege = self.engagement.get('current_privilege', 'user')
        available_credentials = self.engagement.get('credentials', [])

        if current_privilege not in ['admin', 'root'] and not available_credentials:
            logger.warning("Skipping lateral movement: no elevated access or credentials available.")
            return

        # AI analyzes network context and available credentials to plan movement
        network_info = {"topology": "flat_lan"} # Simplified network context
        current_host_context = {"privilege": current_privilege, "credentials": available_credentials}

        movement_plan = self.ai_engine.plan_lateral_movement(current_host_context, network_info)

        logger.info(f"Executing AI-recommended lateral movement steps: {movement_plan}")

        logger.warning("Lateral movement requires real remote execution; skipping until a session handler is integrated.")
