# heeruzen/modules/move/move_module.py

from core.orchestrator import BaseModule
from utils.logger import logger
from modules.move.lateral_movement import LateralMovementModule


class MoveModule(BaseModule):
    """
    Orchestrates lateral movement using the LateralMovementModule.
    """

    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "move"
        self.lateral = LateralMovementModule(data_manager, ai_engine, plugin_manager)

    def run(self, target: str, engagement_data: dict):
        self.target = target
        self.engagement = engagement_data
        logger.info(f"MOVE module activated for target: {target}")

        self.lateral.run(target, engagement_data)

        logger.success(f"Lateral movement phase completed for {target}.")
