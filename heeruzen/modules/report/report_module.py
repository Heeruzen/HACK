# heeruzen/modules/report/report_module.py

from core.orchestrator import BaseModule
from utils.logger import logger
from modules.report.report_generator import ReportGeneratorModule


class ReportModule(BaseModule):
    """
    Wrapper around the report generator to fit the orchestrator interface.
    """

    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "report"
        self.report_generator = ReportGeneratorModule(data_manager, ai_engine, plugin_manager)

    def run(self, target: str, engagement_data: dict):
        self.target = target
        self.engagement = engagement_data
        logger.info(f"REPORT module activated for engagement: {engagement_data.get('name')}")

        self.report_generator.run(target, engagement_data)

        logger.success("Report generation module completed.")
