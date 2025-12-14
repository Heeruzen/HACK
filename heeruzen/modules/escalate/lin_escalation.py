# heeruzen/modules/escalate/lin_escalation.py
from core.orchestrator import BaseModule
from utils.logger import logger
from utils.helpers import run_command, get_tool_path, get_engagement_data_path, ensure_dir_exists
import os

class LinEscalationModule(BaseModule):
    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "escalate"
        self.engagement_dir = None

    def run(self, target: str, engagement_data: dict):
        self.target = target
        self.engagement = engagement_data
        self.engagement_dir = get_engagement_data_path(self.engagement['name'])
        logger.info(f"Running Linux Privilege Escalation for {target}...")

        if not self.session:
            logger.warning("No remote session available. Skipping Linux privilege escalation.")
            return

        if self.session.os_type != "linux":
            logger.warning(f"Session OS '{self.session.os_type}' is not Linux. Skipping linPEAS.")
            return

        current_privilege = self.engagement.get('current_privilege', 'user')
        if current_privilege in ['admin', 'root']:
            logger.info("Current privilege level is already elevated. Skipping escalation.")
            return

        self._run_linpeas()

    def _run_linpeas(self):
        linpeas_path = get_tool_path("linpeas.sh")
        if not linpeas_path:
            logger.warning("linpeas.sh not found locally. Skipping linPEAS execution.")
            return

        remote_path = "/tmp/linpeas.sh"
        output_local = os.path.join(self.engagement_dir, "linpeas_output.txt")
        output_remote = "/tmp/linpeas_output.txt"

        ensure_dir_exists(self.engagement_dir)

        if not self.session.upload(linpeas_path, remote_path):
            logger.error("Failed to upload linpeas.sh to target.")
            return

        self.session.run(f"chmod +x {remote_path}")
        logger.info("Executing linPEAS on target (this may take a while)...")
        out, err, code = self.session.run(f"{remote_path} | tee {output_remote}", timeout=600)

        # Fetch output locally for parsing/reporting
        if self.session.download(output_remote, output_local):
            logger.debug(f"linPEAS output downloaded to {output_local}")
        else:
            # Fallback: write captured stdout if download failed
            try:
                with open(output_local, "w", encoding="utf-8", errors="ignore") as f:
                    f.write(out)
            except Exception as e:
                logger.error(f"Could not save linPEAS output locally: {e}")

        findings = self._parse_linpeas_output(out)
        for finding in findings:
            self.log_finding(**finding)

        if self.session.is_root():
            self.engagement['current_privilege'] = 'root'
            self.data_manager.save_current_engagement()

        if not findings:
            logger.info("linPEAS completed with no parsed escalation findings.")

    def _parse_linpeas_output(self, output: str) -> list:
        """Lightweight parsing for common linPEAS hints."""
        findings = []
        lines = output.splitlines()
        hints = {
            "SUID": "Potential SUID binaries of interest",
            "sudo -l": "Sudo permissions may allow escalation",
            "CVE": "Kernel/CVE hints found",
            "Writable": "Writable service/config may allow abuse"
        }
        for key, title in hints.items():
            matches = [l.strip() for l in lines if key.lower() in l.lower()]
            if matches:
                findings.append({
                    "title": f"Privilege Escalation Hint: {title}",
                    "description": f"linPEAS reported entries containing '{key}'.",
                    "severity": "high",
                    "details": {"matches": matches[:50]} # cap to avoid huge logs
                })
        return findings
