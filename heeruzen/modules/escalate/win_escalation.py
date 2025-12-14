# heeruzen/modules/escalate/win_escalation.py
from core.orchestrator import BaseModule
from utils.logger import logger
from utils.helpers import run_command, get_tool_path, get_engagement_data_path, ensure_dir_exists
import os

class WinEscalationModule(BaseModule):
    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "escalate"
        self.engagement_dir = None

    def run(self, target: str, engagement_data: dict):
        self.target = target
        self.engagement = engagement_data
        self.engagement_dir = get_engagement_data_path(self.engagement['name'])
        logger.info(f"Running Windows Privilege Escalation for {target}...")

        if not self.session:
            logger.warning("No remote session available. Skipping Windows privilege escalation.")
            return

        if getattr(self.session, "os_type", "unknown") != "windows":
            logger.warning(f"Session OS '{getattr(self.session,'os_type','unknown')}' is not Windows. Skipping winPEAS.")
            return

        current_privilege = self.engagement.get('current_privilege', 'user')
        if current_privilege in ['admin', 'root']:
            logger.info("Current privilege level is already elevated. Skipping escalation.")
            return

        self._run_winpeas()

    def _run_winpeas(self):
        winpeas_path = get_tool_path("winPEAS.exe") or get_tool_path("winPEAS.bat")
        if not winpeas_path:
            logger.warning("winPEAS not found locally. Skipping winPEAS execution.")
            return

        remote_path = r"C:\Windows\Temp\winPEAS.exe" if winpeas_path.lower().endswith(".exe") else r"C:\Windows\Temp\winPEAS.bat"
        output_local = os.path.join(self.engagement_dir, "winpeas_output.txt")
        output_remote = r"C:\Windows\Temp\winpeas_output.txt"

        ensure_dir_exists(self.engagement_dir)

        if not self.session.upload(winpeas_path, remote_path):
            logger.error("Failed to upload winPEAS to target.")
            return

        logger.info("Executing winPEAS on target (this may take a while)...")
        # Use PowerShell to execute and tee output
        cmd = f'powershell -ExecutionPolicy Bypass -File "{remote_path}" | Tee-Object -FilePath "{output_remote}"'
        out, err, code = self.session.run(cmd, timeout=600)

        if self.session.download(output_remote, output_local):
            logger.debug(f"winPEAS output downloaded to {output_local}")
        else:
            try:
                with open(output_local, "w", encoding="utf-8", errors="ignore") as f:
                    f.write(out)
            except Exception as e:
                logger.error(f"Could not save winPEAS output locally: {e}")

        findings = self._parse_winpeas_output(out)
        for finding in findings:
            self.log_finding(**finding)

        if getattr(self.session, "is_admin", lambda: False)():
            self.engagement['current_privilege'] = 'admin'
            self.data_manager.save_current_engagement()

        if not findings:
            logger.info("winPEAS completed with no parsed escalation findings.")

    def _parse_winpeas_output(self, output: str) -> list:
        """Lightweight parsing for common winPEAS hints."""
        findings = []
        lines = output.splitlines()
        hints = {
            "unquoted service path": ("Unquoted Service Path", "high"),
            "alwaysinstallelevated": ("AlwaysInstallElevated Enabled", "high"),
            "password": ("Potential credential disclosure", "medium"),
            "vulnerable service permissions": ("Service permissions may allow escalation", "high"),
        }
        for key, (title, sev) in hints.items():
            matches = [l.strip() for l in lines if key in l.lower()]
            if matches:
                findings.append({
                    "title": f"Privilege Escalation Hint: {title}",
                    "description": f"winPEAS reported entries containing '{key}'.",
                    "severity": sev,
                    "details": {"matches": matches[:50]}
                })
        return findings
