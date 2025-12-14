# heeruzen/core/ai_engine.py
from utils.logger import logger
from utils.helpers import run_command, get_tool_path as helper_get_tool_path
from utils import llm_client
import time
import random
import subprocess
import shlex
import os
import json


class AIEngine:
    def __init__(self):
        logger.info("AI Engine initialized. Ready for directives.")
        self.use_llm = bool(os.getenv("OPENAI_API_KEY"))
        self.llm_model = os.getenv("OPENAI_MODEL", "gpt-4o")

    def analyze_findings(self, findings: list, current_state: dict) -> dict:
        """
        Analyzes the current findings and suggests next steps or adjusts workflow.
        LLM-assisted when OPENAI_API_KEY is present, else heuristic.
        """
        logger.debug(f"AI Engine analyzing {len(findings)} findings...")
        analysis_results = {
            "next_module_priority": [],
            "critical_vulnerabilities": [],
            "recommended_actions": []
        }

        # Optional LLM planning
        if self.use_llm:
            llm_plan = self._llm_plan_findings(findings, current_state)
            if llm_plan:
                return llm_plan

        # Heuristic logic
        if not findings:
            logger.info("AI analysis: No significant findings. Proceeding with standard workflow.")
            analysis_results["next_module_priority"] = ['recon', 'scan', 'exploit', 'escalate', 'move', 'exfil', 'report']
            return analysis_results

        critical_found = False
        for finding in findings:
            severity = finding.get('severity', 'medium').lower()
            if severity in ['critical', 'high']:
                analysis_results["critical_vulnerabilities"].append(finding)
                critical_found = True
                if 'exploit' not in analysis_results["next_module_priority"]:
                    analysis_results["next_module_priority"].insert(0, 'exploit')
                logger.info(f"AI flags critical vulnerability: {finding.get('title', finding.get('id'))}")

        current_privilege = current_state.get('privilege', 'user')
        ordered_modules = ['recon', 'scan', 'exploit', 'escalate', 'move', 'exfil', 'report']

        if critical_found:
            if 'exploit' not in analysis_results["next_module_priority"]:
                analysis_results["next_module_priority"].insert(0, 'exploit')
            if current_privilege not in ['admin', 'root'] and 'escalate' not in analysis_results["next_module_priority"]:
                analysis_results["next_module_priority"].insert(1, 'escalate')
            if 'move' not in analysis_results["next_module_priority"]:
                analysis_results["next_module_priority"].insert(2, 'move')

        for mod in ordered_modules:
            if mod not in analysis_results["next_module_priority"]:
                analysis_results["next_module_priority"].append(mod)

        # Ensure uniqueness
        seen = set()
        unique_priority = []
        for mod in analysis_results["next_module_priority"]:
            if mod not in seen:
                unique_priority.append(mod)
                seen.add(mod)
        analysis_results["next_module_priority"] = unique_priority

        logger.debug(f"AI analysis complete. Recommended module priority: {analysis_results['next_module_priority']}")
        return analysis_results

    def suggest_exploit(self, target_info: dict, vulnerability_details: dict) -> dict:
        """
        Suggests the best exploit for a given vulnerability and target.
        Uses LLM when available, otherwise falls back to heuristics.
        """
        logger.debug(f"AI Engine suggesting exploit for vulnerability: {vulnerability_details.get('id')} on target {target_info.get('ip')}")

        if self.use_llm:
            llm_exploit = self._llm_exploit_suggestion(target_info, vulnerability_details)
            if llm_exploit:
                return llm_exploit

        exploit_suggestion = {
            "exploit_name": "Generic Exploit",
            "type": "custom_script",
            "target_info": target_info,
            "vulnerability": vulnerability_details,
            "parameters": {},
            "confidence": random.uniform(0.7, 0.95)
        }

        if vulnerability_details.get('type') == 'web' or 'web' in vulnerability_details.get('title', '').lower():
            exploit_suggestion["exploit_name"] = "SQL Injection Exploit"
            exploit_suggestion["type"] = "custom_script"
            exploit_suggestion["parameters"] = {"URL": f"http://{target_info.get('ip')}/{vulnerability_details.get('path', '')}"}
            exploit_suggestion["confidence"] = 0.9
        elif vulnerability_details.get('id', '').startswith('MS') or 'SMB' in vulnerability_details.get('title', ''):
            exploit_suggestion["exploit_name"] = "EternalBlue (MS17-010)"
            exploit_suggestion["type"] = "metasploit_module"
            exploit_suggestion["path"] = "exploit/windows/smb/ms17_010_eternalblue"
            exploit_suggestion["parameters"] = {"RHOSTS": target_info.get('ip'), "PAYLOAD": "windows/x64/meterpreter/reverse_tcp", "LHOST": "your_ip"}
            exploit_suggestion["confidence"] = 0.98

        logger.info(f"AI Suggestion: {exploit_suggestion['exploit_name']} (Type: {exploit_suggestion['type']}, Confidence: {exploit_suggestion['confidence']:.2f})")
        return exploit_suggestion

    def plan_privilege_escalation(self, system_context: dict) -> list:
        """
        Plans the privilege escalation strategy based on system context.
        Returns a list of actions or commands. LLM-assisted when available.
        """
        logger.debug("AI Engine planning privilege escalation...")
        llm_actions = self._llm_generic_plan(
            prompt_title="Privilege Escalation Plan",
            context=system_context,
            fallback=None
        ) if self.use_llm else None

        actions = []
        os_type = system_context.get('os_type', 'unknown').lower()
        privilege = system_context.get('privilege', 'user').lower()

        if privilege in ['admin', 'root']:
            logger.info("AI: Current privilege level is already elevated. No escalation needed.")
            return ['ALREADY_ELEVATED']

        if os_type == 'windows':
            actions.append(f"Download and run winPEAS.bat/exe (tool path: {self.get_tool_path('winPEAS.bat')})")
            actions.append("Check for unquoted service paths.")
            actions.append("Search for stored credentials (e.g., in scripts, config files).")
            actions.append("Attempt credential dumping (memory dump)")
            cred_tool_path = self.get_tool_path("mimikatz")
            if cred_tool_path:
                actions.append(f"Execute credential tool: {cred_tool_path} with logonpasswords option")
            else:
                logger.warning("Credential dumping tool not found. Privilege escalation might be limited.")

        elif os_type == 'linux':
            actions.append(f"Download and run linpeas.sh (tool path: {self.get_tool_path('linpeas.sh')})")
            actions.append("Check for kernel exploits based on OS version and kernel version.")
            actions.append("Search for SUID binaries, cron jobs, weak file permissions.")
            actions.append("Check for misconfigured sudo privileges.")

        else:
            logger.warning(f"AI: Unsupported OS type for privilege escalation: {os_type}")
            return ['UNSUPPORTED_OS']

        if llm_actions:
            actions = llm_actions

        logger.info(f"AI Privilege Escalation Plan: {actions}")
        return actions

    def plan_lateral_movement(self, current_host_context: dict, network_info: dict) -> list:
        """
        Plans lateral movement strategy.
        Returns a list of actions or commands. LLM-assisted when available.
        """
        logger.debug("AI Engine planning lateral movement...")
        llm_actions = self._llm_generic_plan(
            prompt_title="Lateral Movement Plan",
            context={"host": current_host_context, "network": network_info},
            fallback=None
        ) if self.use_llm else None

        actions = []
        current_privilege = current_host_context.get('privilege', 'user').lower()
        available_credentials = current_host_context.get('credentials', []) # List of dumped creds

        if not available_credentials and current_privilege not in ['admin', 'root']:
            logger.warning("AI: No credentials found and current privilege is low. Lateral movement is difficult.")
            return ["NO_CREDENTIALS_OR_PRIVILEGE"]

        if available_credentials:
            logger.info("AI: Found credentials. Planning movement using these.")
            for cred in available_credentials:
                user = cred.get('username')
                password = cred.get('password')
                hash_val = cred.get('hash')

                if user and (password or hash_val):
                    if hash_val:
                        actions.append(f"Attempt Pass-the-Hash using CrackMapExec or pth tools with user: {user}, hash: {hash_val}")
                    if password:
                        actions.append(f"Attempt password login using CrackMapExec or psexec with user: {user}, pass: {password}")
        else:
            logger.info("AI: No credentials found. Exploring other movement vectors.")
            if current_privilege in ['admin', 'root']:
                actions.append("Explore network shares for sensitive information or writable configurations.")
                actions.append("Identify other administrative accounts or service accounts.")

        # General network scanning for targets
        actions.append("Scan network for open SMB/RDP/SSH ports and identify potential targets.")
        actions.append("Analyze network topology for critical assets or domain controllers.")

        if llm_actions:
            actions = llm_actions

        logger.info(f"AI Lateral Movement Plan: {actions}")
        return actions

    def optimize_exfiltration(self, data_to_exfil: list, target_network_context: dict) -> list:
        """
        Determines optimal data exfiltration methods.
        Returns a list of recommended methods or commands. LLM-assisted when available.
        """
        logger.debug("AI Engine optimizing data exfiltration...")
        llm_actions = self._llm_generic_plan(
            prompt_title="Data Exfiltration Plan",
            context={"data": data_to_exfil, "network": target_network_context},
            fallback=None
        ) if self.use_llm else None

        actions = []
        total_data_size = sum(item.get('size', 0) for item in data_to_exfil) # Assuming size is logged
        network_detection_level = target_network_context.get('detection_level', 'low') # e.g., low, medium, high        

        logger.info(f"AI: Total data size for exfiltration: {total_data_size} bytes. Network detection level: {network_detection_level}.")

        if total_data_size < 1024 * 1024: # Less than 1MB, simple methods are fine
            actions.append("Use rsync or scp for direct file transfer.")
            actions.append("Compress and encrypt data before transfer (e.g., tar.gz + GPG).")
        else: # Larger data, consider stealthier or more robust methods
            actions.append("Use encrypted archives (e.g., zip with AES encryption) for large datasets.")
            if network_detection_level == 'high':
                actions.append("Consider DNS tunneling for stealthy exfiltration of smaller chunks.")
                actions.append("Utilize steganography if applicable.")
            actions.append("Break data into smaller, encrypted packets for transfer.")

        # Common methods regardless of size/detection
        actions.append("Use HTTP/HTTPS POST requests with encoded data if direct transfer is blocked.")
        actions.append("Leverage cloud storage services if credentials or access are available.")

        if llm_actions:
            actions = llm_actions

        logger.info(f"AI Exfiltration Plan: {actions}")
        return actions

    def get_tool_path(self, tool_name: str) -> str:
        path = helper_get_tool_path(tool_name)
        if not path:
            logger.error(f"Tool '{tool_name}' not found via helper lookup.")
        return path

    # --- Internal LLM helpers ---
    def _llm_plan_findings(self, findings, current_state):
        """Use LLM to propose next_module_priority if available."""
        try:
            condensed = findings[:5] if isinstance(findings, list) else findings
            prompt = (
                "You are an offensive workflow planner. Based on findings and current state, "
                "return JSON with keys next_module_priority (list of modules: recon, scan, exploit, escalate, move, exfil, report), "
                "critical_vulnerabilities (list), and recommended_actions (list). "
                f"Findings: {condensed}\nState: {current_state}\nRespond with JSON only."
            )
            text = llm_client.chat([{"role": "user", "content": prompt}], model=self.llm_model, max_tokens=300)
            if not text:
                return None
            data = json.loads(text)
            if "next_module_priority" in data:
                return {
                    "next_module_priority": data.get("next_module_priority", []),
                    "critical_vulnerabilities": data.get("critical_vulnerabilities", []),
                    "recommended_actions": data.get("recommended_actions", [])
                }
        except Exception as e:
            logger.warning(f"LLM planning failed, falling back: {e}")
        return None

    def _llm_exploit_suggestion(self, target_info, vuln_details):
        """Use LLM to suggest exploit."""
        try:
            prompt = (
                "Suggest one exploit for the given vulnerability and target. "
                "Return JSON with keys: exploit_name, type (custom_script|metasploit_module|exploitdb_script), "
                "path (if metasploit), parameters (dict), confidence (0-1). "
                f"Target: {target_info}\nVuln: {vuln_details}\nRespond with JSON only."
            )
            text = llm_client.chat([{"role": "user", "content": prompt}], model=self.llm_model, max_tokens=300)
            if not text:
                return None
            data = json.loads(text)
            return data
        except Exception as e:
            logger.warning(f"LLM exploit suggestion failed, falling back: {e}")
        return None

    def _llm_generic_plan(self, prompt_title: str, context: dict, fallback=None):
        """Generic planner for escalation, movement, exfil. Returns list of actions or fallback."""
        try:
            prompt = (
                f"{prompt_title}: return JSON with key 'actions' as a list of ordered steps. "
                f"Context: {context}\nRespond with JSON only."
            )
            text = llm_client.chat([{"role": "user", "content": prompt}], model=self.llm_model, max_tokens=200)
            if not text:
                return fallback
            data = json.loads(text)
            actions = data.get("actions")
            if isinstance(actions, list) and actions:
                return actions
        except Exception as e:
            logger.warning(f"LLM {prompt_title} failed, falling back: {e}")
        return fallback
