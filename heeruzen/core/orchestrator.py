# heeruzen/core/orchestrator.py

import time
import os
import importlib.util
import importlib.machinery
import sys
from utils.logger import logger
from utils.ascii_art import LOADING_SPINNER
from core.data_manager import DataManager
from core.ai_engine import AIEngine
from core.plugin_manager import PluginManager
from core.session import SSHSession, WinRMSession, MetasploitSession
from utils.helpers import run_command, get_engagement_data_path, ensure_dir_exists

# Base class for all modules
class BaseModule:
    def __init__(self, data_manager: DataManager, ai_engine: AIEngine, plugin_manager: PluginManager):
        self.data_manager = data_manager
        self.ai_engine = ai_engine
        self.plugin_manager = plugin_manager
        self.engagement = None
        self.target = None
        self.module_name = self.__class__.__name__.replace("Module", "").lower()
        self.session = None

    def run(self, target: str, engagement_data: dict):
        """Abstract method to be implemented by subclasses."""
        raise NotImplementedError("Subclasses must implement the 'run' method.")

    def log_finding(self, title: str, description: str, severity: str = "medium", details: dict = None):
        """Helper to log a finding."""
        finding = {
            "title": title,
            "description": description,
            "severity": severity,
            "module": self.module_name,
            "details": details or {}
        }
        self.data_manager.add_finding(finding)
        logger.info(f"[{self.module_name.upper()}] Found: {title} (Severity: {severity})")

    def execute_command(self, command: str, capture: bool = True, shell: bool = False, target_dir: str = None) -> tuple:
        """Helper to run external commands."""
        stdout, stderr = run_command(command, capture_output=capture, shell=shell, target_dir=target_dir)
        if capture:
            self.data_manager.log_event(f"{self.module_name}_command", command, {"stdout": stdout, "stderr": stderr})   
        return stdout, stderr

    def get_tool_path(self, tool_name: str) -> str:
        """Helper to find tool paths."""
        return self.ai_engine.get_tool_path(tool_name) # Delegate to AI engine for consistency


class Orchestrator:
    def __init__(self, plugin_manager: PluginManager):
        self.data_manager = DataManager()
        self.ai_engine = AIEngine()
        self.plugin_manager = plugin_manager
        self.current_engagement = None
        self.modules = {} # Stores module name -> module instance
        self.session = None
        self.msf_session = None
        self._load_modules()

    def _load_modules(self):
        """Dynamically loads all modules from the modules/ directory."""
        logger.debug("Loading Heeruzen modules...")
        modules_dir = os.path.join(os.path.dirname(__file__), '..', 'modules')

        # Add modules directory to sys.path so imports work correctly
        if modules_dir not in sys.path:
            sys.path.insert(0, modules_dir)

        for subdir_name in os.listdir(modules_dir):
            subdir_path = os.path.join(modules_dir, subdir_name)
            if os.path.isdir(subdir_path):
                module_name = subdir_name # e.g., 'recon', 'scan'

                # Look for the main module file (e.g., recon/recon_module.py)
                module_file_path = os.path.join(subdir_path, f"{module_name}_module.py")
                if os.path.exists(module_file_path):
                    module_import_name = f"modules.{module_name}.{module_name}_module"
                    try:
                        module_spec = importlib.util.spec_from_file_location(module_import_name, module_file_path)
                        module_lib = importlib.util.module_from_spec(module_spec)
                        module_spec.loader.exec_module(module_lib)

                        # Assume the main module class is named like ModuleNameModule
                        module_class_name = f"{module_name.capitalize()}Module"
                        if hasattr(module_lib, module_class_name):
                            module_class = getattr(module_lib, module_class_name)
                            # Instantiate the module, passing core components
                            self.modules[module_name] = module_class(self.data_manager, self.ai_engine, self.plugin_manager)
                            self.modules[module_name].session = self.session
                            logger.debug(f"Loaded module: '{module_name}'")
                        else:
                            logger.warning(f"Module '{module_name}' found but lacks expected class '{module_class_name}'. Skipping.")
                    except ImportError as e:
                        logger.error(f"Failed to import module '{module_import_name}': {e}. Ensure module structure is correct.", exc_info=True)
                    except Exception as e:
                        logger.error(f"Failed to load module '{module_name}': {e}", exc_info=True)
                else:
                    logger.debug(f"Directory '{subdir_name}' does not contain a '{module_name}_module.py' file. Skipping as a core module.")

        logger.info(f"Loaded {len(self.modules)} core modules.")

    def initialize_engagement(self, name: str, target: str):
        """Initializes a new engagement session."""
        logger.info(f"Initializing new engagement: '{name}' targeting '{target}'...")
        engagement_dir = get_engagement_data_path(name)
        ensure_dir_exists(engagement_dir)

        self.current_engagement = {
            'name': name,
            'target': target,
            'start_time': time.time(),
            'status': 'initialized',
            'findings': [],
            'events': [],
            'modules_executed': [],
            'current_privilege': 'user', # Track current privilege level
            'credentials': [], # Store found credentials
            'compromised_hosts': [] # Track lateral movement
        }
        self.data_manager.set_current_engagement(self.current_engagement)
        logger.success(f"Engagement '{name}' for target '{target}' initialized. Data stored in '{engagement_dir}'.")    

    def attach_session(self, session: SSHSession):
        """Attach a remote session (e.g., SSH) to orchestrator and modules."""
        self.session = session
        for module in self.modules.values():
            module.session = session

    def attach_msf(self, msf_session: MetasploitSession):
        """Attach Metasploit RPC client to orchestrator and modules that can use it."""
        self.msf_session = msf_session
        for module in self.modules.values():
            setattr(module, "msf_session", msf_session)

    def run_full_workflow(self):
        """Executes all modules in a logical sequence, guided by AI."""
        if not self.current_engagement:
            logger.error("No engagement initialized. Use 'init' command first.")
            return

        logger.info(f"Starting full workflow for engagement '{self.current_engagement['name']}'...")

        # Initial AI analysis to determine starting point and priority
        current_state = {'current_module': 'start', 'privilege': self.current_engagement.get('current_privilege', 'user')}
        ai_recommendations = self.ai_engine.analyze_findings(self.data_manager.get_current_findings(), current_state)   

        workflow_order = ai_recommendations.get("next_module_priority", ['recon', 'scan', 'exploit', 'escalate', 'move', 'exfil', 'report'])

        # Track whether a report was requested, then remove it from the main run list so it executes last.
        report_requested = 'report' in workflow_order
        if report_requested:
            workflow_order.remove('report')

        modules_to_run = [mod for mod in workflow_order if mod in self.modules and mod != 'report']

        if not modules_to_run:
            logger.warning("No executable modules found for the workflow. Check module loading.")
            return

        self.run_modules(modules_to_run)

        # After running core modules, run report if requested or implied
        if report_requested or 'report' in self.current_engagement.get('modules_executed', []):
             self.generate_report()

        self.current_engagement['status'] = 'completed'
        self.data_manager.save_current_engagement()
        logger.success("Full workflow completed.")

    def run_modules(self, module_names: list):
        """Runs a specified list of modules."""
        if not self.current_engagement:
            logger.error("No engagement initialized. Use 'init' command first.")
            return

        for module_name in module_names:
            if module_name == 'report': # Report is usually run at the end
                continue

            module_instance = self.modules.get(module_name)
            if not module_instance:
                logger.warning(f"Module '{module_name}' not loaded or available. Skipping.")
                continue

            logger.info(f"--- Initiating Module: {module_name.upper()} ---")
            try:
                # Pass current engagement data to the module
                module_instance.run(target=self.current_engagement['target'], engagement_data=self.current_engagement)  
                self.current_engagement['modules_executed'].append(module_name)
                logger.success(f"Module '{module_name.upper()}' execution finalized.")
            except Exception as e:
                logger.error(f"Module '{module_name.upper()}' failed critically: {e}", exc_info=True)
                # AI could decide to stop workflow or try alternative paths here
                logger.warning(f"Continuing workflow despite critical module failure.")

            # AI analysis between modules to dynamically adjust workflow
            current_state = {
                'current_module': module_name,
                'privilege': self.current_engagement.get('current_privilege', 'user'), # Track privilege
                'target': self.current_engagement['target']
            }
            ai_recommendations = self.ai_engine.analyze_findings(self.data_manager.get_current_findings(), current_state)

            # This is where the AI could dynamically change the order or skip modules.
            # For now, we just log its recommendations.
            logger.debug(f"AI recommends next priority: {ai_recommendations.get('next_module_priority')}")

            time.sleep(1) # Small delay for readability

    def generate_report(self, engagement_name: str = None, format: str = 'md'):
        """Generates a report for a given engagement."""
        report_module_instance = self.modules.get('report')
        if not report_module_instance:
            logger.error("Report module is not loaded. Cannot generate report.")
            return

        engagement_data_to_report = None
        if not engagement_name:
            if not self.current_engagement:
                logger.error("No engagement selected and no engagement name provided for report generation.")
                return
            engagement_data_to_report = self.current_engagement
        else:
            engagement_data_to_report = self.data_manager.load_engagement(engagement_name)
            if not engagement_data_to_report:
                logger.error(f"Engagement '{engagement_name}' not found for report generation.")
                return

        logger.info(f"Generating report for '{engagement_data_to_report.get('name')}' in '{format}' format...")
        try:
            report_module_instance.run(target=engagement_data_to_report.get('target'), engagement_data=engagement_data_to_report)
            logger.success(f"Report generation process initiated.")
            # If format is not md, trigger conversion
            if format != 'md' and hasattr(report_module_instance, 'convert_to_format'):
                 report_module_instance.convert_to_format(report_module_instance.last_report_path, format)
        except Exception as e:
            logger.error(f"Failed during report generation: {e}", exc_info=True)

    def run_plugin_install(self, plugin_path: str):
        """Installs a plugin."""
        self.plugin_manager.install_plugin(plugin_path)

    def run_plugin_list(self):
        """Lists installed plugins."""
        self.plugin_manager.list_plugins()
