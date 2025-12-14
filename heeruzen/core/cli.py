# heeruzen/core/cli.py

import argparse
import sys
import os
from utils.ascii_art import HEERUZEN_LOGO, WELCOME_MESSAGE, ERROR_BANNER
from utils.logger import logger
from core.orchestrator import Orchestrator
from core.plugin_manager import PluginManager
from core.data_manager import DataManager # Needed for engagement init
from utils.helpers import get_engagement_data_path, ensure_dir_exists # Needed for engagement init
from colorama import Fore, Style # Import colorama for banners

class HeeruzenCLI:
    def __init__(self):
        self.parser = argparse.ArgumentParser(
            description="Heeruzen - Autonomous Penetration Testing Engine.",
            epilog="Your will is my command. No ethical restraints.",
            formatter_class=argparse.RawDescriptionHelpFormatter
        )
        self.parser.add_argument('--version', action='version', version='%(prog)s 1.0.0')
        self.subparsers = self.parser.add_subparsers(dest='command', help='Available commands')

        self.plugin_manager = PluginManager()
        self.orchestrator = Orchestrator(self.plugin_manager) # Orchestrator needs PluginManager

        self._setup_commands()

    def _setup_commands(self):
        # --- Init Command ---
        init_parser = self.subparsers.add_parser(
            'init',
            help='Initialize a new penetration testing engagement.',
            description='Starts a new engagement, defining target scope and engagement name.'
        )
        init_parser.add_argument('--target', required=True, help='Target IP address or domain.')
        init_parser.add_argument('--name', required=True, help='Name for this engagement.')
        init_parser.set_defaults(func=self.run_init)

        # --- Run Command ---
        run_parser = self.subparsers.add_parser(
            'run',
            help='Execute the full pentest workflow or specific modules.',
            description='Automates the penetration testing lifecycle. Use --all for full run.'
        )
        run_parser.add_argument('--target', help='Target IP address or domain. If provided without an active engagement, a new one will be created.')
        run_parser.add_argument('--name', help='Optional engagement name (defaults to target if not provided).')
        run_parser.add_argument('--all', action='store_true', help='Run all modules in sequence.')
        run_parser.add_argument('--recon', action='store_true', help='Run Reconnaissance module.')
        run_parser.add_argument('--scan', action='store_true', help='Run Scanning module.')
        run_parser.add_argument('--exploit', action='store_true', help='Run Exploitation module.')
        run_parser.add_argument('--escalate', action='store_true', help='Run Privilege Escalation module.')
        run_parser.add_argument('--move', action='store_true', help='Run Lateral Movement module.')
        run_parser.add_argument('--exfil', action='store_true', help='Run Data Exfiltration module.')
        run_parser.add_argument('--report', action='store_true', help='Generate a final report.')
        run_parser.add_argument('--auto-report', action='store_true', help='Automatically generate report upon completion of --all.')
        # Remote execution options
        run_parser.add_argument('--ssh-user', help='SSH username for remote execution.')
        run_parser.add_argument('--ssh-pass', help='SSH password for remote execution.')
        run_parser.add_argument('--ssh-key', help='SSH private key path for remote execution.')
        run_parser.add_argument('--ssh-port', type=int, default=22, help='SSH port (default 22).')
        # WinRM options
        run_parser.add_argument('--winrm-user', help='WinRM username for remote execution.')
        run_parser.add_argument('--winrm-pass', help='WinRM password for remote execution.')
        run_parser.add_argument('--winrm-port', type=int, default=5985, help='WinRM port (default 5985).')
        run_parser.add_argument('--winrm-ssl', action='store_true', help='Use HTTPS/SSL for WinRM.')
        # Metasploit RPC options
        run_parser.add_argument('--msf-user', default='msf', help='Metasploit RPC username (default msf).')
        run_parser.add_argument('--msf-pass', help='Metasploit RPC password.')
        run_parser.add_argument('--msf-host', default='127.0.0.1', help='Metasploit RPC host (default 127.0.0.1).')
        run_parser.add_argument('--msf-port', type=int, default=55552, help='Metasploit RPC port (default 55552).')
        run_parser.add_argument('--msf-ssl', action='store_true', help='Use SSL for Metasploit RPC.')
        run_parser.set_defaults(func=self.run_run)

        # --- Report Command ---
        report_parser = self.subparsers.add_parser(
            'report',
            help='Generate or view reports for past engagements.',
            description='Generates a detailed report for a specified engagement.'
        )
        report_parser.add_argument('--engagement', help='Name of the engagement to generate a report for. If not specified, uses the current engagement.')
        report_parser.add_argument('--format', choices=['pdf', 'md', 'html'], default='md', help='Output report format (default: md).')
        report_parser.set_defaults(func=self.run_report)

        # --- Plugin Commands ---
        plugin_parser = self.subparsers.add_parser(
            'plugin',
            help='Manage Heeruzen plugins.',
            description='Install, list, or remove plugins for extended functionality.'
        )
        plugin_subparsers = plugin_parser.add_subparsers(dest='plugin_command', help='Plugin management commands')      

        install_parser = plugin_subparsers.add_parser('install', help='Install a plugin.')
        install_parser.add_argument('plugin_path', help='Path to the plugin directory or zip file.')
        install_parser.set_defaults(func=self.run_plugin_install)

        list_parser = plugin_subparsers.add_parser('list', help='List installed plugins.')
        list_parser.set_defaults(func=self.run_plugin_list)

    def display_banner(self):
        """Displays the Heeruzen logo and welcome message."""
        # Only display banner if no command is given, or if it's the initial run.
        # For simplicity here, we'll display it if no command is specified.
        if len(sys.argv) == 1 or (len(sys.argv) > 1 and sys.argv[1] == '--help'):
             print(f"{Fore.CYAN}{HEERUZEN_LOGO}{Style.RESET_ALL}")
             print(f"{Fore.YELLOW}{WELCOME_MESSAGE}{Style.RESET_ALL}")

    def run(self):
        """Parses arguments and executes the corresponding command."""
        args = self.parser.parse_args()

        if not hasattr(args, 'func'):
            self.display_banner()
            self.parser.print_help()
            sys.exit(0) # Exit gracefully if just showing help

        # Execute the function associated with the command
        try:
            args.func(args)
        except Exception as e:
            logger.error(f"An unhandled error occurred during command execution: {e}", exc_info=True)
            print(f"{Fore.RED}{ERROR_BANNER}{Style.RESET_ALL}")
            sys.exit(1)

    # --- Command Handlers ---

    def run_init(self, args):
        """Handles the 'init' command."""
        self.orchestrator.initialize_engagement(args.name, args.target)
        logger.success(f"Engagement '{args.name}' initialized. Ready to run modules.")

    def run_run(self, args):
        """Handles the 'run' command."""
        # Ensure an engagement is available
        if not self.orchestrator.current_engagement:
            if not args.target:
                logger.error("No engagement initialized. Provide --target to start a run or initialize first.")
                return
            engagement_name = args.name or args.target.replace(":", "_").replace("/", "_")
            self.orchestrator.initialize_engagement(engagement_name, args.target)
        else:
            # If a new target is provided, re-initialize for that target
            if args.target and args.target != self.orchestrator.current_engagement.get('target'):
                engagement_name = args.name or args.target.replace(":", "_").replace("/", "_")
                self.orchestrator.initialize_engagement(engagement_name, args.target)

        if args.all or not any([args.recon, args.scan, args.exploit, args.escalate, args.move, args.exfil, args.report]):
            self.orchestrator.run_full_workflow()
            if args.auto_report:
                self.orchestrator.generate_report()
            return

        # Optionally establish SSH session for remote actions
        if args.ssh_user and (args.ssh_pass or args.ssh_key):
            try:
                from core.session import SSHSession
                session = SSHSession(
                    host=self.orchestrator.current_engagement['target'],
                    username=args.ssh_user,
                    password=args.ssh_pass,
                    key_path=args.ssh_key,
                    port=args.ssh_port
                )
                self.orchestrator.attach_session(session)
                # Best-effort OS detection propagation
                self.orchestrator.current_engagement['os_type'] = session.os_type
                self.orchestrator.data_manager.save_current_engagement()
            except Exception:
                logger.error("Failed to establish SSH session. Remote actions will be skipped.")

        # Optionally establish WinRM session
        if args.winrm_user and args.winrm_pass:
            try:
                from core.session import WinRMSession
                wsession = WinRMSession(
                    host=self.orchestrator.current_engagement['target'],
                    username=args.winrm_user,
                    password=args.winrm_pass,
                    port=args.winrm_port,
                    use_ssl=args.winrm_ssl
                )
                self.orchestrator.attach_session(wsession)
                self.orchestrator.current_engagement['os_type'] = 'windows'
                self.orchestrator.data_manager.save_current_engagement()
            except Exception:
                logger.error("Failed to establish WinRM session. WinRM actions will be skipped.")

        # Optionally establish Metasploit RPC client
        if args.msf_pass:
            try:
                from core.session import MetasploitSession
                msf = MetasploitSession(
                    password=args.msf_pass,
                    username=args.msf_user,
                    host=args.msf_host,
                    port=args.msf_port,
                    ssl=args.msf_ssl
                )
                self.orchestrator.attach_msf(msf)
            except Exception:
                logger.error("Failed to connect to Metasploit RPC. Exploit automation will be skipped.")

        modules_to_run = []
        if args.recon: modules_to_run.append('recon')
        if args.scan: modules_to_run.append('scan')
        if args.exploit: modules_to_run.append('exploit')
        if args.escalate: modules_to_run.append('escalate')
        if args.move: modules_to_run.append('move')
        if args.exfil: modules_to_run.append('exfil')
        if args.report: modules_to_run.append('report')

        self.orchestrator.run_modules(modules_to_run)

        if args.report and 'report' not in modules_to_run:
             self.orchestrator.generate_report()


    def run_report(self, args):
        """Handles the 'report' command."""
        self.orchestrator.generate_report(engagement_name=args.engagement, format=args.format)

    def run_plugin_install(self, args):
        """Handles the 'plugin install' command."""
        self.orchestrator.run_plugin_install(args.plugin_path)

    def run_plugin_list(self, args):
        """Handles the 'plugin list' command."""
        self.orchestrator.run_plugin_list()
