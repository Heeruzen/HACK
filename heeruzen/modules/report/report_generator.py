# heeruzen/modules/report/report_generator.py
from core.orchestrator import BaseModule
from utils.logger import logger
from utils.helpers import get_engagement_data_path, ensure_dir_exists
import os
import datetime

# Markdown is optional; handled gracefully if missing.
try:
    import markdown  # requires `pip install markdown`
except ImportError:
    markdown = None

class ReportGeneratorModule(BaseModule):
    def __init__(self, data_manager, ai_engine, plugin_manager):
        super().__init__(data_manager, ai_engine, plugin_manager)
        self.module_name = "report"
        self.engagement_dir = None
        self.last_report_path = None # To store the path of the generated report

    def run(self, target: str = None, engagement_data: dict = None):
        """
        Generates a report. Target and engagement_data can be provided or
        it defaults to the current engagement managed by the orchestrator.
        """
        if not engagement_data:
            engagement_data = self.data_manager.get_current_engagement()
            if not engagement_data:
                logger.error("No engagement data available for report generation.")
                return

        self.target = engagement_data.get('target', 'N/A')
        self.engagement = engagement_data
        self.engagement_dir = get_engagement_data_path(self.engagement['name'])
        ensure_dir_exists(self.engagement_dir) # Ensure the directory exists

        logger.info(f"Generating report for engagement '{self.engagement['name']}'...")

        # AI could influence report content, severity ratings, remediation advice
        # For now, we use a template-based approach.

        # Generate in markdown first, then convert if needed
        self.generate_markdown_report()

        # AI could suggest specific remediation steps based on findings
        self.add_ai_recommendations_to_report()

        logger.success(f"Report generation process initiated. Check report files in '{self.engagement_dir}'.")

    def generate_markdown_report(self):
        """Generates the report in Markdown format."""
        timestamp_str = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
        report_filename = f"{self.engagement['name']}_report_{timestamp_str}.md"
        report_filepath = os.path.join(self.engagement_dir, report_filename)
        logger.debug(f"Writing Markdown report to: {report_filepath}")

        try:
            with open(report_filepath, 'w') as f:
                f.write(f"# Heeruzen Penetration Test Report\n\n")
                f.write(f"## Engagement: {self.engagement['name']}\n")
                f.write(f"**Target:** {self.target}\n")
                f.write(f"**Date:** {datetime.datetime.fromtimestamp(self.engagement['start_time']).strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"**Status:** {self.engagement.get('status', 'Unknown')}\n\n")

                self.write_executive_summary(f, self.engagement.get('findings', []))
                self.write_scope_and_methodology(f)
                self.write_findings_section(f, self.engagement.get('findings', []))
                self.write_events_log(f, self.engagement.get('events', []))
                self.write_conclusion(f)

            logger.success(f"Markdown report generated: {report_filepath}")
            self.last_report_path = report_filepath # Store for potential format conversion

        except Exception as e:
            logger.error(f"Failed to write Markdown report: {e}", exc_info=True)

    def write_executive_summary(self, f, findings):
        """Writes the executive summary section."""
        f.write("## Executive Summary\n\n")

        critical_vulns = [v for v in findings if v.get('severity') == 'critical']
        high_vulns = [v for v in findings if v.get('severity') == 'high']
        medium_vulns = [v for v in findings if v.get('severity') == 'medium']

        f.write("This report details the findings of an automated penetration test conducted against the target system.\n")
        f.write(f"The engagement identified **{len(critical_vulns)} critical**, **{len(high_vulns)} high**, and **{len(medium_vulns)} medium** severity vulnerabilities.\n\n")

        if critical_vulns:
            f.write("Key critical findings include:\n")
            for vuln in critical_vulns[:3]: # List top 3 critical
                f.write(f"- **{vuln.get('title')}**: Likely exploitable for full system compromise.\n")
            f.write("\n")

        f.write("Further details and remediation steps are provided in the subsequent sections.\n\n")

    def write_scope_and_methodology(self, f):
        """Writes the scope and methodology section."""
        f.write("## Scope and Methodology\n\n")
        f.write("### Scope\n")
        f.write(f"- Target: {self.target}\n")
        f.write("- Objective: Automated comprehensive penetration testing.\n\n")

        f.write("### Methodology\n")
        f.write("The penetration test was conducted using the Heeruzen framework, employing an automated workflow that included:\n")
        f.write("- **Reconnaissance:** OSINT gathering, passive scanning.\n")
        f.write("- **Scanning:** Initial active scanning (Nmap), service enumeration, vulnerability scanning (Nuclei), web application scanning (Gobuster, Nikto).\n")
        f.write("- **Exploitation:** Automated attempts based on identified vulnerabilities.\n")
        f.write("- **Privilege Escalation:** Attempts to elevate privileges on compromised systems.\n")
        f.write("- **Lateral Movement:** Exploration of the network to identify and compromise additional systems.\n")  
        f.write("- **Data Exfiltration:** Transfer of identified sensitive data.\n")
        f.write("- **Reporting:** Automated generation of findings.\n\n")

    def write_findings_section(self, f, findings):
        """Writes the detailed findings section."""
        f.write("## Detailed Findings\n\n")
        if not findings:
            f.write("No significant findings were recorded during this engagement.\n\n")
            return

        # Sort findings by severity (critical > high > medium > info)
        severity_order = {'critical': 1, 'high': 2, 'medium': 3, 'info': 4}
        sorted_findings = sorted(findings, key=lambda x: severity_order.get(x.get('severity', 'info'), 5))

        for finding in sorted_findings:
            title = finding.get('title', 'Untitled Finding')
            severity = finding.get('severity', 'info').capitalize()
            description = finding.get('description', 'No description provided.')
            details = finding.get('details', {})

            f.write(f"### {title} [{severity}]\n\n")
            f.write(f"**Description:** {description}\n\n")

            if details:
                f.write("**Details:**\n")
                for key, value in details.items():
                    if isinstance(value, list):
                        f.write(f"- {key.capitalize()}:\n")
                        for item in value:
                            f.write(f"  - {item}\n")
                    elif isinstance(value, dict): # Handle nested dicts if necessary
                        f.write(f"- {key.capitalize()}:\n")
                        for sub_key, sub_value in value.items():
                             f.write(f"  - `{sub_key}`: `{sub_value}`\n")
                    else:
                        f.write(f"- **{key.capitalize()}**: `{value}`\n")
                f.write("\n")
            f.write("---\n\n") # Separator between findings

    def write_events_log(self, f, events):
        """Writes the events log section."""
        f.write("## Engagement Log\n\n")
        if not events:
            f.write("No significant events were logged during this engagement.\n\n")
            return

        # Sort events by timestamp
        sorted_events = sorted(events, key=lambda x: x.get('timestamp', 0))

        for event in sorted_events:
            timestamp = datetime.datetime.fromtimestamp(event.get('timestamp', 0)).strftime('%Y-%m-%d %H:%M:%S')        
            event_type = event.get('type', 'INFO').upper()
            message = event.get('message', 'N/A')
            details = event.get('details', {})

            f.write(f"- **[{timestamp}]** `{event_type}`: {message}\n")
            if details:
                f.write("  - **Details:**\n")
                for key, value in details.items():
                    f.write(f"    - `{key}`: `{value}`\n")
        f.write("\n")

    def write_conclusion(self, f):
        """Writes the conclusion section."""
        f.write("## Conclusion\n\n")
        f.write("The automated penetration test provided a comprehensive overview of the target's security posture.\n") 
        f.write("The identified vulnerabilities, particularly critical ones, require immediate attention.\n\n")
        f.write("It is recommended to implement the remediation steps outlined in the findings section and to conduct regular security assessments.\n\n")

    def add_ai_recommendations_to_report(self):
        """
        (Placeholder) AI analyzes findings and adds specific remediation advice.
        This would involve more complex AI logic to generate actionable steps.
        """
        logger.debug("AI analyzing findings for remediation advice...")
        # Example: If critical vulnerability is RCE, AI suggests patching, firewall rules, IDS updates.
        # For now, just a placeholder log.
        logger.info("AI analysis for remediation advice complete. (Placeholder)")

    def convert_to_format(self, markdown_filepath: str, output_format: str):
        """Converts the generated markdown report to other formats."""
        if output_format == 'md':
            logger.debug("Report already in Markdown format.")
            return

        if not os.path.exists(markdown_filepath):
            logger.error(f"Markdown report file not found for conversion: {markdown_filepath}")
            return

        try:
            with open(markdown_filepath, 'r') as f:
                md_content = f.read()

            if output_format == 'html':
                if not markdown:
                    logger.error("The 'markdown' library is required for HTML conversion. Please install it (`pip install markdown`).")
                    return
                html_content = markdown.markdown(md_content, extensions=['fenced_code', 'tables'])
                output_filename = os.path.splitext(markdown_filepath)[0] + ".html"
                with open(output_filename, 'w') as f:
                    f.write(html_content)
                logger.success(f"HTML report generated: {output_filename}")

            # Add PDF conversion logic here (e.g., using wkhtmltopdf or similar)
            elif output_format == 'pdf':
                logger.warning("PDF conversion requires external tools (e.g., wkhtmltopdf) and is not fully implemented.")
                # Example command: wkhtmltopdf input.html output.pdf
                # This would need to be integrated via run_command.

        except Exception as e:
            logger.error(f"Failed to convert report to {output_format}: {e}", exc_info=True)
