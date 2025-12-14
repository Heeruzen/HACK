This report details the findings of an automated penetration test conducted against the target system.

The engagement identified **{{ critical_count }} critical**, **{{ high_count }} high**, and **{{ medium_count }} medium** severity vulnerabilities.

{% if critical_vulns %}
Key critical findings include:
{% for vuln in critical_vulns %}
- **{{ vuln.title }}**: Likely exploitable for full system compromise.
{% endfor %}
{% endif %}

Further details and remediation steps are provided in the subsequent sections.
