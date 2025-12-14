A chronological log of significant events during the engagement.

{% for event in events %}
- **[{{ event.timestamp }}]** `{{ event.type }}`: {{ event.message }}
  {% if event.details %}
  - **Details:**
    {% for key, value in event.details.items() %}
    - `{{ key }}`: `{{ value }}`
    {% endfor %}
  {% endif %}
{% endfor %}
