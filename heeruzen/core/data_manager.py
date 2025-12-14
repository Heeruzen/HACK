# heeruzen/core/data_manager.py

import os
import json
import time
from utils.logger import logger
from utils.helpers import get_engagement_data_path, ensure_dir_exists

class DataManager:
    def __init__(self):
        self.current_engagement_data = None
        self.engagement_data_dir_base = "engagement_data" # Default directory for storing engagement data
        logger.debug("DataManager initialized.")

    def set_current_engagement(self, engagement_data: dict):
        """Sets the currently active engagement data."""
        self.current_engagement_data = engagement_data
        engagement_name = engagement_data.get('name', 'default_engagement')
        engagement_dir = get_engagement_data_path(engagement_name)
        ensure_dir_exists(engagement_dir)
        self.save_engagement_data(engagement_data) # Save initial state

    def get_current_engagement(self) -> dict:
        """Retrieves the data for the current engagement."""
        if not self.current_engagement_data:
            logger.warning("No current engagement set. Load or initialize one first.")
            return None
        return self.current_engagement_data

    def get_current_findings(self) -> list:
        """Retrieves findings from the current engagement."""
        if self.current_engagement_data and 'findings' in self.current_engagement_data:
            return self.current_engagement_data['findings']
        return []

    def add_finding(self, finding: dict):
        """Adds a new finding to the current engagement."""
        if not self.current_engagement_data:
            logger.error("Cannot add finding: No current engagement is set.")
            return

        if 'findings' not in self.current_engagement_data:
            self.current_engagement_data['findings'] = []

        # Add a timestamp and unique ID if not present
        finding.setdefault('timestamp', time.time())
        finding.setdefault('id', f"finding_{int(time.time())}_{len(self.current_engagement_data['findings'])}")

        self.current_engagement_data['findings'].append(finding)
        logger.debug(f"Added finding: {finding.get('id')} - {finding.get('title', 'No Title')}")
        self.save_current_engagement()

    def log_event(self, event_type: str, message: str, details: dict = None):
        """Logs an event during the engagement."""
        if not self.current_engagement_data:
            logger.error("Cannot log event: No current engagement is set.")
            return

        if 'events' not in self.current_engagement_data:
            self.current_engagement_data['events'] = []

        event_log = {
            'timestamp': time.time(),
            'type': event_type,
            'message': message,
            'details': details or {}
        }
        self.current_engagement_data['events'].append(event_log)
        logger.debug(f"Logged event: [{event_type}] {message}")
        self.save_current_engagement()

    def save_current_engagement(self):
        """Saves the current engagement data to disk."""
        if self.current_engagement_data:
            engagement_name = self.current_engagement_data.get('name', 'default_engagement')
            self.save_engagement_data(self.current_engagement_data, engagement_name)

    def save_engagement_data(self, engagement_data: dict, engagement_name: str = None):
        """Saves engagement data to a JSON file."""
        if not engagement_name:
            engagement_name = engagement_data.get('name', 'default_engagement')

        engagement_dir = get_engagement_data_path(engagement_name)
        ensure_dir_exists(engagement_dir)
        file_path = os.path.join(engagement_dir, f"{engagement_name}.json")

        try:
            with open(file_path, 'w') as f:
                json.dump(engagement_data, f, indent=4)
            logger.debug(f"Engagement data saved to {file_path}")
        except Exception as e:
            logger.error(f"Failed to save engagement data to {file_path}: {e}")

    def load_engagement(self, engagement_name: str) -> dict:
        """Loads engagement data from a JSON file."""
        engagement_dir = get_engagement_data_path(engagement_name)
        file_path = os.path.join(engagement_dir, f"{engagement_name}.json")

        if not os.path.exists(file_path):
            logger.error(f"Engagement data file not found: {file_path}")
            return None

        try:
            with open(file_path, 'r') as f:
                data = json.load(f)
                logger.debug(f"Engagement data loaded from {file_path}")
                # Optionally set this as the current engagement if needed
                # self.set_current_engagement(data)
                return data
        except json.JSONDecodeError:
            logger.error(f"Error decoding JSON from {file_path}.")
            return None
        except Exception as e:
            logger.error(f"Failed to load engagement data from {file_path}: {e}")
            return None
