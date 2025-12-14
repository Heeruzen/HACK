# heeruzen/utils/config.py

import os
import json
from utils.logger import logger

class ConfigManager:
    def __init__(self, config_file="config.json"):
        self.config_file = config_file
        self.config = {}
        self.load_config()

    def load_config(self):
        """Loads configuration from the JSON file."""
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r') as f:
                    self.config = json.load(f)
                    logger.debug(f"Configuration loaded from {self.config_file}")
            except json.JSONDecodeError:
                logger.error(f"Error decoding JSON from {self.config_file}. Using default empty config.")
                self.config = {}
            except Exception as e:
                logger.error(f"Failed to load config file {self.config_file}: {e}")
                self.config = {}
        else:
            logger.debug(f"Config file {self.config_file} not found. Starting with empty config.")
            self.config = {}

    def save_config(self):
        """Saves the current configuration to the JSON file."""
        try:
            with open(self.config_file, 'w') as f:
                json.dump(self.config, f, indent=4)
                logger.debug(f"Configuration saved to {self.config_file}")
        except Exception as e:
            logger.error(f"Failed to save config file {self.config_file}: {e}")

    def get(self, key, default=None):
        """Gets a configuration value."""
        return self.config.get(key, default)

    def set(self, key, value):
        """Sets a configuration value."""
        self.config[key] = value
        self.save_config()

# Global config manager instance
config_manager = ConfigManager()
