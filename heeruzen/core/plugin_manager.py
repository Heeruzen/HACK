# heeruzen/core/plugin_manager.py

import os
import shutil
import importlib
import sys
from utils.logger import logger
from utils.ascii_art import LOADING_SPINNER
from utils.helpers import ensure_dir_exists # Import ensure_dir_exists

class PluginManager:
    def __init__(self, plugin_dir="plugins"):
        self.plugin_dir = plugin_dir
        self.loaded_plugins = {} # Stores plugin name -> plugin instance
        self.plugin_metadata = {} # Stores plugin name -> {path, version, description}
        self._ensure_plugin_dir()
        self._load_installed_plugins()

    def _ensure_plugin_dir(self):
        """Ensures the plugins directory exists."""
        ensure_dir_exists(self.plugin_dir) # Use helper function
        logger.debug(f"Plugin directory '{self.plugin_dir}' ensured.")

    def _load_installed_plugins(self):
        """Loads plugins that are already in the plugin directory."""
        logger.debug(f"Scanning for installed plugins in '{self.plugin_dir}'...")

        # Add plugin directory to sys.path so imports work correctly
        if self.plugin_dir not in sys.path:
            sys.path.insert(0, self.plugin_dir)

        for item in os.listdir(self.plugin_dir):
            item_path = os.path.join(self.plugin_dir, item)
            if os.path.isdir(item_path):
                plugin_name = item
                # Basic check for plugin structure (expecting __init__.py and module.py)
                if os.path.exists(os.path.join(item_path, '__init__.py')) and \
                   os.path.exists(os.path.join(item_path, 'module.py')):

                    module_name_for_import = f"{plugin_name}.module" # e.g., "example_plugin.module"

                    try:
                        # Dynamically import the plugin module
                        plugin_module = importlib.import_module(module_name_for_import)

                        # Assume plugin module has a class named 'Plugin'
                        if hasattr(plugin_module, 'Plugin'):
                            plugin_instance = plugin_module.Plugin()
                            self.loaded_plugins[plugin_name] = plugin_instance
                            self.plugin_metadata[plugin_name] = {
                                "path": item_path,
                                "version": getattr(plugin_instance, 'version', 'N/A'),
                                "description": getattr(plugin_instance, 'description', 'No description available.')     
                            }
                            logger.info(f"Loaded plugin: '{plugin_name}' (v{self.plugin_metadata[plugin_name]['version']})")
                        else:
                            logger.warning(f"Plugin '{plugin_name}' found but lacks a 'Plugin' class in module.py. Skipping.")
                    except ImportError as e:
                        logger.error(f"Failed to import plugin module '{module_name_for_import}': {e}. Ensure plugin structure is correct.", exc_info=True)
                    except Exception as e:
                        logger.error(f"Failed to load plugin '{plugin_name}': {e}", exc_info=True)
                else:
                    logger.debug(f"Directory '{item}' in '{self.plugin_dir}' does not appear to be a valid plugin (missing __init__.py or module.py). Skipping.")

    def install_plugin(self, plugin_source_path: str):
        """Installs a plugin from a given path."""
        logger.info(f"Attempting to install plugin from: {plugin_source_path}")
        if not os.path.exists(plugin_source_path):
            logger.error(f"Plugin source path does not exist: {plugin_source_path}")
            return

        plugin_name = None
        if os.path.isdir(plugin_source_path):
            plugin_name = os.path.basename(plugin_source_path)
            destination_path = os.path.join(self.plugin_dir, plugin_name)

            if os.path.exists(destination_path):
                logger.warning(f"Plugin '{plugin_name}' already exists. Overwriting.")
                try:
                    shutil.rmtree(destination_path)
                except OSError as e:
                    logger.error(f"Failed to remove existing plugin directory {destination_path}: {e}")
                    return

            try:
                shutil.copytree(plugin_source_path, destination_path)
                logger.success(f"Plugin '{plugin_name}' copied to '{destination_path}'.")
                # Reload plugins to include the new one
                self._load_installed_plugins() # This will reload everything, could be optimized
            except Exception as e:
                logger.error(f"Failed to copy plugin directory: {e}", exc_info=True)

        elif plugin_source_path.endswith('.zip'):
            logger.warning("ZIP file installation is not fully implemented. Please provide a directory.")
            # Basic zip handling - would require more robust error checking and extraction logic
            try:
                import zipfile
                with zipfile.ZipFile(plugin_source_path, 'r') as zip_ref:
                    # Attempt to infer plugin name from zip structure or filename
                    plugin_name = os.path.splitext(os.path.basename(plugin_source_path))[0]
                    if plugin_name == "__MACOSX": # Handle common macOS zip artifacts
                        logger.warning("Detected macOS __MACOSX directory, attempting to find actual plugin folder.")   
                        # This is simplistic, real handling would be more complex
                        for member in zip_ref.namelist():
                            if member.endswith('/') and len(member.split('/')) == 2:
                                plugin_name = member.split('/')[0]
                                break
                        if plugin_name == "__MACOSX": # Still couldn't find a clear name
                            logger.error("Could not determine plugin name from zip file structure.")
                            return

                    destination_path = os.path.join(self.plugin_dir, plugin_name)

                    # Ensure plugin directory doesn't exist before extraction
                    if os.path.exists(destination_path):
                        logger.warning(f"Plugin directory '{plugin_name}' already exists. Overwriting.")
                        shutil.rmtree(destination_path)

                    zip_ref.extractall(destination_path)
                    logger.success(f"Plugin '{plugin_name}' extracted to '{destination_path}'.")
                    self._load_installed_plugins()
            except ImportError:
                logger.error("The 'zipfile' module is required for ZIP installation. Please ensure it's available.")    
            except zipfile.BadZipFile:
                logger.error(f"The file '{plugin_source_path}' is not a valid zip file.")
            except Exception as e:
                logger.error(f"Failed to extract plugin from zip file: {e}", exc_info=True)
        else:
            logger.error("Unsupported plugin format. Please provide a directory or a .zip file.")

    def list_plugins(self):
        """Lists all currently loaded plugins."""
        if not self.plugin_metadata:
            logger.info("No plugins are currently loaded.")
            return

        print(f"\n{Fore.CYAN}--- Heeruzen Loaded Plugins ---{Style.RESET_ALL}")
        for name, meta in self.plugin_metadata.items():
            print(f"  - {Fore.YELLOW}{name}{Style.RESET_ALL} (v{meta['version']})")
            print(f"    Description: {meta['description']}")
            print(f"    Path: {meta['path']}")
        print(f"{Fore.CYAN}-----------------------------{Style.RESET_ALL}\n")

    def get_plugin(self, plugin_name: str):
        """Retrieves an instance of a loaded plugin."""
        return self.loaded_plugins.get(plugin_name)
