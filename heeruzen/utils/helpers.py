# heeruzen/utils/helpers.py

import subprocess
import shlex
import os
from utils.logger import logger
from utils.config import config_manager

# Base path for resolving relative resources (e.g., engagement data, wordlists)
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

RESOURCE_EXTS = {".txt", ".lst", ".wordlist", ".dic"}

def _is_resource(path: str) -> bool:
    """Heuristically decide if a path is a non-executable resource (e.g., wordlist)."""
    lower_path = path.lower()
    return (
        os.path.splitext(path)[1].lower() in RESOURCE_EXTS
        or "wordlist" in lower_path
        or "seclists" in lower_path
        or "dirbuster" in lower_path
        or "dirb" in lower_path
    )

def run_command(command: str, capture_output: bool = True, shell: bool = False, target_dir: str = None) -> tuple:       
    """
    Executes a shell command.

    Args:
        command (str): The command to execute.
        capture_output (bool): Whether to capture stdout and stderr.
        shell (bool): Whether to use the shell. Use with caution.
        target_dir (str, optional): Directory to run the command in. Defaults to None.

    Returns:
        tuple: (stdout, stderr) or None if not capturing output.
    """
    logger.debug(f"Running command: '{command}' (shell={shell}, capture={capture_output})")

    try:
        if shell:
            process = subprocess.run(command, shell=True, capture_output=capture_output, text=True, cwd=target_dir)     
        else:
            args = shlex.split(command)
            process = subprocess.run(args, capture_output=capture_output, text=True, cwd=target_dir)

        if capture_output:
            return process.stdout.strip(), process.stderr.strip()
        else:
            return None, None
    except FileNotFoundError:
        logger.error(f"Command not found: {command.split()[0]}")
        return None, "Command not found"
    except Exception as e:
        logger.error(f"Error executing command '{command}': {e}")
        return None, str(e)

def get_tool_path(tool_name: str) -> str:
    """
    Finds the path to an executable tool.
    Checks common Kali Linux locations and PATH.
    """
    # Expand tilde and environment variables in case user passed a custom path
    tool_name_expanded = os.path.expandvars(os.path.expanduser(tool_name))

    # If the caller passed an explicit path (e.g., wordlist or local tool), honor it
    if os.path.sep in tool_name_expanded or tool_name_expanded.startswith("."):
        direct_path = tool_name_expanded
        if not os.path.isabs(direct_path):
            direct_path = os.path.join(PROJECT_ROOT, direct_path)
        if os.path.exists(direct_path):
            return os.path.abspath(direct_path)

    # Check PATH first
    if not config_manager.get('disable_path_check', False): # Option to disable PATH check
        for path in os.environ.get("PATH", "").split(os.pathsep):
            tool_path = os.path.join(path, tool_name_expanded)
            if os.path.exists(tool_path):
                if os.access(tool_path, os.X_OK) or _is_resource(tool_path):
                    return tool_path

    # Check common Kali locations (can be expanded)
    common_paths = [
        "/usr/bin/", "/usr/local/bin/", "/opt/", "/pentest/tools/", "/home/kali/tools/",
        "/usr/local/sbin/", "/usr/sbin/", "/sbin/"
    ]
    for path in common_paths:
        tool_path = os.path.join(path, tool_name_expanded)
        if os.path.exists(tool_path):
            if os.access(tool_path, os.X_OK) or _is_resource(tool_path):
                return tool_path

    # Wordlist/resource-specific common locations (no exec bit required)
    resource_bases = [
        "/usr/share/wordlists",
        "/usr/share/wordlists/dirbuster",
        "/usr/share/wordlists/dirb",
        "/usr/share/seclists",
        "/usr/share/seclists/Discovery",
        "/usr/share/seclists/Discovery/Web-Content",
    ]
    name_only = os.path.basename(tool_name_expanded)
    for base in resource_bases:
        for candidate in (os.path.join(base, tool_name_expanded), os.path.join(base, name_only)):
            if os.path.exists(candidate) and _is_resource(candidate):
                return os.path.abspath(candidate)

    logger.warning(f"Tool '{tool_name}' not found in PATH or common directories.")
    return None

def get_engagement_data_path(engagement_name: str) -> str:
    """Returns the directory path for engagement data."""
    data_dir = config_manager.get('data_directory', 'engagement_data')
    if not os.path.isabs(data_dir):
        data_dir = os.path.join(PROJECT_ROOT, data_dir)
    return os.path.abspath(os.path.join(data_dir, engagement_name))

def ensure_dir_exists(dir_path: str):
    """Ensures a directory exists, creating it if necessary."""
    if not os.path.exists(dir_path):
        try:
            os.makedirs(dir_path)
            logger.debug(f"Created directory: {dir_path}")
        except OSError as e:
            logger.error(f"Failed to create directory {dir_path}: {e}")
            raise
