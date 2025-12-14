# heeruzen/utils/logger.py

import logging
from functools import wraps
from colorama import Fore, Style, init

init(autoreset=True) # Initialize Colorama

class HackerStyleFormatter(logging.Formatter):
    """Custom formatter for a hacker-style console output."""
    def format(self, record):
        level_map = {
            logging.DEBUG: f"{Fore.CYAN}[DEBUG]{Style.RESET_ALL}",
            logging.INFO: f"{Fore.GREEN}[INFO]{Style.RESET_ALL}",
            logging.WARNING: f"{Fore.YELLOW}[WARN]{Style.RESET_ALL}",
            logging.ERROR: f"{Fore.RED}[ERROR]{Style.RESET_ALL}",
            logging.CRITICAL: f"{Fore.MAGENTA}[CRITICAL]{Style.RESET_ALL}",
        }
        level_color = level_map.get(record.levelno, f"{Fore.WHITE}[{record.levelname}]{Style.RESET_ALL}")
        message = record.getMessage()
        prefix = f"{Fore.WHITE}:::{Style.RESET_ALL} "
        return f"{level_color} {prefix}{message}"

def setup_logger():
    """Sets up the logger with custom formatting."""
    logger = logging.getLogger('heeruzen')
    logger.setLevel(logging.DEBUG) # Log everything from DEBUG up

    if not logger.handlers:
        ch = logging.StreamHandler()
        ch.setLevel(logging.DEBUG)
        formatter = HackerStyleFormatter()
        ch.setFormatter(formatter)
        logger.addHandler(ch)
    return logger

logger = setup_logger()

def log_command(command_func):
    """Decorator to log the execution of a command."""
    @wraps(command_func)
    def wrapper(*args, **kwargs):
        command_name = command_func.__name__.replace('_', '-').upper()
        logger.info(f"Executing command: {command_name}")
        try:
            result = command_func(*args, **kwargs)
            # Use the custom success banner for command execution
            print(f"{Fore.GREEN}{COMMAND_SUCCESS_BANNER}{Style.RESET_ALL}")
            return result
        except Exception as e:
            logger.error(f"Command '{command_name}' failed: {e}", exc_info=True)
            print(f"{Fore.RED}{ERROR_BANNER}{Style.RESET_ALL}")
            raise
    return wrapper

# Add a success method to the logger instance for convenience
def success_log(self, message, *args, **kwargs):
    self.log(logging.INFO, f"{Fore.GREEN}[SUCCESS]{Style.RESET_ALL} {message}", *args, **kwargs)
logging.Logger.success = success_log
