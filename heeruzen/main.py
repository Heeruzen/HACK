# heeruzen/main.py

from core.cli import HeeruzenCLI
from utils.logger import logger

def main():
    """Main function to run Heeruzen CLI."""
    cli = HeeruzenCLI()
    cli.run()

if __name__ == "__main__":
    main()
