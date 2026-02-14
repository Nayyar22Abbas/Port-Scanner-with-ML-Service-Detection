"""
Port Scanner - Professional Network Analysis Tool

Main entry point for the Port Scanner application.
Initializes and runs the PySide6 GUI application.

Usage:
    python main.py
"""

import sys
from ui import PortScannerGUI
from PySide6.QtWidgets import QApplication


def main():
    """Initialize and run the application."""
    app = QApplication(sys.argv)
    
    # Create and show main window
    window = PortScannerGUI()
    window.show()
    
    # Run application
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
