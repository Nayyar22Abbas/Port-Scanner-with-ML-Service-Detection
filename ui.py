"""
GUI implementation for Port Scanner using PySide6.

This module provides a complete graphical user interface with real-time updates,
proper threading, and dark mode styling.
"""

import sys
import threading
from pathlib import Path
from datetime import datetime
from typing import Optional

from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QSpinBox, QDoubleSpinBox, QPushButton,
    QTableWidget, QTableWidgetItem, QFileDialog, QHeaderView,
    QProgressBar, QMessageBox, QGroupBox, QPlainTextEdit
)
from PySide6.QtCore import Qt, QThread, Signal, Slot
from PySide6.QtGui import QColor, QFont, QIcon

from scanner import PortScanner, ScanResult
from utils import validate_ip, validate_port_range, export_report


class ScannerWorker(QThread):
    """
    Worker thread for running port scans without blocking the UI.
    
    This class runs in a separate thread and emits signals to update the UI.
    """
    
    # Define signals
    progress_update = Signal(int, str)  # port, status
    result_found = Signal(ScanResult)   # scan result
    scan_finished = Signal(list, float)  # results, scan_time
    scan_error = Signal(str)  # error message
    console_message = Signal(str)  # console output
    
    def __init__(
        self,
        target: str,
        start_port: int,
        end_port: int,
        threads: int,
        timeout: float
    ):
        """
        Initialize the scanner worker.
        
        Args:
            target: Target IP or hostname
            start_port: Starting port
            end_port: Ending port
            threads: Number of threads
            timeout: Socket timeout
        """
        super().__init__()
        
        self.target = target
        self.start_port = start_port
        self.end_port = end_port
        self.threads = threads
        self.timeout = timeout
        self.scanner: Optional[PortScanner] = None
    
    def run(self):
        """Run the port scan in the worker thread."""
        try:
            # Emit starting message
            from datetime import datetime
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            
            self.console_message.emit(f"Starting Port Scanner {timestamp}")
            self.console_message.emit(f"Target: {self.target}")
            self.console_message.emit(f"Port Range: {self.start_port}-{self.end_port}")
            self.console_message.emit(f"Threads: {self.threads}, Timeout: {self.timeout}s")
            self.console_message.emit("")
            self.console_message.emit(f"Initiating TCP Scan at {timestamp}")
            
            # Create scanner
            self.scanner = PortScanner(
                target=self.target,
                start_port=self.start_port,
                end_port=self.end_port,
                threads=self.threads,
                timeout=self.timeout,
                progress_callback=self._progress_callback,
                result_callback=self._result_callback
            )
            
            # Start scan
            results, scan_time = self.scanner.start_scan()
            
            # Emit completion messages
            open_ports = [r for r in results if r.status == "Open"]
            closed_ports = [r for r in results if r.status == "Closed"]
            filtered_ports = [r for r in results if r.status == "Filtered"]
            
            self.console_message.emit("")
            self.console_message.emit(f"Completed TCP Scan at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}, {scan_time:.2f}s elapsed")
            self.console_message.emit(f"({len(results)} total ports)")
            self.console_message.emit("")
            
            for result in open_ports:
                if result.service:
                    self.console_message.emit(f"Discovered open port {result.port}/tcp - {result.service}")
                else:
                    self.console_message.emit(f"Discovered open port {result.port}/tcp")
            
            self.console_message.emit("")
            self.console_message.emit(f"Scan Summary:")
            self.console_message.emit(f"  Open: {len(open_ports)}")
            self.console_message.emit(f"  Closed: {len(closed_ports)}")
            self.console_message.emit(f"  Filtered: {len(filtered_ports)}")
            
            # Emit finished signal
            self.scan_finished.emit(results, scan_time)
        
        except Exception as e:
            self.scan_error.emit(str(e))
    
    def _progress_callback(self, port: int, status: str):
        """Callback for progress updates."""
        self.progress_update.emit(port, status)
    
    def _result_callback(self, result: ScanResult):
        """Callback for found results."""
        self.result_found.emit(result)
    
    def stop_scan(self):
        """Stop the scanner."""
        if self.scanner:
            self.scanner.stop_scan()


class PortScannerGUI(QMainWindow):
    """
    Main GUI window for the Port Scanner application.
    
    Provides a complete interface for configuring and running port scans
    with real-time progress and result display.
    """
    
    def __init__(self):
        """Initialize the GUI window."""
        super().__init__()
        
        self.setWindowTitle("Port Scanner - Professional Network Analyzer")
        self.setGeometry(50, 50, 1820, 1000)  # Optimized for 1920x1080 screens
        
        # Scan state
        self.is_scanning = False
        self.scan_results = []
        self.all_scan_results = []
        self.scan_time = 0.0
        self.scan_worker: Optional[ScannerWorker] = None
        
        # Setup UI
        self._setup_ui()
        self._apply_dark_theme()
    
    def _setup_ui(self):
        """Setup the main user interface."""
        # Central widget
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QHBoxLayout(central_widget)
        
        # Left panel - Input controls (compact)
        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        left_layout.setSpacing(5)
        left_layout.setContentsMargins(10, 10, 10, 10)
        
        # Title
        title_label = QLabel("Port Scanner")
        title_font = QFont()
        title_font.setPointSize(12)
        title_font.setBold(True)
        title_label.setFont(title_font)
        left_layout.addWidget(title_label)
        
        # Target input
        target_label = QLabel("Target:")
        left_layout.addWidget(target_label)
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("e.g., 192.168.1.1")
        self.target_input.setText("127.0.0.1")
        self.target_input.setMaximumHeight(28)
        left_layout.addWidget(self.target_input)
        
        # Port range group
        port_range_group = QGroupBox("Port Range")
        port_range_group.setMinimumHeight(80)
        port_range_layout = QVBoxLayout()
        port_range_layout.setSpacing(3)
        port_range_layout.setContentsMargins(8, 8, 8, 8)
        
        # Start port
        start_layout = QHBoxLayout()
        start_label = QLabel("Start:")
        start_label.setMaximumWidth(50)
        self.start_port_input = QSpinBox()
        self.start_port_input.setMinimum(1)
        self.start_port_input.setMaximum(65535)
        self.start_port_input.setValue(1)
        self.start_port_input.setMaximumHeight(26)
        start_layout.addWidget(start_label)
        start_layout.addWidget(self.start_port_input)
        port_range_layout.addLayout(start_layout)
        
        # End port
        end_layout = QHBoxLayout()
        end_label = QLabel("End:")
        end_label.setMaximumWidth(50)
        self.end_port_input = QSpinBox()
        self.end_port_input.setMinimum(1)
        self.end_port_input.setMaximum(65535)
        self.end_port_input.setValue(1000)
        self.end_port_input.setMaximumHeight(26)
        end_layout.addWidget(end_label)
        end_layout.addWidget(self.end_port_input)
        port_range_layout.addLayout(end_layout)
        
        port_range_group.setLayout(port_range_layout)
        left_layout.addWidget(port_range_group)
        
        # Scan options
        scan_group = QGroupBox("Scan Options")
        scan_group.setMinimumHeight(80)
        scan_layout = QVBoxLayout()
        scan_layout.setSpacing(3)
        scan_layout.setContentsMargins(8, 8, 8, 8)
        
        # Threads
        threads_layout = QHBoxLayout()
        threads_label = QLabel("Threads:")
        threads_label.setMaximumWidth(60)
        self.threads_input = QSpinBox()
        self.threads_input.setMinimum(1)
        self.threads_input.setMaximum(500)
        self.threads_input.setValue(100)
        self.threads_input.setMaximumHeight(26)
        threads_layout.addWidget(threads_label)
        threads_layout.addWidget(self.threads_input)
        scan_layout.addLayout(threads_layout)
        
        # Timeout
        timeout_layout = QHBoxLayout()
        timeout_label = QLabel("Timeout:")
        timeout_label.setMaximumWidth(60)
        self.timeout_input = QDoubleSpinBox()
        self.timeout_input.setMinimum(0.1)
        self.timeout_input.setMaximum(10.0)
        self.timeout_input.setValue(0.5)
        self.timeout_input.setSingleStep(0.1)
        self.timeout_input.setMaximumHeight(26)
        timeout_layout.addWidget(timeout_label)
        timeout_layout.addWidget(self.timeout_input)
        scan_layout.addLayout(timeout_layout)
        
        scan_group.setLayout(scan_layout)
        left_layout.addWidget(scan_group)
        
        # Buttons (2 columns, compact)
        button_layout = QHBoxLayout()
        button_layout.setSpacing(4)
        
        self.start_button = QPushButton("Start")
        self.start_button.setStyleSheet("background-color: #4CAF50; color: white; font-weight: bold; padding: 6px;")
        self.start_button.setMaximumHeight(28)
        self.start_button.clicked.connect(self._on_start_scan)
        button_layout.addWidget(self.start_button)
        
        self.stop_button = QPushButton("Stop")
        self.stop_button.setStyleSheet("background-color: #f44336; color: white; font-weight: bold; padding: 6px;")
        self.stop_button.setMaximumHeight(28)
        self.stop_button.clicked.connect(self._on_stop_scan)
        self.stop_button.setEnabled(False)
        button_layout.addWidget(self.stop_button)
        
        self.export_button = QPushButton("Export")
        self.export_button.setStyleSheet("background-color: #2196F3; color: white; font-weight: bold; padding: 6px;")
        self.export_button.setMaximumHeight(28)
        self.export_button.clicked.connect(self._on_export_report)
        button_layout.addWidget(self.export_button)
        
        self.clear_button = QPushButton("Clear")
        self.clear_button.setStyleSheet("background-color: #FF9800; color: white; font-weight: bold; padding: 6px;")
        self.clear_button.setMaximumHeight(28)
        self.clear_button.clicked.connect(self._on_clear_results)
        button_layout.addWidget(self.clear_button)
        
        left_layout.addLayout(button_layout)
        
        # Status label (compact)
        self.status_label = QLabel("Status: Idle")
        self.status_label.setStyleSheet("font-weight: bold; color: #4CAF50; font-size: 9pt;")
        self.status_label.setMaximumHeight(18)
        left_layout.addWidget(self.status_label)
        
        # Progress bar (compact)
        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        self.progress_bar.setMaximumHeight(18)
        left_layout.addWidget(self.progress_bar)
        
        # Stats label (larger)
        self.stats_label = QLabel("Ready to scan...")
        self.stats_label.setWordWrap(True)
        self.stats_label.setStyleSheet("font-size: 10pt; padding: 8px; background-color: #353535; border-radius: 4px;")
        self.stats_label.setMinimumHeight(80)
        left_layout.addWidget(self.stats_label)
        
        left_layout.addStretch()
        
        # Right panel - Results and console
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        right_layout.setSpacing(5)
        right_layout.setContentsMargins(10, 10, 10, 10)
        
        # Results header
        results_label = QLabel("Scan Results (Open Ports)")
        results_font = QFont()
        results_font.setPointSize(11)
        results_font.setBold(True)
        results_label.setFont(results_font)
        right_layout.addWidget(results_label)
        
        # Results table (compact)
        self.results_table = QTableWidget()
        self.results_table.setColumnCount(4)
        self.results_table.setHorizontalHeaderLabels(["Port", "Service", "Status", "Banner"])
        
        # Configure table appearance
        header = self.results_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.Stretch)
        
        # Set column widths (more compact)
        self.results_table.setColumnWidth(1, 150)
        self.results_table.setColumnWidth(3, 200)
        
        self.results_table.setAlternatingRowColors(True)
        self.results_table.setStyleSheet("font-size: 9pt;")
        right_layout.addWidget(self.results_table, 35)
        
        # Console output (larger)
        console_label = QLabel("Console")
        console_font = QFont()
        console_font.setPointSize(9)
        console_font.setBold(True)
        console_label.setFont(console_font)
        console_label.setMaximumHeight(16)
        right_layout.addWidget(console_label)
        
        self.console_output = QPlainTextEdit()
        self.console_output.setReadOnly(True)
        self.console_output.setStyleSheet(
            "background-color: #1a1a1a; color: #00ff00; font-family: 'Courier New'; font-size: 8pt;"
        )
        right_layout.addWidget(self.console_output, 65)
        
        # Add panels to main layout (30% left, 70% right for better display)
        main_layout.addWidget(left_panel, 28)
        main_layout.addWidget(right_panel, 72)
        
        # Initialize progress tracking
        self.current_port = 0
        self.total_ports = 0
    
    def _apply_dark_theme(self):
        """Apply dark theme styling to the application."""
        dark_stylesheet = """
            QMainWindow {
                background-color: #1e1e1e;
                color: #ffffff;
            }
            QWidget {
                background-color: #2d2d2d;
                color: #ffffff;
            }
            QLineEdit, QSpinBox, QDoubleSpinBox {
                background-color: #3d3d3d;
                color: #ffffff;
                border: 1px solid #555555;
                padding: 5px;
                border-radius: 4px;
            }
            QLabel {
                color: #ffffff;
            }
            QGroupBox {
                color: #ffffff;
                border: 1px solid #555555;
                border-radius: 5px;
                margin-top: 10px;
                padding-top: 10px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                subcontrol-position: top left;
                padding: 0 3px;
            }
            QPushButton {
                border-radius: 4px;
                border: none;
                font-weight: bold;
                min-height: 35px;
            }
            QPushButton:hover {
                opacity: 0.8;
            }
            QPushButton:pressed {
                opacity: 0.6;
            }
            QTableWidget {
                background-color: #3d3d3d;
                alternate-background-color: #353535;
                gridline-color: #555555;
                color: #ffffff;
                border: 1px solid #555555;
            }
            QTableWidget::item {
                padding: 5px;
            }
            QHeaderView::section {
                background-color: #1a1a1a;
                color: #ffffff;
                padding: 5px;
                border: 1px solid #555555;
            }
            QProgressBar {
                background-color: #3d3d3d;
                border: 1px solid #555555;
                border-radius: 5px;
                text-align: center;
            }
            QProgressBar::chunk {
                background-color: #4CAF50;
                border-radius: 3px;
            }
            QMessageBox {
                background-color: #2d2d2d;
            }
            QMessageBox QLabel {
                color: #ffffff;
            }
            QMessageBox QPushButton {
                min-width: 60px;
            }
        """
        self.setStyleSheet(dark_stylesheet)
    
    def _on_start_scan(self):
        """Handle start scan button click."""
        # Validate inputs
        target = self.target_input.text().strip()
        if not target:
            QMessageBox.warning(self, "Input Error", "Please enter a target IP or hostname")
            return
        
        # Parse target:port format
        start_port = self.start_port_input.value()
        end_port = self.end_port_input.value()
        
        if ':' in target:
            try:
                host_part, port_str = target.rsplit(':', 1)
                port_num = int(port_str)
                if 1 <= port_num <= 65535:
                    target = host_part  # Use just the hostname/IP
                    start_port = port_num
                    end_port = port_num
                    self.start_port_input.setValue(port_num)
                    self.end_port_input.setValue(port_num)
            except (ValueError, IndexError):
                pass
        
        if not validate_ip(target):
            QMessageBox.warning(self, "Invalid Target", f"Invalid IP address or hostname: {target}")
            return
        
        is_valid, error_msg = validate_port_range(start_port, end_port)
        
        if not is_valid:
            QMessageBox.warning(self, "Invalid Port Range", error_msg)
            return
        
        threads = self.threads_input.value()
        timeout = self.timeout_input.value()
        
        # Update UI state
        self.is_scanning = True
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.target_input.setEnabled(False)
        self.start_port_input.setEnabled(False)
        self.end_port_input.setEnabled(False)
        self.threads_input.setEnabled(False)
        self.timeout_input.setEnabled(False)
        self.export_button.setEnabled(False)
        self.clear_button.setEnabled(False)
        
        # Update status
        self.status_label.setText("Status: Scanning...")
        self.status_label.setStyleSheet("font-weight: bold; color: #FFC107;")
        self.progress_bar.setValue(0)
        self.scan_results.clear()
        self.results_table.setRowCount(0)
        
        # Calculate total ports
        self.total_ports = end_port - start_port + 1
        self.current_port = 0
        
        # Clear console
        self.console_output.clear()
        
        # Create and start scanner worker
        self.scan_worker = ScannerWorker(target, start_port, end_port, threads, timeout)
        self.scan_worker.progress_update.connect(self._on_progress_update)
        self.scan_worker.result_found.connect(self._on_result_found)
        self.scan_worker.scan_finished.connect(self._on_scan_finished)
        self.scan_worker.scan_error.connect(self._on_scan_error)
        self.scan_worker.console_message.connect(self._on_console_message)
        self.scan_worker.start()
    
    def _on_stop_scan(self):
        """Handle stop scan button click."""
        if self.scan_worker:
            self.scan_worker.stop_scan()
            self.status_label.setText("Status: Stopping...")
            self.status_label.setStyleSheet("font-weight: bold; color: #f44336;")
    
    def _on_progress_update(self, port: int, status: str):
        """Update progress during scan."""
        if status == "Open":
            self.current_port += 1
            # Progress is updated when result is found
        else:
            self.current_port += 1
        
        # Update progress bar
        progress = int((self.current_port / self.total_ports) * 100)
        self.progress_bar.setValue(progress)
        
        self.stats_label.setText(
            f"Scanning... Port: {port} | Progress: {self.current_port}/{self.total_ports}"
        )
    
    def _on_result_found(self, result: ScanResult):
        """Handle when a result is found (only called for open ports)."""
        # Store for later display
        self.scan_results.append(result)
    
    def _add_result_to_table(self, result: ScanResult):
        """Add a result row to the results table."""
        row_position = self.results_table.rowCount()
        self.results_table.insertRow(row_position)
        
        # Port
        port_item = QTableWidgetItem(str(result.port))
        port_item.setForeground(QColor("#4CAF50"))
        self.results_table.setItem(row_position, 0, port_item)
        
        # Service
        service_item = QTableWidgetItem(result.service)
        self.results_table.setItem(row_position, 1, service_item)
        
        # Status
        status_item = QTableWidgetItem(result.status)
        status_item.setForeground(QColor("#4CAF50"))
        self.results_table.setItem(row_position, 2, status_item)
        
        # Banner - ensure it's not None
        banner_text = result.banner if result.banner else "(no banner)"
        banner_item = QTableWidgetItem(banner_text)
        self.results_table.setItem(row_position, 3, banner_item)
    
    def _on_scan_finished(self, results: list, scan_time: float):
        """Handle scan completion."""
        self.scan_time = scan_time
        self.is_scanning = False
        
        # Store all results for filtering
        self.all_scan_results = results
        
        # Update UI state
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.target_input.setEnabled(True)
        self.start_port_input.setEnabled(True)
        self.end_port_input.setEnabled(True)
        self.threads_input.setEnabled(True)
        self.timeout_input.setEnabled(True)
        self.export_button.setEnabled(True)
        self.clear_button.setEnabled(True)
        
        # Update status
        self.status_label.setText("Status: Completed")
        self.status_label.setStyleSheet("font-weight: bold; color: #4CAF50;")
        self.progress_bar.setValue(100)
        
        # Update statistics with all port statuses
        open_count = len([r for r in results if r.status == "Open"])
        closed_count = len([r for r in results if r.status == "Closed"])
        filtered_count = len([r for r in results if r.status == "Filtered"])
        self.stats_label.setText(
            f"Scan Complete!\n"
            f"Total Ports Scanned: {self.total_ports}\n"
            f"Open: {open_count} | Closed: {closed_count} | Filtered: {filtered_count}\n"
            f"Scan Duration: {scan_time:.2f} seconds"
        )
        
        # Refresh table with filter
        self._refresh_table_filter()
    
    def _refresh_table_filter(self):
        """Rebuild table to show only open ports."""
        # Clear table
        self.results_table.setRowCount(0)
        
        # Filter and add results (only open ports)
        if not hasattr(self, 'all_scan_results') or not self.all_scan_results:
            return  # No results yet
        
        for result in self.all_scan_results:
            # Only show open ports
            if result.status != "Open":
                continue
            
            row_position = self.results_table.rowCount()
            self.results_table.insertRow(row_position)
            
            # Add items - ensure we have valid data
            port_str = str(result.port) if result.port else ""
            service_str = result.service if result.service else ""
            status_str = result.status if result.status else ""
            banner_str = result.banner if result.banner else ""
            
            port_item = QTableWidgetItem(port_str)
            service_item = QTableWidgetItem(service_str)
            status_item = QTableWidgetItem(status_str)
            banner_item = QTableWidgetItem(banner_str)
            
            self.results_table.setItem(row_position, 0, port_item)
            self.results_table.setItem(row_position, 1, service_item)
            self.results_table.setItem(row_position, 2, status_item)
            self.results_table.setItem(row_position, 3, banner_item)
            
            # Color code - all open ports are green
            status_item.setForeground(QColor("#4CAF50"))  # Green
    
    def _on_scan_error(self, error: str):
        """Handle scan error."""
        self.is_scanning = False
        
        # Update UI state
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.target_input.setEnabled(True)
        self.start_port_input.setEnabled(True)
        self.end_port_input.setEnabled(True)
        self.threads_input.setEnabled(True)
        self.timeout_input.setEnabled(True)
        
        # Update status
        self.status_label.setText("Status: Error")
        self.status_label.setStyleSheet("font-weight: bold; color: #f44336;")
        
        QMessageBox.critical(self, "Scan Error", f"An error occurred during scanning:\n\n{error}")
    
    def _on_console_message(self, message: str):
        """Handle console message output."""
        self.console_output.appendPlainText(message)
        # Auto-scroll to bottom
        self.console_output.verticalScrollBar().setValue(
            self.console_output.verticalScrollBar().maximum()
        )
    
    def _on_export_report(self):
        """Handle export report button click."""
        if not self.scan_results:
            QMessageBox.warning(self, "No Results", "No scan results to export. Please run a scan first.")
            return
        
        # File dialog
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Save Report",
            f"port_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
            "Text Files (*.txt);;All Files (*)"
        )
        
        if not file_path:
            return
        
        # Export
        results_data = [
            (r.port, r.status, r.service, r.banner)
            for r in self.scan_results
        ]
        
        success = export_report(
            results_data,
            self.target_input.text(),
            self.start_port_input.value(),
            self.end_port_input.value(),
            self.scan_time,
            file_path
        )
        
        if success:
            QMessageBox.information(self, "Export Successful", f"Report exported to:\n{file_path}")
        else:
            QMessageBox.warning(self, "Export Failed", "Failed to export report.")
    
    def _on_clear_results(self):
        """Handle clear results button click."""
        self.scan_results.clear()
        self.results_table.setRowCount(0)
        self.progress_bar.setValue(0)
        self.status_label.setText("Status: Idle")
        self.status_label.setStyleSheet("font-weight: bold; color: #4CAF50;")
        self.stats_label.setText("Ready to scan...")
        self.current_port = 0
        self.total_ports = 0
