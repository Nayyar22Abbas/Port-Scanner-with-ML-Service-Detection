"""
Core port scanning logic using TCP connect scans with threading.

This module handles port scanning with optional ML-based service detection.
"""

import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Optional, List, Tuple
from dataclasses import dataclass

from utils import resolve_hostname, get_service_name

# Try to import ML classifier (optional - graceful fallback if not available)
try:
    from ml_classifier import BannerServiceClassifier
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False
    print("⚠️  ML classifier not available. Install: pip install scikit-learn pandas numpy")


@dataclass
class ScanResult:
    """Data class to store individual port scan results."""
    port: int
    status: str  # "Open", "Closed"
    service: str = ""
    banner: str = ""


class PortScanner:
    """
    TCP Port Scanner with threading support and progress callbacks.
    
    This class provides a complete port scanning interface using TCP connect scans
    with configurable threading and timeout settings.
    """
    
    def __init__(
        self,
        target: str,
        start_port: int,
        end_port: int,
        threads: int = 100,
        timeout: float = 0.5,
        progress_callback: Optional[Callable[[int, str], None]] = None,
        result_callback: Optional[Callable[[ScanResult], None]] = None,
        use_ml_classifier: bool = True
    ):
        """
        Initialize the port scanner.
        
        Args:
            target: Target IP address or hostname
            start_port: Starting port number
            end_port: Ending port number
            threads: Number of concurrent threads (default 100)
            timeout: Socket timeout in seconds (default 0.5)
            progress_callback: Callback function for progress updates (port, status)
            result_callback: Callback function for each result found
            use_ml_classifier: Use ML for service detection (default True)
        """
        self.target = target
        self.start_port = start_port
        self.end_port = end_port
        self.threads = max(1, min(threads, 500))  # Clamp between 1-500
        self.timeout = max(0.1, timeout)  # Minimum 0.1 second timeout
        
        self.progress_callback = progress_callback
        self.result_callback = result_callback
        
        self.is_scanning = False
        self.results: List[ScanResult] = []
        self._lock = threading.Lock()
        
        # Initialize ML classifier if available and enabled
        self.use_ml_classifier = use_ml_classifier and ML_AVAILABLE
        self.classifier: Optional[BannerServiceClassifier] = None
        
        if self.use_ml_classifier:
            try:
                self.classifier = BannerServiceClassifier()
            except Exception as e:
                print(f"⚠️  Failed to initialize ML classifier: {e}")
                self.use_ml_classifier = False
    
    def _scan_port(self, port: int) -> Optional[ScanResult]:
        """
        Scan a single port using TCP connect.
        
        Args:
            port: Port number to scan
            
        Returns:
            ScanResult if port is open, None if closed/unreachable
        """
        if not self.is_scanning:
            return None
        
        try:
            # Create socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            # Attempt connection
            result = sock.connect_ex((self.target, port))
            sock.close()
            
            if result == 0:
                # Port is open, try to get service name and banner
                banner = self._grab_banner(port)
                
                # Determine service name (ML-enhanced or standard)
                if banner and self.use_ml_classifier and self.classifier:
                    # Use ML classifier for banner-based service detection
                    service, confidence = self.classifier.predict_service(banner)
                    
                    # Always show ML predictions with confidence percentage
                    if confidence > 0.1:
                        service_display = f"{service} ({confidence:.0%})"
                    else:
                        # Very low confidence - use standard lookup as fallback
                        service_display = get_service_name(port)
                else:
                    # No banner or ML disabled - use standard service lookup
                    service_display = get_service_name(port)
                
                scan_result = ScanResult(
                    port=port,
                    status="Open",
                    service=service_display,
                    banner=banner
                )
                
                # Thread-safe append
                with self._lock:
                    self.results.append(scan_result)
                
                # Callback for open port
                if self.result_callback:
                    self.result_callback(scan_result)
                
                # Progress callback
                if self.progress_callback:
                    self.progress_callback(port, "Open")
                
                return scan_result
            else:
                # Port is closed or filtered
                # Create result for closed port
                scan_result = ScanResult(
                    port=port,
                    status="Closed",
                    service="",
                    banner=""
                )
                
                # Thread-safe append
                with self._lock:
                    self.results.append(scan_result)
                
                # Progress callback for closed port
                if self.progress_callback:
                    self.progress_callback(port, "Closed")
                
                return scan_result
        
        except socket.timeout:
            # Timeout likely means filtered
            scan_result = ScanResult(
                port=port,
                status="Filtered",
                service="",
                banner=""
            )
            with self._lock:
                self.results.append(scan_result)
            if self.progress_callback:
                self.progress_callback(port, "Filtered")
            return scan_result
        except Exception as e:
            print(f"Error scanning port {port}: {e}")
            # On error, treat as closed
            scan_result = ScanResult(
                port=port,
                status="Closed",
                service="",
                banner=""
            )
            with self._lock:
                self.results.append(scan_result)
            return scan_result
    
    def _grab_banner(self, port: int, banner_timeout: float = 1.5) -> str:
        """
        Attempt to grab banner from an open port.
        Handles different protocols (SSH immediate, HTTP requires request, etc).

        Args:
            port: Port number to grab banner from
            banner_timeout: Timeout for banner grab in seconds

        Returns:
            String containing banner if successful, empty string otherwise
        """
        # Try 1: Immediate banner grab (SSH, MySQL, PostgreSQL, RDP, etc)
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(banner_timeout)
            sock.connect((self.target, port))
            
            data = sock.recv(1024)
            sock.close()
            
            if data:
                banner = data.decode("utf-8", errors="ignore").strip()
                return banner[:200] if banner else ""
        except (socket.timeout, ConnectionRefusedError):
            pass
        except Exception:
            pass
        
        # Try 2: HTTP request (web services on standard/common ports)
        if port in [80, 443, 8080, 8000, 3000, 5000, 5001, 9000, 8443, 8888]:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(banner_timeout)
                sock.connect((self.target, port))
                
                request = b"GET / HTTP/1.0\r\nHost: " + self.target.encode() + b"\r\nConnection: close\r\n\r\n"
                sock.send(request)
                
                data = sock.recv(1024)
                sock.close()
                
                if data:
                    banner = data.decode("utf-8", errors="ignore").strip()
                    return banner[:200] if banner else ""
            except Exception:
                pass
        
        # Try 3: FTP command
        if port == 21:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(banner_timeout)
                sock.connect((self.target, port))
                
                # Some FTP servers send banner on connect, some need command
                data = sock.recv(1024)
                sock.close()
                
                if data:
                    banner = data.decode("utf-8", errors="ignore").strip()
                    return banner[:200] if banner else ""
            except Exception:
                pass
        
        # Try 4: Telnet-like protocols (SMTP, POP3, IMAP, etc on their common ports)
        if port in [25, 110, 143, 587, 993, 995, 3306, 5432, 6379, 27017, 9200]:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(banner_timeout * 0.8)  # Slightly shorter timeout
                sock.connect((self.target, port))
                
                # Read banner that's sent upon connection
                data = b""
                while True:
                    try:
                        chunk = sock.recv(512)
                        if not chunk:
                            break
                        data += chunk
                    except socket.timeout:
                        break
                
                sock.close()
                
                if data:
                    banner = data.decode("utf-8", errors="ignore").strip()
                    return banner[:200] if banner else ""
            except Exception:
                pass
        
        return ""
    
    def start_scan(self) -> Tuple[List[ScanResult], float]:
        """
        Start the port scanning process.
        
        Uses ThreadPoolExecutor to scan ports concurrently.
        
        Returns:
            Tuple of (results_list, scan_time_in_seconds)
        """
        # Resolve hostname to IP if needed
        resolved_ip = resolve_hostname(self.target)
        if not resolved_ip:
            raise ValueError(f"Could not resolve target: {self.target}")
        
        self.target = resolved_ip
        self.results.clear()
        self.is_scanning = True
        
        start_time = time.time()
        
        # Create thread pool and scan ports
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            # Submit all port scans
            futures = {
                executor.submit(self._scan_port, port): port
                for port in range(self.start_port, self.end_port + 1)
            }
            
            # Wait for all scans to complete
            for future in as_completed(futures):
                if not self.is_scanning:
                    executor.shutdown(wait=False)
                    break
                
                try:
                    future.result()
                except Exception as e:
                    print(f"Scan error: {e}")
        
        scan_time = time.time() - start_time
        self.is_scanning = False
        
        # Sort results by port number
        self.results.sort(key=lambda x: x.port)
        
        return self.results, scan_time
    
    def stop_scan(self):
        """Stop the scanning process."""
        self.is_scanning = False
    
    def get_results(self) -> List[ScanResult]:
        """
        Get all scan results.
        
        Returns:
            List of ScanResult objects
        """
        return self.results.copy()
    
    def get_open_ports(self) -> List[ScanResult]:
        """
        Get only open ports from scan results.
        
        Returns:
            List of ScanResult objects for open ports only
        """
        return [r for r in self.results if r.status == "Open"]
