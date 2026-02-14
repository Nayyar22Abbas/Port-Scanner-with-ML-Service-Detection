"""
Utility functions for Port Scanner application.

This module provides validation, service lookup, and file export functions.
"""

import socket
import ipaddress
from typing import Tuple, Optional
from datetime import datetime


def validate_ip(target: str) -> bool:
    """
    Validate if the given string is a valid IP address or hostname.
    
    Supports formats:
    - IP address: 192.168.1.1
    - Hostname: localhost, google.com
    - IP:port: 127.0.0.1:3306
    - Hostname:port: localhost:3306
    
    Args:
        target: IP address, hostname, or hostname:port format
        
    Returns:
        bool: True if valid IP/hostname, False otherwise
    """
    # Handle hostname:port format
    if ':' in target:
        host_part = target.rsplit(':', 1)[0]  # Split on last colon
        try:
            port_part = int(target.rsplit(':', 1)[1])
            # Validate port
            if port_part < 1 or port_part > 65535:
                return False
        except (ValueError, IndexError):
            return False
        target = host_part
    
    # Try parsing as IP address
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        pass
    
    # Try resolving as hostname
    try:
        socket.gethostbyname(target)
        return True
    except socket.gaierror:
        return False


def validate_port_range(start_port: int, end_port: int) -> Tuple[bool, str]:
    """
    Validate if port range is within valid bounds.
    
    Args:
        start_port: Starting port number
        end_port: Ending port number
        
    Returns:
        Tuple of (is_valid, error_message)
    """
    if start_port < 1 or start_port > 65535:
        return False, f"Start port must be between 1 and 65535, got {start_port}"
    
    if end_port < 1 or end_port > 65535:
        return False, f"End port must be between 1 and 65535, got {end_port}"
    
    if start_port > end_port:
        return False, f"Start port ({start_port}) cannot be greater than end port ({end_port})"
    
    return True, ""


def get_service_name(port: int) -> str:
    """
    Attempt to get service name for a given port.
    
    Args:
        port: Port number
        
    Returns:
        str: Service name if found, otherwise returns port number as string
    """
    try:
        service = socket.getservbyport(port)
        return service
    except OSError:
        return str(port)


def resolve_hostname(target: str) -> Optional[str]:
    """
    Resolve hostname or IP address to IP address.
    
    Args:
        target: IP address or hostname
        
    Returns:
        str: Resolved IP address, None if resolution fails
    """
    try:
        # If it's already an IP, this will return it directly
        ip = ipaddress.ip_address(target)
        return str(ip)
    except ValueError:
        pass
    
    # If not an IP, try to resolve as hostname
    try:
        resolved_ip = socket.gethostbyname(target)
        return resolved_ip
    except socket.gaierror:
        return None


def export_report(
    results: list,
    target: str,
    start_port: int,
    end_port: int,
    scan_time: float,
    filename: str
) -> bool:
    """
    Export scan results to a text file.
    
    Args:
        results: List of tuples (port, status, service, banner)
        target: Target IP or hostname
        start_port: Starting port
        end_port: Ending port
        scan_time: Total scan time in seconds
        filename: Output filename
        
    Returns:
        bool: True if export successful, False otherwise
    """
    try:
        with open(filename, 'w', encoding='utf-8') as f:
            # Header
            f.write("=" * 60 + "\n")
            f.write("PORT SCANNER REPORT\n")
            f.write("=" * 60 + "\n\n")
            
            # Timestamp
            f.write(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Target: {target}\n")
            f.write(f"Port Range: {start_port} - {end_port}\n")
            f.write(f"Scan Duration: {scan_time:.2f} seconds\n\n")
            
            # Summary
            open_ports = [r for r in results if r[1] == "Open"]
            f.write(f"Total Ports Scanned: {end_port - start_port + 1}\n")
            f.write(f"Open Ports Found: {len(open_ports)}\n\n")
            
            # Results
            f.write("=" * 60 + "\n")
            f.write("RESULTS\n")
            f.write("=" * 60 + "\n")
            
            if open_ports:
                f.write("\nOPEN PORTS:\n")
                f.write("-" * 60 + "\n")
                for port, status, service, banner in open_ports:
                    f.write(f"Port {port}: {service}\n")
                    if banner:
                        f.write(f"  Banner: {banner[:100]}\n")
                    f.write("\n")
            else:
                f.write("\nNo open ports found.\n")
            
            f.write("\n" + "=" * 60 + "\n")
            f.write("END OF REPORT\n")
            f.write("=" * 60 + "\n")
        
        return True
    except Exception as e:
        print(f"Error exporting report: {e}")
        return False
