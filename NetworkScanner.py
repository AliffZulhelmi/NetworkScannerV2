import nmap # NMAP scan
import sys # CLI
import os # CLI
import csv # CSV
from datetime import datetime # CSV
import argparse  # --verbose
import socket  # TCP scan
import threading  # TCP scan
import ipaddress  # Network parsing
from queue import Queue  # TCP scan


# --- Banner ---
Banner = """
ooooo      ooo               .                                       oooo        
`888b.     `8'             .o8                                       `888        
 8 `88b.    8   .ooooo.  .o888oo oooo oooo    ooo  .ooooo.  oooo d8b  888  oooo  
 8   `88b.  8  d88' `88b   888    `88. `88.  .8'  d88' `88b `888""8P  888 .8P'   
 8     `88b.8  888ooo888   888     `88..]88..8'   888   888  888      888888.    
 8       `888  888    .o   888 .    `888'`888'    888   888  888      888 `88b.  
o8o        `8  `Y8bod8P'   "888"     `8'  `8'     `Y8bod8P' d888b    o888o o888o 
                    --- by NetworkScannerv2.py ---                                                                                                                                                    
"""

# --- TCP SCAN ---
# A set to store IPs found by socket scan
socket_found_ips = set()
# A lock for verbose printing and set-adding
print_lock = threading.Lock()


def tcp_worker(q, port, timeout, verbose):
    """Worker thread for TCP socket scanning."""
    while not q.empty():
        try:
            ip = q.get_nowait()
        except Queue.empty:
            continue

        if verbose:
            with print_lock:
                # Use carriage return to show progress on one line
                # Added padding to overwrite previous, longer lines
                print(f"[*] TCP Scan: Checking {ip}...          ", end='\r')

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            # socket.connect_ex returns 0 on success
            if s.connect_ex((str(ip), port)) == 0:
                with print_lock:
                    socket_found_ips.add(str(ip))
        except (socket.timeout, socket.error):
            pass  # Host is down or port is filtered/closed
        finally:
            s.close()
            q.task_done()
# --- END OF TCP SCANNER ---


def initialize_nmap():
    """
    Initializes the nmap.PortScanner.
    This is where nmap.exe is found.
    """
    try:
        nm = nmap.PortScanner()
        return nm
    except nmap.PortScannerError:
        print("\n[!] CRITICAL ERROR: Nmap not found!")
        print("    1. Please ensure you have installed Nmap (nmap-7.98-setup.exe).")
        print("    2. Please RESTART your computer after installing.")
        print("    3. Please ensure you are running this script as ADMINISTRATOR.")
        return None
    except Exception as e:
        print(f"\n[!] An unexpected error occurred on init: {e}")
        return None


def save_hosts_to_csv(hosts_list, network):
    """
    Saves the list of discovered hosts to a CSV file.
    This meets the project report requirement.
    """
    if not hosts_list:
        print("[*] No hosts to save.")
        return

    # Generate a unique filename to avoid overwriting existing files
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_network = network.replace('/', '_').replace('.', '-')
    filename = f"scan_hosts_{safe_network}_{timestamp}.csv"

    print(f"\n[*] Saving results to {filename}...")

    try:
        with open(filename, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            # Write Header
            writer.writerow(['IP Address', 'Hostname', 'MAC Address', 'Vendor', 'State', 'Found By'])

            # Write Data
            for host in hosts_list:
                writer.writerow([
                    host.get('ip', 'N/A'),
                    host.get('hostname', 'Unknown'),
                    host.get('mac', 'N/A'),
                    host.get('vendor', 'N/A'),
                    host.get('state', 'N/A'),
                    host.get('found_by', 'N/A')
                ])
        print(f"[+] Successfully saved {len(hosts_list)} hosts.")
    except IOError:
        print(f"[!] Error: Could not write to file {filename}. Check permissions.")
    except Exception as e:
        print(f"[!] An unexpected error occurred while saving CSV: {e}")


def save_ports_to_csv(target_ip, host_obj, scan_ports_str=None, network=None, extra_info=None):
    """
    Save the port scan results for a single host to CSV.
    Columns: IP, Hostname, Protocol, Port, State, Service, Product, Version
    """
    if host_obj is None:
        print("[*] No port data to save.")
        return

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_ip = target_ip.replace('.', '-')
    safe_ports = (scan_ports_str or 'all').replace(' ', '').replace(',', '-')
    filename = f"scan_ports_{safe_ip}_{safe_ports}_{timestamp}.csv"

    print(f"\n[*] Saving port scan results to {filename}...")

    try:
        with open(filename, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            # Header
            writer.writerow(['IP Address', 'Hostname', 'Protocol', 'Port', 'State', 'Service', 'Product', 'Version'])

            for proto in host_obj.all_protocols():
                ports = host_obj[proto].keys()
                for port in sorted(ports):
                    pinfo = host_obj[proto][port]
                    writer.writerow([
                        target_ip,
                        host_obj.hostname() or 'Unknown',
                        proto,
                        port,
                        pinfo.get('state', 'unknown'),
                        pinfo.get('name', ''),
                        pinfo.get('product', ''),
                        pinfo.get('version', '')
                    ])
        print(f"[+] Port results saved to {filename}")
    except IOError:
        print(f"[!] Error: Could not write to file {filename}. Check permissions.")
    except Exception as e:
        print(f"[!] An unexpected error occurred while saving port CSV: {e}")


def save_intense_scan_to_csv(target_ip, host_obj):
    """
    Save results from the intense/OS discovery scan. Includes OS match if available.
    """
    if host_obj is None:
        print("[*] No intense scan data to save.")
        return

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_ip = target_ip.replace('.', '-')
    filename = f"scan_intense_{safe_ip}_{timestamp}.csv"

    print(f"\n[*] Saving intense scan results to {filename}...")

    try:
        with open(filename, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            # Header
            writer.writerow(['IP Address', 'Hostname', 'OS', 'OS Accuracy', 'Protocol', 'Port', 'State', 'Service', 'Product', 'Version'])

            # OS info
            os_name = ''
            os_accuracy = ''
            try:
                os_match = host_obj['osmatch'][0]
                os_name = os_match.get('name', '')
                os_accuracy = os_match.get('accuracy', '')
            except Exception:
                pass

            for proto in host_obj.all_protocols():
                ports = host_obj[proto].keys()
                for port in sorted(ports):
                    pinfo = host_obj[proto][port]
                    writer.writerow([
                        target_ip,
                        host_obj.hostname() or 'Unknown',
                        os_name,
                        os_accuracy,
                        proto,
                        port,
                        pinfo.get('state', 'unknown'),
                        pinfo.get('name', ''),
                        pinfo.get('product', ''),
                        pinfo.get('version', '')
                    ])
        print(f"[+] Intense scan results saved to {filename}")
    except IOError:
        print(f"[!] Error: Could not write to file {filename}. Check permissions.")
    except Exception as e:
        print(f"[!] An unexpected error occurred while saving intense CSV: {e}")


def scan_ip_range(nm, network, verbose):
    """
    Scans the given network to discover active hosts. (REWRITTEN)
    1. Uses a fast multi-threaded TCP socket scan on port 80.
    2. Uses an nmap ping scan (-sn) to find remaining hosts.
    3. Compiles and de-duplicates the results.
    """

    # --- TCP Socket Scan ---
    global socket_found_ips
    socket_found_ips = set()  # Clear previous results

    q = Queue()

    print(f"\n[*] Starting Phase 1: Multi-threaded TCP scan on port 80 for {network}...")
    try:
        net = ipaddress.ip_network(network, strict=False)
        # Calculate number of hosts to scan
        num_hosts = net.num_addresses - 2 if net.num_addresses > 2 else net.num_addresses
        print(f"    Queueing {num_hosts} hosts for scanning...")
        # Don't scan network/broadcast addresses if it's a network
        hosts_to_scan = net.hosts() if net.num_addresses > 2 else [net.network_address]
        
        for ip in hosts_to_scan:
            q.put(str(ip))
            
        if net.num_addresses == 1: # Handle single IP scan
             q.put(str(net.network_address))
             print("    Queueing 1 host for scanning...")

    except ValueError as e:
        print(f"[!] Invalid network range: {e}")
        return
    except Exception as e:
        print(f"[!] Error processing network range: {e}")
        return

    num_threads = 100
    scan_port = 80  # Port 80 is commonly open on web servers, good for a probe
    scan_timeout = 0.5  # Fast timeout

    threads = []
    for _ in range(num_threads):
        t = threading.Thread(target=tcp_worker, args=(q, scan_port, scan_timeout, verbose))
        t.daemon = True
        t.start()
        threads.append(t)

    q.join()  # Wait for all IPs in the queue to be processed

    if verbose:
        print("\n[*] TCP Scan complete.         ")  # Clear progress line
    print(f"[*] TCP Scan: Found {len(socket_found_ips)} potential hosts.")

    # --- Nmap Fallback Scan ---
    print(f"\n[*] Starting Phase 2: Nmap ping scan (-sn) on {network}...")
    print("    Find hosts missed by the TCP probe and gather MAC/Vendor info.")

    try:
        # -sn: Ping Scan - disables port scan.
        nm.scan(hosts=network, arguments='-sn')
    except Exception as e:
        print(f"\n[!] An unexpected error occurred during Nmap host discovery: {e}")
        # We can still proceed with socket-only results
        if not socket_found_ips:
            return

    if not nm.all_hosts() and not socket_found_ips:
        print("[*] No hosts found by either method.")
        return

    # --- Compile and remove duplicate results ---
    all_hosts_details = {}  # Use IP as key to remove duplicate

    # Process Nmap results first
    for host in nm.all_hosts():
        if nm[host].state() == 'down':
            continue

        host_info = {
            'ip': host,
            'state': nm[host].state(),
            'hostname': nm[host].hostname() or 'Unknown',
            'found_by': 'Nmap'  # Default to Nmap
        }

        try:
            mac = nm[host]['addresses']['mac']
            vendor = nm[host]['vendor'].get(mac, 'Unknown Vendor')
            host_info['mac'] = mac
            host_info['vendor'] = vendor
        except KeyError:
            host_info['mac'] = 'N/A'
            host_info['vendor'] = 'N/A'

        all_hosts_details[host] = host_info

    # Now, merge socket results
    for ip in socket_found_ips:
        if ip in all_hosts_details:
            # Nmap found it too, just update the 'found_by'
            all_hosts_details[ip]['found_by'] = 'TCP & Nmap'
        else:
            # Only TCP probe found this host
            all_hosts_details[ip] = {
                'ip': ip,
                'state': 'up',
                'hostname': 'Unknown (TCP Only)',
                'mac': 'N/A',
                'vendor': 'N/A',
                'found_by': 'TCP'
            }

    # --- Part 4: Display Final Output ---
    print("\n--- Discovered Hosts ---")

    final_hosts_list = list(all_hosts_details.values())

    # Sort by IP address for clean output
    try:
        final_hosts_list.sort(key=lambda h: ipaddress.ip_address(h['ip']))
    except ValueError:
        pass  # Handle non-IP keys if any slip through

    if not final_hosts_list:
        print("[*] No hosts found or all hosts appear to be down.")
        return

    for host in final_hosts_list:
        if host.get('mac', 'N/A') != 'N/A':
            print(f"  [+] Host: {host['ip']:<16} MAC: {host['mac']:<18} Vendor: {host.get('vendor', 'N/A'):<25} (Found by: {host['found_by']})")
        else:
            # Handle hosts found by TCP or Nmap w/o MAC
            print(f"  [+] Host: {host['ip']:<16} Hostname: {host['hostname']:<25} State: {host.get('state', 'N/A'):<10} (Found by: {host['found_by']})")

    # --- Save to CSV (Project Requirement) ---
    save_hosts_to_csv(final_hosts_list, network)


def scan_ports(nm, target_ip, ports):
    """
    Scans a specific target IP for common open ports.
    Uses a fast SYN scan (-sS) which requires Admin.
    Saves results to CSV after the scan.
    """
    print(f"\n[*] Starting Port scan on {target_ip} for ports: {ports}...")
    print("    This is a fast 'Stealth' SYN scan.")

    try:
        # -sS: TCP SYN Scan (Stealth, required Admin)
        # -T5: Very aggressive timing
        nm.scan(hosts=target_ip, arguments=f'-p {ports} -sS -T5 --min-rate 1000')
    except Exception as e:
        print(f"\n[!] An unexpected error occurred during port scan: {e}")
        return

    if target_ip not in nm.all_hosts() or nm[target_ip].state() == 'down':
        print(f"[!] Host {target_ip} seems to be down or did not respond.")
        return

    host = nm[target_ip]
    print(f"\n--- Port Scan Results for {host.hostname()} ({target_ip}) ---")
    print(f"Host State: {host.state()}")

    for proto in host.all_protocols():
        print(f"\nProtocol: {proto.upper()}")

        lport = host[proto].keys()
        if not lport:
            print("  No open ports found for this protocol.")
            continue

        for port in sorted(lport):
            port_info = host[proto][port]
            state = port_info['state']
            name = port_info['name']
            print(f"  Port {port:<6} State: {state:<10} Service: {name}")

    # Save port scan output to CSV (new feature)
    try:
        save_ports_to_csv(target_ip, host, scan_ports_str=ports)
    except Exception as e:
        print(f"[!] Failed to save port CSV: {e}")


def OS_discovery(nm, target_ip):
    """
    Performs an "Intense Scan" on a single target.
    -A: Enables OS detection, version detection, script scanning.
    Saves results to CSV (including OS match if available).
    """
    print(f"\n[*] Starting INTENSE scan on {target_ip}...")
    print("    This will take several minutes.")
    print("    Scanning for Services, Versions, and Operating System (OS).")

    try:
        # -A: Enable OS detection, version detection, script scanning
        # -T5: Very aggressive timing
        nm.scan(hosts=target_ip, arguments='-A -T5')
    except Exception as e:
        print(f"\n[!] An unexpected error occurred during intense scan: {e}")
        return

    if target_ip not in nm.all_hosts() or nm[target_ip].state() == 'down':
        print(f"[!] Host {target_ip} seems to be down or did not respond.")
        return

    host = nm[target_ip]
    print(f"\n--- Intense Scan Results for {host.hostname()} ({target_ip}) ---")

    # --- OS Detection ---
    try:
        os_match = host['osmatch'][0]
        os_name = os_match['name']
        os_accuracy = os_match['accuracy']
        print(f"\n[+] Operating System:")
        print(f"    {os_name} (Accuracy: {os_accuracy}%)")
    except (KeyError, IndexError):
        print("\n[+] Operating System: Could not be determined.")

    # --- Port & Service Details ---
    for proto in host.all_protocols():
        print(f"\n[+] Protocol: {proto.upper()}")

        lport = host[proto].keys()
        if not lport:
            print("    No open ports found.")
            continue

        for port in sorted(lport):
            port_info = host[proto][port]
            print(f"  Port {port:<6} {port_info['state']:<10} {port_info['name']}")
            if 'product' in port_info and port_info['product']:
                version = port_info.get('version', '')
                print(f"      Service: {port_info['product']} {version}")

    # Save intense scan output to CSV
    try:
        save_intense_scan_to_csv(target_ip, host)
    except Exception as e:
        print(f"[!] Failed to save intense scan CSV: {e}")


def main():
    """
    Main function that act as entry point, parses cli arguments, setup the scanner, detects the default network, and present menu to the user for different scanning options.
    """
    # --- START ARGPARSE ---
    parser = argparse.ArgumentParser(
        description="Advanced Network Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Run as Administrator for best results (for Nmap SYN scan and MAC discovery)."
    )
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help="Enable verbose output (shows TCP scan progress)."
    )
    args = parser.parse_args()
    # --- END ARGPARSE ---

    print(Banner)

    nm = initialize_nmap()
    if nm is None:
        sys.exit(1)  # Exit if Nmap wasn't found

    print("[*] Nmap scanner initialized successfully.")
    if args.verbose:
        print("[*] Verbose mode enabled.")

    # --- Default Network Detection ---
    default_network = "192.168.1.0/24" # Fallback
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.1)
        s.connect(("8.8.8.8", 80)) # Connect to a known external IP
        local_ip = s.getsockname()[0]
        s.close()
        default_network = str(ipaddress.ip_network(f"{local_ip}/24", strict=False))
        print(f"[*] Auto-detected local network: {default_network}")
    except Exception:
        print(f"[*] Could not auto-detect network, using default: {default_network}")
    # --- End Default Network Detection ---


    network = input(f"Enter your network range to scan (e.g., {default_network}): ")
    if not network:
        network = default_network
        print(f"[*] No network entered, using default: {network}")

    while True:
        print("\n--- Scanner Menu ---")
        print(f" (Scanning Network: {network})")
        print("1. Discover All Hosts (Hybrid Scan | TCP + Nmap)")
        print("2. Basic Port Scan (Scan 1-10000 on a specific IP)")
        print("3. Intense Scan/ OS discovery (OS & Service scan on a specific IP)")
        print("4. Change Network Range")
        print("5. Exit")
        choice = input("Enter your choice (1-5): ")

        if choice == '1':
            scan_ip_range(nm, network, args.verbose)

        elif choice == '2':
            target_ip = input("Enter the target IP address to scan: ")
            if not target_ip:
                print("[!] Invalid IP address.")
                continue
            scan_ports(nm, target_ip, "1-10000")

        elif choice == '3':
            target_ip = input("Enter the target IP address for Intense Scan: ")
            if not target_ip:
                print("[!] Invalid IP address.")
                continue
            OS_discovery(nm, target_ip)

        elif choice == '4':
            network = input(f"Enter new network range (e.g., {default_network}): ")
            if not network:
                network = default_network
                print(f"[*] No network entered, using default: {network}")

        elif choice == '5':
            print("[*] Exiting scanner. Goodbye.")
            break

        else:
            print("[!] Invalid choice. Please enter 1-5.")


if __name__ == "__main__":
    main()