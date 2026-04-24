import socket
import requests
from datetime import datetime

def scan_ports(target, ports):
    print(f"\n--- Scanning Ports on {target} ---")
    open_ports = []
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        socket.setdefaulttimeout(1)
        result = sock.connect_ex((target, port))
        if result == 0:
            print(f"Port {port}: OPEN")
            open_ports.append(port)
        sock.close()
    return open_ports

def check_web_vulnerabilities(url):
    print(f"\n--- Checking Web Vulnerabilities: {url} ---")
    report = []
    try:
        response = requests.get(url, timeout=5)
        
        # Check for Security Headers
        headers = response.headers
        if 'X-Frame-Options' not in headers:
            report.append("[!] Missing X-Frame-Options header (Clickjacking risk)")
        if 'Strict-Transport-Security' not in headers:
            report.append("[!] Missing HSTS header (SSL/TLS risk)")
            
        # Check for outdated/server info exposure
        if 'Server' in headers:
            report.append(f"[i] Server disclosure: {headers['Server']}")
            
    except Exception as e:
        report.append(f"[!] Could not connect to URL: {e}")
    
    for issue in report:
        print(issue)
    return report

if __name__ == "__main__":
    target_ip = "127.0.0.1"  
    target_url = "http://tryhackme.com" 
    
    print(f"Scanner started at {datetime.now()}")
    
    # 1. Scan common ports
    open_p = scan_ports(target_ip, [21, 22, 80, 443, 3306])
    
    # 2. Web vulnerability check
    web_issues = check_web_vulnerabilities(target_url)
    
    # 3. Simple Report
    print("\n" + "="*30)
    print("VULNERABILITY SCAN SUMMARY")
    print("="*30)
    print(f"Open Ports: {open_p}")
    print(f"Web Issues found: {len(web_issues)}")
    print("="*30)