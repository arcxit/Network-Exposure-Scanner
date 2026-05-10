import nmap

def scan_network(target):
    scanner = nmap.PortScanner()
    print(f"[*] Scanning {target}...")
    
    # -sV detects service versions, -T4 is faster timing
    scanner.scan(hosts=target, arguments='-sV -T5 --top-ports 50')
    
    results = []
    
    for host in scanner.all_hosts():
        for proto in scanner[host].all_protocols():
            ports = scanner[host][proto].keys()
            for port in ports:
                state = scanner[host][proto][port]['state']
                service = scanner[host][proto][port]['name']
                version = scanner[host][proto][port]['version']
                
                results.append({
                    'host': host,
                    'port': port,
                    'protocol': proto,
                    'state': state,
                    'service': service,
                    'version': version
                })
    
    return results