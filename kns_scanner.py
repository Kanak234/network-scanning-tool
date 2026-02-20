import socket
import threading
from datetime import datetime

print("=" * 50)
print("      Kanak Network Security Scanner")
print("=" * 50)

target = input("Enter target IP or domain: ")

try:
    target_ip = socket.gethostbyname(target)
except socket.gaierror:
    print("❌ Invalid target.")
    exit()

print(f"\n🔍 Scanning Target: {target_ip}")
print(f"⏱️ Start Time: {datetime.now()}")
print("-" * 50)

lock = threading.Lock()

def scan_port(port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        result = s.connect_ex((target_ip, port))

        if result == 0:
            try:
                banner = s.recv(1024).decode().strip()
            except:
                banner = "No banner"

            with lock:
                print(f"✅ Port {port} OPEN | Service: {banner}")

        s.close()

    except:
        pass

# 🔢 Port range (you can change)
start_port = 1
end_port = 1024

threads = []

for port in range(start_port, end_port + 1):
    t = threading.Thread(target=scan_port, args=(port,))
    threads.append(t)
    t.start()

for t in threads:
    t.join()

print("-" * 50)
print(f"✅ Scan Completed at: {datetime.now()}")
