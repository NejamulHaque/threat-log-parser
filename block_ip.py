import os
import subprocess
import sys

# 1. SYS: Check input arguments
if len(sys.argv) < 2:
  print("Usage: python3 block_ip.py <ip_address>")
  sys.exit(1)

bad_ip = sys.argv[1]

# 2. OS: Verify system file
if not os.path.exists("/var/log/auth.log"):
  print("Error: Running on an incompatible non-Linux host.")
  sys.exit(1)

# 3. SUBPROCESS: Instruct Linux Kernel to drop packets from bad IP
print(f"Executing kernel isolation rule for: {bad_ip}")
cmd = ["sudo", "iptables", "-A", "INPUT", "-s", bad_ip, "-j", "DROP"]
res = subprocess.run(cmd, capture_output=True, text=True)

if res.returncode == 0:
  print(f"🔒 [SUCCESS] IP {bad_ip} blocked in Linux Kernel!")
  sys.exit(0)
else:
  print(f"❌ Failed to apply firewall rule: {res.stderr}")
  sys.exit(1)