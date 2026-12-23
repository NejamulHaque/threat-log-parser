"""
threat_parser.py - Production-Grade Threat Intelligence Log Parser
Author: Nejamul Haque
Domain: DevSecOps Log Auditing & Threat Detection
"""

import json
import os
import re
import subprocess
import sys
import urllib.request
from typing import Dict, List, Set

# --- REGEX PATTERNS FOR COMMON MALICIOUS ATTACKS ---
ATTACK_PATTERNS = {
    "SQL_Injection": re.compile(
        r"(?i)(SELECT|INSERT|UNION|DROP|DELETE|UPDATE|OR\s+1=1|--|\%27|\%22)"
    ),
    "Path_Traversal": re.compile(r"(\.\./|\.\.\\|\%2e\%2e\%2f|\%2e\%2e/)"),
    "XSS_Scripting": re.compile(
        r"(?i)(<script|javascript:|onload=|onerror=|\%3Cscript)"
    ),
    "Vulnerability_Scanners": re.compile(
        r"(?i)(nikto|sqlmap|nmap|masscan|dirbuster|gobuster|wget|curl)"
    ),
}

# Regex to extract standard IPv4 addresses
IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class ThreatLogParser:

  def __init__(self, log_path: str, threat_feed_url: str = None):
    self.log_path = log_path
    # Default open-source threat feed listing active malicious IP proxies
    self.threat_feed_url = threat_feed_url or (
        "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/1.txt"
    )
    self.known_malicious_ips: Set[str] = set()
    self.detected_threats: List[Dict] = []

  def fetch_threat_intelligence_feed(self):
    """Downloads known malicious IP indicators from an external threat intelligence feed."""
    print("🌐 [1/4] Fetching threat intelligence indicators feed...")
    try:
      req = urllib.request.Request(
          self.threat_feed_url, headers={"User-Agent": "DevSecOps-LogParser/1.0"}
      )
      with urllib.request.urlopen(req, timeout=5) as response:
        content = response.read().decode("utf-8")
        # Extract IPs ignoring header comments (#)
        for line in content.splitlines():
          line = line.strip()
          if line and not line.startswith("#"):
            ip_match = IP_REGEX.search(line)
            if ip_match:
              self.known_malicious_ips.add(ip_match.group(0))

      print(
          f"✅ Successfully ingested {len(self.known_malicious_ips)} threat"
          " signatures."
      )
    except Exception as e:
      print(f"⚠️ Warning: Could not download external threat feed: {e}")
      print("   Proceeding with pattern-matching analysis only...")

  def parse_log_file(self):
    """Reads log line-by-line, extracts IP footprints, and tests for malicious signatures."""
    if not os.path.exists(self.log_path):
      print(f"❌ Error: Log file '{self.log_path}' does not exist.")
      sys.exit(1)

    print(f"🔍 [2/4] Scanning log file: {self.log_path}...")

    line_count = 0
    with open(self.log_path, "r", encoding="utf-8", errors="ignore") as f:
      for line_num, line in enumerate(f, start=1):
        line_count += 1
        # Extract client IP from log line
        ip_match = IP_REGEX.search(line)
        if not ip_match:
          continue

        client_ip = ip_match.group(0)
        attack_types_found = []

        # 1. Pattern Matching Audit
        for attack_name, pattern in ATTACK_PATTERNS.items():
          if pattern.search(line):
            attack_types_found.append(attack_name)

        # 2. Threat Feed Match Audit
        is_known_bad_actor = client_ip in self.known_malicious_ips

        # If security violations detected, record incident payload
        if attack_types_found or is_known_bad_actor:
          self.detected_threats.append({
              "line_number": line_num,
              "client_ip": client_ip,
              "attack_vectors": attack_types_found,
              "known_malicious_actor": is_known_bad_actor,
              "raw_log_sample": line.strip()[:150],  # Truncated sample
          })

    print(
        f"✅ Analyzed {line_count} log entries. Discovered"
        f" {len(self.detected_threats)} threat indicators."
    )

  def generate_json_report(self, output_file: str = "threat_report.json"):
    """Exports findings to a clean, structured JSON file for SIEM or Security Analysts."""
    print(f"📝 [3/4] Exporting incident security report to: {output_file}...")

    report_payload = {
        "scan_metadata": {
            "file_scanned": self.log_path,
            "total_incidents": len(self.detected_threats),
            "threat_feed_size": len(self.known_malicious_ips),
        },
        "incidents": self.detected_threats,
    }

    with open(output_file, "w") as jf:
      json.dump(report_payload, jf, indent=2)

  def display_summary(self):
    """Prints a high-impact summary directly to terminal output."""
    print("\n" + "=" * 65)
    print("🛡️ THREAT AUDIT SUMMARY REPORT")
    print("=" * 65)

    if not self.detected_threats:
      print("🎉 [PASSED] Clean log file! No security threat vectors found.")
      return

    print(
        f"🔴 CRITICAL FINDINGS: {len(self.detected_threats)} Suspicious Line"
        " Traces"
    )
    print("-" * 65)

    for item in self.detected_threats[:5]:  # Display first 5 preview threats
      bad_actor_flag = (
        " [KNOWN BAD ACTOR]" if item["known_malicious_actor"] else ""
      )
      vectors = ", ".join(item["attack_vectors"]) or "Threat Feed Match"
      print(f"📍 Line {item['line_number']} | IP: {item['client_ip']}")
      print(f"   Vectors: {vectors}{bad_actor_flag}")
      print(f"   Sample:  {item['raw_log_sample']}\n")

    if len(self.detected_threats) > 5:
      print(f"... and {len(self.detected_threats) - 5} more threats recorded.")


if __name__ == "__main__":
  # Ensure target log file parameter is supplied
  if len(sys.argv) < 2:
    print("❌ Usage: python3 threat_parser.py <path_to_access.log>")
    print("   Example: python3 threat_parser.py /var/log/nginx/access.log")
    sys.exit(1)

  target_log = sys.argv[1]

  # Execute Script Pipeline
  parser = ThreatLogParser(log_path=target_log)
  parser.fetch_threat_intelligence_feed()
  parser.parse_log_file()
  parser.generate_json_report("threat_report.json")
  parser.display_summary()

  # Return Non-Zero Exit Code if Threats Detected (Ideal for CI/CD Pipelines!)
  sys.exit(1 if len(parser.detected_threats) > 0 else 0)