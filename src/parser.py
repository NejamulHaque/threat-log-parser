import ipaddress
import json
import re
from dataclasses import dataclass
from urllib.parse import unquote


@dataclass
class LogEntry:
    line_number: int
    ip: str
    timestamp: str
    method: str
    path: str
    status: int
    user_agent: str = ""


class LogParser:
    ACCESS_PATTERN = re.compile(
        r"^(?P<ip>\S+)\s+\S+\s+\S+\s+"
        r"\[(?P<timestamp>[^\]]+)\]\s+"
        r'"(?P<method>[A-Z]+)\s+'
        r'(?P<path>\S+)\s+[^"]+"\s+'
        r"(?P<status>\d{3})\s+\S+"
        r'(?:\s+"[^"]*"\s+"(?P<agent>[^"]*)")?'
    )

    @staticmethod
    def validate_ip(ip):
        try:
            return str(ipaddress.ip_address(ip))
        except ValueError:
            return None

    def parse(self, line, line_number=0):

        line = line.strip()

        if not line:
            return None

        if line.startswith("{"):
            return self.parse_json(line, line_number)

        match = self.ACCESS_PATTERN.match(line)

        if not match:
            return None

        data = match.groupdict()

        ip = self.validate_ip(data["ip"])

        if ip is None:
            return None

        return LogEntry(
            line_number=line_number,
            ip=ip,
            timestamp=data["timestamp"],
            method=data["method"],
            path=unquote(data["path"]),
            status=int(data["status"]),
            user_agent=data["agent"] or "",
        )

    def parse_json(self, line, line_number):

        try:
            data = json.loads(line)

            if not isinstance(data, dict):
                return None

            ip = self.validate_ip(str(data.get("ip", "")))

            if ip is None:
                return None

            status = int(data.get("status", 0))

            if not 100 <= status <= 599:
                return None

            return LogEntry(
                line_number=line_number,
                ip=ip,
                timestamp=str(data.get("timestamp", "")),
                method=str(data.get("method", "GET")),
                path=unquote(str(data.get("path", "/"))),
                status=status,
                user_agent=str(data.get("user_agent", "")),
            )

        except (ValueError, TypeError):
            return None
