
import ipaddress
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen


class ThreatIntelligence:
    FEED_URL = (
        "https://raw.githubusercontent.com/"
        "stamparm/ipsum/master/levels/1.txt"
    )

    CACHE_TTL = 86400
    MAX_FEED_SIZE = 20 * 1024 * 1024

    def __init__(self, cache_path=None, offline=False):
        root = Path(__file__).resolve().parents[1]

        self.cache_path = Path(
            cache_path or root / "data" / "threat_feed.txt"
        )

        self.offline = offline
        self.malicious_ips: set[str] = set()
        self.source = "unavailable"

    @staticmethod
    def normalize_ip(value):
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return None

    def parse_feed(self, content):
        addresses = set()

        for line in content.splitlines():
            line = line.strip()

            if not line or line.startswith("#"):
                continue

            ip = self.normalize_ip(line.split()[0])

            if ip:
                addresses.add(ip)

        return addresses

    def cache_is_valid(self):
        if not self.cache_path.exists():
            return False

        age = time.time() - self.cache_path.stat().st_mtime

        return 0 <= age < self.CACHE_TTL

    def load_cache(self):
        try:
            if self.cache_path.exists():
                content = self.cache_path.read_text(
                    encoding="utf-8"
                )

                self.malicious_ips = self.parse_feed(content)
                self.source = "cache"

                return True

        except (OSError, UnicodeError):
            pass

        return False

    def fetch_feed(self):
        try:
            with urlopen(  # nosec B310
                self.FEED_URL, timeout=10
            ) as response:
                content = response.read(
                    self.MAX_FEED_SIZE + 1
                )

            if len(content) > self.MAX_FEED_SIZE:
                return False

            decoded = content.decode("utf-8")
            addresses = self.parse_feed(decoded)

            if not addresses:
                return False

            self.malicious_ips = addresses
            self.source = "online"

            try:
                self.cache_path.parent.mkdir(
                    parents=True, exist_ok=True
                )

                temporary = self.cache_path.with_suffix(".tmp")

                temporary.write_text(
                    decoded, encoding="utf-8"
                )

                temporary.replace(self.cache_path)

            except OSError:
                pass

            return True

        except (URLError, OSError, UnicodeError):
            return False

    def load(self):
    if (self.offline or self.cache_is_valid()) and self.load_cache():
        return len(self.malicious_ips)

    if not self.offline and self.fetch_feed():
        return len(self.malicious_ips)

    self.load_cache()

    return len(self.malicious_ips)

        self.load_cache()

        return len(self.malicious_ips)

    def check_ip(self, ip):
        normalized = self.normalize_ip(ip)

        if normalized is None:
            reputation = "INVALID"

        elif normalized in self.malicious_ips:
            reputation = "FLAGGED"

        elif self.source == "unavailable":
            reputation = "UNKNOWN"

        else:
            reputation = "NOT_LISTED"

        return {
            "ip": ip,
            "reputation": reputation,
            "known_malicious": reputation == "FLAGGED",
            "source": self.source,
        }
