import json
from urllib.error import URLError
from urllib.request import urlopen


def main():
    url = "http://127.0.0.1:8000/api/health"

    try:
        with urlopen(url, timeout=3) as response:  # nosec B310
            if response.status != 200:
                return 1

            data = json.loads(response.read())

            if data.get("status") != "online":
                return 1

        return 0

    except (URLError, OSError, ValueError):
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
