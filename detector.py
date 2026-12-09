"""Detect clustered OpenSSH password failures in an offline log export."""
import argparse
import json
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

FAILURE = re.compile(
    r"^(?P<time>\S+) (?P<host>\S+) sshd(?:-session)?(?:\[\d+\])?: "
    r"Failed password for (?:invalid user )?(?P<user>\S+) from "
    r"(?P<source>\S+) port \d+ ssh2(?:\s|$)"
)


def detect(lines, threshold=5, seconds=120):
    """Emit one alert per threshold crossing, grouped by host and source IP."""
    if threshold < 1 or seconds < 1:
        raise ValueError("Threshold and window must be positive.")
    events = []
    for number, line in enumerate(lines, 1):
        match = FAILURE.match(line)
        if not match:
            continue
        try:
            when = datetime.fromisoformat(match["time"].replace("Z", "+00:00"))
            if when.utcoffset() is None:
                raise ValueError("missing time zone")
            source = str(ip_address(match["source"]))
        except ValueError as error:
            raise ValueError(f"Invalid failure record at line {number}: {error}") from error
        events.append((when.astimezone(timezone.utc), number, match["host"], source, match["user"]))

    windows = defaultdict(deque)
    for when, number, host, source, user in sorted(events):
        window = windows[host, source]
        while window and when - window[0][0] > timedelta(seconds=seconds):
            window.popleft()
        window.append((when, number, user))
        if len(window) == threshold:
            yield {"rule": "ssh_password_failure_burst", "host": host, "source_ip": source,
                   "first_seen": window[0][0].isoformat(), "detected_at": when.isoformat(),
                   "failure_count": len(window), "window_seconds": seconds,
                   "accounts": sorted({entry[2] for entry in window}),
                   "evidence_lines": [entry[1] for entry in window]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window", type=int, default=120, help="Inclusive window in seconds")
    args = parser.parse_args()
    try:
        with args.log.open(encoding="utf-8") as stream:
            for alert in detect(stream, args.threshold, args.window):
                print(json.dumps(alert))
    except (OSError, ValueError) as error:
        parser.exit(2, f"Input error: {error}\n")


if __name__ == "__main__":
    main()

