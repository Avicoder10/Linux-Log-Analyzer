
from collections import defaultdict
from datetime import datetime, timedelta


# MITRE ATT&CK Mapping
MITRE_BRUTE_FORCE = {
    "mitre_id": "T1110",
    "mitre_name": "Brute Force",
    "mitre_tactic": "Credential Access",
    "mitre_url": "https://attack.mitre.org/techniques/T1110/"
}

MITRE_PASSWORD_SPRAYING = {
    "mitre_id": "T1110.003",
    "mitre_name": "Password Spraying",
    "mitre_tactic": "Credential Access",
    "mitre_url": "https://attack.mitre.org/techniques/T1110/003/"
}

MITRE_SUCCESS_AFTER_FAILURES = {
    "mitre_id": "T1110",
    "mitre_name": "Brute Force (related activity)",
    "mitre_tactic": "Credential Access",
    "mitre_url": "https://attack.mitre.org/techniques/T1110/"
}


# Helper: Parse Linux authentication log timestamp
def parse_log_timestamp(timestamp):
    current_year = datetime.now().year

    try:
        return datetime.strptime(
            f"{current_year} {timestamp}",
            "%Y %b %d %H:%M:%S"
        )
    except (ValueError, TypeError):
        return None


# 1. Brute Force Detection
def detect_brute_force(log_results, threshold=3, window_minutes=5):

    failed_attempts = defaultdict(list)
    alerts = []

    for event in log_results:

        if event["event"] != "Failed Login":
            continue

        timestamp = parse_log_timestamp(event.get("timestamp"))

        if timestamp is None:
            continue

        failed_attempts[event["ip"]].append(timestamp)

    for ip, timestamps in failed_attempts.items():

        timestamps.sort()
        max_count = 0

        for index, start_time in enumerate(timestamps):

            end_time = start_time + timedelta(minutes=window_minutes)

            count = sum(
                1 for timestamp in timestamps[index:]
                if timestamp <= end_time
            )

            max_count = max(max_count, count)

        if max_count >= threshold:

            severity = "CRITICAL" if max_count >= 5 else "HIGH"

            alerts.append({
                "ip": ip,
                "failed_attempts": max_count,
                "alert": "Possible Brute Force Attack",
                "severity": severity,
                "time_window": f"{window_minutes} minutes",
                **MITRE_BRUTE_FORCE
            })

    return alerts


# 2. Successful Login After Multiple Failures
def detect_success_after_failures(
    log_results,
    threshold=3,
    window_minutes=5
):

    ip_events = defaultdict(list)
    alerts = []

    for event in log_results:

        timestamp = parse_log_timestamp(event.get("timestamp"))

        if timestamp is None:
            continue

        ip_events[event["ip"]].append({
            "timestamp": timestamp,
            "event": event["event"],
            "username": event.get("username", "Unknown")
        })

    for ip, events in ip_events.items():

        events.sort(key=lambda item: item["timestamp"])

        failed_timestamps = []

        for event in events:

            current_time = event["timestamp"]

            failed_timestamps = [
                timestamp
                for timestamp in failed_timestamps
                if timedelta(0) <= current_time - timestamp
                <= timedelta(minutes=window_minutes)
            ]

            if event["event"] == "Failed Login":

                failed_timestamps.append(current_time)

            elif event["event"] == "Successful Login":

                if len(failed_timestamps) >= threshold:

                    alerts.append({
                        "ip": ip,
                        "username": event["username"],
                        "failed_attempts": len(failed_timestamps),
                        "alert": "Successful Login After Multiple Failures",
                        "severity": "HIGH",
                        "time_window": f"{window_minutes} minutes",
                        **MITRE_SUCCESS_AFTER_FAILURES
                    })

                failed_timestamps = []

    return alerts


# 3. Advanced Password Spraying Detection
def detect_password_spraying(
    log_results,
    threshold=3,
    window_minutes=5
):

    ip_events = defaultdict(list)
    alerts = []

    # Collect failed login events by IP
    for event in log_results:

        if event["event"] != "Failed Login":
            continue

        timestamp = parse_log_timestamp(event.get("timestamp"))

        if timestamp is None:
            continue

        ip_events[event["ip"]].append({
            "timestamp": timestamp,
            "username": event.get("username", "Unknown")
        })

    # Analyze unique usernames within rolling time windows
    for ip, events in ip_events.items():

        events.sort(key=lambda item: item["timestamp"])

        for index, start_event in enumerate(events):

            start_time = start_event["timestamp"]
            end_time = start_time + timedelta(minutes=window_minutes)

            window_events = [
                event for event in events[index:]
                if event["timestamp"] <= end_time
            ]

            usernames = {
                event["username"] for event in window_events
            }

            if len(usernames) >= threshold:

                failed_count = len(window_events)

                severity = (
                    "CRITICAL" if len(usernames) >= 5 else "HIGH"
                )

                alerts.append({
                    "ip": ip,
                    "username_count": len(usernames),
                    "usernames": ", ".join(sorted(usernames)),
                    "failed_attempts": failed_count,
                    "alert": "Possible Password Spraying Activity",
                    "severity": severity,
                    "time_window": f"{window_minutes} minutes",
                    **MITRE_PASSWORD_SPRAYING
                })

                # One password spraying alert per IP
                break

    return alerts


# 4. IP-wise Statistics
def get_ip_statistics(log_results):

    ip_stats = {}

    for event in log_results:

        ip = event["ip"]

        if ip not in ip_stats:
            ip_stats[ip] = {
                "failed": 0,
                "successful": 0
            }

        if event["event"] == "Failed Login":
            ip_stats[ip]["failed"] += 1

        elif event["event"] == "Successful Login":
            ip_stats[ip]["successful"] += 1

    return ip_stats
