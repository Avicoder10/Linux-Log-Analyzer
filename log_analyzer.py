import re


def analyze_log(file_path):
    results = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):

            timestamp_match = re.search(
                r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})",
                line
            )

            timestamp = timestamp_match.group(1) if timestamp_match else "Unknown"

            failed_match = re.search(
                r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)",
                line
            )

            success_match = re.search(
                r"Accepted password for (\S+) from (\d+\.\d+\.\d+\.\d+)",
                line
            )

            if failed_match:
                results.append({
                    "line": line_number,
                    "timestamp": timestamp,
                    "event": "Failed Login",
                    "username": failed_match.group(1),
                    "ip": failed_match.group(2)
                })

            elif success_match:
                results.append({
                    "line": line_number,
                    "timestamp": timestamp,
                    "event": "Successful Login",
                    "username": success_match.group(1),
                    "ip": success_match.group(2)
                })

    return results