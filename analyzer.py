import argparse
import re
import sys
from datetime import datetime, timedelta

# Matches SSH login results, including "invalid user" lines
PATTERN = re.compile(
    r"(Failed|Accepted) (?:password|publickey) for (?:invalid user )?"
    r"(.*) from (\S+) port \d+"
)


def read_events(filename):
    """Return a list of (time, result, user, ip), oldest first."""
    events = []
    with open(filename, errors="replace") as log_file:
        for line in log_file:
            if " sshd" not in line:
                continue
            match = PATTERN.search(line)
            if not match:
                continue
            # Failed publickey lines are not password guesses
            if "Failed publickey" in line:
                continue
            time = datetime.fromisoformat(line.split()[0])
            result, user, ip = match.groups()
            # rsyslog may squeeze identical lines into one
            repeated = re.search(r"message repeated (\d+) times", line)
            copies = int(repeated.group(1)) if repeated else 1
            for _ in range(copies):
                events.append((time, result, user, ip))
    return sorted(events)


def ask_number(question):
    """Keep asking until the answer is a whole number above 0."""
    while True:
        answer = input(question).strip()
        if answer.isdecimal() and int(answer) > 0:
            return int(answer)
        print("Please type a whole number, 1 or more.")


def positive(text):
    """Accept only whole numbers above 0."""
    if text.isdecimal() and int(text) > 0:
        return int(text)
    raise argparse.ArgumentTypeError("use a whole number, 1 or more")


def analyze(events, fail_limit, user_limit, window):
    """Return a list of alert messages."""
    alerts = []
    for ip in sorted({event[3] for event in events}):
        mine = [event for event in events if event[3] == ip]
        busiest = []  # the window with the most failures
        most_users = 0
        compromised = []

        for time, result, user, _ in mine:
            # Failures from this IP in the window ending at this event
            recent = [e for e in mine
                      if e[1] == "Failed" and time - window <= e[0] <= time]
            if len(recent) > len(busiest):
                busiest = recent
            most_users = max(most_users, len({e[2] for e in recent}))
            if result == "Accepted" and len(recent) >= fail_limit:
                compromised.append(
                    f"{user} logged in at {time} after {len(recent)} failures")

        if len(busiest) >= fail_limit:
            names = ", ".join(sorted({e[2] for e in busiest}))
            alerts.append(f"[MEDIUM] Password guessing (T1110.001): {ip} "
                          f"had {len(busiest)} failures in the window\n"
                          f"    First failure: {busiest[0][0]}\n"
                          f"    Last failure:  {busiest[-1][0]}\n"
                          f"    Usernames:     {names}")
        if most_users >= user_limit:
            alerts.append(f"[MEDIUM] Possible password spraying (T1110.003): "
                          f"{ip} tried {most_users} usernames in the window")
        for text in compromised:
            alerts.append(f"[HIGH] Possible compromise (T1110, T1078): "
                          f"{ip}: {text}")
    return alerts


def main():
    parser = argparse.ArgumentParser(description="Flag suspicious SSH logins.")
    parser.add_argument("filename", nargs="?", default="sample.log")
    parser.add_argument("--failures", type=positive)
    parser.add_argument("--users", type=positive)
    parser.add_argument("--minutes", type=positive)
    parser.add_argument("--report", help="also save the alerts to this file")
    args = parser.parse_args()
    filename = args.filename
    try:
        events = read_events(filename)
    except FileNotFoundError:
        sys.exit(f"File not found: {filename}")
    if not events:
        sys.exit("No SSH login events found.")

    for time, result, user, ip in events:
        print(time, result, user, ip)

    fail_limit = args.failures or ask_number("Alert after how many failures? ")
    user_limit = args.users or ask_number("Alert after how many different usernames? ")
    minutes = args.minutes or ask_number("Within how many minutes? ")

    alerts = analyze(events, fail_limit, user_limit, timedelta(minutes=minutes))
    report = "\n".join(alerts) if alerts else "No alerts."
    if alerts:
        report += ("\n\nCheck next: is the IP known? Did the user make these"
                   " attempts? What happened after any successful login?")
    print()
    print(report)
    if args.report:
        with open(args.report, "w") as report_file:
            report_file.write(f"File checked: {filename}\n\n{report}\n")
        print(f"\nReport saved to {args.report}")


if __name__ == "__main__":
    main()
