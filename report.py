def generate_report(events, alerts):
    total_events = len(events)

    successful = 0
    failed = 0

    for event in events:
        if event["status"] == "SUCCESS":
            successful += 1
        else:
            failed += 1

            unique_ips = set()
            unique_users = set()

            for event in events:
                unique_ips.add(event["ip"])
                unique_users.add(event["user"])
    

    print("=" * 50)
    print("      SECURITY LOG ANALYSIS REPORT")
    print("=" * 50)
    print("\n")
    print(f"Total Events      : {total_events}")
    print(f"Successful Logins : {successful}")
    print(f"Failed Logins     : {failed}")
    print(f"Unique Users      : {len(unique_users)}")
    print(f"Unique IPs        : {len(unique_ips)}")

    print("\nAlerts")
    print("-" * 50)

    if not alerts:
        print("No suspicious activity detected.")
    else:
        for i, alert in enumerate(alerts, start=1):
            print(f"Alert #{i}")
            print(f"Type            : {alert['type']}")

            if "ip" in alert:
                print(f"IP Address      : {alert['ip']}")

            if "user" in alert:
                print(f"Username        : {alert['user']}")

            print(f"Failed Attempts : {alert['attempts']}")
            print(f"Risk Level      : {alert['risk']}")
            print("-" * 50)


def save_text_report(events, alerts):
    with open("reports/security_report.txt", "w") as file:
        file.write("SECURITY LOG ANALYSIS REPORT\n")
        file.write("=" * 40 + "\n\n")

        file.write(f"Total Events: {len(events)}\n")
        file.write(f"Alerts: {len(alerts)}\n\n")

        for alert in alerts:
            file.write(f"{alert['type']}\n")

            if "ip" in alert:
                file.write(f"IP: {alert['ip']}\n")

            if "user" in alert:
                file.write(f"User: {alert['user']}\n")

            file.write(f"Attempts: {alert['attempts']}\n")
            file.write(f"Risk: {alert['risk']}\n")
            file.write("\n")