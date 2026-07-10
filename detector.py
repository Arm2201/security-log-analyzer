def get_risk_level(attempts):
    if attempts >= 10:
        return "CRITICAL"
    elif attempts >= 5:
        return "HIGH"
    elif attempts >= 3:
        return "MEDIUM"
    else:
        return "LOW"
    

def detect_brute_force(events):
    failed_attempts = {}

    for event in events:
        if event["status"] == "FAILED":
            ip = event["ip"]

            if ip not in failed_attempts:
                failed_attempts[ip] = 1
            else:
                failed_attempts[ip] += 1

    alerts = []

    for ip, attempts in failed_attempts.items():
        if attempts >= 5:
            alerts.append({
                "type": "Brute Force Attack",
                "ip": ip,
                "attempts": attempts,
                "risk": get_risk_level(attempts)
            })

    return alerts

def detect_targeted_accounts(events):
    failed_users = {}

    for event in events:
        if event["status"] == "FAILED":
            user = event["user"]

            if user not in failed_users:
                failed_users[user] = 1
            else:
                failed_users[user] += 1

    alerts = []

    for user, attempts in failed_users.items():
        if attempts >= 3:
            alerts.append({
                "type": "Targeted Account",
                "user": user,
                "attempts": attempts,
                "risk": get_risk_level(attempts)
            })

    return alerts