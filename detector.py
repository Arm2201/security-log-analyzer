def detect_brute_force(events):
    failed_attempts = {}

    for event in events:
        if event["status"] == "FAILED":
            ip = event["ip"]

            if ip not in failed_attempts:
                failed_attempts[ip] = 1
            else:
                failed_attempts[ip] += 1

    return failed_attempts