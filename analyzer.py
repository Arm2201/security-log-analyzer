from parser import parse_log
from detector import detect_brute_force

def main():
    events = parse_log("sample_logs/auth.log")

    print(len(events))

    failed_attempts = detect_brute_force(events)

    print(failed_attempts)

if __name__ == "__main__":
    main()