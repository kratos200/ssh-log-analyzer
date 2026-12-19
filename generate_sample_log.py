import random
from datetime import datetime, timedelta

HOST = "webserver"
REAL_USERS = ["kwesi", "deploy"]
COMMON_TARGETS = ["root", "admin", "test", "ubuntu", "oracle", "postgres", "user", "guest", "pi", "ftp"]


def random_ip():
    return f"{random.randint(1, 223)}." + ".".join(str(random.randint(0, 254)) for _ in range(3))


def line(moment, message):
    pid = random.randint(1000, 65000)
    return f"{moment:%b} {moment.day:>2} {moment:%H:%M:%S} {HOST} sshd[{pid}]: {message}"


def failed(moment, user, ip, invalid=False):
    prefix = "invalid user " if invalid else ""
    return line(moment, f"Failed password for {prefix}{user} from {ip} port {random.randint(30000, 65000)} ssh2")


def accepted(moment, user, ip):
    return line(moment, f"Accepted publickey for {user} from {ip} port {random.randint(30000, 65000)} ssh2")


def generate(start, path):
    lines = []

    for _ in range(25):
        moment = start + timedelta(minutes=random.randint(0, 24 * 60))
        lines.append((moment, accepted(moment, random.choice(REAL_USERS), "192.168.1.20")))

    for _ in range(60):
        moment = start + timedelta(minutes=random.randint(0, 24 * 60))
        user = random.choice(COMMON_TARGETS)
        lines.append((moment, failed(moment, user, random_ip(), invalid=user != "root")))

    brute_ip = "45.133.1.77"
    moment = start + timedelta(hours=3, minutes=12)
    for _ in range(80):
        moment += timedelta(seconds=random.randint(1, 4))
        lines.append((moment, failed(moment, "root", brute_ip)))

    spray_ip = "103.77.42.9"
    moment = start + timedelta(hours=14)
    for user in COMMON_TARGETS:
        moment += timedelta(seconds=random.randint(5, 20))
        lines.append((moment, line(moment, f"Invalid user {user} from {spray_ip} port {random.randint(30000, 65000)}")))
        lines.append((moment, failed(moment, user, spray_ip, invalid=True)))

    compromise_ip = "185.220.101.5"
    moment = start + timedelta(hours=21, minutes=40)
    for _ in range(12):
        moment += timedelta(seconds=random.randint(2, 6))
        lines.append((moment, failed(moment, "deploy", compromise_ip)))
    moment += timedelta(seconds=3)
    lines.append((moment, line(moment, f"Accepted password for deploy from {compromise_ip} port 51544 ssh2")))

    lines.sort(key=lambda pair: pair[0])
    with open(path, "w", encoding="utf-8") as out:
        out.write("\n".join(text for _, text in lines) + "\n")
    return len(lines)


if __name__ == "__main__":
    random.seed(7)
    count = generate(datetime(2026, 12, 18), "sample_auth.log")
    print(f"Wrote {count} lines to sample_auth.log")
