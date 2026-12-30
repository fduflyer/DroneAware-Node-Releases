#!/usr/bin/python3
"""Run DroneAware's WiFi feeder on an OpenWrt router.

wifi_feeder.py is used unmodified: capture, decoding, spool, pacing and upload
are the ones every node runs. Only the functions that assume a Raspberry Pi
(ip link / NetworkManager, a CLI in /usr/local/bin) are replaced here.

    da_openwrt.py run IFACE 2g|5g
    da_openwrt.py enroll NODE_ID [LAT LON]     enrollment token on stdin
"""
import os
import subprocess
import sys

ARPHRD_IEEE80211_RADIOTAP = 803
EXIT_NAME_TAKEN = 3


def _sysfs(iface, name):
    with open("/sys/class/net/%s/%s" % (iface, name)) as fh:
        return int(fh.read(), 0)


def monitor_ready(iface):
    """The interface belongs to /etc/config/wireless, so only check it."""
    if _sysfs(iface, "type") != ARPHRD_IEEE80211_RADIOTAP:
        raise RuntimeError("%s is not in monitor mode" % iface)
    if not _sysfs(iface, "flags") & 1:
        raise RuntimeError("%s is down" % iface)


def set_channel(iface, channel):
    subprocess.run(["iw", "dev", iface, "set", "channel", str(channel), "HT20"],
                   check=False, capture_output=True)


def load():
    import wifi_feeder as feeder
    feeder.set_monitor_mode = monitor_ready
    feeder.restore_managed_mode = lambda iface: None
    feeder.set_channel = set_channel
    feeder._check_cli_freshness = lambda: None

    # The feeder does not look at heartbeat replies, so a rejected credential
    # would be silent. There is no `droneaware status` here: log each change.
    original_post, last = feeder.requests.post, {}

    def post(url, **kwargs):
        reply = original_post(url, **kwargs)
        path = url.rsplit("/api", 1)[-1]
        if last.get(path) != reply.status_code:
            last[path] = reply.status_code
            feeder.log.info("[OpenWrt] %s -> HTTP %d", path, reply.status_code)
        return reply
    feeder.requests.post = post
    return feeder


def run(iface, band):
    sys.argv = ["wifi_feeder.py", "--iface", iface, "--band", band,
                "--node-id", os.environ["NODE_ID"],
                "--server", os.environ["SERVER_URL"],
                "--batch-size", os.environ.get("BATCH_SIZE", "200"),
                "--flush-interval", os.environ.get("FLUSH_INTERVAL", "5.0")]
    load().main()


def enroll(node_id, lat=None, lon=None):
    import requests
    body = {"node_id": node_id, "enrollment_token": sys.stdin.readline().strip(),
            "mobile": False, "has_gps": False,
            "lat": float(lat) if lat else None,
            "lon": float(lon) if lon else None}
    reply = None
    for base in (os.environ["SERVER_URL"], os.environ["SERVER_FALLBACK_URL"]):
        try:
            reply = requests.post(base + "/node/enroll", json=body, timeout=15)
            break
        except requests.RequestException as e:
            print("  %s unreachable: %s" % (base, type(e).__name__),
                  file=sys.stderr)
    if reply is None:
        return "Enrollment request failed. Check the internet connection."
    try:
        answer = reply.json()
    except ValueError:
        answer = {}
    if not isinstance(answer, dict):
        answer = {}
    if reply.status_code == 409:
        print("  %s" % answer.get("detail", "That node name is already taken."),
              file=sys.stderr)
        return EXIT_NAME_TAKEN
    if reply.status_code not in (200, 201):
        return "Enrollment failed (HTTP %d): %s" % (
            reply.status_code, answer.get("detail", "the token may have expired"))
    credential = answer.get("node_credential")
    if not credential:
        return "Enrollment failed: no credential in the server's reply."
    path = "/etc/droneaware/token"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600),
              "w") as fh:
        fh.write(credential + "\n")
    return 0


if __name__ == "__main__":
    command = {"run": run, "enroll": enroll}.get((sys.argv + [""])[1])
    if command is None:
        sys.exit(__doc__)
    sys.exit(command(*sys.argv[2:]))
