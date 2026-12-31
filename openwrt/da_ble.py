"""Feed DroneAware's ble_feeder.py from an ESP32-H2/C5/C6 on USB.

ble_feeder.py is used unmodified. It expects BlueZ through the `bleak` package;
here a small stand-in for `bleak` hands it what the ESP32 receiver hears (see
esp32-ble/main/main.c for the protocol). The feeder's health checks are answered
by the receiver itself: unplugged or silent, it is reported as a fault.
"""
import asyncio
import glob
import os
import sys
import threading
import time
import types

ESPRESSIF_USB = "303a"
SERVICE_UUID = "0000fffa-0000-1000-8000-00805f9b34fb"
ALIVE_SEC = 10          # the receiver sends a beat every 2 s
MESSAGE_LEN = 25


def parse(line):
    """Fields of one protocol line, or None if it is damaged."""
    line = line.strip()
    if len(line) < 5 or line[:1] != b"$" or line[-3:-2] != b"*":
        return None
    body, checksum = line[1:-3], 0
    for byte in body:
        checksum ^= byte
    try:
        if checksum != int(line[-2:], 16):
            return None
        return body.decode("ascii").split(",")
    except ValueError:
        return None


def split_pack(data):
    """Service data as the feeder expects it: one 25-byte message each.

    Bluetooth 5 broadcasts all messages together in a message pack, which the
    feeder's BLE path does not accept. Each message inside is passed on as is.
    """
    if len(data) > 5 and data[0] == 0x0D and data[2] >> 4 == 0xF \
            and data[3] == MESSAGE_LEN:
        body = data[5:5 + data[4] * MESSAGE_LEN]
        if len(body) == data[4] * MESSAGE_LEN:
            return [data[:2] + body[i:i + MESSAGE_LEN]
                    for i in range(0, len(body), MESSAGE_LEN)]
    return [data]


def usb_id(port):
    """vendor:product of the USB device behind /dev/ttyACMn, or None."""
    path = os.path.realpath("/sys/class/tty/%s/device" % os.path.basename(port))
    try:
        with open(path + "/../idVendor") as vendor, \
                open(path + "/../idProduct") as product:
            return "%s:%s" % (vendor.read().strip(), product.read().strip())
    except OSError:
        return None


def find_port():
    port = os.environ.get("BLE_PORT", "auto")
    if port != "auto":
        return port if os.path.exists(port) else None
    for port in sorted(glob.glob("/dev/ttyACM*")):
        if (usb_id(port) or "").startswith(ESPRESSIF_USB):
            return port
    return None


class Receiver(threading.Thread):
    """Reads the ESP32, reopening the port whenever it goes away."""

    def __init__(self):
        super().__init__(daemon=True)
        self.name_on_wire = "esp32"
        self.port = None
        self.last_beat = None
        self.heard = None
        self.listener = None        # (event loop, callback)

    def alive(self):
        return (self.last_beat is not None
                and time.monotonic() - self.last_beat < ALIVE_SEC)

    def wait_alive(self, timeout):
        deadline = time.monotonic() + timeout
        while not self.alive() and time.monotonic() < deadline:
            time.sleep(0.2)
        return self.alive()

    def run(self):
        import serial
        while True:
            port = find_port()
            if port:
                try:
                    with serial.Serial(port, 115200, timeout=1) as link:
                        self.port = port
                        self._read(link)
                except (OSError, serial.SerialException):
                    pass
            self.port, self.last_beat, self.heard = None, None, None
            time.sleep(2)

    def _read(self, link):
        # What the chip buffered while nobody was reading is old: skip it.
        start = time.monotonic()
        while time.monotonic() < start + 1:
            link.read(4096)
        opened = time.monotonic()
        while time.monotonic() - (self.last_beat or opened) < 3 * ALIVE_SEC:
            fields = parse(link.readline())
            if fields is None:
                continue
            try:
                if fields[0] == "H":
                    self._beat(fields[1], int(fields[3]))
                elif fields[0] == "R":
                    self._remote_id(fields[1], int(fields[2]),
                                    bytes.fromhex(fields[4]))
            except (IndexError, ValueError):
                continue

    def _beat(self, name, heard):
        self.name_on_wire, self.last_beat = name, time.monotonic()
        if self.heard is not None and heard != self.heard:
            self._deliver("", 0, {})        # the radio hears something
        self.heard = heard

    def _remote_id(self, address, rssi, data):
        for message in split_pack(data):
            self._deliver(address, rssi, {SERVICE_UUID: message})

    def _deliver(self, address, rssi, service_data):
        listener = self.listener
        if listener is None:
            return
        loop, callback = listener
        try:
            loop.call_soon_threadsafe(
                callback, types.SimpleNamespace(address=address, name=None),
                types.SimpleNamespace(rssi=rssi, tx_power=None,
                                      service_data=service_data))
        except RuntimeError:                # the loop is closing
            pass


def install(receiver):
    """Provide `bleak`, backed by the receiver."""
    class BleakScanner:
        def __init__(self, detection_callback=None, **_):
            self.callback = detection_callback

        async def start(self):
            receiver.listener = (asyncio.get_running_loop(), self.callback)

        async def stop(self):
            receiver.listener = None

    for name, content in (("bleak", {"BleakScanner": BleakScanner}),
                          ("bleak.backends", {}),
                          ("bleak.backends.device", {"BLEDevice": object}),
                          ("bleak.backends.scanner", {"AdvertisementData": object})):
        module = types.ModuleType(name)
        module.__dict__.update(content)
        sys.modules[name] = module


def adapt(feeder, receiver):
    """Answer the feeder's BlueZ questions from the receiver."""
    async def discovering(adapter):
        return receiver.alive()

    async def recover_scan(adapter, action):
        pass                                # the reader reopens the port itself

    async def attempt_recovery(adapter):
        return await asyncio.to_thread(receiver.wait_alive, 10)

    def hardware(adapter):
        found = usb_id(receiver.port) if receiver.port else None
        return {"bus": "usb", "usb_id": found, "usb_desc": receiver.name_on_wire}

    feeder.get_ble_health = lambda adapter="": (receiver.alive(),
                                                receiver.name_on_wire)
    feeder._bluez_discovering = discovering
    feeder._recover_scan = recover_scan
    feeder._attempt_ble_recovery = attempt_recovery
    feeder._adapter_hardware = hardware


if __name__ == "__main__":
    # For the installer: exit 0 and print the chip's name if a receiver answers.
    if find_port() is None:
        sys.exit(1)
    probe = Receiver()
    probe.start()
    if not probe.wait_alive(8):
        sys.exit(1)
    print(probe.name_on_wire)
