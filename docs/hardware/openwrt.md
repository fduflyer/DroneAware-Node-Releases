# OpenWrt router

Turn an OpenWrt router into a DroneAware node, with no Raspberry Pi:

- **WiFi Remote ID** with the router's own radios: one stays on channel 6
  (2.4 GHz), the other on channel 149 (5 GHz).
- **Bluetooth Remote ID** with an ESP32-H2, ESP32-C5 or ESP32-C6 board plugged
  into the router's USB port.

The router runs the same `wifi_feeder.py` and `ble_feeder.py` as every other node,
unmodified. Small adapters ([`openwrt/`](../../openwrt/)) replace the few functions
that assume a Raspberry Pi.

## What to expect

| | |
|---|---|
| WiFi Beacon and NAN | Yes |
| Bluetooth 4 (legacy) and Bluetooth 5 Long Range | Yes, with the ESP32 receiver |
| GPS / mobile node | Not supported |
| Local Web UI, `droneaware` command | Not included |
| Detections kept across a power cut | No. Everything is kept in RAM to spare the flash |

**Many drones only broadcast over Bluetooth**, so the receiver is strongly
recommended. Without it the node misses them, and reports no Bluetooth radio.

**A radio used by DroneAware is no longer an access point.** Use a spare router,
or give up only one of the two radios: the installer asks for each.

## Requirements

- OpenWrt 24.10 or 25.12, with internet access **over Ethernet**
- 256 MB of RAM recommended (about 30 MB per radio, Bluetooth included)
- About 20 MB free on the overlay for Python (`df -h /overlay`)
- Radios whose driver supports monitor mode (`iw list | grep monitor`)
- For 5 GHz, a country where channel 149 is allowed
- For Bluetooth, a USB port and an ESP32-H2, ESP32-C5 or ESP32-C6 board whose USB
  connector is wired to the chip's own USB (see
  [Choosing a board](#choosing-a-board))

### Tested hardware

| Router | Chipset | OpenWrt | 2.4 GHz | 5 GHz |
|---|---|---|---|---|
| ASUS RT-AX53U | MT7621 / MT7915 (mt76) | 24.10.8 | Yes | Yes |
| Linksys EA6350 v3 | IPQ4019 (ath10k-ct) | 25.12.7 | Yes | Yes, few frames seen on channel 149 |

On the ASUS the two feeders use about 27 MB of RAM each and under 5 % of one
CPU core in total. Got another model working? Please add a row.

Bluetooth was tested on both routers with an ESP32-H2 SuperMini and a Potensic Remote
ID module, received on both Bluetooth 4 and Bluetooth 5 Long Range. **It is the only
board tested on real hardware so far.** For the ESP32-C5 and ESP32-C6 the firmware is
only known to compile.

### Choosing a board

| Chip | Example board | Antenna | Status |
|---|---|---|---|
| ESP32-H2 | ESP32-H2 SuperMini | On board | Tested |
| ESP32-C5 | Seeed Studio XIAO ESP32-C5 | External (U.FL), **must be connected** | Compiles, not tested |
| ESP32-C6 | Seeed Studio XIAO ESP32-C6 | On board | Compiles, not tested |

- The XIAO ESP32-C5 is the board recommended in DroneAware's standalone ESP32-C5
  guide. It has no on-board antenna and nothing to configure: connect the antenna to
  the U.FL connector. The firmware needs chip revision v1.0 or later.
- The XIAO ESP32-C6 also has a U.FL connector, but it is selected by GPIO. This
  firmware does not do that, so the on-board antenna is used.

WiFi stays off on the ESP32-C5 and C6: the board only listens to Bluetooth, and the
router's radios handle WiFi.

## Prepare the Bluetooth receiver

Do this once, on a computer with
[ESP-IDF 5.5](https://docs.espressif.com/projects/esp-idf/en/v5.5.2/esp32h2/get-started/)
and the board plugged in:

```sh
git clone https://github.com/fduflyer/DroneAware-Node-Releases.git
cd DroneAware-Node-Releases/openwrt/esp32-ble
idf.py set-target esp32h2        # or esp32c5, esp32c6
idf.py build flash
```

`set-target` must match the chip on the board. If the board is not found, hold its BOOT
button while plugging it in, then run `idf.py flash` again.

Then plug the board into the router. The firmware only listens. It passes on Remote
ID (service UUID 0xFFFA) and nothing else: other Bluetooth advertisements are counted,
to tell a dead radio from a quiet one, and dropped inside the chip.

## Install

Connect over Ethernet, open an SSH session as `root`, then:

```sh
wget -O /tmp/install.sh https://raw.githubusercontent.com/fduflyer/DroneAware-Node-Releases/main/openwrt/install.sh
sh /tmp/install.sh
```

The installer:

1. shows the Contributor Agreement and asks you to accept it;
2. installs Python from the OpenWrt package feeds;
3. asks, radio by radio, whether to dedicate it. It lists the networks that would
   stop, and puts the settings back if the radio cannot listen on the channel;
4. looks for the Bluetooth receiver and offers to use it;
5. asks for a nickname, an optional position, and the token from
   [droneaware.io/nodes](https://droneaware.io/nodes);
6. starts the service, which also starts at every boot.

It does not touch the network, firewall or SSH settings. The previous
`/etc/config/wireless` is saved as `/etc/config/wireless.droneaware-bak`.

The installer uses the latest release. To use the current `main` branch instead, for
example while no release includes OpenWrt support yet: `DA_REF=main sh /tmp/install.sh`.

## Check that it works

```sh
/etc/init.d/droneaware status
grep OpenWrt /var/log/droneaware_*.log        # expect: /node/heartbeat -> HTTP 200
tail -f /var/log/droneaware_wifi.log           # or droneaware_ble.log
cat /var/run/droneaware/ble_state.json         # Bluetooth: "adv_total" should grow
```

The first heartbeat leaves one minute after the start. HTTP 401 means the
credential was rejected: delete `/etc/droneaware/token` and run the installer again
with a new token.

## Update, OpenWrt upgrade, uninstall

- **Update:** run the installer again. It keeps the node's name, credential and settings.
- **Add a Bluetooth receiver later:** plug it in and run the installer again.
- **After an OpenWrt `sysupgrade`:** the credential and settings are kept, but the
  packages are not. Run the installer again.
- **Uninstall:** `sh /tmp/install.sh --uninstall`. It offers to restore the previous
  wireless settings.

## Troubleshooting

**"cannot monitor channel 149"**: the driver or the country does not allow it.
Check with `iw phy | grep 5745`. The node works with 2.4 GHz alone.

**"MB free on the overlay"** or a failed package installation: see
[extroot](https://openwrt.org/docs/guide-user/additional-software/extroot_configuration).

**Bluetooth receiver not found**: `ls /dev/ttyACM*` should list it. If not, check
that `kmod-usb-acm` is installed and that the cable carries data. An unplugged
receiver is reported to DroneAware as a fault, and is picked up again when it returns.

**No detections**: normal when no drone is flying nearby. `tcpdump -i da-mon2g -c 20` (package `tcpdump-mini`) shows whether the
radio hears anything at all.

**`classifier` warnings at startup**: harmless. The feeder looks for USB WiFi
adapters, and a router has none.

## Files

| Path | Content |
|---|---|
| `/opt/droneaware/` | Feeders, adapters, `config.env` |
| `/etc/droneaware/token` | Node credential. Keep it private |
| `/etc/init.d/droneaware` | Service |
| `/tmp/droneaware/`, `/var/log/droneaware_*.log` | Run-time data, in RAM |
