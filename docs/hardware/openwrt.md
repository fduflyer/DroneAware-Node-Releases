# OpenWrt router (WiFi only)

Turn an OpenWrt router into a DroneAware node, with no Raspberry Pi. The router's
own radios do the listening: one stays on channel 6 (2.4 GHz), the other on
channel 149 (5 GHz).

The router runs the same `wifi_feeder.py` as every other node, unmodified. A small
adapter ([`openwrt/da_openwrt.py`](../../openwrt/da_openwrt.py)) replaces the few
functions that assume a Raspberry Pi.

## What to expect

| | |
|---|---|
| WiFi Beacon and NAN Remote ID | Yes |
| Bluetooth Remote ID | **No.** Drones that only broadcast over Bluetooth are not seen |
| GPS / mobile node | Not supported |
| Local Web UI, `droneaware` command | Not included |
| Detections kept across a power cut | No. Everything is kept in RAM to spare the flash |

**A radio used by DroneAware is no longer an access point.** Use a spare router,
or give up only one of the two radios: the installer asks for each.

## Requirements

- OpenWrt 24.10 or 25.12, with internet access **over Ethernet**
- 256 MB of RAM recommended (about 30 MB per radio)
- About 20 MB free on the overlay for Python (`df -h /overlay`)
- Radios whose driver supports monitor mode (`iw list | grep monitor`)
- For 5 GHz, a country where channel 149 is allowed

### Tested hardware

| Router | Chipset | OpenWrt | 2.4 GHz | 5 GHz |
|---|---|---|---|---|
| ASUS RT-AX53U | MT7621 / MT7915 (mt76) | 24.10.8 | Yes | Yes |

On that router the two feeders use about 27 MB of RAM each and under 5 % of one
CPU core in total. Got another model working? Please add a row.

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
4. asks for a nickname, an optional position, and the token from
   [droneaware.io/nodes](https://droneaware.io/nodes);
5. starts the service, which also starts at every boot.

It does not touch the network, firewall or SSH settings. The previous
`/etc/config/wireless` is saved as `/etc/config/wireless.droneaware-bak`.

The installer uses the latest release. To use the current `main` branch instead, for
example while no release includes OpenWrt support yet: `DA_REF=main sh /tmp/install.sh`.

## Check that it works

```sh
/etc/init.d/droneaware status
grep OpenWrt /var/log/droneaware_wifi.log     # expect: /node/heartbeat -> HTTP 200
tail -f /var/log/droneaware_wifi.log
```

The first heartbeat leaves one minute after the start. HTTP 401 means the
credential was rejected: delete `/etc/droneaware/token` and run the installer again
with a new token.

## Update, OpenWrt upgrade, uninstall

- **Update:** run the installer again. It keeps the node's name, credential and settings.
- **After an OpenWrt `sysupgrade`:** the credential and settings are kept, but the
  packages are not. Run the installer again.
- **Uninstall:** `sh /tmp/install.sh --uninstall`. It offers to restore the previous
  wireless settings.

## Troubleshooting

**"cannot monitor channel 149"**: the driver or the country does not allow it.
Check with `iw phy | grep 5745`. The node works with 2.4 GHz alone.

**"MB free on the overlay"** or a failed package installation: see
[extroot](https://openwrt.org/docs/guide-user/additional-software/extroot_configuration).

**No detections**: normal when no drone is flying nearby, or when it only uses
Bluetooth. `tcpdump -i da-mon2g -c 20` (package `tcpdump-mini`) shows whether the
radio hears anything at all.

**`classifier` warnings at startup**: harmless. The feeder looks for USB WiFi
adapters, and a router has none.

## Files

| Path | Content |
|---|---|
| `/opt/droneaware/` | Feeder, adapter, `config.env` |
| `/etc/droneaware/token` | Node credential. Keep it private |
| `/etc/init.d/droneaware` | Service |
| `/tmp/droneaware/`, `/var/log/droneaware_wifi.log` | Run-time data, in RAM |
