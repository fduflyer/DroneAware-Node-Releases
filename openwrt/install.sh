#!/bin/sh
# DroneAware node installer for OpenWrt routers: WiFi with the router's radios,
# Bluetooth with an ESP32-H2, ESP32-C5 or ESP32-C6 on USB.
#
#   sh install.sh              install, or update an installed node
#   sh install.sh --uninstall  remove it
#
# DA_REF=main sh install.sh installs from a branch instead of the latest release.
# See docs/hardware/openwrt.md.

REPO="${DA_REPO:-fduflyer/DroneAware-Node-Releases}"
REF="${DA_REF:-}"
DIR=/opt/droneaware
TOKEN=/etc/droneaware/token
BACKUP=/etc/config/wireless.droneaware-bak
INIT=/etc/init.d/droneaware
export SERVER_URL="${SERVER_URL:-https://api.droneaware.io/api}"
export SERVER_FALLBACK_URL="${SERVER_FALLBACK_URL:-https://detent.network/api}"
IFACE_2G=""
IFACE_5G=""
BLE_ENABLED=0
BLE_PORT="${BLE_PORT:-auto}"
export BLE_PORT
TMP=""

info() { echo "  + $*"; }
warn() { echo "  ! $*"; }
fatal() { echo; echo "  ERROR: $*"; echo; exit 1; }
cleanup() { [ -z "$TMP" ] || rm -rf "${TMP:?}"; }

ask() { # prompt -> ANSWER. End of input stops the script, never loops.
	printf '  %s' "$1"
	read -r ANSWER || fatal "No input. Download the script, then run: sh install.sh"
}

yes_no() { # prompt; only "y"/"yes" is a yes
	ask "$1 [y/N]: "
	case "$ANSWER" in y|Y|yes|YES|Yes) return 0 ;; esac
	return 1
}

# --- Checks ------------------------------------------------------------------

check_system() {
	[ "$(id -u)" = 0 ] || fatal "Run this as root."
	[ -f /etc/openwrt_release ] || fatal "This installer is for OpenWrt. On a Raspberry Pi use the main install.sh."
	[ -f /etc/config/wireless ] || fatal "No /etc/config/wireless: this router has no configured radio."
	ram=$(awk '/^MemTotal/{print $2}' /proc/meminfo)
	[ "$ram" -ge 200000 ] || warn "Only $((ram / 1024)) MB of RAM. Each radio needs about 30 MB; 256 MB is recommended."
	if ! command -v python3 >/dev/null; then
		free=$(df -k /overlay 2>/dev/null | awk 'NR==2{print $4}')
		[ "${free:-99999}" -ge 20480 ] ||
			fatal "Only $((free / 1024)) MB free on the overlay; Python needs about 20 MB. See extroot in the OpenWrt documentation."
	fi
}

# --- Files -------------------------------------------------------------------

fetch() { # repo-path destination
	if [ -n "$SOURCE" ]; then
		cp "$SOURCE/$1" "$2"
	else
		wget -q -O "$2" "https://raw.githubusercontent.com/$REPO/$REF/$1"
	fi && [ -s "$2" ]
}

fetch_files() {
	SOURCE=""
	here=$(cd "$(dirname "$0")" && pwd)
	if [ -z "$REF" ] && [ -f "$here/../wifi_feeder.py" ]; then
		SOURCE="$here/.."
		VERSION=dev
		info "Installing from the local checkout"
	else
		if [ -z "$REF" ]; then
			REF=$(wget -q -O - "https://api.github.com/repos/$REPO/releases/latest" | jsonfilter -e '@.tag_name')
			[ -n "$REF" ] || fatal "Cannot find the latest release. Check the internet connection and the router's clock."
		fi
		case "$REF" in v[0-9]*) VERSION="$REF" ;; *) VERSION=dev ;; esac
		info "Downloading DroneAware $REF"
	fi
	for f in install.sh wifi_feeder.py ble_feeder.py spool.py openwrt/da_openwrt.py openwrt/da_ble.py openwrt/droneaware.init; do
		fetch "$f" "$TMP/$(basename "$f")" ||
			fatal "Cannot get $f from ${REF:-the checkout}. If this release predates OpenWrt support, try: DA_REF=main sh install.sh"
	done
}

accept_terms() {
	# One source for the legal text: the main installer.
	sed -n "/cat <<'EOF'/,/^EOF\$/p" "$TMP/install.sh" | sed '1d;/^EOF$/,$d' > "$TMP/terms"
	if ! grep -q "Contributor Agreement" "$TMP/terms" || ! grep -q "NETWORK INTEGRITY" "$TMP/terms"; then
		fatal "Cannot read the Contributor Agreement from install.sh."
	fi
	cat "$TMP/terms"
	echo
	while :; do
		ask "Do you accept these terms and conditions? [yes/no]: "
		case "$ANSWER" in
			yes|YES|Yes) return ;;
			no|NO|No) echo "  Installation cancelled."; exit 0 ;;
		esac
	done
}

install_packages() {
	# USB serial driver, for the Bluetooth receiver.
	if [ -d /sys/bus/usb ] && [ ! -d /sys/module/cdc_acm ]; then
		if command -v apk >/dev/null; then apk update && apk add kmod-usb-acm
		else opkg update && opkg install kmod-usb-acm; fi >/dev/null 2>&1 ||
			warn "Cannot install kmod-usb-acm: a USB Bluetooth receiver will not work."
	fi
	if command -v iw >/dev/null && python3 -c 'import ctypes, logging, requests, serial, ssl, uuid' 2>/dev/null; then
		info "Python packages already installed"
		return
	fi
	info "Installing Python packages (this can take a few minutes)"
	set -- python3-light python3-logging python3-ctypes python3-uuid \
		python3-openssl python3-urllib python3-requests python3-pyserial ca-bundle iw
	if command -v apk >/dev/null; then
		apk update >/dev/null && apk add "$@" >"$TMP/pkg.log" 2>&1
	else
		opkg update >/dev/null && opkg install "$@" >"$TMP/pkg.log" 2>&1
	fi || {
		grep -i error "$TMP/pkg.log" 2>/dev/null
		fatal "Package installation failed. This is often a passing download error: run the installer again."
	}
}

install_files() {
	mkdir -p "$DIR" /etc/droneaware
	cp "$TMP/wifi_feeder.py" "$TMP/ble_feeder.py" "$TMP/spool.py" \
		"$TMP/da_openwrt.py" "$TMP/da_ble.py" "$DIR/"
	cp "$TMP/droneaware.init" "$INIT"
	chmod 755 "$INIT"
	echo "$VERSION" > "$DIR/version"
	(cd "$DIR" && python3 -c 'import da_openwrt; da_openwrt.load_wifi()' &&
		python3 -c 'import da_openwrt; da_openwrt.load_ble()') >/dev/null 2>"$TMP/import.log" ||
		{ tail -n 5 "$TMP/import.log"; fatal "The feeders do not load on this router."; }
	# Keep the node credential and settings across a sysupgrade. Packages are
	# not kept, so the installer has to be run again after one.
	mkdir -p /lib/upgrade/keep.d
	printf '%s\n' /etc/droneaware/ "$DIR/config.env" > /lib/upgrade/keep.d/droneaware
}

# --- Radios ------------------------------------------------------------------

sections() { # type
	uci -q show wireless | sed -n "s/^wireless\.\([^.=]*\)=$1\$/\1/p"
}

wifi_reload() { wifi reload >/dev/null 2>&1; }

# A reload leaves the monitor interface running when the radio has nothing else
# to run, so going back to the previous settings takes a full stop and start.
wifi_restart() { wifi down "$@"; wifi up "$@"; } >/dev/null 2>&1

monitor_up() { # interface channel
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
		sleep 1
		iw dev "$1" info 2>/dev/null | grep -q "channel $2 " &&
			iw dev "$1" info | grep -q "type monitor" && return 0
	done
	return 1
}

setup_radio() { # band channel -> 0 when the radio is capturing
	band=$1 channel=$2 iface="da-mon$1"
	radio=""
	for r in $(sections wifi-device); do
		[ "$(uci -q get "wireless.$r.band")" = "$band" ] && { radio=$r; break; }
	done
	[ -n "$radio" ] || { warn "No $band radio on this router."; return 1; }

	echo
	echo "  Radio $radio ($band) would listen on channel $channel full time."
	if [ "$(uci -q get "wireless.$radio.disabled")" != 1 ]; then
		for i in $(sections wifi-iface); do
			[ "$(uci -q get "wireless.$i.device")" = "$radio" ] || continue
			[ "$(uci -q get "wireless.$i.disabled")" != 1 ] || continue
			[ "$i" != "da_mon$band" ] || continue
			mode=$(uci -q get "wireless.$i.mode")
			warn "This turns off: $mode \"$(uci -q get "wireless.$i.ssid")\""
			[ "$mode" != sta ] || warn "This is a WiFi client link. If it is the router's internet access, answer no."
		done
	fi
	yes_no "Dedicate $radio to DroneAware?" || return 1

	country=$(uci -q get "wireless.$radio.country")
	while ! echo "$country" | grep -qE '^[A-Z][A-Z]$'; do
		ask "Two-letter country code, for the legal channels (US, FR...): "
		country=$(echo "$ANSWER" | tr a-z A-Z)
	done

	cp -p /etc/config/wireless "$TMP/wireless.before"
	[ -f "$BACKUP" ] || cp -p /etc/config/wireless "$BACKUP"
	for i in $(sections wifi-iface); do
		[ "$(uci -q get "wireless.$i.device")" != "$radio" ] || uci set "wireless.$i.disabled=1"
	done
	uci -q batch <<-EOF
		set wireless.$radio.country='$country'
		set wireless.$radio.channel='$channel'
		set wireless.$radio.htmode='HT20'
		set wireless.$radio.disabled='0'
		set wireless.da_mon$band=wifi-iface
		set wireless.da_mon$band.device='$radio'
		set wireless.da_mon$band.mode='monitor'
		set wireless.da_mon$band.ifname='$iface'
		set wireless.da_mon$band.disabled='0'
		commit wireless
	EOF
	wifi_reload
	if monitor_up "$iface" "$channel"; then
		info "$iface is listening on channel $channel"
		return 0
	fi
	cat "$TMP/wireless.before" > /etc/config/wireless
	wifi_restart "$radio"
	warn "$radio cannot monitor channel $channel (driver or country limit). Its previous settings are back."
	return 1
}

setup_radios() {
	echo
	echo "  A radio used by DroneAware stops being an access point. Continue only"
	echo "  over Ethernet, or you may lose this session."
	setup_radio 2g 6 && IFACE_2G=da-mon2g
	setup_radio 5g 149 && IFACE_5G=da-mon5g
}

setup_ble() {
	[ "$BLE_ENABLED" != 1 ] || return 0
	echo
	if chip=$(python3 "$DIR/da_ble.py" 2>/dev/null); then
		if yes_no "Use the $chip on USB for Bluetooth Remote ID?"; then BLE_ENABLED=1; fi
	else
		warn "No Bluetooth receiver found, so drones that only use Bluetooth will be missed."
		warn "To add an ESP32-H2, C5 or C6 later, plug it in and run this installer again."
	fi
}

# --- Node --------------------------------------------------------------------

valid_name() { echo "$1" | grep -qE '^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$'; }
valid_degrees() { # value limit
	echo "$1" | grep -qE '^-?[0-9]{1,3}(\.[0-9]+)?$' &&
		awk -v v="$1" -v m="$2" 'BEGIN{exit !(v >= -m && v <= m)}'
}

ask_name() {
	while :; do
		ask "Node nickname (3-32 lowercase letters, digits, hyphens): "
		NODE_ID=$ANSWER
		valid_name "$NODE_ID" && return
	done
}

enroll() {
	echo
	ask_name
	echo "  Position of the node, in decimal degrees. Leave empty to set it later"
	echo "  on https://droneaware.io/nodes."
	while :; do
		ask "Latitude: "; lat=$ANSWER; lon=""
		[ -n "$lat" ] || break
		ask "Longitude: "; lon=$ANSWER
		valid_degrees "$lat" 90 && valid_degrees "$lon" 180 && break
		warn "Not a valid position."
	done
	echo "  Open https://droneaware.io/nodes, click Add Node and copy the token"
	echo "  (valid for 15 minutes)."
	token=""
	while [ -z "$token" ]; do ask "Enrollment token: "; token=$ANSWER; done
	while :; do
		printf '%s\n' "$token" | python3 "$DIR/da_openwrt.py" enroll "$NODE_ID" "$lat" "$lon" 2>"$TMP/enroll.log"
		rc=$?
		cat "$TMP/enroll.log"
		[ $rc != 0 ] || break
		[ $rc = 3 ] || fatal "Not enrolled. Run the installer again with a new token."
		ask_name
	done
	info "Node $NODE_ID enrolled"
}

write_config() {
	umask 077
	cat > "$DIR/config.env" <<-EOF
		# DroneAware node on OpenWrt, read by $INIT. No spaces in values.
		NODE_ID=$NODE_ID
		SERVER_URL=$SERVER_URL
		SERVER_FALLBACK_URL=$SERVER_FALLBACK_URL
		NODE_MOBILE=false
		BATCH_SIZE=200
		FLUSH_INTERVAL=5.0
		# Empty = this band is not used. Keep the channels equal to /etc/config/wireless.
		IFACE_2G=$IFACE_2G
		CHANNEL_2G=6
		IFACE_5G=$IFACE_5G
		CHANNEL_5G=149
		# Everything written at run time stays in RAM, to spare the flash.
		DRONEAWARE_SPOOL_DIR=/tmp/droneaware/spool
		DRONEAWARE_SPOOL_MAX_GB=0.02
		DRONEAWARE_ENDPOINT_STATE=/tmp/droneaware/endpoint.json
		DRONEAWARE_LOG_MAX_BYTES=1000000
		DRONEAWARE_LOCAL_BUFFER_MAX_BYTES=1000000
		DRONEAWARE_BUFFER_MAX_BYTES=5000000
		# Bluetooth receiver (ESP32-H2/C5/C6). BLE_PORT: auto, or a device such as /dev/ttyACM0.
		BLE_ENABLED=$BLE_ENABLED
		BLE_PORT=$BLE_PORT
	EOF
}

config_value() { sed -n "s/^$1=//p" "$DIR/config.env" 2>/dev/null; }

# --- Uninstall ---------------------------------------------------------------

uninstall() {
	yes_no "Remove DroneAware from this router?" || exit 0
	if [ -x "$INIT" ]; then "$INIT" stop; "$INIT" disable; fi
	rm -f /etc/init.d/droneaware /lib/upgrade/keep.d/droneaware
	rm -f /opt/droneaware/wifi_feeder.py /opt/droneaware/ble_feeder.py \
		/opt/droneaware/spool.py /opt/droneaware/da_ble.py \
		/opt/droneaware/da_openwrt.py /opt/droneaware/version /opt/droneaware/config.env
	rm -rf /opt/droneaware/__pycache__ /tmp/droneaware
	rmdir /opt/droneaware 2>/dev/null
	if [ -f "$BACKUP" ]; then
		echo "  The wireless settings from before the installation are in $BACKUP."
		echo "  Restoring them also undoes any wireless change made since."
		if yes_no "Restore them now?"; then
			cat "$BACKUP" > /etc/config/wireless && rm -f /etc/config/wireless.droneaware-bak
			wifi_restart
		fi
	fi
	if [ -f "$TOKEN" ] && yes_no "Delete the node credential (enrolling again needs a new token)?"; then
		rm -f /etc/droneaware/token
		rmdir /etc/droneaware 2>/dev/null
	fi
	info "Removed. Python packages were left installed."
}

# --- Main --------------------------------------------------------------------

check_system
trap cleanup EXIT
trap 'exit 1' INT TERM
TMP=$(mktemp -d /tmp/droneaware-install.XXXXXX) || fatal "Cannot create a temporary folder."

case "${1:-}" in
	--uninstall) uninstall; exit 0 ;;
	"") ;;
	*) fatal "Unknown option: $1" ;;
esac

fetch_files
NODE_ID=$(config_value NODE_ID)
if [ -s "$TOKEN" ] && [ -n "$NODE_ID" ]; then
	info "Updating node $NODE_ID; its settings are kept"
	install_packages
	install_files
	BLE_ENABLED=$(config_value BLE_ENABLED)
	if [ "$BLE_ENABLED" != 1 ]; then
		setup_ble
		sed -i "s/^BLE_ENABLED=.*/BLE_ENABLED=${BLE_ENABLED:-0}/" "$DIR/config.env"
	fi
else
	accept_terms
	install_packages
	install_files
	setup_radios
	setup_ble
	[ -n "$IFACE_2G$IFACE_5G" ] || [ "$BLE_ENABLED" = 1 ] ||
		fatal "Nothing to listen with: no WiFi radio and no Bluetooth receiver."
	[ -s "$TOKEN" ] && warn "Existing credential in $TOKEN will be replaced."
	enroll
	write_config
fi
"$INIT" enable
"$INIT" restart
echo
info "DroneAware is running. Within two minutes this should show HTTP 200:"
echo "      grep OpenWrt /var/log/droneaware_*.log"
