/*
 * DroneAware Bluetooth receiver for ESP32-H2 / ESP32-C5 / ESP32-C6.
 *
 * Listens passively for Remote ID on Bluetooth 4 (legacy, 1M PHY) and Bluetooth 5
 * Long Range (extended, coded PHY), and writes it to the chip's USB serial port.
 *
 * Privacy: only service data for UUID 0xFFFA (ASTM F3411 Remote ID) leaves the
 * chip. Every other advertisement is counted, so a dead radio can be told from a
 * quiet one, and dropped.
 *
 * One line per message, with an NMEA-style XOR checksum:
 *   $H,<chip>,<protocol>,<advertisements heard since boot>*XX     every 2 s
 *   $R,<address>,<rssi>,<1M|coded>,<service data in hex>*XX
 */
#include <stdio.h>
#include <string.h>

#include "driver/usb_serial_jtag.h"
#include "esp_err.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "host/ble_hs.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "nvs_flash.h"

#define PROTOCOL 1
#define BEAT_US (2 * 1000 * 1000)
/* 0x0D, counter, then a message pack of 9 messages: 2 + 3 + 9 * 25 = 230. */
#define MAX_SERVICE_DATA 230
#define MAX_ADV_DATA 512

#if CONFIG_IDF_TARGET_ESP32H2
#define CHIP "esp32-h2"
#elif CONFIG_IDF_TARGET_ESP32C5
#define CHIP "esp32-c5"
#elif CONFIG_IDF_TARGET_ESP32C6
#define CHIP "esp32-c6"
#else
#error "Supported targets: esp32h2, esp32c5, esp32c6"
#endif

static const char *TAG = "rid";
static volatile uint32_t adv_total;

/* An extended advertisement can arrive in several reports. */
static struct {
    ble_addr_t addr;
    uint8_t sid;
    bool active;
    uint16_t len;
    uint8_t data[MAX_ADV_DATA];
} partial;

static int on_gap_event(struct ble_gap_event *event, void *arg);

/* `line` starts with '$' and has room for "*XX\n". Dropped if USB is not read. */
static void send_line(char *line, int len)
{
    uint8_t sum = 0;
    for (int i = 1; i < len; i++) {
        sum ^= (uint8_t)line[i];
    }
    len += sprintf(line + len, "*%02X\n", sum);
    usb_serial_jtag_write_bytes(line, len, 0);
}

static void send_beat(void *arg)
{
    char line[64];
    int len = snprintf(line, sizeof(line) - 8, "$H,%s,%d,%lu", CHIP, PROTOCOL,
                       (unsigned long)adv_total);
    send_line(line, len);
}

static void send_remote_id(const ble_addr_t *addr, int rssi, uint8_t phy,
                           const uint8_t *data, int data_len)
{
    static char line[64 + 2 * MAX_SERVICE_DATA];
    const uint8_t *a = addr->val;
    int len = sprintf(line, "$R,%02X:%02X:%02X:%02X:%02X:%02X,%d,%s,",
                      a[5], a[4], a[3], a[2], a[1], a[0], rssi,
                      phy == BLE_HCI_LE_PHY_CODED ? "coded" : "1M");
    for (int i = 0; i < data_len; i++) {
        len += sprintf(line + len, "%02x", data[i]);
    }
    send_line(line, len);
}

/* Walk the AD structures looking for 16-bit service data, UUID 0xFFFA. */
static void find_remote_id(const struct ble_gap_ext_disc_desc *d,
                           const uint8_t *data, int len)
{
    for (int i = 0; i + 1 < len && data[i] != 0; i += data[i] + 1) {
        const uint8_t *ad = &data[i];
        if (i + 1 + ad[0] > len) {
            return;
        }
        int payload = ad[0] - 3; /* minus type and UUID */
        if (payload > 0 && payload <= MAX_SERVICE_DATA && ad[1] == 0x16 &&
            ad[2] == 0xFA && ad[3] == 0xFF) {
            send_remote_id(&d->addr, d->rssi, d->prim_phy, &ad[4], payload);
        }
    }
}

static void on_report(const struct ble_gap_ext_disc_desc *d)
{
    bool same = partial.active && partial.sid == d->sid &&
                ble_addr_cmp(&partial.addr, &d->addr) == 0;
    bool more = d->data_status == BLE_GAP_EXT_ADV_DATA_STATUS_INCOMPLETE;

    if (!same && !more) { /* the usual case: everything in one report */
        adv_total++;
        if (d->data_status == BLE_GAP_EXT_ADV_DATA_STATUS_COMPLETE) {
            find_remote_id(d, d->data, d->length_data);
        }
        return;
    }
    if (!same) {
        partial.active = true;
        partial.addr = d->addr;
        partial.sid = d->sid;
        partial.len = 0;
    }
    if (d->data_status == BLE_GAP_EXT_ADV_DATA_STATUS_TRUNCATED ||
        partial.len + d->length_data > MAX_ADV_DATA) {
        partial.active = false;
        return;
    }
    memcpy(partial.data + partial.len, d->data, d->length_data);
    partial.len += d->length_data;
    if (!more) {
        adv_total++;
        partial.active = false;
        find_remote_id(d, partial.data, partial.len);
    }
}

static void start_scan(void)
{
    /* Units of 0.625 ms: each PHY gets 50 ms out of every 100 ms. */
    const struct ble_gap_ext_disc_params phy = {
        .itvl = 160, .window = 80, .passive = 1,
    };
    int rc = ble_gap_ext_disc(BLE_OWN_ADDR_PUBLIC, 0, 0, 0,
                              BLE_HCI_SCAN_FILT_NO_WL, 0, &phy, &phy,
                              on_gap_event, NULL);
    if (rc != 0) {
        ESP_LOGE(TAG, "scan did not start: %d", rc);
        esp_restart();
    }
}

static int on_gap_event(struct ble_gap_event *event, void *arg)
{
    if (event->type == BLE_GAP_EVENT_EXT_DISC) {
        on_report(&event->ext_disc);
    } else if (event->type == BLE_GAP_EVENT_DISC_COMPLETE) {
        start_scan();
    }
    return 0;
}

static void on_reset(int reason)
{
    ESP_LOGE(TAG, "Bluetooth controller reset: %d", reason);
}

static void host_task(void *arg)
{
    nimble_port_run();
    nimble_port_freertos_deinit();
}

void app_main(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);

    usb_serial_jtag_driver_config_t usb = {
        .tx_buffer_size = 4096, .rx_buffer_size = 256,
    };
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&usb));

    ESP_ERROR_CHECK(nimble_port_init());
    ble_hs_cfg.sync_cb = start_scan;
    ble_hs_cfg.reset_cb = on_reset;
    nimble_port_freertos_init(host_task);

    const esp_timer_create_args_t beat = {.callback = send_beat, .name = "beat"};
    esp_timer_handle_t timer;
    ESP_ERROR_CHECK(esp_timer_create(&beat, &timer));
    ESP_ERROR_CHECK(esp_timer_start_periodic(timer, BEAT_US));
}
