#include "wifi_controller.h"
#include "esp_wifi.h"
#include "esp_netif.h"
#include "esp_event.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <string.h>
#include <stdlib.h>

/* Override ESP-IDF's internal raw frame sanity check to allow arbitrary
 * frame injection from the STA interface. Without this, spoofed beacons
 * carrying the AP's BSSID as source would be rejected by the driver. */
int ieee80211_raw_frame_sanity_check(int32_t arg, int32_t arg2, int32_t arg3)
{
    return 0;
}

static const char *TAG = "WIFI_CTRL";

static volatile uint32_t g_frames_sent    = 0;
static volatile uint32_t g_frames_dropped = 0;

void wifi_controller_frame_sent(void)    { g_frames_sent++; }
void wifi_controller_frame_dropped(void) { g_frames_dropped++; }

uint32_t wifi_controller_get_frames_sent(void)    { return g_frames_sent; }
uint32_t wifi_controller_get_frames_dropped(void) { return g_frames_dropped; }

void wifi_controller_reset_counters(void)
{
    g_frames_sent    = 0;
    g_frames_dropped = 0;
}

static esp_err_t wifi_set_tx_rate(wifi_phy_rate_t target_rate)
{
    wifi_tx_rate_config_t rate_config = {
        .ersu = false,
        .dcm  = false,
        .rate = target_rate,
        .phymode = WIFI_PHY_MODE_11G,
    };

    if (target_rate >= WIFI_PHY_RATE_1M_L && target_rate <= WIFI_PHY_RATE_11M_S) {
        rate_config.phymode = WIFI_PHY_MODE_11B;
    } else if (target_rate >= WIFI_PHY_RATE_48M && target_rate <= WIFI_PHY_RATE_9M) {
        rate_config.phymode = WIFI_PHY_MODE_11G;
    } else {
        rate_config.phymode = WIFI_PHY_MODE_HT20;
    }

    return esp_wifi_config_80211_tx(WIFI_IF_STA, &rate_config);
}

void wifi_controller_init(void)
{
    esp_netif_init();
    esp_event_loop_create_default();

    esp_netif_create_default_wifi_ap();
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    esp_wifi_init(&cfg);
    esp_wifi_set_mode(WIFI_MODE_APSTA);

    wifi_country_t country = {
        .cc     = "IN",
        .schan  = 1,
        .nchan  = 14,
        .policy = WIFI_COUNTRY_POLICY_AUTO,
    };
    esp_wifi_set_country(&country);

    esp_wifi_start();
    esp_wifi_set_ps(WIFI_PS_NONE);
    esp_wifi_set_max_tx_power(84);

    esp_wifi_set_bandwidth(WIFI_IF_AP, WIFI_BW_HT20);
    esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT20);

    esp_wifi_set_protocol(WIFI_IF_AP, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G);
    esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G);

    esp_err_t err = wifi_set_tx_rate(WIFI_PHY_RATE_9M);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Failed to set STA TX rate: %s", esp_err_to_name(err));
    }
}

void wifi_controller_start_ap(void)
{
    wifi_config_t cfg = {
        .ap = {
            .ssid            = "Test",
            .password        = "Test1234",
            .ssid_len        = 10,
            .channel         = 1,
            .authmode        = WIFI_AUTH_WPA_WPA2_PSK,
            .max_connection  = 4,
            .beacon_interval = 100,
        },
    };
    esp_wifi_set_config(WIFI_IF_AP, &cfg);
}

static bool ap_already_listed(const wifi_ap_record_t *list, uint16_t count,
                              const uint8_t bssid[6])
{
    for (uint16_t i = 0; i < count; i++) {
        if (memcmp(list[i].bssid, bssid, 6) == 0) {
            return true;
        }
    }
    return false;
}

static esp_err_t merge_scan_records(wifi_ap_record_t **out_list, uint16_t *out_count,
                                    const wifi_ap_record_t *new_list, uint16_t new_count)
{
    for (uint16_t i = 0; i < new_count; i++) {
        if (new_list[i].rssi < -95) {
            continue;
        }
        if (ap_already_listed(*out_list, *out_count, new_list[i].bssid)) {
            continue;
        }

        wifi_ap_record_t *expanded = realloc(*out_list,
            (*out_count + 1) * sizeof(wifi_ap_record_t));
        if (!expanded) {
            return ESP_ERR_NO_MEM;
        }

        *out_list = expanded;
        (*out_list)[*out_count] = new_list[i];
        (*out_count)++;
    }

    return ESP_OK;
}

/* STA-only scan: AP beacons starve the radio in APSTA and scans can exceed
 * the web UI timeout. Pause AP, scan, then restore APSTA. */
static esp_err_t wifi_scan_pause_ap(wifi_config_t *saved_ap_cfg)
{
    esp_err_t err = esp_wifi_get_config(WIFI_IF_AP, saved_ap_cfg);
    if (err != ESP_OK) {
        return err;
    }

    esp_wifi_scan_stop();
    vTaskDelay(pdMS_TO_TICKS(50));

    err = esp_wifi_set_mode(WIFI_MODE_STA);
    if (err != ESP_OK) {
        return err;
    }

    vTaskDelay(pdMS_TO_TICKS(100));
    return ESP_OK;
}

static esp_err_t wifi_scan_restore_ap(wifi_config_t *saved_ap_cfg)
{
    esp_err_t err = esp_wifi_set_mode(WIFI_MODE_APSTA);
    if (err != ESP_OK) {
        return err;
    }

    err = esp_wifi_set_config(WIFI_IF_AP, saved_ap_cfg);
    if (err != ESP_OK) {
        return err;
    }

    vTaskDelay(pdMS_TO_TICKS(100));
    return ESP_OK;
}

/* Same scan parameters as ESP32WifiPhisher wifi_sniffer_scan_fill_aps() */
esp_err_t wifi_controller_scan(wifi_ap_record_t **ap_records, uint16_t *ap_count)
{
    if (ap_records == NULL || ap_count == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    *ap_records = NULL;
    *ap_count   = 0;

    wifi_config_t saved_ap_cfg;
    esp_err_t err = wifi_scan_pause_ap(&saved_ap_cfg);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Failed to pause AP for scan: %s", esp_err_to_name(err));
        return err;
    }

    wifi_scan_config_t scan_config = {
        .ssid    = NULL,
        .bssid   = NULL,
        .channel = 0,
        .show_hidden = true,
        .scan_type   = WIFI_SCAN_TYPE_ACTIVE,
        .scan_time.active.min = 0,
        .scan_time.active.max = 150,
        .home_chan_dwell_time = 150,
    };

    err = esp_wifi_scan_start(&scan_config, true);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Full scan failed (%s), trying per-channel scan",
                 esp_err_to_name(err));

        for (uint8_t ch = 1; ch <= 13; ch++) {
            scan_config.channel = ch;
            scan_config.scan_time.active.max = 120;
            scan_config.home_chan_dwell_time = 0;

            if (esp_wifi_scan_start(&scan_config, true) != ESP_OK) {
                continue;
            }

            uint16_t batch_count = 0;
            esp_wifi_scan_get_ap_num(&batch_count);
            if (batch_count == 0) {
                continue;
            }

            wifi_ap_record_t *batch = calloc(batch_count, sizeof(wifi_ap_record_t));
            if (!batch) {
                err = ESP_ERR_NO_MEM;
                goto cleanup;
            }

            if (esp_wifi_scan_get_ap_records(&batch_count, batch) == ESP_OK) {
                err = merge_scan_records(ap_records, ap_count, batch, batch_count);
            }
            free(batch);

            if (err != ESP_OK) {
                goto cleanup;
            }
        }

        ESP_LOGI(TAG, "Per-channel scan done: %u APs", (unsigned)*ap_count);
        err = ESP_OK;
        goto cleanup;
    }

    esp_wifi_scan_get_ap_num(ap_count);
    if (*ap_count == 0) {
        err = ESP_OK;
        goto cleanup;
    }

    *ap_records = calloc(*ap_count, sizeof(wifi_ap_record_t));
    if (!*ap_records) {
        *ap_count = 0;
        err = ESP_ERR_NO_MEM;
        goto cleanup;
    }

    err = esp_wifi_scan_get_ap_records(ap_count, *ap_records);
    if (err != ESP_OK) {
        free(*ap_records);
        *ap_records = NULL;
        *ap_count   = 0;
        goto cleanup;
    }

    ESP_LOGI(TAG, "Scan done: %u APs", (unsigned)*ap_count);

cleanup:
    {
        esp_err_t restore_err = wifi_scan_restore_ap(&saved_ap_cfg);
        if (restore_err != ESP_OK) {
            ESP_LOGW(TAG, "Failed to restore AP after scan: %s",
                     esp_err_to_name(restore_err));
            if (err == ESP_OK) {
                err = restore_err;
            }
        }
    }
    return err;
}

void wifi_controller_scan_free(wifi_ap_record_t *ap_records)
{
    if (ap_records) {
        free(ap_records);
    }
}

esp_err_t wifi_controller_set_channel(uint8_t channel)
{
    return esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
}
