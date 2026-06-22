#pragma once
#include <stdint.h>
#include <stdbool.h>
#include "esp_err.h"
#include "esp_wifi_types.h"

void wifi_controller_init(void);
void wifi_controller_start_ap(void);
esp_err_t wifi_controller_scan(wifi_ap_record_t **ap_records, uint16_t *ap_count);
void wifi_controller_scan_free(wifi_ap_record_t *ap_records);
esp_err_t wifi_controller_set_channel(uint8_t channel);
void wifi_controller_frame_sent(void);
void wifi_controller_frame_dropped(void);
uint32_t wifi_controller_get_frames_sent(void);
uint32_t wifi_controller_get_frames_dropped(void);
void wifi_controller_reset_counters(void);
