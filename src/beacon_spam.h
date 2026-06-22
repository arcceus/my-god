#pragma once
#include <stdint.h>
#include <stdbool.h>

bool beacon_spam_start(const uint8_t bssid[6], uint8_t channel, const char *ssid);
void beacon_spam_stop(void);
bool beacon_spam_is_running(void);
void beacon_spam_get_target(char *ssid_out, uint8_t *bssid_out, uint8_t *channel_out);
