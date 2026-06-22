#include "webserver.h"
#include "wifi_controller.h"
#include "beacon_spam.h"
#include "esp_http_server.h"
#include "esp_spiffs.h"
#include "esp_wifi_types.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* ---- minimal JSON helpers (no cJSON dependency) ---- */

static void json_escape(char *dst, const char *src, size_t max_len)
{
    size_t j = 0;
    for (size_t i = 0; src[i] && j < max_len - 1; i++) {
        switch (src[i]) {
        case '"':  if (j < max_len - 3) { dst[j++] = '\\'; dst[j++] = '"';  } break;
        case '\\': if (j < max_len - 3) { dst[j++] = '\\'; dst[j++] = '\\'; } break;
        case '\n': if (j < max_len - 3) { dst[j++] = '\\'; dst[j++] = 'n';  } break;
        case '\r': if (j < max_len - 3) { dst[j++] = '\\'; dst[j++] = 'r';  } break;
        case '\t': if (j < max_len - 3) { dst[j++] = '\\'; dst[j++] = 't';  } break;
        default:   dst[j++] = src[i]; break;
        }
    }
    dst[j] = '\0';
}

static bool json_get_string(const char *json, const char *key,
                            char *value, size_t max_len)
{
    char search[64];
    snprintf(search, sizeof(search), "\"%s\"", key);
    const char *pos = strstr(json, search);
    if (!pos) return false;

    pos = strchr(pos + strlen(search), '"');
    if (!pos) return false;
    pos++; /* skip opening quote */

    size_t i = 0;
    while (*pos && *pos != '"' && i < max_len - 1) {
        if (*pos == '\\' && *(pos + 1)) pos++;
        else value[i++] = *pos;
        if (*pos) pos++;
    }
    value[i] = '\0';
    return true;
}

static int json_get_int(const char *json, const char *key, int default_val)
{
    char search[64];
    snprintf(search, sizeof(search), "\"%s\"", key);
    const char *pos = strstr(json, search);
    if (!pos) return default_val;

    pos = strchr(pos + strlen(search), ':');
    if (!pos) return default_val;
    pos++;
    while (*pos == ' ' || *pos == '\t') pos++;

    return (int)strtol(pos, NULL, 10);
}

static bool json_get_cmd(const char *json, char *cmd, size_t max_len)
{
    return json_get_string(json, "cmd", cmd, max_len);
}

static void bssid_to_str(const uint8_t bssid[6], char *out)
{
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             bssid[0], bssid[1], bssid[2],
             bssid[3], bssid[4], bssid[5]);
}

static bool parse_bssid(const char *str, uint8_t bssid[6])
{
    int vals[6];
    if (sscanf(str, "%02x:%02x:%02x:%02x:%02x:%02x",
               &vals[0], &vals[1], &vals[2],
               &vals[3], &vals[4], &vals[5]) != 6) {
        if (sscanf(str, "%02x-%02x-%02x-%02x-%02x-%02x",
                   &vals[0], &vals[1], &vals[2],
                   &vals[3], &vals[4], &vals[5]) != 6) {
            return false;
        }
    }
    for (int i = 0; i < 6; i++) bssid[i] = (uint8_t)vals[i];
    return true;
}

static const char *authmode_str(wifi_auth_mode_t mode)
{
    switch (mode) {
    case WIFI_AUTH_OPEN:            return "Open";
    case WIFI_AUTH_WEP:             return "WEP";
    case WIFI_AUTH_WPA_PSK:         return "WPA";
    case WIFI_AUTH_WPA2_PSK:        return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK:    return "WPA/WPA2";
    case WIFI_AUTH_WPA3_PSK:        return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK:   return "WPA2/WPA3";
    default:                        return "Unknown";
    }
}

/* ---- WebSocket frame queue ---- */

typedef struct {
    int             sockfd;
    httpd_handle_t  hd;
    char            data[512];
} ws_request_t;

typedef struct {
    httpd_handle_t hd;
    int            fd;
    char          *payload;
    size_t         len;
} ws_tx_work_t;

static QueueHandle_t g_ws_queue;

/* ---- WebSocket send helpers (ESP32WifiPhisher pattern) ---- */

static void ws_send_work(void *arg)
{
    ws_tx_work_t *work = (ws_tx_work_t *)arg;
    if (work == NULL || work->payload == NULL) {
        if (work) free(work);
        return;
    }

    httpd_ws_frame_t frame = {
        .final      = true,
        .fragmented = false,
        .type       = HTTPD_WS_TYPE_TEXT,
        .payload    = (uint8_t *)work->payload,
        .len        = work->len,
    };

    esp_err_t ret = httpd_ws_send_frame_async(work->hd, work->fd, &frame);
    if (ret != ESP_OK) {
        httpd_sess_trigger_close(work->hd, work->fd);
    }

    free(work->payload);
    free(work);
}

static esp_err_t ws_queue_send(httpd_handle_t hd, int sockfd,
                               char *payload, size_t len)
{
    if (payload == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    ws_tx_work_t *work = calloc(1, sizeof(ws_tx_work_t));
    if (!work) {
        free(payload);
        return ESP_ERR_NO_MEM;
    }

    work->hd      = hd;
    work->fd      = sockfd;
    work->payload = payload;
    work->len     = len;

    if (httpd_queue_work(hd, ws_send_work, work) != ESP_OK) {
        free(work->payload);
        free(work);
        return ESP_FAIL;
    }

    return ESP_OK;
}

static esp_err_t ws_send(httpd_handle_t hd, int sockfd, const char *data)
{
    size_t len = strlen(data);
    char *copy = malloc(len + 1);
    if (!copy) {
        return ESP_ERR_NO_MEM;
    }
    memcpy(copy, data, len + 1);
    return ws_queue_send(hd, sockfd, copy, len);
}

static void ws_send_error(httpd_handle_t hd, int sockfd, const char *msg)
{
    char buf[256];
    snprintf(buf, sizeof(buf), "{\"type\":\"error\",\"message\":\"%s\"}", msg);
    ws_send(hd, sockfd, buf);
}

/* ---- Command: status ---- */

static void handle_cmd_status(httpd_handle_t hd, int sockfd)
{
    bool running = beacon_spam_is_running();
    char buf[512];
    if (running) {
        char ssid[33], bssid_str[18];
        uint8_t bssid[6], ch;
        beacon_spam_get_target(ssid, bssid, &ch);
        bssid_to_str(bssid, bssid_str);

        char esc_ssid[100];
        json_escape(esc_ssid, ssid, sizeof(esc_ssid));

        snprintf(buf, sizeof(buf),
                 "{\"type\":\"status\",\"running\":true,"
                 "\"target_ssid\":\"%s\",\"target_bssid\":\"%s\","
                 "\"channel\":%u,\"frames_sent\":%lu,\"frames_dropped\":%lu}",
                 esc_ssid, bssid_str, ch,
                 wifi_controller_get_frames_sent(),
                 wifi_controller_get_frames_dropped());
    } else {
        snprintf(buf, sizeof(buf),
                 "{\"type\":\"status\",\"running\":false}");
    }
    ws_send(hd, sockfd, buf);
}

/* ---- Command: scan ---- */

static void send_scan_result(httpd_handle_t hd, int sockfd,
                             wifi_ap_record_t *records, uint16_t count,
                             esp_err_t err, const char *err_msg)
{
    if (err != ESP_OK) {
        char buf[192];
        snprintf(buf, sizeof(buf),
                 "{\"type\":\"scan_result\",\"aps\":[],\"count\":0,"
                 "\"error\":\"%s\"}",
                 err_msg ? err_msg : "Scan failed");
        ws_send(hd, sockfd, buf);
        return;
    }

    if (count == 0 || records == NULL) {
        ws_send(hd, sockfd,
                "{\"type\":\"scan_result\",\"aps\":[],\"count\":0}");
        return;
    }

    char *buf = malloc(8192);
    if (!buf) {
        ws_send_error(hd, sockfd, "Out of memory");
        return;
    }

    int pos = snprintf(buf, 8192, "{\"type\":\"scan_result\",\"aps\":[");
    int displayed = 0;

    for (int i = 0; i < count && displayed < 25; i++) {
        wifi_ap_record_t *ap = &records[i];
        if (ap->ssid[0] == '\0') continue;

        char bssid_str[18];
        bssid_to_str(ap->bssid, bssid_str);

        char esc_ssid[100];
        json_escape(esc_ssid, (const char *)ap->ssid, sizeof(esc_ssid));

        if (displayed > 0) buf[pos++] = ',';
        int written = snprintf(buf + pos, 8192 - pos,
                               "{\"ssid\":\"%s\",\"bssid\":\"%s\","
                               "\"channel\":%u,\"rssi\":%d,\"authmode\":%d,"
                               "\"authmode_str\":\"%s\"}",
                               esc_ssid, bssid_str,
                               ap->primary, ap->rssi, ap->authmode,
                               authmode_str(ap->authmode));
        if (written <= 0 || pos + written >= 8192) break;
        pos += written;
        displayed++;
    }

    pos += snprintf(buf + pos, 8192 - pos, "],\"count\":%d}", displayed);
    ws_queue_send(hd, sockfd, buf, pos);
}

static void handle_cmd_scan(httpd_handle_t hd, int sockfd)
{
    ws_send(hd, sockfd, "{\"type\":\"scan_status\",\"scanning\":true}");

    if (beacon_spam_is_running()) {
        beacon_spam_stop();
        vTaskDelay(pdMS_TO_TICKS(150));
    }

    wifi_ap_record_t *records = NULL;
    uint16_t count = 0;
    esp_err_t err = wifi_controller_scan(&records, &count);

    const char *err_msg = NULL;
    if (err != ESP_OK) {
        err_msg = "Scan failed";
    }

    send_scan_result(hd, sockfd, records, count, err, err_msg);
    if (records) {
        wifi_controller_scan_free(records);
    }
}

/* ---- Command: start ---- */

static void handle_cmd_start(httpd_handle_t hd, int sockfd, const char *json)
{
    char ssid[64]  = {0};
    char bssid_str[20] = {0};
    int channel = 0;

    if (!json_get_string(json, "ssid", ssid, sizeof(ssid))) {
        ws_send_error(hd, sockfd, "Missing 'ssid' field");
        return;
    }
    if (!json_get_string(json, "bssid", bssid_str, sizeof(bssid_str))) {
        ws_send_error(hd, sockfd, "Missing 'bssid' field");
        return;
    }
    channel = json_get_int(json, "channel", 0);
    if (channel < 1 || channel > 14) {
        ws_send_error(hd, sockfd, "Invalid channel (1-14)");
        return;
    }

    uint8_t bssid[6];
    if (!parse_bssid(bssid_str, bssid)) {
        ws_send_error(hd, sockfd, "Invalid BSSID format");
        return;
    }

    if (beacon_spam_is_running()) {
        beacon_spam_stop();
        vTaskDelay(pdMS_TO_TICKS(100));
    }

    bool ok = beacon_spam_start(bssid, (uint8_t)channel, ssid);
    char buf[256];
    snprintf(buf, sizeof(buf),
             "{\"type\":\"start_result\",\"success\":%s,\"ssid\":\"%s\","
             "\"bssid\":\"%s\",\"channel\":%d}",
             ok ? "true" : "false", ssid, bssid_str, channel);
    ws_send(hd, sockfd, buf);
}

/* ---- Command: stop ---- */

static void handle_cmd_stop(httpd_handle_t hd, int sockfd)
{
    beacon_spam_stop();
    ws_send(hd, sockfd, "{\"type\":\"stop_result\",\"success\":true}");
}

/* ---- WS worker task: processes commands off the httpd thread ---- */

static void ws_worker_task(void *pvParameters)
{
    ws_request_t req;
    while (true) {
        if (xQueueReceive(g_ws_queue, &req, portMAX_DELAY) != pdTRUE)
            continue;

        const char *data = req.data;
        char cmd[16] = {0};

        if (!json_get_cmd(data, cmd, sizeof(cmd))) {
            ws_send_error(req.hd, req.sockfd, "Missing cmd field");
            continue;
        }

        if (strcmp(cmd, "scan") == 0) {
            handle_cmd_scan(req.hd, req.sockfd);
        } else if (strcmp(cmd, "start") == 0) {
            handle_cmd_start(req.hd, req.sockfd, data);
        } else if (strcmp(cmd, "stop") == 0) {
            handle_cmd_stop(req.hd, req.sockfd);
        } else if (strcmp(cmd, "status") == 0) {
            handle_cmd_status(req.hd, req.sockfd);
        } else {
            ws_send_error(req.hd, req.sockfd, "Unknown command");
        }
    }
}

/* ---- WebSocket handler ---- */

static esp_err_t ws_handler(httpd_req_t *req)
{
    if (req->method == HTTP_GET) {
        /* WebSocket handshake */
        return ESP_OK;
    }

    /* Receive WS frame */
    uint8_t  buf[512] = {0};
    httpd_ws_frame_t frame = {
        .payload = buf,
        .len     = sizeof(buf) - 1,
    };
    esp_err_t ret = httpd_ws_recv_frame(req, &frame, frame.len);
    if (ret != ESP_OK) {
        return ret;
    }

    if (frame.type != HTTPD_WS_TYPE_TEXT || frame.len == 0)
        return ESP_OK;

    buf[frame.len] = '\0';

    /* Send pong for ping */
    if (frame.type == HTTPD_WS_TYPE_PING) {
        httpd_ws_frame_t pong = {
            .type    = HTTPD_WS_TYPE_PONG,
            .payload = buf,
            .len     = frame.len,
        };
        httpd_ws_send_frame_async(req->handle,
                                  httpd_req_to_sockfd(req), &pong);
        return ESP_OK;
    }

    /* Enqueue request for the worker task */
    ws_request_t ws_req;
    ws_req.sockfd = httpd_req_to_sockfd(req);
    ws_req.hd     = req->handle;
    strncpy(ws_req.data, (const char *)buf, sizeof(ws_req.data) - 1);
    ws_req.data[sizeof(ws_req.data) - 1] = '\0';

    xQueueSend(g_ws_queue, &ws_req, pdMS_TO_TICKS(100));
    return ESP_OK;
}

/* ---- SPIFFS file serving ---- */

static esp_err_t file_handler(httpd_req_t *req)
{
    char filepath[576];
    if (strcmp(req->uri, "/") == 0) {
        snprintf(filepath, sizeof(filepath), "/spiffs/index.html");
    } else {
        size_t uri_len = strlen(req->uri);
        if (uri_len > 512) uri_len = 512;
        int n = snprintf(filepath, sizeof(filepath), "/spiffs/%.*s",
                         (int)uri_len, req->uri);
        if (n < 0 || (size_t)n >= sizeof(filepath)) {
            httpd_resp_send_500(req);
            return ESP_FAIL;
        }
    }

    FILE *f = fopen(filepath, "r");
    if (!f) {
        httpd_resp_send_404(req);
        return ESP_FAIL;
    }

    /* Determine content type */
    const char *type = "text/plain";
    if (strstr(filepath, ".html"))      type = "text/html";
    else if (strstr(filepath, ".css"))  type = "text/css";
    else if (strstr(filepath, ".js"))   type = "application/javascript";
    else if (strstr(filepath, ".json")) type = "application/json";
    else if (strstr(filepath, ".png"))  type = "image/png";
    else if (strstr(filepath, ".ico"))  type = "image/x-icon";

    httpd_resp_set_type(req, type);

    char chunk[512];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0) {
        httpd_resp_send_chunk(req, chunk, n);
    }
    httpd_resp_send_chunk(req, NULL, 0);
    fclose(f);
    return ESP_OK;
}

/* ---- SPIFFS mount ---- */

static void spiffs_mount(void)
{
    esp_vfs_spiffs_conf_t conf = {
        .base_path              = "/spiffs",
        .partition_label        = NULL,
        .max_files              = 5,
        .format_if_mount_failed = true,
    };
    esp_vfs_spiffs_register(&conf);
}

/* ---- Public: start the server ---- */

void webserver_start(void)
{
    spiffs_mount();

    g_ws_queue = xQueueCreate(16, sizeof(ws_request_t));
    xTaskCreate(ws_worker_task, "ws_worker", 12288, NULL, 4, NULL);

    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.server_port  = 80;
    config.ctrl_port    = 81;
    config.max_open_sockets = 8;
    config.uri_match_fn = httpd_uri_match_wildcard;

    httpd_handle_t server = NULL;
    httpd_start(&server, &config);

    httpd_uri_t ws_uri = {
        .uri        = "/ws",
        .method     = HTTP_GET,
        .handler    = ws_handler,
        .user_ctx   = NULL,
        .is_websocket = true,
    };
    httpd_register_uri_handler(server, &ws_uri);

    httpd_uri_t file_uri = {
        .uri      = "/*",
        .method   = HTTP_GET,
        .handler  = file_handler,
        .user_ctx = NULL,
    };
    httpd_register_uri_handler(server, &file_uri);
}
