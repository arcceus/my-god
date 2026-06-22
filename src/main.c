#include "wifi_controller.h"
#include "webserver.h"
#include "nvs_flash.h"

void app_main(void)
{
    /* Init NVS — required by WiFi stack */
    nvs_flash_init();

    /* Init WiFi in AP+STA mode, start AP for web UI access */
    wifi_controller_init();
    wifi_controller_start_ap();

    /* Start HTTP server with WebSocket on port 80 */
    webserver_start();
}
