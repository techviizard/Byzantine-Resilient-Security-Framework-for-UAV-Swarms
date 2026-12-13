// config.example.h : COPY this file, rename the copy to config.h, then fill in your values.
// config.h is ignored by Git because it holds the Wi-Fi password. Never commit it.

#define WIFI_NAME  "YOUR_HOTSPOT_NAME"
#define WIFI_PASS  "YOUR_HOTSPOT_PASSWORD"
#define LAPTOP_IP  "192.168.43.55"      // from ipconfig on the laptop

#define NODE_ID    1                    // board 1 -> 1, board 2 -> 2, board 3 -> 3

// DEMO key = the node id repeated 16 times.
// Board 1: sixteen 1s.  Board 2: sixteen 2s.  Board 3: sixteen 3s.
#define KEY_BYTES  {1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1}
