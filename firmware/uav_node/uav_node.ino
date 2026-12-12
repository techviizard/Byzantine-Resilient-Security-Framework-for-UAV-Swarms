// UAV node (ESP32): sends one encrypted 29-byte packet every 500 ms to the laptop.
// Board-specific settings (Wi-Fi, laptop IP, node id, key) are in config.h.

#include <WiFi.h>
#include <WiFiUdp.h>
#include <Preferences.h>
#include "mbedtls/gcm.h"
#include "config.h"

// ---- Step 7 settings. You do NOT need to add these to config.h;
// ---- they have defaults here. Put them in config.h only to change them.
#ifndef BUTTON_PIN
#define BUTTON_PIN 0        // GPIO 0 = the BOOT button on the board
#endif                      // (external button: wire GPIO 4 to GND and set 4)
#ifndef LED_PIN
#define LED_PIN 2           // built-in LED on most ESP32 boards
#endif
#ifndef LIE_OFFSET
#define LIE_OFFSET 20.0f    // how much the "compromised" node adds to its value
#endif

const int PORT = 5005;
const int SEND_EVERY_MS = 500;
const uint8_t KEY[16] = KEY_BYTES;

WiFiUDP udp;
Preferences prefs;      // small memory that survives reboots
uint32_t counter;       // goes up by 1 with every packet

// ---- BEGIN buildPacket (same function that PASSED in Step 4)
void buildPacket(const uint8_t* key, uint8_t nodeId, uint32_t counter,
                 float value, uint32_t timeMs, uint8_t* out) {
  out[0] = nodeId;
  out[1] = counter >> 24;
  out[2] = counter >> 16;
  out[3] = counter >> 8;
  out[4] = counter;

  uint32_t valueBits;
  memcpy(&valueBits, &value, 4);
  uint8_t plain[8];
  plain[0] = valueBits >> 24;
  plain[1] = valueBits >> 16;
  plain[2] = valueBits >> 8;
  plain[3] = valueBits;
  plain[4] = timeMs >> 24;
  plain[5] = timeMs >> 16;
  plain[6] = timeMs >> 8;
  plain[7] = timeMs;

  uint8_t nonce[12] = {0};
  nonce[0]  = nodeId;
  nonce[8]  = counter >> 24;
  nonce[9]  = counter >> 16;
  nonce[10] = counter >> 8;
  nonce[11] = counter;

  mbedtls_gcm_context gcm;
  mbedtls_gcm_init(&gcm);
  mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 128);
  mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT,
                            8, nonce, 12,
                            out, 5,
                            plain, out + 5,
                            16, out + 13);
  mbedtls_gcm_free(&gcm);
}
// ---- END buildPacket

bool maliciousMode = false;   // false = honest, true = lying
int lastButton = HIGH;
unsigned long lastButtonChange = 0;

// Press the button once: node starts lying. Press again: back to honest.
void checkButton() {
  int b = digitalRead(BUTTON_PIN);
  if (b != lastButton && millis() - lastButtonChange > 50) {   // 50 ms debounce
    lastButtonChange = millis();
    lastButton = b;
    if (b == LOW) {                                            // button pressed
      maliciousMode = !maliciousMode;
      digitalWrite(LED_PIN, maliciousMode ? HIGH : LOW);
      Serial.println(maliciousMode ? ">>> MALICIOUS MODE ON  (this node now lies)"
                                   : ">>> MALICIOUS MODE OFF (honest again)");
    }
  }
}

void connectWiFi() {
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_NAME, WIFI_PASS);
  Serial.print("Connecting");
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.print("\nConnected! Board IP: ");
  Serial.println(WiFi.localIP());
}

void setup() {
  Serial.begin(115200);
  delay(500);
  pinMode(BUTTON_PIN, INPUT_PULLUP);
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);

  // Counter must NEVER go backwards, even after a reset or power cut.
  // On every boot we jump 1000 ahead of the last saved value.
  prefs.begin("uav", false);
  counter = prefs.getUInt("ctr", 0) + 1000;
  prefs.putUInt("ctr", counter);

  Serial.printf("UAV node %d starting, counter starts at %u\n", NODE_ID, counter);
  connectWiFi();
}

void loop() {
  if (WiFi.status() != WL_CONNECTED) {      // Wi-Fi dropped: reconnect
    connectWiFi();
  }

  // Simulated sensor: around 50, with a little noise (+/- 0.5)
  float value = 50.0f + random(-50, 51) / 100.0f;
  if (maliciousMode) {
    value += LIE_OFFSET;       // the lie: a wrong value, but properly encrypted
  }

  uint8_t pkt[29];
  buildPacket(KEY, NODE_ID, counter, value, millis(), pkt);

  udp.beginPacket(LAPTOP_IP, PORT);
  udp.write(pkt, 29);
  udp.endPacket();

  Serial.printf("sent: node=%d counter=%u value=%.2f%s\n", NODE_ID, counter, value,
                maliciousMode ? "  [LYING]" : "");

  counter++;
  if (counter % 500 == 0) prefs.putUInt("ctr", counter);  // save now and then

  // Wait for the next packet, but keep checking the button while waiting
  unsigned long waitStart = millis();
  while (millis() - waitStart < SEND_EVERY_MS) {
    checkButton();
    delay(5);
  }
}