#ifndef CONFIG_H
#define CONFIG_H

// =========================================================================
// Simulation Mode Toggle
// Set to 0 for REAL HARDWARE (Physical ESP32 + R307 Fingerprint Sensor + Laptop Hotspot)
// Set to 1 for WOKWI SIMULATOR (Serial-based Mock Biometric + Wokwi-GUEST Wi-Fi + ngrok)
// =========================================================================
#define SIMULATION_MODE 0

#if SIMULATION_MODE
// ---------------- Wokwi Simulator Configuration ----------------
const char* WIFI_SSID     = "Wokwi-GUEST";
const char* WIFI_PASSWORD = "";
// Paste your ngrok / public tunnel URL here when testing in Wokwi browser
const char* SERVER_URL    = "https://192.168.43.100:5000"; 
#else
// ---------------- Real Hardware Configuration ----------------
// Connect your ESP32 to the same Wi-Fi / Laptop Mobile Hotspot as your backend!
const char* WIFI_SSID     = "Your_WiFi_Or_Hotspot_Name";
const char* WIFI_PASSWORD = "Your_WiFi_Password";
// Use your laptop's local IP address (find using 'ip a' or 'ipconfig')
const char* SERVER_URL    = "https://192.168.43.100:5000"; // Example laptop HTTPS IP
#endif

// =========================================================================
// Pinned Self-Signed SSL Certificate (TLS Pinning)
// Matches cert.pem on the Flask server to prevent Wi-Fi sniffing and MITM attacks
// =========================================================================
const char* SERVER_CERT_PEM = \
"-----BEGIN CERTIFICATE-----\n" \
"MIIDVDCCAjygAwIBAgIUVkS8bZon2claMhnDch1miABj0TQwDQYJKoZIhvcNAQEL\n" \
"BQAwUTELMAkGA1UEBhMCQkQxDjAMBgNVBAgMBURoYWthMR4wHAYDVQQKDBVTbWFy\n" \
"dCBFLVZvdGluZyBTeXN0ZW0xEjAQBgNVBAMMCWxvY2FsaG9zdDAeFw0yNjEwMTMw\n" \
"ODEwMzBaFw0yNzEwMTQwODEwMzBaMFExCzAJBgNVBAYTAkJEMQ4wDAYDVQQIDAVE\n" \
"aGFrYTEeMBwGA1UECgwVU21hcnQgRS1Wb3RpbmcgU3lzdGVtMRIwEAYDVQQDDAls\n" \
"b2NhbGhvc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCz8fmn6vNM\n" \
"8y4uUrehW/5Tnr0tnlShD9LWo4+BpVcMn2FW3bwCPjwpO74QUWHcVQzbYLUwba2f\n" \
"ePgDNq7HIXPnduw6ZrjE+tTMTC9YiEP68fAFRjgdJXdcmGtMk8BK84yHeZlMKDCg\n" \
"5V1aeAtkTX15cj9vbxPLxpiddeCdnS/DZ53alBOjZG2LW2OZ03i77TKXK73LWxzZ\n" \
"Nueq1iGkkWEimqmfA+qFS3Hr8HMh8FtHSPglibEaixKKU0Q9ozjPMwUcEbNf++vm\n" \
"AIl38rtfMsKhRSzwrJKXkbGqOgjVUo2ZbID+Gq8u05sAVRJuCR8BTlkHvJVYBziB\n" \
"pdwUvgANiC07AgMBAAGjJDAiMCAGA1UdEQQZMBeCCWxvY2FsaG9zdIcEfwAAAYcE\n" \
"AAAAADANBgkqhkiG9w0BAQsFAAOCAQEALx/9bCy/1sZKG+u59D6l44/7TbyBJATn\n" \
"L2bm5i9tY2XE3xkEhulNOvgnUFxIuIGinfh5BcAYCyh3P7GQGQ6asuVlkBWL7tOH\n" \
"J/R38xuUJv8y+1I9EMPUPGH4r5ZZJvoBm+jXNKb0zGjzDh1oiHLagvozuMP/Ql6R\n" \
"vMFVkcagnw1IdIxDgfb9WpO7B3vKfPjvSFacseuzeZ8KQmUKsAiYmBCzpO3nnLsu\n" \
"mejj8xcy45tQANEp8Mn1tVyUf/o78mzxGMGQpsJanoGY9x2ezEF5CGYHfXWimbRf\n" \
"7uponsa2TqqUY8TNxTJPodPT8JKvLwurb9UjXsXcgjwM70qRPdhYnA==\n" \
"-----END CERTIFICATE-----\n";

// =========================================================================
// Device Authentication Token
// Generated from the Admin Dashboard -> Devices -> Add Device
// Used as the secret key to compute HMAC-SHA256 request signatures
// =========================================================================
const char* DEVICE_TOKEN  = "YOUR_DEVICE_TOKEN_FROM_ADMIN_PANEL";

// =========================================================================
// Touchscreen vs Physical Pushbuttons Mode Toggle
// Set to 1 for 2.8" SPI TFT Touchscreen (ILI9341 + XPT2046 Touch Controller)
// Set to 0 for Physical Pushbuttons (GPIO 12, 14, 27, 26, 25)
// =========================================================================
#define USE_TOUCHSCREEN   1

// =========================================================================
// Hardware Pin Definitions (ESP32 Dev Module)
// =========================================================================
// Optical Fingerprint Sensor (R307 / AS608 / FPM10A) using Serial2
#define FP_RX_PIN         16   // ESP32 RX2 connected to Sensor TX (Green/Yellow)
#define FP_TX_PIN         17   // ESP32 TX2 connected to Sensor RX (White)

// 2.8" SPI TFT Display (ILI9341 320x240) & XPT2046 Touch Pinout
#define TFT_CS            15   // Chip select for ILI9341 LCD
#define TFT_DC             4   // Data/Command for ILI9341
#define TFT_RST            5   // Reset for ILI9341 (-1 if tied to ESP32 EN)
#define TFT_MOSI          23   // VSPI MOSI (Hardware SPI)
#define TFT_CLK           18   // VSPI CLK / SCK (Hardware SPI)
#define TFT_MISO          19   // VSPI MISO (Hardware SPI)

#define TOUCH_CS          21   // Chip select for XPT2046 touch controller
#define TOUCH_IRQ         22   // Touch interrupt pin (optional)

// Pushbutton Fallback (Active LOW with internal pull-up when USE_TOUCHSCREEN is 0)
#define BTN_CANDIDATE_1   12
#define BTN_CANDIDATE_2   14
#define BTN_CANDIDATE_3   27
#define BTN_CONFIRM       26
#define BTN_CANCEL        25

// Status Indicators
#define BUZZER_PIN        33   // Active/Passive buzzer for audio feedback
#define STATUS_LED        2    // Built-in ESP32 LED (GPIO 2)

#endif // CONFIG_H

