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
const char* SERVER_URL    = "http://192.168.43.100:5000"; 
#else
// ---------------- Real Hardware Configuration ----------------
// Connect your ESP32 to the same Wi-Fi / Laptop Mobile Hotspot as your backend!
const char* WIFI_SSID     = "Your_WiFi_Or_Hotspot_Name";
const char* WIFI_PASSWORD = "Your_WiFi_Password";
// Use your laptop's local IP address (find using 'ip a' or 'ipconfig')
const char* SERVER_URL    = "http://192.168.43.100:5000"; // Example laptop IP
#endif

// =========================================================================
// Device Authentication Token
// Generated from the Admin Dashboard -> Devices -> Add Device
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

