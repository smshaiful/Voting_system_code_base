#ifndef CONFIG_H
#define CONFIG_H

// =========================================================================
// Wokwi Simulator Configuration File
// Use this file directly inside Wokwi Simulator (as config.h)
// =========================================================================
#define SIMULATION_MODE 1

// Wokwi Virtual Wi-Fi (Do not change this)
const char* WIFI_SSID     = "Wokwi-GUEST";
const char* WIFI_PASSWORD = "";

// =========================================================================
// Backend Server Configuration
// Run `ngrok http 5000` on your laptop and paste the public HTTPS URL here:
// e.g., "https://abc1-23-45-67.ngrok-free.app"
// =========================================================================
const char* SERVER_URL    = "http://192.168.43.100:5000"; // REPLACE WITH YOUR NGROK URL

// =========================================================================
// Device Authentication Token
// Generated from Admin Dashboard -> Devices -> Add Device
// =========================================================================
const char* DEVICE_TOKEN  = "YOUR_DEVICE_TOKEN_FROM_ADMIN_PANEL";

// =========================================================================
// Hardware Pin Definitions (ESP32 DevKit)
// =========================================================================
#define FP_RX_PIN         16
#define FP_TX_PIN         17

#define BTN_CANDIDATE_1   12
#define BTN_CANDIDATE_2   14
#define BTN_CANDIDATE_3   27

#define BTN_CONFIRM       26
#define BTN_CANCEL        25

#define BUZZER_PIN        33
#define STATUS_LED        2

#define I2C_SDA           21
#define I2C_SCL           22

#endif // CONFIG_H
