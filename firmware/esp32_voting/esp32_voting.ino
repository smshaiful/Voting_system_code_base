/**
 * =========================================================================
 * Smart E-Voting Electronic Voting Machine (EVM) - ESP32 Firmware
 * =========================================================================
 * Target Board: ESP32 Dev Module
 * Features:
 *   - Wi-Fi Connectivity with Auto-Reconnect & HTTPS/TLS Support
 *   - Device Authentication with SHA-256 Hashed Tokens
 *   - Optical Fingerprint Sensor (R307 / AS608 / FPM10A) Integration
 *   - 2.8" SPI TFT Touchscreen (ILI9341 + XPT2046) & Pushbutton Fallback
 *   - 4-Phase Anonymous Voting Protocol (Start -> Select -> Confirm -> Final)
 *   - 15-Second Interactive Cancellation Popup Modal on Touchscreen
 *   - Biometric Enrollment Mode (Hardware sensor to backend binding)
 *   - Audio-Visual Buzzer & LED Feedback
 * 
 * Required Arduino Libraries:
 *   - Adafruit Fingerprint Sensor Library
 *   - ArduinoJson (v6 or v7)
 *   - Adafruit GFX Library
 *   - Adafruit ILI9341
 *   - XPT2046_Touchscreen
 *   - HTTPClient, WiFi, WiFiClientSecure (Built into ESP32 Core)
 * =========================================================================
 */

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>
#include <Adafruit_Fingerprint.h>
#include <mbedtls/md.h>
#include <time.h>
#include "config.h"

#if USE_TOUCHSCREEN
#include <SPI.h>
#include <Adafruit_GFX.h>
#include <Adafruit_ILI9341.h>
#include <XPT2046_Touchscreen.h>

Adafruit_ILI9341 tft = Adafruit_ILI9341(TFT_CS, TFT_DC, TFT_RST);
XPT2046_Touchscreen ts(TOUCH_CS, TOUCH_IRQ);

// Touch screen calibration bounds for 2.8" ILI9341 (320x240 landscape)
#define TS_MINX 200
#define TS_MAXX 3800
#define TS_MINY 200
#define TS_MAXY 3800
#endif

// Hardware Serial2 for Fingerprint Sensor
HardwareSerial mySerial(2);
Adafruit_Fingerprint finger = Adafruit_Fingerprint(&mySerial);

// Voting State Machine
enum VotingState {
  STATE_IDLE,
  STATE_WAITING_FOR_FINGER,
  STATE_SELECTING_CANDIDATE,
  STATE_CONFIRM_WINDOW,
  STATE_ENROLLMENT_MODE
};

VotingState currentState = STATE_IDLE;

// Session Variables
String currentBallotToken = "";
int selectedCandidateId = -1;
String selectedCandidateName = "";
unsigned long confirmWindowStartTime = 0;
int cancelWindowDuration = 15;
unsigned long lastStatusPollTime = 0;
const unsigned long STATUS_POLL_INTERVAL = 5000; // Poll server every 5 seconds
String currentElectionState = "DRAFT";

// Candidate Cache Structure
struct Candidate {
  int id;
  String name;
  String symbol;
};
Candidate candidates[10];
int candidateCount = 0;

// Helper: Beep buzzer
void beep(int durationMs, int count = 1) {
  for (int i = 0; i < count; i++) {
    digitalWrite(BUZZER_PIN, HIGH);
    delay(durationMs);
    digitalWrite(BUZZER_PIN, LOW);
    if (i < count - 1) delay(100);
  }
}

// Helper: Display log helper
void printStatus(const String &msg) {
  Serial.println("[EVM] " + msg);
}

// Forward declarations of UI screens
#if USE_TOUCHSCREEN
void drawStandbyScreen(const String &electionState);
void drawCandidateSelectionScreen();
void drawConfirmModal(const String &candidateName, int remainingSec, int totalSec);
void drawSuccessScreen();
void drawCancelledScreen();
#endif

// =========================================================================
// Setup Routine
// =========================================================================
void setup() {
  Serial.begin(115200);
  delay(1000);
  printStatus("Initializing Smart E-Voting Terminal...");

  // Setup I/O Pins
  pinMode(BUZZER_PIN, OUTPUT);
  pinMode(STATUS_LED, OUTPUT);
  digitalWrite(BUZZER_PIN, LOW);
  digitalWrite(STATUS_LED, LOW);

  // Setup Pushbuttons (Fallback mode)
  pinMode(BTN_CANDIDATE_1, INPUT_PULLUP);
  pinMode(BTN_CANDIDATE_2, INPUT_PULLUP);
  pinMode(BTN_CANDIDATE_3, INPUT_PULLUP);
  pinMode(BTN_CONFIRM, INPUT_PULLUP);
  pinMode(BTN_CANCEL, INPUT_PULLUP);

#if USE_TOUCHSCREEN
  printStatus("Initializing 2.8\" SPI TFT Touchscreen (ILI9341 + XPT2046)...");
  tft.begin();
  tft.setRotation(1); // 320x240 Landscape mode
  tft.fillScreen(ILI9341_NAVY);

  ts.begin();
  ts.setRotation(1);

  drawStandbyScreen("STARTING UP...");
#endif

  // Initialize Fingerprint Sensor
  mySerial.begin(57600, SERIAL_8N1, FP_RX_PIN, FP_TX_PIN);
  finger.begin(57600);

#if SIMULATION_MODE
  printStatus("[SIMULATION] Running in Wokwi Simulator mode.");
  printStatus("[SIMULATION] Sensor bypassed. Type Voter ID in Serial Monitor (e.g. 1) to vote.");
  beep(80, 2);
#else
  if (finger.verifyPassword()) {
    printStatus("Fingerprint sensor detected successfully.");
    beep(80, 2);
  } else {
    printStatus("ERROR: Fingerprint sensor not found! Check wiring.");
    beep(500, 3);
  }
#endif

  // Connect to Wi-Fi
  connectWiFi();
  currentState = STATE_IDLE;

#if USE_TOUCHSCREEN
  drawStandbyScreen("READY");
#endif
}

void connectWiFi() {
  printStatus("Connecting to Wi-Fi: " + String(WIFI_SSID));
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  int retries = 0;
  while (WiFi.status() != WL_CONNECTED && retries < 25) {
    delay(500);
    Serial.print(".");
    digitalWrite(STATUS_LED, !digitalRead(STATUS_LED));
    retries++;
  }
  Serial.println();

  if (WiFi.status() == WL_CONNECTED) {
    digitalWrite(STATUS_LED, HIGH);
    printStatus("Connected! IP Address: " + WiFi.localIP().toString());
    // Synchronize system clock with NTP for replay protection timestamps
    configTime(6 * 3600, 0, "pool.ntp.org", "time.google.com");
    beep(150, 1);
  } else {
    digitalWrite(STATUS_LED, LOW);
    printStatus("Failed to connect to Wi-Fi. Retrying in background...");
  }
}

// =========================================================================
// Cryptographic Nonce & HMAC Replay Protection Helpers
// =========================================================================
String generateNonce128() {
  char nonce[33];
  snprintf(nonce, sizeof(nonce), "%08x%08x%08x%08x",
           esp_random(), esp_random(), esp_random(), esp_random());
  return String(nonce);
}

long getEpochTime() {
  time_t now;
  time(&now);
  if (now > 100000000) {
    return (long)now;
  }
  // Fallback timestamp if NTP sync is still in progress
  return (long)(1763590000 + (millis() / 1000));
}

String computeHmacSha256(const String &key, const String &payload) {
  byte hmacResult[32];
  mbedtls_md_context_t ctx;
  mbedtls_md_type_t md_type = MBEDTLS_MD_SHA256;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(md_type), 1);
  mbedtls_md_hmac_starts(&ctx, (const unsigned char*)key.c_str(), key.length());
  mbedtls_md_hmac_update(&ctx, (const unsigned char*)payload.c_str(), payload.length());
  mbedtls_md_hmac_finish(&ctx, hmacResult);
  mbedtls_md_free(&ctx);

  char hexStr[65];
  for (int i = 0; i < 32; i++) {
    snprintf(hexStr + (i * 2), 3, "%02x", hmacResult[i]);
  }
  return String(hexStr);
}

// =========================================================================
// API Helpers (HTTPS / TLS Pinning + Nonce/Timestamp Replay Protection)
// =========================================================================
String sendPostRequest(const String &endpoint, const String &jsonPayload, int &httpCode) {
  if (WiFi.status() != WL_CONNECTED) {
    connectWiFi();
    if (WiFi.status() != WL_CONNECTED) {
      httpCode = -1;
      return "{\"status\":\"error\",\"message\":\"No Wi-Fi connection\"}";
    }
  }

  HTTPClient http;
  String url = String(SERVER_URL) + endpoint;

  if (url.startsWith("https://")) {
    WiFiClientSecure secureClient;
    #ifdef SERVER_CERT_PEM
    secureClient.setCACert(SERVER_CERT_PEM); // Pinned TLS Certificate
    #else
    secureClient.setInsecure();
    #endif
    http.begin(secureClient, url);
  } else {
    http.begin(url);
  }

  String nonce = generateNonce128();
  long currentTs = getEpochTime();
  String sigPayload = nonce + "|" + String(currentTs) + "|" + jsonPayload;
  String signature = computeHmacSha256(DEVICE_TOKEN, sigPayload);

  http.addHeader("Content-Type", "application/json");
  http.addHeader("X-Device-Token", DEVICE_TOKEN);
  http.addHeader("X-Nonce", nonce);
  http.addHeader("X-Timestamp", String(currentTs));
  http.addHeader("X-Signature", signature);

  httpCode = http.POST(jsonPayload);
  String response = http.getString();
  http.end();
  return response;
}

String sendGetRequest(const String &endpoint, int &httpCode) {
  if (WiFi.status() != WL_CONNECTED) {
    connectWiFi();
    if (WiFi.status() != WL_CONNECTED) {
      httpCode = -1;
      return "{}";
    }
  }

  HTTPClient http;
  String url = String(SERVER_URL) + endpoint;

  if (url.startsWith("https://")) {
    WiFiClientSecure secureClient;
    #ifdef SERVER_CERT_PEM
    secureClient.setCACert(SERVER_CERT_PEM); // Pinned TLS Certificate
    #else
    secureClient.setInsecure();
    #endif
    http.begin(secureClient, url);
  } else {
    http.begin(url);
  }

  String nonce = generateNonce128();
  long currentTs = getEpochTime();
  String sigPayload = nonce + "|" + String(currentTs) + "|";
  String signature = computeHmacSha256(DEVICE_TOKEN, sigPayload);

  http.addHeader("X-Device-Token", DEVICE_TOKEN);
  http.addHeader("X-Nonce", nonce);
  http.addHeader("X-Timestamp", String(currentTs));
  http.addHeader("X-Signature", signature);

  httpCode = http.GET();
  String response = http.getString();
  http.end();
  return response;
}

// =========================================================================
// Main Loop & State Machine
// =========================================================================
void loop() {
  if (WiFi.status() != WL_CONNECTED) {
    connectWiFi();
    delay(2000);
    return;
  }

  switch (currentState) {
    case STATE_IDLE:
      handleIdleState();
      break;

    case STATE_WAITING_FOR_FINGER:
      handleFingerScan();
      break;

    case STATE_SELECTING_CANDIDATE:
      handleCandidateSelection();
      break;

    case STATE_CONFIRM_WINDOW:
      handleConfirmWindow();
      break;

    case STATE_ENROLLMENT_MODE:
      handleEnrollmentMode();
      break;
  }

  delay(20);
}

// -------------------------------------------------------------------------
// State: Idle & Server Heartbeat Poll
// -------------------------------------------------------------------------
void handleIdleState() {
  unsigned long now = millis();
  if (now - lastStatusPollTime > STATUS_POLL_INTERVAL) {
    lastStatusPollTime = now;

    // 1. Check for Pending Enrollment first
    int code = 0;
    String enrollResp = sendGetRequest("/api/enrollment/active", code);
    if (code == 200) {
      StaticJsonDocument<512> doc;
      deserializeJson(doc, enrollResp);
      if (doc["status"] == "ok" && !doc["enrollment_token"].isNull()) {
        printStatus("Enrollment request detected for voter #" + String(doc["voter_id"].as<int>()));
        currentState = STATE_ENROLLMENT_MODE;
        beep(100, 2);
        return;
      }
    }

    // 2. Check Election Status
    String statusResp = sendGetRequest("/api/status", code);
    if (code == 200) {
      StaticJsonDocument<512> doc;
      deserializeJson(doc, statusResp);
      String state = doc["election_state"].as<String>();

      if (state != currentElectionState) {
        currentElectionState = state;
#if USE_TOUCHSCREEN
        drawStandbyScreen(currentElectionState);
#endif
      }

      if (state == "ACTIVE") {
        printStatus("Election is ACTIVE. Place finger on sensor to vote.");
        currentState = STATE_WAITING_FOR_FINGER;
      } else {
        printStatus("Election state: " + state + " (Waiting for election to start)");
      }
    }
  }
}

// -------------------------------------------------------------------------
// Helper: Read fingerprint sensor or simulation
// -------------------------------------------------------------------------
int getFingerprintID() {
#if SIMULATION_MODE
  if (Serial.available()) {
    String input = Serial.readStringUntil('\n');
    input.trim();
    if (input.length() > 0) {
      int simId = input.toInt();
      printStatus("[SIMULATION] Injected voter ID: " + String(simId));
      return simId;
    }
  }
  return -1;
#else
  uint8_t p = finger.getImage();
  if (p != FINGERPRINT_OK) return -1;

  p = finger.image2Tz();
  if (p != FINGERPRINT_OK) return -1;

  p = finger.fingerSearch();
  if (p != FINGERPRINT_OK) return -1;

  return finger.fingerID;
#endif
}

// -------------------------------------------------------------------------
// State: Scan Finger & Start Ballot Session
// -------------------------------------------------------------------------
void handleFingerScan() {
  int fingerprintId = getFingerprintID();
  if (fingerprintId < 0) return; // No finger detected

  printStatus("Fingerprint recognized! Hardware ID: " + String(fingerprintId));
  beep(100, 1);

  // Send /api/vote/start
  StaticJsonDocument<256> reqDoc;
  reqDoc["fingerprint_id"] = fingerprintId;
  String reqJson;
  serializeJson(reqDoc, reqJson);

  int httpCode = 0;
  String respStr = sendPostRequest("/api/vote/start", reqJson, httpCode);

  StaticJsonDocument<2048> resDoc;
  deserializeJson(resDoc, respStr);

  if (httpCode == 200 && resDoc["status"] == "ok") {
    currentBallotToken = resDoc["ballot_token"].as<String>();
    cancelWindowDuration = resDoc["cancel_window_sec"].as<int>();

    // Parse candidates
    JsonArray arr = resDoc["candidates"].as<JsonArray>();
    candidateCount = 0;
    printStatus("--- ACTIVE CANDIDATES ---");
    for (JsonObject obj : arr) {
      if (candidateCount < 10) {
        candidates[candidateCount].id = obj["id"];
        candidates[candidateCount].name = obj["name"].as<String>();
        candidates[candidateCount].symbol = obj["symbol_code"].as<String>();
        Serial.printf("  Candidate [%d] -> %s (Symbol: %s)\n",
                      candidateCount + 1,
                      candidates[candidateCount].name.c_str(),
                      candidates[candidateCount].symbol.c_str());
        candidateCount++;
      }
    }

    printStatus("Candidates loaded on touchscreen. Select your choice.");
    beep(80, 2);

#if USE_TOUCHSCREEN
    drawCandidateSelectionScreen();
#endif
    currentState = STATE_SELECTING_CANDIDATE;

  } else {
    String errMsg = resDoc["message"] | "Vote start failed.";
    printStatus("ERROR: " + errMsg);
    beep(400, 2);
    delay(2000);
#if USE_TOUCHSCREEN
    drawStandbyScreen(currentElectionState);
#endif
    currentState = STATE_IDLE;
  }
}

// -------------------------------------------------------------------------
// State: Candidate Selection (Touchscreen + Pushbutton fallback)
// -------------------------------------------------------------------------
void handleCandidateSelection() {
#if USE_TOUCHSCREEN
  if (ts.touched()) {
    TS_Point p = ts.getPoint();
    // Map raw touch coordinates (landscape orientation: 320x240)
    int touchX = map(p.x, TS_MINX, TS_MAXX, 0, 320);
    int touchY = map(p.y, TS_MINY, TS_MAXY, 0, 240);

    int startY = 44;
    int cardH = 46;
    int gap = 8;

    for (int i = 0; i < candidateCount && i < 4; i++) {
      int y = startY + i * (cardH + gap);
      // Check if touch coordinates fall within candidate card box
      if (touchX >= 10 && touchX <= 310 && touchY >= y && touchY <= (y + cardH)) {
        selectedCandidateId = candidates[i].id;
        selectedCandidateName = candidates[i].name;
        printStatus("Touch Selected Candidate: " + selectedCandidateName);
        beep(100, 1);

        // Call /api/vote/confirm to open cancellation window
        StaticJsonDocument<256> reqDoc;
        reqDoc["ballot_token"] = currentBallotToken;
        String reqJson;
        serializeJson(reqDoc, reqJson);

        int httpCode = 0;
        String respStr = sendPostRequest("/api/vote/confirm", reqJson, httpCode);

        if (httpCode == 200) {
          confirmWindowStartTime = millis();
          printStatus("CONFIRMATION WINDOW STARTED (" + String(cancelWindowDuration) + "s)");
          drawConfirmModal(selectedCandidateName, cancelWindowDuration, cancelWindowDuration);
          currentState = STATE_CONFIRM_WINDOW;
        } else {
          printStatus("ERROR: Confirmation failed on server.");
          beep(500, 2);
          drawStandbyScreen(currentElectionState);
          currentState = STATE_IDLE;
        }
        delay(300); // Debounce touch
        return;
      }
    }
  }
#endif

  // Fallback pushbutton mode
  int chosen = -1;
  if (digitalRead(BTN_CANDIDATE_1) == LOW && candidateCount >= 1) {
    chosen = 0;
  } else if (digitalRead(BTN_CANDIDATE_2) == LOW && candidateCount >= 2) {
    chosen = 1;
  } else if (digitalRead(BTN_CANDIDATE_3) == LOW && candidateCount >= 3) {
    chosen = 2;
  }

  if (chosen != -1) {
    selectedCandidateId = candidates[chosen].id;
    selectedCandidateName = candidates[chosen].name;
    printStatus("Candidate Selected: " + selectedCandidateName);
    beep(100, 1);

    StaticJsonDocument<256> reqDoc;
    reqDoc["ballot_token"] = currentBallotToken;
    String reqJson;
    serializeJson(reqDoc, reqJson);

    int httpCode = 0;
    String respStr = sendPostRequest("/api/vote/confirm", reqJson, httpCode);

    if (httpCode == 200) {
      confirmWindowStartTime = millis();
      printStatus("CONFIRMATION WINDOW STARTED (" + String(cancelWindowDuration) + "s)");
#if USE_TOUCHSCREEN
      drawConfirmModal(selectedCandidateName, cancelWindowDuration, cancelWindowDuration);
#endif
      currentState = STATE_CONFIRM_WINDOW;
    } else {
      printStatus("ERROR: Confirmation failed on server.");
      beep(500, 2);
      currentState = STATE_IDLE;
    }
  }
}

// -------------------------------------------------------------------------
// State: Cancellation / Finalization Window (15s Countdown Popup Modal)
// -------------------------------------------------------------------------
void handleConfirmWindow() {
  unsigned long elapsedSec = (millis() - confirmWindowStartTime) / 1000;
  int remainingSec = cancelWindowDuration - elapsedSec;

  static int lastSec = -1;
  if (remainingSec != lastSec && remainingSec >= 0) {
    lastSec = remainingSec;
    Serial.printf("[Countdown] %d seconds remaining...\n", remainingSec);
    digitalWrite(BUZZER_PIN, HIGH);
    delay(20);
    digitalWrite(BUZZER_PIN, LOW);
#if USE_TOUCHSCREEN
    drawConfirmModal(selectedCandidateName, remainingSec, cancelWindowDuration);
#endif
  }

  // Check Touchscreen Input on Confirm Modal
#if USE_TOUCHSCREEN
  if (ts.touched()) {
    TS_Point p = ts.getPoint();
    int touchX = map(p.x, TS_MINX, TS_MAXX, 0, 320);
    int touchY = map(p.y, TS_MINY, TS_MAXY, 0, 240);

    // Cancel Button Area: (x: 25..145, y: 140..200)
    if (touchX >= 25 && touchX <= 145 && touchY >= 140 && touchY <= 200) {
      printStatus("TOUCH: CANCEL Button Pressed!");
      StaticJsonDocument<256> reqDoc;
      reqDoc["ballot_token"] = currentBallotToken;
      String reqJson;
      serializeJson(reqDoc, reqJson);

      int httpCode = 0;
      sendPostRequest("/api/vote/cancel", reqJson, httpCode);

      beep(300, 2);
      drawCancelledScreen();
      delay(2500);
      drawStandbyScreen(currentElectionState);
      currentState = STATE_IDLE;
      return;
    }

    // Confirm Now Button Area: (x: 165..285, y: 140..200)
    if (touchX >= 165 && touchX <= 285 && touchY >= 140 && touchY <= 200) {
      printStatus("TOUCH: CONFIRM NOW Button Pressed!");
      remainingSec = 0; // Trigger immediate finalization
    }
  }
#endif

  // Check physical CANCEL button
  if (digitalRead(BTN_CANCEL) == LOW) {
    printStatus("PHYSICAL: CANCEL button pressed! Cancelling ballot...");
    StaticJsonDocument<256> reqDoc;
    reqDoc["ballot_token"] = currentBallotToken;
    String reqJson;
    serializeJson(reqDoc, reqJson);

    int httpCode = 0;
    sendPostRequest("/api/vote/cancel", reqJson, httpCode);

    beep(300, 2);
#if USE_TOUCHSCREEN
    drawCancelledScreen();
#endif
    delay(2000);
#if USE_TOUCHSCREEN
    drawStandbyScreen(currentElectionState);
#endif
    currentState = STATE_IDLE;
    return;
  }

  // If countdown elapsed or confirmed:
  if (remainingSec <= 0) {
    printStatus("Finalizing vote for: " + selectedCandidateName);

    StaticJsonDocument<256> reqDoc;
    reqDoc["ballot_token"] = currentBallotToken;
    reqDoc["candidate_id"] = selectedCandidateId;
    String reqJson;
    serializeJson(reqDoc, reqJson);

    int httpCode = 0;
    String respStr = sendPostRequest("/api/vote/final", reqJson, httpCode);

    if (httpCode == 200) {
      printStatus("SUCCESS: VOTE RECORDED! Thank you for voting.");
#if USE_TOUCHSCREEN
      drawSuccessScreen();
#endif
      beep(150, 1);
      delay(80);
      beep(300, 1);
    } else {
      printStatus("ERROR: Finalization failed on server.");
      beep(500, 3);
    }

    currentBallotToken = "";
    selectedCandidateId = -1;
    delay(3500);
#if USE_TOUCHSCREEN
    drawStandbyScreen(currentElectionState);
#endif
    currentState = STATE_IDLE;
  }
}

// -------------------------------------------------------------------------
// State: Biometric Enrollment
// -------------------------------------------------------------------------
void handleEnrollmentMode() {
  int code = 0;
  String enrollResp = sendGetRequest("/api/enrollment/active", code);
  if (code != 200) {
    currentState = STATE_IDLE;
    return;
  }

  StaticJsonDocument<512> doc;
  deserializeJson(doc, enrollResp);
  if (doc["enrollment_token"].isNull()) {
    printStatus("No active enrollment found. Returning to idle.");
    currentState = STATE_IDLE;
    return;
  }

  String enrollToken = doc["enrollment_token"].as<String>();
  int voterId = doc["voter_id"].as<int>();

  printStatus("Enrolling voter #" + String(voterId) + ". Place finger on sensor...");

  int enrollSlot = voterId;

#if SIMULATION_MODE
  printStatus("[SIMULATION] Enrolling voter #" + String(voterId) + ".");
  delay(1500);
  int assignedFpId = enrollSlot;
#else
  int assignedFpId = enrollSlot;
  // Step 1: First image capture
  while (finger.getImage() != FINGERPRINT_OK) { delay(50); }
  finger.image2Tz(1);
  beep(100, 1);
  delay(1000);

  // Step 2: Second image capture
  while (finger.getImage() != FINGERPRINT_OK) { delay(50); }
  finger.image2Tz(2);
  finger.createModel();
  finger.storeModel(assignedFpId);
  beep(80, 2);
#endif

  // Complete enrollment with backend
  StaticJsonDocument<256> finishDoc;
  finishDoc["enrollment_token"] = enrollToken;
  finishDoc["fingerprint_id"] = assignedFpId;
  String finishJson;
  serializeJson(finishDoc, finishJson);

  int finishCode = 0;
  sendPostRequest("/api/enrollment/complete", finishJson, finishCode);

  if (finishCode == 200) {
    printStatus("Enrollment successfully completed for voter #" + String(voterId));
    beep(200, 2);
  } else {
    printStatus("Enrollment failed on server.");
    beep(500, 2);
  }

  delay(2000);
#if USE_TOUCHSCREEN
  drawStandbyScreen(currentElectionState);
#endif
  currentState = STATE_IDLE;
}

// =========================================================================
// Touchscreen UI Screens (2.8" TFT ILI9341 320x240)
// =========================================================================
#if USE_TOUCHSCREEN
void drawStandbyScreen(const String &electionState) {
  tft.fillScreen(ILI9341_NAVY);
  
  // Header Bar
  tft.fillRect(0, 0, 320, 34, ILI9341_DARKCYAN);
  tft.setTextColor(ILI9341_WHITE);
  tft.setTextSize(2);
  tft.setCursor(20, 8);
  tft.print("SMART E-VOTING TERMINAL");

  // Election Status Pill
  tft.drawRoundRect(20, 46, 280, 34, 8, ILI9341_CYAN);
  tft.setTextSize(1);
  tft.setCursor(35, 58);
  tft.setTextColor(ILI9341_LIGHTGREY);
  tft.print("ELECTION STATUS: ");
  if (electionState == "ACTIVE") {
    tft.setTextColor(ILI9341_GREEN);
    tft.print("ACTIVE / ভোট গ্রহণ চলছে");
  } else {
    tft.setTextColor(ILI9341_YELLOW);
    tft.print(electionState);
  }

  // Biometric Instruction Card
  tft.fillRoundRect(20, 94, 280, 108, 10, ILI9341_BLACK);
  tft.drawRoundRect(20, 94, 280, 108, 10, ILI9341_WHITE);
  
  tft.setTextSize(2);
  tft.setTextColor(ILI9341_YELLOW);
  tft.setCursor(45, 114);
  tft.print("PLACE YOUR FINGER");
  tft.setCursor(60, 140);
  tft.setTextColor(ILI9341_WHITE);
  tft.print("আপনার আঙুল রাখুন");
  
  tft.setTextSize(1);
  tft.setTextColor(ILI9341_CYAN);
  tft.setCursor(42, 175);
  tft.print("Touchscreen unlocks on verified scan");

  // Footer
  tft.setTextColor(0x7BEF);
  tft.setCursor(45, 222);
  tft.print("Keyed Hash Chain Audit & Mix-Net Security");
}

void drawCandidateSelectionScreen() {
  tft.fillScreen(ILI9341_NAVY);

  // Header Bar
  tft.fillRect(0, 0, 320, 34, ILI9341_DARKCYAN);
  tft.setTextColor(ILI9341_WHITE);
  tft.setTextSize(2);
  tft.setCursor(15, 8);
  tft.print("SELECT CANDIDATE (প্রার্থী)");

  int startY = 44;
  int cardH = 46;
  int gap = 8;

  for (int i = 0; i < candidateCount && i < 4; i++) {
    int y = startY + i * (cardH + gap);

    // Card background
    tft.fillRoundRect(10, y, 300, cardH, 6, ILI9341_WHITE);
    tft.drawRoundRect(10, y, 300, cardH, 6, ILI9341_CYAN);

    // Number Badge
    tft.fillCircle(28, y + 23, 14, ILI9341_DARKCYAN);
    tft.setTextColor(ILI9341_WHITE);
    tft.setTextSize(2);
    tft.setCursor(22, y + 16);
    tft.print(i + 1);

    // Candidate Name
    tft.setTextColor(ILI9341_BLACK);
    tft.setTextSize(2);
    tft.setCursor(50, y + 8);
    tft.print(candidates[i].name);

    // Symbol code
    tft.setTextSize(1);
    tft.setTextColor(0x52AA);
    tft.setCursor(50, y + 28);
    tft.print("Symbol: " + candidates[i].symbol);

    // Touch VOTE Button
    tft.fillRoundRect(220, y + 6, 82, 34, 4, ILI9341_GREEN);
    tft.setTextColor(ILI9341_BLACK);
    tft.setTextSize(2);
    tft.setCursor(232, y + 14);
    tft.print("VOTE");
  }
}

void drawConfirmModal(const String &candidateName, int remainingSec, int totalSec) {
  int modalX = 15;
  int modalY = 18;
  int modalW = 290;
  int modalH = 204;

  // Background frame
  tft.fillRoundRect(modalX, modalY, modalW, modalH, 12, 0x18E3); // Dark slate
  tft.drawRoundRect(modalX, modalY, modalW, modalH, 12, ILI9341_YELLOW);
  tft.drawRoundRect(modalX + 1, modalY + 1, modalW - 2, modalH - 2, 11, ILI9341_YELLOW);

  // Title
  tft.setTextColor(ILI9341_YELLOW);
  tft.setTextSize(2);
  tft.setCursor(modalX + 25, modalY + 12);
  tft.print("CONFIRM VOTE? (নিশ্চিত)");

  // Chosen Candidate Box
  tft.fillRoundRect(modalX + 15, modalY + 38, modalW - 30, 42, 6, ILI9341_BLACK);
  tft.setTextColor(ILI9341_WHITE);
  tft.setTextSize(1);
  tft.setCursor(modalX + 25, modalY + 44);
  tft.print("You selected candidate:");
  tft.setTextSize(2);
  tft.setTextColor(ILI9341_CYAN);
  tft.setCursor(modalX + 25, modalY + 56);
  tft.print(candidateName);

  // Countdown Bar
  int barX = modalX + 15;
  int barY = modalY + 90;
  int barW = modalW - 30;
  int barH = 12;
  tft.drawRect(barX, barY, barW, barH, ILI9341_WHITE);
  int filledW = map(remainingSec, 0, totalSec, 0, barW - 4);
  if (filledW < 0) filledW = 0;
  tft.fillRect(barX + 2, barY + 2, filledW, barH - 4, ILI9341_ORANGE);
  tft.fillRect(barX + 2 + filledW, barY + 2, barW - 4 - filledW, barH - 4, ILI9341_BLACK);

  // Timer Text
  tft.setTextSize(1);
  tft.setTextColor(ILI9341_WHITE);
  tft.setCursor(modalX + 20, modalY + 110);
  tft.printf("Auto-finalizes in %d seconds...", remainingSec);

  // CANCEL Button (Red): (modalX + 15 = 30, modalY + 130 = 148, w=120, h=48)
  tft.fillRoundRect(modalX + 15, modalY + 130, 120, 52, 8, ILI9341_RED);
  tft.setTextColor(ILI9341_WHITE);
  tft.setTextSize(2);
  tft.setCursor(modalX + 34, modalY + 148);
  tft.print("CANCEL");

  // CONFIRM Button (Green): (modalX + 155 = 170, modalY + 130 = 148, w=120, h=48)
  tft.fillRoundRect(modalX + 155, modalY + 130, 120, 52, 8, ILI9341_GREEN);
  tft.setTextColor(ILI9341_BLACK);
  tft.setTextSize(2);
  tft.setCursor(modalX + 172, modalY + 148);
  tft.print("CONFIRM");
}

void drawSuccessScreen() {
  tft.fillScreen(ILI9341_DARKGREEN);
  
  tft.fillRoundRect(20, 30, 280, 180, 12, ILI9341_WHITE);
  tft.drawRoundRect(20, 30, 280, 180, 12, ILI9341_GREEN);

  tft.setTextColor(ILI9341_DARKGREEN);
  tft.setTextSize(2);
  tft.setCursor(40, 55);
  tft.print("VOTE CAST SUCCESS!");

  tft.setTextColor(ILI9341_BLACK);
  tft.setTextSize(2);
  tft.setCursor(35, 95);
  tft.print("ভোট সফলভাবে সম্পন্ন");
  tft.setCursor(75, 125);
  tft.print("হয়েছে!");

  tft.setTextSize(1);
  tft.setTextColor(0x52AA);
  tft.setCursor(35, 170);
  tft.print("Ballot token purged. Anonymity preserved.");
}

void drawCancelledScreen() {
  tft.fillScreen(ILI9341_MAROON);

  tft.fillRoundRect(20, 40, 280, 160, 12, ILI9341_WHITE);
  tft.setTextColor(ILI9341_RED);
  tft.setTextSize(2);
  tft.setCursor(55, 75);
  tft.print("VOTE CANCELLED");

  tft.setTextColor(ILI9341_BLACK);
  tft.setTextSize(2);
  tft.setCursor(55, 115);
  tft.print("ভোট বাতিল হয়েছে");

  tft.setTextSize(1);
  tft.setTextColor(0x52AA);
  tft.setCursor(55, 155);
  tft.print("No vote recorded. Session closed.");
}
#endif
