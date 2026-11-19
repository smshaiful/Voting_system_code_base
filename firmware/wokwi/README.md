# Wokwi Simulation Guide — Smart E-Voting ESP32 Terminal

এই ফোল্ডারের ফাইলগুলো ব্যবহার করে আপনি কোনো ফিজিক্যাল হার্ডওয়্যার বা আসল ESP32 বোর্ড ছাড়াই **Wokwi Simulator (Web)**-এ সম্পূর্ণ ভোটিং টার্মিনাল টেস্ট করতে পারবেন।

> [!IMPORTANT]
> **আসল হার্ডওয়্যারে শতভাগ নিরাপত্তা:**  
> মূল `firmware/esp32_voting/config.h` ফাইলে `#define SIMULATION_MODE 0` সেট করা আছে। ফলে ভবিষ্যতে যখন আপনি আসল ESP32 এবং ফিজিক্যাল ফিঙ্গারপ্রিন্ট সেন্সর দিয়ে কাজ করবেন, তখন কোড সরাসরি ফিজিক্যাল ডিভাইসের জন্য কাজ করবে — কোনো অতিরিক্ত পরিবর্তন করতে হবে না!

---

## ১. প্রয়োজনীয় প্রস্তুতি (Prerequisites)

Wokwi একটি ওয়েব ব্রাউজার ভিত্তিক ক্লাউড সিমুলেটর। তাই আপনার ল্যাপটপে লোকালভাবে চলা Flask ব্যাকএন্ডের সাথে Wokwi-র সংযোগ স্থাপন করতে **ngrok** ব্যবহার করা হয়।

### ধাপ ১.১: লোকাল Flask ব্যাকএন্ড চালু করা
ল্যাপটপের টার্মিনালে প্রজেক্টের রুট বা `backend` ডিরেক্টরিতে যান:
```bash
cd backend
source ../.venv/bin/activate   # যদি ভার্চুয়াল এনভায়রনমেন্ট থাকে
python app.py
```
সার্ভারটি `http://127.0.0.1:5000` এ চালু হবে।

### ধাপ ১.২: ngrok দিয়ে পাবলিক টানেল তৈরি করা
আরেকটি টার্মিনাল উইন্ডো খুলে রান করুন:
```bash
ngrok http 5000
```
ngrok একটি পাবলিক ফরোয়ার্ডিং লিঙ্ক দেবে, যেমন:  
`Forwarding: https://xxxx-xx-xx.ngrok-free.app -> http://localhost:5000`  
এই `https://xxxx-xx-xx.ngrok-free.app` লিঙ্কটি কপি করুন।

### ধাপ ১.৩: অ্যাডমিন প্যানেল থেকে ডিভাইস টোকেন সংগ্রহ করা
1. ব্রাউজারে `http://127.0.0.1:5000` এ যান এবং লগইন করুন।
2. **Devices** মেনুতে যান -> **Add Device** এ ক্লিক করে একটি ডিভাইস যোগ করুন (যেমন: EVM-Booth-1)।
3. ডিভাইস তৈরি হওয়ার পর যে **Device Token** টি দেখতে পাবেন, সেটি কপি করে রাখুন।
4. একটি নির্বাচন তৈরি করুন এবং সেটির স্ট্যাটাস **ACTIVE** করুন (ক্যান্ডিডেট যুক্ত করুন)।

---

## ২. Wokwi Simulator-এ সেটআপ করার পদ্ধতি

### ধাপ ২.১: Wokwi প্রজেক্ট খোলা
1. ব্রাউজারে যান: [https://wokwi.com](https://wokwi.com)
2. **ESP32** (ESP32 DevKit v1) নির্বাচন করুন।

### ধাপ ২.২: ফাইলসমূহ যুক্ত করা
Wokwi এডিটরে ৩টি ফাইল তৈরি করতে হবে:

1. **`sketch.ino`**:  
   প্রজেক্টের [`firmware/esp32_voting/esp32_voting.ino`](../esp32_voting/esp32_voting.ino) ফাইলের সমস্ত কোড কপি করে Wokwi-র `sketch.ino` তে পেস্ট করুন।

2. **`config.h`**:  
   Wokwi এডিটরের উপরে **`+` (New File)** বাটনে ক্লিক করে ফাইলের নাম দিন `config.h`।  
   এরপর এই ফোল্ডারের [`config.simulation.h`](./config.simulation.h) ফাইলের কোড কপি করে পেস্ট করুন।  
   - `SERVER_URL` এর জায়গায় আপনার ngrok এর URL টি বসান (যেমন: `https://xxxx-xx-xx.ngrok-free.app`)।  
   - `DEVICE_TOKEN` এর জায়গায় এডমিন প্যানেল থেকে পাওয়া টোকেনটি বসান।

3. **`libraries.txt`**:  
   Wokwi-র **Library Manager** ট্যাবে যান অথবা `libraries.txt` ফাইলে লিখুন:
   ```text
   ArduinoJson
   Adafruit Fingerprint Sensor Library
   ```

4. **`diagram.json` (সার্কিট ও বাটন সংযোগ)**:  
   Wokwi-র **`diagram.json`** ট্যাবে যান এবং এই ফোল্ডারের [`diagram.json`](./diagram.json) ফাইলের পুরো বিষয়বস্তু পেস্ট করে দিন।  
   *পেস্ট করার সাথে সাথেই দেখবেন ESP32 বোর্ড, সবুজ, নীল ও হলুদ ক্যান্ডিডেট বাটন, লাল ক্যানসেল বাটন, এবং বাজার স্ক্রিনে ওয়্যারিং সহ দৃশ্যমান হয়ে যাবে!*

---

## ৩. সিমুলেশন রান ও টেস্ট করার নিয়মাবলী

1. Wokwi-র উপরে সবুজ **Play (Start Simulation)** বাটনে ক্লিক করুন।
2. নিচের **Serial Monitor**-এ দেখতে পাবেন:
   ```text
   [EVM] Initializing Smart E-Voting Terminal...
   [EVM] [SIMULATION] Running in Wokwi Simulator mode.
   [EVM] Connecting to Wi-Fi: Wokwi-GUEST
   [EVM] Connected! IP Address: 10.0.1.xxx
   [EVM] Election is ACTIVE. Place finger on sensor to vote.
   ```
3. **ভোটার বায়োমেট্রিক সিমুলেশন:**  
   যেহেতু Wokwi-তে ফিজিক্যাল ফিঙ্গারপ্রিন্ট সেন্সর নেই, তাই আপনি **Serial Monitor**-এর ইনপুট বক্সে আপনার ডেটাবেজে থাকা ভোটারের আইডি (যেমন `1` বা `2`) টাইপ করে **Enter** চাপুন!
4. টার্মিনাল ব্যাকএন্ড থেকে প্রার্থীদের তালিকা নামাবে এবং Serial Monitor-এ দেখাবে:
   ```text
   --- ACTIVE CANDIDATES ---
   Button [1] -> Candidate: Alice
   Button [2] -> Candidate: Bob
   Select candidate button (1 to 2)
   ```
5. **ভোট প্রদান:**
   - স্ক্রিনের **Candidate 1** বা **Candidate 2** পুশবাটন প্রেস করুন।
   - ১০ সেকেন্ডের ক্যানসেল উইন্ডো চালু হবে এবং বাজার টিক টিক শব্দ করবে।
   - চাইলে এই সময়ের মধ্যে **Cancel Vote** বাটন চেপে ভোট বাতিল করতে পারেন।
   - অথবা সময় শেষ হতে দিলে সার্ভারে স্বয়ংক্রিয়ভাবে ভোট রেকর্ড হয়ে যাবে এবং ড্যাশবোর্ডে ভোট সংখ্যা আপডেট হবে!

---

## ৪. ভবিষ্যতে আসল (Physical) ESP32 হার্ডওয়্যারে ব্যবহারের নিয়ম

যখন আপনি ল্যাপটপের সাথে আসল ESP32 বোর্ড এবং ফিজিক্যাল R307 সেন্সর লাগিয়ে কাজ করবেন:
1. মূল [`firmware/esp32_voting/config.h`](../esp32_voting/config.h) ফাইলে যান।
2. নিশ্চিত করুন `#define SIMULATION_MODE 0` আছে।
3. আপনার মোবাইলের হটস্পট বা ওয়াইফাই নাম ও পাসওয়ার্ড `WIFI_SSID` এবং `WIFI_PASSWORD`-এ দিন।
4. ল্যাপটপের লোকাল আইপি (যেমন: `http://192.168.43.100:5000`) দিন।
5. Arduino IDE দিয়ে ESP32 তে আপলোড করুন। **কোনো সিমুলেশন লজিক ফিজিক্যাল বোর্ডে রান হবে না!**
