
#include <Arduino_RouterBridge.h>
#include <Arduino_LED_Matrix.h>
#include <CAN.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

// V2X-SHIELD: Classical CAN transport for Arduino UNO Q
// Supported bitrates: 125000, 250000, 500000, 1000000
// RPC frame format: ID,EXT,DLC,HEXDATA

static const uint8_t QUEUE_SIZE = 16;
static const uint32_t LED_PULSE_MS = 250;

// UNO Q onboard RGB LED 3 channels; active-low.
static const uint8_t LED_TX = LED3_R;
static const uint8_t LED_RX = LED3_G;
// Onboard 8x13 LED Matrix
Arduino_LED_Matrix matrix;
uint8_t matrixPixels[104];

// Receives 104 characters: '#' = ON, '.' = OFF

bool matrix_frame(String input) {
  if (input.length() != 104) {
    Monitor.println("Matrix error: expected 104 pixels");
    return false;
  }

  for (uint16_t i = 0; i < 104; i++) {
    char c = input.charAt(i);

    if (c >= '0' && c <= '9') {
      matrixPixels[i] = (uint8_t)((c - '0') * 255 / 9);
    } else if (c == '#') {
      matrixPixels[i] = 255;
    } else if (c == '.') {
      matrixPixels[i] = 0;
    } else {
      Monitor.println("Matrix error: invalid pixel character");
      return false;
    }
  }

  matrix.draw(matrixPixels);
  return true;
}

struct RawFrame {
  uint32_t id;
  uint8_t extended;
  uint8_t dlc;
  uint8_t data[8];
};

RawFrame rxQueue[QUEUE_SIZE];
uint8_t rxHead = 0;
uint8_t rxTail = 0;

uint32_t rxCount = 0;
uint32_t txCount = 0;
uint32_t rxDropped = 0;

bool canReady = false;
uint32_t activeBitrate = 500000;

bool txLedActive = false;
bool rxLedActive = false;
uint32_t txLedTime = 0;
uint32_t rxLedTime = 0;

// --------------------------------------------------
// Bitrate helpers
// --------------------------------------------------

bool bitrateSupported(uint32_t bitrate) {
  return bitrate == 125000 ||
         bitrate == 250000 ||
         bitrate == 500000 ||
         bitrate == 1000000;
}

CanBitRate bitrateToEnum(uint32_t bitrate) {
  switch (bitrate) {
    case 125000:
      return CanBitRate::BR_125k;
    case 250000:
      return CanBitRate::BR_250k;
    case 500000:
      return CanBitRate::BR_500k;
    default:
      return CanBitRate::BR_1000k;
  }
}

// --------------------------------------------------
// LED helpers: active-low
// --------------------------------------------------

void pulseTxLed() {
  digitalWrite(LED_TX, LOW);
  txLedActive = true;
  txLedTime = millis();
}

void pulseRxLed() {
  digitalWrite(LED_RX, LOW);
  rxLedActive = true;
  rxLedTime = millis();
}

void updateLeds() {
  uint32_t now = millis();

  if (txLedActive &&
      (uint32_t)(now - txLedTime) >= LED_PULSE_MS) {
    digitalWrite(LED_TX, HIGH);
    txLedActive = false;
  }

  if (rxLedActive &&
      (uint32_t)(now - rxLedTime) >= LED_PULSE_MS) {
    digitalWrite(LED_RX, HIGH);
    rxLedActive = false;
  }
}

// --------------------------------------------------
// CAN receive queue
// --------------------------------------------------

void pollCan() {
  while (canReady && CAN.available()) {
    CanMsg msg = CAN.read();

    if (msg.data_length > 8) {
      continue;
    }

    uint8_t next = (rxHead + 1) % QUEUE_SIZE;

    if (next == rxTail) {
      rxDropped++;
      continue;
    }

    RawFrame &f = rxQueue[rxHead];

    f.extended = msg.isExtendedId() ? 1 : 0;
    f.id = f.extended
        ? msg.getExtendedId()
        : msg.getStandardId();

    f.dlc = msg.data_length;

    for (uint8_t i = 0; i < f.dlc; i++) {
      f.data[i] = msg.data[i];
    }

    rxHead = next;
    rxCount++;
    pulseRxLed();
  }
}

// Python receives: ID,EXT,DLC,HEXDATA
String get_can_frame() {
  if (rxTail == rxHead) {
    return "NONE";
  }

  RawFrame f = rxQueue[rxTail];
  rxTail = (rxTail + 1) % QUEUE_SIZE;

  char out[40];

  int pos = snprintf(
    out, sizeof(out), "%lu,%u,%u,",
    (unsigned long)f.id,
    f.extended,
    f.dlc
  );

  for (uint8_t i = 0; i < f.dlc; i++) {
    pos += snprintf(
      out + pos,
      sizeof(out) - pos,
      "%02X",
      f.data[i]
    );
  }

  return String(out);
}

// --------------------------------------------------
// CAN transmit
// Python sends: ID,EXT,DLC,HEXDATA
// Example: 801,0,8,1122334455667788
// --------------------------------------------------

bool send_can_frame(String input) {
  if (!canReady) {
    return false;
  }

  unsigned long id;
  int ext, dlc;
  char hexData[17] = {0};
  char extra;

  int parsed = sscanf(
    input.c_str(),
    "%lu,%d,%d,%16s%c",
    &id, &ext, &dlc, hexData, &extra
  );

  if (parsed != 4 ||
      (ext != 0 && ext != 1) ||
      dlc < 0 || dlc > 8 ||
      strlen(hexData) != (size_t)(dlc * 2)) {
    return false;
  }

  if ((!ext && id > 0x7FFUL) ||
      (ext && id > 0x1FFFFFFFUL)) {
    return false;
  }

  uint8_t data[8] = {0};

  for (int i = 0; i < dlc; i++) {
    char pair[3] = {
      hexData[i * 2],
      hexData[i * 2 + 1],
      '\0'
    };

    char *end = nullptr;
    unsigned long value = strtoul(pair, &end, 16);

    if (end == pair || *end != '\0') {
      return false;
    }

    data[i] = (uint8_t)value;
  }

  uint32_t encodedId = ext
      ? CanExtendedId((uint32_t)id)
      : CanStandardId((uint32_t)id);

  CanMsg msg(encodedId, (uint8_t)dlc, data);

  if (CAN.write(msg) <= 0) {
    return false;
  }

  txCount++;
  pulseTxLed();

  return true;
}

// --------------------------------------------------
// Runtime bitrate configuration
// Python passes bitrate as a string, e.g. "250000"
// --------------------------------------------------

String set_can_bitrate(String input) {
  char *end = nullptr;

  unsigned long requested = strtoul(
    input.c_str(), &end, 10
  );

  if (input.length() == 0 ||
      end == input.c_str() ||
      *end != '\0' ||
      !bitrateSupported((uint32_t)requested)) {
    return "ERROR: unsupported bitrate";
  }

  if (canReady && requested == activeBitrate) {
    return "OK: bitrate unchanged";
  }

  uint32_t previousBitrate = activeBitrate;
  bool wasReady = canReady;

  // Stop the controller before reinitializing it.
  if (wasReady) {
    CAN.end();
    canReady = false;
  }

  // Discard queued frames because they belong to the old
  // configuration period and may no longer be relevant.
  rxHead = 0;
  rxTail = 0;

  bool started = CAN.begin(
    bitrateToEnum((uint32_t)requested)
  );

  if (started) {
    activeBitrate = (uint32_t)requested;
    canReady = true;

    return String("OK: bitrate=") +
           String(activeBitrate);
  }

  // Attempt to restore the previous working bitrate.
  bool restored = false;

  if (wasReady) {
    restored = CAN.begin(
      bitrateToEnum(previousBitrate)
    );
  }

  canReady = restored;

  if (restored) {
    activeBitrate = previousBitrate;

    return String("ERROR: requested bitrate failed; restored=") +
           String(activeBitrate);
  }

  return "ERROR: CAN initialization failed";
}

// --------------------------------------------------
// Configuration and diagnostics
// --------------------------------------------------

String get_can_config() {
  char out[100];

  snprintf(
    out, sizeof(out),
    "ready=%u,bitrate=%lu,queue_capacity=%u",
    canReady ? 1 : 0,
    (unsigned long)activeBitrate,
    (unsigned int)(QUEUE_SIZE - 1)
  );

  return String(out);
}

String get_can_status() {
  char out[140];

  snprintf(
    out, sizeof(out),
    "ready=%u,bitrate=%lu,rx=%lu,tx=%lu,dropped=%lu",
    canReady ? 1 : 0,
    (unsigned long)activeBitrate,
    (unsigned long)rxCount,
    (unsigned long)txCount,
    (unsigned long)rxDropped
  );

  return String(out);
}

// --------------------------------------------------
// Setup and main loop
// --------------------------------------------------

// Active-low demo switch; verify D2 board pin mapping before flashing.
static const uint32_t SHIELD_PIN = D2;
bool get_shield_enabled() { return digitalRead(SHIELD_PIN) == HIGH; }

void setup() {
  pinMode(SHIELD_PIN, INPUT_PULLUP);
  Monitor.begin();

  matrix.begin();
  matrix.setGrayscaleBits(8);
  memset(matrixPixels, 0, sizeof(matrixPixels));
  matrix.draw(matrixPixels);
  
  pinMode(LED_TX, OUTPUT);
  pinMode(LED_RX, OUTPUT);

  digitalWrite(LED_TX, HIGH);
  digitalWrite(LED_RX, HIGH);

  Bridge.begin();

  Bridge.provide("get_can_frame", get_can_frame);
  Bridge.provide("send_can_frame", send_can_frame);
  Bridge.provide("get_can_status", get_can_status);
  Bridge.provide("get_can_config", get_can_config);
  Bridge.provide("set_can_bitrate", set_can_bitrate);
  Bridge.provide("matrix_frame", matrix_frame);
  Bridge.provide("get_shield_enabled", get_shield_enabled);

  canReady = CAN.begin(
    bitrateToEnum(activeBitrate)
  );

  if (canReady) {
    Monitor.println("V2X-SHIELD: CAN ready");
  } else {
    Monitor.println("V2X-SHIELD: CAN initialization failed");
  }
}

void loop() {
  pollCan();
  updateLeds();
  delay(1);
}