/*
  vcu_secoc_encrypted.ino (Zero External Crypto Dependencies)
  VCU Emulator for Qualcomm Arduino UNO Q V2X-SHIELD Hackathon
  - Uses ONLY <SPI.h> and <mcp_can.h> (Built-in standard FIPS AES-128 & RFC HMAC-SHA256)
  - 4 Virtual ECUs:
      100: Motor Controller (Motor RPM, Motor Temp) -> AES-128-CTR Encrypted + SecOC Signed
      200: BMS (SoC, Battery Temp)                   -> SecOC Signed
      300: Chassis Controller (Brake State, Speed)   -> SecOC Signed
      400: VCU Diagnostics (Brake Fault, Temp Fault) -> SecOC Signed
  - D2 to GND: Suppress ECU 200 and 300 for PoVC testing
  - D3 to GND: Local hazard (CAN ID 500)
  - D5 to GND: Disables outgoing SecOC signatures & encryption to simulate unauthenticated traffic
*/

#include <SPI.h>
#include <mcp_can.h>

#define CAN_CS_PIN    10
#define POVC_FAULT_PIN 2  // Ground to suppress ECU 200 and 300
#define TAMPER_PIN    5  // Connect D5 to GND (via ~1k resistor) to strip outgoing SecOC signatures
#define STATUS_LED_PIN 4  // External LED + resistor; D13 is SPI SCK for MCP2515
#define HAZARD_INPUT_PIN 3  // Switch/input to GND asserts hazard (INPUT_PULLUP)

MCP_CAN CAN(CAN_CS_PIN);

// 128-bit Symmetric Keys (Must match UNO Q V2X-SHIELD)
const uint8_t SECOC_PSK[16] = {
  0x56, 0x32, 0x58, 0x5F, 0x53, 0x48, 0x49, 0x45,
  0x4C, 0x44, 0x5F, 0x4B, 0x45, 0x59, 0x30, 0x31
}; // "V2X_SHIELD_KEY01"

const uint8_t AES_KEY[16] = {
  0x4D, 0x4F, 0x54, 0x4F, 0x52, 0x5F, 0x41, 0x45,
  0x53, 0x5F, 0x4B, 0x45, 0x59, 0x31, 0x32, 0x38
}; // "MOTOR_AES_KEY128"

// ============================================================================
// Minimal Standard SHA-256 & HMAC-SHA256 (PROGMEM optimized for ATmega328P)
// ============================================================================
static const uint32_t K256[64] PROGMEM = {
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

void sha256_single_block(const uint8_t *data, size_t len, uint8_t out[32]) {
  // Works for any message <= 55 bytes (fits in single 64-byte SHA-256 block)
  uint8_t block[64] = {0};
  for (size_t i = 0; i < len; i++) block[i] = data[i];
  block[len] = 0x80;
  uint32_t bitLen = (uint32_t)len * 8;
  block[60] = (bitLen >> 24) & 0xFF;
  block[61] = (bitLen >> 16) & 0xFF;
  block[62] = (bitLen >> 8) & 0xFF;
  block[63] = bitLen & 0xFF;

  uint32_t h[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  };

  uint32_t w[64];
  for (int i = 0; i < 16; i++) {
    w[i] = ((uint32_t)block[i*4] << 24) | ((uint32_t)block[i*4+1] << 16) |
           ((uint32_t)block[i*4+2] << 8) | (uint32_t)block[i*4+3];
  }
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = ROR32(w[i-15], 7) ^ ROR32(w[i-15], 18) ^ (w[i-15] >> 3);
    uint32_t s1 = ROR32(w[i-2], 17) ^ ROR32(w[i-2], 19) ^ (w[i-2] >> 10);
    w[i] = w[i-16] + s0 + w[i-7] + s1;
  }

  uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
  for (int i = 0; i < 64; i++) {
    uint32_t S1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t temp1 = hh + S1 + ch + pgm_read_dword(&K256[i]) + w[i];
    uint32_t S0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t temp2 = S0 + maj;
    hh = g; g = f; f = e; e = d + temp1;
    d = c; c = b; b = a; a = temp1 + temp2;
  }
  h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;

  for (int i = 0; i < 8; i++) {
    out[i*4]   = (h[i] >> 24) & 0xFF;
    out[i*4+1] = (h[i] >> 16) & 0xFF;
    out[i*4+2] = (h[i] >> 8) & 0xFF;
    out[i*4+3] = h[i] & 0xFF;
  }
}

// Two-block SHA-256 for 64-byte HMAC ipad/opad + <=55 byte payload
void sha256_hmac_block(const uint8_t pad[64], const uint8_t *msg, size_t msgLen, uint8_t out[32]) {
  uint32_t h[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  };

  for (int blk = 0; blk < 2; blk++) {
    uint8_t block[64] = {0};
    if (blk == 0) {
      for (int i = 0; i < 64; i++) block[i] = pad[i];
    } else {
      for (size_t i = 0; i < msgLen; i++) block[i] = msg[i];
      block[msgLen] = 0x80;
      uint32_t totalBits = (64 + (uint32_t)msgLen) * 8;
      block[60] = (totalBits >> 24) & 0xFF;
      block[61] = (totalBits >> 16) & 0xFF;
      block[62] = (totalBits >> 8) & 0xFF;
      block[63] = totalBits & 0xFF;
    }

    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
      w[i] = ((uint32_t)block[i*4] << 24) | ((uint32_t)block[i*4+1] << 16) |
             ((uint32_t)block[i*4+2] << 8) | (uint32_t)block[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
      uint32_t s0 = ROR32(w[i-15], 7) ^ ROR32(w[i-15], 18) ^ (w[i-15] >> 3);
      uint32_t s1 = ROR32(w[i-2], 17) ^ ROR32(w[i-2], 19) ^ (w[i-2] >> 10);
      w[i] = w[i-16] + s0 + w[i-7] + s1;
    }

    uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
    for (int i = 0; i < 64; i++) {
      uint32_t S1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t temp1 = hh + S1 + ch + pgm_read_dword(&K256[i]) + w[i];
      uint32_t S0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t temp2 = S0 + maj;
      hh = g; g = f; f = e; e = d + temp1;
      d = c; c = b; b = a; a = temp1 + temp2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
  }

  for (int i = 0; i < 8; i++) {
    out[i*4]   = (h[i] >> 24) & 0xFF;
    out[i*4+1] = (h[i] >> 16) & 0xFF;
    out[i*4+2] = (h[i] >> 8) & 0xFF;
    out[i*4+3] = h[i] & 0xFF;
  }
}

void hmac_sha256_16k(const uint8_t key[16], const uint8_t *msg, size_t msgLen, uint8_t mac[32]) {
  uint8_t ipad[64], opad[64], innerHash[32];
  for (int i = 0; i < 64; i++) {
    uint8_t k = (i < 16) ? key[i] : 0x00;
    ipad[i] = k ^ 0x36;
    opad[i] = k ^ 0x5C;
  }
  sha256_hmac_block(ipad, msg, msgLen, innerHash);
  sha256_hmac_block(opad, innerHash, 32, mac);
}

// ============================================================================
// Minimal Standard FIPS-197 AES-128 ECB Block Encrypt (for CTR Keystream)
// ============================================================================
static const uint8_t SBOX[256] PROGMEM = {
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

uint8_t xtime(uint8_t x) { return (x << 1) ^ (((x >> 7) & 1) * 0x1b); }

void aes128_encrypt_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
  uint8_t rk[176], s[16];
  const uint8_t rcon[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
  for (int i = 0; i < 16; i++) { rk[i] = key[i]; s[i] = in[i]; }

  for (int i = 4; i < 44; i++) {
    uint8_t t[4] = {rk[(i-1)*4], rk[(i-1)*4+1], rk[(i-1)*4+2], rk[(i-1)*4+3]};
    if (i % 4 == 0) {
      uint8_t tmp = t[0];
      t[0] = pgm_read_byte(&SBOX[t[1]]) ^ rcon[(i/4)-1];
      t[1] = pgm_read_byte(&SBOX[t[2]]);
      t[2] = pgm_read_byte(&SBOX[t[3]]);
      t[3] = pgm_read_byte(&SBOX[tmp]);
    }
    for (int j = 0; j < 4; j++) rk[i*4+j] = rk[(i-4)*4+j] ^ t[j];
  }

  for (int i = 0; i < 16; i++) s[i] ^= rk[i];
  for (int rnd = 1; rnd <= 10; rnd++) {
    for (int i = 0; i < 16; i++) s[i] = pgm_read_byte(&SBOX[s[i]]);
    uint8_t t;
    t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
    t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

    if (rnd < 10) {
      for (int c = 0; c < 4; c++) {
        int idx = c * 4;
        uint8_t a0=s[idx], a1=s[idx+1], a2=s[idx+2], a3=s[idx+3];
        uint8_t tm = a0 ^ a1 ^ a2 ^ a3;
        s[idx]   ^= tm ^ xtime(a0 ^ a1);
        s[idx+1] ^= tm ^ xtime(a1 ^ a2);
        s[idx+2] ^= tm ^ xtime(a2 ^ a3);
        s[idx+3] ^= tm ^ xtime(a3 ^ a0);
      }
    }
    for (int i = 0; i < 16; i++) s[i] ^= rk[rnd*16 + i];
  }
  for (int i = 0; i < 16; i++) out[i] = s[i];
}

// ============================================================================
// VCU Application Logic & 80+ km/h Drive Cycle
// ============================================================================
#define ID_MOTOR_CTRL  100  // 0x064 in Hex
#define ID_BMS         200  // 0x0C8 in Hex
#define ID_CHASSIS     300  // 0x12C in Hex
#define ID_VCU_DIAG    400  // 0x190 in Hex

uint8_t fv_100 = 0, fv_200 = 0, fv_300 = 0, fv_400 = 0, fv_500 = 0;

// Secure inbound commands. Each uses the same SecOC frame layout:
// bytes 0..3 = payload, byte 4 = freshness counter, bytes 5..7 = 24-bit HMAC.
#define ID_HAZARD_TX       500  // D3-to-GND hazard broadcast; payload byte 0 is 0 or 1
#define ID_HAZARD_RX       600  // Secure hazard command received from another ECU
#define ID_TRAFFIC_LIGHT_RX 700 // Secure traffic signal received from infrastructure

uint8_t lastHazardFv = 0, lastTrafficFv = 0;
bool haveHazardFv = false, haveTrafficFv = false;
bool hazardActive = false, redLightActive = false;
bool hazardInputActive = false;
bool hazardRawCandidate = false;
unsigned long hazardCandidateSince = 0;
const unsigned long HAZARD_DEBOUNCE_MS = 40;
unsigned long lastLedToggle = 0;
bool ledState = false;
const unsigned long HAZARD_BLINK_MS = 100; // 100 ms per state = 5 full flashes/second


float sim_speed_kph   = 84.0;
float sim_motor_rpm   = 6846.0;
float sim_motor_temp  = 64.5;
float sim_soc         = 94.0;
float sim_bat_temp    = 33.2;
uint8_t sim_brake     = 0;
uint8_t fault_brake   = 0;
uint8_t fault_mtemp   = 0;

unsigned long simStart = 0, last100ms = 0, last200ms = 0, last500ms = 0;

bool isSecurityEnabled() {
  return digitalRead(TAMPER_PIN) == HIGH;
}

void encryptMotorPayload(uint8_t* payload4, uint8_t fv) {
  uint8_t iv[16] = {0};
  iv[0] = (ID_MOTOR_CTRL >> 8) & 0xFF; // 0x00 (MSB of 100)
  iv[1] = ID_MOTOR_CTRL & 0xFF;        // 0x64 (LSB of 100)
  iv[2] = fv;                          // Freshness counter nonce

  uint8_t keystream[16];
  aes128_encrypt_block(AES_KEY, iv, keystream);
  for (uint8_t i = 0; i < 4; i++) {
    payload4[i] ^= keystream[i];
  }
}

void signSecOCFrame(uint16_t canId, uint8_t* frame, uint8_t &fvCounter, bool secureMode) {
  if (!secureMode) {
    frame[4] = 0x00;
    frame[5] = 0x00;
    frame[6] = 0x00;
    frame[7] = 0x00;
    return;
  }

  fvCounter++;
  frame[4] = fvCounter;

  uint8_t authMsg[7] = {
    (uint8_t)((canId >> 8) & 0xFF),
    (uint8_t)(canId & 0xFF),
    frame[0], frame[1], frame[2], frame[3], frame[4]
  };

  uint8_t mac[32];
  hmac_sha256_16k(SECOC_PSK, authMsg, 7, mac);

  frame[5] = mac[0];
  frame[6] = mac[1];
  frame[7] = mac[2];
}

bool verifySecOCFrame(uint16_t canId, const uint8_t *frame, uint8_t len,
                      uint8_t &lastFv, bool &haveLastFv) {
  if (len != 8) return false;

  uint8_t authMsg[7] = {
    (uint8_t)((canId >> 8) & 0xFF),
    (uint8_t)(canId & 0xFF),
    frame[0], frame[1], frame[2], frame[3], frame[4]
  };
  uint8_t mac[32];
  hmac_sha256_16k(SECOC_PSK, authMsg, sizeof(authMsg), mac);

  // Compare all transmitted MAC bytes. The 24-bit tag matches the existing TX format.
  uint8_t diff = (frame[5] ^ mac[0]) | (frame[6] ^ mac[1]) | (frame[7] ^ mac[2]);
  if (diff != 0) return false;

  // Accept only a forward counter step (1..127), including uint8_t wraparound.
  // This rejects duplicates and old/replayed frames while tolerating dropped CAN frames.
  if (haveLastFv) {
    uint8_t delta = (uint8_t)(frame[4] - lastFv);
    if (delta == 0 || delta >= 128) return false;
  }
  lastFv = frame[4];
  haveLastFv = true;
  return true;
}

void receiveSecureCommands() {
  while (CAN.checkReceive() == CAN_MSGAVAIL) {
    uint8_t len = 0;
    uint8_t isExtended = 0;
    uint8_t frame[8] = {0};
    unsigned long receivedCanId = 0;
    CAN.readMsgBuf(&receivedCanId, &isExtended, &len, frame);

    // These command IDs are standard 11-bit CAN IDs only.
    if (isExtended || receivedCanId > 0x7FFUL) continue;
    uint16_t canId = (uint16_t)receivedCanId;

    if (canId == ID_HAZARD_RX) {
      bool validState = (len == 8 && frame[0] <= 1 &&
                         frame[1] == 0 && frame[2] == 0 && frame[3] == 0);
      if (validState && verifySecOCFrame(canId, frame, len, lastHazardFv, haveHazardFv)) {
        hazardActive = (frame[0] == 1);
        Serial.println(hazardActive ? "Accepted secure hazard=ON" : "Accepted secure hazard=OFF");
      } else {
        Serial.println("Rejected hazard frame: bad MAC/counter/length");
      }
    } else if (canId == ID_TRAFFIC_LIGHT_RX) {
      bool validState = (len == 8 && frame[0] <= 1 &&
                         frame[1] == 0 && frame[2] == 0 && frame[3] == 0);
      if (validState && verifySecOCFrame(canId, frame, len, lastTrafficFv, haveTrafficFv)) {
        redLightActive = (frame[0] == 1);
        Serial.println(redLightActive ? "Accepted secure traffic=RED" : "Accepted secure traffic=NOT RED");
      } else {
        Serial.println("Rejected traffic frame: bad MAC/counter/length");
      }
    }
  }
}

void updateHazardInput(unsigned long now) {
  // INPUT_PULLUP means a switch/contact to GND reads LOW and asserts hazard.
  bool rawPressed = (digitalRead(HAZARD_INPUT_PIN) == LOW);
  if (rawPressed != hazardRawCandidate) {
    hazardRawCandidate = rawPressed;
    hazardCandidateSince = now;
  }
  if (rawPressed != hazardInputActive &&
      now - hazardCandidateSince >= HAZARD_DEBOUNCE_MS) {
    hazardInputActive = rawPressed;
    Serial.println(hazardInputActive ? "D3 hazard input asserted" : "D3 hazard input cleared");
  }
}

void updateStatusLed(unsigned long now) {
  // Local D3 hazard and a validated remote hazard both blink the status LED.
  // Hazard takes priority over red-light status so the urgent condition is visible.
  if (hazardActive || hazardInputActive) {
    if (now - lastLedToggle >= HAZARD_BLINK_MS) {
      lastLedToggle = now;
      ledState = !ledState;
      digitalWrite(STATUS_LED_PIN, ledState ? HIGH : LOW);
    }
  } else {
    ledState = redLightActive;
    digitalWrite(STATUS_LED_PIN, redLightActive ? HIGH : LOW);
  }
}

void updateDriveCycle(unsigned long now) {
  if (simStart == 0) simStart = now;
  float t = (now - simStart) / 1000.0;

  // Highway cruising between 82 km/h and 98 km/h
  sim_speed_kph = 89.0 + 7.0 * sin(t * 0.30) + 2.0 * cos(t * 0.95);

  // Brief brake tap every 22 seconds
  int cycleSec = ((int)t) % 22;
  if (cycleSec >= 16 && cycleSec <= 18) {
    sim_brake = 1;
    sim_speed_kph -= 6.5;
  } else {
    sim_brake = 0;
  }

  sim_motor_rpm  = sim_speed_kph * 81.5;
  sim_motor_temp = 65.0 + 1.6 * sin(t * 0.04);
  sim_bat_temp   = 33.4 + 0.6 * sin(t * 0.025);

  sim_soc -= 0.004;
  if (sim_soc < 20.0) sim_soc = 94.0;
}

void setup() {
  Serial.begin(115200);
  pinMode(POVC_FAULT_PIN, INPUT_PULLUP);
  pinMode(TAMPER_PIN, INPUT_PULLUP);
  pinMode(STATUS_LED_PIN, OUTPUT);
  digitalWrite(STATUS_LED_PIN, LOW);
  pinMode(HAZARD_INPUT_PIN, INPUT_PULLUP);
  hazardRawCandidate = (digitalRead(HAZARD_INPUT_PIN) == LOW);
  hazardInputActive = hazardRawCandidate;
  hazardCandidateSince = millis();

  if (CAN.begin(MCP_ANY, CAN_500KBPS, MCP_8MHZ) == CAN_OK) {
    Serial.println("MCP2515 Initialized at 500 kbps");
  } else {
    Serial.println("MCP2515 init fail");
  }
  CAN.setMode(MCP_NORMAL);

  Serial.println("VCU 4-ECU SecOC + AES-128 Highway Emulator Ready.");
}

void loop() {
  unsigned long now = millis();
  receiveSecureCommands();
  updateHazardInput(now);
  updateStatusLed(now);
  bool secureMode = isSecurityEnabled();
  const bool povcFault = digitalRead(POVC_FAULT_PIN) == LOW;
  static bool previousPovcFault = false;
  if (povcFault != previousPovcFault) {
    Serial.println(povcFault ? "PoVC fault ON: ECU 200/300 suppressed" : "PoVC fault OFF: all ECUs enabled");
    previousPovcFault = povcFault;
  }

  if (now - last100ms >= 100) {
    last100ms = now;
    updateDriveCycle(now);

    // --- ECU 1: ID 0100 Motor Controller (AES-128 Encrypted + SecOC Signed) ---
    uint8_t msg100[8] = {0};
    uint16_t rpmRaw   = (uint16_t)round(sim_motor_rpm);
    uint16_t mTempRaw = (uint16_t)round(sim_motor_temp * 10.0);
    msg100[0] = (rpmRaw >> 8) & 0xFF;
    msg100[1] = rpmRaw & 0xFF;
    msg100[2] = (mTempRaw >> 8) & 0xFF;
    msg100[3] = mTempRaw & 0xFF;

    if (secureMode) {
      uint8_t nextFv = fv_100 + 1;
      encryptMotorPayload(msg100, nextFv);
    }
    signSecOCFrame(ID_MOTOR_CTRL, msg100, fv_100, secureMode);
    CAN.sendMsgBuf(ID_MOTOR_CTRL, 0, 8, msg100);

    if (!povcFault) {
      // --- ECU 3: ID 0x300 Chassis Controller (SecOC Signed) ---
      uint8_t msg300[8] = {0};
      uint16_t spdRaw = (uint16_t)round(sim_speed_kph * 100.0);
      msg300[0] = sim_brake;
      msg300[1] = 0x00;
      msg300[2] = (spdRaw >> 8) & 0xFF;
      msg300[3] = spdRaw & 0xFF;
      signSecOCFrame(ID_CHASSIS, msg300, fv_300, secureMode);
      CAN.sendMsgBuf(ID_CHASSIS, 0, 8, msg300);
    }

    // --- V2X hazard command: ID 0x1F4, transmitted every 100 ms ---
    // D3 connected to GND => byte 0 = 1; released => byte 0 = 0.
    uint8_t msg500[8] = {0};
    msg500[0] = hazardInputActive ? 1 : 0;
    signSecOCFrame(ID_HAZARD_TX, msg500, fv_500, secureMode);
    CAN.sendMsgBuf(ID_HAZARD_TX, 0, 8, msg500);
  }

  if (now - last200ms >= 200) {
    last200ms = now;
    if (!povcFault) {
      // --- ECU 2: ID 0x200 BMS (SecOC Signed) ---
      uint8_t msg200[8] = {0};
      uint16_t socRaw   = (uint16_t)round(sim_soc * 100.0);
      uint16_t bTempRaw = (uint16_t)round(sim_bat_temp * 10.0);
      msg200[0] = (socRaw >> 8) & 0xFF;
      msg200[1] = socRaw & 0xFF;
      msg200[2] = (bTempRaw >> 8) & 0xFF;
      msg200[3] = bTempRaw & 0xFF;
      signSecOCFrame(ID_BMS, msg200, fv_200, secureMode);
      CAN.sendMsgBuf(ID_BMS, 0, 8, msg200);
    }
  }

  if (now - last500ms >= 500) {
    last500ms = now;
    // --- ECU 4: ID 400 VCU Diagnostics (SecOC Signed) ---
    uint8_t msg400[8] = {0};
    msg400[0] = fault_brake;
    msg400[1] = fault_mtemp;
    msg400[2] = secureMode ? 0x01 : 0x00;
    msg400[3] = 0x00;
    signSecOCFrame(ID_VCU_DIAG, msg400, fv_400, secureMode);
    CAN.sendMsgBuf(ID_VCU_DIAG, 0, 8, msg400);
  }

  if (Serial.available()) {
    String line = Serial.readStringUntil('\n');
    line.trim();
    if (line.startsWith("s ")) {
      float newKph = line.substring(2).toFloat();
      if (newKph > 0.1) sim_speed_kph = newKph;
    } else if (line.startsWith("f ")) {
      int f = line.substring(2).toInt();
      fault_brake = (f == 1) ? 1 : 0;
      fault_mtemp = (f == 2) ? 1 : 0;
    }
  }
}
