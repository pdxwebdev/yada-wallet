#include <Arduino.h>
#include <Bitcoin.h>          // https://github.com/micro-bitcoin/uBitcoin
#include <Networks.h>         // Part of the Bitcoin library
#include <Preferences.h>      // Built-in ESP32 library
#include <QRCodeGenerator.h>  // https://github.com/Tomstark/QRCodeGenerator
#include "pq_wallet.h"
#include "bip39_wordlist.h"   // Needs to be included (Make sure this file exists in your project)
#include <BigNumber.h>        // https://github.com/nickgammon/BigNumber download and load the zip file as a library
#include <mbedtls/sha256.h>
#include "secp256k1.h"
secp256k1_context* secp = nullptr;  // ← ADD THIS
#include <vector>
#include "bech32.h"
#include <esp_system.h>
#include <esp_sleep.h>
#include "esp_heap_caps.h"
#include <stdint.h>        // For uint32_t
#include <arpa/inet.h>     // For ntohl (Network to Host Long for endianness handling)
#include <string.h>        // For memcpy
#include <keccak.h>
#include <bech32.h>  // You need this! From: https://github.com/sipa/bech32 (ref/bech32.h + bech32.cpp)
#include <Hash.h>  // For hash160() utility

// --- TFT & Touch Libraries ---
#include <SPI.h>
#include <TFT_eSPI.h>         // Use TFT_eSPI library
#include <XPT2046_Touchscreen.h> // Touch screen library
// --- Pin Definitions ---  
#ifndef TFT_BL
  #define TFT_BL 21
#endif
#ifndef TFT_BACKLIGHT_ON
  #define TFT_BACKLIGHT_ON HIGH
#endif
#define TOUCH_CS   33
#define TOUCH_IRQ  36
#define TOUCH_SCK  25
#define TOUCH_MISO 39
#define TOUCH_MOSI 32

// --- Display & Touch Setup ---
TFT_eSPI tft = TFT_eSPI();
SPIClass touchSPI(VSPI);
XPT2046_Touchscreen ts(TOUCH_CS, TOUCH_IRQ);

// --- On-Screen Buttons ---
#define MAX_BUTTONS 10
TFT_eSPI_Button buttons[MAX_BUTTONS];
#define BUTTON_H 50 // Increased Height
#define BUTTON_W 100
#define SECRET_BUTTON_SIZE 35
#define BUTTON_SPACING_X 10
#define BUTTON_SPACING_Y 10
#define SPLIT_BUTTON_W 50

// Define button IDs (Based on HORIZONTAL layout + Secret + Jump)
#define BTN_LEFT   0 // Cycle/Back/Prev/OK (Bottom Left drawn -> Touch X=65, Y=205)
#define BTN_RIGHT  1 // Next/Confirm (Bottom Right drawn -> Touch X=35, Y=45)
#define BTN_SECRET 2 // Show Secret Mnemonic (Top Right Drawn -> Touch X=300, Y=20)
#define BTN_JUMP   3 // Jump to Rotation Index (Top Right, below Secret -> New Touch Coordinates)
#define BTN_OK     0
#define BTN_BACK   0
#define BTN_CYCLE  0
#define BTN_NEXT   1
#define BTN_CONFIRM 1
#define BTN_DECREMENT 4
#define BTN_INCREMENT 5
#define BTN_CHARSET 6
#define BTN_SOLO   4   // New button ID
#define BTN_PASSWORD_NEXT 7 // Separate "Nxt" button on the password screen (BTN_RIGHT/BTN_CONFIRM are the same slot)
#define BTN_CHAIN 8 // Chain button on the QR screen (back to Blockchain Selection)
#define BTN_WAKEPIN 9 // Wake PIN setup button on the QR screen

TaskHandle_t cryptoTaskHandle = NULL;

void cryptoTask(void *pvParameters) {
    for (;;) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);  // wait for notification
        
        // Your existing Taproot code goes here
        // ... (the whole getTaprootAddress logic)
        // At the end, set a global String result and notify main task
    }
}

// --- Blockchain Configuration ---
const Network BSCNetwork = {
  0x01,  // name (uint8_t, placeholder for BSC)
  0x00,  // p2pkh (unused for BSC)
  0x00,  // p2sh (unused for BSC)
  0x80   // wif (unused for BSC)
};

struct BlockchainConfig {
  const char* name; // Display name (e.g., "YadaCoin", "BSC")
  uint32_t derivationIndex; // Hardened index (e.g., 0' for YadaCoin, 1' for BSC)
  const Network* network; // Network parameters for address generation
  bool pqMode; // Use the post-quantum ML-DSA wallet flow
};

BlockchainConfig blockchains[] = {
  {"YadaCoin Secp", 0, &Mainnet, false}, // YadaCoin uses Bitcoin-style Mainnet
  {"BSC", 1, &Mainnet, false},   // BSC with custom network
  {"Bitcoin",  86, &Mainnet, false},      // BIP86: m/86'/0'/0' → bech32 bc1
  {"Base", 2, &Mainnet, false},   // Base, same keccak address as BSC
  {"YadaCoin PQ", 0, &Mainnet, true}
};

const int NUM_BLOCKCHAINS = sizeof(blockchains) / sizeof(blockchains[0]);
int selectedBlockchainIndex = 0; // Default to YadaCoin
const char* BLOCKCHAIN_INDEX_KEY = "blockchain_idx"; // Preferences key for blockchain index
HDPrivateKey cachedParentKey; // Cache the parent key at currentRotationIndex
int cachedRotationIndex = -1; // Track the rotation index of cachedParentKey
HDPrivateKey cachedPrevParentKey; // Cache the key for rotation n-1
int cachedPrevRotationIndex = -1; // Track the rotation index of cachedPrevParentKey
HDPrivateKey prevPrevParentKey; // Cache the key for rotation n-1

// --- Preferences ---
Preferences prefs;
const char* PREFS_NAMESPACE = "yada-wallet";
const char* MNEMONIC_KEY = "mnemonic";
const char* PROVISIONED_KEY = "provisioned";
const char* ROTATION_INDEX_KEY = "rotation_idx";
const char* CHAINCODE_KEY = "chaincode";

// --- Button State ---
bool buttonLeftTriggered = false;
bool buttonRightTriggered = false;
bool buttonSecretTriggered = false;
bool buttonJumpTriggered = false;
bool buttonDecrementTriggered = false;
bool buttonIncrementTriggered = false;
bool buttonConfirmTriggered = false;
bool buttonCharsetTriggered = false;
bool buttonSoloTriggered = false;
bool buttonChainTriggered = false;
bool buttonWakePinTriggered = false;
bool buttonPrevTriggered = false;

unsigned long touchHoldStartTime = 0;
bool touchIsBeingHeld = false;
bool soloMode = false;  
int pqFrameIndex = 0;
int pqKeyRotation = -1;
bool pqKeyPrepared = false;
unsigned long pqLastAutoAdvanceMs = 0;

// --- State Variables ---
enum AppState {
  STATE_BLOCKCHAIN_SELECTION, // New state for selecting blockchain
  STATE_WALLET_TYPE_SELECTION,
  STATE_INITIALIZING,
  STATE_SHOW_GENERATED_MNEMONIC,
  STATE_PASSWORD_ENTRY,
  STATE_WALLET_VIEW,
  STATE_SHOW_SECRET_MNEMONIC,
  STATE_ERROR,
  STATE_JUMP_ENTRY,
  STATE_MNEMONIC_IMPORT,
  STATE_WAKE_UNLOCK,
  STATE_WAKE_SETUP
};
AppState currentState = STATE_BLOCKCHAIN_SELECTION; // Start with blockchain selection

// --- Screen Sleep ---
const unsigned long SLEEP_TIMEOUT_MS = 30000; // idle time before backlight off
unsigned long lastActivityMs = 0;
bool screenAsleep = false;
AppState stateBeforeSleep = STATE_WALLET_VIEW;
bool forceRedraw = false;

void enterSleep() {
  digitalWrite(TFT_BL, !TFT_BACKLIGHT_ON);
  if (currentState != STATE_WAKE_UNLOCK) {
    stateBeforeSleep = currentState;
  }
  screenAsleep = true;
}

void bytesToHex(const uint8_t* bytes, size_t len, char* out) {
  const char* hexd = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    out[i * 2] = hexd[bytes[i] >> 4];
    out[i * 2 + 1] = hexd[bytes[i] & 0x0F];
  }
  out[len * 2] = '\0';
}

void hashWakePin(const char* pin, const char* saltHex, char* outHex64) {
  uint8_t salt[16];
  hexToBytes(String(saltHex), salt, sizeof(salt));
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, salt, sizeof(salt));
  mbedtls_sha256_update(&ctx, (const uint8_t*)pin, strlen(pin));
  uint8_t hash[32];
  mbedtls_sha256_finish(&ctx, hash);
  mbedtls_sha256_free(&ctx);
  bytesToHex(hash, sizeof(hash), outHex64);
}

// --- Wake PIN (locks screen after sleep) ---
const int WAKE_PIN_LEN = 6;
const size_t WAKE_SALT_LEN = 16;
const char* WAKE_SALT_KEY = "WAKE_PIN_SALT";
const char* WAKE_HASH_KEY = "WAKE_PIN_HASH";
const char* WAKE_FAILS_KEY = "WAKE_FAILS";
const int WAKE_MAX_ATTEMPTS = 3;
bool wakePinConfigured = false;
char wakeBuffer[WAKE_PIN_LEN + 1];
char wakeSetupFirst[WAKE_PIN_LEN + 1];
int wakeDigitIndex = 0;
int wakeCurrentDigit = 0;
bool wakeSetupConfirming = false;
int wakeFailCount = 0;

bool loadWakeFailCount() {
  if (!prefs.begin(PREFS_NAMESPACE, true)) return false;
  wakeFailCount = prefs.getUChar(WAKE_FAILS_KEY, 0);
  prefs.end();
  return true;
}

void storeWakeFailCount(int n) {
  wakeFailCount = n;
  if (!prefs.begin(PREFS_NAMESPACE, false)) return;
  prefs.putUChar(WAKE_FAILS_KEY, (uint8_t)n);
  prefs.end();
}

bool isWakePinConfigured() {
  if (!prefs.begin(PREFS_NAMESPACE, true)) return false;
  bool ok = prefs.isKey(WAKE_HASH_KEY) && prefs.isKey(WAKE_SALT_KEY);
  prefs.end();
  return ok;
}

bool saveWakePin(const char* pin) {
  uint8_t salt[WAKE_SALT_LEN];
  esp_fill_random(salt, sizeof(salt));
  char saltHex[WAKE_SALT_LEN * 2 + 1];
  bytesToHex(salt, sizeof(salt), saltHex);
  char hashHex[65];
  hashWakePin(pin, saltHex, hashHex);
  if (!prefs.begin(PREFS_NAMESPACE, false)) return false;
  bool ok = prefs.putString(WAKE_SALT_KEY, saltHex) && prefs.putString(WAKE_HASH_KEY, hashHex);
  prefs.remove(WAKE_FAILS_KEY);
  prefs.end();
  if (ok) {
    wakePinConfigured = true;
    wakeFailCount = 0;
  }
  return ok;
}

bool verifyWakePin(const char* pin) {
  if (!prefs.begin(PREFS_NAMESPACE, true)) return false;
  String saltHex = prefs.getString(WAKE_SALT_KEY, "");
  String expected = prefs.getString(WAKE_HASH_KEY, "");
  prefs.end();
  if (saltHex.length() != WAKE_SALT_LEN * 2 || expected.length() != 64) return false;
  char hashHex[65];
  hashWakePin(pin, saltHex.c_str(), hashHex);
  return expected.equals(String(hashHex));
}


void resetWakeEntry() {
  memset(wakeBuffer, 0, sizeof(wakeBuffer));
  wakeDigitIndex = 0;
  wakeCurrentDigit = 0;
}

void startWakeSetup() {
  memset(wakeSetupFirst, 0, sizeof(wakeSetupFirst));
  wakeSetupConfirming = false;
  resetWakeEntry();
  currentState = STATE_WAKE_SETUP;
}

void showWakePinScreen(const char* title, const char* subtitle) {
  tft.fillScreen(TFT_DARKCYAN);
  tft.setTextColor(TFT_WHITE, TFT_DARKCYAN);
  tft.setTextDatum(MC_DATUM);
  tft.setTextSize(2);
  tft.drawString(title, tft.width() / 2, 26);
  if (subtitle && subtitle[0]) {
    tft.setTextSize(1);
    tft.drawString(subtitle, tft.width() / 2, 52);
  }
  int digitBoxSize = 34;
  int spacing = 10;
  int totalW = WAKE_PIN_LEN * digitBoxSize + (WAKE_PIN_LEN - 1) * spacing;
  int startX = (tft.width() - totalW) / 2;
  int digitY = 70;
  tft.setTextSize(2);
  for (int i = 0; i < WAKE_PIN_LEN; i++) {
    int currentX = startX + i * (digitBoxSize + spacing);
    uint16_t boxColor = (i == wakeDigitIndex) ? TFT_YELLOW : TFT_WHITE;
    tft.drawRect(currentX, digitY, digitBoxSize, digitBoxSize, boxColor);
    char displayChar;
    if (i < wakeDigitIndex) {
      displayChar = '*';
    } else if (i == wakeDigitIndex) {
      displayChar = '0' + wakeCurrentDigit;
    } else {
      displayChar = '_';
    }
    char tempStr[2] = {displayChar, '\0'};
    tft.drawString(tempStr, currentX + digitBoxSize / 2, digitY + digitBoxSize / 2 + 2);
  }
  const int wideBtnW = 80;
  const int editRowY = 130;
  const int navRowY = 195;
  buttons[BTN_DECREMENT].initButton(&tft, 70, editRowY, wideBtnW, BUTTON_H, TFT_WHITE, TFT_BLUE, TFT_BLACK, "<", 2);
  buttons[BTN_DECREMENT].drawButton();
  tft.setTextSize(2);
  tft.setTextColor(TFT_WHITE, TFT_DARKCYAN);
  tft.drawString("0-9", 160, editRowY);
  buttons[BTN_INCREMENT].initButton(&tft, 250, editRowY, wideBtnW, BUTTON_H, TFT_WHITE, TFT_BLUE, TFT_BLACK, ">", 2);
  buttons[BTN_INCREMENT].drawButton();
  buttons[BTN_LEFT].initButton(&tft, 60, navRowY, wideBtnW, BUTTON_H, TFT_WHITE, TFT_BLUE, TFT_BLACK, "Prv", 2);
  buttons[BTN_LEFT].drawButton();
  buttons[BTN_PASSWORD_NEXT].initButton(&tft, 160, navRowY, wideBtnW, BUTTON_H, TFT_WHITE, TFT_GREEN, TFT_BLACK, "Nxt", 2);
  buttons[BTN_PASSWORD_NEXT].drawButton();
  buttons[BTN_CONFIRM].initButton(&tft, 260, navRowY, wideBtnW, BUTTON_H, TFT_WHITE, TFT_GREEN, TFT_BLACK, "OK", 2);
  buttons[BTN_CONFIRM].drawButton();
}


// Provisioned flag
bool provisioned = false;

// Wallet type selection
bool newWalletMode = true;

// --- Jump Entry State ---
const int JUMP_INDEX_LENGTH = 4; // For MAX_ROTATION_INDEX=1000
char jumpIndex[JUMP_INDEX_LENGTH + 1]; // To store digits 0-9
int currentJumpDigitIndex = 0;
int currentJumpDigitValue = 0;

// --- Password Entry State ---
const uint32_t MODULO_2_31 = 2147483647; // 2^31
const int PIN_LENGTH = 10;
char password[PIN_LENGTH + 1];
int currentDigitIndex = 0;
enum CharsetMode { MODE_NUMBERS, MODE_LOWER, MODE_UPPER, MODE_SPECIAL, NUM_MODES };
CharsetMode currentCharsetMode = MODE_NUMBERS;
const char* charsetModes[NUM_MODES] = {
  "0123456789",
  "abcdefghijklmnopqrstuvwxyz",
  "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  "!@#$%^&*()<>?:\"';[]\\{}|`~_+-="
};
const int modeSizes[NUM_MODES] = {10, 26, 26, 29};
const char* modeLabels[NUM_MODES] = {"123", "a", "A", "@"};
int currentCharIndex = 0;
bool passwordConfirmed = false;

// --- Mnemonic Import State ---
const int NUM_WORDS = 12;
uint16_t wordIndices[NUM_WORDS];
char currentWordBuffer[9]; // Max BIP39 word length 8 + null
int currentWordIndex = 0;
int cursorPos = 0;

// --- Wallet View State ---
int currentRotationIndex = 0;
const int MAX_ROTATION_INDEX = 1000; // Max address index
String errorMessage = "";
String generatedMnemonic = "";
String loadedMnemonic = "";
HDPrivateKey hdWalletKey; // Stores derived key
String baseWalletPath;    // Stores derivation path

const char* alphabet = "abcdefghijklmnopqrstuvwxyz";

int getLetterIndex(char c) {
  if (c >= 'a' && c <= 'z') return c - 'a';
  return -1;
}

char getNextLetter(char c) {
  int idx = getLetterIndex(c);
  if (idx < 0) return 'a';
  idx = (idx + 1) % 26;
  return alphabet[idx];
}

bool isValidWord(const char* wordStr, uint16_t& index) {
  if (strlen(wordStr) < 3 || strlen(wordStr) > 8) return false;
  for (uint16_t i = 0; i < 2048; i++) {
    if (strcmp(wordStr, wordlist[i]) == 0) {
      index = i;
      return true;
    }
  }
  return false;
}

bool hexStringToBytes(const String& hex, uint8_t* out, size_t expectedLen) {
    if (hex.length() != expectedLen * 2) return false;
    for (size_t i = 0; i < expectedLen; i++) {
        String byteStr = hex.substring(i*2, i*2+2);
        out[i] = (uint8_t) strtoul(byteStr.c_str(), nullptr, 16);
    }
    return true;
}

String keccak256Address(const PublicKey& key, unsigned char* output) {
    uint8_t input[64];
    String keyHex = key.toString(); // Should return uncompressed key
    // Serial.print("Public Key: ");
    // Serial.println(keyHex);
    // Serial.print("Public Key Length: ");
    // Serial.println(keyHex.length());
    
    // Validate uncompressed key (130 chars, starts with "04")
    if (keyHex.length() != 130 || keyHex.substring(0, 2) != "04") {
        // Serial.println("E: Invalid public key format or length (expected 130 chars, starting with 04)");
        memset(output, 0, 32);
        return "";
    }
    
    // Convert hex to bytes, skipping "04" prefix
    for (size_t i = 0; i < 64; i++) {
        String byteStr = keyHex.substring(2 + i * 2, 4 + i * 2);
        input[i] = (uint8_t)strtol(byteStr.c_str(), nullptr, 16);
        if (i < 4 || i >= 60) {
            // Serial.printf("Input Byte %d: %02x\n", i, input[i]);
        }
    }
    
    // Compute Keccak-256 hash
    // Serial.print("Heap Before Keccak: ");
    // Serial.println(heap_caps_get_free_size(MALLOC_CAP_DEFAULT));
    Keccak keccak(Keccak::Keccak256);
    keccak.add(input, 64);
    std::string hash = keccak.getHash();
    
    // Serial.print("Keccak-256 Hash: ");
    // Serial.println(hash.c_str());
    // Serial.print("Hash Length: ");
    // Serial.println(hash.length());
    
    if (hash.length() != 64) {
        // Serial.println("E: Invalid Keccak-256 hash length");
        memset(output, 0, 32);
        return "";
    }
    
    // Copy the full 32-byte hash to output (for compatibility)
    for (size_t i = 0; i < 32; i++) {
        std::string hexByte = hash.substr(i * 2, 2);
        output[i] = (uint8_t)strtol(hexByte.c_str(), nullptr, 16);
        if (i >= 12 && i < 16) {
            // Serial.printf("Output Byte %d: %02x\n", i, output[i]);
        }
    }
    
    // Generate the lowercase address (last 20 bytes)
    String lowercaseAddress = bytesToHex(output + 12, 20);
    // Serial.println("Lowercase Address: " + lowercaseAddress);
    
    // Compute Keccak-256 hash of the lowercase address for EIP-55 checksum
    Keccak keccakAddr(Keccak::Keccak256);
    keccakAddr.add((const uint8_t*)lowercaseAddress.c_str(), lowercaseAddress.length());
    std::string addrHash = keccakAddr.getHash();
    
    // Serial.print("Address Keccak-256 Hash: ");
    // Serial.println(addrHash.c_str());
    
    if (addrHash.length() != 64) {
        // Serial.println("E: Invalid address Keccak-256 hash length");
        memset(output, 0, 32);
        return "";
    }
    
    // Apply EIP-55 checksum
    String checksumAddress = "0x";
    checksumAddress.reserve(42); // "0x" + 40 hex chars
    for (size_t i = 0; i < lowercaseAddress.length(); i++) {
        char c = lowercaseAddress[i];
        int hashNibble = hexCharToDec(addrHash[i]);
        if (hashNibble < 0) {
            // Serial.println("E: Invalid character in address hash");
            memset(output, 0, 32);
            return "";
        }
        if (hashNibble >= 8 && c >= 'a' && c <= 'f') {
            c = c - 'a' + 'A';
        }
        checksumAddress += c;
    }
    
    // Serial.println("Checksummed Address: " + checksumAddress);
    
    // Serial.print("Heap After Keccak: ");
    // Serial.println(heap_caps_get_free_size(MALLOC_CAP_DEFAULT));
    
    return checksumAddress;
}

// Tagged hash: SHA256(SHA256(tag)||SHA256(tag)||data)
void taggedHash(const uint8_t* tag, size_t tagLen, const uint8_t* data, size_t dataLen, uint8_t out[32]) {
  uint8_t tagHash[32];
  mbedtls_sha256_context ctx;

  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, tag, tagLen);
  mbedtls_sha256_finish(&ctx, tagHash);
  mbedtls_sha256_free(&ctx);

  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, tagHash, 32);
  mbedtls_sha256_update(&ctx, tagHash, 32);
  mbedtls_sha256_update(&ctx, data, dataLen);
  mbedtls_sha256_finish(&ctx, out);
  mbedtls_sha256_free(&ctx);
}

// Convert 8-bit bytes to 5-bit words for Bech32m
std::vector<uint8_t> convertBits(const uint8_t* data, size_t len, int fromBits, int toBits, bool pad) {
    std::vector<uint8_t> ret;
    int acc = 0, bits = 0;
    int maxv = (1 << toBits) - 1;
    for (size_t i = 0; i < len; i++) {
        acc = (acc << fromBits) | data[i];
        bits += fromBits;
        while (bits >= toBits) {
            bits -= toBits;
            ret.push_back((acc >> bits) & maxv);
        }
    }
    if (pad && bits > 0) ret.push_back((acc << (toBits - bits)) & maxv);
    return ret;
}

void printHex(const char* label, const uint8_t* data, size_t len) {
  // Serial.print(label);
  // for (size_t i = 0; i < len; i++) {
  //   if (data[i] < 0x10) Serial.print('0');
  //   Serial.print(data[i], HEX);
  // }
  // Serial.println();
}

// Full Taproot address derivation (key-path-only)
String getTaprootAddress(const HDPrivateKey& hdKey) {
    // 1. Get compressed pubkey (33 bytes)
    PublicKey fullPub = hdKey.publicKey();
    String pubHex = fullPub.toString();

    uint8_t compressed[33];
    for (int i = 0; i < 33; i++) {
        compressed[i] = (uint8_t)strtoul(pubHex.substring(i*2, i*2+2).c_str(), nullptr, 16);
    }

    // 2. Force even Y coordinate (BIP-341 requirement)
    if (compressed[0] == 0x03) {
        uint8_t secret[32];
        hdKey.getSecret(secret);
        secp256k1_ec_privkey_negate(secp, secret);
        PrivateKey negated(secret);
        fullPub = negated.publicKey();
        pubHex = fullPub.toString();
        for (int i = 0; i < 33; i++) {
            compressed[i] = (uint8_t)strtoul(pubHex.substring(i*2, i*2+2).c_str(), nullptr, 16);
        }
    }

    // 3. Extract raw x-only 32-byte key — THIS IS THE FINAL OUTPUT KEY
    uint8_t xonly[32];
    memcpy(xonly, compressed + 1, 32);

    printHex("Untweaked x-only key: ", xonly, 32);

    // 4. Build witness program: just the 32-byte x-only key
    uint8_t program[32];
    memcpy(program, xonly, 32);

    // 5. Convert 8→5 bits for Bech32m
    std::vector<uint8_t> words = convertBits(program, 32, 8, 5, true);  // ← fixed: pass pointer + length

    // 6. Prepend witness version 1
    words.insert(words.begin(), 1);

    // 7. Encode Bech32m
    std::string addr = bech32::encode("bc", words, bech32::Encoding::BECH32M);

    Serial.print("Pure untweaked Taproot address: ");
    Serial.println(addr.c_str());

    return String(addr.c_str());
}

bool validateMnemonic(const String& mnemonic) {
  if (mnemonic.length() < 10) return false;
  String tM = mnemonic + " ";
  int wordCount = 0;
  String words[12];
  int pos = 0;
  for (int i = 0; i < tM.length(); i++) {
    if (tM.charAt(i) == ' ') {
      if (pos < i) {
        words[wordCount] = tM.substring(pos, i);
        wordCount++;
      }
      pos = i + 1;
    }
  }
  if (wordCount != 12) return false;

  uint16_t indices[12];
  for (int i = 0; i < 12; i++) {
    indices[i] = 65535; // Invalid
    for (int j = 0; j < 2048; j++) {
      if (words[i] == wordlist[j]) {
        indices[i] = j;
        break;
      }
    }
    if (indices[i] == 65535) return false;
  }

  // Pack bits
  uint8_t entropy[16];
  memset(entropy, 0, 16);
  uint8_t cs = 0;
  int bitCount = 0;
  int byteIdx = 0;
  int csBitPos = 0;
  for (int w = 0; w < 12; w++) {
    uint16_t idx = indices[w];
    for (int b = 10; b >= 0; b--) {
      uint8_t bitVal = (idx >> b) & 1;
      if (bitCount < 128) {
        int bitInByte = bitCount % 8;
        if (bitVal) {
          entropy[byteIdx] |= (1 << (7 - bitInByte));
        }
        bitCount++;
        if (bitCount % 8 == 0) byteIdx++;
      } else {
        if (bitVal) {
          cs |= (1 << (3 - csBitPos));
        }
        csBitPos++;
      }
    }
  }

  // Compute checksum
  uint8_t hash[32];
  if (!sha256Raw(entropy, 16, hash)) return false;
  uint8_t expectedCs = hash[0] >> 4;

  return expectedCs == cs;
}

// ========================================
// Crypto & Utility Functions
// ========================================
String sha256Hex(const uint8_t* data, size_t len) {
  uint8_t h[32];
  mbedtls_sha256_context c;
  mbedtls_sha256_init(&c);
  mbedtls_sha256_starts(&c, 0);
  mbedtls_sha256_update(&c, data, len);
  mbedtls_sha256_finish(&c, h);
  mbedtls_sha256_free(&c);
  String s = "";
  s.reserve(64);
  for (int i = 0; i < 32; i++) {
    if (h[i] < 0x10) s += "0";
    s += String(h[i], HEX);
  }
  return s;
}

String hashPublicKey(const PublicKey& pk) {
  String h = pk.toString();
  if (h.length() == 0) return "Hashing Error";
  // if (h.length() != 66 && h.length() != 130) Serial.printf("W: Bad Pk len: %d\n", h.length());
  size_t l = h.length() / 2;
  if (l == 0) return "Hashing Error";
  uint8_t* b = (uint8_t*)malloc(l);
  if (!b) return "Hashing Error";
  for (size_t i = 0; i < l; i++) {
    unsigned int v;
    if ((i * 2 + 1) >= h.length() || sscanf(h.substring(i * 2, i * 2 + 2).c_str(), "%x", &v) != 1) {
      free(b);
      return "Hashing Error";
    }
    b[i] = (uint8_t)v;
  }
  String r = sha256Hex(b, l);
  free(b);
  return r;
}

bool sha256Raw(const uint8_t* d, size_t l, uint8_t o[32]) {
  mbedtls_sha256_context c;
  mbedtls_sha256_init(&c);
  if (mbedtls_sha256_starts(&c, 0) != 0) {
    mbedtls_sha256_free(&c);
    return false;
  }
  if (mbedtls_sha256_update(&c, d, l) != 0) {
    mbedtls_sha256_free(&c);
    return false;
  }
  if (mbedtls_sha256_finish(&c, o) != 0) {
    mbedtls_sha256_free(&c);
    return false;
  }
  mbedtls_sha256_free(&c);
  return true;
}

String bytesToHex(const uint8_t* b, size_t l) {
  String s = "";
  s.reserve(l * 2);
  for (size_t i = 0; i < l; i++) {
    if (b[i] < 0x10) s += "0";
    s += String(b[i], HEX);
  }
  return s;
}

int hexCharToDec(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return 10 + c - 'A';
  if (c >= 'a' && c <= 'f') return 10 + c - 'a';
  return -1;
}

BigNumber hexToBigNumber(const char* hex) {
  BigNumber result = 0;
  for (const char* p = hex; *p != '\0'; ++p) {
    int digit = hexCharToDec(*p);
    if (digit < 0) continue;
    result *= 16;
    result += digit;
  }
  return result;
}

void computeFingerprint(const PublicKey& pubKey, uint8_t fingerprint[4]) {
    String pubKeyStr = pubKey.toString();
    uint8_t pubKeyBytes[65];
    hexToBytes(pubKeyStr, pubKeyBytes, pubKeyStr.length() / 2);
    uint8_t hash[32];
    sha256Raw(pubKeyBytes, pubKeyStr.length() / 2, hash);
    memcpy(fingerprint, hash, 4);
}


uint32_t deriveIndex(String factor, int level) {
  BigNumber::begin();
  String combined = factor + String(level);
  unsigned char hash[32];
  mbedtls_sha256((const unsigned char*)combined.c_str(), combined.length(), hash, 0);
  char hex[65];
  for (int i = 0; i < 32; i++) {
    sprintf(&hex[i * 2], "%02x", hash[i]);
  }
  // Serial.print("SHA256 hash: ");
  // Serial.println(hex);
  BigNumber bigNumber = hexToBigNumber(hex);
  // Serial.print("bigNumber: ");
  // Serial.println(bigNumber);
  BigNumber modulo(MODULO_2_31);
  BigNumber remainder = bigNumber % modulo;
  // Serial.print("deriveIndex index: ");
  // Serial.println(remainder);
  BigNumber::finish();
  return remainder;
}

HDPrivateKey deriveHardened(HDPrivateKey root, uint32_t index) {
  String path = String(index) + "'";
  HDPrivateKey key = root.derive(path.c_str());
  bool isValid = key.isValid();
  if (!isValid) {
    String errorMessage = "hdWallet Key Invalid (" + path + ")";
    // Serial.println(errorMessage);
    passwordConfirmed = false;
    currentDigitIndex = 0;
    currentCharIndex = 0;
    currentCharsetMode = MODE_NUMBERS;
    memset(password, '_', PIN_LENGTH);
    password[PIN_LENGTH] = '\0';
  }
  // Serial.print("L: root derived: ");
  // Serial.println(path);
  return key;
}

HDPrivateKey deriveSecurePath(HDPrivateKey root, String secondFactor) {
  HDPrivateKey currentNode = root;
  // First level is the blockchain-specific derivation (e.g., m/0' or m/1')
  currentNode = deriveHardened(currentNode, blockchains[selectedBlockchainIndex].derivationIndex);
  // Serial.printf("L: Derived blockchain path m/%u'\n", blockchains[selectedBlockchainIndex].derivationIndex);
  // Continue with 3 levels using the second factor (PIN)
  for (int level = 0; level < 3; level++) {
    uint32_t index = deriveIndex(secondFactor, level);
    currentNode = deriveHardened(currentNode, index);
  }
  return currentNode;
}

String generateMnemonicFromEntropy(const uint8_t* e, size_t len) {
  if (len != 16) return "";
  uint8_t cs_len = (len * 8) / 32;
  uint8_t h[32];
  mbedtls_sha256_context c;
  mbedtls_sha256_init(&c);
  mbedtls_sha256_starts(&c, 0);
  mbedtls_sha256_update(&c, e, len);
  mbedtls_sha256_finish(&c, h);
  mbedtls_sha256_free(&c);
  uint8_t cs_byte = h[0];
  uint8_t mask = 0xFF << (8 - cs_len);
  uint8_t cs_bits = cs_byte & mask;
  int total_bits = (len * 8) + cs_len;
  int num_words = total_bits / 11;
  String m = "";
  m.reserve(120);
  uint16_t w_idx = 0;
  int bit_count = 0;
  for (int i = 0; i < total_bits; i++) {
    int byte_idx = i / 8;
    int bit_in_byte = 7 - (i % 8);
    uint8_t curr_byte;
    if (byte_idx < len) {
      curr_byte = e[byte_idx];
    } else {
      int cs_bit_idx = i - (len * 8);
      int shift = 7 - cs_bit_idx;
      curr_byte = cs_bits;
      bit_in_byte = shift;
    }
    uint8_t bit_val = (curr_byte >> bit_in_byte) & 1;
    w_idx = (w_idx << 1) | bit_val;
    bit_count++;
    if (bit_count == 11) {
      if (w_idx >= 2048) return "";
      m += String(wordlist[w_idx]);
      if ((i + 1) < total_bits) m += " ";
      w_idx = 0;
      bit_count = 0;
    }
  }
  return m;
}

// ========================================
// Display Functions
// ========================================
void drawButtons(int numButtons) {
  for (int i = 0; i < numButtons; i++) {
    if (i == BTN_LEFT && currentState == STATE_WALLET_VIEW && currentRotationIndex == 0) {
      // Serial.println("L: Skipping BTN_LEFT (rotation 0 in STATE_WALLET_VIEW)");
      continue;
    }
    // Serial.printf("L: Drawing button %d in state %d\n", i, currentState);
    buttons[i].drawButton();
  }
}

void displayErrorScreen(String msg) {
  tft.fillScreen(TFT_RED);
  tft.setTextColor(TFT_WHITE, TFT_RED);
  tft.setTextDatum(MC_DATUM);
  tft.setTextSize(2);
  tft.drawString("ERROR", tft.width() / 2, 30);
  tft.drawFastHLine(10, 50, tft.width() - 20, TFT_WHITE);
  tft.setTextDatum(TL_DATUM);
  tft.setTextSize(1);
  tft.setCursor(10, 65);
  int maxC = (tft.width() - 20) / 6;
  String cL = "";
  for (int i = 0; i < msg.length(); i++) {
    cL += msg[i];
    if ((msg[i] == ' ' && cL.length() >= maxC) || cL.length() > maxC + 10) {
      int wP = -1;
      if (msg[i] != ' ') {
        for (int j = cL.length() - 1; j >= 0; j--) if (cL[j] == ' ') {
          wP = j;
          break;
        }
      }
      if (wP != -1) {
        tft.println(cL.substring(0, wP));
        cL = cL.substring(wP + 1);
      } else {
        tft.println(cL);
        cL = "";
      }
      tft.setCursor(10, tft.getCursorY());
      if (tft.getCursorY() > tft.height() - BUTTON_H - 30) {
        tft.print("...");
        break;
      }
    }
  }
  if (cL.length() > 0) tft.println(cL);
  buttons[BTN_OK].initButton(&tft, 65, 205, BUTTON_W, BUTTON_H, TFT_WHITE, TFT_DARKGREY, TFT_BLACK, "OK", 2);
  drawButtons(1);
  currentState = STATE_ERROR;
}

void displayGeneratedMnemonicScreen(String m) {
  tft.fillScreen(TFT_BLACK);
  tft.setTextColor(TFT_YELLOW, TFT_BLACK);
  tft.setTextDatum(MC_DATUM);
  tft.setTextSize(2);
  tft.drawString("BACKUP MNEMONIC!", tft.width() / 2, 20);
  tft.drawFastHLine(10, 35, tft.width() - 20, TFT_YELLOW);
  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  tft.setTextDatum(TL_DATUM);
  tft.setTextSize(1);
  tft.setTextFont(2);
  int wc = 0;
  String cw = "";
  String tM = m + " ";
  int xS = 15, yS = 55, cW = tft.width() / 3 - 5, lH = tft.fontHeight(2) + 3;
  int xP = xS, yP = yS;
  for (int i = 0; i < tM.length(); i++) {
    char c = tM.charAt(i);
    if (c == ' ') {
      if (cw.length() > 0) {
        wc++;
        String wn = String(wc) + ".";
        tft.setTextColor(TFT_CYAN);
        tft.drawString(wn, xP, yP);
        tft.setTextColor(TFT_WHITE);
        tft.drawString(cw, xP + tft.textWidth("XX."), yP);
        cw = "";
        yP += lH;
        if (wc % 4 == 0) {
          xP += cW;
          yP = yS;
        }
        if (wc >= 12) break;
      }
    } else cw += c;
  }
  // Initialize only the "Backed Up" button for BTN_CONFIRM
  int confirmButtonCenterX = 255;
  int confirmButtonCenterY = 205;
  buttons[BTN_CONFIRM].initButton(&tft, confirmButtonCenterX, confirmButtonCenterY, BUTTON_W + 40, BUTTON_H, TFT_WHITE, TFT_GREEN, TFT_BLACK, "Backed Up", 2);
  // Explicitly clear the BTN_CYCLE button to ensure it is not drawn
  buttons[BTN_CYCLE].initButton(&tft, 0, 0, 0, 0, TFT_BLACK, TFT_BLACK, TFT_BLACK, "", 0);
  // Draw only the BTN_CONFIRM button
  buttons[BTN_CONFIRM].drawButton();
}

void displaySecretMnemonicScreen(String m) {
  tft.fillScreen(TFT_BLACK);
  tft.setTextColor(TFT_ORANGE, TFT_BLACK);
  tft.setTextDatum(MC_DATUM);
  tft.setTextSize(2);
  tft.drawString("Root Mnemonic", tft.width() / 2, 20);
  tft.drawFastHLine(10, 35, tft.width() - 20, TFT_ORANGE);
  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  tft.setTextDatum(TL_DATUM);
  tft.setTextSize(1);
  tft.setTextFont(2);
  int wc = 0;
  String cw = "";
  String tM = m + " ";
  int xS = 15, yS = 55, cW = tft.width() / 3 - 5, lH = tft.fontHeight(2) + 3;
  int xP = xS, yP = yS;
  for (int i = 0; i < tM.length(); i++) {
    char c = tM.charAt(i);
    if (c == ' ') {
      if (cw.length() > 0) {
        wc++;
        String wn = String(wc) + ".";
        tft.setTextColor(TFT_CYAN);
        tft.drawString(wn, xP, yP);
        tft.setTextColor(TFT_WHITE);
        tft.drawString(cw, xP + tft.textWidth("XX."), yP);
        cw = "";
        yP += lH;
        if (wc % 4 == 0) {
          xP += cW;
          yP = yS;
        }
        if (wc >= 12) break;
      }
    } else cw += c;
  }
  int backButtonCenterX = 65;
  int backButtonCenterY = 205;
  int importButtonCenterX = 255;
  int importButtonCenterY = 205;
  buttons[BTN_BACK].initButton(&tft, backButtonCenterX, backButtonCenterY, BUTTON_W, BUTTON_H, TFT_WHITE, TFT_BLUE, TFT_BLACK, "Back", 2);
  buttons[BTN_RIGHT].initButton(&tft, importButtonCenterX, importButtonCenterY, BUTTON_W, BUTTON_H, TFT_WHITE, TFT_GREEN, TFT_BLACK, "Import", 2);
  drawButtons(2);
}

void showPasswordEntryScreen() {
  tft.fillScreen(TFT_DARKCYAN);
  tft.setTextColor(TFT_WHITE, TFT_DARKCYAN);
  tft.setTextDatum(MC_DATUM);
  tft.setTextSize(2);
  tft.drawString("Enter Wallet Password", tft.width() / 2, 24);
  int digitBoxSize = 25;
  int spacing = 6;
  int totalW = PIN_LENGTH * digitBoxSize + (PIN_LENGTH - 1) * spacing;
  int startX = (tft.width() - totalW) / 2;
  int digitY = 48;
  tft.setTextSize(2);
  tft.setTextDatum(MC_DATUM);
  for (int i = 0; i < PIN_LENGTH; i++) {
    int currentX = startX + i * (digitBoxSize + spacing);
    uint16_t boxColor = (i == currentDigitIndex) ? TFT_YELLOW : TFT_WHITE;
    tft.drawRect(currentX, digitY, digitBoxSize, digitBoxSize, boxColor);
    char displayChar;
    if (i < currentDigitIndex) {
      displayChar = '*';
    } else if (i == currentDigitIndex) {
      displayChar = charsetModes[currentCharsetMode][currentCharIndex];
    } else {
      displayChar = '_';
    }
    char tempStr[2] = {displayChar, '\0'};
    tft.drawString(tempStr, currentX + digitBoxSize / 2, digitY + digitBoxSize / 2 + 2);
  }

  // Three wide buttons per row; edit row on top, navigation row below
  const int wideBtnW = 96;
  const int colX[3] = {56, 160, 264};
  const int editRowY = 122;
  const int navRowY = 187;

  buttons[BTN_DECREMENT].initButton(&tft, colX[0], editRowY, wideBtnW, BUTTON_H, TFT_WHITE, TFT_BLUE, TFT_BLACK, "<", 2);
  buttons[BTN_DECREMENT].drawButton();
  buttons[BTN_CHARSET].initButton(&tft, colX[1], editRowY, wideBtnW, BUTTON_H, TFT_WHITE, TFT_MAGENTA, TFT_BLACK, (char*)modeLabels[currentCharsetMode], 2);
  buttons[BTN_CHARSET].drawButton();
  buttons[BTN_INCREMENT].initButton(&tft, colX[2], editRowY, wideBtnW, BUTTON_H, TFT_WHITE, TFT_BLUE, TFT_BLACK, ">", 2);
  buttons[BTN_INCREMENT].drawButton();

  buttons[BTN_LEFT].initButton(&tft, colX[0], navRowY, wideBtnW, BUTTON_H, TFT_WHITE, TFT_BLUE, TFT_BLACK, "Prv", 2);
  buttons[BTN_LEFT].drawButton();
  buttons[BTN_PASSWORD_NEXT].initButton(&tft, colX[1], navRowY, wideBtnW, BUTTON_H, TFT_WHITE, TFT_GREEN, TFT_BLACK, "Nxt", 2);
  buttons[BTN_PASSWORD_NEXT].drawButton();
  buttons[BTN_CONFIRM].initButton(&tft, colX[2], navRowY, wideBtnW, BUTTON_H, TFT_WHITE, TFT_GREEN, TFT_BLACK, "OK", 2);
  buttons[BTN_CONFIRM].drawButton();
}


void hexToBytes(const String& hex, uint8_t* bytes, size_t len) {
  for (size_t i = 0; i < len && i * 2 + 1 < hex.length(); i++) {
      bytes[i] = (uint8_t)strtol(hex.substring(i * 2, i * 2 + 2).c_str(), nullptr, 16);
  }
}

void showJumpEntryScreen() {
  tft.fillScreen(TFT_DARKCYAN);
  tft.setTextColor(TFT_WHITE, TFT_DARKCYAN);
  tft.setTextDatum(MC_DATUM);
  tft.setTextSize(2);
  tft.drawString("Enter Rotation Index", tft.width() / 2, 30);
  int digitBoxSize = 25;
  int spacing = 8;
  int totalW = JUMP_INDEX_LENGTH * digitBoxSize + (JUMP_INDEX_LENGTH - 1) * spacing;
  int startX = (tft.width() - totalW) / 2;
  int digitY = 80;
  tft.setTextSize(2);
  tft.setTextDatum(MC_DATUM);
  for (int i = 0; i < JUMP_INDEX_LENGTH; i++) {
    int currentX = startX + i * (digitBoxSize + spacing);
    uint16_t boxColor = (i == currentJumpDigitIndex) ? TFT_YELLOW : TFT_WHITE;
    tft.drawRect(currentX, digitY, digitBoxSize, digitBoxSize, boxColor);
    char displayChar;
    if (i < currentJumpDigitIndex) {
      displayChar = '*';
    } else if (i == currentJumpDigitIndex) {
      displayChar = currentJumpDigitValue + '0';
    } else {
      displayChar = '_';
    }
    char tempStr[2] = {displayChar, '\0'};
    tft.drawString(tempStr, currentX + digitBoxSize / 2, digitY + digitBoxSize / 2 + 2);
  }
  char nextLabel[5] = "Next";
  if (currentJumpDigitIndex == JUMP_INDEX_LENGTH - 1) {
    strcpy(nextLabel, "OK");
  }
  int buttonCenterY = 205;
  // Draw split buttons for decrement and increment (horizontal split on bottom left)
  int decButtonCenterX = 40;
  int incButtonCenterX = 90;
  buttons[BTN_DECREMENT].initButton(&tft, decButtonCenterX, buttonCenterY, SPLIT_BUTTON_W, BUTTON_H, TFT_WHITE, TFT_BLUE, TFT_BLACK, "<", 2);
  buttons[BTN_DECREMENT].drawButton();
  buttons[BTN_INCREMENT].initButton(&tft, incButtonCenterX, buttonCenterY, SPLIT_BUTTON_W, BUTTON_H, TFT_WHITE, TFT_BLUE, TFT_BLACK, ">", 2);
  buttons[BTN_INCREMENT].drawButton();
  // Draw single right button for Next/OK
  int rightButtonCenterX = 255;
  int rightButtonCenterY = 205;
  buttons[BTN_NEXT].initButton(&tft, rightButtonCenterX, rightButtonCenterY, BUTTON_W, BUTTON_H, TFT_WHITE, TFT_GREEN, TFT_BLACK, nextLabel, 2);
  buttons[BTN_NEXT].drawButton();
}

void showWalletTypeSelectionScreen() {
  tft.fillScreen(TFT_DARKCYAN);
  tft.setTextColor(TFT_WHITE, TFT_DARKCYAN);
  tft.setTextDatum(MC_DATUM);
  tft.setTextSize(2);
  tft.drawString("Wallet Setup", tft.width() / 2, 30);
  String choice = newWalletMode ? "New Wallet" : "Import Wallet";
  tft.setTextSize(3);
  tft.drawString(choice, tft.width() / 2, tft.height() / 2);
  int leftButtonCenterX = 65;
  int leftButtonCenterY = 205;
  int rightButtonCenterX = 255;
  int rightButtonCenterY = 205;
  buttons[BTN_CYCLE].initButton(&tft, leftButtonCenterX, leftButtonCenterY, BUTTON_W, BUTTON_H, TFT_WHITE, TFT_BLUE, TFT_BLACK, "Cycle", 2);
  buttons[BTN_CONFIRM].initButton(&tft, rightButtonCenterX, rightButtonCenterY, BUTTON_W, BUTTON_H, TFT_WHITE, TFT_GREEN, TFT_BLACK, "Proceed", 2);
  drawButtons(2);
}

void showMnemonicImportScreen() {
  tft.fillScreen(TFT_DARKCYAN);
  tft.setTextColor(TFT_WHITE, TFT_DARKCYAN);
  tft.setTextDatum(MC_DATUM);
  tft.setTextSize(2);
  String title = "Import Word " + String(currentWordIndex + 1) + "/" + String(NUM_WORDS);
  tft.drawString(title, tft.width() / 2, 30);
  String disp = String(currentWordBuffer);
  int len = strlen(currentWordBuffer);
  if (cursorPos <= len) {
    disp = String(currentWordBuffer).substring(0, cursorPos) + "|" + String(currentWordBuffer).substring(cursorPos);
  } else {
    disp += "|";
  }
  tft.drawString(disp, tft.width() / 2, 80);
  
  // Preview first matching word
  tft.setTextSize(1);
  tft.setTextDatum(TL_DATUM);
  tft.setCursor(10, 110);
  tft.print("Preview: " + getFirstMatchingWord(currentWordBuffer));

  if(strlen(currentWordBuffer) > 0) {
    tft.setCursor(10, 150);
    tft.print("Press and hold 'cycle ltr' for backspace.");
  }
  
  // Set button label
  char nextLabel[6] = "Next";
  if (cursorPos == len) {
    int matchCount = 0;
    for (int i = 0; i < 2048; i++) {
      if (strncmp(wordlist[i], currentWordBuffer, len) == 0) {
        matchCount++;
      }
    }
    if (matchCount == 1) {
      strcpy(nextLabel, "OK");
    }
  }
  int leftButtonCenterX = 65;
  int leftButtonCenterY = 205;
  int rightButtonCenterX = 255;
  int rightButtonCenterY = 205;
  buttons[BTN_CYCLE].initButton(&tft, leftButtonCenterX, leftButtonCenterY, BUTTON_W, BUTTON_H, TFT_WHITE, TFT_BLUE, TFT_BLACK, "Cycle Ltr", 1);
  buttons[BTN_NEXT].initButton(&tft, rightButtonCenterX, rightButtonCenterY, BUTTON_W, BUTTON_H, TFT_WHITE, TFT_GREEN, TFT_BLACK, nextLabel, 1);
  drawButtons(2);
}

void showBlockchainSelectionScreen() {
  tft.fillScreen(TFT_DARKCYAN);
  tft.setTextColor(TFT_WHITE, TFT_DARKCYAN);
  tft.setTextDatum(MC_DATUM);
  tft.setTextSize(2);
  tft.drawString("Select Blockchain", tft.width() / 2, 30);
  tft.setTextSize(3);
  tft.drawString(blockchains[selectedBlockchainIndex].name, tft.width() / 2, tft.height() / 2);
  int leftButtonCenterX = 65;
  int leftButtonCenterY = 205;
  int rightButtonCenterX = 255;
  int rightButtonCenterY = 205;
  buttons[BTN_CYCLE].initButton(&tft, leftButtonCenterX, leftButtonCenterY, BUTTON_W, BUTTON_H, TFT_WHITE, TFT_BLUE, TFT_BLACK, "Cycle", 2);
  buttons[BTN_CONFIRM].initButton(&tft, rightButtonCenterX, rightButtonCenterY, BUTTON_W, BUTTON_H, TFT_WHITE, TFT_GREEN, TFT_BLACK, "Select", 2);
  drawButtons(2);
}

void displaySingleRotationQR(int rIdx, const String& combinedQRData, const String& label, int qrVersion) {
  if (combinedQRData.length() == 0) {
    displayErrorScreen("QR Gen Error (Empty)");
    return;
  }
  const int eccLevel = ECC_LOW;
  QRCode qr;
  size_t bufferSize = qrcode_getBufferSize(qrVersion);
  if (bufferSize == 0 || bufferSize > 3500) {
    // Serial.printf("E: QR Buffer Size Error V%d, Size: %u\n", qrVersion, bufferSize);
    displayErrorScreen("QR Buffer Size Error V" + String(qrVersion));
    return;
  }
  uint8_t *qrDataBuffer = (uint8_t *)malloc(bufferSize);
  if (!qrDataBuffer) {
    displayErrorScreen("QR Buffer Alloc Fail");
    return;
  }
  if (qrcode_initText(&qr, qrDataBuffer, qrVersion, eccLevel, combinedQRData.c_str()) != 0) {
    // Serial.printf("E: QR Init Fail V%d L=%d %s\n", qrVersion, combinedQRData.length(), label.c_str());
    int nextVersion = qrVersion + 1;
    if (nextVersion <= 13) {
      // Serial.println("Trying V" + String(nextVersion));
      free(qrDataBuffer);
      displaySingleRotationQR(rIdx, combinedQRData, label, nextVersion);
      return;
    } else {
      free(qrDataBuffer);
      displayErrorScreen("QR Init Failed V" + String(qrVersion));
      return;
    }
  }
  tft.fillScreen(TFT_WHITE);
  tft.setTextColor(TFT_BLACK, TFT_WHITE);
  int topMargin = 2;
  int titleHeight = 18;
  int bottomMargin = 2;
  int buttonAreaHeight = BUTTON_H + BUTTON_SPACING_Y;
  int sideMargin = 4;
  int availableHeight = tft.height() - topMargin - titleHeight - bottomMargin - buttonAreaHeight;
  int availableWidth = tft.width() - 2 * sideMargin;
  int pixelSize = 1;
  if (qr.size > 0) {
    int pixelSizeW = availableWidth / qr.size;
    int pixelSizeH = availableHeight / qr.size;
    pixelSize = min(pixelSizeW, pixelSizeH);
    if (pixelSize < 1) pixelSize = 1;
    pixelSize = min(pixelSize, 3);
  }
  int qrDrawSize = qr.size * pixelSize;
  int startX = sideMargin + (availableWidth - qrDrawSize) / 2;
  int startY = topMargin + titleHeight + (availableHeight - qrDrawSize) / 2;
  if (soloMode) {
      tft.setTextSize(1);
      tft.drawString("SOLO KEY", tft.width()/2, topMargin+15, 2);
  }
  tft.setTextDatum(TC_DATUM);
  tft.setTextSize(1);
  String tit = String(blockchains[selectedBlockchainIndex].name) + ": " + String(rIdx);
  if (label == "PQ") {
    int total = pqFrameCount();
    tit = "PQ QR R" + String(pqKeyRotation) + " " + String(rIdx + 1) + "/" + String(total);
  }
  tft.drawString(tit, tft.width() / 2, topMargin, 2);
  for (uint8_t y = 0; y < qr.size; y++) {
    for (uint8_t x = 0; x < qr.size; x++) {
      if (qrcode_getModule(&qr, x, y)) {
        if (pixelSize == 1) tft.drawPixel(startX + x, startY + y, TFT_BLACK);
        else tft.fillRect(startX + x * pixelSize, startY + y * pixelSize, pixelSize, pixelSize, TFT_BLACK);
      }
    }
  }
  int leftButtonCenterX = 65;
  int leftButtonCenterY = 205;
  int rightButtonCenterX = 255;
  int rightButtonCenterY = 205;
  int secretButtonCenterX = tft.width() - (SECRET_BUTTON_SIZE / 2) - 5;
  int secretButtonCenterY = (SECRET_BUTTON_SIZE / 2) + 5;
  int jumpButtonCenterX = tft.width() - (SECRET_BUTTON_SIZE / 2) - 5;
  int jumpButtonCenterY = (SECRET_BUTTON_SIZE / 2) + 5 + SECRET_BUTTON_SIZE + 5;
  int soloButtonCenterY   = jumpButtonCenterY + SECRET_BUTTON_SIZE + 5;   // <-- new line
  int chainButtonCenterY  = soloButtonCenterY + SECRET_BUTTON_SIZE + 5;
  buttons[BTN_LEFT].initButton(&tft, leftButtonCenterX, leftButtonCenterY, BUTTON_W, BUTTON_H, TFT_WHITE, TFT_BLUE, TFT_BLACK, "< Prev", 2);
  buttons[BTN_RIGHT].initButton(&tft, rightButtonCenterX, rightButtonCenterY, BUTTON_W, BUTTON_H, TFT_WHITE, TFT_BLUE, TFT_BLACK, "Next >", 2);
  buttons[BTN_SECRET].initButton(&tft, secretButtonCenterX, secretButtonCenterY, SECRET_BUTTON_SIZE, SECRET_BUTTON_SIZE, TFT_WHITE, TFT_ORANGE, TFT_BLACK, "Seed", 1);
  buttons[BTN_JUMP].initButton(&tft, jumpButtonCenterX, jumpButtonCenterY, SECRET_BUTTON_SIZE, SECRET_BUTTON_SIZE, TFT_WHITE, TFT_CYAN, TFT_BLACK, "Jump", 1);
  char soloLabel[] = "Key";  // mutable buffer
  buttons[BTN_SOLO].initButton(&tft, jumpButtonCenterX, soloButtonCenterY,
      SECRET_BUTTON_SIZE, SECRET_BUTTON_SIZE,
      TFT_WHITE, soloMode ? TFT_GREEN : TFT_MAGENTA,
      TFT_BLACK, soloLabel, 1);
  char chainLabel[] = "Chain";
  buttons[BTN_CHAIN].initButton(&tft, jumpButtonCenterX, chainButtonCenterY,
      SECRET_BUTTON_SIZE, SECRET_BUTTON_SIZE,
      TFT_WHITE, TFT_BLUE, TFT_BLACK, chainLabel, 1);
  int wakePinButtonCenterX = (SECRET_BUTTON_SIZE / 2) + 5;
  int wakePinButtonCenterY = (SECRET_BUTTON_SIZE / 2) + 5;
  char pinLabel[] = "PIN";
  buttons[BTN_WAKEPIN].initButton(&tft, wakePinButtonCenterX, wakePinButtonCenterY,
      SECRET_BUTTON_SIZE, SECRET_BUTTON_SIZE,
      TFT_WHITE, TFT_DARKGREEN, TFT_BLACK, pinLabel, 1);
  drawButtons(5);
  buttons[BTN_CHAIN].drawButton();
  buttons[BTN_WAKEPIN].drawButton();
  free(qrDataBuffer);
}

void wipeSeedAndPowerOff() {
  static const char* wipeKeys[] = {
    MNEMONIC_KEY, PROVISIONED_KEY, ROTATION_INDEX_KEY, CHAINCODE_KEY,
    BLOCKCHAIN_INDEX_KEY, "CACHED_KEY", "CACHED_DEPTH", "CACHED_FINGERPRINT",
    "CACHED_CHILD_NUM", "CACHED_PREV_KEY", "CACHED_PREV_CHAINCODE",
    "CACHED_PREV_ROTATION", "CACHED_PREV_DEPTH", "CACHED_PREV_FINGERPRINT",
    "CACHED_PREV_CHILD_NUM", WAKE_SALT_KEY, WAKE_HASH_KEY, WAKE_FAILS_KEY
  };
  if (prefs.begin(PREFS_NAMESPACE, false)) {
    for (size_t i = 0; i < sizeof(wipeKeys) / sizeof(wipeKeys[0]); i++) {
      prefs.remove(wipeKeys[i]);
    }
    prefs.end();
  }
  memset(password, 0, sizeof(password));
  memset(wakeBuffer, 0, sizeof(wakeBuffer));
  memset(wakeSetupFirst, 0, sizeof(wakeSetupFirst));
  wakePinConfigured = false;
  passwordConfirmed = false;
  provisioned = false;
  loadedMnemonic = "";
  cachedParentKey = HDPrivateKey();
  cachedPrevParentKey = HDPrivateKey();
  hdWalletKey = HDPrivateKey();
  tft.fillScreen(TFT_RED);
  tft.setTextColor(TFT_WHITE, TFT_RED);
  tft.setTextDatum(MC_DATUM);
  tft.setTextSize(2);
  tft.drawString("SEED ERASED", tft.width() / 2, tft.height() / 2 - 10);
  tft.setTextSize(1);
  tft.drawString("Too many wrong PINs. Device powered off.", tft.width() / 2, tft.height() / 2 + 15);
  delay(3000);
  digitalWrite(TFT_BL, !TFT_BACKLIGHT_ON);
  esp_sleep_disable_wakeup_source(ESP_SLEEP_WAKEUP_ALL);
  esp_deep_sleep_start();
}

// ========================================
// Touch Button Handling Function
// ========================================
void readButtons() {
  uint16_t t_x = 0, t_y = 0;
  static bool wasLeftPressedState = false;
  static bool wasRightPressedState = false;
  static bool wasSecretPressedState = false;
  static bool wasJumpPressedState = false;
  static bool wasDecPressedState = false;
  static bool wasIncPressedState = false;
  static bool wasNextPressedState = false;
  static bool wasOkPressedState = false;
  static bool wasCharsetPressedState = false;
  static bool wasSoloPressedState = false;
  static bool wasChainPressedState = false;
  static bool wasWakePinPressedState = false;
  static bool wasPrevPressedState = false;
  static unsigned long lastTouchTime = 0;
  static unsigned long lastSoloTouchTime = 0;  // ← NEW LINE
  const unsigned long debounceDelay = 200;
  buttonLeftTriggered = false;
  buttonRightTriggered = false;
  buttonSecretTriggered = false;
  buttonJumpTriggered = false;
  buttonDecrementTriggered = false;
  buttonIncrementTriggered = false;
  buttonConfirmTriggered = false;
  buttonCharsetTriggered = false;
  buttonSoloTriggered = false;
  buttonChainTriggered = false;
  buttonWakePinTriggered = false;
  buttonPrevTriggered = false;
  bool pressed = ts.tirqTouched() && ts.touched();
  bool currentLeftContainsManual = false;
  bool currentRightContainsManual = false;
  bool currentSecretContainsManual = false;
  bool currentJumpContainsManual = false;
  bool currentDecContainsManual = false;
  bool currentIncContainsManual = false;
  bool currentNextContainsManual = false;
  bool currentOkContainsManual = false;
  bool currentCharsetContainsManual = false;
  bool currentSoloContainsManual = false;
  bool currentChainContainsManual = false;
  bool currentWakePinContainsManual = false;
  bool currentPrevContainsManual = false;
  if (pressed) {
    lastActivityMs = millis();
    TS_Point p = ts.getPoint();
    t_x = map(p.x, 414, 3857, 0, tft.width());
    t_y = map(p.y, 338, 3739, 0, tft.height());
    //Serial.printf("L: Touch at (%d, %d)\n", t_x, t_y);
    if (!touchIsBeingHeld) {
      touchIsBeingHeld = true;
      touchHoldStartTime = millis();
    }
    switch (currentState) {
      case STATE_WALLET_TYPE_SELECTION:
        currentLeftContainsManual = buttons[BTN_CYCLE].contains(t_x, t_y);
        currentRightContainsManual = buttons[BTN_RIGHT].contains(t_x, t_y);
        break;
      case STATE_SHOW_GENERATED_MNEMONIC:
        currentRightContainsManual = buttons[BTN_CONFIRM].contains(t_x, t_y);
        break;
      case STATE_MNEMONIC_IMPORT:
        currentLeftContainsManual = buttons[BTN_CYCLE].contains(t_x, t_y);
        currentRightContainsManual = buttons[BTN_NEXT].contains(t_x, t_y);
        break;
      case STATE_PASSWORD_ENTRY:
        currentDecContainsManual = buttons[BTN_DECREMENT].contains(t_x, t_y);
        currentIncContainsManual = buttons[BTN_INCREMENT].contains(t_x, t_y);
        currentCharsetContainsManual = buttons[BTN_CHARSET].contains(t_x, t_y);
        currentPrevContainsManual = buttons[BTN_LEFT].contains(t_x, t_y);
        currentNextContainsManual = buttons[BTN_PASSWORD_NEXT].contains(t_x, t_y);
        currentOkContainsManual = buttons[BTN_CONFIRM].contains(t_x, t_y);
        currentRightContainsManual = currentNextContainsManual || currentOkContainsManual;
        break;
      case STATE_BLOCKCHAIN_SELECTION:
        currentLeftContainsManual = buttons[BTN_CYCLE].contains(t_x, t_y);
        currentRightContainsManual = buttons[BTN_CONFIRM].contains(t_x, t_y);
        break;
      case STATE_WALLET_VIEW:
        currentLeftContainsManual = (blockchains[selectedBlockchainIndex].pqMode || currentRotationIndex > 0) && buttons[BTN_LEFT].contains(t_x, t_y);
        currentRightContainsManual = buttons[BTN_RIGHT].contains(t_x, t_y);
        currentSecretContainsManual = buttons[BTN_SECRET].contains(t_x, t_y);
        currentJumpContainsManual = buttons[BTN_JUMP].contains(t_x, t_y);
        currentSoloContainsManual = buttons[BTN_SOLO].contains(t_x, t_y);
        currentChainContainsManual = buttons[BTN_CHAIN].contains(t_x, t_y);
        currentWakePinContainsManual = buttons[BTN_WAKEPIN].contains(t_x, t_y);
        break;
      case STATE_SHOW_SECRET_MNEMONIC:
        currentLeftContainsManual = buttons[BTN_BACK].contains(t_x, t_y);
        currentRightContainsManual = buttons[BTN_RIGHT].contains(t_x, t_y);
        break;
      case STATE_JUMP_ENTRY:
        currentDecContainsManual = buttons[BTN_DECREMENT].contains(t_x, t_y);
        currentIncContainsManual = buttons[BTN_INCREMENT].contains(t_x, t_y);
        currentRightContainsManual = buttons[BTN_NEXT].contains(t_x, t_y);
        break;
      case STATE_WAKE_UNLOCK:
      case STATE_WAKE_SETUP:
        currentDecContainsManual = buttons[BTN_DECREMENT].contains(t_x, t_y);
        currentIncContainsManual = buttons[BTN_INCREMENT].contains(t_x, t_y);
        currentPrevContainsManual = buttons[BTN_LEFT].contains(t_x, t_y);
        currentNextContainsManual = buttons[BTN_PASSWORD_NEXT].contains(t_x, t_y);
        currentOkContainsManual = buttons[BTN_CONFIRM].contains(t_x, t_y);
        currentRightContainsManual = currentNextContainsManual || currentOkContainsManual;
        break;
      case STATE_ERROR:
        currentLeftContainsManual = buttons[BTN_OK].contains(t_x, t_y);
        break;
      default:
        break;
    }
  } else {

    // --- ALL OTHER BUTTONS (unchanged) ---
    if (touchIsBeingHeld && (millis() - lastTouchTime > debounceDelay)) {
      touchIsBeingHeld = false;
      if (wasLeftPressedState)  buttonLeftTriggered = true;
      if (wasRightPressedState) buttonRightTriggered = true;
      if (wasSecretPressedState) buttonSecretTriggered = true;
      if (wasJumpPressedState) buttonJumpTriggered = true;
      if (wasDecPressedState) buttonDecrementTriggered = true;
      if (wasIncPressedState) buttonIncrementTriggered = true;
      if (wasCharsetPressedState) buttonCharsetTriggered = true;
      if (wasPrevPressedState) buttonPrevTriggered = true;
      if (wasNextPressedState || wasOkPressedState) buttonRightTriggered = true;
      if (wasOkPressedState) buttonConfirmTriggered = true;
      lastTouchTime = millis();
    }
  }
  if (wasSoloPressedState && !currentSoloContainsManual) {
    buttonSoloTriggered = true;
    //Serial.println("SOLO BUTTON ACTIVATED!");
  }
  wasSoloPressedState = currentSoloContainsManual;
  if (wasChainPressedState && !currentChainContainsManual) {
    buttonChainTriggered = true;
  }
  wasChainPressedState = currentChainContainsManual;
  if (wasWakePinPressedState && !currentWakePinContainsManual) {
    buttonWakePinTriggered = true;
  }
  wasWakePinPressedState = currentWakePinContainsManual;
  wasLeftPressedState = currentLeftContainsManual;
  wasRightPressedState = currentRightContainsManual;
  wasSecretPressedState = currentSecretContainsManual;
  wasJumpPressedState = currentJumpContainsManual;
  wasDecPressedState = currentDecContainsManual;
  wasIncPressedState = currentIncContainsManual;
  wasCharsetPressedState = currentCharsetContainsManual;
  wasPrevPressedState = currentPrevContainsManual;
  wasNextPressedState = currentNextContainsManual;
  wasOkPressedState = currentOkContainsManual;
}

// ========================================
// Setup Function
// ========================================
void setup() {
    Serial.begin(115200);
    while (!Serial && millis() < 2000);
    secp = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    // Serial.println("\n\n--- Yada HW (TFT+Touch - PR #1 + Blockchain Selection + Mnemonic Import Letters) ---");
    // Serial.print("Setup: Init Heap: ");
    // Serial.println(heap_caps_get_free_size(MALLOC_CAP_DEFAULT));
    pinMode(TOUCH_IRQ, INPUT);
    tft.init();
    tft.setRotation(3);
    tft.fillScreen(TFT_BLACK);
    // Serial.println("Setup: TFT OK (Rotation 3).");
    // Serial.println("Setup: Init Touch SPI (VSPI)...");
    touchSPI.begin(TOUCH_SCK, TOUCH_MISO, TOUCH_MOSI, TOUCH_CS);
    ts.begin(touchSPI);
    ts.setRotation(tft.getRotation());
    // Serial.println("Setup: Touch OK (Rotation 3).");
    pinMode(TFT_BL, OUTPUT);
    digitalWrite(TFT_BL, TFT_BACKLIGHT_ON);
    lastActivityMs = millis();
    // Serial.println("Setup: BL OK.");
    tft.setTextColor(TFT_WHITE, TFT_BLACK);
    tft.setTextDatum(MC_DATUM);
    tft.drawString("YadaCoin Starting...", tft.width() / 2, tft.height() / 2, 4);
    // Serial.println("Setup: Init Msg OK.");
    delay(1000);
    memset(password, '_', PIN_LENGTH);
    password[PIN_LENGTH] = '\0';
    currentDigitIndex = 0;
    currentCharIndex = 0;
    currentCharsetMode = MODE_NUMBERS;
    passwordConfirmed = false;
    currentState = STATE_WALLET_TYPE_SELECTION; // Start with wallet type selection
    // Serial.println("Setup: Init state -> WALLET_TYPE_SELECTION.");
    currentJumpDigitIndex = 0;
    currentJumpDigitValue = 0;
    // Serial.println("Setup: Pwd State OK.");
    strcpy(currentWordBuffer, "");
    memset(wordIndices, 0, sizeof(wordIndices));
    currentWordIndex = 0;
    cursorPos = 0;
    newWalletMode = true;

    if (!prefs.begin(PREFS_NAMESPACE, false)) {
        // Serial.println("W: Prefs RW Fail. Trying RO...");
        if (!prefs.begin(PREFS_NAMESPACE, true)) {
            // Serial.println("E: Prefs RO Fail!");
            tft.fillScreen(TFT_RED);
            tft.setTextColor(TFT_WHITE);
            tft.drawString("Storage Error!", tft.width() / 2, tft.height() / 2, 2);
            while (1);
        } else {
            // Serial.println("Setup: Prefs RO OK (initial RO fail).");
            prefs.end();
        }
    } else {
        // Serial.println("Setup: Prefs RW OK.");
        provisioned = prefs.getBool(PROVISIONED_KEY, false);
        loadedMnemonic = prefs.getString(MNEMONIC_KEY, "");
        currentRotationIndex = prefs.getInt(ROTATION_INDEX_KEY, 0);
        selectedBlockchainIndex = prefs.getInt(BLOCKCHAIN_INDEX_KEY, 0);
        if (selectedBlockchainIndex < 0 || selectedBlockchainIndex >= NUM_BLOCKCHAINS) {
            selectedBlockchainIndex = 0;
        }
        // Load cached key and associated metadata
        String cachedKeyHex = prefs.getString("CACHED_KEY", "");
        String cachedChaincodeHex = prefs.getString(CHAINCODE_KEY, "");
        int storedRotationIndex = prefs.getInt(ROTATION_INDEX_KEY, -1);
        uint8_t cachedDepth = prefs.getUChar("CACHED_DEPTH", 0);
        String cachedParentFingerprintHex = prefs.getString("CACHED_FINGERPRINT", "");
        uint32_t cachedChildNum = prefs.getULong("CACHED_CHILD_NUM", 0);
        if (cachedKeyHex.length() == 64 && cachedChaincodeHex.length() == 64 && storedRotationIndex >= 0 && cachedParentFingerprintHex.length() == 8) {
            uint8_t privateKey[32];
            uint8_t chaincode[32];
            uint8_t parentFingerprint[4];
            hexToBytes(cachedKeyHex, privateKey, 32);
            hexToBytes(cachedChaincodeHex, chaincode, 32);
            hexToBytes(cachedParentFingerprintHex, parentFingerprint, 4);
            cachedParentKey = HDPrivateKey(privateKey, chaincode, cachedDepth, parentFingerprint, cachedChildNum, blockchains[selectedBlockchainIndex].network, P2PKH);
            cachedRotationIndex = storedRotationIndex;
            // Serial.printf("L: Restored cached key for rotation %d, depth %d, child_num %u\n", cachedRotationIndex, cachedDepth, cachedChildNum);
        } else {
            cachedRotationIndex = -1;
            cachedParentKey = HDPrivateKey();
            // Serial.println("L: No valid cached key found");
        }
        // Load cachedPrevParentKey
        String cachedPrevKeyHex = prefs.getString("CACHED_PREV_KEY", "");
        String cachedPrevChaincodeHex = prefs.getString("CACHED_PREV_CHAINCODE", "");
        int storedPrevRotationIndex = prefs.getInt("CACHED_PREV_ROTATION", -1);
        uint8_t cachedPrevDepth = prefs.getUChar("CACHED_PREV_DEPTH", 0);
        String cachedPrevParentFingerprintHex = prefs.getString("CACHED_PREV_FINGERPRINT", "");
        uint32_t cachedPrevChildNum = prefs.getULong("CACHED_PREV_CHILD_NUM", 0);
        if (cachedPrevKeyHex.length() == 64 && cachedPrevChaincodeHex.length() == 64 && storedPrevRotationIndex >= 0 && cachedPrevParentFingerprintHex.length() == 8) {
            uint8_t prevPrivateKey[32];
            uint8_t prevChaincode[32];
            uint8_t prevParentFingerprint[4];
            hexToBytes(cachedPrevKeyHex, prevPrivateKey, 32);
            hexToBytes(cachedPrevChaincodeHex, prevChaincode, 32);
            hexToBytes(cachedPrevParentFingerprintHex, prevParentFingerprint, 4);
            cachedPrevParentKey = HDPrivateKey(prevPrivateKey, prevChaincode, cachedPrevDepth, prevParentFingerprint, cachedPrevChildNum, blockchains[selectedBlockchainIndex].network, P2PKH);
            cachedPrevRotationIndex = storedPrevRotationIndex;
            // Serial.printf("L: Restored cached prev key for rotation %d, depth %d\n", cachedPrevRotationIndex, cachedPrevDepth);
        } else {
            cachedPrevRotationIndex = -1;
            cachedPrevParentKey = HDPrivateKey();
            // Serial.println("L: No valid cached prev key found");
        }
        prefs.end();
    }

    wakePinConfigured = isWakePinConfigured();
    loadWakeFailCount();

    // Check provisioning status
    if (provisioned && loadedMnemonic.length() > 10) {
        // Serial.println("L: Device provisioned, skipping to Password Entry");
        currentState = STATE_PASSWORD_ENTRY;
    } else {
        // Serial.println("L: Device not provisioned, starting with Wallet Type Selection");
        currentState = STATE_WALLET_TYPE_SELECTION;
    }

    // Serial.print("Setup: Exit Heap: ");
    // Serial.println(heap_caps_get_free_size(MALLOC_CAP_DEFAULT));
    // Serial.println("Setup OK.");
}

// ========================================
// Main Loop
// ========================================
void loop() {
  static bool firstLoop = true;
  static AppState lastState = STATE_WALLET_TYPE_SELECTION; // Reflects new initial state
  bool redrawScreen = false;
  if (forceRedraw) {
    redrawScreen = true;
    forceRedraw = false;
  }
  if (currentState != lastState) {
    redrawScreen = true;
    lastState = currentState;
    buttonLeftTriggered = false;
    buttonRightTriggered = false;
    buttonSecretTriggered = false;
    buttonJumpTriggered = false;
    buttonDecrementTriggered = false;
    buttonIncrementTriggered = false;
    buttonConfirmTriggered = false;
    buttonCharsetTriggered = false;
    buttonSoloTriggered = false;
    buttonChainTriggered = false;
    buttonWakePinTriggered = false;
    buttonPrevTriggered = false;
    touchIsBeingHeld = false;
  }
  if (firstLoop) {
    redrawScreen = true;
    firstLoop = false;
  }
  if (screenAsleep) {
    if (ts.tirqTouched() && ts.touched()) {
      screenAsleep = false;
      digitalWrite(TFT_BL, TFT_BACKLIGHT_ON);
      lastActivityMs = millis();
      if (wakePinConfigured) {
        resetWakeEntry();
        currentState = STATE_WAKE_UNLOCK;
        forceRedraw = true;
      }
      while (ts.touched()) { delay(10); } // swallow the wake touch
    }
    return;
  }
  bool pqProvisioningActive = currentState == STATE_WALLET_VIEW &&
                             blockchains[selectedBlockchainIndex].pqMode;
  if (!pqProvisioningActive && millis() - lastActivityMs > SLEEP_TIMEOUT_MS) {
    enterSleep();
    return;
  }
  readButtons();
  bool pressed = ts.tirqTouched() && ts.touched();
  switch (currentState) {
    case STATE_WALLET_TYPE_SELECTION:
      if (redrawScreen) {
        showWalletTypeSelectionScreen();
        // Serial.println("L: Wallet Type Selection Screen Redrawn");
      }
      if (buttonLeftTriggered) {
        newWalletMode = !newWalletMode;
        // Serial.printf("L: Wallet mode cycled to %s\n", newWalletMode ? "New" : "Import");
        showWalletTypeSelectionScreen();
      } else if (buttonRightTriggered) {
        // Serial.printf("L: Wallet mode selected: %s\n", newWalletMode ? "New" : "Import");
        if (newWalletMode) {
          // Generate new mnemonic
          uint8_t ent[16];
          esp_fill_random(ent, 16);
          generatedMnemonic = generateMnemonicFromEntropy(ent, 16);
          if (generatedMnemonic.length() > 0) {
            // Serial.println("L: New mnemonic generated: " + generatedMnemonic);
            currentState = STATE_SHOW_GENERATED_MNEMONIC;
          } else {
            errorMessage = "Key Gen Fail!";
            displayErrorScreen(errorMessage);
            currentState = STATE_ERROR;
          }
        } else {
          // Import mode
          // Serial.println("L: Entering mnemonic import mode");
          currentState = STATE_MNEMONIC_IMPORT;
          memset(wordIndices, 0, sizeof(wordIndices));
          strcpy(currentWordBuffer, "");
          currentWordIndex = 0;
          cursorPos = 0;
        }
      }
      break;

    case STATE_SHOW_GENERATED_MNEMONIC:
      if (redrawScreen) displayGeneratedMnemonicScreen(generatedMnemonic);
      if (buttonRightTriggered) {
        // Serial.println("L: Mnem Confirm.");
        bool sM = false, sF = false;
        if (prefs.begin(PREFS_NAMESPACE, false)) {
          if (prefs.putString(MNEMONIC_KEY, generatedMnemonic.c_str())) {
            sM = true;
          }
          if (sM && prefs.putBool(PROVISIONED_KEY, true)) {
            sF = true;
          }
          prefs.end();
        } else {
          errorMessage = "Store Write Err!";
          displayErrorScreen(errorMessage);
          break;
        }
        if (sM && sF) {
          loadedMnemonic = generatedMnemonic;
          provisioned = true;
          generatedMnemonic = "";
          // Serial.println("L: Saved OK -> Proceeding to Password Entry");
          currentState = STATE_PASSWORD_ENTRY;
          currentDigitIndex = 0;
          currentCharIndex = 0;
          currentCharsetMode = MODE_NUMBERS;
          memset(password, '_', PIN_LENGTH);
          password[PIN_LENGTH] = '\0';
        } else {
          errorMessage = "Key Save Fail!";
          displayErrorScreen(errorMessage);
        }
      }
      break;

    case STATE_MNEMONIC_IMPORT:
      if (redrawScreen) {
        showMnemonicImportScreen();
        // Serial.println("L: Mnemonic Import Screen Redrawn");
      }
      // Handle hold for backspace
      if (pressed && touchIsBeingHeld && (millis() - touchHoldStartTime > 1000)) {
        int len = strlen(currentWordBuffer);
        if (len > 0 && cursorPos > 0) {
          // Remove character before cursor
          for (int i = cursorPos - 1; i < len; i++) {
            currentWordBuffer[i] = currentWordBuffer[i + 1];
          }
          cursorPos--;
          // Serial.println("L: Backspace - Current buffer: " + String(currentWordBuffer));
          showMnemonicImportScreen();
          touchHoldStartTime = millis(); // Reset for multiple backspaces
          delay(200); // Debounce
        }
      }
      if (buttonLeftTriggered) {
        // Compute prefix up to (but not including) cursor position
        String prefix = String(currentWordBuffer).substring(0, cursorPos);
        String possibles = getPossibleNextLetters(prefix.c_str(), prefix.length());
        int len = strlen(currentWordBuffer);

        // Early exit: If at end of buffer and no continuations (word complete), ignore cycle
        if (possibles.length() == 0 && cursorPos == len) {
          // Serial.println("L: Cycle ignored - word appears complete; use Next to confirm");
          showMnemonicImportScreen();  // Redraw to reflect no change
        } else {
          // Normal cycle logic
          char currentChar = (cursorPos < len) ? currentWordBuffer[cursorPos] : ' ';
          int currentIdx = possibles.indexOf(currentChar);
          if (currentIdx < 0) currentIdx = -1;  // Invalid current, start from beginning
          char nextChar;
          if (possibles.length() == 0) {
            nextChar = currentChar;  // Fallback (shouldn't reach here due to early exit)
          } else {
            int nextIdx = (currentIdx + 1) % possibles.length();
            nextChar = possibles.charAt(nextIdx);
          }
          if (cursorPos < len) {
            currentWordBuffer[cursorPos] = nextChar;
          } else {
            // Append only if valid continuation (guaranteed by possibles != "")
            currentWordBuffer[cursorPos] = nextChar;
            currentWordBuffer[cursorPos + 1] = '\0';
          }
          // Serial.printf("L: Valid letter cycled at pos %d (word %d): %s (possibles: %s)\n", 
          //              cursorPos, currentWordIndex, currentWordBuffer, possibles.c_str());
          showMnemonicImportScreen();
        }
      } else if (buttonRightTriggered) {
        int len = strlen(currentWordBuffer);
        if (cursorPos < len) {
          // Advance cursor
          cursorPos++;
          showMnemonicImportScreen();
        } else {
          // At end: check for auto-complete or confirm
          int matchCount = 0;
          String theOnlyWord = "";
          uint16_t theOnlyIndex = 0;
          for (int i = 0; i < 2048; i++) {
            if (strncmp(wordlist[i], currentWordBuffer, len) == 0) {
              matchCount++;
              theOnlyWord = wordlist[i];
              theOnlyIndex = i;
            }
          }
          if (matchCount == 1 && len > 0) {
            // Auto-complete or confirm
            strcpy(currentWordBuffer, theOnlyWord.c_str());
            wordIndices[currentWordIndex] = theOnlyIndex;
            // Serial.printf("L: Word %d confirmed/auto-completed: %s (index %d)\n", currentWordIndex + 1, currentWordBuffer, theOnlyIndex);
            currentWordIndex++;
            if (currentWordIndex >= NUM_WORDS) {
              // Build and validate mnemonic
              String m = "";
              for (int i = 0; i < NUM_WORDS; i++) {
                m += String(wordlist[wordIndices[i]]);
                if (i < NUM_WORDS - 1) m += " ";
              }
              // Serial.println("L: Imported mnemonic: " + m);
              if (validateMnemonic(m)) {
                loadedMnemonic = m;
                bool saveOk = false;
                if (prefs.begin(PREFS_NAMESPACE, false)) {
                  if (prefs.putString(MNEMONIC_KEY, m.c_str()) && prefs.putBool(PROVISIONED_KEY, true)) {
                    saveOk = true;
                    provisioned = true;
                  }
                  prefs.end();
                }
                if (saveOk) {
                  // Serial.println("L: Imported mnemonic saved, proceeding to Password Entry");
                  currentState = STATE_PASSWORD_ENTRY;
                  currentDigitIndex = 0;
                  currentCharIndex = 0;
                  currentCharsetMode = MODE_NUMBERS;
                  memset(password, '_', PIN_LENGTH);
                  password[PIN_LENGTH] = '\0';
                } else {
                  errorMessage = "Save Failed!";
                  displayErrorScreen(errorMessage);
                  currentState = STATE_ERROR;
                }
              } else {
                errorMessage = "Invalid Checksum!";
                displayErrorScreen(errorMessage);
                currentState = STATE_ERROR;
                strcpy(currentWordBuffer, "");
                cursorPos = 0;
              }
            } else {
              strcpy(currentWordBuffer, "");
              cursorPos = 0;
              showMnemonicImportScreen();
              // Serial.printf("L: Word %d entered, now word %d\n", currentWordIndex, currentWordIndex + 1);
            }
          } else if (getFirstMatchingWord(currentWordBuffer) == "None") {
            // Invalid prefix
            // Serial.println("E: Invalid prefix: no matching word for '" + String(currentWordBuffer) + "'");
            tft.fillScreen(TFT_RED);
            tft.setTextColor(TFT_WHITE, TFT_RED);
            tft.setTextDatum(MC_DATUM);
            tft.setTextSize(2);
            tft.drawString("Invalid Prefix!", tft.width() / 2, tft.height() / 2);
            delay(1000);
            showMnemonicImportScreen();
          } else {
            // Continue typing: append first possible letter
            String possibles = getPossibleNextLetters(currentWordBuffer, len);
            if (possibles.length() > 0) {
              currentWordBuffer[len] = possibles.charAt(0);
              currentWordBuffer[len + 1] = '\0';
              cursorPos = len + 1;
              // Serial.println("L: Appended first possible letter: " + String(currentWordBuffer));
              showMnemonicImportScreen();
            } else {
              // Serial.println("L: No possible next letters");
              showMnemonicImportScreen();
            }
          }
        }
      }
      break;

    case STATE_PASSWORD_ENTRY:
      if (redrawScreen) {
          showPasswordEntryScreen();
          // Serial.println("L: Password Entry Screen Redrawn");
      }
      if (buttonConfirmTriggered) {
        password[currentDigitIndex] = charsetModes[currentCharsetMode][currentCharIndex];
        int effectiveLength = currentDigitIndex + 1;
        password[effectiveLength] = '\0';
        // Serial.print("L: Full Password Confirmed via OK button: ");
        // Serial.println(password);
        passwordConfirmed = true;
        cachedRotationIndex = -1;
        cachedParentKey = HDPrivateKey();
        hdWalletKey = HDPrivateKey();
        currentState = STATE_BLOCKCHAIN_SELECTION;
        selectedBlockchainIndex = 0;
      } else if (buttonCharsetTriggered) {
        currentCharsetMode = static_cast<CharsetMode>((currentCharsetMode + 1) % NUM_MODES);
        currentCharIndex = 0;
        showPasswordEntryScreen();
      } else if (buttonDecrementTriggered) {
          int sz = modeSizes[currentCharsetMode];
          currentCharIndex = (currentCharIndex + sz - 1) % sz;
          showPasswordEntryScreen();
          // Serial.printf("L: Char decremented to %c at index %d\n", charsetModes[currentCharsetMode][currentCharIndex], currentDigitIndex);
      } else if (buttonIncrementTriggered) {
          int sz = modeSizes[currentCharsetMode];
          currentCharIndex = (currentCharIndex + 1) % sz;
          showPasswordEntryScreen();
          // Serial.printf("L: Char incremented to %c at index %d\n", charsetModes[currentCharsetMode][currentCharIndex], currentDigitIndex);
      } else if (buttonPrevTriggered) {
          if (currentDigitIndex > 0) {
              currentDigitIndex--;
              char saved = password[currentDigitIndex];
              bool found = false;
              for (int m = 0; m < NUM_MODES && !found; m++) {
                  for (int i = 0; charsetModes[m][i] != '\0'; i++) {
                      if (charsetModes[m][i] == saved) {
                          currentCharsetMode = static_cast<CharsetMode>(m);
                          currentCharIndex = i;
                          found = true;
                          break;
                      }
                  }
              }
              if (!found) currentCharIndex = 0;
              showPasswordEntryScreen();
          }
      } else if (buttonRightTriggered) {
          // Serial.printf("L: Right Button (Next) Pressed at digit index %d\n", currentDigitIndex);
          password[currentDigitIndex] = charsetModes[currentCharsetMode][currentCharIndex];
          currentDigitIndex++;
          currentCharIndex = 0;  // Reset character index to 0 for the new digit
          if (currentDigitIndex >= PIN_LENGTH) {
              password[PIN_LENGTH] = '\0';
              // Serial.print("L: Full Password Entered via Next button: ");
              // Serial.println(password);
              passwordConfirmed = true;
              cachedRotationIndex = -1; // Invalidate cache
              cachedParentKey = HDPrivateKey(); // Clear cached key
              hdWalletKey = HDPrivateKey(); // Clear base key
              currentState = STATE_BLOCKCHAIN_SELECTION;
              selectedBlockchainIndex = 0;
          } else {
              showPasswordEntryScreen();
              // Serial.printf("L: Char entered via Next, index now %d\n", currentDigitIndex);
          }
      }
      break;

    case STATE_WAKE_SETUP: {
      const char* title = wakeSetupConfirming ? "Confirm Wake PIN" : "Set Wake PIN";
      const char* subtitle = wakeSetupConfirming ? "Re-enter to confirm" : "6 digits - required on wake";
      if (redrawScreen) {
        showWakePinScreen(title, subtitle);
      }
      if (buttonDecrementTriggered) {
        wakeCurrentDigit = (wakeCurrentDigit + 9) % 10;
        showWakePinScreen(title, subtitle);
      } else if (buttonIncrementTriggered) {
        wakeCurrentDigit = (wakeCurrentDigit + 1) % 10;
        showWakePinScreen(title, subtitle);
      } else if (buttonPrevTriggered) {
        if (wakeDigitIndex > 0) {
          wakeDigitIndex--;
          wakeCurrentDigit = wakeBuffer[wakeDigitIndex] - '0';
          showWakePinScreen(title, subtitle);
        } else if (wakeSetupConfirming) {
          wakeSetupConfirming = false;
          resetWakeEntry();
          showWakePinScreen("Set Wake PIN", "6 digits - required on wake");
        } else {
          // Back out of PIN setup without changes
          currentState = STATE_WALLET_VIEW;
          forceRedraw = true;
        }
      } else if (buttonRightTriggered) {
        wakeBuffer[wakeDigitIndex] = '0' + wakeCurrentDigit;
        if (wakeDigitIndex < WAKE_PIN_LEN - 1) {
          wakeDigitIndex++;
          wakeCurrentDigit = 0;
          showWakePinScreen(title, subtitle);
        } else {
          wakeBuffer[WAKE_PIN_LEN] = '\0';
          if (!wakeSetupConfirming) {
            strncpy(wakeSetupFirst, wakeBuffer, WAKE_PIN_LEN + 1);
            wakeSetupConfirming = true;
            resetWakeEntry();
            showWakePinScreen("Confirm Wake PIN", "Re-enter to confirm");
          } else if (strncmp(wakeSetupFirst, wakeBuffer, WAKE_PIN_LEN) == 0) {
            if (saveWakePin(wakeBuffer)) {
              tft.fillScreen(TFT_DARKGREEN);
              tft.setTextColor(TFT_WHITE, TFT_DARKGREEN);
              tft.setTextDatum(MC_DATUM);
              tft.setTextSize(2);
              tft.drawString("Wake PIN Set", tft.width() / 2, tft.height() / 2);
              delay(1200);
              memset(wakeSetupFirst, 0, sizeof(wakeSetupFirst));
            } else {
              tft.fillScreen(TFT_RED);
              tft.setTextColor(TFT_WHITE, TFT_RED);
              tft.setTextDatum(MC_DATUM);
              tft.setTextSize(2);
              tft.drawString("Save Failed", tft.width() / 2, tft.height() / 2);
              delay(1200);
            }
            memset(wakeBuffer, 0, sizeof(wakeBuffer));
            wakeDigitIndex = 0;
            wakeCurrentDigit = 0;
            currentState = STATE_WALLET_VIEW;
            forceRedraw = true;
          } else {
            tft.fillScreen(TFT_RED);
            tft.setTextColor(TFT_WHITE, TFT_RED);
            tft.setTextDatum(MC_DATUM);
            tft.setTextSize(2);
            tft.drawString("PINs Don't Match", tft.width() / 2, tft.height() / 2);
            delay(1200);
            wakeSetupConfirming = false;
            memset(wakeSetupFirst, 0, sizeof(wakeSetupFirst));
            resetWakeEntry();
            showWakePinScreen("Set Wake PIN", "6 digits - required on wake");
          }
        }
      }
      break;
    }
    case STATE_WAKE_UNLOCK: {
      char subtitle[40];
      int remaining = WAKE_MAX_ATTEMPTS - wakeFailCount;
      snprintf(subtitle, sizeof(subtitle), "%d attempt%s remaining", remaining, remaining == 1 ? "" : "s");
      if (redrawScreen) {
        showWakePinScreen("Enter Wake PIN", subtitle);
      }
      if (buttonDecrementTriggered) {
        wakeCurrentDigit = (wakeCurrentDigit + 9) % 10;
        showWakePinScreen("Enter Wake PIN", subtitle);
      } else if (buttonIncrementTriggered) {
        wakeCurrentDigit = (wakeCurrentDigit + 1) % 10;
        showWakePinScreen("Enter Wake PIN", subtitle);
      } else if (buttonPrevTriggered) {
        if (wakeDigitIndex > 0) {
          wakeDigitIndex--;
          wakeCurrentDigit = wakeBuffer[wakeDigitIndex] - '0';
          showWakePinScreen("Enter Wake PIN", subtitle);
        }
      } else if (buttonRightTriggered) {
        wakeBuffer[wakeDigitIndex] = '0' + wakeCurrentDigit;
        if (wakeDigitIndex < WAKE_PIN_LEN - 1) {
          wakeDigitIndex++;
          wakeCurrentDigit = 0;
          showWakePinScreen("Enter Wake PIN", subtitle);
        } else {
          wakeBuffer[WAKE_PIN_LEN] = '\0';
          if (verifyWakePin(wakeBuffer)) {
            storeWakeFailCount(0);
            memset(wakeBuffer, 0, sizeof(wakeBuffer));
            currentState = stateBeforeSleep;
            forceRedraw = true;
          } else {
            int fails = wakeFailCount + 1;
            storeWakeFailCount(fails);
            memset(wakeBuffer, 0, sizeof(wakeBuffer));
            wakeDigitIndex = 0;
            wakeCurrentDigit = 0;
            if (fails >= WAKE_MAX_ATTEMPTS) {
              wipeSeedAndPowerOff(); // does not return
            }
            snprintf(subtitle, sizeof(subtitle), "%d attempt%s remaining",
                     WAKE_MAX_ATTEMPTS - fails, (WAKE_MAX_ATTEMPTS - fails) == 1 ? "" : "s");
            showWakePinScreen("Enter Wake PIN", subtitle);
          }
        }
      }
      break;
    }
    case STATE_BLOCKCHAIN_SELECTION:
      if (redrawScreen) {
          showBlockchainSelectionScreen();
          // Serial.println("L: Blockchain Selection Screen Redrawn");
      }
      if (buttonLeftTriggered) {
          selectedBlockchainIndex = (selectedBlockchainIndex + 1) % NUM_BLOCKCHAINS;
          // Serial.printf("L: Blockchain cycled to %s (index %d)\n", blockchains[selectedBlockchainIndex].name, selectedBlockchainIndex);
          showBlockchainSelectionScreen();
      } else if (buttonRightTriggered) {
          // Serial.printf("L: Blockchain selected: %s (index %d)\n", blockchains[selectedBlockchainIndex].name, selectedBlockchainIndex);
          if (prefs.begin(PREFS_NAMESPACE, false)) {
              prefs.putInt(BLOCKCHAIN_INDEX_KEY, selectedBlockchainIndex);
              prefs.end();
          }
          if (provisioned && loadedMnemonic.length() > 10 && passwordConfirmed) {
              // Serial.println("L: Mnemonic loaded and PIN confirmed, proceeding to Wallet View");
              currentState = STATE_WALLET_VIEW;
              currentRotationIndex = 0;
          } else {
              // Serial.println("W: Provisioned or mnemonic missing after blockchain selection");
              errorMessage = "Wallet Setup Error";
              displayErrorScreen(errorMessage);
              currentState = STATE_ERROR;
          }
      }
      break;

    case STATE_WALLET_VIEW: {
        bool walletNeedsRedraw = redrawScreen;
        if (blockchains[selectedBlockchainIndex].pqMode) {
            if (buttonChainTriggered) {
                pqClearWallet();
                pqKeyPrepared = false;
                pqKeyRotation = -1;
                pqFrameIndex = 0;
                currentState = STATE_BLOCKCHAIN_SELECTION;
                goto end_wallet_view_logic;
            }
            if (!passwordConfirmed || loadedMnemonic.length() == 0) {
                displayErrorScreen("PIN Not Confirmed");
                goto end_wallet_view_logic;
            }
            if (!pqKeyPrepared || pqKeyRotation != currentRotationIndex) {
                if (!pqPrepareWallet(loadedMnemonic.c_str(), password, currentRotationIndex)) {
                    displayErrorScreen("PQ Key Generation Failed");
                    goto end_wallet_view_logic;
                }
                pqKeyPrepared = true;
                pqKeyRotation = currentRotationIndex;
                pqFrameIndex = 0;
                pqLastAutoAdvanceMs = millis();
                walletNeedsRedraw = true;
            }
            if (buttonRightTriggered) {
                currentRotationIndex = (currentRotationIndex + 1) % (MAX_ROTATION_INDEX + 1);
                pqFrameIndex = 0;
                pqLastAutoAdvanceMs = millis();
                walletNeedsRedraw = true;
            }
            if (buttonLeftTriggered) {
                currentRotationIndex = (currentRotationIndex + MAX_ROTATION_INDEX) % (MAX_ROTATION_INDEX + 1);
                pqFrameIndex = 0;
                pqLastAutoAdvanceMs = millis();
                walletNeedsRedraw = true;
            }
            if (pqFrameCount() > 1 && millis() - pqLastAutoAdvanceMs >= 600) {
                pqFrameIndex = (pqFrameIndex + 1) % pqFrameCount();
                pqLastAutoAdvanceMs = millis();
                walletNeedsRedraw = true;
            }
            if (walletNeedsRedraw) {
                String frame = pqFrameAt(pqFrameIndex);
                if (frame.length() == 0) {
                    displayErrorScreen("PQ QR Frame Error");
                } else {
                    displaySingleRotationQR(pqFrameIndex, frame, "PQ", 12);
                }
            }
            goto end_wallet_view_logic;
        }
        if (buttonSecretTriggered) {
            // Serial.println("L: Wallet: Secret Button -> Show Secret Mnemonic");
            currentState = STATE_SHOW_SECRET_MNEMONIC;
            goto end_wallet_view_logic;
        } else if (buttonJumpTriggered) {
            // Serial.println("L: Wallet: Jump Button -> Jump Entry");
            currentState = STATE_JUMP_ENTRY;
            currentJumpDigitIndex = 0;
            currentJumpDigitValue = 0;
            goto end_wallet_view_logic;
        } else if (buttonLeftTriggered && currentRotationIndex > 0) {
            currentRotationIndex--;
            // Serial.printf("L: Wallet: Prev Rotation -> %d\n", currentRotationIndex);
            walletNeedsRedraw = true;
        } else if (buttonSoloTriggered) {
            soloMode = !soloMode;
            walletNeedsRedraw = true;   
        } else if (buttonWakePinTriggered) {
            // Serial.println("L: Wallet: PIN Button -> Wake PIN Setup");
            startWakeSetup();
            goto end_wallet_view_logic;
        } else if (buttonChainTriggered) {
            // Serial.println("L: Wallet: Chain Button -> Blockchain Selection");
            cachedRotationIndex = -1;
            cachedParentKey = HDPrivateKey();
            cachedPrevParentKey = HDPrivateKey();
            cachedPrevRotationIndex = -1;
            hdWalletKey = HDPrivateKey();
            currentState = STATE_BLOCKCHAIN_SELECTION;
            goto end_wallet_view_logic;
        } else if (buttonRightTriggered) {
            currentRotationIndex = (currentRotationIndex + 1) % (MAX_ROTATION_INDEX + 1);
            // Serial.printf("L: Wallet: Next Rotation -> %d\n", currentRotationIndex);
            walletNeedsRedraw = true;
        }

        if (walletNeedsRedraw) {
            // Serial.printf("L: Redrawing Wallet R%d\n", currentRotationIndex);
            // Serial.print("L: Heap Before Wallet Redraw: ");
            // Serial.println(heap_caps_get_free_size(MALLOC_CAP_DEFAULT));

            if (loadedMnemonic.length() == 0) {
                errorMessage = "Mnemonic Missing!";
                displayErrorScreen(errorMessage);
                break;
            }
            if (!passwordConfirmed) {
                errorMessage = "PIN Not Confirmed";
                displayErrorScreen(errorMessage);
                break;
            }

            // Derive base wallet key if not already derived
            if (!hdWalletKey.isValid()) {
                // Serial.println("L: Validating mnemonic and deriving keys...");
                if (!validateMnemonic(loadedMnemonic)) {
                    errorMessage = "Invalid Mnemonic Checksum";
                    displayErrorScreen(errorMessage);
                    passwordConfirmed = false;
                    currentDigitIndex = 0;
                    currentCharIndex = 0;
                    currentCharsetMode = MODE_NUMBERS;
                    memset(password, '_', PIN_LENGTH);
                    password[PIN_LENGTH] = '\0';
                    currentState = STATE_ERROR;
                    break;
                }
                HDPrivateKey hdMasterKey(loadedMnemonic, "", blockchains[selectedBlockchainIndex].network);
                if (!hdMasterKey.isValid()) {
                    errorMessage = "MasterKey Invalid";
                    displayErrorScreen(errorMessage);
                    passwordConfirmed = false;
                    currentDigitIndex = 0;
                    currentCharIndex = 0;
                    currentCharsetMode = MODE_NUMBERS;
                    memset(password, '_', PIN_LENGTH);
                    password[PIN_LENGTH] = '\0';
                    currentState = STATE_ERROR;
                    break;
                }
                // Serial.println("L: Deriving secure path...");
                hdWalletKey = deriveSecurePath(hdMasterKey, String(password));
                if (!hdWalletKey.isValid()) {
                    errorMessage = "Base Wallet Derivation Failed";
                    displayErrorScreen(errorMessage);
                    passwordConfirmed = false;
                    currentDigitIndex = 0;
                    currentCharIndex = 0;
                    currentCharsetMode = MODE_NUMBERS;
                    memset(password, '_', PIN_LENGTH);
                    password[PIN_LENGTH] = '\0';
                    currentState = STATE_ERROR;
                    break;
                }
                // Serial.println("L: Base wallet path derived");
            }

            // Compute rotation path segment
            String rotationPathSegment = "";
            uint32_t indices[3];
            for (int l = 0; l < 3; l++) {
                indices[l] = deriveIndex(String(password), l);
                rotationPathSegment += (l > 0 ? "/" : "") + String(indices[l]) + "'";
            }

            // Derive current key
            static bool cacheNeedsSave = false;
            uint8_t depth;
            if (cachedRotationIndex != currentRotationIndex) {
                unsigned long startTime = millis();
                // Serial.printf("L: Cache miss (cached: %d, target: %d), deriving key\n", cachedRotationIndex, currentRotationIndex);
                uint8_t parentFingerprint[4];
                if (cachedRotationIndex == -1 || currentRotationIndex < cachedRotationIndex) {
                    cachedParentKey = hdWalletKey;
                    depth = hdWalletKey.depth;
                    computeFingerprint(hdWalletKey.publicKey(), parentFingerprint);
                    for (int r = 0; r < currentRotationIndex; r++) {
                        if (r == currentRotationIndex - 1) {
                            prevPrevParentKey = cachedParentKey;
                        }
                        cachedParentKey = cachedParentKey.derive(rotationPathSegment.c_str());
                        depth += 3;
                        computeFingerprint(cachedParentKey.publicKey(), parentFingerprint);
                    }
                } else if (currentRotationIndex == cachedRotationIndex + 1) {
                    depth = cachedParentKey.depth;
                    computeFingerprint(cachedParentKey.publicKey(), parentFingerprint);
                    prevPrevParentKey = cachedParentKey;
                    cachedParentKey = cachedParentKey.derive(rotationPathSegment.c_str());
                    depth += 3;
                    computeFingerprint(cachedParentKey.publicKey(), parentFingerprint);
                } else {
                    cachedParentKey = hdWalletKey;
                    depth = hdWalletKey.depth;
                    computeFingerprint(hdWalletKey.publicKey(), parentFingerprint);
                    for (int r = 0; r < currentRotationIndex; r++) {
                        if (r == currentRotationIndex - 1) {
                            prevPrevParentKey = cachedParentKey;
                        }
                        cachedParentKey = cachedParentKey.derive(rotationPathSegment.c_str());
                        depth += 3;
                        computeFingerprint(cachedParentKey.publicKey(), parentFingerprint);
                    }
                }
                if (!cachedParentKey.isValid()) {
                    errorMessage = "Parent Key Invalid (Rotation " + String(currentRotationIndex) + ")";
                    displayErrorScreen(errorMessage);
                    goto end_wallet_view_logic;
                }
                // Update previous key cache for next iteration
                if (currentRotationIndex > 0) {
                    // Serial.printf("L: %d, %d, %d\n", currentRotationIndex, cachedRotationIndex, cachedPrevRotationIndex);
                    cachedPrevParentKey = (currentRotationIndex == cachedRotationIndex + 1 && cachedPrevRotationIndex == currentRotationIndex - 1) ? cachedParentKey : prevPrevParentKey;
                    cachedPrevRotationIndex = currentRotationIndex - 1;
                } else {
                    cachedPrevParentKey = HDPrivateKey();
                    cachedPrevRotationIndex = -1;
                }
                cachedRotationIndex = currentRotationIndex;
                cacheNeedsSave = true;
                // Serial.printf("L: Key derivation took %lu ms, final depth: %d\n", millis() - startTime, depth);
            }

            HDPrivateKey currentKey = cachedParentKey;
            if (!currentKey.isValid()) {
                errorMessage = "Current Key Invalid";
                displayErrorScreen(errorMessage);
                goto end_wallet_view_logic;
            }

            // Derive keys for n+1 and n+2
            HDPrivateKey preRotatedKey = currentKey.derive(rotationPathSegment.c_str());
            if (!preRotatedKey.isValid()) {
                errorMessage = "Pre-Rotated Key Invalid";
                displayErrorScreen(errorMessage);
                goto end_wallet_view_logic;
            }
            HDPrivateKey twicePreRotatedKey = preRotatedKey.derive(rotationPathSegment.c_str());
            if (!twicePreRotatedKey.isValid()) {
                errorMessage = "Twice-Pre-Rotated Key Invalid";
                displayErrorScreen(errorMessage);
                goto end_wallet_view_logic;
            }

            // Derive previous key (n-1) using cache
            String public_key_hash_prev = "";
            if (currentRotationIndex > 0) {
                unsigned long prevStartTime = millis();
                HDPrivateKey prevParentKey;
                if (cachedPrevRotationIndex == currentRotationIndex - 1 && cachedPrevParentKey.isValid()) {
                    // Serial.printf("L: Using cached prev key for rotation %d\n", cachedPrevRotationIndex);
                    prevParentKey = prevPrevParentKey;
                } else {
                    // Serial.printf("L: Prev cache miss (cached: %d, target: %d), deriving prev key\n", cachedPrevRotationIndex, currentRotationIndex - 1);
                    prevParentKey = (cachedRotationIndex == currentRotationIndex && cachedParentKey.isValid()) ? cachedParentKey : hdWalletKey;
                    depth = prevParentKey.depth;
                    int startIndex = (prevParentKey == hdWalletKey) ? 0 : currentRotationIndex - 1;
                    for (int r = startIndex; r < currentRotationIndex - 1; r++) {
                        unsigned long derivStart = millis();
                        prevParentKey = prevParentKey.derive(rotationPathSegment.c_str());
                        depth += 3;
                        // Serial.printf("L: Prev derivation step %d took %lu ms\n", r, millis() - derivStart);
                    }
                    if (!prevParentKey.isValid()) {
                        errorMessage = "Prev Parent Key Invalid (Rotation " + String(currentRotationIndex - 1) + ")";
                        displayErrorScreen(errorMessage);
                        goto end_wallet_view_logic;
                    }
                    cachedPrevParentKey = prevParentKey;
                    cachedPrevRotationIndex = currentRotationIndex - 1;
                }

                // ONLY CHANGE: Bitcoin uses bech32 instead of legacy address
                const char* chainName = blockchains[selectedBlockchainIndex].name;
                if (strcmp(chainName, "Bitcoin") == 0) {
                    public_key_hash_prev = getTaprootAddress(prevParentKey);
                } else if (strcmp(chainName, "BSC") == 0 || strcmp(chainName, "Base") == 0) {
                    PublicKey prevPub = prevParentKey.publicKey();
                    prevPub.compressed = false;
                    unsigned char hash_n_minus_1[32];
                    public_key_hash_prev = keccak256Address(prevPub, hash_n_minus_1);
                } else {
                    public_key_hash_prev = prevParentKey.publicKey().address(blockchains[selectedBlockchainIndex].network);
                }

                if (public_key_hash_prev.length() == 0) {
                    errorMessage = "Prev Address Gen Error";
                    displayErrorScreen(errorMessage);
                    goto end_wallet_view_logic;
                }
                // Serial.printf("L: Previous key derivation and address gen took %lu ms\n", millis() - prevStartTime);
            } else {
                cachedPrevParentKey = HDPrivateKey();
                cachedPrevRotationIndex = -1;
            }

            // Save cache periodically
            if (cacheNeedsSave && currentRotationIndex % 10 == 0) {
                if (prefs.begin(PREFS_NAMESPACE, false)) {
                    uint8_t privateKey[32];
                    cachedParentKey.getSecret(privateKey);
                    String privateKeyHex = bytesToHex(privateKey, 32);
                    uint8_t chaincode[32];
                    memcpy(chaincode, cachedParentKey.chainCode, 32);
                    String chaincodeHex = bytesToHex(chaincode, 32);
                    uint8_t currentDepth = cachedParentKey.depth;
                    uint8_t fingerprint[4];
                    computeFingerprint(cachedParentKey.publicKey(), fingerprint);
                    String parentFingerprintHex = bytesToHex(fingerprint, 4);
                    prefs.putString("CACHED_KEY", privateKeyHex.c_str());
                    prefs.putString(CHAINCODE_KEY, chaincodeHex.c_str());
                    prefs.putInt(ROTATION_INDEX_KEY, currentRotationIndex);
                    prefs.putUChar("CACHED_DEPTH", currentDepth);
                    prefs.putString("CACHED_FINGERPRINT", parentFingerprintHex.c_str());
                    prefs.putULong("CACHED_CHILD_NUM", indices[2]);

                    if (cachedPrevParentKey.isValid()) {
                        uint8_t prevPrivateKey[32];
                        cachedPrevParentKey.getSecret(prevPrivateKey);
                        String prevPrivateKeyHex = bytesToHex(prevPrivateKey, 32);
                        uint8_t prevChaincode[32];
                        memcpy(prevChaincode, cachedPrevParentKey.chainCode, 32);
                        String prevChaincodeHex = bytesToHex(prevChaincode, 32);
                        uint8_t prevDepth = cachedPrevParentKey.depth;
                        uint8_t prevFingerprint[4];
                        computeFingerprint(cachedPrevParentKey.publicKey(), prevFingerprint);
                        String prevParentFingerprintHex = bytesToHex(prevFingerprint, 4);
                        prefs.putString("CACHED_PREV_KEY", prevPrivateKeyHex.c_str());
                        prefs.putString("CACHED_PREV_CHAINCODE", prevChaincodeHex.c_str());
                        prefs.putInt("CACHED_PREV_ROTATION", cachedPrevRotationIndex);
                        prefs.putUChar("CACHED_PREV_DEPTH", prevDepth);
                        prefs.putString("CACHED_PREV_FINGERPRINT", prevParentFingerprintHex.c_str());
                        prefs.putULong("CACHED_PREV_CHILD_NUM", indices[2]);
                        // Serial.printf("L: Saved cached prev key for rotation %d, depth %d\n", cachedPrevRotationIndex, prevDepth);
                    }
                    cacheNeedsSave = false;
                    prefs.end();
                } else {
                    // Serial.println("W: Failed to save cached keys");
                }
            }

            // Generate addresses — ONLY CHANGE HERE: Bitcoin uses bech32
            unsigned long addrStartTime = millis();
            char wif_n[64];
            char addr_n_plus_1[70];   // was 44 → now 70 (62 chars + null + safety)
            char addr_n_plus_2[70];   // was 44 → now 70
            const char* chainName = blockchains[selectedBlockchainIndex].name;
            strncpy(wif_n, currentKey.wif().c_str(), sizeof(wif_n));

            if (strcmp(chainName, "Bitcoin") == 0) {
                wif_n[sizeof(wif_n)-1] = '\0';

                String taprootAddr = getTaprootAddress(currentKey);
                // Serial.println("Direct Taproot address: " + taprootAddr);
                // Serial.println("Direct Taproot from WIF: " + currentKey.wif());
                String nextAddr1 = getTaprootAddress(preRotatedKey);
                String nextAddr2 = getTaprootAddress(twicePreRotatedKey);
                strncpy(addr_n_plus_1, nextAddr1.c_str(), sizeof(addr_n_plus_1)-1);
                strncpy(addr_n_plus_2, nextAddr2.c_str(), sizeof(addr_n_plus_2)-1);
                addr_n_plus_1[sizeof(addr_n_plus_1)-1] = '\0';
                addr_n_plus_2[sizeof(addr_n_plus_2)-1] = '\0';
            } else if (strcmp(chainName, "BSC") == 0 || strcmp(chainName, "Base") == 0) {
                unsigned char hash_n_plus_1[32];
                unsigned char hash_n_plus_2[32];
                PublicKey pubKey1 = preRotatedKey.publicKey();
                pubKey1.compressed = false;
                strncpy(addr_n_plus_1, keccak256Address(pubKey1, hash_n_plus_1).c_str(), sizeof(addr_n_plus_1));
                addr_n_plus_1[sizeof(addr_n_plus_1) - 1] = '\0';
                PublicKey pubKey2 = twicePreRotatedKey.publicKey();
                pubKey2.compressed = false;
                strncpy(addr_n_plus_2, keccak256Address(pubKey2, hash_n_plus_2).c_str(), sizeof(addr_n_plus_2));
                addr_n_plus_2[sizeof(addr_n_plus_2) - 1] = '\0';
                // Serial.println("BSC Address n+1: " + String(addr_n_plus_1));
                // Serial.println("BSC Address n+2: " + String(addr_n_plus_2));
            } else {
                wif_n[sizeof(wif_n) - 1] = '\0';
                strncpy(addr_n_plus_1, preRotatedKey.publicKey().address(blockchains[selectedBlockchainIndex].network).c_str(), sizeof(addr_n_plus_1));
                addr_n_plus_1[sizeof(addr_n_plus_1) - 1] = '\0';
                strncpy(addr_n_plus_2, twicePreRotatedKey.publicKey().address(blockchains[selectedBlockchainIndex].network).c_str(), sizeof(addr_n_plus_2));
                addr_n_plus_2[sizeof(addr_n_plus_2) - 1] = '\0';
            }
            // Serial.printf("L: Address generation took %lu ms\n", millis() - addrStartTime);

            // Validate derivations
            bool derivation_ok = true;
            String error_msg_detail = "";
            if (strlen(wif_n) == 0) {
                error_msg_detail = "WIF_n Gen Fail";
                derivation_ok = false;
            }
            if (derivation_ok && strlen(addr_n_plus_1) == 0) {
                error_msg_detail = "Addr_n+1 Gen Fail";
                derivation_ok = false;
            }
            if (derivation_ok && strlen(addr_n_plus_2) == 0) {
                error_msg_detail = "Addr_n+2 Gen Fail";
                derivation_ok = false;
            }
            if (derivation_ok && currentRotationIndex > 0 && public_key_hash_prev.length() == 0) {
                error_msg_detail = "Prev Address Gen Fail";
                derivation_ok = false;
            }

            if (derivation_ok) {
                char combinedQRData[256];
                snprintf(combinedQRData, sizeof(combinedQRData), "%s|%s|%s|%s|%d",
                        wif_n, addr_n_plus_1, addr_n_plus_2, public_key_hash_prev.c_str(), currentRotationIndex);
                // Serial.println("QR Data: " + String(combinedQRData));
                // Serial.println("QR Data Length: " + String(strlen(combinedQRData)));
                if (soloMode) {
                    const char* chainName = blockchains[selectedBlockchainIndex].name;
                    if (strcmp(chainName, "BSC") == 0 || strcmp(chainName, "Base") == 0) {
                        // BSC → raw 64-hex private key
                        uint8_t secret[32];
                        currentKey.getSecret(secret);
                        snprintf(combinedQRData, sizeof(combinedQRData), "%s",
                                bytesToHex(secret, 32).c_str());
                    } else {
                        // Bitcoin / YadaCoin → just the WIF
                        snprintf(combinedQRData, sizeof(combinedQRData), "%s",
                                currentKey.wif().c_str());
                    }
                } else {
                    // original combined payload
                    snprintf(combinedQRData, sizeof(combinedQRData), "%s|%s|%s|%s|%d",
                            wif_n, addr_n_plus_1, addr_n_plus_2,
                            public_key_hash_prev.c_str(), currentRotationIndex);
                }
                int estimatedQrVersion = 12;
                displaySingleRotationQR(currentRotationIndex, String(combinedQRData), "Rotation", estimatedQrVersion);
            } else {
                displayErrorScreen(error_msg_detail.length() > 0 ? error_msg_detail : "Derivation Error");
            }
            // Serial.print("L: Heap After Wallet Redraw: ");
            // Serial.println(heap_caps_get_free_size(MALLOC_CAP_DEFAULT));
        }
        end_wallet_view_logic:;
        break;
    }

    case STATE_SHOW_SECRET_MNEMONIC:
      if (redrawScreen) displaySecretMnemonicScreen(loadedMnemonic);
      if (buttonLeftTriggered) {
        // Serial.println("L: Exit Secret Mnemonic screen.");
        currentState = STATE_WALLET_VIEW;
      } else if (buttonRightTriggered) {
        // Serial.println("L: Import new mnemonic from Secret screen.");
        currentState = STATE_MNEMONIC_IMPORT;
        memset(wordIndices, 0, sizeof(wordIndices));
        strcpy(currentWordBuffer, "");
        currentWordIndex = 0;
        cursorPos = 0;
      }
      break;

    case STATE_JUMP_ENTRY:
      if (redrawScreen) {
          showJumpEntryScreen();
          // Serial.println("L: Jump Entry Screen Redrawn");
      }
      if (buttonDecrementTriggered) {
          currentJumpDigitValue = (currentJumpDigitValue + 9) % 10;
          showJumpEntryScreen();
          // Serial.printf("L: Jump Digit decremented to %d at index %d\n", currentJumpDigitValue, currentJumpDigitIndex);
      } else if (buttonIncrementTriggered) {
          currentJumpDigitValue = (currentJumpDigitValue + 1) % 10;
          showJumpEntryScreen();
          // Serial.printf("L: Jump Digit incremented to %d at index %d\n", currentJumpDigitValue, currentJumpDigitIndex);
      } else if (buttonRightTriggered) {
          // Serial.printf("L: Jump Right Button (Next/OK) Pressed at digit index %d\n", currentJumpDigitIndex);
          jumpIndex[currentJumpDigitIndex] = currentJumpDigitValue + '0';
          currentJumpDigitIndex++;
          currentJumpDigitValue = 0;
          if (currentJumpDigitIndex >= JUMP_INDEX_LENGTH) {
              jumpIndex[JUMP_INDEX_LENGTH] = '\0';
              // Serial.print("L: Full Jump Index Entered: ");
              // Serial.println(jumpIndex);
              int newRotationIndex = 0;
              for (int i = 0; i < JUMP_INDEX_LENGTH; i++) {
                  if (jumpIndex[i] >= '0' && jumpIndex[i] <= '9') {
                      newRotationIndex = newRotationIndex * 10 + (jumpIndex[i] - '0');
                  } else {
                      newRotationIndex = 0;
                      break;
                  }
              }
              if (newRotationIndex >= 0 && newRotationIndex <= MAX_ROTATION_INDEX) {
                  currentRotationIndex = newRotationIndex;
                  // Serial.printf("L: Jump to Rotation Index %d\n", currentRotationIndex);
                  // Invalidate cache to force re-derivation
                  cachedRotationIndex = -1;
                  currentState = STATE_WALLET_VIEW;
              } else {
                  errorMessage = "Invalid Rotation Index";
                  // Serial.println("E: " + errorMessage);
                  displayErrorScreen(errorMessage);
                  currentState = STATE_ERROR;
                  currentJumpDigitIndex = 0;
                  currentJumpDigitValue = 0;
                  memset(jumpIndex, '_', JUMP_INDEX_LENGTH);
                  jumpIndex[JUMP_INDEX_LENGTH] = '\0';
              }
          } else {
              showJumpEntryScreen();
              // Serial.printf("L: Jump Digit entered, index now %d\n", currentJumpDigitIndex);
          }
      }
      break;

    case STATE_ERROR:
      if (buttonLeftTriggered) {
        // Serial.println("L: Error Acknowledged.");
        currentState = STATE_WALLET_TYPE_SELECTION; // Return to wallet type selection
        currentDigitIndex = 0;
        currentCharIndex = 0;
        currentCharsetMode = MODE_NUMBERS;
        passwordConfirmed = false;
        memset(password, '_', PIN_LENGTH);
        password[PIN_LENGTH] = '\0';
        cursorPos = 0;
        strcpy(currentWordBuffer, "");
      }
      break;

    default:
      // Serial.printf("E: Unknown State %d\n", currentState);
      errorMessage = "Unknown State Error";
      displayErrorScreen(errorMessage);
      currentState = STATE_WALLET_TYPE_SELECTION; // Revert to wallet type selection on error
      currentDigitIndex = 0;
      currentCharIndex = 0;
      currentCharsetMode = MODE_NUMBERS;
      passwordConfirmed = false;
      memset(password, '_', PIN_LENGTH);
      password[PIN_LENGTH] = '\0';
      cursorPos = 0;
      strcpy(currentWordBuffer, "");
      break;
  }
}

String getPossibleNextLetters(const char* buffer, int prefixLen) {
  bool hasLetter[26] = {false};
  for (int i = 0; i < 2048; i++) {
    if (strncmp(wordlist[i], buffer, prefixLen) == 0 && strlen(wordlist[i]) > prefixLen) {
      char nextChar = wordlist[i][prefixLen];
      int idx = getLetterIndex(nextChar);
      if (idx >= 0) hasLetter[idx] = true;
    }
  }
  String possibles = "";
  for (int j = 0; j < 26; j++) {
    if (hasLetter[j]) possibles += alphabet[j];
  }
  return possibles;
}

String getFirstMatchingWord(const char* prefix) {
  int prefixLen = strlen(prefix);
  for (int i = 0; i < 2048; i++) {
    if (strncmp(wordlist[i], prefix, prefixLen) == 0) {
      return String(wordlist[i]);
    }
  }
  return "None";
}