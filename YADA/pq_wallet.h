#pragma once
#include <Arduino.h>

bool pqPrepareWallet(const char* mnemonic, const char* secondFactor, int rotationIndex);
int pqFrameCount();
String pqFrameAt(int frameIndex);
String pqWalletAddress();
String pqPreAddress();
String pqTwiceAddress();
String pqPrevAddress();
void pqClearWallet();
