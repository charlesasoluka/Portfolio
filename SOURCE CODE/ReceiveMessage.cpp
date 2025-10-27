#include <MicroBit.h>
#include "sha256.cpp"
#include "md5.cpp"
#include <string>
#include <iostream>
#include "aes.cpp"
#include <random> 
#include <fstream>
#include <stdlib.h>
#include <cstdio>
#include "Games.cpp"

const unsigned char SHARED_SECRET[16] = "Shared Secret!!";

void generate_aes_key(const unsigned char* salt, int saltlen, const unsigned char* dpk, int dpklen, unsigned char* aes_key) {
    const int ITERATIONS = 1000;
    custom_pbkdf2_hmac_sha256(dpk, dpklen, salt, saltlen, ITERATIONS, 16, aes_key);
}

void logToSerial(const std::string& message){
    uBit.serial.send(message.c_str());
    uBit.serial.send("\r\n");
}

std::string toHex(const std::string& input){
    std::ostringstream oss;
    for (unsigned char c : input) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(c);
    }
    return oss.str();
}

unsigned char* fromHex(const std::string& hexString) {
    size_t outLength = hexString.length() / 2;
    unsigned char* byteArray = new unsigned char[outLength];

    for (size_t i = 0; i < outLength; ++i) {
        byteArray[i] = (unsigned char)std::stoi(hexString.substr(i * 2, 2), nullptr, 16);
    }
    
    return byteArray;
}

void bitwise_xnor(const std::string& hash1, const std::string& hash2, unsigned char* dpk) {
    if (hash1.length() == hash2.length() && hash1.length() % 2 == 0) {
        size_t len = hash1.length() / 2;
        unsigned char* bytes1 = fromHex(hash1);
        unsigned char* bytes2 = fromHex(hash2);

        for (size_t i = 0; i < len; ++i) {
            dpk[i] = ~(bytes1[i] ^ bytes2[i]);
        }
    }
}

void generateDPK(std::string salt, unsigned char* dpk){
    MD5 key1(SHARED_SECRET, strlen((const char*)SHARED_SECRET));
    logToSerial("Key 1: ");
    logToSerial(key1.hexdigest());
    MD5 key2(reinterpret_cast<const unsigned char*>(salt.c_str()), salt.length());
    logToSerial("Key 2: ");
    logToSerial(key2.hexdigest());
    std::string key3 = key1.hexdigest().append(key2.hexdigest());
    logToSerial("Key 3: ");
    logToSerial(key3);
    SHA256 sha256;
    std::string key4 = sha256.hash(salt);
    logToSerial("Key 4: ");
    logToSerial(key4);
    bitwise_xnor(key3, key4, dpk);
    logToSerial("Dpk: ");
    logToSerial(toHex(reinterpret_cast<char*>(dpk)));
}

void receiveEncryptedCommand(MicroBitEvent) { 
    PacketBuffer p = uBit.radio.datagram.recv();
    ManagedString receivedEncryptedCommandHex = ManagedString((const char*) p.getBytes(), p.length());
    const char* encryptedCommandWithSaltHex = receivedEncryptedCommandHex.toCharArray();

    std::string encryptedCommandWithSaltString(encryptedCommandWithSaltHex);
    logToSerial("encryptedCommandWithSalt (Hex): ");
    logToSerial(encryptedCommandWithSaltString);

    unsigned char salt[16];
    memcpy(salt, fromHex(encryptedCommandWithSaltHex + 32), 16);

    logToSerial("Salt: ");
    std::string salt_string(reinterpret_cast<char*>(salt), 16);
    logToSerial(salt_string);

    unsigned char dpk[32];
    generateDPK(salt_string, dpk);

    unsigned char aes_key[16];
    generate_aes_key((const unsigned char*)salt, sizeof(salt), (const unsigned char*)dpk, sizeof(dpk), aes_key);
    std::string aes_key_string(reinterpret_cast<char*>(aes_key), 16);
    logToSerial("Aes Key (Hex): ");
    logToSerial(toHex(aes_key_string));

    unsigned char encryptedCommand[16];
    memcpy(encryptedCommand, fromHex(encryptedCommandWithSaltHex), 16);
    std::string encryptedCommandString(reinterpret_cast<char*>(encryptedCommand), 16);

    std::string decryptedCommand;
    decryptedCommand = AES_Decrypt(encryptedCommandString, aes_key_string);
    logToSerial("Decrypted Command: ");
    logToSerial(decryptedCommand);

    if (strcmp(decryptedCommand.c_str(), "Play Snake") == 0){
        uBit.display.scroll("SNAKE v1.0");
        while(1)
            SnakeGame::snake();
    } else if(strcmp(decryptedCommand.c_str(), "Play Invaders") == 0) {
        uBit.display.scroll("INVADERS!");
        while(1)
            SpaceInvaders::spaceInvaders();
    } else if(strcmp(decryptedCommand.c_str(), "Flip Coin") == 0) {
        uBit.display.scroll("PRESS A TO FLIP A COIN!");
        while(1)
            if(uBit.buttonA.isPressed()){
                CoinFlip::coinFlip();
            }
    } else {
        uBit.display.scroll("Command Not Found");
    }
}


int main() {
    uBit.init();
    uBit.radio.enable();
    uBit.radio.setGroup(3);
   
    while(1){
        uBit.messageBus.listen(MICROBIT_ID_RADIO, MICROBIT_RADIO_EVT_DATAGRAM, receiveEncryptedCommand);
        uBit.sleep(100);
    }
}
