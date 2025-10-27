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

MicroBit uBit;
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

void generateSalt(unsigned char* salt){
    const std::string CHARACTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    std::random_device random_device;
    std::mt19937 generator(random_device());
    std::uniform_int_distribution<> distribution(0, CHARACTERS.size() - 1);

    for (int i = 0; i < 16; i++)
    {
        salt[i] = CHARACTERS[distribution(generator)];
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

void sendEncryptedCommand(const char *command) { 
    logToSerial("Command: ");
    logToSerial(command);

    unsigned char salt[16];
    generateSalt(salt);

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

    std::string encryptedCommand;
    encryptedCommand = AES_Encrypt(command, aes_key_string);
    logToSerial("encryptedCommand (Hex): ");
    logToSerial(toHex(encryptedCommand));

    ManagedString managedEncryptedCommand(toHex(encryptedCommand).append(toHex(salt_string)).c_str());

    uBit.radio.datagram.send(managedEncryptedCommand);
}

int main() {
    uBit.init();
    uBit.radio.enable();
    uBit.radio.setGroup(3);

    while(1){
        if (uBit.buttonA.isPressed() && uBit.buttonB.isPressed()){
            sendEncryptedCommand("Flip Coin");
        }
        if(uBit.buttonA.isPressed()){
            sendEncryptedCommand("Play Snake");
        }
        if(uBit.buttonB.isPressed()){
            sendEncryptedCommand("Play Invaders");
        }
        uBit.sleep(100);
    }
}