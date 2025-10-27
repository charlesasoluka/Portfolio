#include <cstring>
#include <fstream>
#include "sha256.h"
#include <iostream>
#include <cstring>
#include <vector>
#include <sstream>
#include <iomanip>
#include <stdint.h>

const size_t SHA256_DIGEST_LENGTH = 32; 
const int AES_KEY_LENGTH = 32;
const int ITERATIONS = 10000;

const unsigned int SHA256::sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};


void SHA256::transform(const unsigned char *message, unsigned int block_nb) {
    uint32 w[64];
    uint32 wv[8];
    uint32 t1, t2;
    const unsigned char *sub_block;
    int i, j;
    for (i = 0; i < (int)block_nb; i++) {
        sub_block = message + (i << 6);
        for (j = 0; j < 16; j++) {
            SHA2_PACK32(&sub_block[j << 2], &w[j]);
        }
        for (j = 16; j < 64; j++) {
            w[j] = SHA256_F4(w[j - 2]) + w[j - 7] + SHA256_F3(w[j - 15]) + w[j - 16];
        }
        for (j = 0; j < 8; j++) {
            wv[j] = m_h[j];
        }
        for (j = 0; j < 64; j++) {
            t1 = wv[7] + SHA256_F2(wv[4]) + SHA2_CH(wv[4], wv[5], wv[6]) + sha256_k[j] + w[j];
            t2 = SHA256_F1(wv[0]) + SHA2_MAJ(wv[0], wv[1], wv[2]);
            wv[7] = wv[6];
            wv[6] = wv[5];
            wv[5] = wv[4];
            wv[4] = wv[3] + t1;
            wv[3] = wv[2];
            wv[2] = wv[1];
            wv[1] = wv[0];
            wv[0] = t1 + t2;
        }
        for (j = 0; j < 8; j++) {
            m_h[j] += wv[j];
        }
    }
}

void SHA256::init() {
    m_h[0] = 0x6a09e667;
    m_h[1] = 0xbb67ae85;
    m_h[2] = 0x3c6ef372;
    m_h[3] = 0xa54ff53a;
    m_h[4] = 0x510e527f;
    m_h[5] = 0x9b05688c;
    m_h[6] = 0x1f83d9ab;
    m_h[7] = 0x5be0cd19;
    m_len = 0;
    m_tot_len = 0;
}

void SHA256::update(const unsigned char *message, unsigned int len) {
    unsigned int block_nb;
    unsigned int new_len, rem_len, tmp_len;
    const unsigned char *shifted_message;
    tmp_len = SHA224_256_BLOCK_SIZE - m_len;
    rem_len = len < tmp_len ? len : tmp_len;
    memcpy(&m_block[m_len], message, rem_len);
    if (m_len + len < SHA224_256_BLOCK_SIZE) {
        m_len += len;
        return;
    }
    new_len = len - rem_len;
    block_nb = new_len / SHA224_256_BLOCK_SIZE;
    shifted_message = message + rem_len;
    transform(m_block, 1);
    transform(shifted_message, block_nb);
    rem_len = new_len % SHA224_256_BLOCK_SIZE;
    memcpy(m_block, &shifted_message[block_nb << 6], rem_len);
    m_len = rem_len;
    m_tot_len += (block_nb + 1) << 6;
}

void SHA256::final(unsigned char *digest) {
    unsigned int block_nb;
    unsigned int pm_len;
    unsigned int len_b;
    int i;
    block_nb = (1 + ((SHA224_256_BLOCK_SIZE - 9) < (m_len % SHA224_256_BLOCK_SIZE)));
    len_b = (m_tot_len + m_len) << 3;
    pm_len = block_nb << 6;
    memset(m_block + m_len, 0, pm_len - m_len);
    m_block[m_len] = 0x80;
    SHA2_UNPACK32(len_b, m_block + pm_len - 4);
    transform(m_block, block_nb);
    for (i = 0; i < 8; i++) {
        SHA2_UNPACK32(m_h[i], &digest[i << 2]);
    }
}

std::vector<unsigned char> sha256(const unsigned char* data, size_t len) {
    unsigned char digest[SHA256::DIGEST_SIZE];
    memset(digest, 0, SHA256::DIGEST_SIZE);

    SHA256 ctx;
    ctx.init();
    ctx.update(data, len);
    ctx.final(digest);

    return std::vector<unsigned char>(digest, digest + SHA256::DIGEST_SIZE);
}

void hmac_sha256(const unsigned char* key, size_t key_len, const unsigned char* data, size_t data_len, unsigned char* output) {
    const size_t BLOCK_SIZE = 64; // SHA-256 block size
    unsigned char key_block[BLOCK_SIZE] = {0};

    // Prepare key block
    if (key_len > BLOCK_SIZE) {
        auto hashed_key = sha256(key, key_len); // Hash long keys
        memcpy(key_block, hashed_key.data(), hashed_key.size());
    } else {
        memcpy(key_block, key, key_len); // Copy short keys
    }

    unsigned char o_key_pad[BLOCK_SIZE];
    unsigned char i_key_pad[BLOCK_SIZE];

    // XOR key with inner and outer padding
    for (size_t i = 0; i < BLOCK_SIZE; ++i) {
        o_key_pad[i] = key_block[i] ^ 0x5c;
        i_key_pad[i] = key_block[i] ^ 0x36;
    }

    // Perform HMAC
    auto inner_hash = sha256(i_key_pad, BLOCK_SIZE);
    inner_hash.insert(inner_hash.end(), data, data + data_len);
    auto inner_digest = sha256(inner_hash.data(), inner_hash.size());

    std::vector<unsigned char> outer_hash(o_key_pad, o_key_pad + BLOCK_SIZE);
    outer_hash.insert(outer_hash.end(), inner_digest.begin(), inner_digest.end());
    auto final_digest = sha256(outer_hash.data(), outer_hash.size());

    memcpy(output, final_digest.data(), final_digest.size());
}

void custom_pbkdf2_hmac_sha256(const char* pass, int passlen, const unsigned char* salt, int saltlen, int iter, int keylen, unsigned char* out) {
    const int HASH_LEN = 32; // SHA-256 produces 32-byte output
    int num_blocks = (keylen + HASH_LEN - 1) / HASH_LEN;

    std::vector<unsigned char> salt_iter(saltlen + 4);
    memcpy(salt_iter.data(), salt, saltlen);

    unsigned char U[HASH_LEN], T[HASH_LEN];

    for (int block = 1; block <= num_blocks; ++block) {
        // Append block number to salt (big-endian)
        salt_iter[saltlen] = (block >> 24) & 0xff;
        salt_iter[saltlen + 1] = (block >> 16) & 0xff;
        salt_iter[saltlen + 2] = (block >> 8) & 0xff;
        salt_iter[saltlen + 3] = block & 0xff;

        // First iteration
        hmac_sha256((unsigned char*)pass, passlen, salt_iter.data(), saltlen + 4, U);
        memcpy(T, U, HASH_LEN);

        // Remaining iterations
        for (int i = 1; i < iter; ++i) {
            hmac_sha256((unsigned char*)pass, passlen, U, HASH_LEN, U);
            for (int j = 0; j < HASH_LEN; ++j) {
                T[j] ^= U[j];
            }
        }

        // Copy derived key material to output
        int to_copy = std::min(keylen, HASH_LEN);
        memcpy(out + (block - 1) * HASH_LEN, T, to_copy);
        keylen -= to_copy;
    }
}

unsigned char* generate_aes_key(const unsigned char* salt, int saltlen, const char* dpk, int dpklen) {
    unsigned char* aes_key = new unsigned char[16]; // Allocate memory for a 16-byte key
    custom_pbkdf2_hmac_sha256(dpk, dpklen, salt, saltlen, ITERATIONS, 16, aes_key);
    return aes_key;
}

void free_aes_key(char* aes_key) {
    delete[] aes_key;
}

