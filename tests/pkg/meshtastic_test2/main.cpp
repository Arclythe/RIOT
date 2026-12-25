// Standard Libraries
#include <cstddef>
#include <cstdint>
#include <stdio.h>
#include <string>

// offered by RIOT
#include "Ed25519.h"
#include "ztimer.h"

// Arduino Libraries
#include "Curve25519.h"
#include "SHA256.h"
#include "XEdDSA.h"

// Offered by Libmeshtasticleaf
#include "MeshCrypto.h"
#include "MeshEntropy.h"
#include "libmeshtastic_leaf.h"
#include "third_party/aes-ccm.h"
#include "MeshCryptoPKI.h"


void sha256Hash(uint8_t *data, size_t len)
{
    SHA256 hash;
    hash.reset();

    const size_t chunkSize = 16;
    size_t pos = 0;
    while (pos < len) {
        size_t remaining = len - pos;
        size_t toProcess = (remaining > chunkSize) ? chunkSize : remaining;
        hash.update(data + pos, toProcess);
        pos += toProcess;
    }

    hash.finalize(data, 32);
}

int main(void)
{
    /* Sleep so that we do not miss this message while connecting */
    ztimer_sleep(ZTIMER_SEC, 1);
    uint32_t start = ztimer_now(ZTIMER_MSEC);
    /**
    millis() can be defined as ztimer_now(ZTIMER_MSEC), be sure to include "ztimer.h"
    */
    printf("Starting meshtastic leaf on RIOT-OS\n");
    printf("You are running RIOT on a(n) %s board. CPU is %s.\n", RIOT_BOARD, RIOT_CPU);

    uint8_t secret_message[64] = "Hey! This is a secret!";
    uint8_t  alice_privkey[32], alice_pubkey[32];
    libmeshtastic_leaf::MeshCryptoPKI::generateKeyPair(alice_pubkey, alice_privkey);
    libmeshtastic_leaf::MeshCryptoPKI alice_pki;
    alice_pki.setPrivateKey(alice_privkey);

    printf("Begin XEdDSA Signing and Verification Tests\n");
    libmeshtastic_leaf::NodeNum fromNode = 12345;
    libmeshtastic_leaf::PacketId packetId = 67890;
    uint8_t signature[64];
    alice_pki.signPayload(fromNode, packetId, 0, secret_message, sizeof(secret_message), signature);
    bool is_valid = libmeshtastic_leaf::MeshCryptoPKI::verifyPayload(alice_pubkey, fromNode, packetId, 0, secret_message, sizeof(secret_message), signature);
    printf("test: signature verification\n");
    if (is_valid) {
        printf("Signature is valid\n");
    } else {
        printf("Signature is invalid\n");
    }
    printf("End XEdDSA Signing and Verification Tests\n");
    
    printf("begin AES-CCM Encryption and Decryption Tests\n");
    libmeshtastic_leaf::NodeNum aliceNode = 11111;
    libmeshtastic_leaf::NodeNum bobNode = 22222;
    uint8_t bob_privkey[32], bob_pubkey[32];
    libmeshtastic_leaf::MeshCryptoPKI::generateKeyPair(bob_pubkey, bob_privkey);
    libmeshtastic_leaf::MeshCryptoPKI bob_pki;
    bob_pki.setPrivateKey(bob_privkey);
    uint8_t encrypted_message[100];
    //alice sends a message to bob
    alice_pki.encrypt(bobNode, aliceNode, bob_pubkey, 0, secret_message, sizeof(secret_message),encrypted_message);
    printf("test: message is encrypted\n");
    if(memcmp(encrypted_message, secret_message, sizeof(secret_message)) != 0) {
        printf("Message is encrypted successfully\n");
    } else {
        printf("Message encryption failed\n");
    }
    //bob decrypts the message
    uint8_t decrypted_message[64];
    bob_pki.decrypt(aliceNode, alice_pubkey, 0, encrypted_message, sizeof(encrypted_message), decrypted_message);
    printf("test: message is decrypted\n");
    if(memcmp(decrypted_message, secret_message, sizeof(secret_message)) == 0) {
        printf("Message is decrypted successfully\n");
    } else {
        
    }
    printf("end AES-CCM Encryption and Decryption Tests\n");


    uint32_t end = ztimer_now(ZTIMER_MSEC);
    printf("Time taken: %ld ms\n", (long int)end - start);
    return 0;
}
