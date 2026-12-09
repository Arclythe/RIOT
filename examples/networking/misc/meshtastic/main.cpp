// Standard Libraries
#include <cstdio>
#include <cstring>

// offered by base RIOT
#include "board.h"
#include "ztimer.h"
#define ENABLE_DEBUG 0
#include "debug.h"

// offered by RIOT Packages
#include "RadioLib.h"
#include "radiolib_riotos.h"
#include "radiolib_riotos_params.h"
#include "shell.h"

// Offered by Libmeshtasticleaf
#include "MeshTypes.h"
#include "libmeshtastic_leaf.h"

// Offered by glue codes
#include "Arduino.h"

static libmeshtastic_leaf::libmeshtastic_leaf mesh;
static libmeshtastic_leaf::RadioConfig radio_config;
static libmeshtastic_leaf::MeshConfig mesh_config;

static RiotHal _hal(CONFIG_RADIOLIB_SPI, CONFIG_RADIOLIB_SPI_CLK);
static Module _mod(&_hal, CONFIG_RADIOLIB_SPI_NSS, CONFIG_RADIOLIB_IRQ, CONFIG_RADIOLIB_RESET,
                   CONFIG_RADIOLIB_GPIO);
static SX1276 _radio = &_mod;
PhysicalLayer *riot_radio = &_radio;

unsigned long lastSendTime = 0;

extern "C" void init_radiolib(void)
{
    int16_t state = _radio.begin();

    if (state != RADIOLIB_ERR_NONE) {
        DEBUG("[radiolib] begin failed: %d\n", state);
        riot_radio = NULL;
        return;
    }

    state = _radio.setFrequency(CONFIG_RADIOLIB_FREQ);
    if (state != RADIOLIB_ERR_NONE) {
        DEBUG("[radiolib] setFrequency failed: %d\n", state);
        riot_radio = NULL;
    }
}

int echo_command(int argc, char **argv)
{
    /* check that the command is called correctly */
    if (argc != 2) {
        puts("usage: echo <message>");
        puts("Note: to echo multiple words wrap the message in \"\"");
        return 1;
    }

    /* print the first argument */
    puts(argv[1]);

    return 0;
}

/* [TASK 2: register your new command here] */
SHELL_COMMAND(echo, "Echo a message", echo_command);

/**
 * @code
 * int main(void)
{
    char line_buf[SHELL_DEFAULT_BUFSIZE];
    shell_run(NULL, line_buf, SHELL_DEFAULT_BUFSIZE);
    return 0;
}

 *
 */

struct RemoteNode {
    uint32_t nodeNum;
    uint8_t publicKey[32];
};

// Fill both in from the other node. The number is not free: it is the CRC-32
// of the key, which lookupPublicKey() below checks.
RemoteNode knownNodes[] = { { 0x11223344,
                              { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } } };
const int numKnownNodes = sizeof(knownNodes) / sizeof(knownNodes[0]);

// Supplies a sender's public key when decrypting. A node number is the CRC-32
// of the key, so a table entry that disagrees is wrong and must not be used.
bool lookupPublicKey(uint32_t nodeNum, uint8_t pubKey[32])
{
    for (int i = 0; i < numKnownNodes; i++) {
        if (knownNodes[i].nodeNum != nodeNum) {
            continue;
        }
        if (!libmeshtastic_leaf::MeshCryptoPKI::isUsablePublicKey(knownNodes[i].publicKey) ||
            libmeshtastic_leaf::MeshNodeId::nodeNumFromPublicKey(knownNodes[i].publicKey, 32) !=
                nodeNum) {
            printf("Table entry rejected: key does not match the node " "number\n");
            return false;
        }
        memcpy(pubKey, knownNodes[i].publicKey, 32);
        return true;
    }
    printf("Unknown PKI sender: 0x");
    printf("%02X\n", nodeNum);
    return false;
}

int main(void)
{
    /* Sleep so that we do not miss this message while connecting */
    ztimer_sleep(ZTIMER_SEC, 1);
    puts("Starting meshtastic leaf on RIOT-OS");
    printf("You are running RIOT on a(n) %s board. CPU is %s.\n", RIOT_BOARD, RIOT_CPU);

    init_radiolib();
    _radio.setCRC(2);

    radio_config.region = libmeshtastic_leaf::RegionCode::REGION_EU_868;
    radio_config.preset = libmeshtastic_leaf::PRESET_LONG_FAST;
    mesh_config.radio = radio_config;
    mesh_config.hopLimit = 3;
    printf("Meshtastic config is set.\n");

    // setup keys
    uint8_t publicKey[32], privateKey[32];
    if (!libmeshtastic_leaf::libmeshtastic_leaf::generateKeyPair(publicKey, privateKey)) {
        printf("Meshtastic key generation failed.\n");
        return 1;
    }
    printf("Meshtastic keys generated.\n");

    mesh.setMyPublicKey(publicKey);
    mesh.setMyPrivateKey(privateKey);
    memset(privateKey, 0, sizeof(privateKey)); // Clear private key from memory after use
    printf("Meshtastic keys set.\n");

    mesh.setOwner("RIOT-OS", "RIOT");
    
    mesh.onReceivePKI(lookupPublicKey);

    // start meshtastic
    if (!mesh.begin(mesh_config, riot_radio)) {
        printf("Meshtastic initialization failed.\n");
        return 1;
    }
    printf("Meshtastic initialized.\n");

    mesh.setDefaultChannel();
    printf("Channel is Set.\n");

    printf("Meshtastic node number: 0x%lX\n", (long)mesh.getNodeNum());

    LED1_TOGGLE;
    printf("Waiting for next packets...\n");
    while (1) {
        // receive packets
        mesh.update();
        if (mesh.available()) {
            libmeshtastic_leaf::MeshPacket packet;
            libmeshtastic_leaf::ReceiveResult result = mesh.receive(packet);
            LED1_TOGGLE;
            switch (result) {
            case libmeshtastic_leaf::ReceiveResult::OK: {
                printf("--- Received Packet ---\n");
                printf("From: 0x%lx\n", (long unsigned int)packet.header.from);
                printf("To: 0x%lx\n", (long unsigned int)packet.header.to);
                printf("Port: %d\n", packet.portNum);
                printf("RSSI: %d dBm\n", packet.rxRssi);
                printf("SNR: %.2f dB\n", packet.rxSnr);
                printf("Payload: ");
                for (int i = 0; i < packet.payloadLen; i++) {
                    printf("%02X ", packet.payload[i]);
                }
                printf("\n");
                printf("%s\n", (char *)packet.payload);

                break;
            }
            case libmeshtastic_leaf::ReceiveResult::NO_PACKET:
                printf("No packet available.\n");
                break;
            case libmeshtastic_leaf::ReceiveResult::CRC_ERROR:
                printf("Received packet has CRC error.\n");
                break;
            case libmeshtastic_leaf::ReceiveResult::DECRYPT_FAILED:
                printf("Decryption of received packet failed.\n");
                break;
            case libmeshtastic_leaf::ReceiveResult::PKI_KEY_UNKNOWN:
                printf(
                    "Received packet is PKI encrypted, but the sender's public key is unknown.\n");
                break;
            case libmeshtastic_leaf::ReceiveResult::INVALID_HEADER:
                printf("Received packet has an invalid header.\n");
                break;
            case libmeshtastic_leaf::ReceiveResult::TOO_SHORT:
                printf("Received packet is too short.\n");
                break;
            case libmeshtastic_leaf::ReceiveResult::TOO_LONG:
                printf("Received packet is too long.\n");
                break;
            default:
                printf("Receive failed with code %d\n", (int)result);
                break;
            }
            ztimer_sleep(ZTIMER_SEC, 1);
            LED1_TOGGLE;
            printf("Waiting for next packets...\n");
        }

        // broadcast packets every 10 seconds
        if (millis() - lastSendTime > 30000) {
            lastSendTime = millis();
            printf("Sending broadcast message...\n");
            uint32_t packetId = mesh.sendText("Hello from libmeshtastic_leaf!");
            if (packetId != 0) {
                printf("Sent! Packet ID: 0x");
                printf("%02X\n", (unsigned int)packetId);
            }
            else {
                printf("Failed to send!\n");
            }
        }
    }
}
