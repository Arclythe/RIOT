// Standard Libraries
#include <cstdio>
#include <cstring>

// offered by base RIOT
#include "board.h"
#include "ztimer.h"
#define ENABLE_DEBUG 0
#include "debug.h"
#include "shell.h"

// offered by RIOT Packages
#include "RadioLib.h"
#include "radiolib_riotos.h"
#include "radiolib_riotos_params.h"

// Offered by Libmeshtasticleaf
#include "MeshTypes.h"
#include "libmeshtastic_leaf.h"

// Offered by glue codes
#include "Arduino.h"
#include "EepromHelper.h"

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

static libmeshtastic_leaf::libmeshtastic_leaf mesh;
static libmeshtastic_leaf::RadioConfig radio_config;
static libmeshtastic_leaf::MeshConfig mesh_config;

static RiotHal _hal(CONFIG_RADIOLIB_SPI, CONFIG_RADIOLIB_SPI_CLK);
static Module _mod(&_hal, CONFIG_RADIOLIB_SPI_NSS, CONFIG_RADIOLIB_IRQ, CONFIG_RADIOLIB_RESET,
                   CONFIG_RADIOLIB_GPIO);
static SX1276 _radio = &_mod;
static PhysicalLayer *riot_radio = &_radio;
static unsigned long lastSendTime = 0;
static meshtastic_creds_t creds;

static char shell_stack[THREAD_STACKSIZE_MAIN];
static char line_buf[SHELL_DEFAULT_BUFSIZE];

// Supplies a sender's public key when decrypting. A node number is the CRC-32
// of the key, so a table entry that disagrees is wrong and must not be used.
static bool lookupPublicKey(uint32_t nodeNum, uint8_t pubKey[32])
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
    printf("%02X\n", (unsigned int)nodeNum);
    return false;
}

static void printHex(const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < 8; i++) {
        for (size_t j = 0; j < 8; j++) {
            if (i * 8 + j >= len) {
                printf("\n");
                return;
            }
            printf("%02X ", data[i * 8 + j]);
        }
        printf("\n");
    }
}

static int cmd_mt(int argc, char **argv)
{
    if (argc < 2 || argc > 3) {
        printf("Commands:\n");
        printf("  mt <message>         - Broadcast (channel encrypted)\n");
        printf("  mt @NODEID <message> - Direct message (channel encrypted)\n");
        printf("  mt #NODEID <message> - PKI encrypted message\n");
        return 1;
    }
    char *input = argv[1];

    if (input[0] == '#') {
        char *space = strchr(input, ' ');
        if (space && (space - input) > 1) {
            char nodeIdStr[16];
            int len = space - input - 1;
            if (len > 15) {
                len = 15;
            }
            strncpy(nodeIdStr, input + 1, len);
            nodeIdStr[len] = '\0';

            uint32_t destNode = strtoul(nodeIdStr, NULL, 16);
            const char *message = space + 1;

            if (destNode != 0 && strlen(message) > 0) {
                const uint8_t *remotePubKey = nullptr;
                for (int i = 0; i < numKnownNodes; i++) {
                    if (knownNodes[i].nodeNum == destNode) {
                        remotePubKey = knownNodes[i].publicKey;
                        break;
                    }
                }

                if (remotePubKey == nullptr) {
                    printf("No public key for node 0x\n");
                    printf("%lX\n", (unsigned long)destNode);
                    return 1;
                }

                printf("PKI encrypting to 0x");
                printf("%lX\n", (unsigned long)destNode);
                printf(": ");
                printf("%s\n", message);

                uint32_t id = mesh.sendTextPKI(message, destNode, remotePubKey);
                if (id != 0) {
                    printf("Sent! ID: 0x");
                    printf("%lX\n", (unsigned long)id);
                }
                else {
                    printf("Send failed!\n");
                }
                return 1;
            }
        }
        printf("Usage: #NODEID message\n");
        return 1;
    }
    if (input[0] == '@') {
        char *space = strchr(input, ' ');
        if (space && (space - input) > 1) {
            char nodeIdStr[16];
            int len = space - input - 1;
            if (len > 15) {
                len = 15;
            }
            strncpy(nodeIdStr, input + 1, len);
            nodeIdStr[len] = '\0';

            uint32_t destNode = strtoul(nodeIdStr, NULL, 16);
            const char *message = space + 1;

            if (destNode != 0 && strlen(message) > 0) {
                printf("Sending to 0x");
                printf("%lX", (unsigned long)destNode);
                printf(": ");
                printf("%s\n", message);

                uint32_t id = mesh.sendText(message, destNode);
                if (id != 0) {
                    printf("Sent! ID: 0x");
                    printf("%lX\n", (unsigned long)id);
                }
                else {
                    printf("Send failed!\n");
                }
                return 1;
            }
        }
        printf("Usage: @NODEID message\n");
        return 1;
    }

    printf("Broadcasting: ");
    printf("%s\n", input);
    uint32_t id = mesh.sendText(input);
    if (id != 0) {
        printf("Sent! ID: 0x");
        printf("%lX\n", (unsigned long)id);
    }
    else {
        printf("Send failed!\n");
    }

    return 0;
}
static const shell_command_t commands[] = { { "mt", "meshtastic shell", cmd_mt } };

static void *shell_thread(void *arg)
{
    (void)arg;
    shell_run(commands, line_buf, SHELL_DEFAULT_BUFSIZE);
    return NULL;
}

int main(void)
{
    // Sleep so that we do not miss this message while connecting
    ztimer_sleep(ZTIMER_SEC, 1);
    puts("Starting meshtastic leaf on RIOT-OS");
    printf("You are running RIOT on a(n) %s board. CPU is %s.\n", RIOT_BOARD, RIOT_CPU);

    // initialize physical radio
    int16_t state = _radio.begin();
    if (state != RADIOLIB_ERR_NONE) {
        DEBUG("[radiolib] begin failed: %d\n", state);
        riot_radio = NULL;
        return 1;
    }
    state = _radio.setFrequency(CONFIG_RADIOLIB_FREQ);
    if (state != RADIOLIB_ERR_NONE) {
        DEBUG("[radiolib] setFrequency failed: %d\n", state);
        riot_radio = NULL;
        return 1;
    }

    // configure radio and meshconfig
    _radio.setCRC(2);
    radio_config.region = libmeshtastic_leaf::RegionCode::REGION_EU_868;
    radio_config.preset = libmeshtastic_leaf::PRESET_LONG_FAST;
    mesh_config.radio = radio_config;
    mesh_config.hopLimit = 3;
    printf("Meshtastic config is set.\n");

    // setup credentials
    if (!EepromHelper::load_creds(&creds)) {
        printf("Failed to load credentials from EEPROM.\n");
        printf("Generating new credentials...\n");
        memset(&creds, 0, sizeof(creds));
        mesh.generateKeyPair(creds.pub_key, creds.priv_key);
        EepromHelper::save_creds(creds);
        printf("Saved new credentials to EEPROM:\n");
    }
    else {
        printf("Loaded credentials from EEPROM:\n");
    }
    printf("Your PUBLIC key (share this with other nodes):\n");
    printHex(creds.pub_key, sizeof(creds.pub_key));
    mesh.setMyPublicKey(creds.pub_key);
    mesh.setMyPrivateKey(creds.priv_key);
    memset(&creds, 0, sizeof(creds)); // Clear private key from memory after use

    // setup other meshtastic configs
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

    printf("Waiting for next packets...\n");
    LED1_TOGGLE;

    kernel_pid_t my_thread;
    my_thread = thread_create(shell_stack, sizeof(shell_stack), THREAD_PRIORITY_MAIN - 1, 0,
                              shell_thread, (void *)commands, "my_thread");
    while (1) {
        // receive packets
        mesh.update();
        while (mesh.available()) {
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
            ztimer_sleep(ZTIMER_MSEC, 500);
            LED1_TOGGLE;
        }
    }
}
