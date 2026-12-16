// Standard Libraries
#include <cstdio>
#include <cstring>

// offered by base RIOT

#include "ztimer.h"
#define ENABLE_DEBUG 0
#include "debug.h"
#include "shell.h"

// offered by RIOT Packages
#include "RadioLib.h"

// Offered by Libmeshtasticleaf
#include "MeshTypes.h"
#include "libmeshtastic_leaf.h"

// Offered by glue codes
#include "Arduino.h"
#include "EepromHelper.h"
#include "RadioLibWrapper.h"

struct RemoteNode {
    uint32_t nodeNum;
    uint8_t publicKey[32];
};

// Fill both in from the other node. The number is not free: it is the CRC-32
// of the key, which lookupPublicKey() below checks.

/**
L's Public Key
52 49 4F 54 00 0B 58 90
C3 43 02 35 70 B3 D5 7E
D0 01 1C F4 75 4F B7 FF
04 9E 2F 39 15 8C 47 34
node number: 0xA24DBC6A

I's Public Key
18 0E 81 F4 BC D1 DA 1F
76 F3 0C C7 00 F3 D2 84
74 20 4B 26 91 ED 60 4F
19 82 A7 D7 0C 79 7C 16
node number: 0xF00A5830
*/
RemoteNode board_l = { 0xA24DBC6A,
                       { 0x52, 0x49, 0x4F, 0x54, 0x00, 0x0B, 0x58, 0x90, 0xC3, 0x43, 0x02,
                         0x35, 0x70, 0xB3, 0xD5, 0x7E, 0xD0, 0x01, 0x1C, 0xF4, 0x75, 0x4F,
                         0xB7, 0xFF, 0x04, 0x9E, 0x2F, 0x39, 0x15, 0x8C, 0x47, 0x34 } };
RemoteNode board_i = { 0xF00A5830,
                       { 0x18, 0x0E, 0x81, 0xF4, 0xBC, 0xD1, 0xDA, 0x1F, 0x76, 0xF3, 0x0C,
                         0xC7, 0x00, 0xF3, 0xD2, 0x84, 0x74, 0x20, 0x4B, 0x26, 0x91, 0xED,
                         0x60, 0x4F, 0x19, 0x82, 0xA7, 0xD7, 0x0C, 0x79, 0x7C, 0x16 } };

RemoteNode knownNodes[] = { board_l, board_i };

const int numKnownNodes = sizeof(knownNodes) / sizeof(knownNodes[0]);

static libmeshtastic_leaf::libmeshtastic_leaf mesh;
static libmeshtastic_leaf::RadioConfig radio_config;
static libmeshtastic_leaf::MeshConfig mesh_config;

static unsigned long lastSendTime = 0;
static meshtastic_creds_t creds;

static char shell_stack[THREAD_STACKSIZE_MAIN];
static char line_buf[SHELL_DEFAULT_BUFSIZE];

static void printHex(const uint8_t *data, size_t len)
{
    printf("len: %ld\n", (long)len);
    for (size_t offset = 0; offset < len; offset += 8) {
        size_t remaining = len - offset;
        size_t count = remaining < 8 ? remaining : 8;

        for (size_t i = 0; i < count; i++) {
            printf("%02X ", data[offset + i]);
        }
        printf("\n");
    }
}

// Supplies a sender's public key when decrypting. A node number is the CRC-32
// of the key, so a table entry that disagrees is wrong and must not be used.
static bool lookupPublicKey(uint32_t nodeNum, uint8_t pubKey[32])
{
    printf("searching matching pubKey...\n");
    for (int i = 0; i < numKnownNodes; i++) {
        if (knownNodes[i].nodeNum != nodeNum) {
            continue;
        }
        if (!libmeshtastic_leaf::MeshCryptoPKI::isUsablePublicKey(knownNodes[i].publicKey)) {
            printf("public is not useable.\n");
            return false;
        }
        uint32_t derived_nodeNum =
            libmeshtastic_leaf::MeshNodeId::nodeNumFromPublicKey(knownNodes[i].publicKey, 32);
        if (derived_nodeNum != nodeNum) {
            // Table entry rejected. the derived nodenum from public key is 808C1579. expected:
            // F00A5830
            printf(
                "Table entry rejected. the derived nodenum from public key is %02lX. expected: %02lX\n",
                (long)derived_nodeNum, (long)nodeNum);
            return false;
        }
        memcpy(pubKey, knownNodes[i].publicKey, 32);
        printf("found matching pubKey:");
        printHex(pubKey, 32);
        return true;
    }
    printf("Unknown PKI sender: 0x");
    printf("%02X\n", (unsigned int)nodeNum);
    return false;
}



static int cmd_mt(int argc, char **argv)
{
    switch (argc) {
    case 2: {
        if (argv[1][0] == '#') {
            printf("Usage: #NODEID message\n");
            return 1;
        }
        if (argv[1][0] == '@') {
            printf("Usage: @NODEID message\n");
            return 1;
        }
        printf("Broadcasting: %s\n", argv[1]);
        uint32_t id = mesh.sendText(argv[1]);
        if (id != 0) {
            printf("Sent! ID: 0x");
            printf("%lX\n", (unsigned long)id);
            return 0;
        }
        else {
            printf("Send failed!\n");
            return 1;
        }
        break;
    } // case 2
    case 3: {
        const char *destination_node = argv[1];
        const char *message = argv[2];

        if (destination_node[0] == '#') {
            uint32_t destNode = strtoul(destination_node + 1, NULL, 16);
            if (destNode != 0 && strlen(message) > 0) {
                const uint8_t *remotePubKey = nullptr;
                for (int i = 0; i < numKnownNodes; i++) {
                    if (knownNodes[i].nodeNum == destNode) {
                        remotePubKey = knownNodes[i].publicKey;
                        break;
                    }
                }
                if (remotePubKey == nullptr) {
                    printf("No public key for node 0x");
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
                    return 0;
                }
                printf("Send failed!\n");
                return 1;
            }
            printf("Usage: #NODEID message\n");
            return 1;
        } // destination_node[0] == '#'

        if (destination_node[0] == '@') {
            uint32_t destNode = strtoul(destination_node + 1, NULL, 16);
            if (destNode != 0 && strlen(message) > 0) {
                printf("Sending to 0x");
                printf("%lX", (unsigned long)destNode);
                printf(": ");
                printf("%s\n", message);
                uint32_t id = mesh.sendText(message, destNode);
                if (id != 0) {
                    printf("Sent! ID: 0x");
                    printf("%lX\n", (unsigned long)id);
                    return 0;
                }
                printf("Send failed!\n");
                return 1;
            }
            printf("Usage: @NODEID message\n");
            return 1;
        } // destination_node[0] == '@'
        break;
    } // case 3
    default:
        break;
    } // switch case
    printf("Commands:\n");
    printf("  mt <message>         - Broadcast (channel encrypted)\n");
    printf("  mt @NODEID <message> - Direct message (channel encrypted)\n");
    printf("  mt #NODEID <message> - PKI encrypted message\n");
    return 1;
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

    // configure radio and meshconfig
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
    printf("key pairs are saved in meshtastic.\n");
    memset(&creds, 0, sizeof(creds)); // Clear private key from memory after use

    // setup other meshtastic configs
    mesh.setOwner("RIOT-OS", "RIOT");
    printf("owner is set.\n");
    mesh.onReceivePKI(lookupPublicKey);
    printf("callback function is set.\n");

    RadioLibWrapper *external_radio = new RadioLibWrapper();
    PhysicalLayer *riot_radio = external_radio->getPhysicalLayer();
    if (riot_radio == nullptr) {
        printf("Radio is nullptr. Exiting.\n");
        return 1;
    }
    printf("Radio initialized successfully.\n");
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
        }
        // ztimer_sleep(ZTIMER_MSEC, 5000);
        // mesh.sendTextPKI("Hi there", board_i.nodeNum, board_i.publicKey);
    }
}
