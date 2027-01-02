#pragma once

#include <cstring>

#include "RNG.h"
#include "monocypher.h"

class Curve25519 {
public:
    /**
     * @brief Evaluates the Curve25519 function.
     * if x is 0, regenerate the public key from the private key
     * else derive the shared secret from the private key and the remote public key

     * @param result output public key
     * @param s input private key
     * @param x input value of remote public key, or 0/nullptr to regenerate the public key
     * @return operation result
     */
    static bool eval(uint8_t result[32], const uint8_t s[32], const uint8_t x[32])
    {
        memset(result, 0, 32);
        if (!x) {
            crypto_x25519_public_key(result, s);
        }
        else {
            crypto_x25519(result, s, x);
        }

        if (!result) {
            return false;
        }
        return true;
    }

    /**
     * Generates x25519 keypair
     * @param k public key
     * @param f private key
     */
    static void dh1(uint8_t k[32], uint8_t f[32])
    {
        do {
            CryptRNG.rand(f, 32);
            crypto_eddsa_trim_scalar(f, f);
            eval(k, f, 0);
        } while (isWeakPoint(k));
    }

    /**
     * @brief derives the shared key
     *
     * @param k input: remote public key, output becomes shared secret key
     * @param f local private key
     * @return operation result
     */
    static bool dh2(uint8_t k[32], uint8_t f[32])
    {
        uint8_t shared_secret[32];
        crypto_x25519(shared_secret, f, k);
        if(!shared_secret) {
            return false;
        }
        memcpy(k, shared_secret, 32);
        return true;
    }

    static bool isWeakPoint(const uint8_t point[32])
    {
        /**
         * Assume the keys never weak
         * TODO: implement this function to check for weak points
         */
        return false;
    }

private:
    // Constructor and destructor are private - cannot instantiate this class.
    Curve25519()
    {
    }
    ~Curve25519()
    {
    }
};
