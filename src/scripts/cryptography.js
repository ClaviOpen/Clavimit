// Core cryptographic operations for Clavimit.
// Handles AES-256-GCM message encryption/decryption and RSA-OAEP key
// wrapping/unwrapping using the browser's native Web Crypto API, plus
// PEM import/export and RSA key pair generation. Used by content.js
// to encrypt/decrypt Gmail messages. Contains no network calls and
// implements no custom cryptographic primitives.

import { ClavimitError } from "./exeptions.js";

class Rsa {
    static #MIN_RSA_ENC_EXPONENT = 65537n;
    static #MAX_RSA_ENC_EXPONENT = 1n << 256n;
    static #MIN_RSA_MODULUS = 2048;

    static #RSA_KEY_USAGES = {
        "RSA-OAEP": {
            public: ["encrypt"],
            private: ["decrypt"],
        },
        "RSA-PSS": {
            public: ["verify"],
            private: ["sign"],
        },
    };

    static async generateKeyPair(algorithm) {
        if (!Object.hasOwn(Rsa.#RSA_KEY_USAGES, algorithm)) {
            throw new Error("Unsupported RSA algorithm");
        }

        const usages = RSA_KEY_USAGES[algorithm];

        return crypto.subtle.generateKey(
            {
                name: algorithm,
                modulusLength: 4096,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: "SHA-256",
            },
            true,
            [...usages.public, ...usages.private],
        );
    }

    static validatePublicKey(key, algType) {
        const algorithm = key.algorithm;
        if (algorithm.name !== algType) {
            throw new Error(`Expected an ${algType} key.`);
        }

        if (key.type !== "public") {
            throw new Error("Expected an RSA public key.");
        }
        if (algorithm.modulusLength < Rsa.#MIN_RSA_MODULUS) {
            throw new ClavimitError(
                "RSA_MODULUS_TOO_SMALL",
                "RSA modulus must be at least 2048 bits.",
            );
        }

        const exponentBytes = new Uint8Array(algorithm.publicExponent);
        let exponent = 0n;
        for (const byte of exponentBytes) {
            exponent = (exponent << 8n) | BigInt(byte);
        }

        if (
            exponent < Rsa.#MIN_RSA_ENC_EXPONENT ||
            exponent >= Rsa.#MAX_RSA_ENC_EXPONENT ||
            exponent % 2n === 0n
        ) {
            throw new ClavimitError(
                "RSA_EXPONENT_INVALID",
                "RSA public exponent does not meet security requirements.",
            );
        }
        if (algorithm.hash.name !== "SHA-256") {
            throw new Error(`"${algType} must use SHA-256.`);
        }
    }
}

export class RsaOaep {
    static #MIN_RSA_ENC_EXPONENT = 65537n;
    static #MAX_RSA_ENC_EXPONENT = 1n << 256n;
    static #MIN_RSA_MODULUS = 2048;

    constructor(symmetricScheme) {
        this.symmetricScheme = symmetricScheme;
    }

    async encryptMessage(message, publicKeyPem, senderPublicKeyPem) {
        let recipientRsaKey;
        try {
            recipientRsaKey = await this.importPublicKey(publicKeyPem);
            this.validatePublicKey(recipientRsaKey);
        } catch {
            throw new ClavimitError(
                "INVALID_RECIPIENT_PUBLIC_KEY",
                "The recipient's public key could not be read.",
            );
        }
        const aesKey = await this.symmetricScheme.generateAESKey();
        const { ciphertext, iv } = await this.symmetricScheme.encrypt(
            message,
            aesKey,
        );
        const encryptedKey = await this.constuctEncryptedAESKey(
            aesKey,
            recipientRsaKey,
        );
        let senderEncKey = null;
        if (senderPublicKeyPem) {
            let senderRsaKey;
            try {
                senderRsaKey = await this.importPublicKey(senderPublicKeyPem);
                this.validatePublicKey(senderRsaKey);
            } catch {
                throw new ClavimitError(
                    "INVALID_SENDER_PUBLIC_KEY",
                    "The sender's public key could not be read.",
                );
            }
            senderEncKey = await this.constuctEncryptedAESKey(
                aesKey,
                senderRsaKey,
            );
        }

        return {
            encryptedKeys: {
                recipient: encryptedKey,
                sender: senderEncKey,
            },
            ciphertext: ciphertext,
            iv: iv,
        };
    }

    async encryptAESKey(rsaKey, AesKey) {
        const encKey = await crypto.subtle.encrypt(
            {
                name: "RSA-OAEP",
            },
            rsaKey,
            AesKey,
        );
        return encKey;
    }

    async constuctEncryptedAESKey(aesKey, publicKey) {
        const rawKey = await this.symmetricScheme.exportKey(aesKey);
        const encryptedKey = await this.encryptAESKey(publicKey, rawKey);
        return toBase64(encryptedKey);
    }

    async decryptMessage(message, privateKeyPem) {
        const privateKey = await this.importPrivateKey(privateKeyPem);

        let rawAesKey;

        const encryptedKeys = [
            message.encryptedKeys.recipient,
            message.encryptedKeys.sender,
        ];

        for (const encryptedKey of encryptedKeys) {
            if (!encryptedKey) {
                continue;
            }

            try {
                rawAesKey = await crypto.subtle.decrypt(
                    {
                        name: "RSA-OAEP",
                    },
                    privateKey,
                    fromBase64(encryptedKey),
                );
                break;
            } catch (error) {
                // This encrypted AES key does not belong to the provided private key.
            }
        }

        if (!rawAesKey) {
            throw new ClavimitError(
                "DECRYPTION_FAILED",
                "The encryption key could not be decrypted with this private key.",
            );
        }

        const aesKey = await this.symmetricScheme.importKey(rawAesKey);
        if (aesKey.algorithm.length !== 256) {
            throw new ClavimitError(
                "INVALID_AES_KEY_LENGTH",
                "Expected a 256-bit AES key.",
            );
        }
        const iv = fromBase64(message.iv);
        const ciphertext = fromBase64(message.ciphertext);

        try {
            const decrypted = await this.symmetricScheme.decrypt(
                aesKey,
                ciphertext,
                iv,
            );

            return new TextDecoder().decode(decrypted);
        } catch (error) {
            throw new ClavimitError(
                "DECRYPTION_FAILED",
                "The message could not be decrypted.",
            );
        }
    }

    async importPublicKey(pem) {
        try {
            if (
                !pem.includes("-----BEGIN PUBLIC KEY-----") ||
                !pem.includes("-----END PUBLIC KEY-----")
            ) {
                throw new ClavimitError(
                    "INVALID_PUBLIC_KEY",
                    "The public key could not be read. Expected -----BEGIN PUBLIC KEY-----",
                );
            }

            const cleanPem = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replace(/\s+/g, "");

            const invalid = cleanPem.match(/[^A-Za-z0-9+/=]/g);

            if (invalid) {
                console.log("Invalid characters:", invalid);
                throw new Error(
                    "Public key contains invalid Base64 characters",
                );
            }

            if (cleanPem.length % 4 !== 0) {
                throw new Error(`Invalid Base64 length: ${cleanPem.length}`);
            }

            const binary = atob(cleanPem);
            const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
            const key = await crypto.subtle.importKey(
                "spki",
                bytes.buffer,
                {
                    name: "RSA-OAEP",
                    hash: "SHA-256",
                },
                true,
                ["encrypt"],
            );

            return key;
        } catch (error) {
            console.error("Public key import failed:", error);

            throw new ClavimitError(
                "INVALID_PUBLIC_KEY",
                "The public key could not be read.",
            );
        }
    }

    async importPrivateKey(pem) {
        try {
            if (
                !pem.includes("-----BEGIN PRIVATE KEY-----") ||
                !pem.includes("-----END PRIVATE KEY-----")
            ) {
                throw new ClavimitError(
                    "INVALID_PRIVATE_KEY",
                    "The private key could not be read. Expected -----BEGIN PRIVATE KEY-----",
                );
            }
            const cleanPem = pem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replace(/\s+/g, "");

            const binary = atob(cleanPem);
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) {
                bytes[i] = binary.charCodeAt(i);
            }

            return await crypto.subtle.importKey(
                "pkcs8",
                bytes.buffer,
                {
                    name: "RSA-OAEP",
                    hash: "SHA-256",
                },
                false,
                ["decrypt"],
            );
        } catch (error) {
            throw new ClavimitError(
                "INVALID_PRIVATE_KEY",
                "The private key could not be read.",
            );
        }
    }

    async generateKeyPair() {
        const { publicKey, privateKey } = await Rsa.generateKeyPair("RSA-OAEP");
        const publicKeyBuffer = await crypto.subtle.exportKey(
            "spki",
            publicKey,
        );

        const privateKeyBuffer = await crypto.subtle.exportKey(
            "pkcs8",
            privateKey,
        );

        return {
            publicKey: toPem(publicKeyBuffer, "PUBLIC KEY"),
            privateKey: toPem(privateKeyBuffer, "PRIVATE KEY"),
        };
    }
    
    validatePublicKey(key) {
        return Rsa.validatePublicKey(key, "RSA-OAEP");
    }
}

export class RsaPss {
    constructor(symmetricScheme) {
        this.symmetricScheme = symmetricScheme;
    }

    async signMessage(message, privateKeyPem) {
        let senderRsaKey;
        try {
            senderRsaKey = await this.importPrivateKey(privateKeyPem);
        } catch {
            throw new ClavimitError(
                "INVALID_SENDER_PRIVATE_KEY",
                "The sender's private key could not be read.",
            );
        }
        return crypto.subtle.sign(
            {
                name: "RSA-PSS",
                saltLength: 32,
            },
            senderRsaKey,
            message,
        );
    }

    async verify(signature, publicKeyPem, plainData) {
        let publicKey;
        try {
            publicKey = await this.importPublicKey(publicKeyPem);
            this.validatePublicKey(publicKey);
        } catch {
            throw new ClavimitError(
                "INVALID_SENDER_PUBLIC_KEY",
                "The sender's public key could not be read.",
            );
        }
        return crypto.subtle.verify(
            {
                name: "RSA-PSS",
                saltLength: 32,
            },
            publicKey,
            signature,
            plainData,
        );
    }

    async importPublicKey(pem) {
        try {
            if (
                !pem.includes("-----BEGIN PUBLIC KEY-----") ||
                !pem.includes("-----END PUBLIC KEY-----")
            ) {
                throw new ClavimitError(
                    "INVALID_PUBLIC_KEY",
                    "The public key could not be read. Expected -----BEGIN PUBLIC KEY-----",
                );
            }

            const cleanPem = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replace(/\s+/g, "");

            const invalid = cleanPem.match(/[^A-Za-z0-9+/=]/g);

            if (invalid) {
                console.log("Invalid characters:", invalid);
                throw new Error(
                    "Public key contains invalid Base64 characters",
                );
            }

            if (cleanPem.length % 4 !== 0) {
                throw new Error(`Invalid Base64 length: ${cleanPem.length}`);
            }

            const binary = atob(cleanPem);
            const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
            const key = await crypto.subtle.importKey(
                "spki",
                bytes.buffer,
                {
                    name: "RSA-PSS",
                    hash: "SHA-256",
                },
                true,
                ["verify"],
            );

            return key;
        } catch (error) {
            console.error("Public key import failed:", error);

            throw new ClavimitError(
                "INVALID_PUBLIC_KEY",
                "The public key could not be read.",
            );
        }
    }

    async importPrivateKey(pem) {
        try {
            if (
                !pem.includes("-----BEGIN PRIVATE KEY-----") ||
                !pem.includes("-----END PRIVATE KEY-----")
            ) {
                throw new ClavimitError(
                    "INVALID_PRIVATE_KEY",
                    "The private key could not be read. Expected -----BEGIN PRIVATE KEY-----",
                );
            }
            const cleanPem = pem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replace(/\s+/g, "");

            const binary = atob(cleanPem);
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) {
                bytes[i] = binary.charCodeAt(i);
            }

            return await crypto.subtle.importKey(
                "pkcs8",
                bytes.buffer,
                {
                    name: "RSA-PSS",
                    hash: "SHA-256",
                },
                false,
                ["sign"],
            );
        } catch (error) {
            throw new ClavimitError(
                "INVALID_PRIVATE_KEY",
                "The private key could not be read.",
            );
        }
    }

    async generateKeyPair() {
        const { publicKey, privateKey } = await Rsa.generateKeyPair("RSA-PSS");
        const publicKeyBuffer = await crypto.subtle.exportKey(
            "spki",
            publicKey,
        );

        const privateKeyBuffer = await crypto.subtle.exportKey(
            "pkcs8",
            privateKey,
        );

        return {
            publicKey: toPem(publicKeyBuffer, "PUBLIC KEY"),
            privateKey: toPem(privateKeyBuffer, "PRIVATE KEY"),
        };
    }

    validatePublicKey(key) {
        return Rsa.validatePublicKey(key, "RSA-PSS");
    }
}

export const aesGcm = {
    async importKey(rawkey) {
        return await crypto.subtle.importKey(
            "raw",
            rawkey,
            {
                name: "AES-GCM",
            },
            false,
            ["decrypt"],
        );
    },

    async exportKey(key) {
        return await crypto.subtle.exportKey("raw", key);
    },

    async encrypt(text, key) {
        const data = encoder.encode(text);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const encrypted = await crypto.subtle.encrypt(
            {
                name: "AES-GCM",
                iv: iv,
            },
            key,
            data,
        );

        return {
            ciphertext: toBase64(encrypted),
            iv: toBase64(iv),
        };
    },

    async decrypt(key, ciphertext, iv) {
        return await crypto.subtle.decrypt(
            {
                name: "AES-GCM",
                iv: iv,
            },
            key,
            ciphertext,
        );
    },

    async generateAESKey() {
        return await crypto.subtle.generateKey(
            {
                name: "AES-GCM",
                length: 256,
            },
            true,
            ["encrypt", "decrypt"],
        );
    },
};

const encoder = new TextEncoder();

function fromBase64(base64) {
    const binary = atob(base64);

    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }

    return bytes;
}

function toBase64(data) {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);

    let binary = "";

    for (const byte of bytes) {
        binary += String.fromCharCode(byte);
    }

    return btoa(binary);
}

function toPem(buffer, label) {
    const bytes = new Uint8Array(buffer);

    let binary = "";
    for (const byte of bytes) {
        binary += String.fromCharCode(byte);
    }

    const base64 = btoa(binary);
    const lines = base64.match(/.{1,64}/g).join("\n");

    return `-----BEGIN ${label}-----\n${lines}\n-----END ${label}-----`;
}

export async function computeFingerprint(publicKey) {
    const spki = await crypto.subtle.exportKey("spki", publicKey);
    const digest = await crypto.subtle.digest("SHA-256", spki);
    return Array.from(new Uint8Array(digest))
        .map((byte) => byte.toString(16).padStart(2, "0"))
        .join("");
}
