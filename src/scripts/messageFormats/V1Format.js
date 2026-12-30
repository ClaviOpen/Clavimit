import { MessageFormat } from "./messageFormat.js";
import { RsaOaep } from "../cryptography/rsa.js";
import { aesGcm } from "../cryptography/aes.js";

export class V1Format extends MessageFormat {
    static #ALGORITHM = "AES-256-GCM";
    static #KEY_ALGORITHM = "RSA-OAEP-SHA256";

    constructor() {
        const scheme = new RsaOaep(aesGcm);
        super({
            version: 1,
            encryptionScheme: scheme,
            signatureScheme: null,
            label: "RSA-OAP",
            keyHint: {
                algorithm: "RSA",
                publicEncoding: "PEM/SPKI",
                privateEncoding: "PEM/PKCS#8",
            },
        });
    }

    async encryptMessage({ message, publicKeyPem, senderPublicKeyPem }) {
        const enc = await this.encryptionScheme.encryptMessage(
            message,
            publicKeyPem,
            senderPublicKeyPem,
        );
        return {
            version: this.version,
            algorithm: V1Format.#ALGORITHM,
            keyAlgorithm: V1Format.#KEY_ALGORITHM,
            encryptedKeys: enc.encryptedKeys,
            iv: enc.iv,
            ciphertext: enc.ciphertext,
        };
    }

    async decryptMessage({ message, privateKeyPem }) {
        const plaintext = await this.encryptionScheme.decryptMessage(
            message,
            privateKeyPem,
            message.encryptedKeys,
        );

        return {
            plaintext,
            verification: {
                signature: "not_supported",
                senderFingerprint: "not_supported",
                recipientFingerprint: "not_supported",
            },
        };
    }

    validateMessage(message) {
        if (!message || typeof message !== "object" || Array.isArray(message)) {
            return false;
        }

        const encryptedKeys = message.encryptedKeys;
        if (
            !encryptedKeys ||
            typeof encryptedKeys !== "object" ||
            Array.isArray(encryptedKeys)
        ) {
            return false;
        }

        return (
            message.version === this.version &&
            message.algorithm === V1Format.#ALGORITHM &&
            message.keyAlgorithm === V1Format.#KEY_ALGORITHM &&
            typeof encryptedKeys.recipient === "string" &&
            (encryptedKeys.sender === null ||
                typeof encryptedKeys.sender === "string") &&
            typeof message.iv === "string" &&
            typeof message.ciphertext === "string"
        );
    }
}
