import { MessageFormat } from "./messageFormat.js";
import { RsaOaep, RsaPss } from "../cryptography/rsa.js";
import { aesGcm } from "../cryptography/aes.js";

export class V2Format extends MessageFormat {
    static #ALGORITHM = "AES-256-GCM";
    static #KEY_ALGORITHM = "RSA-OAEP-SHA256";

    constructor() {
        const encryptionScheme = new RsaOaep(aesGcm);
        const signatureScheme = new RsaPss(aesGcm);
        super({
            version: 2,
            encryptionScheme: encryptionScheme,
            signatureScheme: signatureScheme,
            label: "RSA-OAP & RSA-PSS",
            keyHint: {
                algorithm: "RSA",
                publicEncoding: "PEM/SPKI",
                privateEncoding: "PEM/PKCS#8",
            },
        });
    }

    async encryptMessage(message, publicKeyPem, senderPublicKeyPem) {
        const enc = await this.encryptionScheme.encryptMessage(
            message,
            publicKeyPem,
            senderPublicKeyPem,
        );
        return {
            version: this.version,
            encryption: {
                algorithm: V2Format.#ALGORITHM,
                iv: enc.iv,
                ciphertext: enc.ciphertext,
            },
            keyEncryption: {
                algorithm: V2Format.#KEY_ALGORITHM,
                encryptedKeys: enc.encryptedKeys,
            },
        };
    }

    async decryptMessage(message, privateKeyPem) {
        const dec = await this.encryptionScheme.decryptMessage(
            message,
            privateKeyPem,
        );
        return dec;
    }

    validateMessage(message) {
        if (!message) {
            return false;
        }
        return (
            message.version === this.version &&
            message.encryption.algorithm === V2Format.#ALGORITHM &&
            message.keyAlgorithm.algorithm === V2Format.#KEY_ALGORITHM &&
            typeof message.keyAlgorithm.encryptedKeys === "object" &&
            typeof message.keyAlgorithm.encryptedKeys.recipient === "string" &&
            (message.keyAlgorithm.encryptedKeys.sender === null ||
                typeof message.keyAlgorithm.encryptedKeys.sender ===
                    "string") &&
            typeof message.encryption.iv === "string" &&
            typeof message.encryption.ciphertext === "string"
        );
    }
}
