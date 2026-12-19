import { MessageFormat } from "./messageFormat.js";
import { RsaOaep, RsaPss } from "../cryptography/rsa.js";
import { aesGcm } from "../cryptography/aes.js";
import { computeFingerprint } from "../cryptography/utils.js";
import { ClavimitError } from "../exeptions.js";
import { toBase64 } from "../cryptography/utils.js";

export class V2Format extends MessageFormat {
    static #ALGORITHM = "AES-256-GCM";
    static #SIGN_ALGORITHM = "RSA-PSS";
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

    async #importEncryptionPublicKey(pem, errorCode, errorMessage) {
        try {
            const key = await this.encryptionScheme.importPublicKey(pem);
            await this.encryptionScheme.validatePublicKey(key);
            return key;
        } catch {
            throw new ClavimitError(errorCode, errorMessage);
        }
    }

    async encryptMessage({
        message,
        publicKeyPem,
        senderPublicKeyPem,
        signingPrivateKeyPem,
    }) {
        let signingPrivateKey;
        try {
            signingPrivateKey = await this.signatureScheme.importPrivateKey(
                signingPrivateKeyPem,
                true,
            );
        } catch {
            throw new ClavimitError(
                "INVALID_SENDER_SIGNING_PRIVATE_KEY",
                "The sender's signing private key could not be read.",
            );
        }

        const signingPublicKey =
            await this.signatureScheme.publicKeyFromPrivateKey(
                signingPrivateKey,
            );

        const publicKey = await this.#importEncryptionPublicKey(
            publicKeyPem,
            "INVALID_RECIPIENT_PUBLIC_KEY",
            "The recipient's public key is invalid.",
        );

        const senderPublicKey = senderPublicKeyPem?.trim()
            ? await this.#importEncryptionPublicKey(
                  senderPublicKeyPem,
                  "INVALID_SENDER_PUBLIC_KEY",
                  "The sender's public key is invalid.",
              )
            : null;

        const toSign = {
            version: this.version,
            algorithm: V2Format.#SIGN_ALGORITHM,
            senderFingerprint: await computeFingerprint(signingPublicKey),
            recipientFingerprint: await computeFingerprint(publicKey),
            plaintext: message,
        };
        const signature = await this.signatureScheme.signPayload(
            toSign,
            signingPrivateKey,
        );

        const payload = {
            message: toSign,
            signature: toBase64(signature),
        };
        const enc = await this.encryptionScheme.encrypt(
            JSON.stringify(payload),
            publicKey,
            senderPublicKey,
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

    async decryptMessage({ message, privateKeyPem, publicSigningKeyPem }) {
        const dec = await this.encryptionScheme.decryptMessage(
            message.encryption,
            privateKeyPem,
            message.keyEncryption.encryptedKeys,
        );
        const decryptedPayload = JSON.parse(dec);
        await this.signatureScheme.verifySignature(
            decryptedPayload.signature,
            publicSigningKeyPem,
            decryptedPayload.message,
        );
        return decryptedPayload.message.plaintext;
    }

    validateMessage(message) {
        if (!message) {
            return false;
        }
        return (
            message.version === this.version &&
            message.encryption.algorithm === V2Format.#ALGORITHM &&
            message.keyEncryption.algorithm === V2Format.#KEY_ALGORITHM &&
            typeof message.keyEncryption.encryptedKeys === "object" &&
            typeof message.keyEncryption.encryptedKeys.recipient === "string" &&
            (message.keyEncryption.encryptedKeys.sender === null ||
                typeof message.keyEncryption.encryptedKeys.sender ===
                    "string") &&
            typeof message.encryption.iv === "string" &&
            typeof message.encryption.ciphertext === "string"
        );
    }
}
