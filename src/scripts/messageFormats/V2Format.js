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
            label: "RSA-OAEP & RSA-PSS",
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
        this.signatureScheme.validatePublicKey(signingPublicKey);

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
            senderEncryptionFingerprint: senderPublicKey
                ? await computeFingerprint(senderPublicKey)
                : null,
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

    async #verifySenderFingerprint(signedMessage, publicSigningKeyPem) {
        const publicKey =
            await this.signatureScheme.importPublicKey(publicSigningKeyPem);

        const fingerprint = await computeFingerprint(publicKey);

        return fingerprint === signedMessage.senderFingerprint
            ? "matched"
            : "mismatched";
    }

    async #verifyRecipientFingerprint(signedMessage, privateKeyPem) {
        const privateKey = await this.encryptionScheme.importPrivateKey(
            privateKeyPem,
            true,
        );

        const publicKey =
            await this.encryptionScheme.publicKeyFromPrivateKey(privateKey);
        const fingerprint = await computeFingerprint(publicKey);

        if (fingerprint === signedMessage.recipientFingerprint)
            return "matched";
        if (fingerprint === signedMessage.senderEncryptionFingerprint) {
            return "sender_copy";
        }

        return "mismatched";
    }

    async decryptMessage({ message, privateKeyPem, publicSigningKeyPem }) {
        const dec = await this.encryptionScheme.decryptMessage(
            message.encryption,
            privateKeyPem,
            message.keyEncryption.encryptedKeys,
        );
        const decryptedPayload = JSON.parse(dec);
        if (!this.#validateDecryptedPayload(decryptedPayload)) {
            throw new ClavimitError(
                "INVALID_DECRYPTED_PAYLOAD",
                "The decrypted payload has an invalid structure.",
            );
        }

        const verification = {
            signature: "unverified",
            senderFingerprint: "unchecked",
            recipientFingerprint: "unchecked",
            error: null,
        };

        if (publicSigningKeyPem?.trim()) {
            try {
                const validSignature =
                    await this.signatureScheme.verifySignature(
                        decryptedPayload.signature,
                        publicSigningKeyPem,
                        decryptedPayload.message,
                    );

                verification.signature = validSignature
                    ? "verified"
                    : "invalid";
                if (validSignature) {
                    verification.senderFingerprint =
                        await this.#verifySenderFingerprint(
                            decryptedPayload.message,
                            publicSigningKeyPem,
                        );
                    verification.recipientFingerprint =
                        await this.#verifyRecipientFingerprint(
                            decryptedPayload.message,
                            privateKeyPem,
                        );
                }
            } catch (error) {
                if (error instanceof ClavimitError) {
                    verification.error = error.message;
                } else {
                    console.error("Unexpected verification error:", error.name);
                    verification.error =
                        "The verification process could not be completed.";
                }
            }
        }

        return {
            plaintext: decryptedPayload.message.plaintext,
            verification,
        };
    }

    #validateDecryptedPayload(payload) {
        if (!payload || typeof payload !== "object") {
            return false;
        }

        const message = payload.message;

        if (!message || typeof message !== "object") {
            return false;
        }

        return (
            message.version === this.version &&
            message.algorithm === V2Format.#SIGN_ALGORITHM &&
            typeof message.senderFingerprint === "string" &&
            typeof message.recipientFingerprint === "string" &&
            (message.senderEncryptionFingerprint === null ||
                typeof message.senderEncryptionFingerprint === "string") &&
            typeof message.plaintext === "string" &&
            typeof payload.signature === "string" &&
            payload.signature.length > 0
        );
    }

    validateMessage(message) {
        if (!message || typeof message !== "object" || Array.isArray(message)) {
            return false;
        }

        const encryption = message.encryption;
        const keyEncryption = message.keyEncryption;
        if (
            !encryption ||
            typeof encryption !== "object" ||
            Array.isArray(encryption)
        ) {
            return false;
        }
        if (
            !keyEncryption ||
            typeof keyEncryption !== "object" ||
            Array.isArray(keyEncryption)
        ) {
            return false;
        }

        const encryptedKeys = keyEncryption.encryptedKeys;
        if (
            !encryptedKeys ||
            typeof encryptedKeys !== "object" ||
            Array.isArray(encryptedKeys)
        ) {
            return false;
        }

        return (
            message.version === this.version &&
            encryption.algorithm === V2Format.#ALGORITHM &&
            keyEncryption.algorithm === V2Format.#KEY_ALGORITHM &&
            typeof encryptedKeys.recipient === "string" &&
            (encryptedKeys.sender === null ||
                typeof encryptedKeys.sender === "string") &&
            typeof encryption.iv === "string" &&
            typeof encryption.ciphertext === "string"
        );
    }
}
