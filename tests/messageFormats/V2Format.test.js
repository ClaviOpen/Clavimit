import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

import { V2Format } from "#src/scripts/messageFormats/V2Format";
import { ClavimitError } from "#src/scripts/exeptions";
import { computeFingerprint } from "#src/scripts/cryptography/utils";

vi.mock("#src/scripts/cryptography/utils", async (importOriginal) => {
    const actual = await importOriginal();

    return {
        ...actual,
        computeFingerprint: vi.fn(),
    };
});

describe("V2Format", () => {
    let formatter;
    let encryptionScheme;
    let signatureScheme;

    const recipientPublicKey = {
        fingerprint: "recipientFingerprint",
    };

    const senderPublicKey = {
        fingerprint: "senderEncryptionFingerprint",
    };

    const signingPublicKey = {
        fingerprint: "senderFingerprint",
    };

    const signingPrivateKey = {};
    const decryptionPrivateKey = {};

    function createEncryptedData() {
        return {
            encryptedKeys: {
                recipient: "recipientEncryptedKey",
                sender: "senderEncryptedKey",
            },
            iv: "dummyIV",
            ciphertext: "dummyCiphertext",
        };
    }

    function createPayload() {
        const encrypted = createEncryptedData();

        return {
            version: 2,
            encryption: {
                algorithm: "AES-256-GCM",
                iv: encrypted.iv,
                ciphertext: encrypted.ciphertext,
            },
            keyEncryption: {
                algorithm: "RSA-OAEP-SHA256",
                encryptedKeys: encrypted.encryptedKeys,
            },
        };
    }

    function createSignedMessage(overrides = {}) {
        return {
            version: 2,
            algorithm: "RSA-PSS",
            senderFingerprint: "senderFingerprint",
            recipientFingerprint: "recipientFingerprint",
            senderEncryptionFingerprint: "senderEncryptionFingerprint",
            plaintext: "Hello",
            ...overrides,
        };
    }

    function createDecryptedPayload(overrides = {}) {
        return {
            message: createSignedMessage(overrides),
            signature: "AQID",
        };
    }

    beforeEach(() => {
        formatter = new V2Format();

        encryptionScheme = formatter.encryptionScheme;
        signatureScheme = formatter.signatureScheme;

        vi.mocked(computeFingerprint).mockImplementation(
            async (key) => key.fingerprint,
        );

        vi.spyOn(encryptionScheme, "importPublicKey").mockImplementation(
            async (pem) => {
                if (pem === "recipientPublicKey") {
                    return recipientPublicKey;
                }

                if (pem === "senderPublicKey") {
                    return senderPublicKey;
                }

                throw new Error("Invalid public key");
            },
        );

        vi.spyOn(encryptionScheme, "validatePublicKey").mockImplementation(
            () => {},
        );

        vi.spyOn(encryptionScheme, "importPrivateKey").mockResolvedValue(
            decryptionPrivateKey,
        );

        vi.spyOn(encryptionScheme, "publicKeyFromPrivateKey").mockResolvedValue(
            recipientPublicKey,
        );

        vi.spyOn(encryptionScheme, "encrypt").mockResolvedValue(
            createEncryptedData(),
        );

        vi.spyOn(encryptionScheme, "decryptMessage").mockResolvedValue(
            JSON.stringify(createDecryptedPayload()),
        );

        vi.spyOn(signatureScheme, "importPrivateKey").mockResolvedValue(
            signingPrivateKey,
        );

        vi.spyOn(signatureScheme, "importPublicKey").mockResolvedValue(
            signingPublicKey,
        );

        vi.spyOn(signatureScheme, "publicKeyFromPrivateKey").mockResolvedValue(
            signingPublicKey,
        );

        vi.spyOn(signatureScheme, "validatePublicKey").mockImplementation(
            () => {},
        );

        vi.spyOn(signatureScheme, "signPayload").mockResolvedValue(
            new Uint8Array([1, 2, 3]).buffer,
        );

        vi.spyOn(signatureScheme, "verifySignature").mockResolvedValue(true);
    });

    afterEach(() => {
        vi.restoreAllMocks();
        vi.mocked(computeFingerprint).mockReset();
    });

    it("uses payload version 2", () => {
        expect(formatter.version).toBe(2);
    });

    it("constructs a signed and encrypted V2 payload", async () => {
        const result = await formatter.encryptMessage({
            message: "Hello",
            publicKeyPem: "recipientPublicKey",
            senderPublicKeyPem: "senderPublicKey",
            signingPrivateKeyPem: "signingPrivateKey",
        });

        const signedMessage = createSignedMessage();

        expect(signatureScheme.importPrivateKey).toHaveBeenCalledWith(
            "signingPrivateKey",
            true,
        );

        expect(signatureScheme.validatePublicKey).toHaveBeenCalledWith(
            signingPublicKey,
        );

        expect(signatureScheme.signPayload).toHaveBeenCalledExactlyOnceWith(
            signedMessage,
            signingPrivateKey,
        );

        expect(encryptionScheme.encrypt).toHaveBeenCalledExactlyOnceWith(
            JSON.stringify({
                message: signedMessage,
                signature: "AQID",
            }),
            recipientPublicKey,
            senderPublicKey,
        );

        expect(result).toEqual(createPayload());
        expect(formatter.validateMessage(result)).toBe(true);
    });

    it("signs a message without a sender encryption key", async () => {
        const encrypted = createEncryptedData();
        encrypted.encryptedKeys.sender = null;

        encryptionScheme.encrypt.mockResolvedValue(encrypted);

        const result = await formatter.encryptMessage({
            message: "Hello",
            publicKeyPem: "recipientPublicKey",
            senderPublicKeyPem: null,
            signingPrivateKeyPem: "signingPrivateKey",
        });

        expect(signatureScheme.signPayload).toHaveBeenCalledWith(
            createSignedMessage({
                senderEncryptionFingerprint: null,
            }),
            signingPrivateKey,
        );

        expect(encryptionScheme.encrypt).toHaveBeenCalledWith(
            expect.any(String),
            recipientPublicKey,
            null,
        );

        expect(result.keyEncryption.encryptedKeys.sender).toBeNull();
    });

    it("rejects an invalid signing private key", async () => {
        signatureScheme.importPrivateKey.mockRejectedValue(
            new Error("Invalid private key"),
        );

        await expect(
            formatter.encryptMessage({
                message: "Hello",
                publicKeyPem: "recipientPublicKey",
                signingPrivateKeyPem: "invalid",
            }),
        ).rejects.toMatchObject({
            code: "INVALID_SENDER_SIGNING_PRIVATE_KEY",
        });

        expect(encryptionScheme.encrypt).not.toHaveBeenCalled();
    });

    it("rejects a signing key that fails validation", async () => {
        signatureScheme.validatePublicKey.mockImplementation(() => {
            throw new ClavimitError(
                "RSA_MODULUS_TOO_SMALL",
                "RSA modulus must be at least 2048 bits.",
            );
        });

        await expect(
            formatter.encryptMessage({
                message: "Hello",
                publicKeyPem: "recipientPublicKey",
                signingPrivateKeyPem: "signingPrivateKey",
            }),
        ).rejects.toMatchObject({
            code: "RSA_MODULUS_TOO_SMALL",
        });

        expect(signatureScheme.signPayload).not.toHaveBeenCalled();
        expect(encryptionScheme.encrypt).not.toHaveBeenCalled();
    });

    it("rejects an invalid recipient public key", async () => {
        await expect(
            formatter.encryptMessage({
                message: "Hello",
                publicKeyPem: "invalid",
                signingPrivateKeyPem: "signingPrivateKey",
            }),
        ).rejects.toMatchObject({
            code: "INVALID_RECIPIENT_PUBLIC_KEY",
        });
    });

    it("rejects an invalid sender encryption public key", async () => {
        await expect(
            formatter.encryptMessage({
                message: "Hello",
                publicKeyPem: "recipientPublicKey",
                senderPublicKeyPem: "invalid",
                signingPrivateKeyPem: "signingPrivateKey",
            }),
        ).rejects.toMatchObject({
            code: "INVALID_SENDER_PUBLIC_KEY",
        });
    });
});
