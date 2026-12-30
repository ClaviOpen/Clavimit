import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

import { V1Format } from "#src/scripts/messageFormats/V1Format";
import { ClavimitError } from "#src/scripts/exeptions";

describe("V1Format", () => {
    let formatter;
    let scheme;

    function createEncryptedData() {
        return {
            encryptedKeys: {
                recipient: "recipientEncryptedKey",
                sender: null,
            },
            iv: "dummyIV",
            ciphertext: "dummyCiphertext",
        };
    }

    function createPayload() {
        return {
            version: 1,
            algorithm: "AES-256-GCM",
            keyAlgorithm: "RSA-OAEP-SHA256",
            ...createEncryptedData(),
        };
    }

    beforeEach(() => {
        formatter = new V1Format();
        scheme = formatter.encryptionScheme;
    });

    afterEach(() => {
        vi.restoreAllMocks();
    });

    it("uses payload version 1", () => {
        expect(formatter.version).toBe(1);
    });

    it("does not support signatures", () => {
        expect(formatter.signatureScheme).toBeNull();
    });

    it("constructs a valid V1 encrypted payload", async () => {
        const encrypted = createEncryptedData();

        const encrypt = vi
            .spyOn(scheme, "encryptMessage")
            .mockResolvedValue(encrypted);

        const result = await formatter.encryptMessage({
            message: "Hello",
            publicKeyPem: "recipientPublicKey",
            senderPublicKeyPem: null,
        });

        expect(encrypt).toHaveBeenCalledExactlyOnceWith(
            "Hello",
            "recipientPublicKey",
            null,
        );

        expect(result).toEqual(createPayload());
        expect(formatter.validateMessage(result)).toBe(true);
    });

    it("passes the sender public key to the encryption scheme", async () => {
        const encrypted = createEncryptedData();
        encrypted.encryptedKeys.sender = "senderEncryptedKey";

        const encrypt = vi
            .spyOn(scheme, "encryptMessage")
            .mockResolvedValue(encrypted);

        const result = await formatter.encryptMessage({
            message: "Hello",
            publicKeyPem: "recipientPublicKey",
            senderPublicKeyPem: "senderPublicKey",
        });

        expect(encrypt).toHaveBeenCalledExactlyOnceWith(
            "Hello",
            "recipientPublicKey",
            "senderPublicKey",
        );

        expect(result.encryptedKeys.sender).toBe("senderEncryptedKey");
    });

    it("decrypts a V1 message and returns unsupported verification statuses", async () => {
        const payload = createPayload();

        const decrypt = vi
            .spyOn(scheme, "decryptMessage")
            .mockResolvedValue("Hello");

        const result = await formatter.decryptMessage({
            message: payload,
            privateKeyPem: "recipientPrivateKey",
        });

        expect(decrypt).toHaveBeenCalledExactlyOnceWith(
            payload,
            "recipientPrivateKey",
            payload.encryptedKeys,
        );

        expect(result).toEqual({
            plaintext: "Hello",
            verification: {
                signature: "not_supported",
                senderFingerprint: "not_supported",
                recipientFingerprint: "not_supported",
            },
        });
    });

    it("propagates encryption errors", async () => {
        vi.spyOn(scheme, "encryptMessage").mockRejectedValue(
            new ClavimitError(
                "INVALID_RECIPIENT_PUBLIC_KEY",
                "Invalid recipient public key.",
            ),
        );

        await expect(
            formatter.encryptMessage({
                message: "Hello",
                publicKeyPem: "invalid key",
                senderPublicKeyPem: null,
            }),
        ).rejects.toMatchObject({
            code: "INVALID_RECIPIENT_PUBLIC_KEY",
        });
    });

    it("propagates decryption errors", async () => {
        vi.spyOn(scheme, "decryptMessage").mockRejectedValue(
            new ClavimitError(
                "DECRYPTION_FAILED",
                "Could not decrypt message.",
            ),
        );

        await expect(
            formatter.decryptMessage({
                message: createPayload(),
                privateKeyPem: "wrongPrivateKey",
            }),
        ).rejects.toMatchObject({
            code: "DECRYPTION_FAILED",
        });
    });

    it("accepts a valid V1 payload", () => {
        expect(formatter.validateMessage(createPayload())).toBe(true);
    });

    it("accepts a V1 payload with a sender copy", () => {
        const payload = createPayload();
        payload.encryptedKeys.sender = "senderEncryptedKey";

        expect(formatter.validateMessage(payload)).toBe(true);
    });

    it.each([
        null,
        undefined,
        [],
        {},
        "invalid",
        { version: 1 },
        { version: 1, encryptedKeys: null },
        { version: 1, encryptedKeys: [] },
    ])("rejects malformed payload: %j", (payload) => {
        expect(formatter.validateMessage(payload)).toBe(false);
    });

    it.each([
        ["version", 2],
        ["algorithm", "INVALID_ALGORITHM"],
        ["keyAlgorithm", "INVALID_ALGORITHM"],
        ["iv", null],
        ["ciphertext", 123],
        ["encryptedKeys", null],
        ["encryptedKeys", []],
    ])("rejects an invalid %s field", (field, value) => {
        const payload = createPayload();
        payload[field] = value;

        expect(formatter.validateMessage(payload)).toBe(false);
    });

    it("rejects a missing recipient encrypted key", () => {
        const payload = createPayload();
        delete payload.encryptedKeys.recipient;

        expect(formatter.validateMessage(payload)).toBe(false);
    });

    it("rejects an invalid sender encrypted key", () => {
        const payload = createPayload();
        payload.encryptedKeys.sender = 123;

        expect(formatter.validateMessage(payload)).toBe(false);
    });
});
