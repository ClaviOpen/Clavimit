import { describe, it, expect, beforeAll } from "vitest";
import { RsaPss } from "#src/scripts/cryptography/rsa";
import { aesGcm } from "#src/scripts/cryptography/aes";
import { toBase64, computeFingerprint } from "#src/scripts/cryptography/utils";

describe("RSA-PSS", () => {
    const scheme = new RsaPss(aesGcm);

    let sender;
    let stranger;
    let privateKey;
    let publicKey;

    beforeAll(async () => {
        sender = await scheme.generateKeyPair();
        stranger = await scheme.generateKeyPair();

        privateKey = await scheme.importPrivateKey(sender.privateKey);

        publicKey = await scheme.importPublicKey(sender.publicKey);
    }, 60_000);

    it("signs and verifies binary data", async () => {
        const data = new TextEncoder().encode("Hello");

        const signature = await scheme.sign(data, privateKey);

        const valid = await scheme.verify(signature, publicKey, data);

        expect(valid).toBe(true);
    });

    it("signs and verifies a structured payload", async () => {
        const payload = {
            version: 2,
            plaintext: "Hello",
        };

        const signature = await scheme.signPayload(payload, privateKey);

        const valid = await scheme.verifySignature(
            toBase64(signature),
            sender.publicKey,
            payload,
        );

        expect(valid).toBe(true);
    });

    it("rejects a signature verified with another public key", async () => {
        const payload = { plaintext: "Hello" };

        const signature = await scheme.signPayload(payload, privateKey);

        const valid = await scheme.verifySignature(
            toBase64(signature),
            stranger.publicKey,
            payload,
        );

        expect(valid).toBe(false);
    });

    it("rejects a modified signed payload", async () => {
        const payload = { plaintext: "Original message" };

        const signature = await scheme.signPayload(payload, privateKey);

        const valid = await scheme.verifySignature(
            toBase64(signature),
            sender.publicKey,
            { plaintext: "Modified message" },
        );

        expect(valid).toBe(false);
    });

    it("rejects a modified signature", async () => {
        const payload = { plaintext: "Hello" };

        const signature = new Uint8Array(
            await scheme.signPayload(payload, privateKey),
        );

        signature[0] ^= 0x01;

        const valid = await scheme.verifySignature(
            toBase64(signature),
            sender.publicKey,
            payload,
        );

        expect(valid).toBe(false);
    });

    it.each(["", "Hello", "Bonjour à tous", "你好 🔐"])(
        "signs and verifies plaintext: %s",
        async (plaintext) => {
            const payload = { plaintext };

            const signature = await scheme.signPayload(payload, privateKey);

            expect(
                await scheme.verifySignature(
                    toBase64(signature),
                    sender.publicKey,
                    payload,
                ),
            ).toBe(true);
        },
    );

    it("rejects an invalid private key", async () => {
        await expect(
            scheme.importPrivateKey("invalid private key"),
        ).rejects.toMatchObject({
            code: "INVALID_PRIVATE_KEY",
        });
    });

    it("rejects an invalid public key", async () => {
        await expect(
            scheme.importPublicKey("invalid public key"),
        ).rejects.toMatchObject({
            code: "INVALID_PUBLIC_KEY",
        });
    });

    it("rejects an invalid verification key", async () => {
        const payload = { plaintext: "Hello" };

        const signature = await scheme.signPayload(payload, privateKey);

        await expect(
            scheme.verifySignature(
                toBase64(signature),
                "invalid public key",
                payload,
            ),
        ).rejects.toMatchObject({
            code: "INVALID_SENDER_PUBLIC_KEY",
        });
    });

    it("imports private keys as non-extractable by default", async () => {
        expect(privateKey.extractable).toBe(false);
    });

    it("allows explicit private key extractability", async () => {
        const key = await scheme.importPrivateKey(sender.privateKey, true);

        expect(key.extractable).toBe(true);
    });

    it("derives the correct public key from a private key", async () => {
        const extractableKey = await scheme.importPrivateKey(
            sender.privateKey,
            true,
        );

        const derivedPublicKey =
            await scheme.publicKeyFromPrivateKey(extractableKey);

        expect(await computeFingerprint(derivedPublicKey)).toBe(
            await computeFingerprint(publicKey),
        );

        expect(derivedPublicKey.algorithm.name).toBe("RSA-PSS");
        expect(derivedPublicKey.usages).toEqual(["verify"]);
    });

    it("accepts a valid RSA-PSS public key", () => {
        expect(() => scheme.validatePublicKey(publicKey)).not.toThrow();
    });

    it("rejects RSA moduli smaller than 2048 bits", () => {
        const weakKey = {
            type: "public",
            algorithm: {
                name: "RSA-PSS",
                modulusLength: 1024,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: { name: "SHA-256" },
            },
        };

        expect(() => scheme.validatePublicKey(weakKey)).toThrow();
    });

    it("rejects RSA-OAEP keys for signature verification", () => {
        const key = {
            type: "public",
            algorithm: {
                name: "RSA-OAEP",
                modulusLength: 4096,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: { name: "SHA-256" },
            },
        };

        expect(() => scheme.validatePublicKey(key)).toThrow();
    });
});
