import { describe, it, expect } from "vitest";
import { computeFingerprint } from "#src/scripts/cryptography/utils";
import { RsaOaep } from "#src/scripts/cryptography/rsa";
import { aesGcm } from "#src/scripts/cryptography/aes";

function pemToDer(pem) {
    const base64 = pem
        .replace("-----BEGIN PUBLIC KEY-----", "")
        .replace("-----END PUBLIC KEY-----", "")
        .replace(/\s+/g, "");

    const binary = atob(base64);

    return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

describe("Public key fingerprint", () => {
    const scheme = new RsaOaep(aesGcm);
    it("computes the expected SHA-256 SPKI fingerprint", async () => {
        const PK_PEM = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmwgWcmFpy9HtVEjpytJ8
Z9jyZetgT40RHi1UZkiFBQur1R1AyweDfTnf1MIcF3GME9lhb+UREMJtYOpTxrta
RErLMy3681CbAQrLb8IFit31kbE/lPduXcY+7fXKaW3MkdjNwR5w+swADZsqM50E
VU1VwB/9PhQMpfZFpayJauY8lwIiK/6XF7bLe+6PamVE2HXWyerX3whszpjvSKvF
I5KUuyE4Qe1LZrD33pbPC3axUmMDpRCjxctpgKGOLEbQu654ZpLm3sTLRchW6OOM
jyvJMIhIhO3QzRHWINXlPLlP9M4Y7GdtSHmTCxLctd/Zh7aNpJvskM1y8DlCLfGQ
QwIDAQAB
-----END PUBLIC KEY-----`;
        const expectedDigest =
            "5eef6637277a452cdae279cdb3ccefd47c6107c35a0af0a426a907fc57c75e45";
        const key = await scheme.importPublicKey(PK_PEM);
        const fingerprint = await computeFingerprint(key);
        expect(fingerprint).toBe(expectedDigest);
    });

    it("produces different fingerprints for different public keys", async () => {
        const PK_PEM_1 = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmwgWcmFpy9HtVEjpytJ8
Z9jyZetgT40RHi1UZkiFBQur1R1AyweDfTnf1MIcF3GME9lhb+UREMJtYOpTxrta
RErLMy3681CbAQrLb8IFit31kbE/lPduXcY+7fXKaW3MkdjNwR5w+swADZsqM50E
VU1VwB/9PhQMpfZFpayJauY8lwIiK/6XF7bLe+6PamVE2HXWyerX3whszpjvSKvF
I5KUuyE4Qe1LZrD33pbPC3axUmMDpRCjxctpgKGOLEbQu654ZpLm3sTLRchW6OOM
jyvJMIhIhO3QzRHWINXlPLlP9M4Y7GdtSHmTCxLctd/Zh7aNpJvskM1y8DlCLfGQ
QwIDAQAB
-----END PUBLIC KEY-----`;
        const PK_PEM_2 = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAjHj3SNo6I4uhcmgketLx
qa2Ill9sjbSK9ZNXcyjHUIF7iCWT1W3YS5Xsn5xDDlLL2bdjo5Ig68xkzr8QNbqM
M28QbommqodR8FMXnJD0OqnrtVSWNMjScSQ4CT1XtwxPS6mkl306qwxONqP48j7H
sU65VmhCtntjzFX5JIKt3JpwbJy7z2qsvXfJvlVwZ74oA4uPQh2iuBAMWyNOcmM4
geUUY3YDo0KW3eLGmp65pGsij5ZWKiDD6Qs+iQAzxMZsCLpDCh0YwxbMK9IbPlr9
Bcj5AqORdfuTSKASrXXd5usXt3PKKwMAaJNDQ7W6Ag3MkN5UQ1UDW0G/IszLmCVF
RQIDAQAB
-----END PUBLIC KEY-----`;
        const publicKey1 = await scheme.importPublicKey(PK_PEM_1);
        const publicKey2 = await scheme.importPublicKey(PK_PEM_2);

        const fingerprint1 = await computeFingerprint(publicKey1);
        const fingerprint2 = await computeFingerprint(publicKey2);

        expect(fingerprint1).not.toBe(fingerprint2);
    });
    it("rejects a non-extractable public key", async () => {
        const PK_PEM = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmwgWcmFpy9HtVEjpytJ8
Z9jyZetgT40RHi1UZkiFBQur1R1AyweDfTnf1MIcF3GME9lhb+UREMJtYOpTxrta
RErLMy3681CbAQrLb8IFit31kbE/lPduXcY+7fXKaW3MkdjNwR5w+swADZsqM50E
VU1VwB/9PhQMpfZFpayJauY8lwIiK/6XF7bLe+6PamVE2HXWyerX3whszpjvSKvF
I5KUuyE4Qe1LZrD33pbPC3axUmMDpRCjxctpgKGOLEbQu654ZpLm3sTLRchW6OOM
jyvJMIhIhO3QzRHWINXlPLlP9M4Y7GdtSHmTCxLctd/Zh7aNpJvskM1y8DlCLfGQ
QwIDAQAB
-----END PUBLIC KEY-----`;
        const der = pemToDer(PK_PEM);

        const publicKey = await crypto.subtle.importKey(
            "spki",
            der,
            { name: "RSA-OAEP", hash: "SHA-256" },
            false,
            ["encrypt"],
        );

        await expect(computeFingerprint(publicKey)).rejects.toThrow();
    });
});
