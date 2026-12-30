// Handles AES-256-GCM message encryption/decryption.

import { toBase64 } from "./utils.js";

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
        const encoder = new TextEncoder();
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
