'use strict';

process.env.PANEL_DOMAIN = process.env.PANEL_DOMAIN || 'panel.example.com';
process.env.ACME_EMAIL = process.env.ACME_EMAIL || 'admin@example.com';
process.env.ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || 'test-encryption-key-32-characters-long';
process.env.SESSION_SECRET = process.env.SESSION_SECRET || 'test-session-secret-32-characters-long';

const assert = require('assert');
const otplib = require('otplib');
const totpService = require('../src/services/totpService');

// Frozen mid-step, so the 30-second boundary cannot move during the test.
const NOW_SECONDS = 1_800_000_015;

async function main() {
    const realNow = Date.now;
    Date.now = () => NOW_SECONDS * 1000;
    try {
        const secret = totpService.generateSecret();
        const codeAt = (offset, key = secret) => otplib.generate({ secret: key, epoch: NOW_SECONDS + offset });
        const verify = token => totpService.verifyToken({ secret, token });

        for (const offset of [-30, 0, 30]) {
            assert.strictEqual(await verify(await codeAt(offset)), true, `offset ${offset}s must be accepted`);
        }
        for (const offset of [-60, 60]) {
            assert.strictEqual(await verify(await codeAt(offset)), false, `offset ${offset}s must be rejected`);
        }

        const code = await codeAt(0);
        assert.strictEqual(await verify(`${code.slice(0, 3)} ${code.slice(3)}`), true, 'spaces in the code are ignored');
        assert.strictEqual(await verify(''), false);
        assert.strictEqual(await verify(await codeAt(0, totpService.generateSecret())), false,
            'a code from another secret must be rejected');
        await assert.rejects(totpService.verifyToken({ secret: '', token: code }), { code: 'TOTP_SECRET_UNREADABLE' });

        // The enrolled secret survives storage and matches the one in the QR code.
        const enrollment = await totpService.generateEnrollmentData({ username: 'admin' });
        assert.strictEqual(totpService.decryptSecret(enrollment.secretEncrypted), enrollment.secret);
        const uri = new URL(enrollment.otpauthUrl);
        assert.strictEqual(decodeURIComponent(uri.pathname).split(':').pop(), 'admin', 'QR code must carry the username');
        assert.strictEqual(uri.searchParams.get('secret'), enrollment.secret);
        assert.strictEqual(uri.searchParams.get('issuer'), 'C3 CELERITY');
    } finally {
        Date.now = realNow;
    }
}

main()
    .then(() => {
        console.log('TOTP tests passed');
        process.exit(0);
    })
    .catch((err) => {
        console.error(err);
        process.exit(1);
    });
