// SecurePass Authentication System
// Advanced security with 2FA, bcrypt hashing, and secure session management

class SecurePassAuth {
    constructor() {
        this.sessionTimeout = 5 * 60 * 1000; // 5 minutes
        this.maxAttempts = 5;
        this.lockoutDuration = 15 * 60 * 1000; // 15 minutes
        
        this.init();
    }

    init() {
        this.setupCryptoWorker();
        this.loadAuthState();
        this.setupEventListeners();
    }

    // Cryptographic functions
    setupCryptoWorker() {
        // Fallback implementation without Web Worker for better compatibility
        this.useFallbackCrypto = true;
    }

    async hashPassword(password) {
        if (this.useFallbackCrypto) {
            // Fallback implementation using bcryptjs directly
            const bcrypt = window.bcrypt;
            const salt = bcrypt.genSaltSync(12);
            return bcrypt.hashSync(password, salt);
        }
    }

    async verifyPassword(password, hash) {
        if (this.useFallbackCrypto) {
            // Fallback implementation using bcryptjs directly
            const bcrypt = window.bcrypt;
            return bcrypt.compareSync(password, hash);
        }
    }

    // TOTP (Time-based One-Time Password) implementation
    generateTOTPSecret() {
        const secret = new Uint8Array(20);
        crypto.getRandomValues(secret);
        return this.base32Encode(secret);
    }

    base32Encode(buffer) {
        const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        let result = '';
        let bufferIndex = 0;
        
        while (bufferIndex < buffer.length) {
            const remaining = Math.min(5, buffer.length - bufferIndex);
            const chunk = buffer.slice(bufferIndex, bufferIndex + remaining);
            
            let value = 0;
            for (let i = 0; i < chunk.length; i++) {
                value = (value << 8) | chunk[i];
            }
            
            const padLength = remaining < 5 ? (5 - remaining) * 8 : 0;
            value <<= padLength;
            
            const encodedLength = Math.ceil((remaining * 8 + padLength) / 5);
            for (let i = 0; i < encodedLength; i++) {
                const index = (value >> (encodedLength - 1 - i) * 5) & 31;
                result += alphabet[index];
            }
            
            bufferIndex += remaining;
        }
        
        return result;
    }

    async generateTOTP(secret, timeSlice = Math.floor(Date.now() / 1000 / 30)) {
        const encoder = new TextEncoder();
        const key = await crypto.subtle.importKey(
            'raw',
            this.base32Decode(secret),
            { name: 'HMAC', hash: 'SHA-1' },
            false,
            ['sign']
        );

        const timeBuffer = new ArrayBuffer(8);
        const timeView = new DataView(timeBuffer);
        timeView.setUint32(0, 0, false);
        timeView.setUint32(4, timeSlice, false);

        const signature = await crypto.subtle.sign('HMAC', key, timeBuffer);
        const signatureArray = new Uint8Array(signature);

        const offset = signatureArray[signatureArray.length - 1] & 0xf;
        const binary = ((signatureArray[offset] & 0x7f) << 24) |
                      ((signatureArray[offset + 1] & 0xff) << 16) |
                      ((signatureArray[offset + 2] & 0xff) << 8) |
                      (signatureArray[offset + 3] & 0xff);

        const otp = binary % 1000000;
        return otp.toString().padStart(6, '0');
    }

    base32Decode(secret) {
        const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        const buffer = [];
        
        for (let i = 0; i < secret.length; i += 8) {
            const chunk = secret.slice(i, i + 8);
            let value = 0;
            
            for (let j = 0; j < chunk.length; j++) {
                const index = alphabet.indexOf(chunk[j].toUpperCase());
                if (index === -1) continue;
                value = (value << 5) | index;
            }
            
            const remaining = Math.ceil((chunk.length * 5) / 8);
            for (let j = remaining - 1; j >= 0; j--) {
                buffer.push((value >> (j * 8)) & 0xff);
            }
        }
        
        return new Uint8Array(buffer);
    }

    getQRCodeURL(secret, accountName, issuer = 'SecurePass') {
        const encodedSecret = encodeURIComponent(secret);
        const encodedAccount = encodeURIComponent(accountName);
        const encodedIssuer = encodeURIComponent(issuer);
        
        return `otpauth://totp/${encodedIssuer}:${encodedAccount}?secret=${encodedSecret}&issuer=${encodedIssuer}&algorithm=SHA1&digits=6&period=30`;
    }

    // Backup codes generation
    generateBackupCodes(count = 10) {
        const codes = [];
        for (let i = 0; i < count; i++) {
            const code = Array.from(crypto.getRandomValues(new Uint8Array(8)))
                .map(b => b.toString(16).padStart(2, '0'))
                .join('')
                .toUpperCase()
                .match(/.{4}/g)
                .join('-');
            codes.push(code);
        }
        return codes;
    }

    // Session management
    async createSession(masterPassword) {
        const sessionId = this.generateSessionId();
        const sessionKey = await this.deriveKey(masterPassword, sessionId);
        
        const session = {
            id: sessionId,
            createdAt: Date.now(),
            lastActive: Date.now(),
            isLocked: false
        };
        
        localStorage.setItem('securepass_session', JSON.stringify(session));
        localStorage.setItem('securepass_session_key', sessionKey);
        
        this.startSessionTimer();
        return session;
    }

    generateSessionId() {
        return Array.from(crypto.getRandomValues(new Uint8Array(16)))
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');
    }

    async deriveKey(password, salt) {
        const encoder = new TextEncoder();
        const passwordBuffer = encoder.encode(password);
        const saltBuffer = encoder.encode(salt);
        
        const keyMaterial = await crypto.subtle.importKey(
            'raw',
            passwordBuffer,
            { name: 'PBKDF2' },
            false,
            ['deriveKey']
        );
        
        const key = await crypto.subtle.deriveKey(
            {
                name: 'PBKDF2',
                salt: saltBuffer,
                iterations: 100000,
                hash: 'SHA-256'
            },
            keyMaterial,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
        
        return Array.from(new Uint8Array(await crypto.subtle.exportKey('raw', key)))
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');
    }

    startSessionTimer() {
        if (this.sessionTimer) {
            clearInterval(this.sessionTimer);
        }
        
        this.sessionTimer = setInterval(() => {
            this.checkSessionTimeout();
        }, 60000); // Check every minute
    }

    checkSessionTimeout() {
        const session = this.getSession();
        if (!session) return;
        
        const timeSinceLastActive = Date.now() - session.lastActive;
        
        if (timeSinceLastActive > this.sessionTimeout) {
            this.lockSession();
        } else if (timeSinceLastActive > this.sessionTimeout * 0.8) {
            // Show warning at 80% of timeout
            this.showTimeoutWarning();
        }
    }

    updateLastActive() {
        const session = this.getSession();
        if (session) {
            session.lastActive = Date.now();
            localStorage.setItem('securepass_session', JSON.stringify(session));
        }
    }

    getSession() {
        try {
            const session = localStorage.getItem('securepass_session');
            return session ? JSON.parse(session) : null;
        } catch (error) {
            return null;
        }
    }

    isAuthenticated() {
        const session = this.getSession();
        return session && !session.isLocked && (Date.now() - session.lastActive) < this.sessionTimeout;
    }

    lockSession() {
        const session = this.getSession();
        if (session) {
            session.isLocked = true;
            localStorage.setItem('securepass_session', JSON.stringify(session));
            this.showLockScreen();
        }
    }

    unlockSession(masterPassword) {
        return new Promise(async (resolve) => {
            const session = this.getSession();
            if (!session) {
                resolve(false);
                return;
            }
            
            const storedKey = localStorage.getItem('securepass_session_key');
            const derivedKey = await this.deriveKey(masterPassword, session.id);
            
            if (storedKey === derivedKey) {
                session.isLocked = false;
                session.lastActive = Date.now();
                localStorage.setItem('securepass_session', JSON.stringify(session));
                this.hideLockScreen();
                resolve(true);
            } else {
                resolve(false);
            }
        });
    }

    logout() {
        localStorage.removeItem('securepass_session');
        localStorage.removeItem('securepass_session_key');
        if (this.sessionTimer) {
            clearInterval(this.sessionTimer);
        }
        this.showLoginScreen();
    }

    // Rate limiting for brute force protection
    recordFailedAttempt() {
        const attempts = this.getFailedAttempts();
        attempts.push(Date.now());
        
        // Keep only attempts from last hour
        const recentAttempts = attempts.filter(time => Date.now() - time < 60 * 60 * 1000);
        localStorage.setItem('securepass_failed_attempts', JSON.stringify(recentAttempts));
        
        return recentAttempts.length;
    }

    getFailedAttempts() {
        try {
            const attempts = localStorage.getItem('securepass_failed_attempts');
            return attempts ? JSON.parse(attempts) : [];
        } catch (error) {
            return [];
        }
    }

    isLockedOut() {
        const attempts = this.getFailedAttempts();
        return attempts.length >= this.maxAttempts;
    }

    getLockoutTimeRemaining() {
        const attempts = this.getFailedAttempts();
        if (attempts.length < this.maxAttempts) return 0;
        
        const lastAttempt = Math.max(...attempts);
        const timeRemaining = this.lockoutDuration - (Date.now() - lastAttempt);
        return Math.max(0, timeRemaining);
    }

    clearFailedAttempts() {
        localStorage.removeItem('securepass_failed_attempts');
    }

    // UI Helper methods
    showLockScreen() {
        const lockScreen = document.createElement('div');
        lockScreen.id = 'lock-screen';
        lockScreen.className = 'fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50';
        lockScreen.innerHTML = `
            <div class="bg-white rounded-xl p-8 max-w-md w-full mx-4">
                <div class="text-center mb-6">
                    <div class="w-16 h-16 bg-red-100 rounded-full flex items-center justify-center mx-auto mb-4">
                        <svg class="w-8 h-8 text-red-600" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/>
                        </svg>
                    </div>
                    <h3 class="text-xl font-semibold text-gray-800 mb-2">Session Verrouillée</h3>
                    <p class="text-gray-600">Votre session a été verrouillée pour des raisons de sécurité.</p>
                </div>
                <div class="space-y-4">
                    <input type="password" id="unlock-password" placeholder="Mot de passe maître" 
                           class="w-full px-4 py-3 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500">
                    <button id="unlock-btn" class="w-full bg-blue-600 hover:bg-blue-700 text-white py-3 rounded-lg font-medium">
                        Déverrouiller
                    </button>
                </div>
            </div>
        `;
        
        document.body.appendChild(lockScreen);
        
        document.getElementById('unlock-btn').addEventListener('click', async () => {
            const password = document.getElementById('unlock-password').value;
            if (await this.unlockSession(password)) {
                this.hideLockScreen();
            } else {
                this.showError('Mot de passe incorrect');
            }
        });
    }

    hideLockScreen() {
        const lockScreen = document.getElementById('lock-screen');
        if (lockScreen) {
            lockScreen.remove();
        }
    }

    showTimeoutWarning() {
        // Show subtle warning that session will expire soon
        this.showToast('Votre session expirera bientôt. Enregistrez vos modifications.');
    }

    showError(message) {
        this.showToast(message, 'error');
    }

    showToast(message, type = 'info') {
        const toast = document.createElement('div');
        toast.className = `fixed bottom-4 right-4 px-6 py-3 rounded-lg shadow-lg z-50 ${
            type === 'error' ? 'bg-red-600 text-white' : 
            type === 'success' ? 'bg-green-600 text-white' : 
            'bg-blue-600 text-white'
        }`;
        toast.textContent = message;
        
        document.body.appendChild(toast);
        
        setTimeout(() => {
            toast.remove();
        }, 3000);
    }

    setupEventListeners() {
        // Monitor user activity to update last active time
        ['click', 'keydown', 'mousemove'].forEach(event => {
            document.addEventListener(event, () => {
                if (this.isAuthenticated()) {
                    this.updateLastActive();
                }
            });
        });
    }
}

// Export for use in other modules
window.SecurePassAuth = SecurePassAuth;