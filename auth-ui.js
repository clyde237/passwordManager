// Authentication UI Controller
class AuthUI {
    constructor() {
        this.auth = new SecurePassAuth();
        this.currentStep = 1;
        this.isSetup = false;
        this.totpSecret = null;
        this.backupCodes = [];
        this.masterPasswordHash = null;
        
        this.init();
    }

    init() {
        this.checkAuthState();
        this.setupEventListeners();
        this.initParticles();
        this.setupTOTPInputs();
    }

    async checkAuthState() {
        // Check if user has already set up authentication
        const hasAuth = localStorage.getItem('securepass_auth_setup');
        const hasPassword = localStorage.getItem('securepass_master_hash');
        
        if (hasAuth && hasPassword) {
            // User exists, show login
            this.isSetup = false;
            this.masterPasswordHash = hasPassword;
            this.showLoginState();
        } else {
            // New user, show setup
            this.isSetup = true;
            this.showSetupState();
        }
    }

    showLoginState() {
        document.getElementById('master-password-title').textContent = 'Connexion';
        document.getElementById('master-password-subtitle').textContent = 'Entrez votre mot de passe maître pour accéder à vos mots de passe';
        document.getElementById('confirm-password-container').style.display = 'none';
        document.getElementById('password-requirements').style.display = 'none';
        
        // Update progress indicator for login
        this.updateProgressIndicator(1);
    }

    showSetupState() {
        document.getElementById('master-password-title').textContent = 'Créer votre mot de passe maître';
        document.getElementById('master-password-subtitle').textContent = 'Ce mot de passe protégera tous vos mots de passe. Choisissez-le avec soin.';
        
        // Show all setup steps
        this.updateProgressIndicator(1);
    }

    setupEventListeners() {
        // Master password form
        document.getElementById('master-password-form').addEventListener('submit', (e) => {
            e.preventDefault();
            this.handleMasterPasswordSubmit();
        });

        // Password visibility toggles
        document.getElementById('toggle-master-password').addEventListener('click', () => {
            this.togglePasswordVisibility('master-password-input', 'toggle-master-password');
        });

        document.getElementById('toggle-confirm-password').addEventListener('click', () => {
            this.togglePasswordVisibility('confirm-password-input', 'toggle-confirm-password');
        });

        // Password strength monitoring
        document.getElementById('master-password-input').addEventListener('input', (e) => {
            this.updatePasswordRequirements(e.target.value);
        });

        // 2FA verification
        document.getElementById('verify-2fa').addEventListener('click', () => {
            this.verify2FASetup();
        });

        // Backup codes actions
        document.getElementById('download-codes').addEventListener('click', () => {
            this.downloadBackupCodes();
        });

        document.getElementById('copy-codes').addEventListener('click', () => {
            this.copyBackupCodes();
        });

        document.getElementById('complete-setup').addEventListener('click', () => {
            this.nextStep();
        });

        // Login 2FA verification
        document.getElementById('verify-login-2fa').addEventListener('click', () => {
            this.verifyLogin2FA();
        });

        // Use backup code option
        document.getElementById('use-backup-code').addEventListener('click', () => {
            this.showBackupCodeInput();
        });
    }

    async handleMasterPasswordSubmit() {
        const password = document.getElementById('master-password-input').value;
        
        if (this.isSetup) {
            // Setup mode - validate and create master password
            const confirmPassword = document.getElementById('confirm-password-input').value;
            
            if (password !== confirmPassword) {
                this.showError('Les mots de passe ne correspondent pas');
                return;
            }

            if (!this.isPasswordStrong(password)) {
                this.showError('Le mot de passe ne répond pas aux exigences de sécurité');
                return;
            }

            this.showLoading();
            
            try {
                // Hash the master password
                this.masterPasswordHash = await this.auth.hashPassword(password);
                localStorage.setItem('securepass_master_hash', this.masterPasswordHash);
                
                // Create initial session
                await this.auth.createSession(password);
                
                this.hideLoading();
                this.nextStep();
                
            } catch (error) {
                this.hideLoading();
                this.showError('Erreur lors de la création du mot de passe maître');
            }
        } else {
            // Login mode - verify master password
            this.showLoading();
            
            try {
                const storedHash = localStorage.getItem('securepass_master_hash');
                const isValid = await this.auth.verifyPassword(password, storedHash);
                
                if (isValid) {
                    // Check if account is locked out
                    if (this.auth.isLockedOut()) {
                        const remaining = this.auth.getLockoutTimeRemaining();
                        this.hideLoading();
                        this.showError(`Compte verrouillé. Réessayez dans ${Math.ceil(remaining / 60000)} minutes.`);
                        return;
                    }

                    // Create session
                    await this.auth.createSession(password);
                    this.auth.clearFailedAttempts();
                    
                    this.hideLoading();
                    this.nextStep();
                } else {
                    this.hideLoading();
                    const attempts = this.auth.recordFailedAttempt();
                    const remaining = this.auth.maxAttempts - attempts;
                    
                    if (remaining > 0) {
                        this.showError(`Mot de passe incorrect. ${remaining} tentatives restantes.`);
                    } else {
                        this.showError('Compte verrouillé pendant 15 minutes pour trop de tentatives échouées.');
                    }
                }
            } catch (error) {
                this.hideLoading();
                this.showError('Erreur lors de la vérification du mot de passe');
            }
        }
    }

    isPasswordStrong(password) {
        return password.length >= 12 &&
               /[A-Z]/.test(password) &&
               /[a-z]/.test(password) &&
               /[0-9]/.test(password) &&
               /[!@#$%^&*]/.test(password);
    }

    updatePasswordRequirements(password) {
        const requirements = {
            length: password.length >= 12,
            uppercase: /[A-Z]/.test(password),
            lowercase: /[a-z]/.test(password),
            number: /[0-9]/.test(password),
            special: /[!@#$%^&*]/.test(password)
        };

        Object.keys(requirements).forEach(req => {
            const element = document.querySelector(`[data-requirement="${req}"]`);
            const checkbox = element.querySelector('svg');
            const circle = element.querySelector('.w-4');
            
            if (requirements[req]) {
                element.classList.add('met');
                circle.classList.add('bg-green-500', 'border-green-500');
                circle.classList.remove('border-gray-300');
                checkbox.classList.remove('hidden');
            } else {
                element.classList.remove('met');
                circle.classList.remove('bg-green-500', 'border-green-500');
                circle.classList.add('border-gray-300');
                checkbox.classList.add('hidden');
            }
        });

        // Enable/disable submit button
        const allMet = Object.values(requirements).every(v => v);
        const submitBtn = document.getElementById('master-password-submit');
        submitBtn.disabled = !allMet;
    }

    togglePasswordVisibility(inputId, buttonId) {
        const input = document.getElementById(inputId);
        const button = document.getElementById(buttonId);
        const icon = button.querySelector('svg');

        if (input.type === 'password') {
            input.type = 'text';
            icon.innerHTML = `
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13.875 18.825A10.05 10.05 0 0112 19c-4.478 0-8.268-2.943-9.543-7a9.97 9.97 0 011.563-3.029m5.858.908a3 3 0 114.243 4.243M9.878 9.878l4.242 4.242M9.878 9.878L3 3m6.878 6.878L21 21"/>
            `;
        } else {
            input.type = 'password';
            icon.innerHTML = `
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/>
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/>
            `;
        }
    }

    async nextStep() {
        if (this.currentStep === 1) {
            if (this.isSetup) {
                // Move to 2FA setup
                await this.setup2FA();
                this.showStep(2);
                this.updateProgressIndicator(2);
            } else {
                // Existing user - check if 2FA is enabled
                const has2FA = localStorage.getItem('securepass_2fa_secret');
                if (has2FA) {
                    this.showStep(4); // Show 2FA login
                } else {
                    this.redirectToMainApp();
                }
            }
        } else if (this.currentStep === 2) {
            this.generateBackupCodes();
            this.showStep(3);
            this.updateProgressIndicator(3);
        } else if (this.currentStep === 3) {
            // Mark setup as complete
            localStorage.setItem('securepass_auth_setup', 'true');
            this.redirectToMainApp();
        } else if (this.currentStep === 4) {
            this.redirectToMainApp();
        }
        
        this.currentStep++;
    }

    async setup2FA() {
        this.totpSecret = this.auth.generateTOTPSecret();
        localStorage.setItem('securepass_2fa_secret', this.totpSecret);
        
        // Generate QR code (simplified - in real app would use actual QR generation)
        const qrContainer = document.getElementById('qr-code');
        qrContainer.innerHTML = `
            <div class="w-full h-full bg-gradient-to-br from-blue-500 to-purple-600 rounded-lg flex items-center justify-center">
                <svg class="w-24 h-24 text-white" fill="currentColor" viewBox="0 0 20 20">
                    <path fill-rule="evenodd" d="M3 4a1 1 0 011-1h3a1 1 0 011 1v3a1 1 0 01-1 1H4a1 1 0 01-1-1V4zm2 2V5h1v1H5zM3 13a1 1 0 011-1h3a1 1 0 011 1v3a1 1 0 01-1 1H4a1 1 0 01-1-1v-3zm2 2v-1h1v1H5zM13 3a1 1 0 011 1v3a1 1 0 01-1 1h-3a1 1 0 01-1-1V4a1 1 0 011-1h3zM9 5v1H8V5h1zM13 13a1 1 0 011 1v3a1 1 0 01-1 1h-3a1 1 0 01-1-1v-3a1 1 0 011-1h3zm-1 2v-1h-1v1h1z" clip-rule="evenodd"/>
                </svg>
            </div>
        `;
        
        // Show the secret key
        document.getElementById('totp-secret').textContent = this.formatSecretKey(this.totpSecret);
    }

    formatSecretKey(secret) {
        return secret.match(/.{4}/g).join(' ');
    }

    async verify2FASetup() {
        const code = this.getTOTPCode();
        if (code.length !== 6) {
            this.showError('Veuillez entrer un code complet à 6 chiffres');
            return;
        }

        this.showLoading();
        
        try {
            const expectedCode = await this.auth.generateTOTP(this.totpSecret);
            
            if (code === expectedCode) {
                this.hideLoading();
                this.nextStep();
            } else {
                this.hideLoading();
                this.showError('Code incorrect. Veuillez réessayer.');
                this.clearTOTPInputs();
            }
        } catch (error) {
            this.hideLoading();
            this.showError('Erreur lors de la vérification du code');
        }
    }

    async verifyLogin2FA() {
        const code = this.getTOTPCode();
        if (code.length !== 6) {
            this.showError('Veuillez entrer un code complet à 6 chiffres');
            return;
        }

        this.showLoading();
        
        try {
            const secret = localStorage.getItem('securepass_2fa_secret');
            const expectedCode = await this.auth.generateTOTP(secret);
            
            if (code === expectedCode) {
                this.hideLoading();
                this.redirectToMainApp();
            } else {
                // Check backup codes
                const backupCodes = JSON.parse(localStorage.getItem('securepass_backup_codes') || '[]');
                if (backupCodes.includes(code)) {
                    // Remove used backup code
                    const updatedCodes = backupCodes.filter(c => c !== code);
                    localStorage.setItem('securepass_backup_codes', JSON.stringify(updatedCodes));
                    
                    this.hideLoading();
                    this.redirectToMainApp();
                } else {
                    this.hideLoading();
                    this.showError('Code incorrect ou expiré.');
                    this.clearTOTPInputs();
                }
            }
        } catch (error) {
            this.hideLoading();
            this.showError('Erreur lors de la vérification du code');
        }
    }

    getTOTPCode() {
        const inputs = document.querySelectorAll('.totp-input');
        return Array.from(inputs).map(input => input.value).join('');
    }

    clearTOTPInputs() {
        document.querySelectorAll('.totp-input').forEach(input => {
            input.value = '';
            input.classList.remove('filled');
        });
        document.querySelector('.totp-input').focus();
    }

    setupTOTPInputs() {
        const inputs = document.querySelectorAll('.totp-input');
        
        inputs.forEach((input, index) => {
            input.addEventListener('input', (e) => {
                const value = e.target.value;
                if (value && /^[0-9]$/.test(value)) {
                    e.target.classList.add('filled');
                    if (index < inputs.length - 1) {
                        inputs[index + 1].focus();
                    }
                } else {
                    e.target.value = '';
                    e.target.classList.remove('filled');
                }
            });

            input.addEventListener('keydown', (e) => {
                if (e.key === 'Backspace' && !e.target.value && index > 0) {
                    inputs[index - 1].focus();
                    inputs[index - 1].value = '';
                    inputs[index - 1].classList.remove('filled');
                }
            });

            input.addEventListener('paste', (e) => {
                e.preventDefault();
                const pasteData = e.clipboardData.getData('text');
                if (/^\d{6}$/.test(pasteData)) {
                    pasteData.split('').forEach((digit, i) => {
                        if (inputs[i]) {
                            inputs[i].value = digit;
                            inputs[i].classList.add('filled');
                        }
                    });
                    inputs[5].focus();
                }
            });
        });
    }

    generateBackupCodes() {
        this.backupCodes = this.auth.generateBackupCodes();
        localStorage.setItem('securepass_backup_codes', JSON.stringify(this.backupCodes));
        
        const container = document.getElementById('backup-codes-list');
        container.innerHTML = this.backupCodes.map((code, index) => `
            <div class="backup-code flex items-center justify-between p-3 bg-white border border-gray-200 rounded-lg">
                <span class="font-mono text-sm">${code}</span>
                <span class="text-xs text-gray-500">#${index + 1}</span>
            </div>
        `).join('');
    }

    downloadBackupCodes() {
        const content = `SecurePass - Codes de récupération
Générés le: ${new Date().toLocaleString()}

IMPORTANT : Gardez ces codes dans un endroit sûr !
Chaque code ne peut être utilisé qu'une seule fois.

${this.backupCodes.map((code, index) => `${index + 1}. ${code}`).join('\n')}

Ces codes vous permettent de vous connecter si vous perdez l'accès à votre application d'authentification.
Ne les partagez avec personne.
`;

        const blob = new Blob([content], { type: 'text/plain' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `securepass-backup-codes-${new Date().toISOString().split('T')[0]}.txt`;
        a.click();
        URL.revokeObjectURL(url);
    }

    async copyBackupCodes() {
        const content = this.backupCodes.join('\n');
        try {
            await navigator.clipboard.writeText(content);
            this.showToast('Codes copiés dans le presse-papier');
        } catch (error) {
            this.showError('Impossible de copier les codes');
        }
    }


    redirectToMainApp() {
        // Ensure authentication is properly set up
        localStorage.setItem('securepass_auth_setup', 'true');
        localStorage.setItem('securepass_authenticated', 'true');

        // Redirect to main application
        window.location.href = 'index.html';
    }

    showStep(stepNumber) {
        document.querySelectorAll('.auth-step').forEach(step => {
            step.classList.remove('active');
        });
        
        const stepMap = {
            1: 'step-master-password',
            2: 'step-2fa-setup',
            3: 'step-backup-codes',
            4: 'step-login-2fa'
        };
        
        document.getElementById(stepMap[stepNumber]).classList.add('active');
    }

    updateProgressIndicator(step) {
        document.querySelectorAll('.step-indicator').forEach((indicator, index) => {
            if (index < step) {
                indicator.classList.add('bg-blue-600');
                indicator.classList.remove('bg-gray-300');
            } else {
                indicator.classList.remove('bg-blue-600');
                indicator.classList.add('bg-gray-300');
            }
        });
    }

    showBackupCodeInput() {
        // Replace TOTP inputs with backup code input
        const container = document.querySelector('#step-login-2fa .space-y-6 > div:first-child');
        container.innerHTML = `
            <div>
                <label class="block text-sm font-medium text-gray-700 mb-2">Code de récupération</label>
                <input type="text" id="backup-code-input" 
                       class="w-full px-4 py-3 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent font-mono"
                       placeholder="XXXX-XXXX-XXXX-XXXX">
            </div>
        `;
        
        document.getElementById('use-backup-code').textContent = 'Utiliser le code 2FA';
        document.getElementById('use-backup-code').onclick = () => this.showTOTPInput();
    }

    showTOTPInput() {
        // Restore TOTP inputs
        const container = document.querySelector('#step-login-2fa .space-y-6 > div:first-child');
        container.innerHTML = `
            <div>
                <label class="block text-sm font-medium text-gray-700 mb-2">Code de vérification</label>
                <div class="flex justify-center space-x-2">
                    <input type="text" maxlength="1" class="totp-input" data-index="0">
                    <input type="text" maxlength="1" class="totp-input" data-index="1">
                    <input type="text" maxlength="1" class="totp-input" data-index="2">
                    <input type="text" maxlength="1" class="totp-input" data-index="3">
                    <input type="text" maxlength="1" class="totp-input" data-index="4">
                    <input type="text" maxlength="1" class="totp-input" data-index="5">
                </div>
            </div>
        `;
        
        this.setupTOTPInputs();
        document.getElementById('use-backup-code').textContent = 'Utiliser un code de récupération';
        document.getElementById('use-backup-code').onclick = () => this.showBackupCodeInput();
    }

    showLoading() {
        document.getElementById('loading-overlay').classList.remove('hidden');
    }

    hideLoading() {
        document.getElementById('loading-overlay').classList.add('hidden');
    }

    showError(message) {
        const toast = document.getElementById('error-toast');
        document.getElementById('error-message').textContent = message;
        toast.classList.remove('translate-x-full');
        
        setTimeout(() => {
            toast.classList.add('translate-x-full');
        }, 4000);
    }

    showToast(message) {
        // Create temporary toast
        const toast = document.createElement('div');
        toast.className = 'fixed bottom-4 right-4 bg-green-600 text-white px-6 py-3 rounded-lg shadow-lg z-50';
        toast.textContent = message;
        
        document.body.appendChild(toast);
        
        setTimeout(() => {
            toast.remove();
        }, 3000);
    }

    initParticles() {
        // P5.js particle system for background
        new p5((p) => {
            let particles = [];
            
            p.setup = () => {
                const canvas = p.createCanvas(p.windowWidth, p.windowHeight);
                canvas.parent('particles-canvas');
                
                // Create security-themed particles
                for (let i = 0; i < 40; i++) {
                    particles.push({
                        x: p.random(p.width),
                        y: p.random(p.height),
                        vx: p.random(-0.3, 0.3),
                        vy: p.random(-0.3, 0.3),
                        size: p.random(3, 8),
                        alpha: p.random(0.1, 0.4),
                        type: p.random(['shield', 'lock', 'key']) 
                    });
                }
            };
            
            p.draw = () => {
                p.clear();
                
                particles.forEach(particle => {
                    particle.x += particle.vx;
                    particle.y += particle.vy;
                    
                    // Wrap around edges
                    if (particle.x < 0) particle.x = p.width;
                    if (particle.x > p.width) particle.x = 0;
                    if (particle.y < 0) particle.y = p.height;
                    if (particle.y > p.height) particle.y = 0;
                    
                    // Draw particle with security theme
                    p.fill(59, 130, 246, particle.alpha * 255);
                    p.noStroke();
                    
                    if (particle.type === 'shield') {
                        p.circle(particle.x, particle.y, particle.size);
                    } else if (particle.type === 'lock') {
                        p.rect(particle.x - particle.size/2, particle.y - particle.size/2, particle.size, particle.size);
                    } else {
                        p.triangle(particle.x, particle.y - particle.size/2, 
                                  particle.x - particle.size/2, particle.y + particle.size/2,
                                  particle.x + particle.size/2, particle.y + particle.size/2);
                    }
                });
            };
            
            p.windowResized = () => {
                p.resizeCanvas(p.windowWidth, p.windowHeight);
            };
        });
    }
}

// Initialize the authentication UI
document.addEventListener('DOMContentLoaded', () => {
    new AuthUI();
});