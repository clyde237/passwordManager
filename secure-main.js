// SecurePass - Main Application with Security Integration
class SecurePass {
    constructor() {
        this.passwords = [];
        this.currentEditId = null;
        this.viewMode = 'grid';
        this.auth = new SecurePassAuth();
        this.masterKey = null;
        
        this.init();
    }

    async init() {
        // Check authentication first
        if (!await this.checkAuthentication()) {
            return;
        }
        
        // Initialize with security
        await this.initializeSecurity();
        this.loadPasswords();
        this.setupEventListeners();
        this.initParticles();
        this.renderPasswords();
        this.updateStatistics();
        this.animateElements();
        this.setupSecurityUI();
    }

    async checkAuthentication() {
        // Check if user is authenticated
        const isAuthenticated = this.auth.isAuthenticated();
        const hasAuthSetup = localStorage.getItem('securepass_auth_setup');
        
        if (!isAuthenticated || !hasAuthSetup) {
            // Redirect to authentication
            window.location.href = 'auth.html';
            return false;
        }
        
        return true;
    }

    async initializeSecurity() {
        // Derive master key from session for encryption
        const session = this.auth.getSession();
        if (session) {
            // Use a combination of session data for key derivation
            this.masterKey = await this.auth.deriveKey(
                localStorage.getItem('securepass_session_key') || '',
                session.id
            );
        }
    }

    // Enhanced Cryptography functions
    async encryptData(data) {
        try {
            const encoder = new TextEncoder();
            const dataBuffer = encoder.encode(JSON.stringify(data));
            
            // Use master key for encryption
            const keyBuffer = new Uint8Array(this.masterKey.match(/.{2}/g).map(byte => parseInt(byte, 16)));
            const cryptoKey = await crypto.subtle.importKey('raw', keyBuffer, { name: 'AES-GCM' }, false, ['encrypt']);
            
            const iv = crypto.getRandomValues(new Uint8Array(12));
            const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, cryptoKey, dataBuffer);
            
            return {
                encrypted: Array.from(new Uint8Array(encrypted)),
                iv: Array.from(iv)
            };
        } catch (error) {
            console.error('Encryption failed:', error);
            return null;
        }
    }

    async decryptData(encryptedData) {
        try {
            const keyBuffer = new Uint8Array(this.masterKey.match(/.{2}/g).map(byte => parseInt(byte, 16)));
            const cryptoKey = await crypto.subtle.importKey('raw', keyBuffer, { name: 'AES-GCM' }, false, ['decrypt']);
            
            const encrypted = new Uint8Array(encryptedData.encrypted);
            const iv = new Uint8Array(encryptedData.iv);
            
            const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, cryptoKey, encrypted);
            const decoder = new TextDecoder();
            
            return JSON.parse(decoder.decode(decrypted));
        } catch (error) {
            console.error('Decryption failed:', error);
            return [];
        }
    }

    // Password management with security
    async loadPasswords() {
        try {
            const encrypted = localStorage.getItem('securepass_passwords');
            if (encrypted) {
                const encryptedData = JSON.parse(encrypted);
                this.passwords = await this.decryptData(encryptedData);
            }
        } catch (error) {
            console.error('Failed to load passwords:', error);
            this.passwords = [];
        }
    }

    async savePasswords() {
        try {
            const encryptedData = await this.encryptData(this.passwords);
            if (encryptedData) {
                localStorage.setItem('securepass_passwords', JSON.stringify(encryptedData));
            }
        } catch (error) {
            console.error('Failed to save passwords:', error);
            this.showToast('Erreur lors de la sauvegarde des mots de passe', 'error');
        }
    }

    // Security-enhanced password generation
    generatePassword(length = 16) {
        const charset = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*';
        let password = '';
        
        // Ensure at least one character from each category
        password += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'[Math.floor(Math.random() * 26)];
        password += 'abcdefghijklmnopqrstuvwxyz'[Math.floor(Math.random() * 26)];
        password += '0123456789'[Math.floor(Math.random() * 10)];
        password += '!@#$%^&*'[Math.floor(Math.random() * 8)];
        
        // Fill the rest randomly with crypto-secure randomness
        const randomValues = crypto.getRandomValues(new Uint8Array(length - 4));
        for (let i = 0; i < length - 4; i++) {
            password += charset[randomValues[i] % charset.length];
        }
        
        // Shuffle the password using Fisher-Yates
        const shuffleArray = password.split('');
        for (let i = shuffleArray.length - 1; i > 0; i--) {
            const j = crypto.getRandomValues(new Uint8Array(1))[0] % (i + 1);
            [shuffleArray[i], shuffleArray[j]] = [shuffleArray[j], shuffleArray[i]];
        }
        
        return shuffleArray.join('');
    }

    calculatePasswordStrength(password) {
        let score = 0;
        let feedback = [];
        
        // Length scoring
        if (password.length >= 8) {
            score += 1;
        } else {
            feedback.push('Trop court (min 8 caractères)');
        }
        
        if (password.length >= 12) score += 1;
        if (password.length >= 16) score += 1;
        
        // Character variety
        if (/[a-z]/.test(password)) {
            score += 1;
        } else {
            feedback.push('Ajoutez des lettres minuscules');
        }
        
        if (/[A-Z]/.test(password)) {
            score += 1;
        } else {
            feedback.push('Ajoutez des lettres majuscules');
        }
        
        if (/[0-9]/.test(password)) {
            score += 1;
        } else {
            feedback.push('Ajoutez des chiffres');
        }
        
        if (/[^A-Za-z0-9]/.test(password)) {
            score += 1;
        } else {
            feedback.push('Ajoutez des caractères spéciaux');
        }
        
        // Additional checks
        if (/(.)\1{2,}/.test(password)) {
            score -= 1;
            feedback.push('Évitez les répétitions');
        }
        
        // Determine strength level
        if (score <= 2) return { 
            level: 'weak', 
            text: 'Faible', 
            color: '#ef4444',
            score,
            feedback
        };
        if (score <= 4) return { 
            level: 'fair', 
            text: 'Moyen', 
            color: '#f59e0b',
            score,
            feedback
        };
        if (score <= 6) return { 
            level: 'good', 
            text: 'Bon', 
            color: '#10b981',
            score,
            feedback: ['Mot de passe sécurisé']
        };
        return { 
            level: 'strong', 
            text: 'Très fort', 
            color: '#059669',
            score,
            feedback: ['Excellent mot de passe']
        };
    }

    // UI functions with security enhancements
    setupEventListeners() {
        // Modal controls
        document.getElementById('add-password-btn').addEventListener('click', () => this.openModal());
        document.getElementById('add-first-password').addEventListener('click', () => this.openModal());
        document.getElementById('close-modal').addEventListener('click', () => this.closeModal());
        document.getElementById('cancel-modal').addEventListener('click', () => this.closeModal());
        
        // Form submission
        document.getElementById('password-form').addEventListener('submit', (e) => this.handleSubmit(e));
        
        // Password generation
        document.getElementById('generate-password').addEventListener('click', () => this.generateAndFillPassword());
        
        // Search functionality
        document.getElementById('search-input').addEventListener('input', (e) => this.handleSearch(e.target.value));
        
        // View mode toggles
        document.getElementById('grid-view').addEventListener('click', () => this.setViewMode('grid'));
        document.getElementById('list-view').addEventListener('click', () => this.setViewMode('list'));
        
        // Export functionality
        document.getElementById('export-btn').addEventListener('click', () => this.exportPasswords());
        
        // Security controls
        document.getElementById('settings-btn').addEventListener('click', () => this.showSecuritySettings());
        
        // Modal backdrop click
        document.getElementById('password-modal').addEventListener('click', (e) => {
            if (e.target.id === 'password-modal') this.closeModal();
        });

        // Auto-lock on inactivity
        this.setupAutoLock();
    }

    setupAutoLock() {
        let inactivityTimer;
        
        const resetTimer = () => {
            clearTimeout(inactivityTimer);
            inactivityTimer = setTimeout(() => {
                if (this.auth.isAuthenticated()) {
                    this.auth.lockSession();
                }
            }, this.auth.sessionTimeout);
        };

        // Monitor user activity
        ['click', 'keydown', 'mousemove', 'scroll'].forEach(event => {
            document.addEventListener(event, resetTimer);
        });

        resetTimer(); // Start timer
    }

    setupSecurityUI() {
        // Add security session indicator
        const header = document.querySelector('header .flex');
        const sessionIndicator = document.createElement('div');
        sessionIndicator.className = 'flex items-center space-x-2 text-sm';
        sessionIndicator.innerHTML = `
            <div class="flex items-center space-x-2">
                <div class="w-2 h-2 bg-green-500 rounded-full animate-pulse"></div>
                <span class="text-white">Session active</span>
                <button id="lock-session" class="text-white hover:text-gray-200 transition-colors" title="Verrouiller la session">
                    <svg class="w-4 h-4" fill="currentColor" viewBox="0 0 20 20">
                        <path fill-rule="evenodd" d="M5 9V7a5 5 0 0110 0v2a2 2 0 012 2v5a2 2 0 01-2 2H5a2 2 0 01-2-2v-5a2 2 0 012-2zm8-2v2H7V7a3 3 0 016 0z" clip-rule="evenodd"/>
                    </svg>
                </button>
            </div>
        `;
        
        header.appendChild(sessionIndicator);
        
        // Add lock session functionality
        document.getElementById('lock-session').addEventListener('click', () => {
            this.auth.lockSession();
        });

        // Add logout option to settings
        const settingsBtn = document.getElementById('settings-btn');
        settingsBtn.addEventListener('click', () => {
            this.showSecuritySettings();
        });
    }

    showSecuritySettings() {
        // Create security settings modal
        const modal = document.createElement('div');
        modal.className = 'fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50';
        modal.innerHTML = `
            <div class="bg-white rounded-xl p-6 w-full max-w-md mx-4">
                <div class="flex items-center justify-between mb-6">
                    <h3 class="text-xl font-semibold text-gray-800">Paramètres de sécurité</h3>
                    <button onclick="this.closest('.fixed').remove()" class="text-gray-400 hover:text-gray-600">
                        <svg class="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/>
                        </svg>
                    </button>
                </div>
                
                <div class="space-y-4">
                    <div class="bg-blue-50 border border-blue-200 rounded-lg p-4">
                        <div class="flex items-center space-x-2">
                            <div class="w-2 h-2 bg-green-500 rounded-full"></div>
                            <span class="text-sm font-medium">Session active</span>
                        </div>
                        <p class="text-xs text-blue-700 mt-1">Verrouillage automatique après 5 minutes d'inactivité</p>
                    </div>
                    
                    <div class="space-y-2">
                        <button onclick="securePass.auth.lockSession()" 
                                class="w-full bg-yellow-600 hover:bg-yellow-700 text-white py-2 rounded-lg text-sm font-medium transition-colors">
                            Verrouiller la session
                        </button>
                        
                        <button onclick="securePass.changeMasterPassword()" 
                                class="w-full bg-indigo-600 hover:bg-indigo-700 text-white py-2 rounded-lg text-sm font-medium transition-colors">
                            Changer le mot de passe maître
                        </button>
                        
                        <button onclick="securePass.exportEncryptedData()" 
                                class="w-full bg-blue-600 hover:bg-blue-700 text-white py-2 rounded-lg text-sm font-medium transition-colors">
                            Exporter les données chiffrées
                        </button>
                        
                        <button onclick="securePass.showBackupCodes()" 
                                class="w-full bg-purple-600 hover:bg-purple-700 text-white py-2 rounded-lg text-sm font-medium transition-colors">
                            Voir les codes de récupération
                        </button>
                        
                        <button onclick="securePass.logout()" 
                                class="w-full bg-red-600 hover:bg-red-700 text-white py-2 rounded-lg text-sm font-medium transition-colors">
                            Se déconnecter
                        </button>
                    </div>
                </div>
            </div>
        `;
        
        document.body.appendChild(modal);
    }

    async exportEncryptedData() {
        try {
            const encryptedData = localStorage.getItem('securepass_passwords');
            if (!encryptedData) {
                this.showToast('Aucune donnée à exporter', 'warning');
                return;
            }
            
            const exportData = {
                exportDate: new Date().toISOString(),
                version: '2.0',
                encrypted: true,
                data: JSON.parse(encryptedData)
            };
            
            const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `securepass-encrypted-export-${new Date().toISOString().split('T')[0]}.json`;
            a.click();
            URL.revokeObjectURL(url);
            
            this.showToast('Exportation sécurisée réussie');
        } catch (error) {
            this.showToast('Erreur lors de l\'exportation', 'error');
        }
    }

    async changeMasterPassword() {
        // Close the settings modal first
        const modal = document.querySelector('.fixed.inset-0');
        if (modal) {
            modal.remove();
        }
        
        // Create change master password modal
        const changePasswordModal = document.createElement('div');
        changePasswordModal.className = 'fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50';
        changePasswordModal.innerHTML = `
            <div class="bg-white rounded-xl p-6 w-full max-w-md mx-4">
                <div class="flex items-center justify-between mb-6">
                    <h3 class="text-xl font-semibold text-gray-800">Changer le mot de passe maître</h3>
                    <button onclick="this.closest('.fixed').remove()" class="text-gray-400 hover:text-gray-600">
                        <svg class="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/>
                        </svg>
                    </button>
                </div>
                
                <div class="space-y-4">
                    <div class="space-y-4">
                        <div>
                            <label class="block text-sm font-medium text-gray-700 mb-2">Ancien mot de passe</label>
                            <input type="password" id="old-master-password" 
                                   class="w-full px-4 py-3 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
                                   placeholder="Entrez votre ancien mot de passe maître">
                        </div>
                        
                        <div>
                            <label class="block text-sm font-medium text-gray-700 mb-2">Nouveau mot de passe</label>
                            <input type="password" id="new-master-password" 
                                   class="w-full px-4 py-3 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
                                   placeholder="Entrez votre nouveau mot de passe maître">
                        </div>
                        
                        <div>
                            <label class="block text-sm font-medium text-gray-700 mb-2">Confirmer le nouveau mot de passe</label>
                            <input type="password" id="confirm-new-password" 
                                   class="w-full px-4 py-3 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
                                   placeholder="Confirmez votre nouveau mot de passe">
                        </div>
                        
                        <!-- Password Requirements -->
                        <div id="password-requirements" class="bg-gray-50 rounded-lg p-4">
                            <h4 class="text-sm font-medium text-gray-700 mb-3">Exigences du mot de passe :</h4>
                            <div class="space-y-2">
                                <div class="password-requirement flex items-center space-x-2 text-sm" data-requirement="length">
                                    <div class="w-4 h-4 rounded-full border-2 border-gray-300 flex items-center justify-center">
                                        <svg class="w-3 h-3 text-white hidden" fill="currentColor" viewBox="0 0 20 20">
                                            <path fill-rule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clip-rule="evenodd"/>
                                        </svg>
                                    </div>
                                    <span>Au moins 12 caractères</span>
                                </div>
                                <div class="password-requirement flex items-center space-x-2 text-sm" data-requirement="uppercase">
                                    <div class="w-4 h-4 rounded-full border-2 border-gray-300 flex items-center justify-center">
                                        <svg class="w-3 h-3 text-white hidden" fill="currentColor" viewBox="0 0 20 20">
                                            <path fill-rule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clip-rule="evenodd"/>
                                        </svg>
                                    </div>
                                    <span>Une lettre majuscule</span>
                                </div>
                                <div class="password-requirement flex items-center space-x-2 text-sm" data-requirement="lowercase">
                                    <div class="w-4 h-4 rounded-full border-2 border-gray-300 flex items-center justify-center">
                                        <svg class="w-3 h-3 text-white hidden" fill="currentColor" viewBox="0 0 20 20">
                                            <path fill-rule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clip-rule="evenodd"/>
                                        </svg>
                                    </div>
                                    <span>Une lettre minuscule</span>
                                </div>
                                <div class="password-requirement flex items-center space-x-2 text-sm" data-requirement="number">
                                    <div class="w-4 h-4 rounded-full border-2 border-gray-300 flex items-center justify-center">
                                        <svg class="w-3 h-3 text-white hidden" fill="currentColor" viewBox="0 0 20 20">
                                            <path fill-rule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clip-rule="evenodd"/>
                                        </svg>
                                    </div>
                                    <span>Un chiffre</span>
                                </div>
                                <div class="password-requirement flex items-center space-x-2 text-sm" data-requirement="special">
                                    <div class="w-4 h-4 rounded-full border-2 border-gray-300 flex items-center justify-center">
                                        <svg class="w-3 h-3 text-white hidden" fill="currentColor" viewBox="0 0 20 20">
                                            <path fill-rule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clip-rule="evenodd"/>
                                        </svg>
                                    </div>
                                    <span>Un caractère spécial (!@#$%^&*)</span>
                                </div>
                            </div>
                        </div>
                    </div>
                    
                    <div class="flex space-x-3 pt-4">
                        <button onclick="securePass.updateMasterPassword()" 
                                class="flex-1 bg-blue-600 hover:bg-blue-700 text-white py-3 rounded-lg font-medium transition-all duration-200">
                            Changer le mot de passe
                        </button>
                    </div>
                </div>
            </div>
        `;
        
        document.body.appendChild(changePasswordModal);
        
        // Add event listeners for password validation
        const newPasswordInput = document.getElementById('new-master-password');
        newPasswordInput.addEventListener('input', (e) => {
            this.updatePasswordRequirements(e.target.value);
        });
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
            if (element) {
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
            }
        });

        // Enable/disable submit button based on requirements
        const submitBtn = document.querySelector('[onclick="securePass.updateMasterPassword()"]');
        const allMet = Object.values(requirements).every(v => v);
        if (submitBtn) {
            submitBtn.disabled = !allMet;
            if (allMet) {
                submitBtn.classList.remove('opacity-50', 'cursor-not-allowed');
            } else {
                submitBtn.classList.add('opacity-50', 'cursor-not-allowed');
            }
        }
    }
    
    async updateMasterPassword() {
        const oldPassword = document.getElementById('old-master-password').value;
        const newPassword = document.getElementById('new-master-password').value;
        const confirmNewPassword = document.getElementById('confirm-new-password').value;
        
        // Validate inputs
        if (!oldPassword || !newPassword || !confirmNewPassword) {
            this.showToast('Veuillez remplir tous les champs', 'error');
            return;
        }
        
        if (newPassword !== confirmNewPassword) {
            this.showToast('Les nouveaux mots de passe ne correspondent pas', 'error');
            return;
        }
        
        if (!this.isPasswordStrong(newPassword)) {
            this.showToast('Le nouveau mot de passe ne répond pas aux exigences de sécurité', 'error');
            return;
        }
        
        try {
            // Verify old password
            const storedHash = localStorage.getItem('securepass_master_hash');
            const isValid = await this.auth.verifyPassword(oldPassword, storedHash);
            
            if (!isValid) {
                this.showToast('Ancien mot de passe incorrect', 'error');
                return;
            }
            
            // Hash the new password
            const newHash = await this.auth.hashPassword(newPassword);
            
            // Update the stored hash
            localStorage.setItem('securepass_master_hash', newHash);
            
            // Show success message
            this.showToast('Mot de passe maître changé avec succès!', 'success');
            
            // Close the modal
            const modal = document.querySelector('.fixed.inset-0');
            if (modal) {
                modal.remove();
            }
            
        } catch (error) {
            console.error('Error changing master password:', error);
            this.showToast('Erreur lors du changement du mot de passe', 'error');
        }
    }
    
    isPasswordStrong(password) {
        return password.length >= 12 &&
               /[A-Z]/.test(password) &&
               /[a-z]/.test(password) &&
               /[0-9]/.test(password) &&
               /[!@#$%^&*]/.test(password);
    }

    async exportEncryptedData() {
        try {
            const encryptedData = localStorage.getItem('securepass_passwords');
            if (!encryptedData) {
                this.showToast('Aucune donnée à exporter', 'warning');
                return;
            }
            
            const exportData = {
                exportDate: new Date().toISOString(),
                version: '2.0',
                encrypted: true,
                data: JSON.parse(encryptedData)
            };
            
            const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `securepass-encrypted-export-${new Date().toISOString().split('T')[0]}.json`;
            a.click();
            URL.revokeObjectURL(url);
            
            this.showToast('Exportation sécurisée réussie');
        } catch (error) {
            this.showToast('Erreur lors de l\'exportation', 'error');
        }
    }

    showBackupCodes() {
        const backupCodes = JSON.parse(localStorage.getItem('securepass_backup_codes') || '[]');
        if (backupCodes.length === 0) {
            this.showToast('Aucun code de récupération disponible', 'warning');
            return;
        }
        
        const modal = document.createElement('div');
        modal.className = 'fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50';
        modal.innerHTML = `
            <div class="bg-white rounded-xl p-6 w-full max-w-md mx-4 max-h-96 overflow-y-auto">
                <div class="flex items-center justify-between mb-4">
                    <h3 class="text-lg font-semibold text-gray-800">Codes de récupération</h3>
                    <button onclick="this.closest('.fixed').remove()" class="text-gray-400 hover:text-gray-600">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/>
                        </svg>
                    </button>
                </div>
                
                <div class="space-y-2">
                    ${backupCodes.map((code, index) => `
                        <div class="flex items-center justify-between p-2 bg-gray-50 rounded text-sm font-mono">
                            <span>${code}</span>
                            <span class="text-gray-500">#${index + 1}</span>
                        </div>
                    `).join('')}
                </div>
                
                <div class="mt-4 text-xs text-gray-500">
                    <p>⚠️ Ces codes sont sensibles. Ne les partagez pas.</p>
                </div>
            </div>
        `;
        
        document.body.appendChild(modal);
    }

    logout() {
        if (confirm('Êtes-vous sûr de vouloir vous déconnecter ?')) {
            this.auth.logout();
        }
    }

    // Enhanced UI methods with security
    openModal(passwordId = null) {
        // Check authentication before allowing access
        if (!this.auth.isAuthenticated()) {
            this.showToast('Session expirée. Veuillez vous reconnecter.', 'error');
            setTimeout(() => {
                window.location.href = 'auth.html';
            }, 2000);
            return;
        }

        const modal = document.getElementById('password-modal');
        const title = document.getElementById('modal-title');
        
        if (passwordId) {
            const password = this.passwords.find(p => p.id === passwordId);
            if (password) {
                title.textContent = 'Modifier le mot de passe';
                document.getElementById('platform-input').value = password.platform;
                document.getElementById('username-input').value = password.username;
                document.getElementById('password-input').value = password.password;
                document.getElementById('category-input').value = password.category;
                document.getElementById('notes-input').value = password.notes || '';
                this.currentEditId = passwordId;
            }
        } else {
            title.textContent = 'Ajouter un mot de passe';
            document.getElementById('password-form').reset();
            this.currentEditId = null;
        }
        
        modal.classList.remove('hidden');
        modal.classList.add('flex');
        
        // Update last active time
        this.auth.updateLastActive();
    }

    closeModal() {
        const modal = document.getElementById('password-modal');
        modal.querySelector('.bg-white').classList.remove('scale-100');
        modal.querySelector('.bg-white').classList.add('scale-95');
        
        setTimeout(() => {
            modal.classList.add('hidden');
            modal.classList.remove('flex');
        }, 300);
    }

    generateAndFillPassword() {
        const password = this.generatePassword();
        document.getElementById('password-input').value = password;
        this.updatePasswordStrength(password);
    }

    updatePasswordStrength(password) {
        const strength = this.calculatePasswordStrength(password);
        const strengthElement = document.getElementById('password-strength');
        
        strengthElement.innerHTML = `
            <div class="flex items-center space-x-2">
                <div class="flex-1 bg-gray-200 rounded-full h-2">
                    <div class="h-2 rounded-full transition-all duration-300" 
                         style="width: ${(strength.level === 'weak' ? 25 : strength.level === 'fair' ? 50 : strength.level === 'good' ? 75 : 100)}%; background-color: ${strength.color}">
                    </div>
                </div>
                <span class="text-sm font-medium" style="color: ${strength.color}">${strength.text}</span>
            </div>
            ${strength.feedback.length > 0 ? `<div class="mt-2 text-xs text-gray-600">${strength.feedback.join(', ')}</div>` : ''}
        `;
    }

    handleSearch(query) {
        const filteredPasswords = this.passwords.filter(password => 
            password.platform.toLowerCase().includes(query.toLowerCase()) ||
            password.username.toLowerCase().includes(query.toLowerCase()) ||
            password.category.toLowerCase().includes(query.toLowerCase())
        );
        this.renderPasswords(filteredPasswords);
    }

    setViewMode(mode) {
        this.viewMode = mode;
        
        // Update button states
        document.getElementById('grid-view').className = mode === 'grid' ? 
            'p-2 bg-blue-600 text-white rounded-lg' : 
            'p-2 bg-gray-200 text-gray-600 rounded-lg';
        document.getElementById('list-view').className = mode === 'list' ? 
            'p-2 bg-blue-600 text-white rounded-lg' : 
            'p-2 bg-gray-200 text-gray-600 rounded-lg';
        
        this.renderPasswords();
    }

    renderPasswords(passwordsToRender = null) {
        const passwords = passwordsToRender || this.passwords;
        const container = document.getElementById('passwords-container');
        const emptyState = document.getElementById('empty-state');
        
        if (passwords.length === 0) {
            container.innerHTML = '';
            emptyState.classList.remove('hidden');
            return;
        }
        
        emptyState.classList.add('hidden');
        
        // Set grid layout based on view mode
        if (this.viewMode === 'grid') {
            container.className = 'grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4';
        } else {
            container.className = 'space-y-3';
        }
        
        container.innerHTML = passwords.map(password => this.createPasswordCard(password)).join('');
        
        // Add event listeners to new elements
        this.attachCardEventListeners();
    }

    createPasswordCard(password) {
        const strength = this.calculatePasswordStrength(password.password);
        const maskedPassword = '•'.repeat(password.password.length);
        
        if (this.viewMode === 'grid') {
            return `
                <div class="glass-card rounded-lg p-4 hover-lift password-card" data-id="${password.id}">
                    <div class="flex items-start justify-between mb-3">
                        <div class="flex items-center space-x-3">
                            <div class="w-10 h-10 bg-gradient-to-br from-blue-500 to-purple-600 rounded-lg flex items-center justify-center text-white font-bold">
                                ${password.platform.charAt(0).toUpperCase()}
                            </div>
                            <div>
                                <h3 class="font-semibold text-gray-800">${password.platform}</h3>
                                <p class="text-sm text-gray-600">${password.username}</p>
                            </div>
                        </div>
                        <div class="flex space-x-1">
                            <button class="copy-btn text-gray-400 hover:text-blue-600 transition-colors" data-password="${password.password}" title="Copier">
                                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/>
                                </svg>
                            </button>
                            <button class="edit-btn text-gray-400 hover:text-green-600 transition-colors" data-id="${password.id}" title="Modifier">
                                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.414-9.414a2 2 0 112.828 2.828L11.828 15H9v-2.828l8.586-8.586z"/>
                                </svg>
                            </button>
                            <button class="delete-btn text-gray-400 hover:text-red-600 transition-colors" data-id="${password.id}" title="Supprimer">
                                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"/>
                                </svg>
                            </button>
                        </div>
                    </div>
                    <div class="mb-3">
                        <div class="flex items-center justify-between mb-1">
                            <span class="text-sm text-gray-600">Mot de passe</span>
                            <span class="text-xs px-2 py-1 rounded-full" style="background-color: ${strength.color}20; color: ${strength.color}">${strength.text}</span>
                        </div>
                        <div class="password-display password-mono text-sm bg-gray-100 px-3 py-2 rounded cursor-pointer" data-password="${password.password}">
                            ${maskedPassword}
                        </div>
                    </div>
                    <div class="flex items-center justify-between text-xs text-gray-500">
                        <span class="bg-gray-100 px-2 py-1 rounded">${password.category}</span>
                        <span>Créé ${new Date(password.createdAt).toLocaleDateString()}</span>
                    </div>
                </div>
            `;
        } else {
            return `
                <div class="glass-card rounded-lg p-4 hover-lift password-card" data-id="${password.id}">
                    <div class="flex items-center justify-between">
                        <div class="flex items-center space-x-4 flex-1">
                            <div class="w-10 h-10 bg-gradient-to-br from-blue-500 to-purple-600 rounded-lg flex items-center justify-center text-white font-bold">
                                ${password.platform.charAt(0).toUpperCase()}
                            </div>
                            <div class="flex-1">
                                <div class="flex items-center space-x-2">
                                    <h3 class="font-semibold text-gray-800">${password.platform}</h3>
                                    <span class="text-xs px-2 py-1 rounded-full" style="background-color: ${strength.color}20; color: ${strength.color}">${strength.text}</span>
                                </div>
                                <p class="text-sm text-gray-600">${password.username}</p>
                                <p class="text-xs text-gray-500">${password.category}</p>
                            </div>
                        </div>
                        <div class="flex items-center space-x-2">
                            <div class="password-display password-mono text-sm bg-gray-100 px-3 py-2 rounded cursor-pointer mr-2" data-password="${password.password}">
                                ${maskedPassword}
                            </div>
                            <div class="flex space-x-1">
                                <button class="copy-btn text-gray-400 hover:text-blue-600 transition-colors p-1" data-password="${password.password}" title="Copier">
                                    <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/>
                                    </svg>
                                </button>
                                <button class="edit-btn text-gray-400 hover:text-green-600 transition-colors p-1" data-id="${password.id}" title="Modifier">
                                    <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.414-9.414a2 2 0 112.828 2.828L11.828 15H9v-2.828l8.586-8.586z"/>
                                    </svg>
                                </button>
                                <button class="delete-btn text-gray-400 hover:text-red-600 transition-colors p-1" data-id="${password.id}" title="Supprimer">
                                    <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"/>
                                    </svg>
                                </button>
                            </div>
                        </div>
                    </div>
                </div>
            `;
        }
    }

    attachCardEventListeners() {
        // Copy buttons
        document.querySelectorAll('.copy-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                e.stopPropagation();
                const password = btn.dataset.password;
                navigator.clipboard.writeText(password);
                this.showToast('Mot de passe copié!');
                this.auth.updateLastActive();
            });
        });
        
        // Edit buttons
        document.querySelectorAll('.edit-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                e.stopPropagation();
                this.openModal(btn.dataset.id);
            });
        });
        
        // Delete buttons
        document.querySelectorAll('.delete-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                e.stopPropagation();
                this.deletePassword(btn.dataset.id);
            });
        });
        
        // Password visibility toggle
        document.querySelectorAll('.password-display').forEach(display => {
            display.addEventListener('click', (e) => {
                e.stopPropagation();
                const password = display.dataset.password;
                const isHidden = display.classList.contains('password-hidden');
                
                if (isHidden) {
                    display.textContent = '•'.repeat(password.length);
                    display.classList.remove('password-hidden');
                } else {
                    display.textContent = password;
                    display.classList.add('password-hidden');
                }
                
                this.auth.updateLastActive();
            });
        });
    }

    async deletePassword(id) {
        if (confirm('Êtes-vous sûr de vouloir supprimer ce mot de passe ?')) {
            this.passwords = this.passwords.filter(p => p.id !== id);
            await this.savePasswords();
            this.renderPasswords();
            this.updateStatistics();
            this.showToast('Mot de passe supprimé');
            this.logSecurityEvent('password_deleted', { id });
        }
    }

    updateStatistics() {
        const totalElement = document.getElementById('total-passwords');
        const strengthElement = document.getElementById('average-strength');
        const lastAddedElement = document.getElementById('last-added');
        
        totalElement.textContent = this.passwords.length;
        
        if (this.passwords.length === 0) {
            strengthElement.textContent = 'N/A';
            strengthElement.className = 'text-2xl font-bold text-gray-400';
            lastAddedElement.textContent = 'Aucun';
        } else {
            const averageStrength = this.calculateAverageStrength();
            strengthElement.textContent = averageStrength.text;
            strengthElement.className = `text-2xl font-bold strength-${averageStrength.level}`;
            
            const lastAdded = this.passwords.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))[0];
            lastAddedElement.textContent = lastAdded.platform;
        }
    }

    calculateAverageStrength() {
        if (this.passwords.length === 0) return { level: 'weak', text: 'N/A' };
        
        const strengths = this.passwords.map(p => this.calculatePasswordStrength(p.password));
        const levels = { weak: 0, fair: 1, good: 2, strong: 3 };
        const reverseLevels = ['weak', 'fair', 'good', 'strong'];
        
        const averageLevel = Math.floor(
            strengths.reduce((sum, s) => sum + levels[s.level], 0) / strengths.length
        );
        
        return this.calculatePasswordStrength(
            reverseLevels[Math.min(averageLevel, 3)] === 'weak' ? '123' :
            reverseLevels[Math.min(averageLevel, 3)] === 'fair' ? '123abc' :
            reverseLevels[Math.min(averageLevel, 3)] === 'good' ? '123Abc!' :
            '123Abc!XYZ'
        );
    }

    // UI functions with security enhancements
    setupEventListeners() {
        // Modal controls
        document.getElementById('add-password-btn').addEventListener('click', () => this.openModal());
        document.getElementById('add-first-password').addEventListener('click', () => this.openModal());
        document.getElementById('close-modal').addEventListener('click', () => this.closeModal());
        document.getElementById('cancel-modal').addEventListener('click', () => this.closeModal());
        
        // Form submission
        document.getElementById('password-form').addEventListener('submit', (e) => this.handleSubmit(e));
        
        // Password generation
        document.getElementById('generate-password').addEventListener('click', () => this.generateAndFillPassword());
        
        // Search functionality
        document.getElementById('search-input').addEventListener('input', (e) => this.handleSearch(e.target.value));
        
        // View mode toggles
        document.getElementById('grid-view').addEventListener('click', () => this.setViewMode('grid'));
        document.getElementById('list-view').addEventListener('click', () => this.setViewMode('list'));
        
        // Export functionality
        document.getElementById('export-btn').addEventListener('click', () => this.exportPasswords());
        
        // Security controls
        document.getElementById('settings-btn').addEventListener('click', () => this.showSecuritySettings());
        
        // Modal backdrop click
        document.getElementById('password-modal').addEventListener('click', (e) => {
            if (e.target.id === 'password-modal') this.closeModal();
        });

        // Auto-lock on inactivity
        this.setupAutoLock();
    }

    setupAutoLock() {
        let inactivityTimer;
        
        const resetTimer = () => {
            clearTimeout(inactivityTimer);
            inactivityTimer = setTimeout(() => {
                if (this.auth.isAuthenticated()) {
                    this.auth.lockSession();
                }
            }, this.auth.sessionTimeout);
        };

        // Monitor user activity
        ['click', 'keydown', 'mousemove', 'scroll'].forEach(event => {
            document.addEventListener(event, resetTimer);
        });

        resetTimer(); // Start timer
    }

    setupSecurityUI() {
        // Add security session indicator
        const header = document.querySelector('header .flex');
        const sessionIndicator = document.createElement('div');
        sessionIndicator.className = 'flex items-center space-x-2 text-sm';
        sessionIndicator.innerHTML = `
            <div class="flex items-center space-x-2">
                <div class="w-2 h-2 bg-green-500 rounded-full animate-pulse"></div>
                <span class="text-white">Session active</span>
                <button id="lock-session" class="text-white hover:text-gray-200 transition-colors" title="Verrouiller la session">
                    <svg class="w-4 h-4" fill="currentColor" viewBox="0 0 20 20">
                        <path fill-rule="evenodd" d="M5 9V7a5 5 0 0110 0v2a2 2 0 012 2v5a2 2 0 01-2 2H5a2 2 0 01-2-2v-5a2 2 0 012-2zm8-2v2H7V7a3 3 0 016 0z" clip-rule="evenodd"/>
                    </svg>
                </button>
            </div>
        `;
        
        header.appendChild(sessionIndicator);
        
        // Add lock session functionality
        document.getElementById('lock-session').addEventListener('click', () => {
            this.auth.lockSession();
        });

        // Add logout option to settings
        const settingsBtn = document.getElementById('settings-btn');
        settingsBtn.addEventListener('click', () => {
            this.showSecuritySettings();
        });
    }

    showSecuritySettings() {
        // Create security settings modal
        const modal = document.createElement('div');
        modal.className = 'fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50';
        modal.innerHTML = `
            <div class="bg-white rounded-xl p-6 w-full max-w-md mx-4">
                <div class="flex items-center justify-between mb-6">
                    <h3 class="text-xl font-semibold text-gray-800">Paramètres de sécurité</h3>
                    <button onclick="this.closest('.fixed').remove()" class="text-gray-400 hover:text-gray-600">
                        <svg class="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/>
                        </svg>
                    </button>
                </div>
                
                <div class="space-y-4">
                    <div class="bg-blue-50 border border-blue-200 rounded-lg p-4">
                        <div class="flex items-center space-x-2">
                            <div class="w-2 h-2 bg-green-500 rounded-full"></div>
                            <span class="text-sm font-medium">Session active</span>
                        </div>
                        <p class="text-xs text-blue-700 mt-1">Verrouillage automatique après 5 minutes d'inactivité</p>
                    </div>
                    
                    <div class="space-y-2">
                        <button onclick="this.auth.lockSession()" 
                                class="w-full bg-yellow-600 hover:bg-yellow-700 text-white py-2 rounded-lg text-sm font-medium transition-colors">
                            Verrouiller la session
                        </button>
                        
                        <button onclick="this.exportEncryptedData()" 
                                class="w-full bg-blue-600 hover:bg-blue-700 text-white py-2 rounded-lg text-sm font-medium transition-colors">
                            Exporter les données chiffrées
                        </button>
                        
                        <button onclick="this.showBackupCodes()" 
                                class="w-full bg-purple-600 hover:bg-purple-700 text-white py-2 rounded-lg text-sm font-medium transition-colors">
                            Voir les codes de récupération
                        </button>
                        
                        <button onclick="this.logout()" 
                                class="w-full bg-red-600 hover:bg-red-700 text-white py-2 rounded-lg text-sm font-medium transition-colors">
                            Se déconnecter
                        </button>
                    </div>
                </div>
            </div>
        `;
        
        document.body.appendChild(modal);
    }

    async exportEncryptedData() {
        try {
            const encryptedData = localStorage.getItem('securepass_passwords');
            if (!encryptedData) {
                this.showToast('Aucune donnée à exporter', 'warning');
                return;
            }
            
            const exportData = {
                exportDate: new Date().toISOString(),
                version: '2.0',
                encrypted: true,
                data: JSON.parse(encryptedData)
            };
            
            const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `securepass-encrypted-export-${new Date().toISOString().split('T')[0]}.json`;
            a.click();
            URL.revokeObjectURL(url);
            
            this.showToast('Exportation sécurisée réussie');
        } catch (error) {
            this.showToast('Erreur lors de l\'exportation', 'error');
        }
    }

    showBackupCodes() {
        const backupCodes = JSON.parse(localStorage.getItem('securepass_backup_codes') || '[]');
        if (backupCodes.length === 0) {
            this.showToast('Aucun code de récupération disponible', 'warning');
            return;
        }
        
        const modal = document.createElement('div');
        modal.className = 'fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50';
        modal.innerHTML = `
            <div class="bg-white rounded-xl p-6 w-full max-w-md mx-4 max-h-96 overflow-y-auto">
                <div class="flex items-center justify-between mb-4">
                    <h3 class="text-lg font-semibold text-gray-800">Codes de récupération</h3>
                    <button onclick="this.closest('.fixed').remove()" class="text-gray-400 hover:text-gray-600">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/>
                        </svg>
                    </button>
                </div>
                
                <div class="space-y-2">
                    ${backupCodes.map((code, index) => `
                        <div class="flex items-center justify-between p-2 bg-gray-50 rounded text-sm font-mono">
                            <span>${code}</span>
                            <span class="text-gray-500">#${index + 1}</span>
                        </div>
                    `).join('')}
                </div>
                
                <div class="mt-4 text-xs text-gray-500">
                    <p>⚠️ Ces codes sont sensibles. Ne les partagez pas.</p>
                </div>
            </div>
        `;
        
        document.body.appendChild(modal);
    }

    logout() {
        if (confirm('Êtes-vous sûr de vouloir vous déconnecter ?')) {
            this.auth.logout();
        }
    }

    // Modified UI functions to work with security
    openModal(passwordId = null) {
        // Check authentication before allowing access
        if (!this.auth.isAuthenticated()) {
            this.showToast('Session expirée. Veuillez vous reconnecter.', 'error');
            setTimeout(() => {
                window.location.href = 'auth.html';
            }, 2000);
            return;
        }

        const modal = document.getElementById('password-modal');
        const title = document.getElementById('modal-title');
        
        if (passwordId) {
            const password = this.passwords.find(p => p.id === passwordId);
            if (password) {
                title.textContent = 'Modifier le mot de passe';
                document.getElementById('platform-input').value = password.platform;
                document.getElementById('username-input').value = password.username;
                document.getElementById('password-input').value = password.password;
                document.getElementById('category-input').value = password.category;
                document.getElementById('notes-input').value = password.notes || '';
                this.currentEditId = passwordId;
            }
        } else {
            title.textContent = 'Ajouter un mot de passe';
            document.getElementById('password-form').reset();
            this.currentEditId = null;
        }
        
        modal.classList.remove('hidden');
        modal.classList.add('flex');
        
        // Update last active time
        this.auth.updateLastActive();
    }

    closeModal() {
        const modal = document.getElementById('password-modal');
        modal.querySelector('.bg-white').classList.remove('scale-100');
        modal.querySelector('.bg-white').classList.add('scale-95');
        
        setTimeout(() => {
            modal.classList.add('hidden');
            modal.classList.remove('flex');
        }, 300);
    }

    async handleSubmit(e) {
        e.preventDefault();
        
        // Verify authentication
        if (!this.auth.isAuthenticated()) {
            this.showToast('Session expirée', 'error');
            return;
        }
        
        const formData = {
            platform: document.getElementById('platform-input').value,
            username: document.getElementById('username-input').value,
            password: document.getElementById('password-input').value,
            category: document.getElementById('category-input').value,
            notes: document.getElementById('notes-input').value,
            createdAt: new Date().toISOString(),
            lastModified: new Date().toISOString()
        };
        
        if (this.currentEditId) {
            // Edit existing password
            const index = this.passwords.findIndex(p => p.id === this.currentEditId);
            if (index !== -1) {
                this.passwords[index] = { ...this.passwords[index], ...formData };
                this.showToast('Mot de passe modifié avec succès!');
            }
        } else {
            // Add new password
            formData.id = Date.now().toString();
            this.passwords.push(formData);
            this.showToast('Mot de passe ajouté avec succès!');
        }
        
        await this.savePasswords();
        this.renderPasswords();
        this.updateStatistics();
        this.closeModal();
        
        // Update last active time
        this.auth.updateLastActive();
    }

    // All other methods remain the same as in the original main.js
    // ... (keeping all the existing methods from main.js)

    // Export passwords with security audit
    async exportPasswords() {
        if (this.passwords.length === 0) {
            this.showToast('Aucun mot de passe à exporter');
            return;
        }

        // Verify authentication before export
        if (!this.auth.isAuthenticated()) {
            this.showToast('Session expirée', 'error');
            return;
        }
        
        const exportData = {
            exportDate: new Date().toISOString(),
            version: '2.0',
            security: {
                encrypted: false,
                authRequired: true,
                exportedBy: 'authenticated_user'
            },
            passwords: this.passwords.map(p => ({
                platform: p.platform,
                username: p.username,
                password: p.password,
                category: p.category,
                notes: p.notes,
                createdAt: p.createdAt,
                lastModified: p.lastModified
            }))
        };
        
        const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `securepass-export-${new Date().toISOString().split('T')[0]}.json`;
        a.click();
        URL.revokeObjectURL(url);
        
        this.showToast('Exportation sécurisée réussie');
        
        // Log security event
        this.logSecurityEvent('password_export', { count: this.passwords.length });
    }

    // Security event logging
    logSecurityEvent(eventType, details = {}) {
        const securityLog = JSON.parse(localStorage.getItem('securepass_security_log') || '[]');
        securityLog.push({
            timestamp: new Date().toISOString(),
            event: eventType,
            details,
            session: this.auth.getSession()?.id
        });
        
        // Keep only last 100 events
        if (securityLog.length > 100) {
            securityLog.splice(0, securityLog.length - 100);
        }
        
        localStorage.setItem('securepass_security_log', JSON.stringify(securityLog));
    }

    // Enhanced UI methods with security
    showToast(message, type = 'info') {
        const toast = document.getElementById('toast');
        const messageElement = document.getElementById('toast-message');
        
        // Update toast styling based on type
        toast.className = `fixed bottom-4 right-4 px-6 py-3 rounded-lg shadow-lg transform transition-all duration-300 z-50 ${
            type === 'error' ? 'bg-red-600 text-white' :
            type === 'success' ? 'bg-green-600 text-white' :
            type === 'warning' ? 'bg-yellow-600 text-white' :
            'bg-blue-600 text-white'
        }`;
        
        messageElement.textContent = message;
        toast.classList.remove('translate-y-full');
        
        setTimeout(() => {
            toast.classList.add('translate-y-full');
        }, 4000);
    }

    // Initialize particles and animations (same as original)
    initParticles() {
        // P5.js particle system for background
        new p5((p) => {
            let particles = [];
            
            p.setup = () => {
                const canvas = p.createCanvas(p.windowWidth, p.windowHeight);
                canvas.parent('particles-canvas');
                
                // Create particles
                for (let i = 0; i < 50; i++) {
                    particles.push({
                        x: p.random(p.width),
                        y: p.random(p.height),
                        vx: p.random(-0.5, 0.5),
                        vy: p.random(-0.5, 0.5),
                        size: p.random(2, 6),
                        alpha: p.random(0.1, 0.3)
                    });
                }
            };
            
            p.draw = () => {
                p.clear();
                
                // Update and draw particles
                particles.forEach(particle => {
                    particle.x += particle.vx;
                    particle.y += particle.vy;
                    
                    // Wrap around edges
                    if (particle.x < 0) particle.x = p.width;
                    if (particle.x > p.width) particle.x = 0;
                    if (particle.y < 0) particle.y = p.height;
                    if (particle.y > p.height) particle.y = 0;
                    
                    // Draw particle
                    p.fill(59, 130, 246, particle.alpha * 255);
                    p.noStroke();
                    p.circle(particle.x, particle.y, particle.size);
                });
            };
            
            p.windowResized = () => {
                p.resizeCanvas(p.windowWidth, p.windowHeight);
            };
        });
    }

    animateElements() {
        // Animate cards on load
        anime({
            targets: '.animate-fade-in',
            opacity: [0, 1],
            translateY: [20, 0],
            delay: anime.stagger(100),
            duration: 600,
            easing: 'easeOutQuart'
        });
    }

    // All other methods remain exactly the same as in the original main.js
    // ... 
}

// Initialize the application with security
document.addEventListener('DOMContentLoaded', () => {
    new SecurePass();
});