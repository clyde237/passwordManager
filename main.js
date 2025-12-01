// SecurePass - Password Manager
class SecurePass {
    constructor() {
        this.passwords = [];
        this.currentEditId = null;
        this.viewMode = 'grid';
        this.masterKey = this.getMasterKey();
        
        this.init();
    }

    init() {
        this.loadPasswords();
        this.setupEventListeners();
        this.initParticles();
        this.renderPasswords();
        this.updateStatistics();
        this.animateElements();
    }

    // Cryptography functions
    getMasterKey() {
        let key = localStorage.getItem('securepass_master_key');
        if (!key) {
            key = this.generateRandomKey();
            localStorage.setItem('securepass_master_key', key);
        }
        return key;
    }

    generateRandomKey() {
        return Array.from(crypto.getRandomValues(new Uint8Array(32)))
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');
    }

    async encryptData(data) {
        const encoder = new TextEncoder();
        const dataBuffer = encoder.encode(JSON.stringify(data));
        
        const keyBuffer = new Uint8Array(this.masterKey.match(/.{2}/g).map(byte => parseInt(byte, 16)));
        const cryptoKey = await crypto.subtle.importKey('raw', keyBuffer, { name: 'AES-GCM' }, false, ['encrypt']);
        
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, cryptoKey, dataBuffer);
        
        return {
            encrypted: Array.from(new Uint8Array(encrypted)),
            iv: Array.from(iv)
        };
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

    // Password management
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
            localStorage.setItem('securepass_passwords', JSON.stringify(encryptedData));
        } catch (error) {
            console.error('Failed to save passwords:', error);
        }
    }

    generatePassword(length = 16) {
        const charset = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*';
        let password = '';
        
        // Ensure at least one character from each category
        password += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'[Math.floor(Math.random() * 26)];
        password += 'abcdefghijklmnopqrstuvwxyz'[Math.floor(Math.random() * 26)];
        password += '0123456789'[Math.floor(Math.random() * 10)];
        password += '!@#$%^&*'[Math.floor(Math.random() * 8)];
        
        // Fill the rest randomly
        for (let i = 4; i < length; i++) {
            password += charset[Math.floor(Math.random() * charset.length)];
        }
        
        // Shuffle the password
        return password.split('').sort(() => Math.random() - 0.5).join('');
    }

    calculatePasswordStrength(password) {
        let score = 0;
        
        // Length
        if (password.length >= 8) score += 1;
        if (password.length >= 12) score += 1;
        if (password.length >= 16) score += 1;
        
        // Character types
        if (/[a-z]/.test(password)) score += 1;
        if (/[A-Z]/.test(password)) score += 1;
        if (/[0-9]/.test(password)) score += 1;
        if (/[^A-Za-z0-9]/.test(password)) score += 1;
        
        if (score <= 2) return { level: 'weak', text: 'Faible', color: '#ef4444' };
        if (score <= 4) return { level: 'fair', text: 'Moyen', color: '#f59e0b' };
        if (score <= 6) return { level: 'good', text: 'Bon', color: '#10b981' };
        return { level: 'strong', text: 'Très fort', color: '#059669' };
    }

    // UI functions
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
        
        // Modal backdrop click
        document.getElementById('password-modal').addEventListener('click', (e) => {
            if (e.target.id === 'password-modal') this.closeModal();
        });
    }

    openModal(passwordId = null) {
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
        
        // Animate modal appearance
        setTimeout(() => {
            modal.querySelector('.bg-white').classList.remove('scale-95');
            modal.querySelector('.bg-white').classList.add('scale-100');
        }, 10);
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
        
        const formData = {
            platform: document.getElementById('platform-input').value,
            username: document.getElementById('username-input').value,
            password: document.getElementById('password-input').value,
            category: document.getElementById('category-input').value,
            notes: document.getElementById('notes-input').value,
            createdAt: new Date().toISOString()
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

    exportPasswords() {
        if (this.passwords.length === 0) {
            this.showToast('Aucun mot de passe à exporter');
            return;
        }
        
        const exportData = {
            exportDate: new Date().toISOString(),
            version: '1.0',
            passwords: this.passwords.map(p => ({
                platform: p.platform,
                username: p.username,
                password: p.password,
                category: p.category,
                notes: p.notes,
                createdAt: p.createdAt
            }))
        };
        
        const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `securepass-export-${new Date().toISOString().split('T')[0]}.json`;
        a.click();
        URL.revokeObjectURL(url);
        
        this.showToast('Exportation réussie');
    }

    showToast(message) {
        const toast = document.getElementById('toast');
        const messageElement = document.getElementById('toast-message');
        
        messageElement.textContent = message;
        toast.classList.remove('translate-y-full');
        
        setTimeout(() => {
            toast.classList.add('translate-y-full');
        }, 3000);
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
}

// Initialize the application
document.addEventListener('DOMContentLoaded', () => {
    new SecurePass();
});

// Password strength indicator for form
document.getElementById('password-input').addEventListener('input', (e) => {
    const password = e.target.value;
    if (password.length > 0) {
        const manager = new SecurePass();
        manager.updatePasswordStrength(password);
    }
});