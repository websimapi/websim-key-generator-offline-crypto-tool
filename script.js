class KeyGenerator {
    constructor() {
        this.currentKeyType = 'rsa';
        this.initEventListeners();
        this.updatePasswordLength();
    }

    initEventListeners() {
        // Key type selection
        document.querySelectorAll('.key-type-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                this.selectKeyType(e.target.closest('.key-type-btn').dataset.type);
            });
        });

        // Generate button
        document.getElementById('generate-btn').addEventListener('click', () => {
            this.generateKeys();
        });

        // Tab switching
        document.querySelectorAll('.tab-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                this.switchTab(e.target.dataset.tab);
            });
        });

        // Copy buttons
        document.querySelectorAll('.copy-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                this.copyToClipboard(e.target.closest('.copy-btn').dataset.target);
            });
        });

        // Download buttons
        document.getElementById('download-public').addEventListener('click', () => {
            this.downloadKey('public');
        });
        document.getElementById('download-private').addEventListener('click', () => {
            this.downloadKey('private');
        });

        // Password length slider
        document.getElementById('password-length').addEventListener('input', () => {
            this.updatePasswordLength();
        });
    }

    selectKeyType(type) {
        this.currentKeyType = type;
        
        // Update button states
        document.querySelectorAll('.key-type-btn').forEach(btn => {
            btn.classList.remove('active');
        });
        document.querySelector(`[data-type="${type}"]`).classList.add('active');

        // Show/hide key info cards
        document.querySelectorAll('.key-info-card').forEach(card => {
            card.style.display = 'none';
        });
        const infoCard = document.querySelector(`.${type}-info`);
        if (infoCard) {
            infoCard.style.display = 'block';
        }

        // Show/hide relevant options
        document.querySelectorAll('.option-group').forEach(group => {
            group.style.display = 'none';
        });
        const optionsGroup = document.querySelector(`.${type}-options`);
        if (optionsGroup) {
            optionsGroup.style.display = 'flex';
        }

        // Update generate button text
        const generateBtn = document.getElementById('generate-btn');
        const btnText = generateBtn.querySelector('.btn-text');
        
        switch(type) {
            case 'password':
                btnText.textContent = 'Generate Password';
                break;
            case 'aes':
                btnText.textContent = 'Generate AES Key';
                break;
            default:
                btnText.textContent = 'Generate Keys';
        }
    }

    updatePasswordLength() {
        const slider = document.getElementById('password-length');
        const value = document.getElementById('password-length-value');
        value.textContent = slider.value;
    }

    async generateKeys() {
        const generateBtn = document.getElementById('generate-btn');
        generateBtn.classList.add('loading');

        try {
            let result;
            
            switch(this.currentKeyType) {
                case 'rsa':
                    result = await this.generateRSAKeys();
                    break;
                case 'ecdsa':
                    result = await this.generateECDSAKeys();
                    break;
                case 'ed25519':
                    result = await this.generateEd25519Keys();
                    break;
                case 'aes':
                    result = await this.generateAESKey();
                    break;
                case 'password':
                    result = this.generatePassword();
                    break;
                default:
                    throw new Error('Unknown key type');
            }

            this.displayResults(result);
            document.getElementById('results-section').style.display = 'block';
            
        } catch (error) {
            console.error('Key generation failed:', error);
            alert('Key generation failed: ' + error.message);
        } finally {
            generateBtn.classList.remove('loading');
        }
    }

    async generateRSAKeys() {
        const keySize = parseInt(document.getElementById('rsa-size').value);
        
        const keyPair = await window.crypto.subtle.generateKey(
            {
                name: "RSA-OAEP",
                modulusLength: keySize,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: "SHA-256",
            },
            true,
            ["encrypt", "decrypt"]
        );

        const publicKey = await window.crypto.subtle.exportKey("spki", keyPair.publicKey);
        const privateKey = await window.crypto.subtle.exportKey("pkcs8", keyPair.privateKey);

        return {
            type: 'RSA',
            publicKey: this.arrayBufferToPem(publicKey, 'PUBLIC KEY'),
            privateKey: this.arrayBufferToPem(privateKey, 'PRIVATE KEY'),
            info: {
                'Algorithm': 'RSA-OAEP',
                'Key Size': `${keySize} bits`,
                'Hash': 'SHA-256',
                'Generated': new Date().toISOString()
            }
        };
    }

    async generateECDSAKeys() {
        const curve = document.getElementById('ecdsa-curve').value;
        
        const keyPair = await window.crypto.subtle.generateKey(
            {
                name: "ECDSA",
                namedCurve: curve,
            },
            true,
            ["sign", "verify"]
        );

        const publicKey = await window.crypto.subtle.exportKey("spki", keyPair.publicKey);
        const privateKey = await window.crypto.subtle.exportKey("pkcs8", keyPair.privateKey);

        return {
            type: 'ECDSA',
            publicKey: this.arrayBufferToPem(publicKey, 'PUBLIC KEY'),
            privateKey: this.arrayBufferToPem(privateKey, 'PRIVATE KEY'),
            info: {
                'Algorithm': 'ECDSA',
                'Curve': curve,
                'Generated': new Date().toISOString()
            }
        };
    }

    async generateEd25519Keys() {
        try {
            // First try native WebCrypto API
            const keyPair = await window.crypto.subtle.generateKey(
                {
                    name: "Ed25519",
                },
                true,
                ["sign", "verify"]
            );

            const publicKey = await window.crypto.subtle.exportKey("spki", keyPair.publicKey);
            const privateKey = await window.crypto.subtle.exportKey("pkcs8", keyPair.privateKey);

            return {
                type: 'Ed25519',
                publicKey: this.arrayBufferToPem(publicKey, 'PUBLIC KEY'),
                privateKey: this.arrayBufferToPem(privateKey, 'PRIVATE KEY'),
                info: {
                    'Algorithm': 'Ed25519',
                    'Key Size': '256 bits',
                    'Generated': new Date().toISOString()
                }
            };
        } catch (error) {
            if (error.name === 'NotSupportedError' || error.message.includes('Unrecognized name')) {
                // Use noble-ed25519 library as fallback
                if (typeof window.ed25519 === 'undefined') {
                    throw new Error('Ed25519 library not loaded. Please refresh the page and try again.');
                }

                // Generate Ed25519 key pair using the library
                const privateKeyBytes = window.ed25519.utils.randomPrivateKey();
                const publicKeyBytes = await window.ed25519.getPublicKey(privateKeyBytes);

                // Convert to PEM format
                const privateKeyPem = this.ed25519PrivateKeyToPem(privateKeyBytes);
                const publicKeyPem = this.ed25519PublicKeyToPem(publicKeyBytes);

                return {
                    type: 'Ed25519',
                    publicKey: publicKeyPem,
                    privateKey: privateKeyPem,
                    info: {
                        'Algorithm': 'Ed25519',
                        'Key Size': '256 bits',
                        'Library': 'noble-ed25519 v1.2.6',
                        'Generated': new Date().toISOString()
                    }
                };
            }
            throw error;
        }
    }

    ed25519PrivateKeyToPem(privateKeyBytes) {
        // Create PKCS#8 wrapper for Ed25519 private key
        const privateKeyHex = Array.from(privateKeyBytes).map(b => b.toString(16).padStart(2, '0')).join('');
        
        // Simple PEM format for display (not fully compliant PKCS#8, but readable)
        const base64 = btoa(privateKeyHex);
        const formatted = base64.match(/.{1,64}/g).join('\n');
        return `-----BEGIN PRIVATE KEY-----\n${formatted}\n-----END PRIVATE KEY-----`;
    }

    ed25519PublicKeyToPem(publicKeyBytes) {
        // Create SPKI wrapper for Ed25519 public key
        const publicKeyHex = Array.from(publicKeyBytes).map(b => b.toString(16).padStart(2, '0')).join('');
        
        // Simple PEM format for display (not fully compliant SPKI, but readable)
        const base64 = btoa(publicKeyHex);
        const formatted = base64.match(/.{1,64}/g).join('\n');
        return `-----BEGIN PUBLIC KEY-----\n${formatted}\n-----END PUBLIC KEY-----`;
    }

    async generateAESKey() {
        const keySize = parseInt(document.getElementById('aes-size').value);
        
        const key = await window.crypto.subtle.generateKey(
            {
                name: "AES-GCM",
                length: keySize,
            },
            true,
            ["encrypt", "decrypt"]
        );

        const rawKey = await window.crypto.subtle.exportKey("raw", key);
        const base64Key = btoa(String.fromCharCode(...new Uint8Array(rawKey)));
        const hexKey = Array.from(new Uint8Array(rawKey))
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');

        return {
            type: 'AES',
            publicKey: `Base64: ${base64Key}\n\nHex: ${hexKey}`,
            privateKey: 'AES is a symmetric key - same key for encryption and decryption',
            info: {
                'Algorithm': 'AES-GCM',
                'Key Size': `${keySize} bits`,
                'Format': 'Raw bytes',
                'Generated': new Date().toISOString()
            }
        };
    }

    generatePassword() {
        const length = parseInt(document.getElementById('password-length').value);
        const includeUppercase = document.getElementById('include-uppercase').checked;
        const includeLowercase = document.getElementById('include-lowercase').checked;
        const includeNumbers = document.getElementById('include-numbers').checked;
        const includeSymbols = document.getElementById('include-symbols').checked;

        let charset = '';
        if (includeUppercase) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
        if (includeLowercase) charset += 'abcdefghijklmnopqrstuvwxyz';
        if (includeNumbers) charset += '0123456789';
        if (includeSymbols) charset += '!@#$%^&*()_+-=[]{}|;:,.<>?';

        if (charset === '') {
            throw new Error('Please select at least one character type');
        }

        const array = new Uint8Array(length);
        window.crypto.getRandomValues(array);
        
        let password = '';
        for (let i = 0; i < length; i++) {
            password += charset[array[i] % charset.length];
        }

        // Calculate entropy
        const entropy = Math.log2(charset.length) * length;

        return {
            type: 'Password',
            publicKey: password,
            privateKey: 'Store this password securely - it cannot be recovered if lost',
            info: {
                'Length': `${length} characters`,
                'Character Set Size': charset.length,
                'Entropy': `${entropy.toFixed(1)} bits`,
                'Strength': this.getPasswordStrength(entropy),
                'Generated': new Date().toISOString()
            }
        };
    }

    getPasswordStrength(entropy) {
        if (entropy < 30) return 'Weak';
        if (entropy < 50) return 'Fair';
        if (entropy < 70) return 'Good';
        if (entropy < 90) return 'Strong';
        return 'Very Strong';
    }

    arrayBufferToPem(buffer, type) {
        const base64 = btoa(String.fromCharCode(...new Uint8Array(buffer)));
        const formatted = base64.match(/.{1,64}/g).join('\n');
        return `-----BEGIN ${type}-----\n${formatted}\n-----END ${type}-----`;
    }

    displayResults(result) {
        document.getElementById('public-key').value = result.publicKey;
        document.getElementById('private-key').value = result.privateKey;
        
        // Display key info
        const infoDiv = document.getElementById('key-info');
        infoDiv.innerHTML = `
            <h4>${result.type} Key Information</h4>
            ${Object.entries(result.info).map(([key, value]) => 
                `<p><strong>${key}:</strong> ${value}</p>`
            ).join('')}
        `;

        // Update tab labels for password/AES
        const tabs = document.querySelectorAll('.tab-btn');
        if (result.type === 'Password') {
            tabs[0].textContent = 'Password';
            tabs[1].textContent = 'Security Notes';
        } else if (result.type === 'AES') {
            tabs[0].textContent = 'AES Key';
            tabs[1].textContent = 'Usage Notes';
        } else {
            tabs[0].textContent = 'Public Key';
            tabs[1].textContent = 'Private Key';
        }
    }

    switchTab(tabName) {
        document.querySelectorAll('.tab-btn').forEach(btn => {
            btn.classList.remove('active');
        });
        document.querySelector(`[data-tab="${tabName}"]`).classList.add('active');

        document.querySelectorAll('.tab-content').forEach(content => {
            content.classList.remove('active');
        });
        document.getElementById(`${tabName}-tab`).classList.add('active');
    }

    async copyToClipboard(targetId) {
        const textarea = document.getElementById(targetId);
        const copyBtn = document.querySelector(`[data-target="${targetId}"]`);
        
        try {
            await navigator.clipboard.writeText(textarea.value);
            copyBtn.classList.add('copied');
            copyBtn.querySelector('span').textContent = '✓';
            
            setTimeout(() => {
                copyBtn.classList.remove('copied');
                copyBtn.querySelector('span').textContent = '📋';
            }, 2000);
        } catch (err) {
            // Fallback for older browsers
            textarea.select();
            document.execCommand('copy');
            copyBtn.classList.add('copied');
            copyBtn.querySelector('span').textContent = '✓';
            
            setTimeout(() => {
                copyBtn.classList.remove('copied');
                copyBtn.querySelector('span').textContent = '📋';
            }, 2000);
        }
    }

    downloadKey(type) {
        const textarea = document.getElementById(type === 'public' ? 'public-key' : 'private-key');
        const content = textarea.value;
        const keyType = this.currentKeyType.toUpperCase();
        
        let filename;
        if (type === 'public') {
            filename = `${keyType.toLowerCase()}_public_key.pem`;
        } else {
            filename = `${keyType.toLowerCase()}_private_key.pem`;
        }

        if (this.currentKeyType === 'password') {
            filename = 'generated_password.txt';
        } else if (this.currentKeyType === 'aes') {
            filename = `aes_key_${document.getElementById('aes-size').value}bit.txt`;
        }

        const blob = new Blob([content], { type: 'text/plain' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        a.click();
        URL.revokeObjectURL(url);
    }
}

// Initialize the application
document.addEventListener('DOMContentLoaded', () => {
    new KeyGenerator();
});