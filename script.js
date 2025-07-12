class KeyGenerator {
    constructor() {
        this.currentKeyType = 'rsa';
        this.currentKeyPair = null; // Store the actual CryptoKey objects
        this.currentKeyData = null; // Store additional key data
        this.currentSignature = null; // Store the last signature for Ed25519
        
        // New collaboration properties
        this.room = null;
        this.isHost = false;
        this.playerId = this.generatePlayerId();
        this.players = new Map();
        this.gameState = {
            players: {},
            messages: []
        };
        this.hostKeys = null; // Ed25519 keys for host
        this.canvas = null;
        this.ctx = null;
        this.playerPosition = { x: 5, y: 5 };
        this.gridSize = 20;
        this.gameRunning = false;
        
        this.initEventListeners();
        this.updatePasswordLength();
        this.initCollaborationFeatures();
    }

    generatePlayerId() {
        return 'player_' + Math.random().toString(36).substring(2, 8);
    }

    initCollaborationFeatures() {
        // Initialize canvas
        this.canvas = document.getElementById('game-canvas');
        this.ctx = this.canvas.getContext('2d');
        
        // Add collaboration event listeners
        document.getElementById('create-room-btn').addEventListener('click', () => {
            this.createRoom();
        });
        
        document.getElementById('join-room-btn').addEventListener('click', () => {
            this.joinRoom();
        });
        
        document.getElementById('leave-room-btn').addEventListener('click', () => {
            this.leaveRoom();
        });
        
        document.getElementById('send-message-btn').addEventListener('click', () => {
            this.sendMessage();
        });
        
        document.getElementById('chat-input').addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                this.sendMessage();
            }
        });
        
        // Game controls
        document.addEventListener('keydown', (e) => {
            if (this.gameRunning) {
                this.handleMovement(e);
            }
        });
        
        this.drawGame();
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

        // Sign and verify buttons
        document.getElementById('sign-btn').addEventListener('click', () => {
            this.signData();
        });
        document.getElementById('verify-btn').addEventListener('click', () => {
            this.verifySignature();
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
            
            // Show collaboration section if RSA keys are generated
            if (this.currentKeyType === 'rsa') {
                document.getElementById('collaboration-section').style.display = 'block';
                this.updateCryptoStatus();
            }
            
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
                name: "RSA-PSS",
                modulusLength: keySize,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: "SHA-256",
            },
            true,
            ["sign", "verify"]
        );

        // Store the key pair for signing
        this.currentKeyPair = keyPair;
        this.currentKeyData = null;

        const publicKey = await window.crypto.subtle.exportKey("spki", keyPair.publicKey);
        const privateKey = await window.crypto.subtle.exportKey("pkcs8", keyPair.privateKey);

        return {
            type: 'RSA',
            publicKey: this.arrayBufferToPem(publicKey, 'PUBLIC KEY'),
            privateKey: this.arrayBufferToPem(privateKey, 'PRIVATE KEY'),
            info: {
                'Algorithm': 'RSA-PSS',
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

        // Store the key pair for signing
        this.currentKeyPair = keyPair;
        this.currentKeyData = null;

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

            // Store the key pair for signing
            this.currentKeyPair = keyPair;
            this.currentKeyData = null;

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

                // Store the raw key bytes for signing
                this.currentKeyPair = null;
                this.currentKeyData = {
                    privateKey: privateKeyBytes,
                    publicKey: publicKeyBytes
                };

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

        // Clear signing keys since AES doesn't support signing
        this.currentKeyPair = null;
        this.currentKeyData = null;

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

        // Clear signing keys since passwords don't support signing
        this.currentKeyPair = null;
        this.currentKeyData = null;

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

        // Update tab labels and visibility
        const tabs = document.querySelectorAll('.tab-btn');
        const signTab = document.querySelector('[data-tab="sign"]');
        
        if (result.type === 'Password') {
            tabs[0].textContent = 'Password';
            tabs[1].textContent = 'Security Notes';
            signTab.style.display = 'none';
        } else if (result.type === 'AES') {
            tabs[0].textContent = 'AES Key';
            tabs[1].textContent = 'Usage Notes';
            signTab.style.display = 'none';
        } else {
            tabs[0].textContent = 'Public Key';
            tabs[1].textContent = 'Private Key';
            signTab.style.display = 'block';
        }

        // Enable/disable sign and verify buttons
        const signBtn = document.getElementById('sign-btn');
        const verifyBtn = document.getElementById('verify-btn');
        const canSign = ['RSA', 'ECDSA', 'Ed25519'].includes(result.type);
        signBtn.disabled = !canSign;
        verifyBtn.disabled = !canSign;

        // Clear previous signing results
        document.getElementById('data-to-sign').value = '';
        document.getElementById('data-to-verify').value = '';
        document.getElementById('signature-to-verify').value = '';
        document.getElementById('signature-output').style.display = 'none';
        document.getElementById('verification-result').style.display = 'none';
        this.currentSignature = null; // Clear any stored signature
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

    async signData() {
        const dataToSign = document.getElementById('data-to-sign').value.trim();
        if (!dataToSign) {
            alert('Please enter data to sign');
            return;
        }

        const signBtn = document.getElementById('sign-btn');
        const originalText = signBtn.textContent;
        signBtn.textContent = 'Signing...';
        signBtn.disabled = true;

        try {
            let signature;
            const encoder = new TextEncoder();
            const data = encoder.encode(dataToSign);

            if (this.currentKeyType === 'rsa') {
                signature = await window.crypto.subtle.sign(
                    {
                        name: "RSA-PSS",
                        saltLength: 32,
                    },
                    this.currentKeyPair.privateKey,
                    data
                );
            } else if (this.currentKeyType === 'ecdsa') {
                signature = await window.crypto.subtle.sign(
                    {
                        name: "ECDSA",
                        hash: {name: "SHA-256"},
                    },
                    this.currentKeyPair.privateKey,
                    data
                );
            } else if (this.currentKeyType === 'ed25519') {
                if (this.currentKeyPair) {
                    // Native WebCrypto Ed25519
                    signature = await window.crypto.subtle.sign(
                        "Ed25519",
                        this.currentKeyPair.privateKey,
                        data
                    );
                } else {
                    // noble-ed25519 library
                    signature = await window.ed25519.sign(data, this.currentKeyData.privateKey);
                    // Store the raw signature for verification
                    this.currentSignature = signature;
                }
            }

            // Convert signature to base64 for display
            const signatureBase64 = btoa(String.fromCharCode(...new Uint8Array(signature)));
            const signatureHex = Array.from(new Uint8Array(signature))
                .map(b => b.toString(16).padStart(2, '0'))
                .join('');

            document.getElementById('signature-result').value = 
                `Base64: ${signatureBase64}\n\nHex: ${signatureHex}`;
            document.getElementById('signature-output').style.display = 'block';

        } catch (error) {
            console.error('Signing failed:', error);
            alert('Signing failed: ' + error.message);
        } finally {
            signBtn.textContent = originalText;
            signBtn.disabled = false;
        }
    }

    async verifySignature() {
        const dataToVerify = document.getElementById('data-to-verify').value.trim();
        const signatureToVerify = document.getElementById('signature-to-verify').value.trim();
        
        if (!dataToVerify || !signatureToVerify) {
            alert('Please enter both data and signature to verify');
            return;
        }

        const verifyBtn = document.getElementById('verify-btn');
        const originalText = verifyBtn.textContent;
        verifyBtn.textContent = 'Verifying...';
        verifyBtn.disabled = true;

        try {
            const encoder = new TextEncoder();
            const data = encoder.encode(dataToVerify);

            // Parse signature (try base64 first, then hex)
            let signature;
            try {
                if (signatureToVerify.startsWith('Base64: ')) {
                    const base64Sig = signatureToVerify.replace('Base64: ', '').split('\n')[0];
                    signature = Uint8Array.from(atob(base64Sig), c => c.charCodeAt(0));
                } else if (signatureToVerify.startsWith('Hex: ')) {
                    const hexSig = signatureToVerify.replace('Hex: ', '').split('\n')[0];
                    signature = new Uint8Array(hexSig.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));
                } else {
                    // Try to parse as base64
                    try {
                        signature = Uint8Array.from(atob(signatureToVerify), c => c.charCodeAt(0));
                    } catch {
                        // Try to parse as hex
                        signature = new Uint8Array(signatureToVerify.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));
                    }
                }
            } catch {
                throw new Error('Invalid signature format');
            }

            let isValid = false;

            if (this.currentKeyType === 'rsa') {
                isValid = await window.crypto.subtle.verify(
                    {
                        name: "RSA-PSS",
                        saltLength: 32,
                    },
                    this.currentKeyPair.publicKey,
                    signature,
                    data
                );
            } else if (this.currentKeyType === 'ecdsa') {
                isValid = await window.crypto.subtle.verify(
                    {
                        name: "ECDSA",
                        hash: {name: "SHA-256"},
                    },
                    this.currentKeyPair.publicKey,
                    signature,
                    data
                );
            } else if (this.currentKeyType === 'ed25519') {
                if (this.currentKeyPair) {
                    // Native WebCrypto Ed25519
                    isValid = await window.crypto.subtle.verify(
                        "Ed25519",
                        this.currentKeyPair.publicKey,
                        signature,
                        data
                    );
                } else {
                    // noble-ed25519 library - signature should be the raw bytes
                    try {
                        isValid = await window.ed25519.verify(signature, data, this.currentKeyData.publicKey);
                    } catch (error) {
                        // If verification fails with the parsed signature, try the raw signature if available
                        if (this.currentSignature && Array.from(signature).join(',') === Array.from(this.currentSignature).join(',')) {
                            isValid = await window.ed25519.verify(this.currentSignature, data, this.currentKeyData.publicKey);
                        } else {
                            throw error;
                        }
                    }
                }
            }

            // Display verification result
            const resultDiv = document.getElementById('verification-result');
            const resultText = resultDiv.querySelector('.result-text');
            
            resultDiv.className = 'verification-result';
            if (isValid) {
                resultDiv.classList.add('valid');
                resultText.textContent = 'Signature is VALID';
            } else {
                resultDiv.classList.add('invalid');
                resultText.textContent = 'Signature is INVALID';
            }
            
            resultDiv.style.display = 'flex';

        } catch (error) {
            console.error('Verification failed:', error);
            const resultDiv = document.getElementById('verification-result');
            const resultText = resultDiv.querySelector('.result-text');
            resultDiv.className = 'verification-result invalid';
            resultText.textContent = 'Verification failed: ' + error.message;
            resultDiv.style.display = 'flex';
        } finally {
            verifyBtn.textContent = originalText;
            verifyBtn.disabled = false;
        }
    }

    // New collaboration methods
    async createRoom() {
        if (!this.currentKeyPair || this.currentKeyType !== 'rsa') {
            alert('Please generate RSA keys first to create a room!');
            return;
        }

        // Generate Ed25519 keys for host
        try {
            this.hostKeys = await this.generateEd25519KeysForHost();
            
            this.room = this.generateRoomId();
            this.isHost = true;
            this.gameRunning = true;
            
            // Add self as host
            this.players.set(this.playerId, {
                id: this.playerId,
                name: 'Host',
                role: 'host',
                position: { x: 5, y: 5 },
                publicKey: await this.exportPublicKeyForSharing()
            });
            
            this.updateRoomUI();
            this.updateCryptoStatus();
            this.drawGame();
            
            console.log('Room created:', this.room);
        } catch (error) {
            alert('Failed to create room: ' + error.message);
        }
    }

    async generateEd25519KeysForHost() {
        try {
            // Try native WebCrypto first
            const keyPair = await window.crypto.subtle.generateKey(
                { name: "Ed25519" },
                true,
                ["sign", "verify"]
            );
            return { keyPair, useNative: true };
        } catch (error) {
            // Fallback to noble-ed25519
            const privateKeyBytes = window.ed25519.utils.randomPrivateKey();
            const publicKeyBytes = await window.ed25519.getPublicKey(privateKeyBytes);
            return {
                privateKey: privateKeyBytes,
                publicKey: publicKeyBytes,
                useNative: false
            };
        }
    }

    async exportPublicKeyForSharing() {
        const publicKey = await window.crypto.subtle.exportKey("spki", this.currentKeyPair.publicKey);
        return btoa(String.fromCharCode(...new Uint8Array(publicKey)));
    }

    generateRoomId() {
        return Math.random().toString(36).substring(2, 8).toUpperCase();
    }

    async joinRoom() {
        const roomId = document.getElementById('room-id-input').value.trim().toUpperCase();
        
        if (!roomId) {
            alert('Please enter a room ID');
            return;
        }
        
        if (!this.currentKeyPair || this.currentKeyType !== 'rsa') {
            alert('Please generate RSA keys first to join a room!');
            return;
        }

        // Simulate joining room (in real implementation, this would be WebSocket)
        this.room = roomId;
        this.isHost = false;
        this.gameRunning = true;
        
        // Add self as peer
        this.players.set(this.playerId, {
            id: this.playerId,
            name: 'Player',
            role: 'peer',
            position: { x: 15, y: 5 },
            publicKey: await this.exportPublicKeyForSharing()
        });
        
        this.playerPosition = { x: 15, y: 5 };
        
        this.updateRoomUI();
        this.updateCryptoStatus();
        this.drawGame();
        
        console.log('Joined room:', this.room);
    }

    leaveRoom() {
        this.room = null;
        this.isHost = false;
        this.gameRunning = false;
        this.players.clear();
        this.hostKeys = null;
        
        document.getElementById('room-info').style.display = 'none';
        document.getElementById('chat-messages').innerHTML = '';
        document.getElementById('players-list').innerHTML = '';
        
        this.updateCryptoStatus();
        this.drawGame();
    }

    updateRoomUI() {
        document.getElementById('current-room-id').textContent = this.room;
        document.getElementById('user-role').textContent = this.isHost ? 'Host' : 'Peer';
        document.getElementById('player-count').textContent = this.players.size;
        document.getElementById('room-info').style.display = 'block';
        document.getElementById('connection-status').textContent = `Connected to ${this.room}`;
        
        this.updatePlayersList();
    }

    updatePlayersList() {
        const playersList = document.getElementById('players-list');
        playersList.innerHTML = '';
        
        this.players.forEach(player => {
            const playerDiv = document.createElement('div');
            playerDiv.className = `player-item ${player.role}`;
            playerDiv.innerHTML = `
                <div>
                    <div class="player-name">${player.name} ${player.id === this.playerId ? '(You)' : ''}</div>
                    <div class="player-role">${player.role === 'host' ? '👑 Host' : '👤 Peer'}</div>
                </div>
                <div class="player-status">
                    ${player.role === 'host' ? '🔑' : '🔐'}
                </div>
            `;
            playersList.appendChild(playerDiv);
        });
    }

    updateCryptoStatus() {
        const rsaStatus = document.getElementById('rsa-status');
        const ed25519Status = document.getElementById('ed25519-status');
        
        if (this.currentKeyPair && this.currentKeyType === 'rsa') {
            rsaStatus.textContent = '✅ Generated';
        } else {
            rsaStatus.textContent = '❌ None';
        }
        
        if (this.isHost && this.hostKeys) {
            ed25519Status.textContent = '✅ Generated (Host)';
        } else if (!this.isHost && this.room) {
            ed25519Status.textContent = '🔗 Host Managed';
        } else {
            ed25519Status.textContent = '❌ None';
        }
    }

    async sendMessage() {
        const input = document.getElementById('chat-input');
        const message = input.value.trim();
        
        if (!message || !this.currentKeyPair) return;
        
        try {
            // Sign the message with RSA
            const encoder = new TextEncoder();
            const data = encoder.encode(message);
            const signature = await window.crypto.subtle.sign(
                { name: "RSA-PSS", saltLength: 32 },
                this.currentKeyPair.privateKey,
                data
            );
            
            const messageData = {
                id: Date.now(),
                content: message,
                sender: this.playerId,
                senderName: this.players.get(this.playerId)?.name || 'Unknown',
                signature: btoa(String.fromCharCode(...new Uint8Array(signature))),
                publicKey: await this.exportPublicKeyForSharing(),
                timestamp: new Date().toISOString()
            };
            
            this.displayChatMessage(messageData, true);
            input.value = '';
            
        } catch (error) {
            console.error('Failed to sign message:', error);
            alert('Failed to send message: ' + error.message);
        }
    }

    async displayChatMessage(messageData, isVerified = false) {
        const chatMessages = document.getElementById('chat-messages');
        const messageDiv = document.createElement('div');
        
        // Verify signature if not already verified
        let verified = isVerified;
        if (!isVerified) {
            verified = await this.verifyMessageSignature(messageData);
        }
        
        messageDiv.className = `chat-message ${verified ? 'verified' : 'invalid'}`;
        messageDiv.innerHTML = `
            <div class="message-header">
                <span class="message-sender">${messageData.senderName}</span>
                <div class="message-verification">
                    <span class="verification-icon">${verified ? '✅' : '❌'}</span>
                    <span>${verified ? 'Verified' : 'Invalid'}</span>
                </div>
            </div>
            <div class="message-content">${messageData.content}</div>
        `;
        
        chatMessages.appendChild(messageDiv);
        chatMessages.scrollTop = chatMessages.scrollHeight;
    }

    async verifyMessageSignature(messageData) {
        try {
            // Import the public key
            const publicKeyBuffer = Uint8Array.from(atob(messageData.publicKey), c => c.charCodeAt(0));
            const publicKey = await window.crypto.subtle.importKey(
                "spki",
                publicKeyBuffer,
                { name: "RSA-PSS", hash: "SHA-256" },
                false,
                ["verify"]
            );
            
            // Verify the signature
            const encoder = new TextEncoder();
            const data = encoder.encode(messageData.content);
            const signature = Uint8Array.from(atob(messageData.signature), c => c.charCodeAt(0));
            
            return await window.crypto.subtle.verify(
                { name: "RSA-PSS", saltLength: 32 },
                publicKey,
                signature,
                data
            );
        } catch (error) {
            console.error('Signature verification failed:', error);
            return false;
        }
    }

    async handleMovement(event) {
        if (!this.gameRunning) return;
        
        let newX = this.playerPosition.x;
        let newY = this.playerPosition.y;
        
        switch(event.key.toLowerCase()) {
            case 'w':
            case 'arrowup':
                newY = Math.max(0, newY - 1);
                break;
            case 's':
            case 'arrowdown':
                newY = Math.min(19, newY + 1);
                break;
            case 'a':
            case 'arrowleft':
                newX = Math.max(0, newX - 1);
                break;
            case 'd':
            case 'arrowright':
                newX = Math.min(29, newX + 1);
                break;
            default:
                return;
        }
        
        // Sign the movement
        const moveData = {
            playerId: this.playerId,
            from: { ...this.playerPosition },
            to: { x: newX, y: newY },
            timestamp: Date.now()
        };
        
        const signedMove = await this.signMovement(moveData);
        if (signedMove) {
            this.playerPosition = { x: newX, y: newY };
            this.players.get(this.playerId).position = { x: newX, y: newY };
            this.drawGame();
            
            console.log('Signed movement:', signedMove);
        }
    }

    async signMovement(moveData) {
        try {
            if (this.isHost && this.hostKeys) {
                // Host signs with Ed25519
                const encoder = new TextEncoder();
                const data = encoder.encode(JSON.stringify(moveData));
                
                if (this.hostKeys.useNative) {
                    const signature = await window.crypto.subtle.sign(
                        "Ed25519",
                        this.hostKeys.keyPair.privateKey,
                        data
                    );
                    return {
                        ...moveData,
                        signature: btoa(String.fromCharCode(...new Uint8Array(signature))),
                        signedBy: 'host',
                        algorithm: 'Ed25519'
                    };
                } else {
                    const signature = await window.ed25519.sign(data, this.hostKeys.privateKey);
                    return {
                        ...moveData,
                        signature: btoa(String.fromCharCode(...new Uint8Array(signature))),
                        signedBy: 'host',
                        algorithm: 'Ed25519'
                    };
                }
            } else {
                // Peer signs with RSA, host would re-sign with Ed25519
                const encoder = new TextEncoder();
                const data = encoder.encode(JSON.stringify(moveData));
                const signature = await window.crypto.subtle.sign(
                    { name: "RSA-PSS", saltLength: 32 },
                    this.currentKeyPair.privateKey,
                    data
                );
                
                return {
                    ...moveData,
                    signature: btoa(String.fromCharCode(...new Uint8Array(signature))),
                    signedBy: 'peer',
                    algorithm: 'RSA-PSS',
                    needsHostSignature: true
                };
            }
        } catch (error) {
            console.error('Movement signing failed:', error);
            return null;
        }
    }

    drawGame() {
        if (!this.ctx) return;
        
        // Clear canvas
        this.ctx.fillStyle = '#0a0a1a';
        this.ctx.fillRect(0, 0, this.canvas.width, this.canvas.height);
        
        // Draw grid
        this.ctx.strokeStyle = '#333333';
        this.ctx.lineWidth = 1;
        for (let x = 0; x <= this.canvas.width; x += this.gridSize) {
            this.ctx.beginPath();
            this.ctx.moveTo(x, 0);
            this.ctx.lineTo(x, this.canvas.height);
            this.ctx.stroke();
        }
        for (let y = 0; y <= this.canvas.height; y += this.gridSize) {
            this.ctx.beginPath();
            this.ctx.moveTo(0, y);
            this.ctx.lineTo(this.canvas.width, y);
            this.ctx.stroke();
        }
        
        // Draw players
        this.players.forEach(player => {
            const x = player.position.x * this.gridSize + this.gridSize / 2;
            const y = player.position.y * this.gridSize + this.gridSize / 2;
            
            // Player circle
            this.ctx.fillStyle = player.role === 'host' ? '#ff6b35' : '#00d4ff';
            this.ctx.beginPath();
            this.ctx.arc(x, y, this.gridSize / 3, 0, 2 * Math.PI);
            this.ctx.fill();
            
            // Player border
            this.ctx.strokeStyle = '#ffffff';
            this.ctx.lineWidth = 2;
            this.ctx.stroke();
            
            // Player label
            this.ctx.fillStyle = '#ffffff';
            this.ctx.font = '10px Arial';
            this.ctx.textAlign = 'center';
            this.ctx.fillText(
                player.id === this.playerId ? 'You' : player.role,
                x, y - this.gridSize / 2 - 5
            );
        });
        
        // Draw signature indicator
        if (this.gameRunning) {
            this.ctx.fillStyle = '#00ff88';
            this.ctx.font = '12px Arial';
            this.ctx.textAlign = 'left';
            this.ctx.fillText('🔒 Movements cryptographically signed', 10, 20);
        }
    }
}

// Initialize the application
document.addEventListener('DOMContentLoaded', () => {
    new KeyGenerator();
});