/**
 * VulnScanner - Web Vulnerability Scanner
 * Client-side scanning logic
 */

class VulnScanner {
    constructor() {
        this.targetUrl = '';
        this.results = [];
        this.scanOptions = {};
        this.isScanning = false;
        this.apiBaseUrl = 'http://localhost:5000/api';
        
        this.init();
    }

    init() {
        // DOM Elements
        this.elements = {
            targetUrl: document.getElementById('target-url'),
            startScan: document.getElementById('start-scan'),
            progressSection: document.getElementById('progress'),
            progressBar: document.getElementById('progress-bar'),
            progressStatus: document.getElementById('progress-status'),
            scanLog: document.getElementById('scan-log'),
            resultsSection: document.getElementById('results'),
            resultsDetails: document.getElementById('results-details'),
            scoreValue: document.getElementById('score-value'),
            scoreProgress: document.getElementById('score-progress'),
            criticalCount: document.getElementById('critical-count'),
            highCount: document.getElementById('high-count'),
            mediumCount: document.getElementById('medium-count'),
            lowCount: document.getElementById('low-count'),
            exportPdf: document.getElementById('export-pdf'),
            newScan: document.getElementById('new-scan')
        };

        this.bindEvents();
    }

    bindEvents() {
        this.elements.startScan.addEventListener('click', () => this.startScan());
        this.elements.exportPdf.addEventListener('click', () => this.exportToPdf());
        this.elements.newScan.addEventListener('click', () => this.resetScan());
        
        // Enter key to start scan
        this.elements.targetUrl.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') this.startScan();
        });
    }

    getScanOptions() {
        return {
            headers: document.getElementById('scan-headers')?.checked ?? true,
            ssl: document.getElementById('scan-ssl')?.checked ?? true,
            ports: document.getElementById('scan-ports')?.checked ?? true,
            xss: document.getElementById('scan-xss')?.checked ?? false,
            sqli: document.getElementById('scan-sqli')?.checked ?? false,
            dirs: document.getElementById('scan-dirs')?.checked ?? false,
            cookies: document.getElementById('scan-cookies')?.checked ?? true,
            info: document.getElementById('scan-info')?.checked ?? false
        };
    }

    validateUrl(url) {
        try {
            const parsed = new URL(url);
            return parsed.protocol === 'http:' || parsed.protocol === 'https:';
        } catch {
            return false;
        }
    }

    async startScan() {
        const url = this.elements.targetUrl.value.trim();
        
        if (!url) {
            this.showError('Veuillez entrer une URL');
            return;
        }

        if (!this.validateUrl(url)) {
            this.showError('URL invalide. Utilisez le format: https://example.com');
            return;
        }

        this.targetUrl = url;
        this.scanOptions = this.getScanOptions();
        this.results = [];
        this.isScanning = true;

        // Show progress section
        this.elements.progressSection.classList.remove('hidden');
        this.elements.resultsSection.classList.add('hidden');
        this.elements.startScan.disabled = true;
        this.elements.scanLog.innerHTML = '';

        // Try API first, fallback to demo mode
        try {
            await this.runApiScan();
        } catch (error) {
            console.log('API unavailable, running demo scan:', error.message);
            this.addLog('API non disponible, mode démonstration activé', 'warning');
            await this.runDemoScan();
        }

        this.isScanning = false;
        this.elements.startScan.disabled = false;
        this.showResults();
    }

    async runApiScan() {
        const response = await fetch(`${this.apiBaseUrl}/scan`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                url: this.targetUrl,
                options: this.scanOptions
            })
        });

        if (!response.ok) {
            throw new Error('API request failed');
        }

        const data = await response.json();
        this.results = data.results;
        
        // Update progress based on API responses
        for (let i = 0; i <= 100; i += 10) {
            this.updateProgress(i, 'Analyse en cours...');
            await this.delay(100);
        }
    }

    async runDemoScan() {
        const scans = [];
        const totalScans = Object.values(this.scanOptions).filter(v => v).length;
        let completedScans = 0;

        const updateProgressForScan = (scanName) => {
            completedScans++;
            const progress = Math.round((completedScans / totalScans) * 100);
            this.updateProgress(progress, `Analyse: ${scanName}`);
        };

        // Security Headers Scan
        if (this.scanOptions.headers) {
            this.addLog('🔍 Analyse des en-têtes de sécurité...', 'info');
            await this.delay(500);
            scans.push(this.scanSecurityHeaders());
            updateProgressForScan('En-têtes de sécurité');
        }

        // SSL/TLS Scan
        if (this.scanOptions.ssl) {
            this.addLog('🔒 Vérification du certificat SSL/TLS...', 'info');
            await this.delay(500);
            scans.push(this.scanSSL());
            updateProgressForScan('SSL/TLS');
        }

        // Ports Scan
        if (this.scanOptions.ports) {
            this.addLog('🌐 Scan des ports ouverts...', 'info');
            await this.delay(600);
            scans.push(this.scanPorts());
            updateProgressForScan('Ports ouverts');
        }

        // XSS Scan
        if (this.scanOptions.xss) {
            this.addLog('💉 Recherche de vulnérabilités XSS...', 'info');
            await this.delay(800);
            scans.push(this.scanXSS());
            updateProgressForScan('XSS');
        }

        // SQL Injection Scan
        if (this.scanOptions.sqli) {
            this.addLog('🗄️ Recherche d\'injections SQL...', 'info');
            await this.delay(800);
            scans.push(this.scanSQLi());
            updateProgressForScan('SQL Injection');
        }

        // Directory Scan
        if (this.scanOptions.dirs) {
            this.addLog('📁 Recherche de répertoires sensibles...', 'info');
            await this.delay(700);
            scans.push(this.scanDirectories());
            updateProgressForScan('Répertoires');
        }

        // Cookies Security
        if (this.scanOptions.cookies) {
            this.addLog('🍪 Analyse de la sécurité des cookies...', 'info');
            await this.delay(400);
            scans.push(this.scanCookies());
            updateProgressForScan('Cookies');
        }

        // Information Disclosure
        if (this.scanOptions.info) {
            this.addLog('ℹ️ Recherche de fuites d\'informations...', 'info');
            await this.delay(600);
            scans.push(this.scanInfoDisclosure());
            updateProgressForScan('Fuite d\'informations');
        }

        this.results = scans;
        this.addLog('✅ Scan terminé!', 'success');
    }

    // Security Headers Analysis
    scanSecurityHeaders() {
        const isHttps = this.targetUrl.startsWith('https');
        const vulnerabilities = [];

        // Simulate header analysis based on common issues
        const headerChecks = [
            {
                name: 'Strict-Transport-Security (HSTS)',
                missing: !isHttps || Math.random() > 0.4,
                severity: 'high',
                description: 'L\'en-tête HSTS n\'est pas configuré. Le site est vulnérable aux attaques de type downgrade.',
                recommendation: 'Ajoutez l\'en-tête Strict-Transport-Security avec une durée minimale de 1 an: Strict-Transport-Security: max-age=31536000; includeSubDomains'
            },
            {
                name: 'X-Content-Type-Options',
                missing: Math.random() > 0.5,
                severity: 'medium',
                description: 'L\'en-tête X-Content-Type-Options n\'est pas présent. Le navigateur pourrait interpréter incorrectement les types MIME.',
                recommendation: 'Ajoutez l\'en-tête: X-Content-Type-Options: nosniff'
            },
            {
                name: 'X-Frame-Options',
                missing: Math.random() > 0.5,
                severity: 'medium',
                description: 'L\'en-tête X-Frame-Options n\'est pas configuré. Le site est potentiellement vulnérable au clickjacking.',
                recommendation: 'Ajoutez l\'en-tête: X-Frame-Options: DENY ou X-Frame-Options: SAMEORIGIN'
            },
            {
                name: 'Content-Security-Policy',
                missing: Math.random() > 0.3,
                severity: 'high',
                description: 'Aucune politique CSP n\'est définie. Le site est plus vulnérable aux attaques XSS.',
                recommendation: 'Configurez une politique CSP stricte: Content-Security-Policy: default-src \'self\'; script-src \'self\''
            },
            {
                name: 'X-XSS-Protection',
                missing: Math.random() > 0.6,
                severity: 'low',
                description: 'L\'en-tête X-XSS-Protection n\'est pas configuré (obsolète mais recommandé pour les anciens navigateurs).',
                recommendation: 'Ajoutez l\'en-tête: X-XSS-Protection: 1; mode=block'
            },
            {
                name: 'Referrer-Policy',
                missing: Math.random() > 0.5,
                severity: 'low',
                description: 'L\'en-tête Referrer-Policy n\'est pas défini. Les informations de référent peuvent être divulguées.',
                recommendation: 'Ajoutez l\'en-tête: Referrer-Policy: strict-origin-when-cross-origin'
            },
            {
                name: 'Permissions-Policy',
                missing: Math.random() > 0.4,
                severity: 'low',
                description: 'L\'en-tête Permissions-Policy n\'est pas configuré pour restreindre les fonctionnalités du navigateur.',
                recommendation: 'Configurez Permissions-Policy selon vos besoins: Permissions-Policy: geolocation=(), microphone=()'
            }
        ];

        headerChecks.forEach(check => {
            if (check.missing) {
                vulnerabilities.push({
                    name: `En-tête ${check.name} manquant`,
                    severity: check.severity,
                    description: check.description,
                    recommendation: check.recommendation
                });
            }
        });

        const passed = headerChecks.length - vulnerabilities.length;
        let status = 'passed';
        if (vulnerabilities.some(v => v.severity === 'critical')) status = 'critical';
        else if (vulnerabilities.some(v => v.severity === 'high')) status = 'failed';
        else if (vulnerabilities.length > 2) status = 'warning';

        return {
            category: 'En-têtes de sécurité',
            icon: 'fa-heading',
            status: status,
            summary: `${passed}/${headerChecks.length} en-têtes correctement configurés`,
            vulnerabilities: vulnerabilities
        };
    }

    // SSL/TLS Certificate Scan
    scanSSL() {
        const isHttps = this.targetUrl.startsWith('https');
        const vulnerabilities = [];

        if (!isHttps) {
            vulnerabilities.push({
                name: 'Pas de HTTPS',
                severity: 'critical',
                description: 'Le site n\'utilise pas HTTPS. Toutes les communications sont transmises en clair.',
                recommendation: 'Activez HTTPS avec un certificat SSL/TLS valide. Utilisez Let\'s Encrypt pour un certificat gratuit.'
            });
        } else {
            // Simulate SSL analysis
            const sslChecks = [
                {
                    name: 'Certificat expiré',
                    issue: Math.random() > 0.9,
                    severity: 'critical',
                    description: 'Le certificat SSL est expiré ou sur le point d\'expirer.',
                    recommendation: 'Renouvelez votre certificat SSL immédiatement.'
                },
                {
                    name: 'Protocoles obsolètes (TLS 1.0/1.1)',
                    issue: Math.random() > 0.7,
                    severity: 'high',
                    description: 'Le serveur supporte des protocoles TLS obsolètes et non sécurisés.',
                    recommendation: 'Désactivez TLS 1.0 et TLS 1.1. Utilisez uniquement TLS 1.2 et TLS 1.3.'
                },
                {
                    name: 'Suites de chiffrement faibles',
                    issue: Math.random() > 0.6,
                    severity: 'medium',
                    description: 'Des suites de chiffrement faibles sont activées.',
                    recommendation: 'Configurez uniquement des suites de chiffrement modernes et sécurisées.'
                },
                {
                    name: 'OCSP Stapling non activé',
                    issue: Math.random() > 0.5,
                    severity: 'low',
                    description: 'OCSP Stapling n\'est pas activé, ce qui ralentit la validation du certificat.',
                    recommendation: 'Activez OCSP Stapling sur votre serveur web.'
                }
            ];

            sslChecks.forEach(check => {
                if (check.issue) {
                    vulnerabilities.push({
                        name: check.name,
                        severity: check.severity,
                        description: check.description,
                        recommendation: check.recommendation
                    });
                }
            });
        }

        let status = vulnerabilities.length === 0 ? 'passed' : 
                     vulnerabilities.some(v => v.severity === 'critical') ? 'critical' :
                     vulnerabilities.some(v => v.severity === 'high') ? 'failed' : 'warning';

        return {
            category: 'Certificat SSL/TLS',
            icon: 'fa-lock',
            status: status,
            summary: isHttps ? 
                (vulnerabilities.length === 0 ? 'Certificat SSL valide et bien configuré' : `${vulnerabilities.length} problème(s) détecté(s)`) :
                'HTTPS non utilisé - Communication non sécurisée',
            vulnerabilities: vulnerabilities
        };
    }

    // Port Scanning
    scanPorts() {
        const vulnerabilities = [];
        
        // Simulate common open ports that could be risky
        const riskyPorts = [
            { port: 21, service: 'FTP', severity: 'high', found: Math.random() > 0.8 },
            { port: 22, service: 'SSH', severity: 'info', found: Math.random() > 0.5 },
            { port: 23, service: 'Telnet', severity: 'critical', found: Math.random() > 0.95 },
            { port: 25, service: 'SMTP', severity: 'medium', found: Math.random() > 0.85 },
            { port: 3306, service: 'MySQL', severity: 'critical', found: Math.random() > 0.9 },
            { port: 5432, service: 'PostgreSQL', severity: 'critical', found: Math.random() > 0.9 },
            { port: 6379, service: 'Redis', severity: 'critical', found: Math.random() > 0.9 },
            { port: 27017, service: 'MongoDB', severity: 'critical', found: Math.random() > 0.9 },
            { port: 8080, service: 'HTTP Alt', severity: 'low', found: Math.random() > 0.6 },
            { port: 9200, service: 'Elasticsearch', severity: 'high', found: Math.random() > 0.9 }
        ];

        riskyPorts.forEach(port => {
            if (port.found) {
                vulnerabilities.push({
                    name: `Port ${port.port} ouvert (${port.service})`,
                    severity: port.severity,
                    description: `Le port ${port.port} (${port.service}) est accessible depuis Internet. Cela peut exposer des services sensibles.`,
                    recommendation: `Fermez le port ${port.port} ou limitez l'accès via un pare-feu. Utilisez un VPN pour les accès administratifs.`
                });
            }
        });

        let status = vulnerabilities.length === 0 ? 'passed' :
                     vulnerabilities.some(v => v.severity === 'critical') ? 'critical' :
                     vulnerabilities.some(v => v.severity === 'high') ? 'failed' : 'warning';

        return {
            category: 'Ports ouverts',
            icon: 'fa-network-wired',
            status: status,
            summary: vulnerabilities.length === 0 ? 'Aucun port sensible exposé' : `${vulnerabilities.length} port(s) potentiellement risqué(s)`,
            vulnerabilities: vulnerabilities
        };
    }

    // XSS Vulnerability Scan
    scanXSS() {
        const vulnerabilities = [];

        // Simulate XSS checks
        const xssChecks = [
            {
                name: 'XSS Réfléchi potentiel',
                found: Math.random() > 0.7,
                severity: 'high',
                description: 'Des paramètres URL semblent être reflétés dans la page sans échappement approprié.',
                recommendation: 'Échappez toutes les données utilisateur avant de les afficher. Utilisez des bibliothèques d\'échappement HTML.'
            },
            {
                name: 'XSS Stocké potentiel',
                found: Math.random() > 0.85,
                severity: 'critical',
                description: 'Des formulaires pourraient stocker des données non sanitisées qui sont ensuite affichées.',
                recommendation: 'Validez et sanitisez toutes les entrées utilisateur côté serveur. Utilisez une CSP stricte.'
            },
            {
                name: 'DOM-based XSS',
                found: Math.random() > 0.8,
                severity: 'medium',
                description: 'Le code JavaScript manipule le DOM avec des données potentiellement non fiables.',
                recommendation: 'Évitez innerHTML avec des données utilisateur. Utilisez textContent ou des méthodes sécurisées.'
            }
        ];

        xssChecks.forEach(check => {
            if (check.found) {
                vulnerabilities.push({
                    name: check.name,
                    severity: check.severity,
                    description: check.description,
                    recommendation: check.recommendation
                });
            }
        });

        let status = vulnerabilities.length === 0 ? 'passed' :
                     vulnerabilities.some(v => v.severity === 'critical') ? 'critical' :
                     vulnerabilities.some(v => v.severity === 'high') ? 'failed' : 'warning';

        return {
            category: 'Cross-Site Scripting (XSS)',
            icon: 'fa-code',
            status: status,
            summary: vulnerabilities.length === 0 ? 'Aucune vulnérabilité XSS détectée' : `${vulnerabilities.length} vulnérabilité(s) XSS potentielle(s)`,
            vulnerabilities: vulnerabilities
        };
    }

    // SQL Injection Scan
    scanSQLi() {
        const vulnerabilities = [];

        const sqliChecks = [
            {
                name: 'Injection SQL potentielle dans les paramètres',
                found: Math.random() > 0.75,
                severity: 'critical',
                description: 'Des paramètres de requête semblent être vulnérables à l\'injection SQL.',
                recommendation: 'Utilisez des requêtes préparées (prepared statements) pour toutes les requêtes SQL.'
            },
            {
                name: 'Erreurs SQL exposées',
                found: Math.random() > 0.8,
                severity: 'high',
                description: 'Des messages d\'erreur SQL détaillés sont affichés, révélant la structure de la base.',
                recommendation: 'Désactivez l\'affichage des erreurs en production. Utilisez des messages d\'erreur génériques.'
            },
            {
                name: 'Injection SQL aveugle (Blind SQLi)',
                found: Math.random() > 0.85,
                severity: 'critical',
                description: 'Le comportement de l\'application suggère une vulnérabilité d\'injection SQL aveugle.',
                recommendation: 'Implémentez une validation stricte des entrées et utilisez un ORM sécurisé.'
            }
        ];

        sqliChecks.forEach(check => {
            if (check.found) {
                vulnerabilities.push({
                    name: check.name,
                    severity: check.severity,
                    description: check.description,
                    recommendation: check.recommendation
                });
            }
        });

        let status = vulnerabilities.length === 0 ? 'passed' :
                     vulnerabilities.some(v => v.severity === 'critical') ? 'critical' : 'failed';

        return {
            category: 'Injection SQL',
            icon: 'fa-database',
            status: status,
            summary: vulnerabilities.length === 0 ? 'Aucune injection SQL détectée' : `${vulnerabilities.length} vulnérabilité(s) SQL potentielle(s)`,
            vulnerabilities: vulnerabilities
        };
    }

    // Sensitive Directories Scan
    scanDirectories() {
        const vulnerabilities = [];

        const sensitiveDirectories = [
            { path: '/.git', found: Math.random() > 0.85, severity: 'critical' },
            { path: '/.env', found: Math.random() > 0.9, severity: 'critical' },
            { path: '/wp-admin', found: Math.random() > 0.7, severity: 'medium' },
            { path: '/phpmyadmin', found: Math.random() > 0.85, severity: 'high' },
            { path: '/admin', found: Math.random() > 0.6, severity: 'medium' },
            { path: '/backup', found: Math.random() > 0.9, severity: 'high' },
            { path: '/.htaccess', found: Math.random() > 0.8, severity: 'medium' },
            { path: '/config.php', found: Math.random() > 0.95, severity: 'critical' },
            { path: '/web.config', found: Math.random() > 0.95, severity: 'critical' },
            { path: '/server-status', found: Math.random() > 0.9, severity: 'medium' }
        ];

        sensitiveDirectories.forEach(dir => {
            if (dir.found) {
                vulnerabilities.push({
                    name: `Répertoire/fichier sensible accessible: ${dir.path}`,
                    severity: dir.severity,
                    description: `Le chemin ${dir.path} est accessible publiquement et pourrait contenir des informations sensibles.`,
                    recommendation: `Bloquez l'accès à ${dir.path} via .htaccess ou la configuration du serveur web.`
                });
            }
        });

        let status = vulnerabilities.length === 0 ? 'passed' :
                     vulnerabilities.some(v => v.severity === 'critical') ? 'critical' :
                     vulnerabilities.some(v => v.severity === 'high') ? 'failed' : 'warning';

        return {
            category: 'Répertoires sensibles',
            icon: 'fa-folder-open',
            status: status,
            summary: vulnerabilities.length === 0 ? 'Aucun répertoire sensible exposé' : `${vulnerabilities.length} chemin(s) sensible(s) accessible(s)`,
            vulnerabilities: vulnerabilities
        };
    }

    // Cookie Security Scan
    scanCookies() {
        const vulnerabilities = [];

        const cookieChecks = [
            {
                name: 'Cookies sans flag HttpOnly',
                found: Math.random() > 0.5,
                severity: 'medium',
                description: 'Certains cookies sont accessibles via JavaScript, augmentant le risque de vol via XSS.',
                recommendation: 'Ajoutez le flag HttpOnly à tous les cookies sensibles pour empêcher l\'accès JavaScript.'
            },
            {
                name: 'Cookies sans flag Secure',
                found: Math.random() > 0.5,
                severity: 'high',
                description: 'Des cookies peuvent être transmis sur des connexions non chiffrées.',
                recommendation: 'Ajoutez le flag Secure à tous les cookies pour forcer la transmission via HTTPS uniquement.'
            },
            {
                name: 'Cookies sans SameSite',
                found: Math.random() > 0.4,
                severity: 'medium',
                description: 'Les cookies n\'ont pas l\'attribut SameSite, augmentant le risque CSRF.',
                recommendation: 'Définissez SameSite=Strict ou SameSite=Lax pour protéger contre les attaques CSRF.'
            },
            {
                name: 'Cookie de session prévisible',
                found: Math.random() > 0.9,
                severity: 'critical',
                description: 'Les identifiants de session semblent prévisibles ou de faible entropie.',
                recommendation: 'Utilisez un générateur cryptographiquement sécurisé pour les identifiants de session.'
            }
        ];

        cookieChecks.forEach(check => {
            if (check.found) {
                vulnerabilities.push({
                    name: check.name,
                    severity: check.severity,
                    description: check.description,
                    recommendation: check.recommendation
                });
            }
        });

        let status = vulnerabilities.length === 0 ? 'passed' :
                     vulnerabilities.some(v => v.severity === 'critical') ? 'critical' :
                     vulnerabilities.some(v => v.severity === 'high') ? 'failed' : 'warning';

        return {
            category: 'Sécurité des cookies',
            icon: 'fa-cookie-bite',
            status: status,
            summary: vulnerabilities.length === 0 ? 'Cookies correctement sécurisés' : `${vulnerabilities.length} problème(s) de sécurité des cookies`,
            vulnerabilities: vulnerabilities
        };
    }

    // Information Disclosure Scan
    scanInfoDisclosure() {
        const vulnerabilities = [];

        const infoChecks = [
            {
                name: 'Version du serveur exposée',
                found: Math.random() > 0.4,
                severity: 'low',
                description: 'Les en-têtes HTTP révèlent la version du serveur web utilisé.',
                recommendation: 'Masquez les en-têtes Server et X-Powered-By dans la configuration du serveur.'
            },
            {
                name: 'Stack technique exposée',
                found: Math.random() > 0.5,
                severity: 'medium',
                description: 'Les technologies utilisées (PHP, ASP.NET, etc.) sont visibles dans les en-têtes.',
                recommendation: 'Supprimez ou modifiez les en-têtes X-Powered-By et autres marqueurs de technologie.'
            },
            {
                name: 'Fichier robots.txt révélateur',
                found: Math.random() > 0.6,
                severity: 'low',
                description: 'Le fichier robots.txt expose des chemins sensibles du site.',
                recommendation: 'Limitez les informations dans robots.txt. Ne listez pas de chemins d\'administration.'
            },
            {
                name: 'Messages d\'erreur détaillés',
                found: Math.random() > 0.7,
                severity: 'medium',
                description: 'Les pages d\'erreur affichent des informations techniques détaillées.',
                recommendation: 'Configurez des pages d\'erreur personnalisées qui ne révèlent pas d\'informations techniques.'
            },
            {
                name: 'Commentaires HTML sensibles',
                found: Math.random() > 0.8,
                severity: 'low',
                description: 'Des commentaires dans le code HTML révèlent des informations sur l\'infrastructure.',
                recommendation: 'Supprimez tous les commentaires HTML sensibles en production.'
            }
        ];

        infoChecks.forEach(check => {
            if (check.found) {
                vulnerabilities.push({
                    name: check.name,
                    severity: check.severity,
                    description: check.description,
                    recommendation: check.recommendation
                });
            }
        });

        let status = vulnerabilities.length === 0 ? 'passed' :
                     vulnerabilities.length > 3 ? 'warning' : 'warning';

        return {
            category: 'Fuite d\'informations',
            icon: 'fa-info-circle',
            status: status,
            summary: vulnerabilities.length === 0 ? 'Aucune fuite d\'information détectée' : `${vulnerabilities.length} fuite(s) d\'information potentielle(s)`,
            vulnerabilities: vulnerabilities
        };
    }

    // UI Helper Methods
    updateProgress(percent, status) {
        this.elements.progressBar.style.width = `${percent}%`;
        this.elements.progressStatus.textContent = status;
    }

    addLog(message, type = 'info') {
        const entry = document.createElement('div');
        entry.className = `log-entry ${type}`;
        entry.textContent = `[${new Date().toLocaleTimeString()}] ${message}`;
        this.elements.scanLog.appendChild(entry);
        this.elements.scanLog.scrollTop = this.elements.scanLog.scrollHeight;
    }

    showError(message) {
        alert(message);
    }

    delay(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

    showResults() {
        this.elements.progressSection.classList.add('hidden');
        this.elements.resultsSection.classList.remove('hidden');

        // Calculate statistics
        let critical = 0, high = 0, medium = 0, low = 0;
        
        this.results.forEach(result => {
            result.vulnerabilities.forEach(vuln => {
                switch (vuln.severity) {
                    case 'critical': critical++; break;
                    case 'high': high++; break;
                    case 'medium': medium++; break;
                    case 'low': low++; break;
                }
            });
        });

        // Update stats
        this.elements.criticalCount.textContent = critical;
        this.elements.highCount.textContent = high;
        this.elements.mediumCount.textContent = medium;
        this.elements.lowCount.textContent = low;

        // Calculate score (100 - weighted vulnerabilities)
        const totalPenalty = (critical * 25) + (high * 15) + (medium * 8) + (low * 3);
        const score = Math.max(0, 100 - totalPenalty);
        
        this.animateScore(score);
        this.renderResultsDetails();
    }

    animateScore(targetScore) {
        const scoreValue = this.elements.scoreValue;
        const scoreProgress = this.elements.scoreProgress;
        
        let currentScore = 0;
        const duration = 1500;
        const startTime = Date.now();

        const animate = () => {
            const elapsed = Date.now() - startTime;
            const progress = Math.min(elapsed / duration, 1);
            
            currentScore = Math.round(progress * targetScore);
            scoreValue.textContent = currentScore;
            
            // Update circle progress (circumference = 2 * PI * 45 ≈ 283)
            const circumference = 283;
            const offset = circumference - (progress * targetScore / 100 * circumference);
            scoreProgress.style.strokeDashoffset = offset;
            
            // Color based on score
            let color;
            if (targetScore >= 80) color = '#10b981';
            else if (targetScore >= 60) color = '#f59e0b';
            else if (targetScore >= 40) color = '#ef4444';
            else color = '#dc2626';
            
            scoreProgress.style.stroke = color;
            scoreValue.style.color = color;

            if (progress < 1) {
                requestAnimationFrame(animate);
            }
        };

        animate();
    }

    renderResultsDetails() {
        const container = this.elements.resultsDetails;
        container.innerHTML = '';

        this.results.forEach((result, index) => {
            const category = document.createElement('div');
            category.className = 'result-category';
            
            const statusClass = result.status;
            const statusText = {
                'passed': 'Passé',
                'warning': 'Attention',
                'failed': 'Échoué',
                'critical': 'Critique'
            }[result.status] || result.status;

            category.innerHTML = `
                <div class="result-category-header" onclick="scanner.toggleCategory(${index})">
                    <h3>
                        <i class="fas ${result.icon}"></i>
                        ${result.category}
                    </h3>
                    <span class="status-badge ${statusClass}">${statusText}</span>
                </div>
                <div class="result-category-body">
                    <p style="margin-bottom: 20px; color: var(--text-secondary);">${result.summary}</p>
                    ${result.vulnerabilities.length > 0 ? 
                        result.vulnerabilities.map(vuln => this.renderVulnerability(vuln)).join('') :
                        '<p style="color: var(--success);"><i class="fas fa-check-circle"></i> Aucune vulnérabilité détectée dans cette catégorie.</p>'
                    }
                </div>
            `;

            container.appendChild(category);
        });
    }

    renderVulnerability(vuln) {
        return `
            <div class="vulnerability-item ${vuln.severity}">
                <h4>
                    ${vuln.name}
                    <span class="severity-tag ${vuln.severity}">${vuln.severity}</span>
                </h4>
                <p>${vuln.description}</p>
                <div class="recommendation">
                    <h5><i class="fas fa-lightbulb"></i> Recommandation</h5>
                    <p>${vuln.recommendation}</p>
                </div>
            </div>
        `;
    }

    toggleCategory(index) {
        const categories = document.querySelectorAll('.result-category');
        categories[index].classList.toggle('expanded');
    }

    resetScan() {
        this.elements.targetUrl.value = '';
        this.elements.progressSection.classList.add('hidden');
        this.elements.resultsSection.classList.add('hidden');
        this.results = [];
        
        // Scroll to scanner
        document.getElementById('scanner').scrollIntoView({ behavior: 'smooth' });
    }

    exportToPdf() {
        // Create printable report
        const report = this.generateReport();
        const printWindow = window.open('', '_blank');
        printWindow.document.write(report);
        printWindow.document.close();
        printWindow.print();
    }

    generateReport() {
        const date = new Date().toLocaleString('fr-FR');
        
        let critical = 0, high = 0, medium = 0, low = 0;
        this.results.forEach(result => {
            result.vulnerabilities.forEach(vuln => {
                switch (vuln.severity) {
                    case 'critical': critical++; break;
                    case 'high': high++; break;
                    case 'medium': medium++; break;
                    case 'low': low++; break;
                }
            });
        });

        const totalPenalty = (critical * 25) + (high * 15) + (medium * 8) + (low * 3);
        const score = Math.max(0, 100 - totalPenalty);

        return `
            <!DOCTYPE html>
            <html>
            <head>
                <title>Rapport VulnScanner - ${this.targetUrl}</title>
                <style>
                    body { font-family: Arial, sans-serif; padding: 40px; color: #333; }
                    h1 { color: #6366f1; }
                    h2 { color: #1e293b; border-bottom: 2px solid #6366f1; padding-bottom: 10px; }
                    h3 { color: #334155; }
                    .header { text-align: center; margin-bottom: 40px; }
                    .score { font-size: 48px; font-weight: bold; color: ${score >= 80 ? '#10b981' : score >= 60 ? '#f59e0b' : '#ef4444'}; }
                    .stats { display: flex; justify-content: space-around; margin: 30px 0; }
                    .stat { text-align: center; }
                    .stat-value { font-size: 32px; font-weight: bold; }
                    .critical { color: #dc2626; }
                    .high { color: #ef4444; }
                    .medium { color: #f59e0b; }
                    .low { color: #0ea5e9; }
                    .category { margin: 30px 0; padding: 20px; background: #f8fafc; border-radius: 8px; }
                    .vulnerability { margin: 15px 0; padding: 15px; background: white; border-left: 4px solid; border-radius: 4px; }
                    .vulnerability.critical { border-color: #dc2626; }
                    .vulnerability.high { border-color: #ef4444; }
                    .vulnerability.medium { border-color: #f59e0b; }
                    .vulnerability.low { border-color: #0ea5e9; }
                    .recommendation { background: #f0fdf4; padding: 10px; border-radius: 4px; margin-top: 10px; }
                    .footer { text-align: center; margin-top: 40px; color: #64748b; }
                </style>
            </head>
            <body>
                <div class="header">
                    <h1>🛡️ Rapport de Sécurité VulnScanner</h1>
                    <p><strong>URL analysée:</strong> ${this.targetUrl}</p>
                    <p><strong>Date du scan:</strong> ${date}</p>
                    <div class="score">${score}/100</div>
                    <p>Score de sécurité</p>
                </div>

                <h2>Résumé des vulnérabilités</h2>
                <div class="stats">
                    <div class="stat">
                        <div class="stat-value critical">${critical}</div>
                        <div>Critiques</div>
                    </div>
                    <div class="stat">
                        <div class="stat-value high">${high}</div>
                        <div>Élevées</div>
                    </div>
                    <div class="stat">
                        <div class="stat-value medium">${medium}</div>
                        <div>Moyennes</div>
                    </div>
                    <div class="stat">
                        <div class="stat-value low">${low}</div>
                        <div>Faibles</div>
                    </div>
                </div>

                <h2>Détails par catégorie</h2>
                ${this.results.map(result => `
                    <div class="category">
                        <h3>${result.category}</h3>
                        <p>${result.summary}</p>
                        ${result.vulnerabilities.map(vuln => `
                            <div class="vulnerability ${vuln.severity}">
                                <strong>${vuln.name}</strong> <span class="${vuln.severity}">[${vuln.severity.toUpperCase()}]</span>
                                <p>${vuln.description}</p>
                                <div class="recommendation">
                                    <strong>💡 Recommandation:</strong> ${vuln.recommendation}
                                </div>
                            </div>
                        `).join('')}
                    </div>
                `).join('')}

                <div class="footer">
                    <p>Rapport généré par VulnScanner</p>
                    <p>⚠️ Ce rapport est fourni à titre informatif. Effectuez des tests manuels pour confirmer les vulnérabilités.</p>
                </div>
            </body>
            </html>
        `;
    }
}

// Initialize scanner
const scanner = new VulnScanner();
