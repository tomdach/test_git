#!/usr/bin/env python3
"""
VulnScanner - Backend Server
A Python Flask server for advanced vulnerability scanning
"""

import os
import ssl
import socket
import requests
import re
import json
from datetime import datetime
from urllib.parse import urlparse
from flask import Flask, request, jsonify
from flask_cors import CORS
from concurrent.futures import ThreadPoolExecutor, as_completed

app = Flask(__name__)
CORS(app)

# Configuration
TIMEOUT = 10
MAX_WORKERS = 10

# Common security headers to check
SECURITY_HEADERS = {
    'Strict-Transport-Security': {
        'severity': 'high',
        'description': 'L\'en-tête HSTS n\'est pas configuré. Le site est vulnérable aux attaques de type downgrade.',
        'recommendation': 'Ajoutez l\'en-tête Strict-Transport-Security avec une durée minimale de 1 an: Strict-Transport-Security: max-age=31536000; includeSubDomains'
    },
    'X-Content-Type-Options': {
        'severity': 'medium',
        'description': 'L\'en-tête X-Content-Type-Options n\'est pas présent. Le navigateur pourrait interpréter incorrectement les types MIME.',
        'recommendation': 'Ajoutez l\'en-tête: X-Content-Type-Options: nosniff'
    },
    'X-Frame-Options': {
        'severity': 'medium',
        'description': 'L\'en-tête X-Frame-Options n\'est pas configuré. Le site est potentiellement vulnérable au clickjacking.',
        'recommendation': 'Ajoutez l\'en-tête: X-Frame-Options: DENY ou X-Frame-Options: SAMEORIGIN'
    },
    'Content-Security-Policy': {
        'severity': 'high',
        'description': 'Aucune politique CSP n\'est définie. Le site est plus vulnérable aux attaques XSS.',
        'recommendation': 'Configurez une politique CSP stricte: Content-Security-Policy: default-src \'self\'; script-src \'self\''
    },
    'X-XSS-Protection': {
        'severity': 'low',
        'description': 'L\'en-tête X-XSS-Protection n\'est pas configuré.',
        'recommendation': 'Ajoutez l\'en-tête: X-XSS-Protection: 1; mode=block'
    },
    'Referrer-Policy': {
        'severity': 'low',
        'description': 'L\'en-tête Referrer-Policy n\'est pas défini.',
        'recommendation': 'Ajoutez l\'en-tête: Referrer-Policy: strict-origin-when-cross-origin'
    },
    'Permissions-Policy': {
        'severity': 'low',
        'description': 'L\'en-tête Permissions-Policy n\'est pas configuré.',
        'recommendation': 'Configurez Permissions-Policy selon vos besoins.'
    }
}

# Sensitive directories/files to check
SENSITIVE_PATHS = [
    ('/.git/config', 'critical', 'Repository Git exposé'),
    ('/.env', 'critical', 'Fichier .env exposé'),
    ('/.htaccess', 'medium', 'Fichier .htaccess accessible'),
    ('/wp-config.php', 'critical', 'Configuration WordPress exposée'),
    ('/config.php', 'critical', 'Fichier de configuration exposé'),
    ('/phpinfo.php', 'high', 'Page phpinfo() accessible'),
    ('/phpmyadmin/', 'high', 'phpMyAdmin accessible'),
    ('/admin/', 'medium', 'Panneau d\'administration accessible'),
    ('/backup/', 'high', 'Répertoire de backup accessible'),
    ('/server-status', 'medium', 'Status Apache accessible'),
    ('/server-info', 'high', 'Info serveur Apache accessible'),
    ('/wp-admin/', 'medium', 'Administration WordPress accessible'),
    ('/robots.txt', 'info', 'Fichier robots.txt'),
    ('/sitemap.xml', 'info', 'Fichier sitemap.xml'),
    ('/.well-known/', 'info', 'Répertoire .well-known'),
    ('/crossdomain.xml', 'low', 'Fichier crossdomain.xml'),
    ('/clientaccesspolicy.xml', 'low', 'Politique d\'accès client'),
]

# Common ports to scan
COMMON_PORTS = [
    (21, 'FTP', 'high'),
    (22, 'SSH', 'info'),
    (23, 'Telnet', 'critical'),
    (25, 'SMTP', 'medium'),
    (53, 'DNS', 'medium'),
    (80, 'HTTP', 'info'),
    (110, 'POP3', 'medium'),
    (143, 'IMAP', 'medium'),
    (443, 'HTTPS', 'info'),
    (445, 'SMB', 'critical'),
    (993, 'IMAPS', 'info'),
    (995, 'POP3S', 'info'),
    (3306, 'MySQL', 'critical'),
    (3389, 'RDP', 'critical'),
    (5432, 'PostgreSQL', 'critical'),
    (5900, 'VNC', 'critical'),
    (6379, 'Redis', 'critical'),
    (8080, 'HTTP-Alt', 'low'),
    (8443, 'HTTPS-Alt', 'low'),
    (27017, 'MongoDB', 'critical'),
]


class VulnerabilityScanner:
    def __init__(self, url, options=None):
        self.url = url
        self.parsed_url = urlparse(url)
        self.hostname = self.parsed_url.netloc
        self.options = options or {}
        self.results = []
        
    def scan(self):
        """Run all enabled scans"""
        scans = []
        
        if self.options.get('headers', True):
            scans.append(self.scan_security_headers())
            
        if self.options.get('ssl', True):
            scans.append(self.scan_ssl())
            
        if self.options.get('ports', True):
            scans.append(self.scan_ports())
            
        if self.options.get('dirs', False):
            scans.append(self.scan_directories())
            
        if self.options.get('cookies', True):
            scans.append(self.scan_cookies())
            
        if self.options.get('info', False):
            scans.append(self.scan_info_disclosure())
            
        if self.options.get('xss', False):
            scans.append(self.scan_xss_basic())
            
        if self.options.get('sqli', False):
            scans.append(self.scan_sqli_basic())
            
        return scans

    def scan_security_headers(self):
        """Check for missing security headers"""
        vulnerabilities = []
        
        try:
            response = requests.get(self.url, timeout=TIMEOUT, verify=False)
            headers = response.headers
            
            for header, info in SECURITY_HEADERS.items():
                if header not in headers:
                    vulnerabilities.append({
                        'name': f'En-tête {header} manquant',
                        'severity': info['severity'],
                        'description': info['description'],
                        'recommendation': info['recommendation']
                    })
                    
            # Check for information leakage in headers
            if 'Server' in headers:
                server = headers['Server']
                if any(v in server.lower() for v in ['apache', 'nginx', 'iis', 'express']):
                    vulnerabilities.append({
                        'name': 'Version du serveur exposée',
                        'severity': 'low',
                        'description': f'L\'en-tête Server révèle la technologie utilisée: {server}',
                        'recommendation': 'Masquez ou supprimez l\'en-tête Server dans la configuration.'
                    })
                    
            if 'X-Powered-By' in headers:
                vulnerabilities.append({
                    'name': 'Technologie exposée via X-Powered-By',
                    'severity': 'low',
                    'description': f'L\'en-tête X-Powered-By révèle: {headers["X-Powered-By"]}',
                    'recommendation': 'Supprimez l\'en-tête X-Powered-By.'
                })
                
        except requests.exceptions.RequestException as e:
            vulnerabilities.append({
                'name': 'Erreur de connexion',
                'severity': 'info',
                'description': f'Impossible d\'accéder au site: {str(e)}',
                'recommendation': 'Vérifiez que l\'URL est correcte et accessible.'
            })
            
        passed = len(SECURITY_HEADERS) - len([v for v in vulnerabilities if 'manquant' in v['name']])
        status = self._calculate_status(vulnerabilities)
        
        return {
            'category': 'En-têtes de sécurité',
            'icon': 'fa-heading',
            'status': status,
            'summary': f'{passed}/{len(SECURITY_HEADERS)} en-têtes correctement configurés',
            'vulnerabilities': vulnerabilities
        }

    def scan_ssl(self):
        """Check SSL/TLS configuration"""
        vulnerabilities = []
        
        if self.parsed_url.scheme != 'https':
            vulnerabilities.append({
                'name': 'Pas de HTTPS',
                'severity': 'critical',
                'description': 'Le site n\'utilise pas HTTPS. Toutes les communications sont en clair.',
                'recommendation': 'Activez HTTPS avec un certificat SSL/TLS valide.'
            })
        else:
            try:
                context = ssl.create_default_context()
                with socket.create_connection((self.hostname, 443), timeout=TIMEOUT) as sock:
                    with context.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                        cert = ssock.getpeercert()
                        protocol = ssock.version()
                        
                        # Check certificate expiry
                        not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                        days_until_expiry = (not_after - datetime.now()).days
                        
                        if days_until_expiry < 0:
                            vulnerabilities.append({
                                'name': 'Certificat SSL expiré',
                                'severity': 'critical',
                                'description': f'Le certificat a expiré il y a {abs(days_until_expiry)} jours.',
                                'recommendation': 'Renouvelez immédiatement votre certificat SSL.'
                            })
                        elif days_until_expiry < 30:
                            vulnerabilities.append({
                                'name': 'Certificat SSL bientôt expiré',
                                'severity': 'high',
                                'description': f'Le certificat expire dans {days_until_expiry} jours.',
                                'recommendation': 'Renouvelez votre certificat SSL dans les plus brefs délais.'
                            })
                            
                        # Check TLS version
                        if protocol in ['TLSv1', 'TLSv1.1', 'SSLv3', 'SSLv2']:
                            vulnerabilities.append({
                                'name': f'Protocole {protocol} obsolète',
                                'severity': 'high',
                                'description': f'Le serveur utilise {protocol} qui est obsolète et non sécurisé.',
                                'recommendation': 'Désactivez les protocoles obsolètes. Utilisez TLS 1.2 ou TLS 1.3.'
                            })
                            
            except ssl.SSLError as e:
                vulnerabilities.append({
                    'name': 'Erreur SSL',
                    'severity': 'high',
                    'description': f'Erreur SSL détectée: {str(e)}',
                    'recommendation': 'Vérifiez la configuration SSL du serveur.'
                })
            except Exception as e:
                vulnerabilities.append({
                    'name': 'Erreur de vérification SSL',
                    'severity': 'medium',
                    'description': f'Impossible de vérifier SSL: {str(e)}',
                    'recommendation': 'Assurez-vous que le serveur est accessible sur le port 443.'
                })
                
        status = self._calculate_status(vulnerabilities)
        summary = 'HTTPS non utilisé' if self.parsed_url.scheme != 'https' else \
                  ('Certificat SSL valide' if not vulnerabilities else f'{len(vulnerabilities)} problème(s) SSL')
        
        return {
            'category': 'Certificat SSL/TLS',
            'icon': 'fa-lock',
            'status': status,
            'summary': summary,
            'vulnerabilities': vulnerabilities
        }

    def scan_ports(self):
        """Scan for open ports"""
        vulnerabilities = []
        open_ports = []
        
        def check_port(port_info):
            port, service, severity = port_info
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((self.hostname, port))
                sock.close()
                return (port, service, severity, result == 0)
            except:
                return (port, service, severity, False)
        
        # Scan ports in parallel
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = {executor.submit(check_port, p): p for p in COMMON_PORTS}
            for future in as_completed(futures):
                port, service, severity, is_open = future.result()
                if is_open:
                    open_ports.append((port, service, severity))
                    if severity in ['critical', 'high', 'medium']:
                        vulnerabilities.append({
                            'name': f'Port {port} ouvert ({service})',
                            'severity': severity,
                            'description': f'Le port {port} ({service}) est accessible publiquement.',
                            'recommendation': f'Fermez le port {port} ou limitez l\'accès via un pare-feu.'
                        })
        
        status = self._calculate_status(vulnerabilities)
        
        return {
            'category': 'Ports ouverts',
            'icon': 'fa-network-wired',
            'status': status,
            'summary': f'{len(open_ports)} port(s) ouvert(s), {len(vulnerabilities)} à risque',
            'vulnerabilities': vulnerabilities
        }

    def scan_directories(self):
        """Scan for sensitive directories and files"""
        vulnerabilities = []
        
        def check_path(path_info):
            path, severity, description = path_info
            try:
                full_url = f"{self.url.rstrip('/')}{path}"
                response = requests.get(full_url, timeout=TIMEOUT, verify=False, allow_redirects=False)
                return (path, severity, description, response.status_code in [200, 301, 302, 403])
            except:
                return (path, severity, description, False)
        
        # Check paths in parallel
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = {executor.submit(check_path, p): p for p in SENSITIVE_PATHS}
            for future in as_completed(futures):
                path, severity, description, exists = future.result()
                if exists and severity != 'info':
                    vulnerabilities.append({
                        'name': f'Chemin sensible accessible: {path}',
                        'severity': severity,
                        'description': f'{description} - Le chemin {path} est accessible.',
                        'recommendation': f'Bloquez l\'accès à {path} via la configuration du serveur.'
                    })
        
        status = self._calculate_status(vulnerabilities)
        
        return {
            'category': 'Répertoires sensibles',
            'icon': 'fa-folder-open',
            'status': status,
            'summary': f'{len(vulnerabilities)} chemin(s) sensible(s) exposé(s)' if vulnerabilities else 'Aucun répertoire sensible exposé',
            'vulnerabilities': vulnerabilities
        }

    def scan_cookies(self):
        """Check cookie security"""
        vulnerabilities = []
        
        try:
            response = requests.get(self.url, timeout=TIMEOUT, verify=False)
            cookies = response.cookies
            
            for cookie in cookies:
                issues = []
                
                if not cookie.secure and self.parsed_url.scheme == 'https':
                    issues.append(('Secure flag manquant', 'high'))
                    
                if not cookie.has_nonstandard_attr('httponly') and 'httponly' not in str(cookie).lower():
                    issues.append(('HttpOnly flag manquant', 'medium'))
                    
                samesite = cookie.get_nonstandard_attr('samesite')
                if not samesite:
                    issues.append(('SameSite non défini', 'medium'))
                    
                for issue, severity in issues:
                    vulnerabilities.append({
                        'name': f'Cookie "{cookie.name}": {issue}',
                        'severity': severity,
                        'description': f'Le cookie {cookie.name} n\'a pas le {issue.split()[0]} correctement configuré.',
                        'recommendation': f'Ajoutez le flag approprié au cookie {cookie.name}.'
                    })
                    
        except Exception as e:
            pass
            
        status = self._calculate_status(vulnerabilities)
        
        return {
            'category': 'Sécurité des cookies',
            'icon': 'fa-cookie-bite',
            'status': status,
            'summary': f'{len(vulnerabilities)} problème(s) de cookie' if vulnerabilities else 'Cookies correctement sécurisés',
            'vulnerabilities': vulnerabilities
        }

    def scan_info_disclosure(self):
        """Check for information disclosure"""
        vulnerabilities = []
        
        try:
            response = requests.get(self.url, timeout=TIMEOUT, verify=False)
            content = response.text.lower()
            
            # Check for common info leaks in HTML
            patterns = [
                (r'<!--.*?(password|secret|api[_-]?key|token).*?-->', 'Commentaires HTML sensibles', 'medium'),
                (r'(mysql|postgres|oracle|sql\s*server)', 'Base de données mentionnée', 'low'),
                (r'(version\s*[:\s]\s*[\d.]+)', 'Version logicielle exposée', 'low'),
            ]
            
            for pattern, name, severity in patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    vulnerabilities.append({
                        'name': name,
                        'severity': severity,
                        'description': f'{name} détectée dans le code source.',
                        'recommendation': 'Supprimez les informations sensibles du code source.'
                    })
                    
            # Check robots.txt for sensitive paths
            try:
                robots_response = requests.get(f"{self.url.rstrip('/')}/robots.txt", timeout=TIMEOUT, verify=False)
                if robots_response.status_code == 200:
                    robots_content = robots_response.text
                    sensitive_in_robots = ['admin', 'backup', 'private', 'secret', 'password', 'config']
                    for word in sensitive_in_robots:
                        if word in robots_content.lower():
                            vulnerabilities.append({
                                'name': 'robots.txt révèle des chemins sensibles',
                                'severity': 'low',
                                'description': f'Le fichier robots.txt mentionne des chemins potentiellement sensibles.',
                                'recommendation': 'Ne listez pas de chemins sensibles dans robots.txt.'
                            })
                            break
            except:
                pass
                
        except Exception as e:
            pass
            
        status = self._calculate_status(vulnerabilities)
        
        return {
            'category': 'Fuite d\'informations',
            'icon': 'fa-info-circle',
            'status': status,
            'summary': f'{len(vulnerabilities)} fuite(s) potentielle(s)' if vulnerabilities else 'Aucune fuite d\'information détectée',
            'vulnerabilities': vulnerabilities
        }

    def scan_xss_basic(self):
        """Basic XSS vulnerability check"""
        vulnerabilities = []
        
        # Check if URL parameters are reflected
        try:
            test_payload = 'vulnscannertest123'
            test_url = f"{self.url}?test={test_payload}"
            response = requests.get(test_url, timeout=TIMEOUT, verify=False)
            
            if test_payload in response.text:
                vulnerabilities.append({
                    'name': 'Réflexion de paramètres potentielle',
                    'severity': 'medium',
                    'description': 'Les paramètres URL semblent être reflétés dans la page.',
                    'recommendation': 'Assurez-vous d\'échapper toutes les entrées utilisateur avant affichage.'
                })
                
            # Check for CSP
            if 'Content-Security-Policy' not in response.headers:
                vulnerabilities.append({
                    'name': 'Absence de CSP (risque XSS)',
                    'severity': 'high',
                    'description': 'L\'absence de Content-Security-Policy augmente le risque d\'attaques XSS.',
                    'recommendation': 'Implémentez une politique CSP stricte.'
                })
                
        except Exception as e:
            pass
            
        status = self._calculate_status(vulnerabilities)
        
        return {
            'category': 'Cross-Site Scripting (XSS)',
            'icon': 'fa-code',
            'status': status,
            'summary': f'{len(vulnerabilities)} risque(s) XSS potentiel(s)' if vulnerabilities else 'Aucun risque XSS évident détecté',
            'vulnerabilities': vulnerabilities
        }

    def scan_sqli_basic(self):
        """Basic SQL injection check"""
        vulnerabilities = []
        
        sql_errors = [
            'sql syntax', 'mysql', 'sqlite', 'postgresql', 'oracle',
            'syntax error', 'query failed', 'database error', 'odbc',
            'unclosed quotation', 'quoted string not properly terminated'
        ]
        
        test_payloads = ["'", "\"", "1' OR '1'='1", "1; DROP TABLE"]
        
        try:
            for payload in test_payloads:
                test_url = f"{self.url}?id={payload}"
                response = requests.get(test_url, timeout=TIMEOUT, verify=False)
                content = response.text.lower()
                
                for error in sql_errors:
                    if error in content:
                        vulnerabilities.append({
                            'name': 'Erreur SQL exposée',
                            'severity': 'critical',
                            'description': 'Des messages d\'erreur SQL sont visibles, suggérant une vulnérabilité SQLi.',
                            'recommendation': 'Utilisez des requêtes préparées et masquez les erreurs en production.'
                        })
                        break
                        
                if vulnerabilities:
                    break
                    
        except Exception as e:
            pass
            
        status = self._calculate_status(vulnerabilities)
        
        return {
            'category': 'Injection SQL',
            'icon': 'fa-database',
            'status': status,
            'summary': f'{len(vulnerabilities)} risque(s) SQLi potentiel(s)' if vulnerabilities else 'Aucune injection SQL évidente détectée',
            'vulnerabilities': vulnerabilities
        }

    def _calculate_status(self, vulnerabilities):
        """Calculate overall status based on vulnerabilities"""
        if not vulnerabilities:
            return 'passed'
        
        severities = [v['severity'] for v in vulnerabilities]
        
        if 'critical' in severities:
            return 'critical'
        elif 'high' in severities:
            return 'failed'
        elif 'medium' in severities:
            return 'warning'
        else:
            return 'passed'


# API Routes
@app.route('/api/scan', methods=['POST'])
def scan():
    """Main scan endpoint"""
    data = request.get_json()
    
    if not data or 'url' not in data:
        return jsonify({'error': 'URL requise'}), 400
        
    url = data['url']
    options = data.get('options', {})
    
    # Validate URL
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ['http', 'https']:
            return jsonify({'error': 'URL invalide'}), 400
    except:
        return jsonify({'error': 'URL invalide'}), 400
    
    # Run scan
    scanner = VulnerabilityScanner(url, options)
    results = scanner.scan()
    
    return jsonify({
        'url': url,
        'timestamp': datetime.now().isoformat(),
        'results': results
    })


@app.route('/api/health', methods=['GET'])
def health():
    """Health check endpoint"""
    return jsonify({'status': 'ok', 'service': 'VulnScanner API'})


@app.route('/')
def index():
    """Serve the main page"""
    return app.send_static_file('index.html')


if __name__ == '__main__':
    import warnings
    warnings.filterwarnings('ignore')
    
    print("""
    ╔══════════════════════════════════════════╗
    ║     VulnScanner - Vulnerability Scanner  ║
    ║         Backend Server v1.0              ║
    ╚══════════════════════════════════════════╝
    """)
    
    app.run(host='0.0.0.0', port=5000, debug=True)
