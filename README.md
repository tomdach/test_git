# 🛡️ VulnScanner - Scanner de Vulnérabilités Web

VulnScanner est une application web moderne pour analyser la sécurité des sites web et identifier les vulnérabilités potentielles.

![VulnScanner](https://img.shields.io/badge/Version-1.0-blue) ![Python](https://img.shields.io/badge/Python-3.8+-green) ![License](https://img.shields.io/badge/License-MIT-yellow)

## ✨ Fonctionnalités

### Types de scans disponibles

| Scan | Description |
|------|-------------|
| 🔒 **SSL/TLS** | Vérifie le certificat SSL, les protocoles supportés et la configuration |
| 📋 **En-têtes de sécurité** | Analyse les headers HTTP (HSTS, CSP, X-Frame-Options, etc.) |
| 🌐 **Ports ouverts** | Scan des ports communs pour détecter les services exposés |
| 💉 **XSS** | Détection basique de vulnérabilités Cross-Site Scripting |
| 🗄️ **SQL Injection** | Recherche d'injections SQL potentielles |
| 📁 **Répertoires sensibles** | Recherche de fichiers/dossiers exposés (.git, .env, admin, etc.) |
| 🍪 **Cookies** | Vérification des flags de sécurité des cookies |
| ℹ️ **Fuite d'informations** | Détection de données sensibles exposées |

### Interface

- 🎨 Interface moderne et responsive
- 📊 Score de sécurité global
- 📈 Statistiques détaillées par sévérité
- 📄 Export des rapports en PDF
- 💡 Recommandations pour chaque vulnérabilité

## 🚀 Installation

### Prérequis

- Python 3.8+
- Navigateur web moderne

### Installation rapide

```bash
# Cloner le repository
git clone https://github.com/votre-repo/vulnscanner.git
cd vulnscanner

# Installer les dépendances Python
pip install -r requirements.txt

# Lancer le serveur backend
python server.py
```

### Mode Frontend uniquement (sans backend)

Vous pouvez utiliser VulnScanner en mode démonstration sans le backend Python :

```bash
# Ouvrez simplement index.html dans votre navigateur
# ou utilisez un serveur web local
python -m http.server 8080
```

Puis ouvrez `http://localhost:8080` dans votre navigateur.

## 📖 Utilisation

### Via l'interface web

1. Ouvrez l'application dans votre navigateur
2. Entrez l'URL du site à analyser (ex: `https://example.com`)
3. Sélectionnez les types de scans à effectuer
4. Cliquez sur "Lancer le scan"
5. Consultez les résultats et les recommandations
6. Exportez le rapport en PDF si nécessaire

### Via l'API REST

```bash
# Health check
curl http://localhost:5000/api/health

# Lancer un scan
curl -X POST http://localhost:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://example.com",
    "options": {
      "headers": true,
      "ssl": true,
      "ports": true,
      "dirs": false,
      "cookies": true
    }
  }'
```

## 📊 Niveaux de sévérité

| Niveau | Description | Impact |
|--------|-------------|--------|
| 🔴 **Critique** | Vulnérabilité exploitable immédiatement | -25 points |
| 🟠 **Élevé** | Risque significatif de compromission | -15 points |
| 🟡 **Moyen** | Vulnérabilité à corriger | -8 points |
| 🔵 **Faible** | Amélioration recommandée | -3 points |

## 🔧 Configuration

### Variables d'environnement

```bash
# Port du serveur (défaut: 5000)
export VULNSCANNER_PORT=5000

# Timeout des requêtes en secondes (défaut: 10)
export VULNSCANNER_TIMEOUT=10

# Nombre de workers parallèles (défaut: 10)
export VULNSCANNER_WORKERS=10
```

## 📁 Structure du projet

```
vulnscanner/
├── index.html          # Interface utilisateur
├── style.css           # Styles CSS
├── scanner.js          # Logique JavaScript côté client
├── server.py           # Serveur backend Python/Flask
├── requirements.txt    # Dépendances Python
└── README.md           # Documentation
```

## ⚠️ Avertissement légal

**IMPORTANT**: Utilisez cet outil de manière éthique et responsable.

- ✅ Scannez uniquement les sites dont vous avez l'autorisation
- ✅ Utilisez pour des audits de sécurité légitimes
- ✅ Informez les propriétaires des vulnérabilités découvertes
- ❌ N'utilisez JAMAIS pour des activités malveillantes
- ❌ Ne scannez pas de sites sans permission

Le scan non autorisé de sites web est **illégal** dans la plupart des juridictions.

## 🛠️ Technologies utilisées

- **Frontend**: HTML5, CSS3, JavaScript (Vanilla)
- **Backend**: Python 3, Flask
- **Icônes**: Font Awesome 6
- **Réseau**: Requests, Socket (Python)

## 📝 Licence

Ce projet est sous licence MIT. Voir le fichier [LICENSE](LICENSE) pour plus de détails.

## 🤝 Contribution

Les contributions sont les bienvenues ! N'hésitez pas à :

1. Fork le projet
2. Créer une branche (`git checkout -b feature/amelioration`)
3. Commit vos changements (`git commit -am 'Ajout fonctionnalité'`)
4. Push sur la branche (`git push origin feature/amelioration`)
5. Ouvrir une Pull Request

## 📧 Contact

Pour toute question ou suggestion, ouvrez une issue sur GitHub.

---

**VulnScanner** - Développé avec ❤️ pour la communauté de la sécurité informatique
