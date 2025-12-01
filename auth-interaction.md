# Système d'Authentification Sécurisé - SecurePass

## Architecture de Sécurité

### 1. Authentification Multi-Couches
- **Couche 1**: Mot de passe maître avec hachage bcrypt + salt
- **Couche 2**: Double authentification TOTP (Time-based One-Time Password)
- **Couche 3**: Verrouillage automatique de session après inactivité
- **Couche 4**: Protection contre les attaques par force brute (rate limiting)

### 2. Système de Session Sécurisé
- **Session Token**: JWT avec expiration automatique
- **Refresh Token**: Rotation automatique des tokens
- **Idle Timeout**: Verrouillage après 5 minutes d'inactivité
- **Master Key Derivation**: PBKDF2 avec 100,000 itérations

### 3. Gestion des Risques
- **Anti-Brute Force**: Blocage temporaire après 5 tentatives échouées
- **Audit Trail**: Journalisation des connexions et tentatives
- **Backup Codes**: Codes de récupération en cas de perte de 2FA
- **Emergency Reset**: Procédure de réinitialisation sécurisée

## Flux Utilisateur

### Premier Setup
1. Création du mot de passe maître
2. Configuration du 2FA (QR Code + clé secrète)
3. Génération et sauvegarde des codes de récupération
4. Test de validation du 2FA

### Connexion Quotidienne
1. Entrée du mot de passe maître
2. Validation du code 2FA
3. Accès à l'application avec session active
4. Verrouillage automatique après inactivité

### Gestion de Session
- Indicateur de session active dans l'interface
- Possibilité de verrouiller manuellement
- Déconnexion automatique avec nettoyage des données sensibles
- Ré-authentification rapide pour actions sensibles

## Sécurité Technique

### Cryptographie
- **Hachage**: bcrypt avec coût 12 (adaptatif)
- **Dérivation de clé**: PBKDF2-SHA256 (100k itérations)
- **Chiffrement**: AES-256-GCM pour les données
- **2FA**: TOTP avec SHA1, 30 secondes, 6 chiffres

### Protection des Données
- **Zero-Knowledge**: Les données ne quittent jamais le navigateur
- **Chiffrement côté client**: Tout est crypté avant stockage
- **Pas de transmission réseau**: Aucune donnée n'est envoyée
- **Isolation des contexts**: Séparation stricte des sessions