# Design System - Authentication Screens

## Design Philosophy

### Color Palette (Security-Focused)
- **Primary**: Deep Navy (#1e293b) - Authority, trust, security
- **Secondary**: Soft Blue (#3b82f6) - Technology, reliability  
- **Accent**: Emerald (#10b981) - Success, validation
- **Warning**: Amber (#f59e0b) - Caution, attention
- **Error**: Red (#ef4444) - Danger, failure
- **Background**: Warm White (#fefefe) - Clean, minimal

### Typography
- **Display Font**: "Tiempos Text" - Bold serif for headings and security messages
- **Body Font**: "Inter" - Clean sans-serif for forms and interface
- **Monospace**: "JetBrains Mono" - For codes, passwords, technical data

### Visual Language
- **Security-First**: Visual cues that reinforce trust and safety
- **Progressive Disclosure**: Information révélée étape par étape
- **Clear Hierarchy**: Distinction visuelle entre niveaux d'authentification
- **Feedback Immédiat**: Validation en temps réel des entrées

## Visual Effects for Authentication

### Used Libraries
- **Anime.js**: Smooth transitions entre étapes d'authentification
- **p5.js**: Background particle system with security-themed elements
- **ECharts.js**: Visualisation de la force du mot de passe maître
- **Splide.js**: Carrousel pour les codes de récupération

### Effects & Animations
- **Progressive Authentication**: Transitions fluides entre les étapes
- **Security Indicators**: Icônes animées pour valider les critères de sécurité
- **QR Code Animation**: Apparition progressive du code 2FA
- **Loading States**: Indicateurs de traitement sécurisé
- **Success Animations**: Célébration de la configuration réussie

### Header Effect
- **Security Shield Animation**: Icône de bouclier avec effet de pulse
- **Gradient Flow**: Transition subtile entre les étapes d'authentification
- **Status Indicators**: Visuels pour l'état de la session

### Interactive Elements
- **Password Strength Meter**: Barre de progression animée avec feedback colorimétrique
- **2FA Code Input**: Champs de saisie avec auto-focus et validation
- **Security Checklist**: Cases à cocher animées pour les critères de sécurité
- **Session Timer**: Compte à rebours pour le verrouillage automatique