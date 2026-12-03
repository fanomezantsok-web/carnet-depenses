# Carnet de dépenses

Application web locale de suivi de dépenses, développée comme **projet d'entraînement** en 9 niveaux. Elle fonctionne **hors ligne**, avec des **outils gratuits** uniquement, et sert à s'exercer sur les briques d'une digitalisation de formulaire papier : champs conditionnels, pré-remplissage, enregistrement, export, protection par mot de passe et stockage local.


## Fonctionnalités

- Saisie d'une dépense (date, montant, catégorie, note) avec contrôles de saisie
- Champ supplémentaire selon la catégorie (trajet, lieu, opérateur)
- Tableau trié, totaux général et par catégorie, modification et suppression
- Date du jour et dernière catégorie pré-remplies
- Export CSV (compatible Excel) et impression propre
- Graphique par catégorie avec filtre par mois
- Protection par mot de passe, blocage après 5 essais ratés
- Données chiffrées (AES-GCM) avant d'être enregistrées
- Stockage dans une base SQLite via un mini-serveur local

## Technologies

Interface : HTML, CSS, JavaScript 
Graphique : Chart.js (fichier local, sans CDN) 
Sécurité : Web Crypto (PBKDF2-SHA256, AES-GCM 256 bits)
Serveur : Python, Flask 
Base de données : SQLite

## Installation et lancement

Prérequis : Python 3 et un navigateur récent (Chrome ou Edge).

# 1. Créer et activer l'environnement virtuel
python -m venv venv
venv\Scripts\activate

# 2. Installer les dépendances
pip install -r requirements.txt

# 3. Lancer le serveur
python serveur/app.py


Ouvrir ensuite **http://localhost:5000** dans le navigateur.

Sous Windows, il suffit aussi de double-cliquer sur `lancer-carnet.bat` : il démarre le serveur, fait une sauvegarde du jour de la base et ouvre le navigateur.

Au premier lancement, l'application demande de **créer un mot de passe**. Il n'est jamais stocké en clair et ne peut pas être récupéré en cas d'oubli : les données sont alors illisibles.

## Structure du projet

carnet-depenses/
├── lancer-carnet.bat      lanceur Windows
├── requirements.txt       dépendances Python
├── index.html             page de l'application
├── css/style.css          styles
├── js/app.js              logique, sécurité, échanges avec le serveur
├── lib/chart.umd.js       Chart.js (local)
└── serveur/
    ├── app.py             serveur Flask (127.0.0.1:5000)
    └── carnet.db          base SQLite (non versionnée)


## Sécurité

- Le serveur n'écoute que sur `127.0.0.1` : il n'est pas accessible depuis le réseau.
- Le serveur ne reçoit que des données chiffrées par le navigateur ; il ne voit ni le mot de passe ni les dépenses en clair.
- La base de données et les sauvegardes ne sont pas publiées sur GitHub (voir `.gitignore`).

## Limites connues

- Le compteur d'essais et le blocage sont propres à chaque navigateur, pas au serveur.
- La détection de conflit entre deux navigateurs se fait côté navigateur.
- Pas d'import CSV.

## Pistes d'amélioration

- Numéro de version et blocage gérés côté serveur
- Import CSV
- Stylisation complète de l'interface
- Signature électronique d'un responsable, pour le prototype de formulaire

## Contexte

Projet réalisé dans le cadre d'une formation en informatique (ISPM, Madagascar), pour préparer la digitalisation d'un formulaire papier en local, sans accès à un serveur externe.
