// ==========================================
// 1. CONFIGURATION DE LA SÉCURITÉ
// ==========================================

// Le compte et les dépenses sont enregistrés sur le serveur Flask.
// Seuls les compteurs de tentatives restent dans ce navigateur.
const CLE_TENTATIVES = "carnet-tentatives";
const CLE_BLOCAGE = "carnet-blocage";

const NOMBRE_MAX_ECHECS = 5;
const DUREE_BLOCAGE = 3 * 60 * 1000; // 3 minutes
const ITERATIONS_PBKDF2 = 310000;

// ==========================================
// 2. ÉLÉMENTS HTML DE SÉCURITÉ
// ==========================================

const ecranCreation = document.getElementById("ecran-creation");
const ecranConnexion = document.getElementById("ecran-connexion");
const applicationPrincipale = document.getElementById("application-principale");

const formCreation = document.getElementById("form-creation");
const formConnexion = document.getElementById("form-connexion");

const nouveauMotDePasse = document.getElementById("nouveau-mot-de-passe");
const confirmationMotDePasse = document.getElementById("confirmation-mot-de-passe");
const motDePasseConnexion = document.getElementById("mot-de-passe-connexion");

const messageCreation = document.getElementById("message-creation");
const messageConnexion = document.getElementById("message-connexion");
const tempsBlocage = document.getElementById("temps-blocage");

const boutonReinitialiser = document.getElementById("bouton-reinitialiser");

let intervalleBlocage = null;
let applicationInitialisee = false;

// Clé de chiffrement AES-GCM : elle reste UNIQUEMENT en mémoire
// (jamais enregistrée dans localStorage)
let cleChiffrement = null;

// IV du dernier paquet chiffré lu ou écrit sur le serveur.
// Il sert à détecter qu'un autre navigateur a modifié les données.
let dernierIv = null;


// ==========================================
// 2 bis. COMMUNICATION AVEC LE SERVEUR FLASK
// ==========================================

// Contrat attendu avec le serveur (même adresse que la page) :
//
//   GET    /api/auth      -> 200 + compte (JSON)           | 404 si aucun compte
//   POST   /api/auth      -> crée le compte                | 409 s'il existe déjà
//   PUT    /api/auth      -> met à jour le compte
//   GET    /api/depenses  -> 200 + paquet chiffré (JSON)   | 404 si rien d'enregistré
//   PUT    /api/depenses  -> remplace le paquet chiffré
//   DELETE /api/reset     -> efface le compte et les dépenses
//
// Le compte      : { sel, empreinte, selChiffrement, iterations }
// Le paquet      : { version, iv, donnees }   (texte hexadécimal, chiffré)

const URL_API = "/api";


// Erreur de communication avec le serveur
class ErreurServeur extends Error {

    constructor(message, statut = 0) {
        super(message);
        this.name = "ErreurServeur";
        this.statut = statut;
    }
}


// Envoyer une requête au serveur
async function requeteAPI(chemin, methode = "GET", corps = null) {

    const options = {
        method: methode,
        headers: { "Content-Type": "application/json" },
        cache: "no-store"
    };

    if (corps !== null) {
        options.body = JSON.stringify(corps);
    }

    try {

        return await fetch(URL_API + chemin, options);

    } catch (erreur) {

        // Serveur éteint, adresse incorrecte, réseau coupé...
        throw new ErreurServeur("serveur injoignable");
    }
}


// Lire un objet JSON (renvoie null si le serveur répond 404)
async function lireJSON(chemin) {

    const reponse = await requeteAPI(chemin);

    if (reponse.status === 404) {
        return null;
    }

    if (!reponse.ok) {
        throw new ErreurServeur(
            "réponse " + reponse.status,
            reponse.status
        );
    }

    let donnees;

    try {
        donnees = await reponse.json();
    } catch (erreur) {
        throw new ErreurServeur("réponse invalide");
    }

    if (donnees === null || typeof donnees !== "object") {
        return null;
    }

    return donnees;
}


// Envoyer un objet JSON au serveur
async function envoyerJSON(chemin, methode, corps) {

    const reponse = await requeteAPI(chemin, methode, corps);

    if (!reponse.ok) {
        throw new ErreurServeur(
            "réponse " + reponse.status,
            reponse.status
        );
    }
}


// --- Fonctions utilisées par le reste de l'application ---

function lireAuth() {
    return lireJSON("/auth");
}

// creation = true  -> POST (crée le compte)
// creation = false -> PUT  (met le compte à jour)
function ecrireAuth(auth, creation) {
    return envoyerJSON("/auth", creation ? "POST" : "PUT", auth);
}

function lireDonnees() {
    return lireJSON("/depenses");
}

function ecrireDonnees(paquet) {
    return envoyerJSON("/depenses", "PUT", paquet);
}

function toutEffacer() {
    return envoyerJSON("/reset", "DELETE", null);
}


// Message clair pour l'utilisateur
function messageErreurServeur(erreur) {

    return "Serveur indisponible (" + erreur.message + "). " +
        "Vérifiez que le serveur est lancé, puis rechargez la page.";
}


// Afficher l'écran de connexion avec un message d'erreur serveur
function afficherErreurServeur(erreur) {

    ecranCreation.hidden = true;
    ecranConnexion.hidden = false;
    applicationPrincipale.hidden = true;

    messageConnexion.textContent = messageErreurServeur(erreur);
}


// ==========================================
// 3. VÉRIFIER LA DISPONIBILITÉ DE WEB CRYPTO
// ==========================================

function verifierWebCrypto() {

    if (!window.isSecureContext || !window.crypto || !window.crypto.subtle) {

        alert(
            "La sécurité Web Crypto nécessite un contexte sécurisé. " +
            "Utilisez localhost, 127.0.0.1 ou un serveur HTTPS."
        );

        return false;
    }

    return true;
}


// ==========================================
// 4. CONVERSION EN HEXADÉCIMAL
// ==========================================

function versHexadecimal(tableau) {

    return Array.from(new Uint8Array(tableau))
        .map(function(octet) {
            return octet.toString(16).padStart(2, "0");
        })
        .join("");
}


// Convertir une chaîne hexadécimale en tableau d'octets
function depuisHexadecimal(texte) {

    if (!/^(?:[0-9a-f]{2})+$/i.test(texte)) {
        throw new Error("Données hexadécimales invalides.");
    }

    const tableau = new Uint8Array(texte.length / 2);

    for (let i = 0; i < texte.length; i += 2) {
        tableau[i / 2] = parseInt(texte.substring(i, i + 2), 16);
    }

    return tableau;
}


// ==========================================
// 5. CALCULER L'EMPREINTE DU MOT DE PASSE
// ==========================================

async function calculerEmpreinte(motDePasse, selHex) {

    // Transformer le sel hexadécimal en octets
    const sel = depuisHexadecimal(selHex);

    // Transformer le mot de passe en données utilisables
    const donnees = new TextEncoder().encode(motDePasse);

    // Importer le mot de passe comme clé de départ
    const cleInitiale = await crypto.subtle.importKey(
        "raw",
        donnees,
        "PBKDF2",
        false,
        ["deriveBits"]
    );

    // Calculer l'empreinte avec PBKDF2 et SHA-256
    const empreinte = await crypto.subtle.deriveBits(
        {
            name: "PBKDF2",
            salt: sel,
            iterations: ITERATIONS_PBKDF2,
            hash: "SHA-256"
        },
        cleInitiale,
        256
    );

    return versHexadecimal(empreinte);
}


// ==========================================
// 6. COMPARER DEUX EMPREINTES
// ==========================================

function comparerEmpreintes(empreinteA, empreinteB) {

    if (
        typeof empreinteA !== "string" ||
        typeof empreinteB !== "string" ||
        empreinteA.length !== empreinteB.length
    ) {
        return false;
    }

    let difference = 0;

    for (let i = 0; i < empreinteA.length; i++) {
        difference |= empreinteA.charCodeAt(i) ^ empreinteB.charCodeAt(i);
    }

    return difference === 0;
}


// ==========================================
// 6 bis. CHIFFREMENT DES DONNÉES (AES-GCM)
// ==========================================

// IMPORTANT : la clé de chiffrement est dérivée avec un SEL DIFFÉRENT
// de celui de l'empreinte du mot de passe. Avec le même sel, l'empreinte
// enregistrée sur le serveur serait identique à la clé elle-même.

// Dériver une clé AES-GCM de 256 bits à partir du mot de passe
async function deriverCleChiffrement(motDePasse, selHex) {

    const sel = depuisHexadecimal(selHex);

    const donnees = new TextEncoder().encode(motDePasse);

    const cleInitiale = await crypto.subtle.importKey(
        "raw",
        donnees,
        "PBKDF2",
        false,
        ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: sel,
            iterations: ITERATIONS_PBKDF2,
            hash: "SHA-256"
        },
        cleInitiale,
        { name: "AES-GCM", length: 256 },
        false,                      // clé non exportable
        ["encrypt", "decrypt"]
    );
}


// Préparer la clé après une connexion réussie
// (ajoute un sel de chiffrement aux comptes créés avant ce bonus)
async function preparerCleChiffrement(motDePasse, informations) {

    if (typeof informations.selChiffrement !== "string") {

        informations.selChiffrement = versHexadecimal(
            crypto.getRandomValues(new Uint8Array(16))
        );

        await ecrireAuth(informations, false);
    }

    cleChiffrement = await deriverCleChiffrement(
        motDePasse,
        informations.selChiffrement
    );
}


// Chiffrer un texte : renvoie un "paquet" prêt à être enregistré
async function chiffrerTexte(texte) {

    if (cleChiffrement === null) {
        throw new Error("Clé de chiffrement indisponible.");
    }

    // Un nouvel IV aléatoire pour CHAQUE chiffrement
    const iv = crypto.getRandomValues(new Uint8Array(12));

    const chiffre = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv },
        cleChiffrement,
        new TextEncoder().encode(texte)
    );

    return {
        version: 1,
        iv: versHexadecimal(iv),
        donnees: versHexadecimal(chiffre)
    };
}


// Déchiffrer un paquet : échoue si la clé est mauvaise
// ou si les données ont été modifiées (AES-GCM vérifie l'intégrité)
async function dechiffrerTexte(paquet) {

    if (cleChiffrement === null) {
        throw new Error("Clé de chiffrement indisponible.");
    }

    const clair = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: depuisHexadecimal(paquet.iv) },
        cleChiffrement,
        depuisHexadecimal(paquet.donnees)
    );

    return new TextDecoder().decode(clair);
}


// ==========================================
// 7. AFFICHER LES ÉCRANS
// ==========================================

function afficherEcranCreation() {

    ecranCreation.hidden = false;
    ecranConnexion.hidden = true;
    applicationPrincipale.hidden = true;
}


function afficherEcranConnexion() {

    ecranCreation.hidden = true;
    ecranConnexion.hidden = false;
    applicationPrincipale.hidden = true;

    motDePasseConnexion.value = "";

    actualiserTempsBlocage();
}


async function afficherApplication() {

    // Démarrer l'application une seule fois
    if (!applicationInitialisee) {

        try {

            // Charger et déchiffrer les dépenses AVANT d'afficher l'application
            depenses = await chargerDepenses();

            initialiserApplication();

            applicationInitialisee = true;

        } catch (erreur) {

            console.error("Erreur de chargement :", erreur);

            // Sécurité : on n'affiche rien et on ne remplace surtout pas
            // les données enregistrées
            cleChiffrement = null;

            if (erreur instanceof ErreurServeur) {

                afficherErreurServeur(erreur);

            } else {

                ecranCreation.hidden = true;
                ecranConnexion.hidden = false;
                applicationPrincipale.hidden = true;

                messageConnexion.textContent =
                    "Impossible de déchiffrer les données (données modifiées ou " +
                    "mauvaise clé). Rien n'a été effacé.";
            }

            return;
        }
    }

    ecranCreation.hidden = true;
    ecranConnexion.hidden = true;
    applicationPrincipale.hidden = false;
}


// ==========================================
// 8. CRÉATION DU MOT DE PASSE
// ==========================================

formCreation.addEventListener("submit", async function(event) {

    event.preventDefault();

    if (!verifierWebCrypto()) {
        return;
    }

    const motDePasse = nouveauMotDePasse.value;
    const confirmation = confirmationMotDePasse.value;

    // Vérifier la longueur minimale
    if (motDePasse.length < 8) {
        messageCreation.textContent =
            "Le mot de passe doit contenir au moins 8 caractères.";
        return;
    }

    // Vérifier la confirmation
    if (motDePasse !== confirmation) {
        messageCreation.textContent =
            "Les deux mots de passe ne correspondent pas.";
        return;
    }

    try {

        // Générer un sel aléatoire de 16 octets
        const sel = crypto.getRandomValues(new Uint8Array(16));

        const selHex = versHexadecimal(sel);

        // Calculer l'empreinte
        const empreinte = await calculerEmpreinte(
            motDePasse,
            selHex
        );

        // Sel DIFFÉRENT pour la clé de chiffrement
        const selChiffrementHex = versHexadecimal(
            crypto.getRandomValues(new Uint8Array(16))
        );

        // Enregistrer les sels et l'empreinte
        const donneesAuth = {
            sel: selHex,
            empreinte: empreinte,
            selChiffrement: selChiffrementHex,
            iterations: ITERATIONS_PBKDF2
        };

        // Créer le compte sur le serveur
        await ecrireAuth(donneesAuth, true);

        // Dériver la clé de chiffrement (gardée en mémoire seulement)
        cleChiffrement = await deriverCleChiffrement(
            motDePasse,
            selChiffrementHex
        );

        // Réinitialiser les tentatives
        localStorage.removeItem(CLE_TENTATIVES);
        localStorage.removeItem(CLE_BLOCAGE);

        nouveauMotDePasse.value = "";
        confirmationMotDePasse.value = "";

        messageCreation.textContent = "Mot de passe créé avec succès.";

        await afficherApplication();

    } catch (erreur) {

        console.error("Erreur de création :", erreur);

        if (erreur instanceof ErreurServeur && erreur.statut === 409) {

            messageCreation.textContent =
                "Un mot de passe existe déjà (créé depuis un autre " +
                "navigateur). Rechargez la page pour vous connecter.";

        } else if (erreur instanceof ErreurServeur) {

            messageCreation.textContent = messageErreurServeur(erreur);

        } else {

            messageCreation.textContent =
                "Impossible de créer le mot de passe.";
        }
    }
});


// ==========================================
// 9. GESTION DES TENTATIVES DE CONNEXION
// ==========================================

function obtenirNombreEchecs() {

    try {

        const nombre = Number(
            localStorage.getItem(CLE_TENTATIVES)
        );

        return Number.isInteger(nombre) && nombre >= 0
            ? nombre
            : 0;

    } catch (erreur) {

        console.error(erreur);
        return 0;
    }
}


function enregistrerNombreEchecs(nombre) {

    localStorage.setItem(
        CLE_TENTATIVES,
        String(nombre)
    );
}


function obtenirDateBlocage() {

    try {

        const date = Number(
            localStorage.getItem(CLE_BLOCAGE)
        );

        return Number.isFinite(date) && date > 0
            ? date
            : 0;

    } catch (erreur) {

        console.error(erreur);
        return 0;
    }
}


function estBloque() {

    const dateBlocage = obtenirDateBlocage();

    if (dateBlocage === 0) {
        return false;
    }

    if (Date.now() < dateBlocage) {
        return true;
    }

    // Le délai est terminé : remettre les tentatives à zéro
    localStorage.removeItem(CLE_BLOCAGE);
    localStorage.removeItem(CLE_TENTATIVES);

    return false;
}


// ==========================================
// 10. AFFICHER LE TEMPS RESTANT
// ==========================================

function actualiserTempsBlocage() {

    if (!estBloque()) {

        tempsBlocage.textContent = "";

        if (intervalleBlocage !== null) {
            clearInterval(intervalleBlocage);
            intervalleBlocage = null;
        }

        return;
    }

    const tempsRestant = obtenirDateBlocage() - Date.now();

    const secondes = Math.ceil(tempsRestant / 1000);

    const minutes = Math.floor(secondes / 60);
    const resteSecondes = secondes % 60;

    tempsBlocage.textContent =
        "Trop de tentatives. Réessayez dans "
        + minutes + " min " + resteSecondes + " s.";

    if (intervalleBlocage === null) {

        intervalleBlocage = setInterval(function() {

            actualiserTempsBlocage();

        }, 1000);
    }
}


// ==========================================
// 11. ENREGISTRER UN ÉCHEC
// ==========================================

function enregistrerEchec() {

    let nombreEchecs = obtenirNombreEchecs();

    nombreEchecs++;

    enregistrerNombreEchecs(nombreEchecs);

    if (nombreEchecs >= NOMBRE_MAX_ECHECS) {

        const dateFinBlocage = Date.now() + DUREE_BLOCAGE;

        localStorage.setItem(
            CLE_BLOCAGE,
            String(dateFinBlocage)
        );

        messageConnexion.textContent =
            "Vous avez atteint 5 tentatives incorrectes.";

        actualiserTempsBlocage();

    } else {

        messageConnexion.textContent =
            "Mot de passe incorrect. Tentative "
            + nombreEchecs + " sur " + NOMBRE_MAX_ECHECS + ".";
    }
}


// ==========================================
// 12. CONNEXION
// ==========================================

formConnexion.addEventListener("submit", async function(event) {

    event.preventDefault();

    if (!verifierWebCrypto()) {
        return;
    }

    // Vérifier le blocage
    if (estBloque()) {
        actualiserTempsBlocage();
        return;
    }

    const motDePasse = motDePasseConnexion.value;

    try {

        // Récupérer les informations de sécurité sur le serveur
        const informations = await lireAuth();

        if (informations === null) {

            afficherEcranCreation();
            return;
        }

        if (
            !informations ||
            typeof informations.sel !== "string" ||
            typeof informations.empreinte !== "string"
        ) {
            throw new Error("Données de sécurité invalides.");
        }

        // Recalculer l'empreinte du mot de passe saisi
        const empreinteSaisie = await calculerEmpreinte(
            motDePasse,
            informations.sel
        );

        // Comparer les empreintes
        const correct = comparerEmpreintes(
            empreinteSaisie,
            informations.empreinte
        );

        if (correct) {

            // Réinitialiser les tentatives
            localStorage.removeItem(CLE_TENTATIVES);
            localStorage.removeItem(CLE_BLOCAGE);

            motDePasseConnexion.value = "";

            messageConnexion.textContent = "";

            if (intervalleBlocage !== null) {
                clearInterval(intervalleBlocage);
                intervalleBlocage = null;
            }

            // Dériver la clé de chiffrement à partir du mot de passe
            await preparerCleChiffrement(motDePasse, informations);

            await afficherApplication();

        } else {

            motDePasseConnexion.value = "";

            enregistrerEchec();
        }

    } catch (erreur) {

        console.error("Erreur de connexion :", erreur);

        if (erreur instanceof ErreurServeur) {

            messageConnexion.textContent = messageErreurServeur(erreur);

        } else {

            messageConnexion.textContent =
                "Erreur lors de la vérification du mot de passe.";
        }
    }
});


// ==========================================
// 13. RÉINITIALISER L'APPLICATION
// ==========================================

boutonReinitialiser.addEventListener("click", async function() {

    const confirmation = confirm(
        "ATTENTION !\n\n" +
        "Cette opération va supprimer, sur le serveur, toutes les dépenses " +
        "et le mot de passe, pour TOUS les navigateurs.\n\n" +
        "Il sera impossible de récupérer les données supprimées.\n\n" +
        "Voulez-vous vraiment continuer ?"
    );

    if (!confirmation) {
        return;
    }

    try {

        // Supprimer sur le serveur le compte et les dépenses
        await toutEffacer();

        // Supprimer les compteurs de tentatives de ce navigateur
        localStorage.removeItem(CLE_TENTATIVES);
        localStorage.removeItem(CLE_BLOCAGE);

        // Effacer la clé de la mémoire
        cleChiffrement = null;

        // Arrêter le compteur de blocage
        if (intervalleBlocage !== null) {
            clearInterval(intervalleBlocage);
            intervalleBlocage = null;
        }

        // Recharger la page pour repartir proprement
        window.location.reload();

    } catch (erreur) {

        console.error("Erreur de réinitialisation :", erreur);

        alert("Impossible de réinitialiser les données.");
    }
});


// ==========================================
// 13 bis. VERROUILLER L'APPLICATION
// ==========================================

const boutonVerrouiller = document.getElementById("bouton-verrouiller");

boutonVerrouiller.addEventListener("click", function() {

    // Effacer la clé de la mémoire, puis recharger la page :
    // le mot de passe sera redemandé
    cleChiffrement = null;

    window.location.reload();
});


// ==========================================
// 14. DÉMARRAGE DE L'APPLICATION
// ==========================================

async function demarrerSecurite() {

    if (!verifierWebCrypto()) {
        return;
    }

    try {

        // Le compte est-il déjà créé sur le serveur ?
        const auth = await lireAuth();

        // Première utilisation : créer un mot de passe
        if (auth === null) {

            afficherEcranCreation();

        } else {

            // Utilisation suivante : demander le mot de passe
            afficherEcranConnexion();
        }

    } catch (erreur) {

        console.error("Erreur de démarrage :", erreur);

        afficherErreurServeur(erreur);
    }
}


// ==========================================
// 15. LES DONNÉES DE L'APPLICATION
// ==========================================

// Tableau qui contiendra toutes les dépenses
let depenses = [];

// Dernière catégorie utilisée
let derniereCategorie = "";

// Identifiant de la dépense en cours de modification
let depenseEnModification = null;

// Instance du graphique
let graphiqueDepenses = null;

// Liste des catégories
const categories = [
    "Alimentation",
    "Transport",
    "Communication",
    "Loisirs",
    "Autre"
];

// Correspondance des champs supplémentaires
const champsSupplementaires = {
    "Transport": "Trajet",
    "Alimentation": "Lieu",
    "Communication": "Opérateur"
};


// ==========================================
// 15 bis. STOCKAGE DES DÉPENSES SUR LE SERVEUR
// ==========================================

// Enregistrer les dépenses CHIFFRÉES sur le serveur.
// Renvoie true si tout s'est bien passé, false sinon.
async function sauvegarderDepenses(liste = depenses) {

    try {

        // 1. Vérifier qu'un autre navigateur n'a pas modifié les données
        //    depuis notre dernier chargement (sinon on les écraserait)
        const actuel = await lireDonnees();

        const ivActuel = actuel === null ? null : actuel.iv;

        if (ivActuel !== dernierIv) {

            alert(
                "Les données ont été modifiées depuis un autre navigateur.\n\n" +
                "Votre dernière action n'a PAS été enregistrée. " +
                "La page va se recharger pour afficher la version la plus récente."
            );

            window.location.reload();

            return false;
        }

        // 2. Chiffrer puis envoyer au serveur
        const paquet = await chiffrerTexte(JSON.stringify(liste));

        await ecrireDonnees(paquet);

        dernierIv = paquet.iv;

        return true;

    } catch (erreur) {

        console.error("Erreur lors de la sauvegarde :", erreur);

        if (erreur instanceof ErreurServeur) {

            alert(
                "Impossible d'enregistrer sur le serveur (" + erreur.message + ").\n\n" +
                "Vérifiez que le serveur est lancé. " +
                "Votre dernière action n'a pas été enregistrée."
            );

        } else {

            alert("Impossible de sauvegarder les dépenses.");
        }

        return false;
    }
}


// Charger et déchiffrer les dépenses depuis le serveur.
// En cas d'échec, on lève une erreur (au lieu de renvoyer une liste vide)
// pour ne jamais écraser des données que l'on n'a pas pu lire.
async function chargerDepenses() {

    const contenu = await lireDonnees();

    // Aucune donnée enregistrée
    if (contenu === null) {

        dernierIv = null;

        return [];
    }

    if (
        typeof contenu.iv !== "string" ||
        typeof contenu.donnees !== "string"
    ) {
        throw new Error("Format de données invalide.");
    }

    const texte = await dechiffrerTexte(contenu);

    const liste = JSON.parse(texte);

    if (!Array.isArray(liste)) {
        throw new Error("Format de données invalide.");
    }

    // Mémoriser la version chargée
    dernierIv = contenu.iv;

    return liste;
}


// ==========================================
// 16. INITIALISATION DE L'APPLICATION
// ==========================================

function initialiserApplication() {

    // --------------------------------------
    // RÉCUPÉRATION DES ÉLÉMENTS HTML
    // --------------------------------------

    const formulaire = document.getElementById("form-depense");
    const listeDepenses = document.getElementById("liste-depenses");
    const montantTotal = document.getElementById("montant-total");
    const listeTotaux = document.getElementById("liste-totaux");

    const selectCategorie = document.getElementById("categorie");

    const blocSupplementaire = document.getElementById("champ-supplementaire");
    const labelSupplementaire = document.getElementById("label-supplementaire");
    const valeurSupplementaire = document.getElementById("valeur-supplementaire");

    const champDate = document.getElementById("date");

    const boutonSubmit = document.getElementById("bouton-submit");
    const boutonAnnuler = document.getElementById("bouton-annuler");

    const boutonExportCSV = document.getElementById("bouton-export-csv");

    const filtreMois = document.getElementById("filtre-mois");
    const canvasGraphique = document.getElementById("graphique-depenses");


    // ======================================
    // 18. DATE DU JOUR
    // ======================================

    function dateDuJour() {

        const aujourdHui = new Date();

        const annee = aujourdHui.getFullYear();
        const mois = String(aujourdHui.getMonth() + 1).padStart(2, "0");
        const jour = String(aujourdHui.getDate()).padStart(2, "0");

        return annee + "-" + mois + "-" + jour;
    }


    // ======================================
    // 19. CHAMP SUPPLÉMENTAIRE
    // ======================================

    function afficherChampSupplementaire() {

        const categorieChoisie = selectCategorie.value;

        if (champsSupplementaires[categorieChoisie]) {

            blocSupplementaire.hidden = false;

            labelSupplementaire.textContent =
                champsSupplementaires[categorieChoisie] + " :";

        } else {

            blocSupplementaire.hidden = true;
        }

        valeurSupplementaire.value = "";
    }


    selectCategorie.addEventListener(
        "change",
        afficherChampSupplementaire
    );


    // ======================================
    // 20. RÉINITIALISATION DU FORMULAIRE
    // ======================================

    function reinitialiserFormulaire() {

        formulaire.reset();

        champDate.value = dateDuJour();

        selectCategorie.value = derniereCategorie;

        afficherChampSupplementaire();

        depenseEnModification = null;

        boutonSubmit.textContent = "Ajouter";

        boutonAnnuler.hidden = true;
    }


    // ======================================
    // 21. FILTRER LES DÉPENSES PAR MOIS
    // ======================================

    function getDepensesFiltrees() {

        const moisChoisi = filtreMois.value;

        if (moisChoisi === "tous") {
            return depenses;
        }

        return depenses.filter(function(depense) {
            return depense.date.substring(0, 7) === moisChoisi;
        });
    }


    // ======================================
    // 22. ACTUALISER LA LISTE DES MOIS
    // ======================================

    function actualiserFiltreMois() {

        const moisActuel = filtreMois.value || "tous";

        const moisDisponibles = [
            ...new Set(
                depenses.map(function(depense) {
                    return depense.date.substring(0, 7);
                })
            )
        ];

        moisDisponibles.sort().reverse();

        filtreMois.textContent = "";

        const optionTous = document.createElement("option");

        optionTous.value = "tous";
        optionTous.textContent = "Tous les mois";

        filtreMois.appendChild(optionTous);

        moisDisponibles.forEach(function(mois) {

            const option = document.createElement("option");

            option.value = mois;

            const annee = Number(mois.substring(0, 4));
            const numeroMois = Number(mois.substring(5, 7));

            const date = new Date(annee, numeroMois - 1, 1);

            const nomMois = new Intl.DateTimeFormat("fr-FR", {
                month: "long",
                year: "numeric"
            }).format(date);

            option.textContent =
                nomMois.charAt(0).toUpperCase() + nomMois.slice(1);

            filtreMois.appendChild(option);
        });

        if (moisDisponibles.includes(moisActuel)) {
            filtreMois.value = moisActuel;
        } else {
            filtreMois.value = "tous";
        }
    }


    filtreMois.addEventListener("change", function() {
        actualiserAffichages();
    });


    // ======================================
    // 23. AJOUTER OU MODIFIER UNE DÉPENSE
    // ======================================

    formulaire.addEventListener("submit", async function(event) {

        event.preventDefault();

        const date = champDate.value;
        const montant = Number(document.getElementById("montant").value);
        const categorie = selectCategorie.value;
        const note = document.getElementById("note").value;
        const detail = valeurSupplementaire.value.trim();

        if (!date || date > dateDuJour()) {
            alert("Veuillez choisir une date valide qui ne soit pas dans le futur !");
            return;
        }

        if (!Number.isFinite(montant) || montant <= 0) {
            alert("Veuillez saisir un montant valide.");
            return;
        }

        if (!categories.includes(categorie)) {
            alert("Veuillez choisir une catégorie valide.");
            return;
        }

        if (champsSupplementaires[categorie] && detail === "") {
            alert("Veuillez remplir le champ "
                + champsSupplementaires[categorie] + " !");
            return;
        }

        const nouvelleDepense = {
            date: date,
            montant: montant,
            categorie: categorie,
            detail: detail,
            note: note
        };

        // Copie de la liste pour revenir en arrière si l'enregistrement échoue
        const depensesAvant = [...depenses];

        // Modification
        if (depenseEnModification !== null) {

            const index = depenses.findIndex(function(depense) {
                return depense.id === depenseEnModification;
            });

            if (index === -1) {
                alert("Cette dépense est introuvable.");
                reinitialiserFormulaire();
                return;
            }

            depenses[index] = {
                id: depenseEnModification,
                ...nouvelleDepense
            };

        }

        // Ajout
        else {

            nouvelleDepense.id = Date.now();

            depenses.push(nouvelleDepense);
        }

        const sauvegardeReussie = await sauvegarderDepenses();

        // Échec : on annule le changement en mémoire et on garde le formulaire
        if (!sauvegardeReussie) {
            depenses = depensesAvant;
            return;
        }

        derniereCategorie = categorie;

        reinitialiserFormulaire();

        actualiserFiltreMois();

        actualiserAffichages();
    });


    // ======================================
    // 24. MODIFIER UNE DÉPENSE
    // ======================================

    function modifierDepense(id) {

        const depense = depenses.find(function(d) {
            return d.id === id;
        });

        if (!depense) {
            return;
        }

        champDate.value = depense.date;

        document.getElementById("montant").value = depense.montant;

        selectCategorie.value = depense.categorie;

        document.getElementById("note").value = depense.note;

        afficherChampSupplementaire();

        valeurSupplementaire.value = depense.detail || "";

        depenseEnModification = depense.id;

        boutonSubmit.textContent = "Enregistrer";

        boutonAnnuler.hidden = false;

        formulaire.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });
    }


    // ======================================
    // 25. ANNULER LA MODIFICATION
    // ======================================

    boutonAnnuler.addEventListener("click", function() {
        reinitialiserFormulaire();
    });


    // ======================================
    // 26. AFFICHER LES DÉPENSES
    // ======================================

    function afficherDepenses() {

        const depensesAffichees = getDepensesFiltrees();

        listeDepenses.textContent = "";

        const depensesTriees = [...depensesAffichees].sort(function(a, b) {
            return b.date.localeCompare(a.date) || b.id - a.id;
        });

        depensesTriees.forEach(function(depense) {

            const ligne = document.createElement("tr");

            const celluleDate = document.createElement("td");
            const celluleMontant = document.createElement("td");
            const celluleCategorie = document.createElement("td");
            const celluleDetail = document.createElement("td");
            const celluleNote = document.createElement("td");
            const celluleAction = document.createElement("td");

            celluleAction.classList.add("action-col");

            celluleDate.textContent = depense.date;

            celluleMontant.textContent =
                depense.montant.toLocaleString("fr-FR") + " Ar";

            celluleCategorie.textContent = depense.categorie;
            celluleDetail.textContent = depense.detail || "";
            celluleNote.textContent = depense.note || "";

            // Bouton Modifier
            const boutonModifier = document.createElement("button");

            boutonModifier.type = "button";
            boutonModifier.textContent = "Modifier";

            boutonModifier.addEventListener("click", function() {
                modifierDepense(depense.id);
            });

            // Bouton Supprimer
            const boutonSupprimer = document.createElement("button");

            boutonSupprimer.type = "button";
            boutonSupprimer.textContent = "Supprimer";

            boutonSupprimer.addEventListener("click", async function() {

                const depensesAvant = [...depenses];

                depenses = depenses.filter(function(d) {
                    return d.id !== depense.id;
                });

                const sauvegardeReussie = await sauvegarderDepenses();

                // Échec : on annule la suppression en mémoire
                if (!sauvegardeReussie) {
                    depenses = depensesAvant;
                    return;
                }

                if (depenseEnModification === depense.id) {
                    reinitialiserFormulaire();
                }

                actualiserFiltreMois();

                actualiserAffichages();
            });

            celluleAction.appendChild(boutonModifier);
            celluleAction.appendChild(boutonSupprimer);

            ligne.appendChild(celluleDate);
            ligne.appendChild(celluleMontant);
            ligne.appendChild(celluleCategorie);
            ligne.appendChild(celluleDetail);
            ligne.appendChild(celluleNote);
            ligne.appendChild(celluleAction);

            listeDepenses.appendChild(ligne);
        });
    }


    // ======================================
    // 27. CALCULER LES TOTAUX
    // ======================================

    function calculerTotaux() {

        const depensesAffichees = getDepensesFiltrees();

        const total = depensesAffichees.reduce(function(somme, depense) {
            return somme + Number(depense.montant);
        }, 0);

        montantTotal.textContent = total.toLocaleString("fr-FR");

        listeTotaux.textContent = "";

        categories.forEach(function(categorie) {

            const depensesCategorie = depensesAffichees.filter(function(depense) {
                return depense.categorie === categorie;
            });

            const totalCategorie = depensesCategorie.reduce(function(somme, depense) {
                return somme + Number(depense.montant);
            }, 0);

            const element = document.createElement("li");

            element.textContent = categorie + " : "
                + totalCategorie.toLocaleString("fr-FR") + " Ar";

            listeTotaux.appendChild(element);
        });
    }


    // ======================================
    // 28. AFFICHER LE GRAPHIQUE
    // ======================================

    function afficherGraphique() {

        const depensesAffichees = getDepensesFiltrees();

        const etiquettes = categories;

        const totaux = categories.map(function(categorie) {

            const depensesCategorie = depensesAffichees.filter(function(depense) {
                return depense.categorie === categorie;
            });

            return depensesCategorie.reduce(function(somme, depense) {
                return somme + Number(depense.montant);
            }, 0);
        });

        if (graphiqueDepenses !== null) {
            graphiqueDepenses.destroy();
        }

        graphiqueDepenses = new Chart(canvasGraphique, {

            type: "bar",

            data: {
                labels: etiquettes,

                datasets: [{
                    label: "Dépenses",
                    data: totaux,

                    backgroundColor: [
                        "#4e79a7",
                        "#f28e2b",
                        "#e15759",
                        "#76b7b2",
                        "#59a14f"
                    ],

                    borderWidth: 1
                }]
            },

            options: {

                responsive: true,

                maintainAspectRatio: false,

                plugins: {

                    title: {
                        display: true,
                        text: "Total des dépenses par catégorie",
                        font: {
                            size: 16
                        }
                    },

                    legend: {
                        display: false
                    },

                    tooltip: {
                        callbacks: {
                            label: function(context) {
                                return context.parsed.y.toLocaleString("fr-FR") + " Ar";
                            }
                        }
                    }
                },

                scales: {

                    x: {
                        title: {
                            display: true,
                            text: "Catégorie"
                        }
                    },

                    y: {
                        beginAtZero: true,

                        title: {
                            display: true,
                            text: "Montant (Ar)"
                        },

                        ticks: {
                            callback: function(valeur) {
                                return Number(valeur).toLocaleString("fr-FR");
                            }
                        }
                    }
                }
            }
        });
    }


    // ======================================
    // 29. ACTUALISER LES AFFICHAGES
    // ======================================

    function actualiserAffichages() {

        afficherDepenses();

        calculerTotaux();

        afficherGraphique();
    }


    // ======================================
    // 30. EXPORTER TOUTES LES DÉPENSES EN CSV
    // ======================================

    function protegerValeurCSV(valeur, protegerFormule = false) {

        let texte = String(valeur ?? "");

        if (protegerFormule && /^[\s]*[=+\-@]/.test(texte)) {
            texte = "'" + texte;
        }

        texte = texte.replace(/"/g, '""');

        return `"${texte}"`;
    }


    function exporterCSV() {

        const entetes = [
            "Date",
            "Montant",
            "Catégorie",
            "Note",
            "Détail"
        ];

        // Exporter toutes les dépenses, sans appliquer le filtre
        const lignes = depenses.map(function(depense) {

            return [
                protegerValeurCSV(depense.date),
                protegerValeurCSV(depense.montant),
                protegerValeurCSV(depense.categorie),
                protegerValeurCSV(depense.note, true),
                protegerValeurCSV(depense.detail, true)
            ].join(";");
        });

        const contenuCSV =
            "\uFEFF" +
            entetes.map(function(valeur) {
                return protegerValeurCSV(valeur);
            }).join(";") +
            "\r\n" +
            lignes.join("\r\n");

        const fichier = new Blob(
            [contenuCSV],
            { type: "text/csv;charset=utf-8;" }
        );

        const url = URL.createObjectURL(fichier);

        const lien = document.createElement("a");

        lien.href = url;
        lien.download = `depenses_${dateDuJour()}.csv`;

        document.body.appendChild(lien);

        lien.click();

        document.body.removeChild(lien);

        setTimeout(function() {
            URL.revokeObjectURL(url);
        }, 1000);
    }


    if (boutonExportCSV) {
        boutonExportCSV.addEventListener("click", exporterCSV);
    }


    // ======================================
    // 31. DÉMARRER L'APPLICATION APRÈS CONNEXION
    // ======================================

    champDate.value = dateDuJour();

    champDate.max = dateDuJour();

    blocSupplementaire.hidden = true;

    boutonAnnuler.hidden = true;

    // Les dépenses ont déjà été chargées et déchiffrées
    // par afficherApplication() après la connexion

    // Construire le filtre mensuel
    actualiserFiltreMois();

    // Afficher les dépenses, totaux et graphique
    actualiserAffichages();
}


// ==========================================
// 32. LANCEMENT INITIAL DE LA SÉCURITÉ
// ==========================================

demarrerSecurite();