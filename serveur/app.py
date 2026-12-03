
from flask import Flask, jsonify, request, send_from_directory
import sqlite3
from pathlib import Path
import re
import json

# Dossiers du projet
DOSSIER_SERVEUR = Path(__file__).parent
DOSSIER_PROJET = DOSSIER_SERVEUR.parent

app = Flask(
    __name__,
    static_folder=str(DOSSIER_PROJET),
    static_url_path="/fichiers"
)

app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024

CHEMIN_BD = DOSSIER_SERVEUR / "carnet.db"


# Connexion à SQLite
def obtenir_connexion():
    connexion = sqlite3.connect(CHEMIN_BD)
    connexion.row_factory = sqlite3.Row
    return connexion


# Création de la base et de la table
def initialiser_base():
    connexion = obtenir_connexion()

    connexion.execute("""
        CREATE TABLE IF NOT EXISTS kv (
            cle TEXT PRIMARY KEY,
            valeur TEXT NOT NULL
        )
    """)

    connexion.commit()
    connexion.close()


# Vérifier que la requête contient du JSON
def recevoir_json():
    if not request.is_json:
        return None

    return request.get_json(silent=True)


# Servir la page principale
@app.route("/")
def accueil():
    return send_from_directory(DOSSIER_PROJET, "index.html")


# Servir les fichiers CSS, JavaScript et les bibliothèques
@app.route("/fichiers/<path:nom_fichier>")
def servir_fichiers(nom_fichier):
    return send_from_directory(DOSSIER_PROJET, nom_fichier)


# GET : Lire le compte
@app.route("/api/auth", methods=["GET"])
def lire_auth():
    connexion = obtenir_connexion()

    resultat = connexion.execute(
        "SELECT valeur FROM kv WHERE cle = ?",
        ("auth",)
    ).fetchone()

    connexion.close()

    if resultat is None:
        return jsonify({"erreur": "Compte introuvable"}), 404

    return jsonify(json.loads(resultat["valeur"]))


# POST : Créer le compte
@app.route("/api/auth", methods=["POST"])
def creer_auth():
    donnees = recevoir_json()

    if not isinstance(donnees, dict):
        return jsonify({"erreur": "JSON invalide"}), 400

    champs = ["sel", "empreinte", "selChiffrement", "iterations"]

    if any(champ not in donnees for champ in champs):
        return jsonify({"erreur": "Informations du compte incomplètes"}), 400

    if not all(
        isinstance(donnees[champ], str) and donnees[champ]
        for champ in champs[:3]
    ):
        return jsonify({"erreur": "Format du compte invalide"}), 400

    if (
        isinstance(donnees["iterations"], bool)
        or not isinstance(donnees["iterations"], int)
        or not 100000 <= donnees["iterations"] <= 1000000
    ):
        return jsonify({"erreur": "Nombre d'itérations invalide"}), 400

    connexion = obtenir_connexion()

    try:
        connexion.execute(
            "INSERT INTO kv (cle, valeur) VALUES (?, ?)",
            ("auth", json.dumps(donnees))
        )
        connexion.commit()

    except sqlite3.IntegrityError:
        connexion.close()
        return jsonify({"erreur": "Un compte existe déjà"}), 409

    connexion.close()

    return jsonify({"message": "Compte créé"}), 201


# PUT : Modifier le compte
@app.route("/api/auth", methods=["PUT"])
def modifier_auth():
    donnees = recevoir_json()

    if not isinstance(donnees, dict):
        return jsonify({"erreur": "JSON invalide"}), 400

    champs = ["sel", "empreinte", "selChiffrement", "iterations"]

    if any(champ not in donnees for champ in champs):
        return jsonify({"erreur": "Informations du compte incomplètes"}), 400

    if not all(
        isinstance(donnees[champ], str) and donnees[champ]
        for champ in champs[:3]
    ):
        return jsonify({"erreur": "Format du compte invalide"}), 400

    if (
        isinstance(donnees["iterations"], bool)
        or not isinstance(donnees["iterations"], int)
        or not 100000 <= donnees["iterations"] <= 1000000
    ):
        return jsonify({"erreur": "Nombre d'itérations invalide"}), 400

    connexion = obtenir_connexion()

    resultat = connexion.execute(
        "UPDATE kv SET valeur = ? WHERE cle = ?",
        (json.dumps(donnees), "auth")
    )

    connexion.commit()
    connexion.close()

    if resultat.rowcount == 0:
        return jsonify({"erreur": "Compte introuvable"}), 404

    return jsonify({"message": "Compte mis à jour"})


# GET : Lire les dépenses chiffrées
@app.route("/api/depenses", methods=["GET"])
def lire_depenses():
    connexion = obtenir_connexion()

    resultat = connexion.execute(
        "SELECT valeur FROM kv WHERE cle = ?",
        ("depenses",)
    ).fetchone()

    connexion.close()

    if resultat is None:
        return jsonify({"erreur": "Dépenses introuvables"}), 404

    return jsonify(json.loads(resultat["valeur"]))


# Vérifier le format hexadécimal
def est_hexadecimal(valeur):
    return (
        isinstance(valeur, str)
        and len(valeur) > 0
        and len(valeur) % 2 == 0
        and re.fullmatch(r"[0-9a-fA-F]+", valeur) is not None
    )


# PUT : Enregistrer les dépenses chiffrées
@app.route("/api/depenses", methods=["PUT"])
def modifier_depenses():
    donnees = recevoir_json()

    if not isinstance(donnees, dict):
        return jsonify({"erreur": "JSON invalide"}), 400

    if "iv" not in donnees or "donnees" not in donnees:
        return jsonify({"erreur": "Paquet chiffré incomplet"}), 400

    if not est_hexadecimal(donnees["iv"]):
        return jsonify({"erreur": "IV invalide"}), 400

    if not est_hexadecimal(donnees["donnees"]):
        return jsonify({"erreur": "Données chiffrées invalides"}), 400

    connexion = obtenir_connexion()

    connexion.execute(
        """
        INSERT INTO kv (cle, valeur)
        VALUES (?, ?)
        ON CONFLICT(cle) DO UPDATE SET valeur = excluded.valeur
        """,
        ("depenses", json.dumps(donnees))
    )

    connexion.commit()
    connexion.close()

    return jsonify({"message": "Dépenses enregistrées"})


# DELETE : Tout réinitialiser
@app.route("/api/reset", methods=["DELETE"])
def reinitialiser():
    connexion = obtenir_connexion()

    connexion.execute("DELETE FROM kv")

    connexion.commit()
    connexion.close()

    return jsonify({"message": "Toutes les données ont été supprimées"})


if __name__ == "__main__":
    initialiser_base()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
