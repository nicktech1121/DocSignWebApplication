# DocSign Web — site de signature (employés) et de vérification (public)

Modèle choisi : **une clé unique au nom de l'organisation**, conservée sur le serveur. Seuls les employés connectés
(mot de passe + application d'authentification) peuvent signer. Tout le monde peut **vérifier** un document, sans compte.
Le journal interne note quel employé a déclenché chaque signature ; cette information **n'apparaît pas** dans le document.

## 1. Ce qui est testé, et ce qui ne l'est pas (à lire d'abord)

| Partie | État |
|---|---|
| Cœur cryptographique (`com.docsign`) : signature PDF, vérification stricte, signature détachée | **Testé** : 35 tests automatiques, dont des attaques (contenu ajouté après signature, octets ajoutés, fichier corrompu, mauvais signataire, certificat expiré, clé faible, fichiers aléatoires). |
| Règles métier (`com.docsign.web.domain`) : comptes, double authentification (vecteurs RFC 6238), blocage des tentatives, rejeu de code, registre, révocation | **Testé** avec les mêmes 35 tests. |
| Couche Spring (`config`, `persistence`, `web`) et pages Thymeleaf |  Contrôle réalisé : syntaxe Java vérifiée, aucun appel erroné vers les classes testées. Attendez-vous à quelques corrections au premier lancement (noms d'API Spring Security 7 / Boot 4, syntaxe d'un modèle).  |
| Compatibilité Adobe Reader | **Non testée.** Le PDF est signé au format standard (`adbe.pkcs7.detached`), vérifié avec BouncyCastle, mais pas ouvert dans Adobe. |

**Défaut trouvé dans DocSign 1.4 (Swing)** : sa vérification de PDF acceptait un document modifié après la signature.
Voir `FAILLE-VERIFICATION-DocSign-1.4.md`. La version web contient la correction (`PdfVerification`).

## 2. Contenu du dossier

```
src/main/java/com/docsign/            cœur cryptographique (repris de DocSign 1.4, refait pour travailler en mémoire)
    DocSignCore.java                    seule porte d'entrée publique du cœur
    PdfSigning.java / PdfVerification   signature PDF / vérification stricte
src/main/java/com/docsign/web/domain/  règles métier SANS Spring (testées)
src/main/java/com/docsign/web/config/  configuration Spring et sécurité
src/main/java/com/docsign/web/persistence/  base de données (postgres)
src/main/java/com/docsign/web/web/     pages (contrôleurs)
src/main/resources/                    modèles Thymeleaf, CSS, application*.properties
src/test/java/                         WebCoreTests (35 tests)
scripts/                               creer-cle-organisation.bat, lancer-dev.bat
```

## 3. Mise en place sous Windows 10

**La fusion avec le squelette Spring Initializr est déjà faite dans ce dossier** : mes fichiers sont copiés, la classe de
démarrage et la classe de test générées par Initializr sont supprimées, `pom.xml` est complété, et `.gitignore` interdit
d'enregistrer la clé privée (`dev-data/`, `*.p12`).

Changements apportés au `pom.xml` du squelette :
- **ajout de `spring-boot-starter-webmvc` (Spring Web)** : absent du squelette fourni, mais indispensable pour servir les pages.
  Si Maven ne trouve pas cet artefact, régénérez le squelette sur start.spring.io en cochant **Spring Web** et reportez
  uniquement cette dépendance ;
- ajout de BouncyCastle (3 jars), PDFBox (sans `commons-logging`, Spring fournit le sien) ;
- ajout du plugin qui lance les tests du cœur pendant `mvnw.cmd test`.

**Prérequis** : **JDK 25** (le squelette fixe `<java.version>25</java.version>` ; si vous n'avez que le JDK 21, changez cette
ligne en `21`), Eclipse avec Spring Tools (ou autre IDE), Internet pour télécharger les bibliothèques.

1. **Importer** : Eclipse → *File → Import → Maven → Existing Maven Projects* → dossier `docsign-web`.
2. **Créer la clé de l'organisation** (une seule fois), depuis le dossier du projet :
   `scripts\creer-cle-organisation.bat "Nom de votre organisation" 5`
   `keytool` demande lui-même le mot de passe. Sauvegardez `dev-data\org.p12` **hors ligne** : sans lui, plus aucune
   signature possible ; entre de mauvaises mains, quelqu'un peut signer à votre nom. Ne le mettez jamais dans Git.
3. **Lancer les tests** : `mvnw.cmd test` → vous devez voir `Result: 35 passed, 0 failed`.
4. **Lancer le site** : `scripts\lancer-dev.bat`, puis ouvrir http://localhost:8080 .
   Le script demande le mot de passe de la clé et un mot de passe temporaire pour le premier administrateur.
5. **Premier parcours** : *Espace employés* → identifiant `admin` + mot de passe temporaire → choisir un vrai mot de
   passe → scanner le QR code avec l'application d'authentification → *Comptes* : créer un employé (le mot de passe
   temporaire est affiché une seule fois) → l'employé se connecte, configure son 2FA, puis signe un PDF →
   page *Vérifier un document* (déconnecté) : déposer le PDF signé → bandeau vert.
   Puis essayez de modifier le PDF signé : le site doit refuser.

En mode `dev`, la base est en mémoire : tout disparaît à l'arrêt. Pour garder les données, passez en `prod` (PostgreSQL).

## 4. Variables d'environnement

| Variable | Rôle | Obligatoire |
|---|---|---|
| `DOCSIGN_KEYSTORE_PATH` | chemin du fichier `.p12` de l'organisation | oui |
| `DOCSIGN_KEYSTORE_PASSWORD` | mot de passe du `.p12` | oui |
| `DOCSIGN_KEYSTORE_ALIAS` | alias, si le fichier contient plusieurs clés | non |
| `DOCSIGN_DATA_KEY` | 32 octets aléatoires en Base64 : chiffre les secrets 2FA en base | **oui en production** |
| `DOCSIGN_ORGANISATION_NAME` | nom affiché sur le site | non |
| `DOCSIGN_BOOTSTRAP_ADMIN_USERNAME` / `_PASSWORD` | premier administrateur, créé seulement si la base est vide ; le mot de passe est temporaire (24 h) ; retirez la variable ensuite | au premier démarrage |
| `DB_URL`, `DB_USER`, `DB_PASSWORD` | PostgreSQL (profil `prod`) | en production |

Générer `DOCSIGN_DATA_KEY` : PowerShell → `[Convert]::ToBase64String((1..32 | % { Get-Random -Max 256 }))`
(suffisant pour un test ; en production, utilisez un générateur cryptographique, par exemple `openssl rand -base64 32`).

## 5. Mise en production (liste de contrôle)

- Un serveur Linux à jour, un nom de domaine, **HTTPS obligatoire** (Caddy ou Nginx + Let's Encrypt) devant l'application ;
  l'application n'écoute que sur 127.0.0.1 (`server.address`) et le proxy transmet l'adresse du client.
- PostgreSQL avec un compte dédié ; **sauvegardes chiffrées** de la base et de la clé `.p12` (séparées).
- Profil `prod` (`SPRING_PROFILES_ACTIVE=prod`) ; secrets dans des variables d'environnement ou un coffre, jamais dans
  le dépôt. Fichier `.p12` en lecture seule pour le seul compte du service.
- Limitation de débit supplémentaire au niveau du proxy (`limit_req` Nginx) ; pare-feu ; mises à jour régulières
  (Java, Spring Boot, BouncyCastle, PDFBox) ; surveiller les journaux d'application.
- Remplacer `spring.jpa.hibernate.ddl-auto=update` par des migrations (Flyway) avant de gérer des données précieuses.
- Plan de **renouvellement du certificat** avant son expiration (alerte dans les journaux à 60 jours). Les anciens
  certificats se déclarent dans `docsign.extra-trusted-certificates` pour que les anciens documents restent vérifiables.
- Plan en cas de **fuite de la clé** : révoquer, créer une nouvelle clé, publier la nouvelle empreinte, prévenir.
- Vérifier le droit applicable aux données personnelles (comptes employés, journal) et définir une durée de conservation.

## 6. Choix de conception et limites connues

- **Vérification = signature + registre.** Vert : signature valide **et** document inscrit au registre, non révoqué.
  Orange : signature valide mais absente du registre (signé hors du site). Rouge : modifié, révoqué, autre signataire.
- **Date de contrôle du certificat** : l'heure inscrite au registre (écrite par le serveur) est utilisée, pas l'heure
  déclarée dans le fichier. Un document hors registre est contrôlé à la date du jour.
- **Pas d'horodatage externe (RFC 3161)** dans la version web : la preuve de date repose sur le registre du serveur.
- **Certificat auto-signé** : Adobe Reader affichera « identité inconnue » tant que le certificat n'est pas installé chez
  le lecteur. Pour une confiance automatique, il faut un certificat de signature de documents émis par une autorité
  reconnue (payant). Le site de vérification reste la référence.
- **Clé sur le serveur** : si le serveur est compromis, la clé l'est aussi. Pour un niveau supérieur : module matériel
  (HSM) ou service de gestion de clés ; à envisager dès que les enjeux le justifient.
- **Double authentification** : codes à usage unique non rejouables ; pas de codes de secours (un administrateur
  réinitialise l'accès). Blocage des tentatives **en mémoire** : une seule instance de l'application, remis à zéro au
  redémarrage.
- Pas encore : réinitialisation de mot de passe par e-mail, journal des connexions, tampon visible ou QR code dans le PDF,
  pagination du journal (200 dernières lignes), signatures multiples sur un même PDF.
- Le fichier envoyé pour signature ou vérification reste **en mémoire** (jamais écrit sur le disque, jamais conservé).
  Taille maximale : 20 Mo (`docsign.max-upload-mb`).
