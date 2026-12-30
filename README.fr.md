# Tanox CyberShield

**Langue :** [English](README.md) | **Français**

Antivirus **autonome, 100 % hors ligne et open source pour Windows 10/11, Linux et macOS**, écrit en Rust, avec **aide par IA facultative (désactivée par défaut)**.

Les binaires précompilés pour **Windows 10/11 (x64)**, **Linux (x64 & ARM64)** et **macOS (Apple Silicon arm64 & Intel x64)** sont disponibles dans les [Releases GitHub](https://github.com/Tanox9090v2/tanox-cybershield/releases).

### Installation rapide (`curl` / PowerShell — vérification SHA-256 automatique)

- **Linux (x64 & ARM64) & macOS (arm64 & x64) :**
  ```bash
  curl -fsSL https://github.com/Tanox9090v2/tanox-cybershield/releases/latest/download/install.sh | bash
  ```
- **Windows 10 / 11 (x64 — PowerShell) :**
  ```powershell
  irm https://github.com/Tanox9090v2/tanox-cybershield/releases/latest/download/install.ps1 | iex
  ```

Tanox CyberShield ne dépend d'aucun serveur tiers, d'aucun compte utilisateur, d'aucune télémétrie et d'aucune clé distante pour protéger votre ordinateur.

---

## Fonctionnalités principales

- **Architecture séparée Service + Interface** :
  - `tanox-cybershield-svc.exe` : service Windows en arrière-plan qui protège même fenêtre fermée.
  - `TanoxCyberShield.exe` : interface native légère en Rust (`eframe`/`egui`) avec icône de zone de notification et support du clic droit Explorateur (`--scan <chemin>`).
  - Communication locale via Named Pipe Windows (`\\.\pipe\TanoxCyberShieldSvc`) avec rejet des clients distants (`PIPE_REJECT_REMOTE_CLIENTS`) et contrôle d'élévation administrateur (`TokenElevation` + `BUILTIN_ADMINISTRATORS`) pour toute action sensible (désactivation/pause, exclusions, restauration/suppression de quarantaine, réglages).
- **Moteur d'analyse hors ligne** :
  - Règles **YARA-X** embarquées (scripts malveillants, anomalies PE, macros Office, indicateurs rançongiciel, test EICAR).
  - Base d'empreintes **SHA-256** en streaming.
  - Analyse des exécutables **PE32/PE64** (sections RWX, combinaisons d'imports critiques, double extension, exécutables déguisés) avec vérification de signature **Authenticode (`WinVerifyTrust`)** pour éviter les faux positifs sur les fichiers légitimes Windows.
  - Inspection des scripts (`.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.hta`, `.wsf`) et macros Office (OOXML `vbaProject.bin` / OLE2).
  - Analyse sécurisée des archives `.zip` / `.tar.gz` avec garde-fous anti-bombe zip (profondeur, ratio de compression, volume décompressé, nombre d'entrées) et blocage des traversées de chemin (`..`).
  - Moteur complémentaire **ClamAV** optionnel via processus externe CLI (`clamscan` / `clamdscan`), respectant la licence GPL v2 sans liaison directe.
- **Analyses & Protection en temps réel** :
  - Analyses rapide, complète, personnalisée, clé USB et clic droit Explorateur, avec **Pause / Reprise / Arrêt** et **planification**.
  - Surveillance en temps réel des dossiers **Téléchargements**, **Bureau**, **Temp**, **Démarrage**, de l'insertion de **clés USB** et des **nouveaux processus lancés**.
- **Détection comportementale** :
  - Modification massive de fichiers (comportement de type rançongiciel).
  - Ajout au démarrage Windows (`Run` / `RunOnce`).
  - Lancement de PowerShell caché ou obfusqué.
  - Création de nouvelles tâches planifiées.
- **Quarantaine chiffrée AES-256-GCM (crash-safe)** :
  - Chiffrement authentifié **AES-256-GCM** avec clé maître protégée par **Windows DPAPI**.
  - Journal atomique 2 phases (WAL) : aucune perte de fichier en cas d'arrêt brutal pendant la mise en quarantaine.
  - Restauration exacte à l'emplacement d'origine et suppression uniquement après confirmation explicite. **Aucune suppression automatique.**
- **Contrôle & Confort** :
  - Interrupteurs séparés (Temps réel, Comportements, Réseau/Web local, IA).
  - Pause de **15 minutes**, **1 heure** ou **jusqu'au redémarrage** avec confirmation administrateur (UAC) et bandeau d'état très visible.
  - Exclusions (chemins, extensions, SHA-256), historique, mode jeu discret, export de rapports HTML et JSON.
  - Désinstallation complète sans laisser ni service, ni tâche, ni clé de registre.
- **Mises à jour des signatures hors ligne-first** :
  - Une base de départ est livrée avec l'installateur.
  - Quand Internet est disponible, les mises à jour proviennent uniquement de sources publiques officielles vérifiées (ex. Abuse.ch MalwareBazaar CC0), validées et compilées en zone tampon avant bascule atomique, avec **retour arrière automatique** en cas de base invalide.

---

## IA facultative (désactivée au départ)

- Désactivée par défaut : sans l'IA, toutes les protections et analyses fonctionnent à l'identique.
- Compatible avec **Ollama** (`http://127.0.0.1:11434`), **LM Studio** (`http://127.0.0.1:1234/v1`) ou toute **API compatible OpenAI** (locale ou en ligne).
- Détection automatique des serveurs locaux, liste des modèles, bouton « Tester », délai strict (timeout configurable, 15 s par défaut).
- Clé API chiffrée localement avec **Windows DPAPI** (jamais stockée en clair).
- **Garde-fous stricts** :
  - L'IA explique une alerte en mots simples et donne un avis consultatif uniquement.
  - Elle ne supprime rien, n'exécute rien, ne modifie aucun réglage et ne peut jamais déclarer un fichier sain contre l'avis du moteur.
  - Défense contre l'injection de prompt dans les données de fichiers analysés et validation stricte du format JSON de sortie.
  - Pour toute API en ligne, l'interface affiche l'aperçu exact des données avant envoi et exige un accord explicite. Par défaut, seules les métadonnées techniques (empreinte, règles déclenchées, imports) sont transmises — jamais le fichier entier — et le nom d'utilisateur Windows est masqué (`<USER>`).

---

## Limites connues (dites honnêtement)

1. **Pas de pilote noyau signé par Microsoft** : bloquer l'ouverture d'un fichier avant son exécution au niveau du noyau Windows requiert un pilote minifilter signé EV / WHQL. Tanox CyberShield n'installe aucun pilote non signé et n'active jamais le mode test Windows. Sa protection temps réel agit dès la création ou modification de fichiers et sur les comportements suspects.
2. **Complément et non remplacement** : Tanox CyberShield ne se déclare pas auprès du Centre de sécurité Windows (WSC) et ne désactive ni Microsoft Defender ni aucun autre antivirus (ESET, etc.). Il fonctionne en complément léger, sans conflit.
3. **Aucune certification de laboratoire indépendant** : le projet est open source et transparent sur ses capacités et limites.

---

## Compilation depuis les sources

### Prérequis
- Windows 10 ou Windows 11 (x64)
- Rust stable (`rustc` / `cargo`, cible `x86_64-pc-windows-msvc`)
- Visual Studio Build Tools (linker MSVC)

### Commandes

```powershell
# Lancer les tests unitaires
cargo test --workspace

# Compiler les binaires en mode release
cargo build --release --workspace
```

Les binaires générés se trouvent dans `target\release\` :
- `tanox-cybershield-svc.exe` (service Windows)
- `TanoxCyberShield.exe` (interface native)
- `TanoxCyberShield-Setup.exe` (installateur et désinstallateur)

---

## Confidentialité & Licences

- **Zéro télémétrie**, zéro compte, zéro serveur propriétaire requis.
- Licence du projet : **MIT** (voir [LICENSE](LICENSE)).
- Licences des sources de signatures et composants tiers : voir [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
