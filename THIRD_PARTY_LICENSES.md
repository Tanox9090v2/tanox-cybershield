# Third-Party Licenses & Signature Sources / Licences tierces et sources de signatures

**English** | **Français**

Tanox CyberShield is released under the **MIT License** (see [LICENSE](LICENSE)).
All bundled and optional online signature sources and dependencies have verified compatible licenses:

Tanox CyberShield est publié sous licence **MIT** (voir [LICENSE](LICENSE)).
Toutes les sources de détection intégrées ou prises en charge pour les mises à jour publiques ont été vérifiées :

---

## 1. Signature & Rule Sources / Sources de signatures et règles

| Source | Purpose / Usage | Verified License / Licence vérifiée | Notes / Remarques |
|---|---|---|---|
| **Tanox CyberShield Bundled Rules** (`rules/yara/*.yar`) | Local YARA-X rules (EICAR hash, malicious scripts, PE anomalies, Office macros, ransomware indicators) | **MIT** | Authored specifically for this project and bundled in the installer. / Écrites pour ce projet et embarquées dans l'installateur. |
| **Abuse.ch — MalwareBazaar (Recent SHA-256)** (`https://bazaar.abuse.ch/export/txt/sha256/recent/`) | Optional online SHA-256 hash database updates / Mise à jour optionnelle d'empreintes SHA-256 | **CC0 1.0 Universal (Public Domain)** | No redistribution restrictions. / Aucune restriction de redistribution. |
| **YARA-X** (`yara-x` by VirusTotal) | Pure-Rust YARA rule engine / Moteur YARA-X en Rust pur | **BSD-3-Clause** | Compatible with MIT. / Compatible avec la licence MIT. |
| **ClamAV** (optional, **not bundled / non embarqué**) | Optional secondary scanner invoked strictly as an external CLI subprocess (`clamscan` / `clamdscan`) if installed by the user | **GPL v2** | Zero static or dynamic linking with libclamav: separate process boundary strictly respects GPL v2. / Aucune liaison avec libclamav : sous-processus CLI séparé respectant la GPL v2. |

## 2. Core Rust Dependencies / Principales bibliothèques Rust

- `yara-x`: BSD-3-Clause
- `eframe` / `egui`: MIT OR Apache-2.0
- `windows-sys` / `windows-service`: MIT OR Apache-2.0
- `aes-gcm` / `sha2` / `rand`: MIT OR Apache-2.0
- `goblin`: MIT
- `zip`: MIT
- `notify`: CC0-1.0 / Artistic-2.0
- `sysinfo`: MIT
- `reqwest` / `serde` / `serde_json` / `rayon` / `chrono` / `uuid`: MIT OR Apache-2.0
- `tray-icon` / `rfd`: MIT OR Apache-2.0
