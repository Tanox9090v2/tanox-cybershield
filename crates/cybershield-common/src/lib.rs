pub mod config;
pub mod dpapi;
pub mod ipc;
pub mod models;
pub mod sanitize;

pub const APP_NAME: &str = "Tanox CyberShield";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SERVICE_NAME: &str = "TanoxCyberShieldSvc";
pub const SERVICE_DISPLAY_NAME: &str = "Tanox CyberShield Protection Service";
#[cfg(windows)]
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\TanoxCyberShieldSvc";
#[cfg(not(windows))]
pub const DEFAULT_PIPE_NAME: &str = "/tmp/tanox-cybershield-svc.sock";

/// Honest disclosure shown in UI, README, and reports.
pub const HONEST_LIMITATIONS_FR: &str = "Limites techniques importantes : Tanox CyberShield fonctionne sans pilote noyau (minifilter / EndpointSecurity / fanotify privilégié). Il ne bloque pas un fichier avant son ouverture au niveau du noyau : sa protection temps réel analyse dès la création ou modification de fichiers et surveille les comportements suspects. Il vient en complément de Microsoft Defender ou de votre antivirus principal, sans jamais les désactiver.";
