pub const LOGO_PNG_BYTES: &[u8] = include_bytes!("../../../assets/logo.png");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    OpenWindow,
    QuickScan,
    QuitUi,
}

#[cfg(windows)]
mod win_tray {
    use super::{TrayAction, LOGO_PNG_BYTES};
    use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, MouseButton, TrayIcon, TrayIconBuilder, TrayIconEvent};

    pub struct SystemTray {
        _tray_icon: TrayIcon,
        id_open: MenuId,
        id_quick_scan: MenuId,
        id_quit: MenuId,
    }

    impl SystemTray {
        pub fn try_create() -> Option<Self> {
            let icon = build_tray_icon()?;

            let item_open = MenuItem::new("Ouvrir Tanox CyberShield", true, None);
            let item_quick_scan = MenuItem::new("Analyse rapide", true, None);
            let item_info = MenuItem::new("Le service reste actif fenêtre fermée", false, None);
            let item_quit = MenuItem::new("Quitter l'interface", true, None);

            let id_open = item_open.id().clone();
            let id_quick_scan = item_quick_scan.id().clone();
            let id_quit = item_quit.id().clone();

            let menu = Menu::new();
            let _ = menu.append(&item_open);
            let _ = menu.append(&item_quick_scan);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&item_info);
            let _ = menu.append(&item_quit);

            let tray = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip("Tanox CyberShield — Ouvrir le tableau de bord")
                .with_icon(icon)
                .build()
                .ok()?;

            Some(Self {
                _tray_icon: tray,
                id_open,
                id_quick_scan,
                id_quit,
            })
        }

        pub fn poll_action(&self) -> Option<TrayAction> {
            if let Ok(event) = MenuEvent::receiver().try_recv() {
                if event.id == self.id_open {
                    return Some(TrayAction::OpenWindow);
                }
                if event.id == self.id_quick_scan {
                    return Some(TrayAction::QuickScan);
                }
                if event.id == self.id_quit {
                    return Some(TrayAction::QuitUi);
                }
            }

            if let Ok(event) = TrayIconEvent::receiver().try_recv() {
                match event {
                    TrayIconEvent::DoubleClick {
                        button: MouseButton::Left,
                        ..
                    }
                    | TrayIconEvent::Click {
                        button: MouseButton::Left,
                        ..
                    } => {
                        return Some(TrayAction::OpenWindow);
                    }
                    _ => {}
                }
            }

            None
        }
    }

    fn build_tray_icon() -> Option<Icon> {
        let img = image::load_from_memory(LOGO_PNG_BYTES).ok()?;
        let resized = img.resize_exact(32, 32, image::imageops::FilterType::Lanczos3);
        let rgba = resized.into_rgba8();
        let (w, h) = rgba.dimensions();
        Icon::from_rgba(rgba.into_raw(), w, h).ok()
    }
}

#[cfg(not(windows))]
mod unix_tray {
    use super::TrayAction;

    pub struct SystemTray;

    impl SystemTray {
        pub fn try_create() -> Option<Self> {
            None
        }

        pub fn poll_action(&self) -> Option<TrayAction> {
            None
        }
    }
}

#[cfg(windows)]
pub use win_tray::SystemTray;
#[cfg(not(windows))]
pub use unix_tray::SystemTray;

pub fn load_window_icon() -> Option<egui::IconData> {
    let img = image::load_from_memory(LOGO_PNG_BYTES).ok()?;
    let resized = img.resize_exact(64, 64, image::imageops::FilterType::Lanczos3);
    let rgba = resized.into_rgba8();
    let (width, height) = rgba.dimensions();
    Some(egui::IconData {
        rgba: rgba.into_raw(),
        width,
        height,
    })
}
