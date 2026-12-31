#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod ipc_client;
mod state;
mod theme;
mod tray;
mod views;

use app::CyberShieldApp;
use cybershield_common::{APP_NAME, DEFAULT_PIPE_NAME};
use std::sync::Arc;

struct CliArgs {
    pipe_name: String,
    scan_path: Option<String>,
    elevated_ipc_nonce: Option<String>,
    elevated_req_sha256: Option<String>,
    minimized: bool,
}

fn parse_cli_args() -> CliArgs {
    let mut pipe_name = DEFAULT_PIPE_NAME.to_string();
    let mut scan_path: Option<String> = None;
    let mut elevated_ipc_nonce: Option<String> = None;
    let mut elevated_req_sha256: Option<String> = None;
    let mut minimized = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--minimized" {
            minimized = true;
        } else if arg == "--pipe-name" {
            if let Some(v) = args.next() {
                pipe_name = ipc_client::normalize_pipe_name(&v);
            }
        } else if let Some(v) = arg.strip_prefix("--pipe-name=") {
            pipe_name = ipc_client::normalize_pipe_name(v);
        } else if arg == "--scan" {
            if let Some(v) = args.next() {
                scan_path = Some(v);
            }
        } else if let Some(v) = arg.strip_prefix("--scan=") {
            scan_path = Some(v.to_string());
        } else if arg == "--elevated-ipc" {
            if let Some(v) = args.next() {
                elevated_ipc_nonce = Some(v.to_owned());
            }
        } else if let Some(v) = arg.strip_prefix("--elevated-ipc=") {
            elevated_ipc_nonce = Some(v.to_owned());
        } else if arg == "--req-sha256" {
            if let Some(v) = args.next() {
                elevated_req_sha256 = Some(v);
            }
        } else if let Some(v) = arg.strip_prefix("--req-sha256=") {
            elevated_req_sha256 = Some(v.to_string());
        }
    }

    CliArgs {
        pipe_name,
        scan_path,
        elevated_ipc_nonce,
        elevated_req_sha256,
        minimized,
    }
}

fn main() -> eframe::Result<()> {
    let cli = parse_cli_args();

    // Silent elevated helper mode triggered via Windows UAC ("runas") for a single privileged IPC command.
    if let Some(nonce) = cli.elevated_ipc_nonce {
        let code = ipc_client::run_elevated_ipc_mode(&nonce, cli.elevated_req_sha256.as_deref());
        std::process::exit(code);
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_title(APP_NAME)
        .with_inner_size([1200.0, 780.0])
        .with_min_inner_size([920.0, 620.0])
        .with_visible(!cli.minimized || !cfg!(windows));

    if let Some(icon) = tray::load_window_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let native_options = eframe::NativeOptions {
        viewport,
        #[cfg(windows)]
        renderer: eframe::Renderer::Wgpu,
        ..Default::default()
    };

    let pipe_name = cli.pipe_name;
    let scan_path = cli.scan_path;

    eframe::run_native(
        APP_NAME,
        native_options,
        Box::new(move |cc| Ok(Box::new(CyberShieldApp::new(cc, pipe_name, scan_path)))),
    )
}
