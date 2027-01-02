use crate::state::ServiceState;
use chrono::{DateTime, Duration, Local, Timelike, Utc};
use cybershield_common::config::{ScanSchedule, ScheduleFrequency};
use cybershield_common::models::{ScanStatus, Severity};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

const AUTO_UPDATE_STARTUP_DELAY_SECS: u64 = 45;

// The UI collects local wall-clock hours. Persist only last_run in UTC so
// interval jobs remain independent of daylight-saving changes.
fn schedule_due(schedule: &ScanSchedule, now: DateTime<Local>) -> bool {
    if !schedule.enabled {
        return false;
    }
    let period_days = match schedule.frequency {
        ScheduleFrequency::Daily => 1,
        ScheduleFrequency::Weekly => 7,
        ScheduleFrequency::IntervalHours(hours) => {
            let period = Duration::hours(hours.max(1) as i64);
            return schedule.last_run.is_none_or(|last| now.with_timezone(&Utc) - last >= period);
        }
    };
    now.hour() == schedule.hour as u32 && now.minute() == schedule.minute as u32
        && schedule.last_run.is_none_or(|last| {
            (now.date_naive() - last.with_timezone(&Local).date_naive()).num_days() >= period_days
        })
}

pub fn start_scheduler(state: Arc<ServiceState>, running: Arc<AtomicBool>) {
    let sched_state = Arc::clone(&state);
    let sched_running = Arc::clone(&running);
    thread::Builder::new()
        .name("tanox-scheduler".to_string())
        .spawn(move || {
            while sched_running.load(Ordering::SeqCst) {
                thread::sleep(std::time::Duration::from_secs(15));
                if !sched_running.load(Ordering::SeqCst) {
                    break;
                }

                // 1. Lift expired temporary protection pauses (15 min / 1 h)
                sched_state.check_pause_expiration();

                // 2. Evaluate enabled scheduled scans (only if no scan currently running)
                let scan_busy = sched_state
                    .scan_progress
                    .lock()
                    .map(|p| matches!(p.status, ScanStatus::Running | ScanStatus::Paused))
                    .unwrap_or(false);
                if scan_busy {
                    continue;
                }

                let now = Local::now();
                let mut due_job = None;

                if let Ok(mut cfg) = sched_state.config.write() {
                    for sched in &mut cfg.schedules {
                        if schedule_due(sched, now) {
                            sched.last_run = Some(now.with_timezone(&Utc));
                            due_job = Some((sched.scan_type, sched.custom_targets.clone()));
                            let _ = cfg.save_atomic(&sched_state.config_path);
                            break;
                        }
                    }
                }

                if let Some((scan_type, targets)) = due_job {
                    sched_state.start_scan_job(scan_type, targets);
                }
            }
        })
        .ok();

    start_auto_update_loop(state, running);
}

fn sleep_interruptible(running: &AtomicBool, total_secs: u64) -> bool {
    for _ in 0..total_secs {
        if !running.load(Ordering::SeqCst) {
            return false;
        }
        thread::sleep(std::time::Duration::from_secs(1));
    }
    running.load(Ordering::SeqCst)
}

fn run_auto_update_cycle(state: &ServiceState, running: &AtomicBool) {
    let (auto_sigs, auto_app, upd_cfg) = match state.config.read() {
        Ok(cfg) => (
            cfg.auto_update_signatures,
            cfg.auto_check_app_updates,
            cfg.updates.clone(),
        ),
        Err(_) => return,
    };

    if auto_sigs && running.load(Ordering::SeqCst) {
        match state
            .updater
            .update_from_feeds(&upd_cfg, &state.engine.yara, &state.engine.hash_db)
        {
            Ok(st) => {
                if let Some(msg) = st.last_update_result.as_deref() {
                    if msg.contains("succès") {
                        tracing::info!(
                            "Mise à jour automatique des signatures réussie : v{} ({} YARA-X, {} SHA-256)",
                            st.version,
                            st.yara_rules_count,
                            st.hash_signatures_count
                        );
                        state.history.append(
                            "signatures",
                            Severity::Low,
                            &format!(
                                "Mise à jour automatique des signatures : v{} ({} YARA-X, {} SHA-256)",
                                st.version, st.yara_rules_count, st.hash_signatures_count
                            ),
                            None,
                        );
                    } else {
                        tracing::debug!("Auto-update signatures : {}", msg);
                    }
                }
            }
            Err(e) => {
                tracing::debug!("Auto-update signatures ignorée (hors ligne / erreur) : {}", e);
            }
        }
    }

    if auto_app && running.load(Ordering::SeqCst) {
        match state.check_app_update_now() {
            Ok(info) => {
                if info.update_available {
                    tracing::info!(
                        "Nouvelle version Tanox CyberShield disponible : v{} (actuelle v{})",
                        info.latest_version,
                        info.current_version
                    );
                } else {
                    tracing::debug!(
                        "Vérification automatique terminée : Tanox CyberShield v{} est à jour.",
                        info.current_version
                    );
                }
            }
            Err(e) => {
                tracing::debug!(
                    "Vérification automatique de mise à jour applicative ignorée (hors ligne / erreur) : {}",
                    e
                );
            }
        }
    }
}

fn start_auto_update_loop(state: Arc<ServiceState>, running: Arc<AtomicBool>) {
    thread::Builder::new()
        .name("tanox-auto-updater".to_string())
        .spawn(move || {
            // Wait 45 seconds after startup so system/service boot is never slowed down.
            if !sleep_interruptible(&running, AUTO_UPDATE_STARTUP_DELAY_SECS) {
                return;
            }

            while running.load(Ordering::SeqCst) {
                run_auto_update_cycle(&state, &running);

                let cycle_started = Instant::now();
                while running.load(Ordering::SeqCst) {
                    let interval_hours = state
                        .config
                        .read()
                        .map(|c| c.effective_auto_update_interval_hours())
                        .unwrap_or(6);
                    let interval_secs = (interval_hours as u64) * 3600;
                    if cycle_started.elapsed().as_secs() >= interval_secs {
                        break;
                    }
                    thread::sleep(std::time::Duration::from_secs(1));
                }
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use cybershield_common::config::AppConfig;

    #[test]
    fn runs_once_at_the_selected_local_time() {
        let now = Local.with_ymd_and_hms(2026, 1, 21, 12, 0, 0).single().unwrap();
        let mut schedule = AppConfig::default().schedules.remove(0);
        schedule.hour = 12;
        schedule.minute = 0;
        assert!(!schedule_due(&schedule, now));
        schedule.enabled = true;
        assert!(schedule_due(&schedule, now));
        assert!(!schedule_due(&schedule, now + Duration::minutes(1)));
        schedule.last_run = Some(now.with_timezone(&Utc));
        assert!(!schedule_due(&schedule, now + Duration::seconds(15)));
        schedule.frequency = ScheduleFrequency::Weekly;
        assert!(!schedule_due(&schedule, now + Duration::days(6)));
        assert!(schedule_due(&schedule, now + Duration::days(7)));
        schedule.frequency = ScheduleFrequency::IntervalHours(2);
        assert!(!schedule_due(&schedule, now + Duration::minutes(119)));
        assert!(schedule_due(&schedule, now + Duration::hours(2)));
    }

    #[test]
    fn sleep_interruptible_exits_immediately_when_stopped() {
        let running = AtomicBool::new(false);
        assert!(!sleep_interruptible(&running, 45));
    }
}
