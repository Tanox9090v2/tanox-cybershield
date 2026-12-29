use crate::state::ServiceState;
use chrono::{Duration, Timelike, Utc};
use cybershield_common::config::ScheduleFrequency;
use cybershield_common::models::ScanStatus;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

pub fn start_scheduler(state: Arc<ServiceState>, running: Arc<AtomicBool>) {
    thread::Builder::new()
        .name("tanox-scheduler".to_string())
        .spawn(move || {
            while running.load(Ordering::SeqCst) {
                thread::sleep(std::time::Duration::from_secs(15));
                if !running.load(Ordering::SeqCst) {
                    break;
                }

                // 1. Lift expired temporary protection pauses (15 min / 1 h)
                state.check_pause_expiration();

                // 2. Evaluate enabled scheduled scans (only if no scan currently running)
                let scan_busy = state
                    .scan_progress
                    .lock()
                    .map(|p| matches!(p.status, ScanStatus::Running | ScanStatus::Paused))
                    .unwrap_or(false);
                if scan_busy {
                    continue;
                }

                let now = Utc::now();
                let mut due_job = None;

                if let Ok(mut cfg) = state.config.write() {
                    for sched in &mut cfg.schedules {
                        if !sched.enabled {
                            continue;
                        }
                        let is_due = match sched.frequency {
                            ScheduleFrequency::Daily => {
                                let time_match = now.hour() as u8 == sched.hour
                                    && now.minute() as u8 == sched.minute;
                                let not_ran_recently = sched
                                    .last_run
                                    .map(|lr| now - lr > Duration::hours(20))
                                    .unwrap_or(true);
                                time_match && not_ran_recently
                            }
                            ScheduleFrequency::Weekly => {
                                let time_match = now.hour() as u8 == sched.hour
                                    && now.minute() as u8 == sched.minute;
                                let not_ran_recently = sched
                                    .last_run
                                    .map(|lr| now - lr > Duration::days(6))
                                    .unwrap_or(true);
                                time_match && not_ran_recently
                            }
                            ScheduleFrequency::IntervalHours(hours) => {
                                let interval = Duration::hours(hours.max(1) as i64);
                                sched
                                    .last_run
                                    .map(|lr| now - lr >= interval)
                                    .unwrap_or(true)
                            }
                        };

                        if is_due {
                            sched.last_run = Some(now);
                            due_job = Some((sched.scan_type, sched.custom_targets.clone()));
                            let _ = cfg.save_atomic(&state.config_path);
                            break;
                        }
                    }
                }

                if let Some((scan_type, targets)) = due_job {
                    state.start_scan_job(scan_type, targets);
                }
            }
        })
        .ok();
}
