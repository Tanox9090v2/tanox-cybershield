use crate::state::ServiceState;
use chrono::{DateTime, Duration, Local, Timelike, Utc};
use cybershield_common::config::{ScanSchedule, ScheduleFrequency};
use cybershield_common::models::ScanStatus;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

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

                let now = Local::now();
                let mut due_job = None;

                if let Ok(mut cfg) = state.config.write() {
                    for sched in &mut cfg.schedules {
                        if schedule_due(sched, now) {
                            sched.last_run = Some(now.with_timezone(&Utc));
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
}
