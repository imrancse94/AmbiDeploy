//! Host metrics via sysinfo, sampled on demand with a short cache so page
//! loads never trigger aggressive polling.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use sysinfo::{CpuRefreshKind, Disks, MemoryRefreshKind, RefreshKind, System};

use ambideploy_dashboard::pages::SystemVm;

struct Cached {
    at: Instant,
    vm: SystemVm,
}

static CACHE: Mutex<Option<Cached>> = Mutex::new(None);
static SYS: Mutex<Option<System>> = Mutex::new(None);

pub fn snapshot() -> SystemVm {
    if let Some(c) = CACHE.lock().unwrap_or_else(|p| p.into_inner()).as_ref()
        && c.at.elapsed() < Duration::from_secs(5)
    {
        return c.vm.clone();
    }
    let mut guard = SYS.lock().unwrap_or_else(|p| p.into_inner());
    if guard.is_none()
        && let Ok(mut s) = System::new_with_specifics(
            RefreshKind::nothing()
                .with_cpu(CpuRefreshKind::nothing().with_usage())
                .with_memory(MemoryRefreshKind::nothing().with_ram()),
        )
    {
        // CPU usage needs two samples.
        s.refresh_cpu_usage();
        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
        *guard = Some(s);
    }
    let (cpu_pct, mem_used, mem_total) = match guard.as_mut() {
        Some(sys) => {
            sys.refresh_cpu_usage();
            sys.refresh_memory();
            (
                sys.global_cpu_usage(),
                sys.used_memory(),
                sys.total_memory(),
            )
        }
        None => (0.0, 0, 0),
    };
    drop(guard);
    let (disk_total, disk_avail) = Disks::new_with_refreshed_list()
        .ok()
        .and_then(|disks| {
            disks
                .iter()
                .find(|d| d.mount_point() == std::path::Path::new("/"))
                .or_else(|| disks.iter().max_by_key(|d| d.total_space()))
                .map(|d| (d.total_space(), d.available_space()))
        })
        .unwrap_or((0, 0));
    let load = System::load_average()
        .map(|l| (l.one, l.five, l.fifteen))
        .unwrap_or((0.0, 0.0, 0.0));
    let vm = SystemVm {
        cpu_pct,
        mem_used,
        mem_total,
        disk_used: disk_total.saturating_sub(disk_avail),
        disk_total,
        load,
        uptime_secs: System::uptime().unwrap_or(0),
    };
    *CACHE.lock().unwrap_or_else(|p| p.into_inner()) = Some(Cached {
        at: Instant::now(),
        vm: vm.clone(),
    });
    vm
}
