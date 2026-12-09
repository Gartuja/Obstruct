#[cfg(target_os = "windows")]
mod imp {
    use std::collections::HashSet;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::ProcessStatus::{
        EmptyWorkingSet, GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
        PROCESS_MEMORY_COUNTERS_EX, PROCESS_MEMORY_COUNTERS_EX2,
    };
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION, PROCESS_POWER_THROTTLING_STATE,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_SET_QUOTA,
        PROCESS_VM_READ, ProcessPowerThrottling, SetProcessInformation,
    };

    fn collect_tree_pids() -> HashSet<u32> {
        let self_pid = std::process::id();
        let mut tree_pids = HashSet::new();
        tree_pids.insert(self_pid);

        unsafe {
            let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                return tree_pids;
            };

            let mut processes: Vec<(u32, u32)> = Vec::new();
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };

            if Process32FirstW(snapshot, &mut entry).is_ok() {
                loop {
                    processes.push((entry.th32ProcessID, entry.th32ParentProcessID));
                    if Process32NextW(snapshot, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snapshot);

            let mut added = true;
            while added {
                added = false;
                for &(pid, ppid) in &processes {
                    if tree_pids.contains(&ppid) && tree_pids.insert(pid) {
                        added = true;
                    }
                }
            }
        }
        tree_pids
    }

    pub fn measure_browser_tree_ram_mb() -> u64 {
        let tree_pids = collect_tree_pids();
        let mut total_bytes: u64 = 0;
        for pid in tree_pids {
            total_bytes = total_bytes.saturating_add(query_process_private_bytes(pid));
        }
        total_bytes / (1024 * 1024)
    }

    pub fn trim_tree_working_sets() {
        for pid in collect_tree_pids() {
            unsafe {
                if let Ok(handle) = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA,
                    false,
                    pid,
                ) {
                    let _ = EmptyWorkingSet(handle);
                    let _ = CloseHandle(handle);
                }
            }
        }
    }

    pub fn trim_excess_working_sets(threshold_mb: u64) {
        let self_pid = std::process::id();
        let threshold_bytes = threshold_mb.saturating_mul(1024 * 1024);
        for pid in collect_tree_pids() {
            if pid != self_pid && query_process_private_bytes(pid) <= threshold_bytes {
                continue;
            }
            unsafe {
                if let Ok(handle) = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA,
                    false,
                    pid,
                ) {
                    let _ = EmptyWorkingSet(handle);
                    let _ = CloseHandle(handle);
                }
            }
        }
    }

    pub fn enable_host_timer_efficiency() {
        unsafe {
            let state = PROCESS_POWER_THROTTLING_STATE {
                Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
                StateMask: PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
            };
            let _ = SetProcessInformation(
                GetCurrentProcess(),
                ProcessPowerThrottling,
                &state as *const _ as *const _,
                std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            );
        }
    }

    pub fn set_tree_eco_qos(enabled: bool) {
        let flags = PROCESS_POWER_THROTTLING_EXECUTION_SPEED
            | PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION;
        let state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: flags,
            StateMask: if enabled { flags } else { 0 },
        };

        for pid in collect_tree_pids() {
            unsafe {
                if let Ok(handle) = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION,
                    false,
                    pid,
                ) {
                    let _ = SetProcessInformation(
                        handle,
                        ProcessPowerThrottling,
                        &state as *const _ as *const _,
                        std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
                    );
                    let _ = CloseHandle(handle);
                }
            }
        }
    }

    pub fn measure_total_system_ram_mb() -> u64 {
        unsafe {
            let mut status = MEMORYSTATUSEX {
                dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
                ..Default::default()
            };
            if GlobalMemoryStatusEx(&mut status).is_ok() {
                return status.ullTotalPhys / (1024 * 1024);
            }
        }
        0
    }

    fn query_process_private_bytes(pid: u32) -> u64 {
        unsafe {
            let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, false, pid)
            else {
                return 0;
            };
            let mut pmc2 = PROCESS_MEMORY_COUNTERS_EX2 {
                cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32,
                ..Default::default()
            };
            let bytes = if GetProcessMemoryInfo(
                handle,
                &mut pmc2 as *mut PROCESS_MEMORY_COUNTERS_EX2 as *mut PROCESS_MEMORY_COUNTERS,
                std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32,
            )
            .is_ok()
            {
                pmc2.PrivateWorkingSetSize as u64
            } else {
                let mut pmc = PROCESS_MEMORY_COUNTERS_EX {
                    cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
                    ..Default::default()
                };
                if GetProcessMemoryInfo(
                    handle,
                    &mut pmc as *mut PROCESS_MEMORY_COUNTERS_EX as *mut PROCESS_MEMORY_COUNTERS,
                    std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
                )
                .is_ok()
                {
                    pmc.WorkingSetSize as u64
                } else {
                    0
                }
            };
            let _ = CloseHandle(handle);
            bytes
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::collections::HashSet;
    use std::fs;

    fn collect_tree_pids() -> HashSet<u32> {
        let self_pid = std::process::id();
        let mut tree_pids = HashSet::new();
        tree_pids.insert(self_pid);

        let mut processes: Vec<(u32, u32)> = Vec::new();
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                    continue;
                };
                if let Ok(stat) = fs::read_to_string(entry.path().join("stat")) {
                    if let Some(rparen) = stat.rfind(')') {
                        let rest = stat[rparen + 1..].split_whitespace().collect::<Vec<_>>();
                        if let Some(ppid) = rest.get(1).and_then(|s| s.parse::<u32>().ok()) {
                            processes.push((pid, ppid));
                        }
                    }
                }
            }
        }

        let mut added = true;
        while added {
            added = false;
            for &(pid, ppid) in &processes {
                if tree_pids.contains(&ppid) && tree_pids.insert(pid) {
                    added = true;
                }
            }
        }
        tree_pids
    }

    fn query_process_private_bytes(pid: u32) -> u64 {
        if let Ok(rollup) = fs::read_to_string(format!("/proc/{pid}/smaps_rollup")) {
            let mut priv_kb: u64 = 0;
            for line in rollup.lines() {
                if let Some(rest) = line
                    .strip_prefix("Private_Clean:")
                    .or_else(|| line.strip_prefix("Private_Dirty:"))
                {
                    if let Some(val) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        priv_kb = priv_kb.saturating_add(val);
                    }
                }
            }
            if priv_kb > 0 {
                return priv_kb * 1024;
            }
        }
        if let Ok(statm) = fs::read_to_string(format!("/proc/{pid}/statm")) {
            if let Some(rss_pages) = statm
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u64>().ok())
            {
                let page_sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE).max(4096) as u64 };
                return rss_pages.saturating_mul(page_sz);
            }
        }
        0
    }

    pub fn measure_browser_tree_ram_mb() -> u64 {
        collect_tree_pids()
            .into_iter()
            .map(query_process_private_bytes)
            .fold(0u64, |acc, b| acc.saturating_add(b))
            / (1024 * 1024)
    }

    pub fn measure_total_system_ram_mb() -> u64 {
        if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
            for line in meminfo.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    if let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        return kb / 1024;
                    }
                }
            }
        }
        0
    }

    pub fn trim_tree_working_sets() {}
    pub fn trim_excess_working_sets(_threshold_mb: u64) {}
    pub fn enable_host_timer_efficiency() {}
    pub fn set_tree_eco_qos(_enabled: bool) {}
}

pub use imp::{
    enable_host_timer_efficiency, measure_browser_tree_ram_mb, measure_total_system_ram_mb,
    set_tree_eco_qos, trim_excess_working_sets, trim_tree_working_sets,
};
