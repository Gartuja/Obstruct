use std::collections::HashSet;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{
    EmptyWorkingSet, GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
    PROCESS_MEMORY_COUNTERS_EX2,
};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
    PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
    PROCESS_POWER_THROTTLING_STATE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION,
    PROCESS_SET_QUOTA, PROCESS_VM_READ, ProcessPowerThrottling, SetProcessInformation,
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

/// Measures private committed RAM (in MB) across Obstruct and its WebView2 child processes.
pub fn measure_browser_tree_ram_mb() -> u64 {
    let tree_pids = collect_tree_pids();
    let mut total_bytes: u64 = 0;
    for pid in tree_pids {
        total_bytes = total_bytes.saturating_add(query_process_private_bytes(pid));
    }
    total_bytes / (1024 * 1024)
}

/// Trims unused working-set pages across Obstruct and its child WebView2 processes.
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

/// Enables low-timer-resolution power throttling on the idle event-driven host process.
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

/// Toggles Windows Efficiency Mode (EcoQoS) across the browser process tree (e.g., when minimized).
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

/// Measures total physical system RAM installed on the machine (in MB).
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
