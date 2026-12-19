//! 逐跳路由追踪（Windows）：直接调 `iphlpapi` 的 `IcmpSendEcho`，自己递增 TTL。
//! 没有控制台窗口、没有 GBK 编码问题、**不需要管理员权限**（与系统 ping 同一套免提权 API），
//! 每跳可自定探测次数，给出最快 / 平均往返与丢包率。

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::net::TraceHop;

// ============================================================ Windows 原生实现

mod platform {
    use super::*;

    // iphlpapi 返回的 ICMP 状态码（游标见 ipexport.h）
    const IP_SUCCESS: u32 = 0;
    /// 中间路由回的 TTL 超时，属正常应答
    const IP_TTL_EXPIRED_TRANSIT: u32 = 11013;
    const IP_TTL_EXPIRED_REASSEMBLY: u32 = 11014;

    #[repr(C)]
    struct IpOptionInformation {
        ttl: u8,
        tos: u8,
        flags: u8,
        options_size: u8,
        options_data: *mut u8,
    }

    impl Default for IpOptionInformation {
        fn default() -> Self {
            Self {
                ttl: 0,
                tos: 0,
                flags: 0,
                options_size: 0,
                options_data: std::ptr::null_mut(),
            }
        }
    }

    #[repr(C)]
    struct IcmpEchoReply {
        address: u32,
        status: u32,
        round_trip_time: u32,
        data_size: u16,
        reserved: u16,
        data: *mut u8,
        options: IpOptionInformation,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn IcmpCreateFile() -> isize;
        fn IcmpCloseHandle(handle: isize) -> i32;
        fn IcmpSendEcho(
            handle: isize,
            destination: u32,
            request_data: *const u8,
            request_size: u16,
            request_options: *const IpOptionInformation,
            reply_buffer: *mut u8,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }

    /// 状态码 → 中文备注；正常应答（到达 / TTL 超时）返回空。
    fn status_note(status: u32) -> &'static str {
        match status {
            IP_SUCCESS | IP_TTL_EXPIRED_TRANSIT | IP_TTL_EXPIRED_REASSEMBLY => "",
            11002 => "网络不可达",
            11003 => "主机不可达",
            11004 => "协议不可达",
            11005 => "端口不可达",
            11006 => "资源不足",
            11007 => "选项错误",
            11008 => "硬件错误",
            11009 => "包过大",
            11010 => "请求超时",
            11011 => "请求错误",
            11012 => "路由错误",
            11015 => "参数问题",
            11016 => "源抑制",
            11017 => "选项过大",
            11018 => "目标不可达",
            _ => "探测失败",
        }
    }

    /// 发一次探测，返回（应答方地址、往返毫秒、状态码）。
    fn probe(
        handle: isize,
        dest: u32,
        ttl: u8,
        seq: u16,
        timeout_ms: u32,
    ) -> Option<(Ipv4Addr, f64, u32)> {
        // 载荷带序号，便于对号（Windows 会按它匹配应答）
        let mut payload = [0u8; 40];
        payload[..2].copy_from_slice(&seq.to_ne_bytes());
        payload[2..10].copy_from_slice(b"toolbox!");

        let options = IpOptionInformation {
            ttl,
            ..Default::default()
        };
        let mut buf = [0u8; 1024];
        let n = unsafe {
            IcmpSendEcho(
                handle,
                dest,
                payload.as_ptr(),
                payload.len() as u16,
                &options,
                buf.as_mut_ptr(),
                buf.len() as u32,
                timeout_ms,
            )
        };
        if n == 0 {
            return None;
        }
        // 返回 1 条答复时缓冲区开头就是 icmp_echo_reply
        let reply = unsafe { &*(buf.as_ptr() as *const IcmpEchoReply) };
        // Address 在内存里就是网络序的 4 个字节
        let addr = Ipv4Addr::from(reply.address.to_ne_bytes());
        Some((addr, reply.round_trip_time as f64, reply.status))
    }

    /// 逐跳追踪 IPv4 目标。每跳发 `probes` 次探测，聚合后通过 `emit` 推送当前全部跳数；
    /// `emit` 返回 false 或 `cancel` 置位则提前结束。
    pub fn trace_ipv4<F>(
        target: Ipv4Addr,
        max_hops: u32,
        probes: u32,
        timeout_ms: u32,
        cancel: &AtomicBool,
        mut emit: F,
    ) -> Result<(), String>
    where
        F: FnMut(Vec<TraceHop>) -> bool,
    {
        let handle = unsafe { IcmpCreateFile() };
        if handle == 0 || handle == -1 {
            return Err("创建 ICMP 句柄失败".into());
        }
        let dest = u32::from_ne_bytes(target.octets());
        let mut rows: Vec<TraceHop> = Vec::new();
        let mut aborted = false;

        for hop in 1..=max_hops {
            let mut got = 0u32;
            let mut sum = 0.0f64;
            let mut best: Option<f64> = None;
            let mut addr: Option<Ipv4Addr> = None;
            let mut note = String::new();
            let mut reached = false;

            for seq in 0..probes {
                if cancel.load(Ordering::Relaxed) {
                    aborted = true;
                    break;
                }
                if let Some((a, ms, status)) = probe(handle, dest, hop as u8, seq as u16, timeout_ms)
                {
                    got += 1;
                    sum += ms;
                    best = Some(best.map_or(ms, |b: f64| b.min(ms)));
                    if addr.is_none() {
                        addr = Some(a);
                    }
                    if status == IP_SUCCESS {
                        reached = true;
                    } else {
                        let n = status_note(status);
                        if !n.is_empty() {
                            note = n.to_string();
                        }
                    }
                }
            }

            let loss = if probes == 0 {
                0
            } else {
                ((probes - got) * 100 / probes) as u8
            };
            rows.push(TraceHop {
                hop,
                addr: addr.map(|a| a.to_string()).unwrap_or_default(),
                rtt: best,
                avg: if got > 0 { Some(sum / got as f64) } else { None },
                loss,
                note,
            });

            if !emit(rows.clone()) || aborted || reached {
                break;
            }
        }

        unsafe {
            IcmpCloseHandle(handle);
        }
        Ok(())
    }
}

pub use platform::trace_ipv4;
