//! pcap / pcapng 抓包地址改写引擎（移植自 pcap-rw 0.3.0，纯 std，零第三方依赖）。
//!
//! * `capture`  读写经典 pcap（大小端 / 微秒 / 纳秒）与 pcapng（EPB / PB / SPB），未知块原样保留
//! * `link`     链路层解析：Ethernet、802.1Q、QinQ、Linux SLL / SLL2、RAW IP、Null
//! * `checksum` IPv4 头校验和 / TCP / UDP 校验和（含 IPv6 伪首部）
//! * `rewrite`  地址映射、载荷文本替换与同流 seq/ack 平移
//! * `verify`   写后回读校验（校验和 + 旧地址残留）
//! * `analyze`  端点、协议与分片 / 截断统计

// 引擎按原样移植，保留完整 API（部分入口留给 CLI / 后续扩展）
#[allow(dead_code)]
pub mod analyze;
#[allow(dead_code)]
pub mod capture;
#[allow(dead_code)]
pub mod checksum;
#[allow(dead_code)]
pub mod link;
#[allow(dead_code)]
pub mod rewrite;
#[allow(dead_code)]
pub mod verify;

use std::path::{Path, PathBuf};

use rewrite::Mapping;

/// 输出文件命名策略。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Naming {
    /// 文件名里的旧 IP 换成新 IP（没变就追加 `_new`）
    Replace,
    /// 一律追加 `_new`
    Suffix,
    /// 保持原名（必须另给输出目录，否则追加 `_new` 避免覆盖）
    Keep,
}

impl Naming {
    pub fn from_index(idx: usize) -> Naming {
        match idx {
            1 => Naming::Suffix,
            2 => Naming::Keep,
            _ => Naming::Replace,
        }
    }
}

/// 推导单个输入文件的输出路径。
pub fn derive_output(
    input: &Path,
    mapping: &Mapping,
    naming: Naming,
    out_dir: Option<&Path>,
) -> PathBuf {
    let stem = input
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("output");
    let ext = input
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("pcap");

    let new_stem = match naming {
        Naming::Replace => {
            let mut text = stem.to_string();
            let mut changed = false;
            for (old, new) in mapping.pairs() {
                let old_s = old.text();
                if text.contains(&old_s) {
                    text = text.replace(&old_s, &new.text());
                    changed = true;
                }
            }
            if changed {
                text
            } else {
                format!("{stem}_new")
            }
        }
        Naming::Suffix => format!("{stem}_new"),
        Naming::Keep => {
            if out_dir.is_none() {
                format!("{stem}_new")
            } else {
                stem.to_string()
            }
        }
    };

    let file_name = format!("{new_stem}.{ext}");
    match out_dir {
        Some(dir) => dir.join(file_name),
        None => input.with_file_name(file_name),
    }
}

/// 判断路径是否是抓包文件（按扩展名）。
pub fn is_capture(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("pcap") | Some("pcapng") | Some("cap")
    )
}
