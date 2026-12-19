//! PCAP 改写页：按映射表改写 pcap / pcapng 里的 IPv4 / IPv6 地址，
//! 自动重算 IP 与 TCP/UDP 校验和，可选替换载荷文本、写后校验。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use eframe::egui;
use egui::{Color32, RichText};

use super::{badge, card, muted, palette_of, section_title, App};
use crate::pcap::analyze::analyze;
use crate::pcap::capture::{self, format_size};
use crate::pcap::rewrite::{Mapping, Rewriter};
use crate::pcap::verify::verify;
use crate::pcap::{derive_output, is_capture, Naming};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PcapStatus {
    Scanning,
    Ready,
    Queued,
    Running,
    Done,
    Failed,
}

pub struct PcapFile {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
    pub packets: usize,
    pub endpoints: usize,
    pub kind: String,
    pub status: PcapStatus,
    pub note: String,
    pub enabled: bool,
    pub ips: Vec<(String, usize)>,
    pub payload_hint: usize,
}

impl PcapFile {
    pub fn new(path: PathBuf) -> Self {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("(未知文件)")
            .to_string();
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        PcapFile {
            path,
            name,
            size,
            packets: 0,
            endpoints: 0,
            kind: String::new(),
            status: PcapStatus::Scanning,
            note: "读取中…".into(),
            enabled: true,
            ips: Vec::new(),
            payload_hint: 0,
        }
    }

    fn status_text(&self, p: &crate::theme::Palette) -> (&'static str, Color32) {
        match self.status {
            PcapStatus::Scanning => ("读取中", p.warning),
            PcapStatus::Ready => ("就绪", p.muted),
            PcapStatus::Queued => ("排队中", p.muted),
            PcapStatus::Running => ("改写中", p.accent),
            PcapStatus::Done => ("已完成", p.success),
            PcapStatus::Failed => ("失败", p.danger),
        }
    }
}

pub struct PcapMapRow {
    pub old: String,
    pub new: String,
    pub count: usize,
}

#[derive(Clone, Copy)]
pub enum PcapLevel {
    Info,
    Good,
    Warn,
    Error,
}

pub enum PcapMsg {
    Scanned {
        path: PathBuf,
        result: Result<ScanInfo, String>,
    },
    Progress {
        path: PathBuf,
        done: usize,
        total: usize,
    },
    FileDone {
        path: PathBuf,
        result: Result<String, String>,
    },
    BatchDone {
        ok: usize,
        failed: usize,
        cancelled: bool,
    },
}

pub struct ScanInfo {
    pub packets: usize,
    pub kind: String,
    pub ips: Vec<(String, usize)>,
    pub payload_hint: usize,
    pub note: String,
}

fn scan_file(path: &Path) -> Result<ScanInfo, String> {
    let cap = capture::load(path).map_err(|e| e.to_string())?;
    let analysis = analyze(&cap);
    let mut ips: Vec<(String, usize)> = analysis
        .ips
        .iter()
        .map(|i| (i.ip.text(), i.packets))
        .collect();
    ips.truncate(40);
    let payload_hint: usize = analysis.ips.iter().map(|i| i.in_payload).sum();
    let proto_text: Vec<String> = analysis
        .protocols
        .iter()
        .take(4)
        .map(|(p, c)| format!("{}({})", crate::pcap::analyze::proto_name(*p), c))
        .collect();
    let mut note = format!(
        "{} 个包 · {} 个端点 · {}",
        analysis.packets,
        analysis.ips.len(),
        proto_text.join(" ")
    );
    if analysis.truncated_packets > 0 {
        note.push_str(&format!(" · 截断 {}", analysis.truncated_packets));
    }
    if analysis.fragmented_packets > 0 {
        note.push_str(&format!(" · 分片 {}", analysis.fragmented_packets));
    }
    Ok(ScanInfo {
        packets: analysis.packets,
        kind: match cap.kind {
            capture::Kind::Pcap => "pcap".into(),
            capture::Kind::Pcapng => "pcapng".into(),
        },
        ips,
        payload_hint,
        note,
    })
}

#[allow(clippy::too_many_arguments)]
fn rewrite_one(
    input: &Path,
    mapping: &Mapping,
    payload: bool,
    do_verify: bool,
    overwrite: bool,
    naming: Naming,
    out_dir: Option<&Path>,
    olds: &[String],
    cancel: &Arc<AtomicBool>,
    tx: &Sender<PcapMsg>,
) -> Result<String, String> {
    let mut cap = capture::load(input).map_err(|e| e.to_string())?;
    let out_path = derive_output(input, mapping, naming, out_dir);
    if out_path.exists() && !overwrite && out_path != input {
        return Err(format!(
            "目标已存在：{}（可勾选「覆盖同名文件」）",
            out_path.display()
        ));
    }

    let rewriter = Rewriter::new(mapping.clone(), payload);
    let mut last = 0usize;
    let mut cb = |done: usize, total: usize| {
        // 百步一报，避免进度消息把通道塞满
        let step = (total / 100).max(1);
        if done == total || done.saturating_sub(last) >= step {
            last = done;
            let _ = tx.send(PcapMsg::Progress {
                path: input.to_path_buf(),
                done,
                total,
            });
        }
    };
    let stats = rewriter.process(&mut cap, Some(cancel), Some(&mut cb));
    capture::save(&cap, &out_path).map_err(|e| e.to_string())?;

    let mut summary = format!(
        "{} 包，改动 {} 个，L4 校验和 {} 个",
        stats.packets_total, stats.packets_modified, stats.l4_checksums
    );
    if stats.payload_hits > 0 {
        summary.push_str(&format!(
            "，载荷替换 {} 处（{} 字节）",
            stats.payload_hits, stats.bytes_delta
        ));
    }
    if stats.seq_fixed > 0 {
        summary.push_str(&format!("，序号修正 {} 个", stats.seq_fixed));
    }
    for w in &stats.warnings {
        summary.push_str(&format!("；{w}"));
    }
    if stats.cancelled {
        summary.push_str("；已取消（部分文件可能只写了一部分）");
    }

    if do_verify {
        let check = capture::load(&out_path).map_err(|e| e.to_string())?;
        let res = verify(&check, olds, payload);
        if res.ok() {
            summary.push_str("；校验通过");
        } else {
            return Err(format!(
                "写入成功但校验未通过：IP 错误 {}，L4 错误 {}，残留 {} 处",
                res.ip_bad,
                res.l4_bad,
                res.old_in_header + res.old_in_payload
            ));
        }
    }
    summary.push_str(&format!(" → {}", out_path.display()));
    Ok(summary)
}

impl App {
    pub fn drain_pcap(&mut self) {
        while let Ok(msg) = self.pcap_rx.try_recv() {
            match msg {
                PcapMsg::Scanned { path, result } => match result {
                    Ok(info) => {
                        let lines = info.ips.clone();
                        if let Some(file) = self.pcap_files.iter_mut().find(|f| f.path == path) {
                            file.packets = info.packets;
                            file.endpoints = info.ips.len();
                            file.kind = info.kind;
                            file.payload_hint = info.payload_hint;
                            file.status = PcapStatus::Ready;
                            file.note = info.note;
                            file.ips = info.ips;
                        } else {
                            continue;
                        }
                        self.absorb_endpoints(&lines);
                    }
                    Err(e) => {
                        let mut name = String::new();
                        if let Some(file) = self.pcap_files.iter_mut().find(|f| f.path == path) {
                            file.status = PcapStatus::Failed;
                            file.note = e.clone();
                            name = file.name.clone();
                        }
                        self.pcap_log(PcapLevel::Error, format!("{name} 读取失败：{e}"));
                    }
                },
                PcapMsg::Progress { path, done, total } => {
                    if let Some(file) = self.pcap_files.iter_mut().find(|f| f.path == path) {
                        file.status = PcapStatus::Running;
                        let frac = if total == 0 {
                            0.0
                        } else {
                            done as f32 / total as f32
                        };
                        self.pcap_progress = if self.pcap_batch_total == 0 {
                            frac
                        } else {
                            (self.pcap_batch_done as f32 + frac) / self.pcap_batch_total as f32
                        };
                        self.pcap_note = format!("{}：{done}/{total} 包", file.name);
                    }
                }
                PcapMsg::FileDone { path, result } => {
                    self.pcap_batch_done += 1;
                    let name = self
                        .pcap_files
                        .iter()
                        .find(|f| f.path == path)
                        .map(|f| f.name.clone())
                        .unwrap_or_default();
                    if let Some(file) = self.pcap_files.iter_mut().find(|f| f.path == path) {
                        match &result {
                            Ok(summary) => {
                                file.status = PcapStatus::Done;
                                file.note = summary.clone();
                            }
                            Err(e) => {
                                file.status = PcapStatus::Failed;
                                file.note = e.clone();
                            }
                        }
                    }
                    match result {
                        Ok(summary) => {
                            self.pcap_log(PcapLevel::Good, format!("{name}：{summary}"))
                        }
                        Err(e) => self.pcap_log(PcapLevel::Error, format!("{name}：{e}")),
                    }
                    self.pcap_progress = if self.pcap_batch_total == 0 {
                        0.0
                    } else {
                        self.pcap_batch_done as f32 / self.pcap_batch_total as f32
                    };
                }
                PcapMsg::BatchDone {
                    ok,
                    failed,
                    cancelled,
                } => {
                    self.pcap_running = false;
                    self.pcap_progress = 1.0;
                    let text = if cancelled {
                        format!("已取消：完成 {ok} 个，失败 {failed} 个")
                    } else {
                        format!("全部完成：成功 {ok} 个，失败 {failed} 个")
                    };
                    self.pcap_note = text.clone();
                    let level = if failed > 0 || cancelled {
                        PcapLevel::Warn
                    } else {
                        PcapLevel::Good
                    };
                    self.pcap_log(level, text);
                    // 排队的文件复位成「就绪」，下次还能再跑
                    for file in &mut self.pcap_files {
                        if matches!(file.status, PcapStatus::Queued | PcapStatus::Running) {
                            file.status = PcapStatus::Ready;
                        }
                    }
                }
            }
        }

        // 调试钩子：文件扫描齐了、映射也填好后自动开跑（TOOLBOX_PCAP_START=1）
        if self.pcap_autostart
            && !self.pcap_running
            && !self.pcap_files.is_empty()
            && !self
                .pcap_files
                .iter()
                .any(|f| matches!(f.status, PcapStatus::Scanning))
            && self.pcap_rows.iter().any(|r| !r.new.trim().is_empty())
        {
            self.pcap_autostart = false;
            self.pcap_start();
        }
    }

    /// 把文件里的端点并入映射表（按旧地址去重，累计命中包数）。
    fn absorb_endpoints(&mut self, ips: &[(String, usize)]) {
        for (ip, count) in ips {
            if let Some(row) = self.pcap_rows.iter_mut().find(|r| r.old == *ip) {
                row.count += count;
            } else {
                self.pcap_rows.push(PcapMapRow {
                    old: ip.clone(),
                    new: String::new(),
                    count: *count,
                });
            }
        }
    }

    fn pcap_log(&mut self, level: PcapLevel, text: impl Into<String>) {
        let ts = chrono::Local::now().format("%H:%M:%S").to_string();
        self.pcap_logs.push((level, format!("{ts} {}", text.into())));
        if self.pcap_logs.len() > 300 {
            self.pcap_logs.remove(0);
        }
    }

    pub(super) fn pcap_add_paths(&mut self, paths: Vec<PathBuf>) {
        let mut added = 0;
        for path in paths {
            if !path.is_file() || !is_capture(&path) {
                continue;
            }
            if self.pcap_files.iter().any(|f| f.path == path) {
                continue;
            }
            let file = PcapFile::new(path.clone());
            self.pcap_files.push(file);
            added += 1;
            // 入列即后台扫描，界面不卡
            let tx = self.pcap_tx.clone();
            thread::spawn(move || {
                let result = scan_file(&path);
                let _ = tx.send(PcapMsg::Scanned { path, result });
            });
        }
        if added > 0 {
            self.pcap_log(PcapLevel::Info, format!("加入 {added} 个文件，正在读取端点…"));
        }
    }

    fn pcap_start(&mut self) {
        let pairs: Vec<(String, String)> = self
            .pcap_rows
            .iter()
            .filter(|r| !r.old.trim().is_empty() && !r.new.trim().is_empty())
            .map(|r| (r.old.trim().to_string(), r.new.trim().to_string()))
            .collect();
        if pairs.is_empty() {
            self.pcap_note = "请先填写至少一行「新地址」".into();
            self.pcap_log(PcapLevel::Warn, "映射表为空，无法开始");
            return;
        }
        let mapping = match Mapping::from_text(&pairs) {
            Ok(m) => m,
            Err(e) => {
                self.pcap_note = e.clone();
                self.pcap_log(PcapLevel::Error, e);
                return;
            }
        };

        let jobs: Vec<PathBuf> = self
            .pcap_files
            .iter()
            .filter(|f| {
                f.enabled && !matches!(f.status, PcapStatus::Failed | PcapStatus::Scanning)
            })
            .map(|f| f.path.clone())
            .collect();
        if jobs.is_empty() {
            self.pcap_note = "没有可处理的文件（检查勾选与读取状态）".into();
            return;
        }

        let out_dir = if self.pcap_out_dir.trim().is_empty() {
            None
        } else {
            let dir = PathBuf::from(self.pcap_out_dir.trim());
            if let Err(e) = std::fs::create_dir_all(&dir) {
                self.pcap_note = format!("无法创建输出目录：{e}");
                self.pcap_log(PcapLevel::Error, format!("无法创建输出目录：{e}"));
                return;
            }
            Some(dir)
        };

        for path in &jobs {
            if let Some(f) = self.pcap_files.iter_mut().find(|f| &f.path == path) {
                f.status = PcapStatus::Queued;
            }
        }

        self.pcap_running = true;
        self.pcap_cancel = Arc::new(AtomicBool::new(false));
        self.pcap_progress = 0.0;
        self.pcap_batch_total = jobs.len();
        self.pcap_batch_done = 0;
        self.pcap_note = format!("准备处理 {} 个文件…", jobs.len());

        let tx = self.pcap_tx.clone();
        let cancel = self.pcap_cancel.clone();
        let payload = self.pcap_payload;
        let do_verify = self.pcap_verify;
        let overwrite = self.pcap_overwrite;
        let naming = Naming::from_index(self.pcap_naming);
        let olds: Vec<String> = mapping.old_ips().iter().map(|ip| ip.text()).collect();

        self.pcap_log(
            PcapLevel::Info,
            format!(
                "开始处理 {} 个文件，{} 条地址映射{}",
                jobs.len(),
                mapping.len(),
                if payload { "，含载荷替换" } else { "" }
            ),
        );

        thread::spawn(move || {
            let mut ok = 0usize;
            let mut failed = 0usize;
            let mut cancelled = false;
            for input in jobs {
                if cancel.load(Ordering::Relaxed) {
                    cancelled = true;
                    break;
                }
                let result = rewrite_one(
                    &input,
                    &mapping,
                    payload,
                    do_verify,
                    overwrite,
                    naming,
                    out_dir.as_deref(),
                    &olds,
                    &cancel,
                    &tx,
                );
                if result.is_ok() {
                    ok += 1;
                } else {
                    failed += 1;
                }
                let _ = tx.send(PcapMsg::FileDone { path: input, result });
            }
            let _ = tx.send(PcapMsg::BatchDone {
                ok,
                failed,
                cancelled,
            });
        });
    }

    fn pcap_handle_drop(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .collect()
        });
        if !dropped.is_empty() {
            self.pcap_add_paths(dropped);
        }
    }

    pub(super) fn page_pcap(&mut self, ui: &mut egui::Ui) {
        let p = palette_of(ui);
        self.pcap_handle_drop(ui.ctx());
        if self.pcap_running {
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        }

        egui::ScrollArea::vertical()
            .id_salt("pcap-page")
            .auto_shrink([false, false])
            .show(ui, |ui| {
        card(ui, |ui| {
            section_title(ui, "抓包文件");
            muted(
                ui,
                "把 .pcap / .pcapng / .cap 拖进窗口，或粘贴路径后回车。原始文件不会被覆盖，结果另存。",
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.pcap_input)
                        .hint_text("D:\\capture.pcap（可粘贴多个，用分号或换行分隔）")
                        .desired_width(420.0),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    let text = std::mem::take(&mut self.pcap_input);
                    let paths: Vec<PathBuf> = text
                        .split([';', '\n'])
                        .map(|s| s.trim().trim_matches('"'))
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from)
                        .collect();
                    self.pcap_add_paths(paths);
                }
                if ui.button("添加").clicked() {
                    let text = std::mem::take(&mut self.pcap_input);
                    let paths: Vec<PathBuf> = text
                        .split([';', '\n'])
                        .map(|s| s.trim().trim_matches('"'))
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from)
                        .collect();
                    self.pcap_add_paths(paths);
                }
                if ui.button("移除选中/失败").clicked() {
                    self.pcap_files
                        .retain(|f| f.enabled && f.status != PcapStatus::Failed);
                }
                if ui.button("清空列表").clicked() {
                    self.pcap_files.clear();
                    self.pcap_rows.clear();
                    self.pcap_logs.clear();
                    self.pcap_note.clear();
                }
            });

            if self.pcap_files.is_empty() {
                ui.add_space(6.0);
                muted(ui, "列表为空——拖入抓包文件开始。");
            } else {
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .id_salt("pcap-files")
                    .max_height(150.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        let mut drop_idx: Option<usize> = None;
                        for (idx, file) in self.pcap_files.iter_mut().enumerate() {
                            ui.horizontal(|ui| {
                                ui.checkbox(&mut file.enabled, "");
                                let (text, color) = file.status_text(&p);
                                badge(ui, text, color);
                                let resp = ui.label(
                                    RichText::new(&file.name).size(12.5).color(p.text),
                                );
                                muted(
                                    ui,
                                    &format!(
                                        "{} · {} · {} 包 / {} 端点",
                                        format_size(file.size),
                                        if file.kind.is_empty() { "—" } else { &file.kind },
                                        file.packets,
                                        file.endpoints
                                    ),
                                );
                                if !file.ips.is_empty() || file.payload_hint > 0 {
                                    let mut tip = String::new();
                                    for (ip, count) in file.ips.iter().take(8) {
                                        tip.push_str(&format!("{ip}（{count} 包）\n"));
                                    }
                                    if file.ips.len() > 8 {
                                        tip.push_str(&format!("… 共 {} 个端点\n", file.ips.len()));
                                    }
                                    if file.payload_hint > 0 {
                                        tip.push_str(&format!(
                                            "载荷里出现旧地址 {} 个包（可用载荷替换）",
                                            file.payload_hint
                                        ));
                                    }
                                    resp.on_hover_text(tip);
                                }
                                if ui.small_button("移除").clicked() {
                                    drop_idx = Some(idx);
                                }
                            });
                            if !file.note.is_empty() {
                                ui.horizontal(|ui| {
                                    ui.add_space(24.0);
                                    ui.label(
                                        RichText::new(&file.note)
                                            .size(11.5)
                                            .color(p.muted),
                                    );
                                });
                            }
                        }
                        if let Some(idx) = drop_idx {
                            self.pcap_files.remove(idx);
                        }
                    });
            }
        });

        ui.add_space(8.0);

        card(ui, |ui| {
            section_title(ui, "地址映射");
            muted(
                ui,
                "「旧地址」由扫描结果自动带出，也可手填；「新地址」留空的行会被忽略。IPv4 / IPv6 可混排，但同一条不能跨地址族。",
            );
            ui.add_space(6.0);
            // 不用 Grid：Grid 按最小内容宽分配，会把地址输入框压到 40px 左右
            let col_w = 208.0;
            let row_h = 22.0;
            ui.horizontal(|ui| {
                let head = |ui: &mut egui::Ui, text: &str| {
                    ui.allocate_ui_with_layout(
                        egui::vec2(col_w, 16.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.label(RichText::new(text).size(11.5).color(p.muted));
                        },
                    );
                };
                head(ui, "旧地址");
                head(ui, "新地址");
                ui.label(RichText::new("命中包").size(11.5).color(p.muted));
            });
            ui.add_space(4.0);
            egui::ScrollArea::vertical()
                .id_salt("pcap-map")
                .max_height(180.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    let mut drop_idx: Option<usize> = None;
                    for (idx, row) in self.pcap_rows.iter_mut().enumerate() {
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [col_w, row_h],
                                egui::TextEdit::singleline(&mut row.old)
                                    .font(egui::TextStyle::Monospace),
                            );
                            ui.add_sized(
                                [col_w, row_h],
                                egui::TextEdit::singleline(&mut row.new)
                                    .hint_text("改为")
                                    .font(egui::TextStyle::Monospace),
                            );
                            let color = if row.count > 0 { p.text } else { p.muted };
                            ui.add_sized(
                                [56.0, row_h],
                                egui::Label::new(
                                    RichText::new(row.count.to_string()).size(12.0).color(color),
                                ),
                            );
                            if ui.small_button("移除").clicked() {
                                drop_idx = Some(idx);
                            }
                        });
                    }
                    if let Some(idx) = drop_idx {
                        self.pcap_rows.remove(idx);
                    }
                });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("添加一行").clicked() {
                    self.pcap_rows.push(PcapMapRow {
                        old: String::new(),
                        new: String::new(),
                        count: 0,
                    });
                }
                if ui.button("清空映射").clicked() {
                    self.pcap_rows.clear();
                }
                let filled = self
                    .pcap_rows
                    .iter()
                    .filter(|r| !r.old.trim().is_empty() && !r.new.trim().is_empty())
                    .count();
                muted(ui, &format!("有效映射 {filled} 条"));
            });
        });

        ui.add_space(8.0);

        card(ui, |ui| {
            section_title(ui, "输出");
            ui.horizontal(|ui| {
                ui.label(RichText::new("目录").size(12.0).color(p.text));
                ui.add(
                    egui::TextEdit::singleline(&mut self.pcap_out_dir)
                        .hint_text("留空 = 与源文件同目录")
                        .desired_width(360.0),
                );
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("命名").size(12.0).color(p.text));
                for (idx, label) in [
                    (0usize, "替换文件名里的旧 IP"),
                    (1, "追加 _new"),
                    (2, "保持原名（需输出目录）"),
                ] {
                    if ui
                        .selectable_label(self.pcap_naming == idx, label)
                        .clicked()
                    {
                        self.pcap_naming = idx;
                    }
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.pcap_payload, "替换载荷中的 IP 文本（Host / Referer 等）");
                ui.checkbox(&mut self.pcap_verify, "写后校验");
                ui.checkbox(&mut self.pcap_overwrite, "覆盖同名文件");
            });
            muted(
                ui,
                "载荷替换遇到分片、截断或 TCP 重传/乱序时会自动跳过该流，只改 L3 头。",
            );
        });

        ui.add_space(8.0);

        card(ui, |ui| {
            ui.horizontal(|ui| {
                let can_start = !self.pcap_running && !self.pcap_files.is_empty();
                if ui
                    .add_enabled(can_start, egui::Button::new("开始改写"))
                    .clicked()
                {
                    self.pcap_start();
                }
                if ui
                    .add_enabled(self.pcap_running, egui::Button::new("取消"))
                    .clicked()
                {
                    self.pcap_cancel.store(true, Ordering::Relaxed);
                    self.pcap_note = "正在取消…".into();
                }
                if !self.pcap_note.is_empty() {
                    muted(ui, &self.pcap_note);
                }
            });
            if self.pcap_running || self.pcap_progress > 0.0 {
                ui.add_space(6.0);
                ui.add(
                    egui::ProgressBar::new(self.pcap_progress)
                        .desired_width(f32::INFINITY)
                        .text(format!("{:.0}%", self.pcap_progress * 100.0)),
                );
            }
            if !self.pcap_logs.is_empty() {
                ui.add_space(8.0);
                egui::ScrollArea::vertical()
                    .id_salt("pcap-logs")
                    .max_height(140.0)
                    .auto_shrink([false, true])
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for (level, line) in &self.pcap_logs {
                            let color = match level {
                                PcapLevel::Info => p.muted,
                                PcapLevel::Good => p.success,
                                PcapLevel::Warn => p.warning,
                                PcapLevel::Error => p.danger,
                            };
                            ui.label(
                                RichText::new(line)
                                    .size(11.5)
                                    .monospace()
                                    .color(color),
                            );
                        }
                    });
            }
        });
        });
    }
}
