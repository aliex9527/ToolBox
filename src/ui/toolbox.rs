//! 工具箱：子网计算、主机存活探测、路径追踪。
//!
//! 子网计算是纯本地运算；主机探测与路径追踪都放后台线程跑，结果通过通道逐条回传，
//! 避免阻塞 UI 帧。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;

use eframe::egui;
use egui::RichText;

use super::{badge, card, muted, palette_of, section_title, App};
use crate::net;

/// 单个端口的探测结果。
pub struct PingRow {
    pub port: u16,
    pub open: bool,
    pub ms: f64,
    pub note: String,
}

/// 探测线程回传的事件。
pub enum PingEvent {
    Target(String, String),
    Port(PingRow),
    Fail(String),
    Done(bool),
}

/// 追踪线程回传的事件。每探完一跳就把当前全部跳数推给界面，结果是逐跳出现的。
pub enum TraceEvent {
    /// 增量快照：截至目前探测出的跳
    Update(Vec<net::TraceHop>),
    /// 结束（cancelled 表示用户点了「停止」，结果到中途为止）
    Done {
        hops: Vec<net::TraceHop>,
        cancelled: bool,
    },
    Fail(String),
}

impl App {
    // -------------------------------------------------------------- 子网计算

    pub(super) fn page_subnet(&mut self, ui: &mut egui::Ui) {
        let p = palette_of(ui);
        card(ui, |ui| {
            section_title(ui, "网段 / 掩码换算");
            muted(ui, "支持 a.b.c.d/nn 与 a.b.c.d 空格 掩码 两种写法");
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("地址").color(p.text));
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.subnet_input)
                        .hint_text("192.168.1.0/24 或 10.0.0.5 255.255.255.0")
                        .desired_width(340.0),
                );
                let entered = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if ui.button("计算").clicked() || entered {
                    self.subnet_rows = net::subnet_rows(&self.subnet_input);
                }
                if !self.subnet_rows.is_empty() && ui.button("复制").clicked() {
                    let text = self
                        .subnet_rows
                        .iter()
                        .map(|(k, v)| format!("{k}：{v}"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    ui.ctx().copy_text(text);
                }
            });

            ui.add_space(8.0);
            if self.subnet_rows.is_empty() {
                muted(ui, "输入后按回车或点「计算」");
            } else {
                let rows = self.subnet_rows.clone();
                egui::Frame::NONE
                    .fill(p.panel_alt)
                    .stroke(egui::Stroke::new(1.0, p.border))
                    .corner_radius(egui::CornerRadius::same(6))
                    .inner_margin(egui::Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        egui::Grid::new("subnet_grid")
                            .num_columns(2)
                            .spacing([26.0, 7.0])
                            .show(ui, |ui| {
                                for (k, v) in &rows {
                                    let bad = k == "错误";
                                    ui.label(
                                        RichText::new(k)
                                            .size(12.0)
                                            .color(if bad { p.danger } else { p.muted }),
                                    );
                                    ui.label(
                                        RichText::new(v)
                                            .size(12.5)
                                            .monospace()
                                            .color(if bad { p.danger } else { p.text }),
                                    );
                                    ui.end_row();
                                }
                            });
                    });
            }
        });
    }

    // -------------------------------------------------------------- 主机探测

    pub(super) fn page_ping(&mut self, ui: &mut egui::Ui) {
        let p = palette_of(ui);
        card(ui, |ui| {
            section_title(ui, "主机存活探测");
            muted(
                ui,
                "TCP 退化探测：对指定端口发起连接尝试，有任一端口响应即判定存活，免管理员权限",
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("主机").color(p.text));
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.ping_host)
                        .hint_text("example.com 或 192.168.1.10，可带 :端口")
                        .desired_width(280.0),
                );
                let entered = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.label(RichText::new("端口").color(p.text));
                ui.add(
                    egui::TextEdit::singleline(&mut self.ping_ports)
                        .hint_text("80,443,22 或 1-1024")
                        .desired_width(180.0),
                );
                if ui
                    .add_enabled(!self.ping_running, egui::Button::new("探测"))
                    .clicked()
                    || (entered && !self.ping_running)
                {
                    self.save_config();
                    self.start_ping();
                }
                if self.ping_running {
                    ui.spinner();
                    ui.label(RichText::new("正在探测…").size(12.0).color(p.muted));
                }
            });
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                muted(ui, "单端口超时");
                ui.add(
                    egui::DragValue::new(&mut self.probe_timeout)
                        .range(0.2..=5.0)
                        .speed(0.1)
                        .fixed_decimals(1)
                        .suffix(" 秒"),
                );
                muted(ui, "端口留空则使用默认 80 / 443 / 22 / 3389 / 445");
            });

            if !self.ping_target.is_empty() {
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!("解析结果：{}", self.ping_target))
                        .size(12.5)
                        .monospace()
                        .color(p.text),
                );
            }

            if !self.ping_rows.is_empty() {
                ui.add_space(8.0);
                let rows = std::mem::take(&mut self.ping_rows);
                egui::Grid::new("ping_grid")
                    .num_columns(3)
                    .spacing([26.0, 5.0])
                    .striped(true)
                    .show(ui, |ui| {
                        for h in ["端口", "状态", "耗时"] {
                            ui.label(RichText::new(h).size(11.5).color(p.muted));
                        }
                        ui.end_row();
                        for r in &rows {
                            ui.label(
                                RichText::new(r.port.to_string())
                                    .size(12.5)
                                    .monospace()
                                    .color(p.text),
                            );
                            let (label, color) = if r.open {
                                ("开放".to_string(), p.success)
                            } else if r.note.is_empty() {
                                ("无响应".to_string(), p.muted)
                            } else {
                                (r.note.clone(), p.muted)
                            };
                            ui.label(RichText::new(label).size(12.5).color(color));
                            ui.label(
                                RichText::new(net::fmt_ms(r.ms))
                                    .size(12.5)
                                    .monospace()
                                    .color(p.muted),
                            );
                            ui.end_row();
                        }
                    });
                self.ping_rows = rows;
            }

            if !self.ping_out.is_empty() {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let alive = self.ping_out == "主机存活";
                    badge(ui, &self.ping_out, if alive { p.success } else { p.warning });
                    if !self.ping_rows.is_empty() && ui.button("复制结果").clicked() {
                        let mut text = format!(
                            "主机：{}\n{}\n",
                            self.ping_host,
                            if self.ping_target.is_empty() {
                                String::new()
                            } else {
                                format!("解析：{}", self.ping_target)
                            }
                        );
                        for r in &self.ping_rows {
                            text.push_str(&format!(
                                "{}\t{}\t{}\n",
                                r.port,
                                if r.open { "开放" } else { "无响应" },
                                net::fmt_ms(r.ms)
                            ));
                        }
                        ui.ctx().copy_text(text);
                    }
                });
            }
        });
    }

    // -------------------------------------------------------------- 路径追踪

    pub(super) fn page_trace(&mut self, ui: &mut egui::Ui) {
        let p = palette_of(ui);
        card(ui, |ui| {
            section_title(ui, "路径追踪");
            muted(
                ui,
                "逐跳探测最多 20 跳、每跳 3 次采样，结果逐跳出现、可随时停止；免管理员权限",
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("目标").color(p.text));
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.trace_host)
                        .hint_text("example.com 或 IP")
                        .desired_width(300.0),
                );
                let entered = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if ui
                    .add_enabled(!self.trace_running, egui::Button::new("追踪"))
                    .clicked()
                    || (entered && !self.trace_running)
                {
                    self.save_config();
                    self.start_trace();
                }
                if self.trace_running {
                    ui.spinner();
                    let tip = if self.trace_hops.is_empty() {
                        "正在等待第 1 跳…".to_string()
                    } else {
                        format!("正在追踪… 已出现 {} 跳", self.trace_hops.len())
                    };
                    ui.label(RichText::new(tip).size(12.0).color(p.muted));
                    if ui.small_button("停止").clicked() {
                        self.stop_trace();
                    }
                }
            });

            ui.add_space(4.0);
            muted(ui, "发 ICMP 回显并按跳递增 TTL，免管理员权限");

            if !self.trace_msg.is_empty() {
                ui.label(
                    RichText::new(self.trace_msg.clone())
                        .size(11.5)
                        .color(p.danger),
                );
            }

            if !self.trace_hops.is_empty() {
                ui.add_space(8.0);
                let running = self.trace_running;
                let hops = std::mem::take(&mut self.trace_hops);
                let mut reached = None;
                for h in hops.iter() {
                    if !h.addr.is_empty() {
                        reached = Some(h.hop);
                    }
                }
                // 跑的过程中不判「已到达目标」，等收尾再用最后一跳下结论
                if !running && self.trace_stopped {
                    ui.label(
                        RichText::new(format!("已停止追踪（已获取 {} 跳）", hops.len()))
                            .size(12.0)
                            .color(p.warning),
                    );
                    ui.add_space(4.0);
                } else if let Some(last) = reached.filter(|_| !running) {
                    let total = hops.last().map(|h| h.hop).unwrap_or(last);
                    let (text, color) = if last == total {
                        (format!("已到达目标（第 {last} 跳）"), p.success)
                    } else {
                        (
                            format!("追踪在 {total} 跳结束，最后可达第 {last} 跳"),
                            p.warning,
                        )
                    };
                    ui.label(RichText::new(text).size(12.0).color(color));
                    ui.add_space(4.0);
                } else if !running && hops.iter().all(|h| h.addr.is_empty()) {
                    ui.label(
                        RichText::new(
                            "未收到任何 ICMP 回包：目标或链路屏蔽了 ICMP 回显，逐跳地址无法显示",
                        )
                        .size(11.5)
                        .color(p.warning),
                    );
                    ui.add_space(4.0);
                } else if !running {
                    let total = hops.len();
                    ui.label(
                        RichText::new(format!("未到达目标（{total} 跳内无应答）"))
                            .size(12.0)
                            .color(p.warning),
                    );
                    ui.add_space(4.0);
                }
                // 表格铺满可用宽度与高度：列宽按比例分配，右侧不留大片空白
                let avail_w = ui.available_width();
                let avail_h = ui.available_height();
                let gap = 18.0;
                let w_hop = 46.0;
                let w_rtt = 88.0;
                let rest = (avail_w - w_hop - w_rtt - gap * 3.0).max(180.0);
                let w_addr = (rest * 0.42).max(110.0);
                let w_note = (rest - w_addr).max(80.0);
                egui::ScrollArea::vertical()
                    .max_height(avail_h.max(160.0))
                    .auto_shrink([false, false])
                    .stick_to_bottom(running)
                    .show(ui, |ui| {
                        egui::Grid::new("trace_grid")
                            .num_columns(4)
                            .spacing([gap, 4.0])
                            .striped(true)
                            .show(ui, |ui| {
                                for (i, h) in ["跳", "最快", "地址", "备注"].iter().enumerate() {
                                    cell(
                                        ui,
                                        [w_hop, w_rtt, w_addr, w_note][i],
                                        h,
                                        11.5,
                                        false,
                                        p.muted,
                                    );
                                }
                                ui.end_row();
                                for h in &hops {
                                    cell(ui, w_hop, &h.hop.to_string(), 12.0, true, p.muted);
                                    let rtt = match h.rtt {
                                        Some(ms) => format!("{ms:.0} ms"),
                                        None => "*".to_string(),
                                    };
                                    cell(
                                        ui,
                                        w_rtt,
                                        &rtt,
                                        12.0,
                                        true,
                                        if h.rtt.is_some() { p.text } else { p.muted },
                                    );
                                    let addr = if h.addr.is_empty() {
                                        "-".to_string()
                                    } else {
                                        h.addr.clone()
                                    };
                                    cell(
                                        ui,
                                        w_addr,
                                        &addr,
                                        12.5,
                                        true,
                                        if h.addr.is_empty() { p.muted } else { p.text },
                                    );
                                    // 备注：丢包率 / 平均往返 / 不可达原因
                                    let mut note = String::new();
                                    if h.loss > 0 && h.loss < 100 {
                                        note.push_str(&format!("丢 {}%", h.loss));
                                        if let Some(avg) = h.avg {
                                            note.push_str(&format!("（均 {avg:.0} ms）"));
                                        }
                                    }
                                    if !h.note.is_empty() {
                                        if !note.is_empty() {
                                            note.push_str(" · ");
                                        }
                                        note.push_str(&h.note);
                                    }
                                    if note.is_empty() {
                                        note.push('—');
                                    }
                                    let note_color = if h.loss >= 100 || !h.note.is_empty() {
                                        p.warning
                                    } else {
                                        p.muted
                                    };
                                    cell(ui, w_note, &note, 11.5, false, note_color);
                                    ui.end_row();
                                }
                            });
                    });
                self.trace_hops = hops;
            }
        });
    }

    // -------------------------------------------------------------- 后台任务

    pub(super) fn start_ping(&mut self) {
        if self.ping_running {
            return;
        }
        let host = self.ping_host.trim().to_string();
        if host.is_empty() {
            self.ping_out = "请输入主机".into();
            return;
        }
        let mut ports = net::parse_ports(&self.ping_ports);
        if ports.is_empty() {
            ports = vec![80, 443, 22, 3389, 445];
        }
        // 主机里写了 :端口 时只探这一个
        if let (_, Some(p)) = net::split_host_port(&host) {
            ports = vec![p];
        }
        let timeout = self.probe_timeout;
        let (tx, rx) = channel();
        self.ping_running = true;
        self.ping_rows.clear();
        self.ping_out.clear();
        self.ping_target.clear();
        self.ping_rx = Some(rx);
        std::thread::spawn(move || probe_worker(host, ports, timeout, tx));
    }

    pub(super) fn start_trace(&mut self) {
        if self.trace_running {
            return;
        }
        let host = self.trace_host.trim().to_string();
        if host.is_empty() {
            self.trace_msg = "请输入目标".into();
            return;
        }
        let (tx, rx) = channel();
        self.trace_running = true;
        self.trace_stopped = false;
        self.trace_hops.clear();
        self.trace_msg.clear();
        self.trace_rx = Some(rx);
        self.trace_cancel.store(false, Ordering::Relaxed);
        let cancel = self.trace_cancel.clone();
        std::thread::spawn(move || trace_entry(host, tx, cancel));
    }

    /// 用户点「停止」：worker 检测到标志后结束探测，已拿到的跳数保留。
    pub(super) fn stop_trace(&mut self) {
        self.trace_cancel.store(true, Ordering::Relaxed);
    }

    /// 主循环里排空探测 / 追踪线程的结果。
    pub(super) fn drain_toolbox(&mut self) {
        if let Some(rx) = self.ping_rx.take() {
            let mut keep = true;
            loop {
                match rx.try_recv() {
                    Ok(PingEvent::Target(name, ip)) => {
                        self.ping_target = format!("{name} → {ip}");
                    }
                    Ok(PingEvent::Port(row)) => self.ping_rows.push(row),
                    Ok(PingEvent::Fail(msg)) => {
                        self.ping_out = msg;
                        self.ping_running = false;
                        keep = false;
                        break;
                    }
                    Ok(PingEvent::Done(alive)) => {
                        self.ping_out = if alive {
                            "主机存活".into()
                        } else {
                            "未探测到开放端口".into()
                        };
                        self.ping_running = false;
                        keep = false;
                        break;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        self.ping_running = false;
                        if self.ping_out.is_empty() {
                            self.ping_out = "探测线程异常退出".into();
                        }
                        keep = false;
                        break;
                    }
                }
            }
            if keep {
                self.ping_rx = Some(rx);
            }
        }

        if let Some(rx) = self.trace_rx.take() {
            let mut keep = true;
            loop {
                match rx.try_recv() {
                    Ok(TraceEvent::Update(hops)) => {
                        self.trace_hops = hops;
                    }
                    Ok(TraceEvent::Done { hops, cancelled }) => {
                        self.trace_hops = hops;
                        self.trace_stopped = cancelled;
                        self.trace_running = false;
                        keep = false;
                        break;
                    }
                    Ok(TraceEvent::Fail(msg)) => {
                        self.trace_msg = msg;
                        self.trace_running = false;
                        keep = false;
                        break;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        self.trace_running = false;
                        if self.trace_msg.is_empty() {
                            self.trace_msg = "追踪线程异常退出".into();
                        }
                        keep = false;
                        break;
                    }
                }
            }
            if keep {
                self.trace_rx = Some(rx);
            }
        }
    }
}

fn probe_worker(host: String, ports: Vec<u16>, timeout: f64, tx: Sender<PingEvent>) {
    let (name, ip) = match net::resolve(&host) {
        Ok(v) => v,
        Err(e) => {
            let _ = tx.send(PingEvent::Fail(e));
            return;
        }
    };
    if tx.send(PingEvent::Target(name, ip.to_string())).is_err() {
        return;
    }
    let alive = net::probe(ip, &ports, timeout, |row| {
        tx.send(PingEvent::Port(PingRow {
            port: row.port,
            open: row.open,
            ms: row.ms,
            note: row.note.clone(),
        }))
        .is_ok()
    });
    let _ = tx.send(PingEvent::Done(alive));
}

/// 追踪入口：IPv4 走原生 ICMP 探测（免管理员），IPv6 回退系统 tracert。
fn trace_entry(host: String, tx: Sender<TraceEvent>, cancel: Arc<AtomicBool>) {
    let ip = match net::resolve(&host) {
        Ok((_, ip)) => ip,
        Err(e) => {
            let _ = tx.send(TraceEvent::Fail(e));
            return;
        }
    };

    if let std::net::IpAddr::V4(v4) = ip {
        let mut rows: Vec<net::TraceHop> = Vec::new();
        let mut emit = |next: Vec<net::TraceHop>| {
            let ok = tx.send(TraceEvent::Update(next.clone())).is_ok();
            rows = next;
            ok
        };
        let res = crate::trace::trace_ipv4(v4, 20, 3, 800, &cancel, &mut emit);
        drop(emit);

        // 调试钩子：把最终结果落盘，便于无人值守核对（不影响界面）
        if let Ok(path) = std::env::var("TOOLBOX_TRACE_DUMP") {
            let mut dump: String = rows.iter().map(detail_line).collect();
            dump.push_str("-- hops --\n");
            for h in &rows {
                dump.push_str(&format!(
                    "{} |{}| rtt={:?} avg={:?} loss={} |{}|\n",
                    h.hop, h.addr, h.rtt, h.avg, h.loss, h.note
                ));
            }
            let _ = std::fs::write(path, dump);
        }

        match res {
            Ok(()) => {
                let cancelled = cancel.load(Ordering::Relaxed);
                let _ = tx.send(TraceEvent::Done {
                    hops: rows,
                    cancelled,
                });
            }
            Err(e) => {
                let _ = tx.send(TraceEvent::Fail(e));
            }
        }
        return;
    }

    // IPv6 目标：系统 tracert 仍是最省事的实现
    tracert_trace(&host, tx, cancel);
}

/// 一跳的明细文本，供落盘核对用。
fn detail_line(h: &net::TraceHop) -> String {
    let addr = if h.addr.is_empty() {
        "—".to_string()
    } else {
        h.addr.clone()
    };
    let mut line = format!("{:>2}  {addr:<16}", h.hop);
    match (h.rtt, h.avg) {
        (Some(ms), Some(avg)) => {
            line.push_str(&format!("  最快 {ms:>4.0} ms  平均 {avg:>5.1} ms"));
        }
        (Some(ms), None) => line.push_str(&format!("  {ms:>4.0} ms")),
        _ => line.push_str("  最快    — ms  平均     — ms"),
    }
    line.push_str(&format!("  丢 {:>3}%", h.loss));
    if !h.note.is_empty() {
        line.push_str(&format!("  {}", h.note));
    }
    line.push('\n');
    line
}

/// 表格单元格：固定宽度、单行省略，列宽按比例铺满整行。
fn cell(ui: &mut egui::Ui, w: f32, text: &str, size: f32, mono: bool, color: egui::Color32) {
    let mut t = RichText::new(text).size(size).color(color);
    if mono {
        t = t.monospace();
    }
    ui.allocate_ui_with_layout(
        egui::vec2(w, 18.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_width(w);
            ui.add(egui::Label::new(t).truncate());
        },
    );
}

fn tracert_trace(host: &str, tx: Sender<TraceEvent>, cancel: Arc<AtomicBool>) {
    use std::io::{BufRead, BufReader, Read};
    use std::process::Stdio;

    // 本程序是 GUI 子系统，子进程默认会带一个控制台窗口闪出来，这里显式隐藏
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    // IPv6 目标走系统 tracert 兜底
    let mut cmd = {
        let mut c = std::process::Command::new("tracert");
        c.args(["-d", "-h", "20", "-w", "800", host]);
        c
    };
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.send(TraceEvent::Fail(format!("调用 tracert 失败：{e}")));
            return;
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    // stderr 另起线程收，避免管道写满把 tracert 堵住
    let err_thread = stderr.map(|s| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = BufReader::new(s).read_to_end(&mut buf);
            net::decode_console(&buf)
        })
    });

    // 逐行读：按原始字节收（tracert 输出是 GBK，不能按 UTF-8 行读，否则整行会被丢掉），
    // 每来一行就重新解析全文，把当前跳数快照推给界面
    let mut text = String::new();
    let mut cancelled = false;
    if let Some(out) = stdout {
        let mut reader = BufReader::new(out);
        let mut raw = Vec::new();
        loop {
            if cancel.load(Ordering::Relaxed) {
                cancelled = true;
                let _ = child.kill();
                break;
            }
            raw.clear();
            match reader.read_until(b'\n', &mut raw) {
                Ok(0) => break,
                Ok(_) => {
                    text.push_str(&net::decode_console(&raw));
                    let hops = net::parse_tracert(&text);
                    // 接收端已关闭（页面关掉 / 重新发起）就提前收工
                    if tx.send(TraceEvent::Update(hops)).is_err() {
                        let _ = child.kill();
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }
    let _ = child.wait();
    if text.trim().is_empty() {
        if let Some(h) = err_thread {
            text = h.join().unwrap_or_default();
        }
    }
    if text.trim().is_empty() {
        let _ = tx.send(TraceEvent::Fail("tracert 没有输出".into()));
        return;
    }
    let _ = tx.send(TraceEvent::Done {
        hops: net::parse_tracert(&text),
        cancelled,
    });
}
