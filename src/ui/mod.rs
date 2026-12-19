//! 界面层：侧边导航 + 七个页面（子网计算 / 主机探测 / 路径追踪 / PCAP 改写 / 编解码 / 设置 / 关于）。

mod about;
mod codec_page;
mod pcap_page;
mod settings;
mod toolbox;

use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;

use eframe::egui;
use egui::{Color32, CornerRadius, RichText};

use crate::config;
use crate::theme::{self, ThemeMode};
use crate::{PRODUCT, VERSION};

use toolbox::{PingEvent, PingRow, TraceEvent};

use pcap_page::{PcapFile, PcapLevel, PcapMapRow, PcapMsg};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Subnet,
    Ping,
    Trace,
    Pcap,
    Codec,
    Settings,
    About,
}

impl Page {
    pub fn key(&self) -> &'static str {
        match self {
            Page::Subnet => "subnet",
            Page::Ping => "ping",
            Page::Trace => "trace",
            Page::Pcap => "pcap",
            Page::Codec => "codec",
            Page::Settings => "settings",
            Page::About => "about",
        }
    }
    pub fn title(&self) -> &'static str {
        match self {
            Page::Subnet => "子网计算",
            Page::Ping => "主机存活探测",
            Page::Trace => "路径追踪",
            Page::Pcap => "PCAP 改写",
            Page::Codec => "编解码",
            Page::Settings => "设置",
            Page::About => "关于",
        }
    }
    pub fn desc(&self) -> &'static str {
        match self {
            Page::Subnet => "掩码、网段与可用地址范围",
            Page::Ping => "TCP 退化探测，免管理员权限",
            Page::Trace => "ICMP 逐跳探测，免管理员权限",
            Page::Pcap => "改写抓包里的 IPv4 / IPv6，重算校验和并校验",
            Page::Codec => "Base64 / Base64URL / Hex / URL / MD5 / SHA / HTML / 时间戳",
            Page::Settings => "外观与探测参数",
            Page::About => "版本信息、工具清单与免责声明",
        }
    }
    /// 侧栏分组：只在每组的第一项返回组名，其余返回 None。
    pub fn group(&self) -> Option<&'static str> {
        match self {
            Page::Subnet => Some("网络"),
            Page::Ping | Page::Trace | Page::Pcap => None,
            Page::Codec => Some("转换"),
            Page::Settings => Some("其他"),
            Page::About => None,
        }
    }
    pub fn all() -> Vec<Page> {
        vec![
            Page::Subnet,
            Page::Ping,
            Page::Trace,
            Page::Pcap,
            Page::Codec,
            Page::Settings,
            Page::About,
        ]
    }
}

pub struct App {
    pub theme: ThemeMode,
    pub page: Page,

    // 子网计算
    pub subnet_input: String,
    pub subnet_rows: Vec<(String, String)>,

    // 主机探测
    pub ping_host: String,
    pub ping_ports: String,
    pub probe_timeout: f64,
    pub ping_out: String,
    pub ping_target: String,
    pub ping_running: bool,
    pub ping_rows: Vec<PingRow>,
    pub ping_rx: Option<Receiver<PingEvent>>,

    // 路径追踪
    pub trace_host: String,
    pub trace_running: bool,
    /// 上一次追踪是被用户「停止」提前结束的
    pub trace_stopped: bool,
    pub trace_hops: Vec<crate::net::TraceHop>,
    /// 解析失败 / 线程异常的说明
    pub trace_msg: String,
    pub trace_rx: Option<Receiver<TraceEvent>>,
    /// 停止追踪：worker 每读一行检查一次，置位后杀掉子进程
    pub trace_cancel: Arc<AtomicBool>,

    // 编解码
    pub codec_mode: usize,
    pub codec_input: String,
    pub codec_out: String,

    // PCAP 改写
    pub pcap_files: Vec<PcapFile>,
    pub pcap_rows: Vec<PcapMapRow>,
    pub pcap_input: String,
    pub pcap_out_dir: String,
    pub pcap_naming: usize,
    pub pcap_payload: bool,
    pub pcap_verify: bool,
    pub pcap_overwrite: bool,
    pub pcap_running: bool,
    pub pcap_progress: f32,
    pub pcap_note: String,
    pub pcap_batch_total: usize,
    pub pcap_batch_done: usize,
    pub pcap_logs: Vec<(PcapLevel, String)>,
    pub pcap_autostart: bool,
    pub pcap_cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub pcap_tx: Sender<PcapMsg>,
    pub pcap_rx: Receiver<PcapMsg>,

    // 设置
    pub settings_msg: String,

    // 侧栏底部的地址信息
    pub public_ip: Option<String>,
    pub public_ip_failed: bool,
    pub public_ip_rx: Option<Receiver<Option<String>>>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::install_fonts(&cc.egui_ctx);
        theme::apply(&cc.egui_ctx, ThemeMode::Dark);

        let saved = config::load();
        let theme_mode = match saved.get("theme").map(|s| s.as_str()) {
            Some("light") => ThemeMode::Light,
            _ => ThemeMode::Dark,
        };
        let probe_timeout = saved
            .get("probe_timeout")
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(1.5)
            .clamp(0.2, 10.0);
        let ping_ports = saved
            .get("ping_ports")
            .cloned()
            .unwrap_or_else(|| "80,443,22,3389,445".to_string());
        let subnet_input = saved
            .get("subnet_input")
            .cloned()
            .unwrap_or_else(|| "192.168.1.0/24".to_string());

        if theme_mode == ThemeMode::Light {
            theme::apply(&cc.egui_ctx, ThemeMode::Light);
        }

        let rows = crate::net::subnet_rows(&subnet_input);
        let (pcap_tx, pcap_rx) = std::sync::mpsc::channel();
        let mut app = Self {
            theme: theme_mode,
            page: Page::Subnet,
            subnet_rows: rows,
            subnet_input,
            ping_host: saved.get("ping_host").cloned().unwrap_or_default(),
            ping_ports,
            probe_timeout,
            ping_out: String::new(),
            ping_target: String::new(),
            ping_running: false,
            ping_rows: Vec::new(),
            ping_rx: None,
            trace_host: saved.get("trace_host").cloned().unwrap_or_default(),
            trace_running: false,
            trace_stopped: false,
            trace_hops: Vec::new(),
            trace_msg: String::new(),
            trace_rx: None,
            trace_cancel: Arc::new(AtomicBool::new(false)),
            codec_mode: saved
                .get("codec_mode")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            codec_input: String::new(),
            codec_out: String::new(),
            pcap_files: Vec::new(),
            pcap_rows: Vec::new(),
            pcap_input: String::new(),
            pcap_out_dir: String::new(),
            pcap_naming: 0,
            pcap_payload: false,
            pcap_verify: true,
            pcap_overwrite: false,
            pcap_running: false,
            pcap_progress: 0.0,
            pcap_note: String::new(),
            pcap_batch_total: 0,
            pcap_batch_done: 0,
            pcap_logs: Vec::new(),
            pcap_autostart: false,
            pcap_cancel: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            pcap_tx,
            pcap_rx,
            settings_msg: String::new(),
            public_ip: None,
            public_ip_failed: false,
            public_ip_rx: None,
        };

        app.refresh_public_ip();

        // 调试钩子：指定页面、主题、预填参数、启动即执行
        if let Ok(key) = std::env::var("TOOLBOX_PAGE") {
            if let Some(page) = Page::all().into_iter().find(|p| p.key() == key.trim()) {
                app.page = page;
            }
        }
        if let Ok(t) = std::env::var("TOOLBOX_THEME") {
            let mode = if t.trim() == "light" {
                ThemeMode::Light
            } else {
                ThemeMode::Dark
            };
            app.theme = mode;
            theme::apply(&cc.egui_ctx, mode);
        }
        if let Ok(v) = std::env::var("TOOLBOX_SUBNET") {
            app.subnet_input = v;
            app.subnet_rows = crate::net::subnet_rows(&app.subnet_input);
        }
        if let Ok(v) = std::env::var("TOOLBOX_CODEC_INPUT") {
            app.codec_input = v;
            app.codec_out = crate::codec::apply_codec(app.codec_mode, &app.codec_input);
        }
        if let Ok(h) = std::env::var("TOOLBOX_PING") {
            if !h.trim().is_empty() {
                app.ping_host = h;
                app.start_ping();
            }
        }
        if let Ok(h) = std::env::var("TOOLBOX_TRACE") {
            if !h.trim().is_empty() {
                app.trace_host = h;
                app.start_trace();
            }
        }
        if let Ok(v) = std::env::var("TOOLBOX_PCAP") {
            let paths: Vec<std::path::PathBuf> = v
                .split([';', ','])
                .map(|s| s.trim().trim_matches('"'))
                .filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from)
                .collect();
            app.pcap_add_paths(paths);
        }
        if let Ok(v) = std::env::var("TOOLBOX_PCAP_OUT") {
            app.pcap_out_dir = v;
        }
        if let Ok(v) = std::env::var("TOOLBOX_PCAP_MAP") {
            for pair in v.split([';', ',']) {
                if let Some((old, new)) = pair.split_once('=') {
                    let old = old.trim();
                    let new = new.trim();
                    if !old.is_empty() && !new.is_empty() {
                        app.pcap_rows.push(PcapMapRow {
                            old: old.to_string(),
                            new: new.to_string(),
                            count: 0,
                        });
                    }
                }
            }
        }
        app.pcap_autostart = std::env::var("TOOLBOX_PCAP_START")
            .map(|v| v.trim() == "1")
            .unwrap_or(false);
        app
    }

    /// 后台查一次公网地址（避免阻塞界面）。
    pub fn refresh_public_ip(&mut self) {
        if self.public_ip_rx.is_some() {
            return;
        }
        self.public_ip = None;
        self.public_ip_failed = false;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(crate::net::public_ipv4());
        });
        self.public_ip_rx = Some(rx);
    }

    fn drain_public_ip(&mut self) {
        let Some(rx) = self.public_ip_rx.take() else {
            return;
        };
        match rx.try_recv() {
            Ok(Some(ip)) => self.public_ip = Some(ip),
            Ok(None) => self.public_ip_failed = true,
            Err(std::sync::mpsc::TryRecvError::Empty) => self.public_ip_rx = Some(rx),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => self.public_ip_failed = true,
        }
    }

    /// 关于页用的公网地址文案。
    pub fn public_ip_text(&self) -> String {
        match (&self.public_ip, self.public_ip_failed) {
            (Some(ip), _) => ip.clone(),
            (None, true) => "未获取到（无网络或被拦截）".to_string(),
            _ => "查询中…".to_string(),
        }
    }

    pub fn save_config(&self) {
        config::save(&[
            (
                "theme".into(),
                if self.theme == ThemeMode::Light {
                    "light".into()
                } else {
                    "dark".into()
                },
            ),
            ("probe_timeout".into(), format!("{:.1}", self.probe_timeout)),
            ("ping_ports".into(), self.ping_ports.clone()),
            ("subnet_input".into(), self.subnet_input.clone()),
            ("ping_host".into(), self.ping_host.clone()),
            ("trace_host".into(), self.trace_host.clone()),
            ("codec_mode".into(), self.codec_mode.to_string()),
        ]);
    }
}

// ------------------------------------------------------------------ 通用控件

pub fn section_title(ui: &mut egui::Ui, text: &str) {
    ui.add_space(2.0);
    ui.label(
        RichText::new(text)
            .size(13.0)
            .strong()
            .color(ui.visuals().text_color()),
    );
    ui.add_space(4.0);
}

pub fn muted(ui: &mut egui::Ui, text: &str) {
    let color = ui.visuals().weak_text_color();
    ui.label(RichText::new(text).size(12.0).color(color));
}

pub fn palette_of(ui: &egui::Ui) -> theme::Palette {
    if ui.visuals().dark_mode {
        theme::DARK
    } else {
        theme::LIGHT
    }
}

pub fn card(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    let p = palette_of(ui);
    egui::Frame::NONE
        .fill(p.panel)
        .stroke(egui::Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            // 卡片按父级宽度撑满，避免内容少时挤在左边
            ui.set_min_width(ui.available_width());
            add(ui)
        });
}

pub fn badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::NONE
        .fill(color.gamma_multiply(0.18))
        .stroke(egui::Stroke::new(1.0, color.gamma_multiply(0.6)))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.0).color(color));
        });
}

pub fn product_title() -> String {
    format!("{PRODUCT}　v{VERSION}")
}

// ------------------------------------------------------------------ 主框架

impl eframe::App for App {
    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain_toolbox();
        self.drain_pcap();
        self.drain_public_ip();
        let ctx = root.ctx().clone();
        // 后台探测 / 追踪 / 改写期间必须持续出帧，否则收不到通道事件（egui 是按需重绘）
        if self.ping_rx.is_some()
            || self.trace_rx.is_some()
            || self.public_ip_rx.is_some()
            || self.pcap_running
        {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        let p = theme::palette(self.theme);

        egui::Panel::left("nav")
            .exact_size(208.0)
            .resizable(false)
            .frame(
                egui::Frame::NONE
                    .fill(p.sidebar)
                    .inner_margin(egui::Margin::symmetric(10, 12)),
            )
            .show(root, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(PRODUCT)
                            .size(17.0)
                            .strong()
                            .color(p.text),
                    );
                });
                ui.label(
                    RichText::new(format!("v{VERSION}"))
                        .size(11.5)
                        .color(p.muted),
                );
                ui.add_space(10.0);

                for page in Page::all() {
                    if let Some(group) = page.group() {
                        ui.add_space(9.0);
                        ui.label(RichText::new(group).size(11.0).color(p.muted));
                        ui.add_space(2.0);
                    } else {
                        ui.add_space(3.0);
                    }
                    let active = self.page == page;
                    let fill = if active {
                        p.sidebar_active
                    } else {
                        Color32::TRANSPARENT
                    };
                    let resp = egui::Frame::NONE
                        .fill(fill)
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(egui::Margin::symmetric(8, 5))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let color = if active { p.text } else { p.muted };
                                ui.label(RichText::new(page.title()).size(13.0).color(color));
                            });
                        })
                        .response
                        .interact(egui::Sense::click());
                    if resp.clicked() {
                        self.page = page;
                    }
                    if resp.hovered() && !active {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                }

                // 地址信息贴到侧栏最下方：先吃掉剩余高度
                let busy = self.ping_running || self.trace_running;
                let need = if busy { 130.0 } else { 112.0 };
                let rest = ui.available_height() - need;
                if rest > 0.0 {
                    ui.add_space(rest);
                }
                ui.separator();
                ui.add_space(5.0);
                egui::Grid::new("side-addr")
                    .num_columns(2)
                    .spacing([8.0, 5.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("本机 IP").size(11.0).color(p.muted));
                        ui.label(
                            RichText::new(crate::net::local_ipv4().unwrap_or_else(|| "未获取到".into()))
                                .size(11.5)
                                .monospace()
                                .color(p.text),
                        );
                        ui.end_row();

                        ui.label(RichText::new("公网 IP").size(11.0).color(p.muted));
                        let (text, color) = match (&self.public_ip, self.public_ip_failed) {
                            (Some(ip), _) => (ip.clone(), p.text),
                            (None, true) => ("未获取到".to_string(), p.muted),
                            _ => ("查询中…".to_string(), p.muted),
                        };
                        let resp = ui
                            .add(
                                egui::Label::new(
                                    RichText::new(text).size(11.5).monospace().color(color),
                                )
                                .sense(egui::Sense::click()),
                            )
                            .on_hover_text("点击重新查询");
                        if resp.clicked() {
                            self.refresh_public_ip();
                        }
                        if resp.hovered() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        }
                        ui.end_row();
                    });
                if busy {
                    ui.add_space(3.0);
                    muted(ui, "后台任务进行中…");
                }
            });

        egui::Panel::top("header")
            .frame(
                egui::Frame::NONE
                    .fill(p.window)
                    .inner_margin(egui::Margin::symmetric(18, 10)),
            )
            .show(root, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(self.page.title())
                                .size(18.0)
                                .strong()
                                .color(p.text),
                        );
                        muted(ui, self.page.desc());
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(p.window)
                    .inner_margin(egui::Margin::symmetric(18, 12)),
            )
            .show(root, |ui| match self.page {
                Page::Subnet => self.page_subnet(ui),
                Page::Ping => self.page_ping(ui),
                Page::Trace => self.page_trace(ui),
                Page::Pcap => self.page_pcap(ui),
                Page::Codec => self.page_codec(ui),
                Page::Settings => self.page_settings(ui),
                Page::About => self.page_about(ui),
            });
    }
}
