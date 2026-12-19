//! 关于页：版本信息、工具清单与免责声明。

use eframe::egui;
use egui::RichText;

use super::{card, muted, palette_of, section_title, App};
use crate::{PRODUCT, VERSION};

const TOOLS: &[(&str, &str)] = &[
    ("子网计算", "CIDR / 掩码 / 通配符 / 网络与广播地址 / 可用范围，/31 与 /32 按 RFC 处理"),
    ("主机存活探测", "TCP 退化探测，端口列表可自定义（含区间），免管理员权限与 ICMP"),
    (
        "路径追踪",
        "ICMP 逐跳探测（每跳 3 次采样，给最快/平均往返与丢包），免管理员权限，结果逐跳出现、可随时停止",
    ),
    (
        "PCAP 改写",
        "按映射改写 pcap / pcapng 里的 IPv4 / IPv6 地址，重算 IP 与 TCP/UDP 校验和，可选载荷文本替换与写后校验",
    ),
    ("编解码", "Base64 / Base64URL / Hex / URL / HTML / 时间戳，MD5 / SHA1 / SHA256 / SHA512"),
];

impl App {
    pub(super) fn page_about(&mut self, ui: &mut egui::Ui) {
        let p = palette_of(ui);
        egui::ScrollArea::vertical().show(ui, |ui| {
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(PRODUCT)
                            .size(22.0)
                            .strong()
                            .color(p.text),
                    );
                    ui.add_space(6.0);
                    egui::Frame::NONE
                        .fill(p.accent.gamma_multiply(0.18))
                        .stroke(egui::Stroke::new(1.0, p.accent.gamma_multiply(0.6)))
                        .corner_radius(egui::CornerRadius::same(4))
                        .inner_margin(egui::Margin::symmetric(7, 2))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!("v{VERSION}"))
                                    .size(12.0)
                                    .color(p.accent),
                            );
                        });
                });
                muted(ui, "网络与编解码工具 · Rust 独立版");
                ui.add_space(8.0);
                ui.label(
                    RichText::new(
                        "网络与编解码常用工具集，单文件绿色版：不写注册表、不安装服务，配置只保存在本机一个 ini 文件里。\
                         除启动时向公共接口查询一次本机公网地址（仅用于界面显示）外，不做任何联网通信。",
                    )
                    .size(13.0),
                );
            });

            ui.add_space(8.0);

            card(ui, |ui| {
                section_title(ui, "工具清单");
                egui::Grid::new("about-tools")
                    .num_columns(2)
                    .spacing([18.0, 8.0])
                    .show(ui, |ui| {
                        for (name, desc) in TOOLS {
                            ui.label(RichText::new(*name).size(12.5).strong().color(p.text));
                            ui.add(
                                egui::Label::new(RichText::new(*desc).size(12.0).color(p.muted))
                                    .wrap(),
                            );
                            ui.end_row();
                        }
                    });
            });

            ui.add_space(8.0);

            card(ui, |ui| {
                section_title(ui, "运行信息");
                egui::Grid::new("about-runtime")
                    .num_columns(2)
                    .spacing([18.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("构建配置");
                        muted(ui, if cfg!(debug_assertions) { "debug" } else { "release" });
                        ui.end_row();

                        ui.label("界面后端");
                        muted(ui, "egui / eframe（glow）");
                        ui.end_row();

                        ui.label("配置文件");
                        muted(ui, &crate::config::config_path().display().to_string());
                        ui.end_row();

                        ui.label("本机出口地址");
                        muted(
                            ui,
                            &crate::net::local_ipv4().unwrap_or_else(|| "未获取到".into()),
                        );
                        ui.end_row();

                        ui.label("公网出口地址");
                        muted(ui, &self.public_ip_text());
                        ui.end_row();
                    });
            });

            ui.add_space(8.0);

            card(ui, |ui| {
                section_title(ui, "免责声明");
                ui.label(
                    RichText::new(
                        "本工具仅用于已获得授权的网络排障、资产自查与教学演示。使用者应自行确保对目标拥有\
                         合法测试授权，并遵守所在地法律法规。因未经授权使用本工具造成的任何后果，由使用者自行承担。",
                    )
                    .size(12.0)
                    .color(p.muted),
                );
            });
            ui.add_space(12.0);
        });
    }
}
