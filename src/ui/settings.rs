//! 设置页：外观、探测参数与配置文件位置。

use eframe::egui;
use egui::RichText;

use super::{card, muted, palette_of, section_title, App};
use crate::theme::{self, ThemeMode};

impl App {
    pub(super) fn page_settings(&mut self, ui: &mut egui::Ui) {
        let p = palette_of(ui);
        egui::ScrollArea::vertical().show(ui, |ui| {
            card(ui, |ui| {
                section_title(ui, "外观");
                ui.horizontal(|ui| {
                    for (mode, label) in [(ThemeMode::Dark, "深色"), (ThemeMode::Light, "浅色")] {
                        if ui.selectable_label(self.theme == mode, label).clicked()
                            && self.theme != mode
                        {
                            self.theme = mode;
                            theme::apply(ui.ctx(), mode);
                            self.save_config();
                        }
                    }
                });
                ui.add_space(2.0);
                muted(ui, "切换后立即生效，并记住到配置文件");
            });

            ui.add_space(8.0);

            card(ui, |ui| {
                section_title(ui, "探测参数");
                ui.horizontal(|ui| {
                    ui.label(RichText::new("单端口超时").color(p.text));
                    let changed = ui
                        .add(
                            egui::DragValue::new(&mut self.probe_timeout)
                                .range(0.2..=5.0)
                                .speed(0.1)
                                .fixed_decimals(1)
                                .suffix(" 秒"),
                        )
                        .changed();
                    if changed {
                        self.save_config();
                    }
                    muted(ui, "TCP 连接超时；探测按端口串行，端口多时建议调小");
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("默认端口").color(p.text));
                    let changed = ui
                        .add(
                            egui::TextEdit::singleline(&mut self.ping_ports)
                                .desired_width(220.0)
                                .hint_text("80,443,22,3389,445"),
                        )
                        .changed();
                    if changed {
                        self.save_config();
                    }
                    muted(ui, "支持 80,443 与 1-1024 混写");
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("恢复默认").clicked() {
                        self.probe_timeout = 1.5;
                        self.ping_ports = "80,443,22,3389,445".into();
                        self.settings_msg = "探测参数已恢复默认".into();
                        self.save_config();
                    }
                });
                if !self.settings_msg.is_empty() {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(&self.settings_msg)
                            .size(12.0)
                            .color(p.success),
                    );
                }
            });

            ui.add_space(8.0);

            card(ui, |ui| {
                section_title(ui, "配置文件");
                let path = crate::config::config_path();
                ui.label(
                    RichText::new(path.display().to_string())
                        .size(12.0)
                        .monospace()
                        .color(p.muted),
                );
                ui.add_space(4.0);
                muted(ui, "主题、超时、端口与上次输入都记在这里；删除该文件即回到出厂状态");
            });
            ui.add_space(12.0);
        });
    }
}
