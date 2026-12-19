//! 编解码页：Base64 / Base64URL / Hex / URL / MD5 / SHA / HTML / 时间戳。

use eframe::egui;
use egui::RichText;

use super::{card, muted, palette_of, section_title, App};
use crate::codec::{apply_codec, MODES};

impl App {
    pub(super) fn page_codec(&mut self, ui: &mut egui::Ui) {
        let p = palette_of(ui);
        card(ui, |ui| {
            section_title(ui, "编解码 / 哈希 / 时间戳");
            ui.horizontal_wrapped(|ui| {
                for (i, name) in MODES.iter().enumerate() {
                    if ui
                        .selectable_label(self.codec_mode == i, *name)
                        .clicked()
                    {
                        self.codec_mode = i;
                        // 换模式后立刻用上一次的输入重算，省一次点击
                        if !self.codec_input.is_empty() {
                            self.codec_out = apply_codec(self.codec_mode, &self.codec_input);
                        }
                        self.save_config();
                    }
                }
            });
            ui.add_space(8.0);

            ui.label(RichText::new("输入").size(12.5).color(p.text));
            ui.add(
                egui::TextEdit::multiline(&mut self.codec_input)
                    .desired_rows(5)
                    .desired_width(f32::INFINITY)
                    .font(egui::TextStyle::Monospace),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.button("转换").clicked() {
                    self.codec_out = apply_codec(self.codec_mode, &self.codec_input);
                }
                if ui.button("复制结果").clicked() {
                    ui.ctx().copy_text(self.codec_out.clone());
                }
                if ui.button("互换").clicked() {
                    std::mem::swap(&mut self.codec_input, &mut self.codec_out);
                }
                if ui.button("清空").clicked() {
                    self.codec_input.clear();
                    self.codec_out.clear();
                }
                muted(ui, "长文本也可直接粘贴，结果可全选复制");
            });
            ui.add_space(6.0);

            ui.label(RichText::new("结果").size(12.5).color(p.text));
            // 结果区用更深的代码底色，和输入区区分开
            ui.visuals_mut().text_edit_bg_color = Some(p.code_bg);
            ui.add(
                egui::TextEdit::multiline(&mut self.codec_out)
                    .desired_rows(5)
                    .desired_width(f32::INFINITY)
                    .font(egui::TextStyle::Monospace),
            );
            if !self.codec_out.is_empty() {
                muted(ui, &format!("长度 {} 字符", self.codec_out.chars().count()));
            }
        });
    }
}
