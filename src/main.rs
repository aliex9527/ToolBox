//! 工具箱（Rust 独立版）入口：子网计算、主机存活探测、路径追踪、编解码。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod codec;
mod pcap;
mod config;
mod net;
mod selftest;
mod theme;
mod trace;
mod ui;

use eframe::egui;

pub const PRODUCT: &str = "工具箱";
pub const VERSION: &str = "1.0.0";

fn load_icon() -> Option<egui::IconData> {
    const RAW: &[u8] = include_bytes!("../assets/icon_64.rgba");
    if RAW.len() != 64 * 64 * 4 {
        return None;
    }
    Some(egui::IconData {
        rgba: RAW.to_vec(),
        width: 64,
        height: 64,
    })
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--selftest") {
        std::process::exit(selftest::run());
    }
    if args.iter().any(|a| a == "--version") {
        println!("{PRODUCT} v{VERSION}");
        return Ok(());
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1120.0, 780.0])
        .with_min_inner_size([900.0, 620.0])
        .with_title(ui::product_title());
    if let Some(icon) = load_icon() {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        &ui::product_title(),
        options,
        Box::new(|cc| Ok(Box::new(ui::App::new(cc)))),
    )
}
