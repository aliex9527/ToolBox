//! 轻量配置持久化：Windows `%APPDATA%\工具箱\toolbox.ini`。

use std::collections::HashMap;
use std::path::PathBuf;

pub fn config_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("工具箱");
    }
    // 没有用户目录时退回 exe 同级的 data 目录
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("data")))
        .unwrap_or_else(std::env::temp_dir)
}

pub fn config_path() -> PathBuf {
    config_dir().join("toolbox.ini")
}

pub fn load() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(text) = std::fs::read_to_string(config_path()) else {
        return map;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

pub fn save(pairs: &[(String, String)]) {
    let path = config_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let mut body = String::from("# 工具箱配置\n");
    for (k, v) in pairs {
        // 换行会破坏 kv 结构，这里压成空格
        let flat = v.replace(['\r', '\n'], " ");
        body.push_str(&format!("{k}={flat}\n"));
    }
    let _ = std::fs::write(path, body);
}
