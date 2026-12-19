//! 编解码：Base64 / Base64URL / Hex / URL / MD5 / SHA1 / SHA256 / SHA512 / HTML / 时间戳。

use chrono::TimeZone;
use sha2::Digest;

pub const MODES: [&str; 16] = [
    "Base64 编码",
    "Base64 解码",
    "Base64URL 编码",
    "Base64URL 解码",
    "Hex 编码",
    "Hex 解码",
    "URL 编码",
    "URL 解码",
    "MD5",
    "SHA1",
    "SHA256",
    "SHA512",
    "HTML 转义",
    "HTML 反转义",
    "时间戳 → 时间",
    "时间 → 时间戳",
];

pub fn apply_codec(mode: usize, input: &str) -> String {
    match mode {
        0 => b64_encode(input.as_bytes()),
        1 => b64_decode(input),
        2 => b64_encode(input.as_bytes())
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_string(),
        3 => b64_decode(&input.replace('-', "+").replace('_', "/")),
        4 => input.bytes().map(|b| format!("{b:02x}")).collect(),
        5 => {
            let cleaned: String = input.chars().filter(|c| c.is_ascii_hexdigit()).collect();
            let bytes: Vec<u8> = (0..cleaned.len() / 2)
                .filter_map(|i| u8::from_str_radix(&cleaned[i * 2..i * 2 + 2], 16).ok())
                .collect();
            String::from_utf8_lossy(&bytes).to_string()
        }
        6 => {
            let mut out = String::new();
            for b in input.as_bytes() {
                let c = *b as char;
                if c.is_ascii_alphanumeric() || "-_.~".contains(c) {
                    out.push(c);
                } else {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            out
        }
        7 => {
            let bytes = input.as_bytes();
            let mut out = Vec::new();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' && i + 2 < bytes.len() {
                    if let Ok(v) = u8::from_str_radix(&input[i + 1..i + 3], 16) {
                        out.push(v);
                        i += 3;
                        continue;
                    }
                }
                out.push(bytes[i]);
                i += 1;
            }
            String::from_utf8_lossy(&out).to_string()
        }
        8 => hex(md5::Md5::digest(input.as_bytes())),
        9 => hex(sha1::Sha1::digest(input.as_bytes())),
        10 => hex(sha2::Sha256::digest(input.as_bytes())),
        11 => hex(sha2::Sha512::digest(input.as_bytes())),
        12 => input
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;"),
        13 => input
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&amp;", "&"),
        14 => match input.trim().parse::<i64>() {
            Ok(sec) => chrono::Local
                .timestamp_opt(sec, 0)
                .single()
                .map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or_else(|| "时间戳超出范围".into()),
            Err(_) => "请输入秒级时间戳".into(),
        },
        _ => match chrono::NaiveDateTime::parse_from_str(input.trim(), "%Y-%m-%d %H:%M:%S") {
            Ok(dt) => dt.and_utc().timestamp().to_string(),
            Err(_) => "请按 2024-01-01 12:00:00 格式输入".into(),
        },
    }
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn b64_decode(s: &str) -> String {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for c in s.bytes().filter(|b| !b"= \r\n\t".contains(b)) {
        let idx = match B64.iter().position(|x| *x == c) {
            Some(i) => i as u32,
            None => continue,
        };
        buf = (buf << 6) | idx;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    String::from_utf8_lossy(&out).to_string()
}
