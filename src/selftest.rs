//! 无界面自检：`Toolbox.exe --selftest`，验证子网换算、端口解析、编解码与 tracert 解析。

use crate::codec;
use crate::net;

macro_rules! say {
    ($ok:expr, $total:expr, $lines:expr, $name:expr, $pass:expr, $detail:expr) => {{
        let pass: bool = $pass;
        $total += 1;
        if pass {
            $ok += 1;
        }
        let line = format!(
            "[{}] {}{}",
            if pass { "PASS" } else { "FAIL" },
            $name,
            if $detail.is_empty() {
                String::new()
            } else {
                format!(" — {}", $detail)
            }
        );
        println!("{line}");
        $lines.push(line);
    }};
}

pub fn run() -> i32 {
    let mut ok = 0usize;
    let mut total = 0usize;
    let mut lines: Vec<String> = Vec::new();

    // ---------------------------------------------------------------- 子网
    let rows = net::subnet_rows("192.168.1.10/24");
    let get = |key: &str| -> String {
        rows.iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    say!(
        ok,
        total,
        lines,
        "子网 /24 网络地址",
        get("网络地址") == "192.168.1.0",
        get("网络地址")
    );
    say!(
        ok,
        total,
        lines,
        "子网 /24 广播地址",
        get("广播地址") == "192.168.1.255",
        get("广播地址")
    );
    say!(
        ok,
        total,
        lines,
        "子网 /24 可用主机数",
        get("可用主机数") == "254 个",
        get("可用主机数")
    );
    say!(
        ok,
        total,
        lines,
        "子网 掩码写法 255.255.255.0",
        net::subnet_rows("10.0.0.5 255.255.255.0")
            .iter()
            .any(|(k, v)| k == "CIDR" && v == "10.0.0.0/24"),
        "".to_string()
    );
    let p2p = net::subnet_rows("10.1.2.3/31");
    say!(
        ok,
        total,
        lines,
        "子网 /31 点对点两个可用",
        p2p.iter()
            .any(|(k, v)| k == "可用主机数" && v == "2 个"),
        p2p.iter()
            .find(|(k, _)| k == "可用主机数")
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    );
    let single = net::subnet_rows("10.1.2.3/32");
    say!(
        ok,
        total,
        lines,
        "子网 /32 单主机",
        single.iter()
            .any(|(k, v)| k == "可用主机数" && v == "1 个"),
        "".to_string()
    );
    let bad_mask = net::subnet_rows("1.2.3.4 255.0.255.0");
    say!(
        ok,
        total,
        lines,
        "子网 非法掩码被拒绝",
        bad_mask.iter().any(|(k, _)| k == "错误"),
        bad_mask
            .first()
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    );
    let bad_prefix = net::subnet_rows("1.2.3.4/33");
    say!(
        ok,
        total,
        lines,
        "子网 前缀 33 被拒绝",
        bad_prefix.iter().any(|(k, _)| k == "错误"),
        "".to_string()
    );

    // ---------------------------------------------------------------- 端口
    let ports = net::parse_ports("443, 80 80 22, 8000-8002");
    say!(
        ok,
        total,
        lines,
        "端口解析 / 去重排序 / 区间",
        ports == vec![22, 80, 443, 8000, 8001, 8002],
        format!("{ports:?}")
    );
    let (h, p) = net::split_host_port("example.com:8443");
    say!(
        ok,
        total,
        lines,
        "主机端口拆分",
        h == "example.com" && p == Some(8443),
        format!("{h} / {p:?}")
    );

    // ---------------------------------------------------------------- 编解码
    let b64 = codec::apply_codec(0, "Hello, 工具箱");
    let back = codec::apply_codec(1, &b64);
    say!(
        ok,
        total,
        lines,
        "Base64 往返",
        back == "Hello, 工具箱" && b64 == "SGVsbG8sIOW3peWFt+eusQ==",
        b64
    );
    let b64url = codec::apply_codec(2, "a?b>c~d");
    say!(
        ok,
        total,
        lines,
        "Base64URL 往返",
        codec::apply_codec(3, &b64url) == "a?b>c~d",
        b64url
    );
    let hx = codec::apply_codec(4, "AB");
    say!(
        ok,
        total,
        lines,
        "Hex 往返",
        hx == "4142" && codec::apply_codec(5, &hx) == "AB",
        hx
    );
    let u = codec::apply_codec(6, "a b/中");
    say!(
        ok,
        total,
        lines,
        "URL 编码",
        u == "a%20b%2F%E4%B8%AD" && codec::apply_codec(7, &u) == "a b/中",
        u
    );
    say!(
        ok,
        total,
        lines,
        "MD5(\"abc\")",
        codec::apply_codec(8, "abc") == "900150983cd24fb0d6963f7d28e17f72",
        codec::apply_codec(8, "abc")
    );
    say!(
        ok,
        total,
        lines,
        "SHA1(\"abc\")",
        codec::apply_codec(9, "abc") == "a9993e364706816aba3e25717850c26c9cd0d89d",
        codec::apply_codec(9, "abc")
    );
    say!(
        ok,
        total,
        lines,
        "SHA256(\"abc\")",
        codec::apply_codec(10, "abc")
            == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        codec::apply_codec(10, "abc")
    );
    say!(
        ok,
        total,
        lines,
        "SHA512 长度",
        codec::apply_codec(11, "abc").len() == 128,
        "".to_string()
    );
    say!(
        ok,
        total,
        lines,
        "HTML 转义往返",
        codec::apply_codec(13, &codec::apply_codec(12, "<a & b>")) == "<a & b>",
        "".to_string()
    );
    say!(
        ok,
        total,
        lines,
        "时间 → 时间戳",
        codec::apply_codec(15, "2024-01-01 00:00:00") == "1704067200",
        codec::apply_codec(15, "2024-01-01 00:00:00")
    );

    // ---------------------------------------------------------------- tracert
    let sample = "通过最多 30 个跃点跟踪\n\n  1    <1 毫秒    1 ms    1 ms  192.168.1.1\n  2     *        *        *     请求超时。\n  3     8 ms     9 ms     8 ms  10.0.0.1\n";
    let hops = net::parse_tracert(sample);
    say!(
        ok,
        total,
        lines,
        "tracert 中文输出解析",
        hops.len() == 3
            && hops[0].hop == 1
            && hops[0].addr == "192.168.1.1"
            && hops[1].note == "超时"
            && hops[2].rtt == Some(8.0),
        format!("{} 跳", hops.len())
    );
    let sample_en = "  1     1 ms     1 ms     1 ms  10.0.0.254\n  2    12 ms    11 ms    13 ms  [2001:db8::1]\n";
    let hops_en = net::parse_tracert(sample_en);
    say!(
        ok,
        total,
        lines,
        "tracert 英文/带 [] 地址解析",
        hops_en.len() == 2 && hops_en[1].addr == "2001:db8::1",
        format!("{} 跳", hops_en.len())
    );

    // ---------------------------------------------------------------- 汇总
    let report = format!(
        "工具箱 自检报告\n版本：{}\n结果：{}/{} 项通过\n\n{}\n",
        crate::VERSION,
        ok,
        total,
        lines.join("\n")
    );
    let path = std::path::Path::new("selftest_report.txt");
    let _ = std::fs::write(path, &report);
    println!("\n结果：{ok}/{total} 项通过");
    println!("报告已写入 {}", path.display());
    if ok == total { 0 } else { 1 }
}
