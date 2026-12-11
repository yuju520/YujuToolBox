//! 二进制级别的集成测试：只运行只读子命令。

use std::process::{Command, Stdio};

fn yuju() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_yuju"));
    // 隔离用户配置
    c.env("XDG_CONFIG_HOME", std::env::temp_dir().join("yuju-it-config"));
    c.stdin(Stdio::null());
    c
}

#[test]
fn help_lists_subcommands() {
    let out = yuju().arg("--help").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for sub in ["status", "list", "plan", "run", "config"] {
        assert!(text.contains(sub), "missing {sub} in help:\n{text}");
    }
}

#[test]
fn status_json_is_valid() {
    let out = yuju().args(["status", "--json"]).output().unwrap();
    let code = out.status.code().unwrap();
    assert!(code == 0 || code == 2, "{}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["snapshot"]["cpu_cores"].as_u64().unwrap() >= 1);
    assert!(v["snapshot"]["mem"]["total"].as_u64().unwrap() > 0);
    let hints = v["hints"].as_array().unwrap();
    assert!(!hints.is_empty());
    // 与文本输出相同：存在严重问题时退出码为 2
    let crit = hints.iter().any(|h| h["level"] == "Crit");
    assert_eq!(code == 2, crit, "{hints:?}");
}

#[test]
fn status_text_exit_code_is_0_or_2() {
    let out = yuju().arg("status").output().unwrap();
    let code = out.status.code().unwrap();
    assert!(code == 0 || code == 2, "unexpected exit code {code}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("内核"));
}

#[test]
fn list_shows_every_category() {
    let out = yuju().arg("list").output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    for want in [
        "系统",
        "测试",
        "工具",
        "Docker",
        "── ✦ AI ──",
        "网络",
        "SSH 安全",
        "ai.cli",
        "docker.ipv6",
        "sys.ssh_port",
        "bench.ipquality",
        "docker.mirror",
        "ai.dns",
    ] {
        assert!(text.contains(want), "missing {want}:\n{text}");
    }
}

#[test]
fn plan_prints_commands_without_running() {
    let out = yuju().args(["plan", "bench.ipquality"]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("-o \"$tmp\" https://IP.Check.Place"), "{text}");
    assert!(text.contains("外部脚本"), "{text}");
    // 未知功能与无效输入报错
    assert!(!yuju().args(["plan", "nope"]).output().unwrap().status.success());
    let bad = yuju().args(["plan", "sys.hostname", "bad name"]).output().unwrap();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("主机名"));
}

#[test]
fn run_dry_run_does_not_change_system() {
    let out = yuju()
        .args(["--dry-run", "run", "bench.ipprio", "v4", "--yes"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("演练模式"), "{text}");
    assert!(text.contains("/etc/gai.conf"), "{text}");
}

#[test]
fn dry_run_also_covers_self_management() {
    // 不经过执行计划的子命令在演练模式下也不做修改
    let dir = std::env::temp_dir().join(format!("yuju-it-dry-{}", std::process::id()));
    let path = dir.join("config.toml");
    let out = yuju()
        .args(["--dry-run", "config", "--init", "--config"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("演练模式"));
    assert!(!path.exists() && !dir.exists());
    let out = yuju().args(["--dry-run", "install"]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("[演练模式] 将把"));
}

#[test]
fn run_requires_confirmation_without_tty() {
    let out = yuju().args(["run", "sys.tcp"]).output().unwrap();
    assert!(!out.status.success());
}

#[test]
fn config_init_and_invalid_config() {
    let dir = std::env::temp_dir().join(format!("yuju-it-{}", std::process::id()));
    let path = dir.join("config.toml");
    let out = yuju()
        .args(["config", "--init", "--config"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(out.status.success());
    let written = std::fs::read_to_string(&path).unwrap();
    assert!(written.contains("refresh_ms"));

    std::fs::write(&path, "refresh_ms = \"oops\"").unwrap();
    let out = yuju().args(["status", "--config"]).arg(&path).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("配置文件"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ui_refuses_without_terminal() {
    let out = yuju().stdout(Stdio::piped()).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("终端"));
}
