//! yuju：Linux 运维工具箱。
//!
//! 模块划分：
//! - [`ops`]：功能目录（系统、测试、工具、Docker、AI 相关），每项生成可预览的执行计划
//! - [`system`]：读取 /proc 采集系统状态并给出体检结论（顶部概览）
//! - [`net`]：默认路由、监听端口与出口 IP 查询
//! - [`pkg`]：包管理器识别与常用工具目录
//! - [`exec`]：命令描述、提权与后台任务
//! - [`ui`]：Ratatui 终端界面
//! - [`i18n`]：界面多语言（中文 / English）

pub mod cli;
pub mod config;
pub mod exec;
pub mod i18n;
pub mod net;
pub mod ops;
pub mod pkg;
pub mod system;
pub mod ui;
