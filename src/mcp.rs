//! 轻量标准 MCP (Model Context Protocol) JSON-RPC 2.0 over stdio 服务器。
//! 运行 `phishprobe mcp` 即可被 Antigravity / Claude / Cursor 等 AI Agent 接入调用。

use crate::analyzers::brand_zh::BrandRules;
use crate::analyzers::scan_single_url;
use crate::config::ScanConfig;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::time::Duration;

pub async fn handle_jsonrpc_line(
    line: &str,
    base_cfg: &ScanConfig,
    rules: &BrandRules,
) -> Option<Value> {
    let clean = line.trim().trim_start_matches('\u{feff}');
    let req: Value = match serde_json::from_str(clean) {
        Ok(v) => v,
        Err(e) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Invalid JSON: {e}") }
            }));
        }
    };

    let id = req.get("id").cloned();
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();

    // JSON-RPC Notification (无 id) 不返回响应
    if method.starts_with("notifications/") || id.is_none() {
        return None;
    }
    let id = id.unwrap_or(Value::Null);

    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "phishprobe",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        })),
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "scan_url",
                        "description": "对未知网址执行完整五维并发安全体检（抗 SSRF/DNS Rebinding 多跳追踪 + 原生 TLS 证书链 + RDAP 域名年龄 + 中文/高校品牌仿冒 + HTML 凭据收割嗅探 + 开源威胁情报）。",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "url": { "type": "string", "description": "待体检的目标网址" },
                                "timeout_secs": { "type": "integer", "description": "单跳与审计超时秒数，默认 6", "default": 6 }
                            },
                            "required": ["url"]
                        }
                    },
                    {
                        "name": "analyze_url_offline",
                        "description": "纯离线零发包 URL 安全预检（毫秒级检查抗 SSRF/非法协议、IDN/Punycode 同形异义字、中文高校/大厂品牌仿冒、可疑后缀与本地离线情报）。",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "url": { "type": "string", "description": "待离线预检的目标网址" }
                            },
                            "required": ["url"]
                        }
                    }
                ]
            }
        })),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(Value::Null);
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let args = params.get("arguments").cloned().unwrap_or(Value::Null);
            let url = match args.get("url").and_then(Value::as_str) {
                Some(u) if !u.trim().is_empty() => u,
                _ => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "Missing required string parameter `url`" }
                    }));
                }
            };

            let mut cfg = base_cfg.clone();
            match name {
                "scan_url" => {
                    cfg.offline = false;
                    if let Some(t) = args.get("timeout_secs").and_then(Value::as_u64) {
                        cfg.timeout = Duration::from_secs(t.clamp(2, 20));
                    }
                }
                "analyze_url_offline" => {
                    cfg.offline = true;
                }
                other => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("Unknown tool: {other}") }
                    }));
                }
            }

            let report = scan_single_url(url, &cfg, rules).await;
            let text = serde_json::to_string_pretty(&report)
                .unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"));

            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [
                        { "type": "text", "text": text }
                    ],
                    "isError": false
                }
            }))
        }
        other => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {other}") }
        })),
    }
}

pub async fn run_mcp_stdio(base_cfg: ScanConfig, rules: BrandRules) -> anyhow::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_jsonrpc_line(trimmed, &base_cfg, &rules).await {
            let serialized = serde_json::to_string(&resp)?;
            writeln!(stdout, "{serialized}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}
