# AGENTS.md — sso-263

零依赖 Node.js 网关（单文件 `server.js`），把已有认证系统接入 263 企业邮箱 WebMail SSO。支持 `trusted_headers`（Authelia + Nginx Proxy Manager 转发 `Remote-*` 头）和 `exchange_code`（一次性换码）两种模式。

## 路由

`GET /` 主入口 · `GET /auth/callback` 换码回调 · `GET /sso/mail` 生成 263 SSO 链接并 302 · `GET /debug/session` 联调用

## 常用命令

```bash
cp .env.example .env
npm start
node --check server.js
docker compose up -d --build
```

## 约定

- 保持零运行时依赖，只用 Node 20 标准库；不要引入 express 等框架。
- 配置全部来自环境变量，新增变量同步更新 `.env.example` 和 README。
- 审计日志时间戳使用 `+08:00` 时区；可信头中的中文显示名需正确解码，避免乱码。

## 安全

- `trusted_headers` 模式只能在反向代理后使用，且服务端口不得直接暴露公网，否则身份头可被伪造。
- `API_SECRET`、`SESSION_SECRET`、`AUTH_EXCHANGE_TOKEN` 等只放 `.env`，不得提交或写入日志。
- `/debug/session` 不得输出密钥或签名原文。
