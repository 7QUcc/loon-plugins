# loon-plugins

Loon 插件集合。

## 本地回环（LocalDevVPN 替代）

适用于支持 `[IP Rewrite]` 与 `include-tun` 的 **Loon 3.5.3 (Build 1007+)**，用于替代 LocalDevVPN（适配 SideStore、LiveContainer、StikDebug 等本机开发/侧载工具）。

### 导入链接

- **插件 Raw URL（在 Loon 中手动添加）**：
  ```
  https://raw.githubusercontent.com/7QUcc/loon-plugins/main/LocalDevLoopback.lpx
  ```
- **Loon 一键导入（iOS Safari 打开）**：
  ```
  loon://import?plugin=https%3A%2F%2Fraw.githubusercontent.com%2F7QUcc%2Floon-plugins%2Fmain%2FLocalDevLoopback.lpx
  ```

### 使用说明

1. 导入并启用插件后，**重新开关一次 Loon 主开关**使 TUN 路由生效。
2. 如 SideStore 设置中有 `Connection Config` → `Use Local VPN`，请关闭并将 `Device IP` 设为 `10.7.0.1`。
3. 如主配置启用了 `include-all-networks` 导致回环失败，建议关闭后重试。
4. 注意不要升级到已移除 `[IP Rewrite]` 的 Loon 3.5.4+ 版本。
