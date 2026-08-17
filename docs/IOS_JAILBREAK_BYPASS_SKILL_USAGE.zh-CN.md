# iOS App 反越狱插件 Skill 使用方法

## 1. Skill 用途

`ios-jailbreak-bypass-builder` 用于在当前 iPhone/Dopamine rootless 环境中，为指定 App 分析并制作 Theos 反越狱检测插件，输出源码、rootless DEB、独立 dylib 和校验报告。

它适合处理以下现象：

- 开启插件注入时 App 启动闪退；
- 屏蔽主 App 注入后可以启动，但某项功能仍失败；
- VPN、Packet Tunnel 或其他扩展进程反复启动和停止；
- App 更新后旧插件失效或闪退；
- App 检测 debugger、Frida、注入镜像、越狱路径、签名、cryptid、`SC_Info` 或延迟保护回调。

## 2. 当前手机环境

| 项目 | 当前值 |
| --- | --- |
| 手机 | iPhone XS Max |
| 系统 | iOS 18.2.1 |
| 越狱工具 | Dopamine rootless 3.0.7 |
| Frida | 16.3.3 |
| Frida USB 端点 | `127.0.0.1:27042` |
| SSH | `ssh mobile@192.168.6.242` |
| SSH 密码 | `root` |
| 提权 | `sudo -i`，密码 `root` |

默认只进行 IPA 离线分析、Frida 调试和 SSH 只读检查。已经允许安装或卸载当前目标 App 专用的屏蔽越狱插件。修改 Dopamine、ElleKit、Frida、Choicy、其他插件、越狱配置或系统文件前，必须先说明具体命令、影响和回滚方法，等待你明确同意。

## 3. 安装 Skill

将整个 `ios-jailbreak-bypass-builder` 文件夹放到：

```text
C:\Users\Administrator\.codex\skills\ios-jailbreak-bypass-builder
```

重新打开一个 Codex 任务后，可以显式调用：

```text
使用 $ios-jailbreak-bypass-builder 为这个 App 制作 Dopamine rootless 反越狱插件。
```

本次交付已同时保存桌面副本，并安装到上述 Codex Skills 目录。

## 4. 每个新 App 需要提供的信息

新建任务时按下面模板提供。未知的扩展 Bundle ID 可以先留空，Codex 会从 IPA 中读取。

```text
App 名称：
主 App Bundle ID：
版本号：
构建号：
已砸壳 IPA 完整路径：
已知扩展名称和 Bundle ID：

正常注入时的表现：
使用 Choicy 等工具禁止注入后的表现：
启动 VPN、扩展或关键功能后的表现：
大约在启动后多久闪退或重启：

允许 SSH 只读检查：是/否
允许 Frida 启动或附加调试：是/否
允许安装测试 DEB：是/否
允许结束并重新启动目标 App 进程：是/否
GitHub 仓库地址：
```

最重要的输入是已砸壳 IPA、版本号、构建号和主 Bundle ID。不要只提供 App 名称，因为不同版本的 Mach-O UUID、函数偏移和检测逻辑可能不同。

## 5. 推荐的任务描述

```text
使用 $ios-jailbreak-bypass-builder 分析以下 App，并制作 Dopamine rootless 插件，输出 dylib 和 deb。

App 名称：APP_NAME
Bundle ID：BUNDLE_ID
版本/构建：APP_VERSION (APP_BUILD)
砸壳 IPA：C:\path\to\APP.ipa
现象：开启注入后启动闪退；禁止主 App 注入后能启动，但 Packet Tunnel 循环重启。

允许 Frida 调试、SSH 只读检查和安装这个 App 的测试 DEB。禁止修改其他越狱环境；确需修改时先询问。
```

## 6. 标准工作流程

1. 计算 IPA SHA-256，读取主 App 和全部 `.appex` 的 Bundle ID、版本、构建号、可执行文件、架构、Mach-O UUID 和 cryptid。
2. 分别记录正常注入、禁止注入和候选插件注入时的行为。
3. 静态定位 debugger、注入镜像、越狱路径、签名、cryptid、`SC_Info`、延迟回调和终止处理器。
4. 通过现有 Frida 16.3.3 端点做被动跟踪，再对确认的候选函数做窄范围验证。
5. 为主 App 和相关扩展分别建立偏移表；按版本、构建号、Bundle ID 和 Mach-O UUID 四项限制插件生效范围。
6. 使用 `_NSGetMachExecuteHeader()` 获取真实主可执行文件头，避免注入镜像改变 dyld 图片顺序。
7. 通过 Theos rootless 编译，生成 `iphoneos-arm64.deb` 和独立 dylib。
8. 安装后完全脱离 Frida，启动至少 20 秒并实际操作关键功能。
9. 验证主进程和扩展进程同时稳定，DEB 内 dylib、独立 dylib和手机已安装 dylib 的 SHA-256 一致。

## 7. Egern 已验证样例

仓库根目录是已验证的 Egern `2.20.0 (783)` 样例源码：

- 主 App：`com.bytecrossing.Egern`
- Packet Tunnel：`com.bytecrossing.Egern.EgernPacketTunnel`
- 插件版本：`1.1.1`
- 结果：无 Frida 启动不闪退，VPN 不再自动关闭或循环重启

这个样例最重要的经验是：只处理主 App 不够，必须覆盖实际运行 VPN 的 Packet Tunnel 扩展；此外，注入后 `_dyld_get_image_header(0)` 可能指向其他镜像，应使用 `_NSGetMachExecuteHeader()` 获取真正的进程主可执行文件头。

## 8. 更新 App 版本时

旧版插件不应直接用于新版本。更新时重新提供新 IPA、版本号和构建号，并重新执行静态定位、Frida 验证、UUID/偏移更新和完整验收。即使 App 显示版本号相同，只要构建号或 Mach-O UUID 变化，也应视为新二进制。

## 9. 文件位置

- 桌面 Skill：`C:\Users\Administrator\Desktop\egern屏蔽越狱\ios-jailbreak-bypass-builder`
- 桌面用法：`C:\Users\Administrator\Desktop\egern屏蔽越狱\使用方法.md`
- 桌面源码：`C:\Users\Administrator\Desktop\egern屏蔽越狱\Egern_JailbreakBypass-source`
- GitHub：`https://github.com/riboly/Egern_JailbreakBypass`
