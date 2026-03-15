# AWDP-Helper-Tool

一个基于 Java 21 + Ghidra 的可分发安全分析/自动修补工具（面向 ELF：dangling pointers、stack overflow、危险调用等）。

**分发包不包含 Ghidra 本体**，首次运行时如果未检测到本地 Ghidra，会自动从官方 GitHub Release 下载并解压到工具目录。

## 运行（最终分发包）

目录结构固定如下（不包含 Ghidra；首次运行会自动下载到 `ghidra/`）：

```
AWDP-Helper-Tool/
├── bin/
│   ├── awdp-helper-tool.sh
│   └── awdp-helper-tool.bat
├── lib/
│   └── awdp-helper-tool-all.jar
├── ghidra-version.txt
└── README.md
```

Linux/macOS：

```bash
./bin/awdp-helper-tool.sh [args...]
```

如需控制内存上限或追加 JVM 参数，可设置：

```bash
AWDP_MAX_HEAP=1G ./bin/awdp-helper-tool.sh
AWDP_JAVA_OPTS="--add-opens=java.base/java.net=ALL-UNNAMED" ./bin/awdp-helper-tool.sh
```

Windows：

```bat
bin\awdp-helper-tool.bat [args...]
```

要求：本机需要 **Java 21 或更高版本**（脚本会优先使用 `JAVA_HOME`，否则使用系统 `java`）。

### Ghidra 位置/下载行为

- 脚本会按顺序查找：`GHIDRA_HOME` 环境变量 → `./ghidra/`（开发布局）→ `./ghidra/ghidra_*`（自动下载布局）
- 如果都找不到，会调用 GitHub API 下载：优先 `ghidra-version.txt` 指定的版本，否则下载 `latest`
- 若你所在环境无法联网：请提前手动准备 Ghidra，并设置 `GHIDRA_HOME=<你的Ghidra目录>`

## 构建分发目录（开发者）

在项目根目录执行：

```bash
./gradlew releaseZip
```

如果本机没有安装 JDK 21，Gradle 会按项目配置自动下载匹配的 JDK 21 到 `~/.gradle/jdks/` 后再继续构建。

产物：

- 分发目录：`build/dist/AWDP-Helper-Tool/`
- 分发压缩包：`build/distributions/AWDP-Helper-Tool-0.2.1.zip`

如需固定 Ghidra 版本（避免未来 latest 变化）：构建时指定：

```bash
./gradlew releaseZip -PghidraVersion=11.1.2
```

## 开发迁移说明

Stage 管线迁移说明见：

- `docs/pipeline-stage-migration.md`
