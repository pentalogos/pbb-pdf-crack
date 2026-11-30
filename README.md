# pbb-pdf-crack

从**已激活的 pbb App**（`cn.com.pyc.pbb`）中读取运行时密钥，离线把 `.pbb` 里的 **PDF** 还原出来。

> ### 用途与免责声明（必读）
>
> **仅用于你自己加密、但原文件已丢失的资料的个人恢复。不要传播解密后的文件。**

>  完整说明见 [DISCLAIMER.md](DISCLAIMER.md)；加密方案的分析与评论见 [docs/CRYPTO_REVIEW.md](docs/CRYPTO_REVIEW.md)。

---

## 支持范围

| 项目                        | 状态                                                                                                       |
| ------------------------- | -------------------------------------------------------------------------------------------------------- |
| **PDF**（`.pbb`，App 3.6.8） | ✅ 实测通过                                                                                                   |
| **图片 / 视频 / 音频 / 其他**     | ⚠️ **未测试**。它们不走 PDF 的 `libmupdf` 路径（图片初步定位走 `libpyc_bodyguard`，视频走 `libijkffmpeg`），见 `docs/EXTENDING.md` |

本工具本身不绑定 payload 类型：它做的是“抓运行时密钥 + 解一段 ECB 密文”。
PDF 只是目前唯一**验证过**的 payload；密文段里实际装的是 PNG、JPEG、MP4还是别的，
取决于实际情况，令其他 Agent 扩展此工具能力时以实际文件头为准，不要预设。
`decrypt --force` 可以把解出来的原始字节直接写成 `.bin`，`probe --magic` 可以搜索任意自定义文件头。

---

## 运行平台：Windows / macOS / Linux 都可以

工具本身是**纯 Python 标准库 + adb**：

**要求：**

- Python **3.8+**（无第三方包）
- Android platform-tools（`adb`）
- 手机：**已 root**，也可以是临时root（优先 `su`，没有则自动尝试 Shizuku 的 `rish`）
- 目标文件已经在**这台手机上激活**，并且**当前正被 App 打开**

---

## 安装

```bash
git clone <这个仓库的地址> pbb-pdf-crack
cd pbb-pdf-crack
python pbb.py --version
```

Windows（PowerShell）：

```powershell
git clone <仓库地址> pbb-pdf-crack
cd pbb-pdf-crack
py -3 pbb.py --version
```

---

## 快速开始

### 0）检查环境

```bash
python pbb.py doctor
```

会打印：adb、设备、root 方式（`su` / `rish`）、App 进程、`libmupdf` 基址。
如果这一步失败，先看下面的“常见问题”。

### 1）在手机上打开目标 PDF

在 pbb App 里**打开要还原的那份 PDF**，停在阅读界面。  
（密钥是“每个文件 + 每台设备”下发的，只有打开时才会出现在内存里。**最后打开的那份**才是当前 key 对应的文件。）

### 2）一条命令完成抓 key + 解密

```bash
python pbb.py run --pbb "/path/to/xxx.pdf.pbb" --tag mydoc
```

产物：

- `keys/mydoc/meta.json`：运行时参数、key、自检结果
- `keys/mydoc/rk1_enc.hex`：32 个 round-key
- `keys/mydoc/arrays/`：`pDERK` / `pDERK1` / `pDERK3` 原始数组
- 默认输出 `xxx-recovered.pdf`（与输入同目录）

成功时最后一行类似：

```
[+] 已写出 /path/to/xxx-recovered.pdf (2760818 bytes)
```

### 分步执行（推荐首次使用）

```bash
python pbb.py dump --tag mydoc
python pbb.py decrypt --pbb "/path/to/xxx.pdf.pbb" --keys keys/mydoc --out out.pdf
```

`dump` 会对 round-key 做一次 **SM4 密钥扩展递推自检**；如果打印 `schedule=BAD`，说明你抓到的 key 不属于目标文件
（通常是 App 里后来打开了别的文档），回到第 1 步重开目标文件再 dump。

---

## 命令说明

```
python pbb.py doctor   [--serial S] [--package PKG] [--adb PATH]
python pbb.py dump     [--tag NAME] [--outdir keys] [--pid PID] [-v]
python pbb.py decrypt  --pbb FILE (--keys DIR | --rk1-hex HEX) [--out FILE] [...]
python pbb.py run      --pbb FILE [--tag NAME] [--out FILE] [...]
python pbb.py probe    --pbb FILE (--keys DIR | --rk1-hex HEX) [--scan-size 0x400000]
```

常用参数：

| 参数 | 说明 |
|---|---|
| `--serial` | 多台设备时指定 adb serial |
| `--package` | App 包名，默认 `cn.com.pyc.pbb` |
| `--adb` | adb 路径（不在 PATH 时用） |
| `--outdir` | key 输出根目录，默认 `./keys` |
| `--force` | 头部不是 `%PDF` 也照样写出（调试用） |
| `--ignore-validation` | 忽略 schedule 自检警告 |

`decrypt` 的高级参数（一般不需要）：`--offset`、`--length`、`--plain-length`、`--first-length`、
`--xor-byte`、`--xor-len`。这些值 dump 时会自动读取；只有两段式文件或手工调试时才需要手动覆盖。

---

## 它做了什么（简述）

1. 在 App 打开文档后，从进程内存里找到 `libmupdf.so`，读取 6 个全局参数
   （密文起点、长度、明文长度、XOR 头长度等）。
2. 读取两块被“拆分”的 round-key 数组 `pDERK/pDERK1`，按公式还原：
   `real_i = (pDERK1[0x80] ^ pDERK1[i]) + (pDERK[i] << pDERK[0x80])`。
3. 用 pbb 改过的 SM4（`S[5] = 0xe1`、16 字节块按**小端**字解释）离线解密文段，截到明文字节数。

细节、偏移、验证方式见 [`docs/MECHANISM.md`](docs/MECHANISM.md)。

---

## 文档

| 文档                                             | 内容                                              |
| ---------------------------------------------- | ----------------------------------------------- |
| [DISCLAIMER.md](DISCLAIMER.md)                 | 用途限制、免责声明                                       |
| [docs/CRYPTO_REVIEW.md](docs/CRYPTO_REVIEW.md) | pbb 加密方案的说明与安全性评论（威胁模型、密钥流程、SM4/ECB、混淆与反调试、改进建议） |
| [docs/MECHANISM.md](docs/MECHANISM.md)         | 本工具用到的具体偏移、公式与验证方法                              |
| [docs/EXTENDING.md](docs/EXTENDING.md)         | 扩展到任意 payload 格式的入口与排查顺序                        |

---

## 常见问题

**Q：必须 root 吗？只有 adb 行不行？**

取 key 必须 root。`adb shell` 是 `shell` 用户，读不了 App（另一个 UID）的 `/proc/<pid>/mem`；
App 也不是 debuggable，`run-as` / `am dumpheap` 都被挡。**adb 只是通道，root 是前提。**
拿到 key 之后，`decrypt` 就完全离线了，任何电脑都能跑。

**Q：root 用 `su` 还是 Shizuku？**

脚本会**先试 `su`**（`su -c`、`su 0 sh -c`、`su root -c` 三种写法），都不行再自动尝试 `rish`：
PATH 里的 `rish`、`/data/local/tmp/rish/rish`（带 `RISH_APPLICATION_ID=moe.shizuku.privileged.api`）。
探测成功即可，后续所有命令都走同一个 root 通道。

**Q：`su` 弹授权框 / 一直不返回？**

在手机的 root 管理器里给“Shell”授权；或改用 Shizuku：启动 Shizuku 服务，把 APK 里的
`rish` 和 `rish_shizuku.dex` 放到 `/data/local/tmp/rish/`，确认
`adb shell 'RISH_APPLICATION_ID=moe.shizuku.privileged.api sh /data/local/tmp/rish/rish -c id'` 返回 `uid=0`。

**Q：`doctor` 说 App 未运行 / 没加载 libmupdf**

先打开一份 PDF 类 `.pbb`，停在阅读界面；图片/视频界面不会加载 `libmupdf`。

**Q：decrypt 出来不是 `%PDF`**

按顺序检查：
1. 抓 key 之后是否又打开了别的文档（key 被覆盖）→ 重开目标文件再 `dump`；
2. `doctor` 里 `libmupdf base` 是否变了（App 重启过）→ 重新 `dump`；
3. `offset/length` 是否来自同一份文件（`meta.json` 里的值）；
4. 文件是否真的是 PDF 类 `.pbb`。

**Q：会不会触发反调试？**

本工具只读 `/proc/<pid>/mem`，实测安全。**不要用 Frida 去 attach**，那会触发 App 的反调试直接 SIGKILL。

**Q：Windows 上中文路径/输出乱码？**

建议用 Windows Terminal 或 PowerShell 7；程序会把 stdout 设为 UTF-8。
路径用引号包住即可，例如 `--pbb "D:\资料\xxx.pdf.pbb"`。

---

## 隐私与安全

- `keys/` 里是**该文件在该设备上的解密密钥**，和 `*.pbb`、解密出的 PDF 一样敏感。
  `.gitignore` 已排除 `keys/`、`*.pbb`、`*.pdf`，**不要提交到仓库**。
- 密钥是“一机一码”的，换设备通常需要重新激活；本工具不修改 App 数据，也不绕过激活。
- 请只用于你自己加密、但原文件丢失的资料的个人恢复，不要分发解密结果。

---

## 给想扩展其他格式的人

先明确一点：**扩展目标不限于图片或视频，也不限于某一种文件头**。`.pbb` 里装什么由 App 决定，
本工具提供的是通用的“抓 key → 解 ECB 密文段”能力，格式相关部分只是“怎么认 payload、怎么验证”。

- 用 `python pbb.py probe --pbb FILE --keys keys/xxx --magic <hex> [--step 1]` 搜索任意文件头；
- 用 `python pbb.py decrypt --pbb FILE --keys keys/xxx --force --out payload.bin` 先拿到原始字节，再用
  `file` / `ffprobe` / `sips` / `xxd` 判断真实类型；
- 详细入口、偏移和排查顺序见 [`docs/EXTENDING.md`](docs/EXTENDING.md)。
