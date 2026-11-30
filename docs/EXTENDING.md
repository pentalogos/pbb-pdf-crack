# 扩展到其他格式（任意 payload）

本仓库目前只完整支持 **PDF 类 `.pbb`**。  
但请注意：**扩展目标不是“图片”或“视频”这两种类别，而是“任意 payload”**。
`.pbb` 的密文段里到底是什么，由 App 决定——可能是 PNG、JPEG、WebP、HEIF、AVIF、MP4、MKV、EPUB、
SQLite，甚至是没有标准文件头的私有二进制。本文给的是**判断方法**和**已知入口**，不是格式白名单。

> 核心原则：先用数据证明“它是什么、用什么算法”，再写代码。不要因为样本后缀是 `.png.pbb` 就假设所有图片都是 PNG。

---

## 0. 先确定 payload 到底是什么

在怀疑算法之前，先确定“解出来应该是什么”：

1. **看原始文件名**：`xxx.png.pbb` 只说明加密者认为它是 PNG，不能当作保证。
2. **拿到任意一段“解出来的字节”后再判断**（哪怕只解出前 4KB）：
   - `file payload.bin`
   - `xxd -l 64 payload.bin`
   - 视频/音频：`ffprobe payload.bin`
   - 图片：`sips -g format payload.bin`（macOS）/ `identify`（ImageMagick）
3. **如果连“解出来”都做不到**，用 `probe` 反推：拿当前 key 去试解文件各偏移的前 16 字节，
   看能否命中**你怀疑的任意签名**：

```bash
# 示例：怀疑是 HEIF / AVIF（ftyp 在偏移 4）
python pbb.py probe --pbb sample.pbb --keys keys/sample --magic 6674797068656966   # ftypheif
python pbb.py probe --pbb sample.pbb --keys keys/sample --magic 6674797061766966   # ftypavif

# 示例：怀疑是 JPEG / WebP / SQLite
python pbb.py probe --pbb sample.pbb --keys keys/sample --magic ffd8ff
python pbb.py probe --pbb sample.pbb --keys keys/sample --magic 52494646
python pbb.py probe --pbb sample.pbb --keys keys/sample --magic 53514c69746520666f726d6174203300
```

`--magic` 接受任意 hex，可重复；`--step 1` 用于排除对齐不确定的情况；`--which rk3` 可换第二把 key；
`--include-plain` 会顺带检查文件里是否本来就有未加密的同名签名。

如果 `probe` 完全无命中，再往下看具体链路；不要先假设“算法一定是 SM4”。

---

## 1. 链路分类（只是线索，不是结论）

| 打开方式 | 常见界面/库 | 线索 | 状态 |
|---|---|---|---|
| PDF | `PycMupdfActivity` / `libmupdf.so` | `offset_r/code_len_r/...` 随该文件变化 | ✅ 已实现 |
| 图片 | `cn.com.pyc.reader.image.ImageReaderActivity` / `libpyc_bodyguard.so` | 走 `decodeBuffer` / `decodeNewBufferOfFile` | ⚠️ 未测试 |
| 视频/音频 | ijkplayer / `libijkffmpeg.so` | 同名全局 + 自定义 AVIO | ⚠️ 未测试 |
| 其他 | 其他界面/库 | 需要自己找 | ❓ |

判断步骤：

```bash
adb shell "dumpsys activity activities | grep topResumedActivity"
# 用 root 看进程加载了哪些库
adb shell "su -c 'grep -E \"libmupdf|libijk|bodyguard\" /proc/$(pidof cn.com.pyc.pbb)/maps'"
```

> `libmupdf.so` 在进程里可能一直存在（进程没退），**不要看到它就以为走的是 PDF 路径**。
> 判断标准是：打开该文件后，`libmupdf` 的 `offset_r/code_len_r` 是否变成这个文件的值。
> 如果没变，说明真正的解密在别的库。

---

## 2. 通用方法（对任何格式都适用）

1. **定位库和“读文件”的入口**
   - 找该界面加载的 `.so`；
   - 在导出符号里搜 `read`、`decode`、`decrypt`、`pbb`、`SMS4`、`AES`、`AVIO`；
   - 有 debug info 的库优先（本 App 的 `libpyc_bodyguard.so` 就没 strip）。
2. **抓运行时状态**
   - 复用 `pbbtool/device.py`：`pid_of`、`lib_base`、`read_span`、`dump_page`；
   - 先抓“看起来像长度/偏移”的全局（和 PDF 的 6 个参数同类），确认它们随文件变化；
   - 再抓 key/schedule 类全局（数组、指针、`b_KeyIsSet` 之类）。
3. **用 `probe` 验证假设**
   - 先试“整段 ECB + 当前 key”，用目标格式的真实签名；
   - 命中 → 布局/算法大概率一致，可以整段解；
   - 不命中 → 依次排除：字序、S-box、分组长度、偏移、是否 XOR 头、是否两把 key、是否 CBC/CTR/按块派生。
4. **验证输出**
   - 用格式自己的工具（PDF xref、`ffprobe`、`sips`、`file`），不要只看“像不像”。

---

## 3. 图片链路：`libpyc_bodyguard.so`

> 再次强调：图片 payload **不一定是 PNG**。示例样本恰好是 PNG，但同一入口也可能解出 JPEG/WebP/HEIF 等。
> 代码应按“实际文件头”判断，而不是按“图片=PNG”写死。

### 3.1 Java 侧入口

`cn.com.pyc.xcoder.XCoder`（`System.loadLibrary("pyc_bodyguard")`）：

```java
public static byte[] readSmImage(String path, long j10, long j11,
                                 byte[] b1, byte[] b2, long j12);
public static byte[] readSmPDF(...);
public static byte[] readSmData(...);
public static native void decodeBuffer(byte[] buf, byte[] key, int len);
public static native void decodeNewBufferOfFile(byte[] buf, byte[] key, int len);
public static native void decodeNew2BufferOfFile(byte[] buf, byte[] key, byte[] key2, int len);
public static native void setEncryptKey(byte[] key, int len);
```

`ImageReaderActivity` / `ImageReaderViewPager` → `readSmImage` → `decodeBuffer` / `decodeNewBufferOfFile`。
（`readSmImage` 的方法体被壳抽空，但 native 表是完整的，见下。）

### 3.2 native 侧已知信息（App 3.6.8）

`libpyc_bodyguard.so` 未 strip、带 debug info：

- `JNI_OnLoad` 在 `0x151D4`，注册 **12** 个方法，表在 `base + 0x3F018`（每项 24 字节：name/sig/fn）。
  运行时读这张表即可拿到精确函数地址：

  | Java 方法 | 签名 |
  |---|---|
  | `uidToEncryptKeyNet` | `([B[BI)V` |
  | `setEncryptKeyInspect` | `([BI)V` |
  | `decodeBufferInspect` | `([B[BI)V` |
  | `isDeviceRooted` | `()Z` |
  | `decodeBuffer` | `([B[BI)V` |
  | `codeBuffer` | `([B[BI)V` |
  | `setEncryptKey` | `([BI)V` |
  | `SM3_XXX` | `(Lcn/com/pyc/xcoder/XCoder$SmFileStruct;[BI[B)V` |
  | `getHttpDecryptText` | `([B[BI)V` |
  | `getHttpEncryptText` | `([B[BI)V` |
  | `decodeNew2BufferOfFile` | `([B[B[BI)V` |
  | `decodeNewBufferOfFile` | `([B[B[BI)V` |

- 关键导出：

  | 符号 | vaddr |
  |---|---|
  | `decodeBuffer(unsigned char*, unsigned)` | `0x1532C` |
  | `decodeBuffer(unsigned char*, unsigned char*, unsigned)` | `0x15348` |
  | `codeBuffer(unsigned char*, unsigned char*, unsigned)` | `0x15368` |
  | `setEncryptKey(unsigned char*, int)` | `0x1538C` |
  | `decodeNewBufferOfFile(unsigned char*, unsigned char*, int)` | `0x153F8` |
  | `decodeNew2BufferOfFile(..., ..., ..., int)` | `0x15428` |
  | `SMS4SetKey` | `0x1606C` |
  | `SMS4Encryptnew` | `0x16A24` |
  | `SMS4Decryptnew` | `0x16C9C` |
  | `uidToEncryptKeyNet` | `0x15460` |

- 全局：

  | 符号 | vaddr |
  |---|---|
  | `Df_Key`（SM4 标准常量区） | `0x3F000` |
  | `EncryptKey`（0x11 字节） | `0x3F4B0` |
  | `b_KeyIsSet` | `0x3F4C4` |
  | `DecodeKey`（16 字节） | `0x3F4F0` |

### 3.3 建议的验证顺序

1. 打开样本并停留；确认 `libmupdf` 的参数**没有**变成该文件（排除 PDF 路径）。
2. 读 `Df_Key/EncryptKey/DecodeKey/b_KeyIsSet`；看 `b_KeyIsSet` 是否非 0、`DecodeKey` 是否变成随机 16 字节。
3. 用 `DecodeKey` 分别配“标准 S-box”和“pbb `S[5]=0xE1`”的 SM4，对文件头 16 字节试解；
   用 `probe --magic ...` 搜**该样本真实可能的签名**（不要预设 PNG）。
4. 若 key 只在 `setEncryptKey` 的参数里：在 Java heap 找最近的 `byte[]`，或按 `readSmImage`
   的参数顺序（`path, long, long, key1, key2, long`）反推。
5. 成功后记录“文件偏移/长度/是否 XOR/几把 key”，再写成格式模块。

> 另一个捷径（只适合取单份样本）：如果 Java 层把完整明文 `byte[]` 返回给 Bitmap，
> 内存里可能直接有完整 payload。但它不适合做通用工具，且大文件不稳定。

---

## 4. 视频/音频链路：`libijkffmpeg.so`

已知线索：

- APK 里有 `libijkffmpeg.so`（约 12MB）、`libijkplayer.so`、`libijksdl.so`；
- `libijkffmpeg.so` **也定义了** `code_len_r/offset_r/file_len_r/first_encrypt_len/textkey_r/textFileOffset_r`
  这组同名全局，说明它复用了“按偏移取密文段”的流式框架；
- 视频很可能通过自定义 `AVIOContext` 的 `read_packet` 回调边读边解。

额外注意：

1. **符号抢占**：`libmupdf` 和 `libijkffmpeg` 同时以 `RTLD_GLOBAL` 加载时，同名全局可能只有一份生效。
   先 `nm -D` 看两边各自的定义，再对比运行时值判断实际用的是哪份。
2. **可能不是整文件 ECB**：视频常见“按 sample/分片派生密钥”或 AES-CTR。若 `probe` 找不到签名，
   需要逆向 `read_packet` 的密钥派生。
3. **可能在独立进程**：`ps -A | grep pyc` 先确认。

验证：

```bash
python pbb.py dump --tag video --lib libijkffmpeg.so
python pbb.py probe --pbb video.pbb --keys keys/video --step 16 --scan-size 0x800000
# 不确定容器时，直接指定签名：
python pbb.py probe --pbb video.pbb --keys keys/video --magic 66747970   # ftyp
python pbb.py probe --pbb video.pbb --keys keys/video --magic 1a45dfa3   # MKV/WebM
```

---

## 5. 通用排查清单

1. **确认库**：`maps` + 前台 Activity + 全局值是否随目标文件变化。
2. **确认 key 新鲜**：`dump` 的 schedule 自检必须 `OK`；打开目标后再抓。
3. **确认算法**：`probe` 命中 → 方向对；不命中 → 换字序/S-box/分组/偏移/密钥。
4. **确认布局**：`offset_r` 是否密文起点；`textFileOffset_r` 是否非 0（XOR 前缀）；
   `first_encrypt_len < code_len_r`（两把 key）。
5. **确认明文长度**：`file_len_r` 可能小于 `code_len_r`（尾部填充）。
6. **用格式自己的工具验证**，不要只看“能打开”。

---

## 6. 建议的代码组织

如果要正式支持新 payload，加一个 `formats/` 包，接口保持最小：

```python
class Format:
    name = "whatever"
    # 默认只用于提示；真正判断请允许用户 --magic 覆盖
    magic = [(b"%PDF-", 0, "PDF")]

    def probe(self, data, keys, globals_) -> list[Hit]: ...
    def decrypt(self, data, keys, globals_) -> bytes: ...
```

- `keys` 可复用 `pbbtool.keys.parse_shares` / `pderk3_to_roundkeys`（若同源）；
- `globals_` 复用 `device.GLOBAL_OFFSETS` 的读取逻辑；
- `probe` 复用 `cli.MAGICS` / `_parse_magics` / `sm4.decrypt_block`；
- 在 `cli.py` 里加 `--format` 分发即可。

---

## 7. 风险与注意

- **不要用 Frida attach**：会触发反调试直接 SIGKILL。读 `/proc/<pid>/mem` 是安全的。
- 图片/视频界面可能有 `FLAG_SECURE`，截屏/录屏是黑的，不能当兜底。
- 激活/打开会占用“一台设备”名额；测试前先和用户确认。
- 只读内存、不改 App 数据；不要把 key、`.pbb`、解密结果提交到仓库。
