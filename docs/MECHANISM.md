# 解密机制（技术细节）

> 方案的背景、威胁模型与安全性评论见 [`CRYPTO_REVIEW.md`](CRYPTO_REVIEW.md)；
> 本文只记录本工具用到的具体偏移、公式与验证方法。

本文记录 `pbb-pdf-crack` 背后的完整链路，包含验证过的偏移与公式，便于复核或移植。

---

## 1. 文件布局

`.pbb` 不是“加密 PDF 文件”，而是“外壳 + 密文段”：

```
0x000000   +------------------------------+
           | 约 2MB 高熵数据               |  与 PDF 明文无关（资源/诱饵）
offset_r   +------------------------------+
           | PDF 密文（16 字节对齐）        |  长度 = code_len_r
offset_r+  +------------------------------+
 code_len  | 少量尾部（未参与解密）         |
文件末尾   +------------------------------+
```

实测两份 PDF：

| 参数 | 样本 A | 样本 B |
|---|---|---|
| `offset_r` | `0x20000E` | `0x20000D` |
| `code_len_r` | `0x2A2080` | `0x1780F0` |
| `file_len_r`（明文长度） | `0x2A2072` | `0x1780E3` |
| `first_encrypt_len` | `0x2A2080` | `0x1780F0` |
| `textkey_r` / `textFileOffset_r` | `0` / `0` | `0` / `0` |

> `offset_r` 不固定，每次以运行时值为准；`file_len_r` 可能比 `code_len_r` 小 14 字节（末尾补 0 到 16 的倍数）。

---

## 2. App 如何读取：`pbb_read`

MuPDF 通过 `fz_open_document(ctx, "xxx.pbb")` 打开原始路径，但底层 `read` 回调被替换为 `pbb_read`：

1. `pos = lseek(fd, 0, SEEK_CUR)`；
2. 按 16 字节块边界回退，`lseek(fd, offset_r + pos - align)`；
3. 读一块数据；
4. `pos < textFileOffset_r` 的部分做**单字节 XOR**（`textkey_r`）；
5. 其余按 16 字节块调用 `SMS4Encryptnew(buf, n, 0)` 原地解密；
6. `memcpy` 给 MuPDF。

因为用的是 **ECB**（每块独立、无 IV/链式），只要拿到 key 就可以离线整段解密；
也因为 `pbb_read` 从不产生临时明文文件，磁盘/内存里找不到完整 PDF。

---

## 3. 参数与 key 从哪来

Java 层：

```java
native long openPBBFile(String path, long a, long b, byte[] key1, byte[] key2,
                        long e, long f, long g, long h);
```

native 入口最终调用：

```c
set_key_info_PDF(a, b, key1, key2, e, g, f, h);
```

`set_key_info_PDF` 做的两件事：

```c
setEncrypedKey(key1);
setEncrypedKey_secondMiYao(key1, key2);
```

随后写 6 个全局（GOT 间接访问）：

| 全局 | 参数 | 含义 |
|---|---|---|
| `textkey_r` | `a` | 头部 XOR 字节 |
| `textFileOffset_r` | `b` | XOR 前缀长度 |
| `code_len_r` | `e` | 密文总长度 |
| `offset_r` | `g` | 密文在文件中的起点 |
| `first_encrypt_len` | `f` | 第一把 key 的作用长度 |
| `file_len_r` | `h` | 明文有效长度 |

`key1`（≥ 0x41 字节）与 `key2`（≥ 0x1F 字节）来自**激活时服务器按“设备 + 文件”下发**，
不在 DB、prefs 或 `.pbb` 里。`key1[0x00..0x1F]` + `key1[0x20..0x21]` 经一个自定义字节混合得到
16 字节主密钥，再走标准 SM4 密钥扩展（T' 变换）生成 32 个 round-key。
第二把钥匙来自 `key1[0x31..0x40]` 与 `key2[0x0F..0x1E]`。

---

## 4. round-key 的“拆分”伪装

`setEncrypedKey` 把每个 32 位 round-key 拆成两份，存进两个堆数组 `pDERK[]`、`pDERK1[]`，
每次调用解密函数都会重新随机化：

```
shift = rand() % 5 + 1            // 1..5
mask  = rand() % 254 + 1          // 1..254

pDERK[i]  = real_i >> shift
pDERK1[i] = (real_i & ((1 << shift) - 1)) ^ mask
pDERK[0x80]  = shift
pDERK1[0x80] = mask
```

还原公式（32 位回绕）：

```
real_i = (pDERK1[0x80] ^ pDERK1[i]) + (pDERK[i] << pDERK[0x80])
```

得到的 `real[]` 是**解密顺序**的 round-key；反转后才是标准“加密顺序”。

**例**（实测 `shift=1, mask=0x1F`）：

- `real[0] = 0x641336CC`（偶数）→ 高位 `0x32099B66` = `pDERK[0]`，低位 `0x1F` = `pDERK1[0]`
- `real[1] = 0xBE6E28E1`（奇数）→ 高位 `0x5F371470` = `pDERK[1]`，低位 `0x1E` = `pDERK1[1]`

所以 dump 出来的 `pDERK1` 常是一串 `0x1E/0x1F` 这种小数字——是碎片，不是 key。

其他数组：

- `pDERK3`：第二把钥匙的 round-key，**未伪装**，顺序为解密顺序；
- `pENRK`：`setEncrypedKey` 写入的随机字节**诱饵**（第三个参数非 0 时才会用到）。

---

## 5. SM4 本体与两个“魔改点”

结构是标准 SM4：128 位分组、32 轮、FK/CK、T 变换。

### 5.1 S-box 只有第 6 个字节不同

```
标准:   d6 90 e9 fe cc 1e 3d b7 ...
pbb: d6 90 e9 fe cc e1 3d b7 ...
                          ^^ index 5 = 0xE1（标准 0x1E）
```

用标准 S-box 解，只有“32 轮里恰好没查表到 index 5”的块能解对，表现为时好时坏。

### 5.2 16 字节块按小端 32 位字解释

App 用 aarch64 的 `ldp w` 原生小端读入：

```c
x0 = in[0] | in[1]<<8  | in[2]<<16 | in[3]<<24;
x1 = in[4] | in[5]<<8  | in[6]<<16 | in[7]<<24;
x2 = in[8] | in[9]<<8  | in[10]<<16| in[11]<<24;
x3 = in[12]| in[13]<<8 | in[14]<<16| in[15]<<24;
```

输出亦按小端写回。用 SM4 规范的大端字序会全盘乱码。

---

## 6. 关键地址（libmupdf.so，App 3.6.8）

| 符号 | vaddr | 说明 |
|---|---|---|
| `setEncrypedKey` | `0xCD64C` | 第一把 key |
| `setEncrypedKey_secondMiYao` | `0xCDE60` | 第二把 key |
| `SMS4Encryptnew` | `0xCDB94` | 第一把 key 的解密（原地） |
| `SMS4Encryptnew_secondMiYao` | `0xCE004` | 第二把 key |
| `SboxTable` | `0x22BB0C0` | 改过的 S-box |
| `pDERK1` | `0x22CD160` | 碎片数组指针 |
| `pENRK2` | `0x22CD168` | |
| `pDERK2` | `0x22CD170` | |
| `pENRK` | `0x22CD178` | 诱饵数组 |
| `pDERK` | `0x22CD180` | 碎片数组指针 |
| `pDERK3` | `0x22CD188` | 第二把 key 的 round-key |
| `code_len_r` | `0x22CD190` | |
| `offset_r` | `0x22CD198` | |
| `file_len_r` | `0x22CD1A0` | |
| `first_encrypt_len` | `0x22CD1A8` | |
| `textkey_r` | `0x22CD1B0` | |
| `textFileOffset_r` | `0x22CD1B8` | |

注意：运行时指针带 Android 的 top-byte tag（如 `0xb4000072e53b3e70`），
读 `/proc/<pid>/mem` 前必须 `ptr & 0x00FFFFFFFFFFFFFF`。

---

## 7. 自检

工具在 `dump` 时会用下面的递推关系验证 32 个 round-key 是否是合法的 SM4 schedule：

```
rk[i] ^ rk[i-4] == T'(rk[i-3] ^ rk[i-2] ^ rk[i-1] ^ CK[i])    (i = 4..31)
```

不满足 → 基本可以断定 key 不属于当前文档（例如抓取后 App 又打开了别的文件）。
解密后再检查输出是否 `%PDF-` 开头、是否含 `%%EOF`、xref 偏移是否命中对象头。

---

## 8. 验证结果

- 样本 A：270 页；694 个对象；xref 流 693 个在用对象偏移全部命中；Quick Look 正常渲染。
- 样本 B：133 页；xref 流 409 个在用对象偏移全部命中；正常渲染。

两者的 `offset_r`、share 参数都不同，说明流程是通用的，只需以运行时参数为准。
