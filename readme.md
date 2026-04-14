# CTF_strings

CTF_strings 是一个专为CTF比赛设计的敏感信息扫描工具，能够快速识别文件中的flag、身份证号、手机号和IP地址等敏感信息。

## 功能特性

- **Flag 识别**：支持多种编码形式的flag识别，包括明文、Base64、十六进制等
- **敏感信息识别**：支持身份证号、手机号、IP地址的识别
- **实时监控**：支持实时监控文件系统变化，自动扫描新创建或修改的文件
- **Excel 导出**：将扫描结果导出到Excel文件，方便查看和分析
- **配置灵活**：通过配置文件可以灵活开启或关闭不同的识别功能

## 安装方法

1. 克隆项目到本地

```bash
git clone https://github.com/yourusername/CTF_strings.git
cd CTF_strings
```

2. 安装依赖

```bash
pip install -r requirements.txt
```

## 使用方法

1. 运行扫描器

```bash
python CTF_string.py [目录路径]
```

如果不指定目录路径，默认扫描当前目录。

2. 配置文件

编辑 `config.yml` 文件，可以调整以下配置：

- `flag_rules`：Flag 匹配规则
- `scan_cooldown`：同一文件的最小重复扫描间隔
- `max_file_size_mb`：最大扫描文件大小
- `context_bytes`：Flag 命中结果上下文展示字节数
- `line_search_rules`：行数据搜索规则
- `whitelist`：白名单配置
- `sensitive_info`：敏感信息识别配置，可开启或关闭身份证号、手机号、IP地址的识别

## 配置示例

```yaml
# --- 1. Flag 匹配规则 (flag_rules) ---
flag_rules:
  - prefix: "flag"
    variants:
      plaintext: true
      base64: true
      hex_curly: true
      hex_plain: true

# --- 2. 扫描器全局设置 (Scanner Settings) ---
scan_cooldown: 1         # 同一文件的最小重复扫描间隔 (秒)
max_file_size_mb: 10000   # 最大扫描文件大小 (单位: MB)
context_bytes: 40         # Flag 命中结果上下文展示字节数

# --- 3. 行数据搜索规则 (Line Search Rules) ---
line_search_rules:
  - name: "包含 - 和 }"
    includes: ["-", "}"]

# --- 4. 白名单配置 (Whitelist) ---
whitelist:
  directories:
    - "data"
  files:
    - "config.yml"
    - "CTF_string.py"

# --- 5. 敏感信息识别配置 (Sensitive Info Detection) ---
sensitive_info:
  id_card: true
  phone: true
  ip: true
```

## 输出示例

```
============================================================
[ FLAG FOUND #1 ]
时间: 2026-04-14 19:57:31
文件: .\test\1.txt
类型: Plaintext (flag)
行号: 5
偏移: 15
Flag: flag{111}
上下文:
Flag123



flag{111}
============================================================

============================================================
[ SENSITIVE INFO FOUND #3 ]
时间: 2026-04-14 19:57:31
文件: .\test\客户分析报告_华东区_2026Q1.docx
类型: ID Card
行号: 12
偏移: 894
信息: 310115199204073812
上下文:
客户明细：1.陈晓明 身份证号:310115199204073812 手机:13698765432 地址:上海市浦  
============================================================
```

## 注意事项

- 对于.docx文件，需要安装python-docx库才能正确识别其中的敏感信息
- 扫描大型文件可能会消耗较多资源，请根据实际情况调整max_file_size_mb配置
- 实时监控功能会持续运行，按Ctrl+C退出

## 许可证

MIT
