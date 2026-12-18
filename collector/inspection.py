"""对资料站的公开文本字段做有限的输入特征检测。返回分类与命中特征，不返回输入值。"""

import html
import re
import unicodedata
from urllib.parse import unquote

ACTIVE = (
    ("风险 HTML 标签", r"<\s*/?\s*(?:script|iframe|object|embed|svg|math|base|meta|style)\b"),
    ("HTML 事件或嵌入属性", r"<[^<>]{0,512}\s(?:on[a-z]{3,}|srcdoc)\s*="),
    ("风险协议或 HTML 数据", r"(?:javascript|vbscript)\s*:|data\s*:\s*text/html"),
)
SQL = (
    ("联合查询", r"\bunion\s+(?:(?:all|distinct)\s+)?select\b"),
    ("SELECT … FROM 查询结构", r'\bselect\b.{1,240}\bfrom\s+[\w"[\x60]'),
    (
        "逻辑条件比较",
        r'(?:[\'"\d)]\s*|\b)(?:or|and)\s+[\s(\'"\w.]{1,72}(?:=|<>|!=|\blike\b)\s*[\'"\w(]',
    ),
    ("分号后追加 SQL 语句", r";\s*(?:drop|truncate|delete|alter|update|insert|select)\b"),
    ("数据库延时函数", r"\b(?:sleep|benchmark|pg_sleep)\s*\("),
)


def compile_rules(rules, flags):
    # 保留原先的分支顺序，每个分支单独捕获，以便给出准确的命中依据。
    return re.compile("|".join("(" + pattern + ")" for _, pattern in rules), flags)


ACTIVE_RE = compile_rules(ACTIVE, re.I)
SQL_RE = compile_rules(SQL, re.I | re.S)


def detect(value):
    if not isinstance(value, str):
        return -1, None
    text = unicodedata.normalize("NFKC", value[:8192])
    for _ in range(2):
        text = html.unescape(unquote(text))
    text = "".join(c for c in text if c in "\r\n\t" or ord(c) >= 32)
    match = ACTIVE_RE.search(text)
    if match:
        return 4, ACTIVE[match.lastindex - 1][0]
    match = SQL_RE.search(re.sub(r"/\*.*?\*/", " ", text, flags=re.S))
    if match:
        return 5, SQL[match.lastindex - 1][0]
    return -1, None


def classify(value):
    return detect(value)[0]
