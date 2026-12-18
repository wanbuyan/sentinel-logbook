"""从项目源码和指定的官方嵌入包生成 Windows x64 分发文件。"""

import argparse
from hashlib import sha256
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
SHA256 = "3c01d7cfc666f746a6f064f60fb2156ab0ec464d3d738ab796371a46a9bb24a2"
# 显式列出运行所需文件，避免带入本地配置、数据库和调试文件。
FILES = """
启动哨兵.cmd 停止哨兵.cmd 预览哨兵.cmd server.py preview.py
backend/__init__.py backend/library.py backend/portal.py backend/response.py
backend/rules.py backend/store.py collector/__init__.py collector/inspection.py
collector/reader.py collector/windows.py frontend/index.html frontend/screen.html
frontend/client.js site/index.html site/portal.css site/portal.js windows/launch.py
windows/采集配置.example.txt windows/Kali地址.example.txt
SECURITY.md docs/windows.md deploy/OpenSSL-LICENSE.txt
""".split()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("embed", type=Path, help="python-3.14.9-embed-amd64.zip")
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    if sha256(args.embed.read_bytes()).hexdigest() != SHA256:
        parser.error("Python 嵌入包校验失败")
    args.output.mkdir(exist_ok=True, parents=True)
    target = args.output / "sentinel-logbook-windows-x64.zip"
    prefix = "Sentinel/"
    with ZipFile(args.embed) as runtime, ZipFile(target, "w", ZIP_DEFLATED) as bundle:
        for name in FILES:
            data = (ROOT / name).read_bytes()
            if name.endswith(".cmd"):
                data = data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
            arcname = "使用说明.md" if name == "docs/windows.md" else name
            bundle.writestr(prefix + arcname, data)
        for name in runtime.namelist():
            bundle.writestr(prefix + "windows/python/" + name, runtime.read(name))
    digest = sha256(target.read_bytes()).hexdigest()
    target.with_suffix(".zip.sha256").write_text(f"{digest}  {target.name}\n", encoding="ascii")
    print(target.name, digest)


if __name__ == "__main__":
    main()
