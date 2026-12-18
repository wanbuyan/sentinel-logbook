# 构建 Windows 免安装包

使用完整的 Python 开发环境，在仓库根目录执行。打包程序只读取明确列出的运行文件，不会收录本地 runtime、私有配置、测试输出或 Git 历史。

1. 从 [Python 官网](https://www.python.org/ftp/python/3.14.9/python-3.14.9-embed-amd64.zip) 获取 Windows x64 嵌入发行版。
2. 将压缩包放到仓库根目录，执行下方命令。脚本先校验嵌入包的 SHA-256，再写入 dist 目录。
3. 验证生成的 .zip 与 .zip.sha256，在空目录解压并检查预览、本机启动和停止入口。

```sh
python -B -m unittest discover -s tests -v
python deploy/package_windows.py python-3.14.9-embed-amd64.zip
```

运行时由官方压缩包提供，未写入源码仓库。Windows 发布包保留了运行时自带的许可文件及 OpenSSL 许可。构建时间可能影响 ZIP 哈希，下载时请使用对应版本的校验文件。
