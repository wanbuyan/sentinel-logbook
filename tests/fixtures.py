"""仅供临时目录解析测试，服务进程不导入。"""

import datetime as dt

MONTH = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def sample(kind, ip, ts, normal=False):
    d = dt.datetime.fromtimestamp(ts, dt.timezone.utc)
    if kind in (1, 2):
        date = f"{d.day:02}/{MONTH[d.month - 1]}/{d.year}:{d:%H:%M:%S} +0000"
        path, code = (
            ("/index.html", 200)
            if normal
            else ("/notice-old", 404)
            if kind == 1
            else ("/reports", 503)
        )
        return 0, f'{ip} - - [{date}] "GET {path} HTTP/1.1" {code} 216 "-" "CourseSample"'
    msg = (
        "Accepted publickey"
        if normal
        else "Failed password"
        if kind == 0
        else "user NOT in sudoers"
    )
    return 1, f"{d.isoformat()} classroom login[120]: {msg} for student from {ip}"
