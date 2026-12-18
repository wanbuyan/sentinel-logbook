"""规则快照、时间窗判定与事件关联。"""

DEFAULTS = [
    ("同一来源多次登录失败", 5, 300, 0),
    ("短时多次返回 404", 3, 60, 1),
    ("服务端错误集中出现", 3, 180, 1),
    ("权限请求被拒绝", 1, 60, 2),
]
PORTAL_RULES = [
    ("疑似 XSS 输入", 1, 60, 0),
    ("疑似 SQL 注入输入", 1, 60, 0),
    ("资料站多次登录失败", 5, 300, 1),
    ("疑似扫描 · 多个不同路径返回 404", 8, 60, 1),
    ("资料站请求量异常", 60, 60, 1),
]


LOGIN_PAUSE = 60


def login_wait(conn, ip, now):
    row = conn.execute("SELECT until_ts FROM login_limits WHERE ip=?", (ip,)).fetchone()
    return max(0, row[0] - now) if row else 0


def evaluate(conn, event_id, ts, ip, kind):
    if kind < 0:
        return
    rule = conn.execute("SELECT * FROM rules WHERE id=?", (kind,)).fetchone()
    if not rule or (kind != 6 and not rule["enabled"]) or event_id <= rule["after_id"]:
        return
    # 同一规则版本、同一来源在窗口内只告警一次。
    prior = conn.execute(
        "SELECT 1 FROM alerts WHERE kind=? AND ip=? AND version=? AND ts>? AND ts<=? "
        "AND id>COALESCE((SELECT CAST(value AS BIGINT) FROM metadata WHERE name='reset_through'),0)",
        (kind, ip, rule["version"], ts - rule["seconds"], ts),
    ).fetchone()
    if prior and kind != 6:
        return
    after = rule["after_id"]
    if kind == 6:
        # 每次暂停结束后只统计新失败，告警去重不影响下一轮限制。
        last = conn.execute("SELECT after_id FROM login_limits WHERE ip=?", (ip,)).fetchone()
        if last:
            after = max(after, last[0])
    args = (ip, ts - rule["seconds"], ts, after)
    if kind == 7:
        rows = conn.execute(
            "SELECT MIN(event_id) FROM portal_requests WHERE ip=? AND ts>? AND ts<=? "
            "AND event_id>? AND missing IS NOT NULL GROUP BY missing",
            args,
        ).fetchall()
    elif kind == 8:
        rows = conn.execute(
            "SELECT event_id FROM portal_requests WHERE ip=? AND ts>? AND ts<=? AND event_id>? "
            "ORDER BY ts,event_id",
            args,
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id FROM events WHERE kind=? AND ip=? AND ts>? AND ts<=? AND id>? ORDER BY ts,id",
            (kind, *args),
        ).fetchall()
    if len(rows) < rule["threshold"]:
        return
    if kind == 6:
        conn.execute(
            "INSERT INTO login_limits(ip,until_ts,after_id) VALUES(?,?,?) "
            "ON CONFLICT(ip) DO UPDATE SET until_ts=excluded.until_ts,after_id=excluded.after_id",
            (ip, ts + LOGIN_PAUSE, event_id),
        )
        if prior or not rule["enabled"]:
            return
    aid = conn.execute(
        "INSERT INTO alerts(ts,kind,ip,level,threshold,seconds,version,status) VALUES(?,?,?,?,?,?,?,0) RETURNING id",
        (ts, kind, ip, rule["level"], rule["threshold"], rule["seconds"], rule["version"]),
    ).fetchone()[0]
    conn.executemany("INSERT INTO evidence VALUES(?,?)", [(aid, r[0]) for r in rows])


def configure(conn, body):
    vals = [body[k] for k in ("threshold", "seconds", "level", "enabled", "id")]
    for x, (a, b) in zip(
        vals, [(1, 100), (1, 3600), (0, 2), (0, 1), (0, len(DEFAULTS) + len(PORTAL_RULES) - 1)]
    ):
        if type(x) is not int or not a <= x <= b:
            raise ValueError("请核对阈值、窗口、风险等级和启用状态")
    if not conn.execute("SELECT 1 FROM rules WHERE id=?", (vals[-1],)).fetchone():
        raise ValueError("规则不存在")
    conn.execute(
        "UPDATE rules SET threshold=?,seconds=?,level=?,enabled=?,version=version+1,after_id=(SELECT COALESCE(MAX(id),0) FROM events) WHERE id=?",
        vals,
    )
