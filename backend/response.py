"""课程资料站访问限制和告警处置。调用方提供同一事务。"""

from ipaddress import IPv4Address

SCHEMA = """
CREATE TABLE IF NOT EXISTS actions(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts BIGINT NOT NULL, alert_id INTEGER,
 ip TEXT NOT NULL, action TEXT NOT NULL, note TEXT NOT NULL, until_ts BIGINT);
CREATE INDEX IF NOT EXISTS actions_alert ON actions(alert_id,id);
CREATE TABLE IF NOT EXISTS blocks(
 ip TEXT PRIMARY KEY, action_id INTEGER NOT NULL REFERENCES actions(id), until_ts BIGINT);
CREATE INDEX IF NOT EXISTS blocks_until ON blocks(until_ts);
"""
STATES = ("待处理", "处理中", "已处理", "误报")


def log(db, now, aid, ip, action, note="", until=None):
    return db.execute(
        "INSERT INTO actions(ts,alert_id,ip,action,note,until_ts) VALUES(?,?,?,?,?,?) RETURNING id",
        (now, aid, ip, action, note, until),
    ).fetchone()[0]


def expire(db, now):
    rows = db.execute(
        "SELECT b.ip,a.alert_id,b.until_ts FROM blocks b JOIN actions a "
        "ON a.id=b.action_id WHERE b.until_ts<=?",
        (now,),
    ).fetchall()
    for row in rows:
        ip, aid, until = row["ip"], row["alert_id"], row["until_ts"]
        db.execute("DELETE FROM blocks WHERE ip=?", (ip,))
        log(db, until, aid, ip, "到期自动解封")


def overview(db, query, now):
    expire(db, now)
    aid = int(query.get("alert", 0))
    before = int(query.get("before", 9223372036854775807))
    rows = db.execute(
        "SELECT * FROM actions WHERE (alert_id=? OR ?=0) AND id<? ORDER BY id DESC LIMIT 51",
        (aid, aid, before),
    ).fetchall()
    blocks = db.execute(
        "SELECT a.* FROM actions a JOIN blocks b ON a.id=b.action_id "
        "WHERE (?=0 OR b.ip=(SELECT ip FROM alerts WHERE id=?)) ORDER BY a.id DESC",
        (aid, aid),
    )
    return dict(
        history=[dict(r) for r in rows[:50]],
        more=len(rows) > 50,
        blocks=[dict(r) for r in blocks],
        now=now,
    )


def apply(db, body, now, windows):
    action = body.get("action")
    note = body.get("note", "")
    if not isinstance(note, str) or len(note) > 400:
        raise ValueError("备注最多 400 字")
    note = note.strip()
    aid = body.get("id")
    ip = body.get("ip", "")
    if aid is not None:
        if type(aid) is not int:
            raise ValueError("无效告警编号")
        alert = db.execute("SELECT ip,status,kind FROM alerts WHERE id=?", (aid,)).fetchone()
        if not alert:
            raise ValueError("无此告警")
        ip = alert["ip"]
        if action == "status":
            state = body["status"]
            if type(state) is not int or not 0 <= state < len(STATES):
                raise ValueError("无效状态")
            db.execute("UPDATE alerts SET status=? WHERE id=?", (state, aid))
            log(db, now, aid, ip, STATES[alert["status"]] + " → " + STATES[state], note)
            return
        if action == "note" and note:
            log(db, now, aid, ip, "添加备注", note)
            return
        if alert["kind"] in (0, 3):
            raise ValueError("主机告警不适用资料站封禁")
    if not windows or action not in ("block", "release"):
        raise ValueError("请检查操作或备注")
    if not isinstance(ip, str) or not ip.strip():
        raise ValueError("请输入来源 IPv4 地址")
    try:
        addr = IPv4Address(ip.strip())
        if addr.is_unspecified or addr.is_multicast or int(addr) == 0xFFFFFFFF:
            raise ValueError()
    except ValueError:
        raise ValueError("请输入有效的单个 IPv4 地址") from None
    ip = str(addr)
    expire(db, now)
    old = db.execute(
        "SELECT a.id,a.alert_id FROM blocks b JOIN actions a ON a.id=b.action_id WHERE b.ip=?",
        (ip,),
    ).fetchone()
    if action == "release":
        if not old or old["id"] != body.get("blockId"):
            raise ValueError("封禁已变更或到期，请刷新后核对")
        db.execute("DELETE FROM blocks WHERE ip=?", (ip,))
        log(db, now, old["alert_id"] or aid, ip, "手动解封", note)
        return
    minutes = body["minutes"]
    if type(minutes) is not int or minutes not in (0, 1, 5, 15, 60, 1440):
        raise ValueError("请选择封禁时长")
    if old:
        raise ValueError("该 IP 已在黑名单中")
    until = now + minutes * 60 if minutes else None
    key = log(db, now, aid, ip, "临时封禁" if minutes else "长期封禁", note, until)
    db.execute("INSERT INTO blocks VALUES(?,?,?)", (ip, key, until))
