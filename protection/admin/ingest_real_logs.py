# -*- coding: utf-8 -*-
# 文件名: ingest_real_logs.py
# 望哨管控中心 - 真实攻击日志采集器
#
# 作用：从 L1 外域接入层(blueshield-l1)容器的【真实运行日志】中解析被 WAF / 限流 /
#       爆破防护实际拦截的请求，写入管控中心 SQLite(attack_logs)，使管控中心展示的
#       每一条攻击记录都对应一次真实拦截，而不是随机模拟数据。
#
# 两种模式：
#   全量重建 rebuild_all() / python ingest_real_logs.py          清空后重新采集当前 L1 日志
#   增量同步 sync_incremental() / python ingest_real_logs.py --inc 只追加新出现的拦截(供后台定时调用)
#
# 管控中心 app.py 启动时会全量对齐一次，随后由后台守护线程每 5 秒增量同步，实现"攻击
# 一发生、数秒内出现在管控界面"的近实时效果。
#
# 说明：L1 容器时间为 UTC，本脚本统一换算为本地(UTC+8)时间落库。

import os
import re
import sys
import sqlite3
import subprocess
from datetime import datetime, timedelta, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'blueshield_admin.db')
L1_CONTAINER = 'blueshield-l1'
LOCAL_TZ = timezone(timedelta(hours=8))  # 演示环境固定 UTC+8

# ----------------------------------------------------------------------------
# 规则 ID -> (中文攻击类型, 严重级别)。CRS 规则按号段归类，望哨自定义规则逐个归类。
# ----------------------------------------------------------------------------
def classify(rule_id: int):
    s = str(rule_id)
    custom = {
        9900001: ('HTTP请求走私', 'critical'),
        9900002: ('HTTP请求走私', 'critical'),
        9900003: ('HTTP请求走私', 'high'),
        9900010: ('内部请求头伪造', 'high'),
        9900011: ('内部请求头伪造', 'medium'),
        9900020: ('目录遍历', 'high'),
        9900030: ('恶意文件上传', 'high'),
        9900031: ('恶意文件上传', 'high'),
        9900040: ('SQL注入', 'critical'),
        9900050: ('XSS跨站脚本', 'medium'),
        9900060: ('命令注入', 'critical'),
        9900070: ('SSRF服务端请求伪造', 'high'),
        9900080: ('扫描器探测', 'medium'),
        9900090: ('敏感路径扫描', 'medium'),
        9900100: ('危险HTTP方法', 'medium'),
        8000001: ('CC攻击/高频访问', 'high'),
        8000002: ('目录暴力破解', 'medium'),
    }
    if rule_id in custom:
        return custom[rule_id]
    if s.startswith('942'):
        return ('SQL注入', 'high')
    if s.startswith('941'):
        return ('XSS跨站脚本', 'medium')
    if s.startswith('932') or s.startswith('934'):
        return ('命令注入', 'high')
    if s.startswith('931'):
        return ('远程代码执行', 'critical')
    if s.startswith('930'):
        return ('目录遍历/文件包含', 'high')
    if s.startswith('933'):
        return ('恶意文件上传', 'high')
    if s.startswith('920'):
        return ('HTTP协议异常', 'medium')
    if s.startswith('913'):
        return ('扫描器探测', 'low')
    return ('Web攻击', 'medium')


def to_local(ts: str) -> str:
    dt = datetime.strptime(ts, '%Y/%m/%d %H:%M:%S').replace(tzinfo=timezone.utc)
    return dt.astimezone(LOCAL_TZ).strftime('%Y-%m-%d %H:%M:%S')


def region_of(ip: str) -> str:
    if ip.startswith('127.'):
        return '本机(回环测试)'
    if ip.startswith('172.'):
        return '宿主/Docker内网(NAT)'
    if ip.startswith('10.') or ip.startswith('192.168.') or ip.startswith('169.254'):
        return '局域网'
    return '外网'


RE_MODSEC = re.compile(
    r'^(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[\w+\].*?\[client (?P<ip>[\da-fA-F\.:]+)\].*?'
    r'ModSecurity: Access denied with code (?P<code>\d+) \(phase (?P<phase>\d+)\)'
)
RE_RID = re.compile(r'\[id "(\d+)"\]')
RE_MSG = re.compile(r'\[msg "([^"]*)"\]')
RE_URI = re.compile(r'\[uri "([^"]*)"\]')
RE_VAL = re.compile(r"against variable `[^']+' \(Value: `(.*?)'\s*\)")
RE_DATA = re.compile(r'found within [^:]+?:\s?(.*?)"\]')
RE_LUA404 = re.compile(
    r'^(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}).*?blocked due to 404 brute force.*?'
    r'client: (?P<ip>[\d.]+).*?request: "(?P<m>\w+) (?P<uri>\S+)'
)
RE_LIMIT = re.compile(
    r'^(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}).*?limiting requests.*?'
    r'client: (?P<ip>[\d.]+).*?request: "(?P<m>\w+) (?P<uri>\S+)'
)


def read_l1_logs():
    try:
        proc = subprocess.run(
            ['docker', 'logs', L1_CONTAINER],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0,
            timeout=20,
        )
    except Exception:
        return []  # docker 不可用 / 容器未启动时静默跳过，不影响管控中心
    return proc.stdout.decode('utf-8', errors='ignore').splitlines()


def parse_l1_rows():
    """解析当前 L1 日志，返回待入库记录列表（已按 规则+URI+内容 去重）。"""
    rows = []
    seen = set()
    brute = None
    cc = None

    for line in read_l1_logs():
        m = RE_MODSEC.search(line)
        if m:
            rid_m = RE_RID.search(line)
            if not rid_m:
                continue
            rid = int(rid_m.group(1))
            uri_m = RE_URI.search(line)
            uri = uri_m.group(1) if uri_m else '/'
            msg_m = RE_MSG.search(line)
            msg = msg_m.group(1) if msg_m else ''
            data_m = RE_DATA.search(line)
            val_m = RE_VAL.search(line)
            if data_m:
                payload = data_m.group(1)
            elif val_m and val_m.group(1):
                payload = val_m.group(1)
            else:
                payload = uri
            key = (rid, uri, payload[:80])
            if key in seen:
                continue
            seen.add(key)
            atype, sev = classify(rid)
            rows.append((to_local(m.group('ts')), 'L1', atype, m.group('ip'),
                         region_of(m.group('ip')), uri,
                         f'[规则{rid}] {msg} | 命中: {payload}'[:1000],
                         'blocked', rid, sev))
            continue

        b = RE_LUA404.search(line)
        if b:
            brute = (to_local(b.group('ts')), 'L1', '目录暴力破解', b.group('ip'),
                     region_of(b.group('ip')), '(多个不存在路径)',
                     '10秒内无Referer连续请求不存在路径达到60次阈值，自动拉黑源IP 60秒',
                     'blocked', 8000002, 'medium')
            continue

        c = RE_LIMIT.search(line)
        if c:
            cc = (to_local(c.group('ts')), 'L1', 'CC攻击/高频访问', c.group('ip'),
                  region_of(c.group('ip')), c.group('uri'),
                  '瞬时请求速率超过 30r/s 且超出突发(burst=60)队列，触发限流(429)',
                  'blocked', 8000001, 'high')

    if brute:
        rows.append(brute)
    if cc:
        rows.append(cc)
    rows.sort(key=lambda r: r[0])
    return rows


INSERT_SQL = """INSERT INTO attack_logs
    (timestamp, layer, attack_type, source_ip, source_region, target_url,
     payload, action, rule_id, severity)
    VALUES (?,?,?,?,?,?,?,?,?,?)"""


def _existing_fingerprints(cur):
    """已入库记录指纹集合，用于增量去重（时间+规则+URL+载荷前缀）。"""
    fps = set()
    for ts, rid, url, payload in cur.execute(
            'SELECT timestamp, rule_id, target_url, substr(payload,1,120) FROM attack_logs'):
        fps.add((ts, rid, url, (payload or '')[:120]))
    return fps


def _row_fp(row):
    # row 顺序: ts,layer,atype,ip,region,url,payload,action,rid,sev
    return (row[0], row[8], row[5], (row[6] or '')[:120])


def rebuild_all(db_path=DB_PATH):
    """清空后全量重建，返回写入条数。"""
    rows = parse_l1_rows()
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute('DELETE FROM attack_logs')
    cur.execute("DELETE FROM sqlite_sequence WHERE name='attack_logs'")
    cur.executemany(INSERT_SQL, rows)
    conn.commit()
    total = cur.execute('SELECT COUNT(*) FROM attack_logs').fetchone()[0]
    conn.close()
    return total, rows


def sync_incremental(db_path=DB_PATH):
    """增量同步：只追加 L1 日志中新出现、且库里尚不存在的拦截，返回新增条数。"""
    rows = parse_l1_rows()
    if not rows:
        return 0
    conn = sqlite3.connect(db_path, timeout=10)
    cur = conn.cursor()
    try:
        existing = _existing_fingerprints(cur)
        new_rows = [r for r in rows if _row_fp(r) not in existing]
        if new_rows:
            cur.executemany(INSERT_SQL, new_rows)
            conn.commit()
        return len(new_rows)
    finally:
        conn.close()


def _print_breakdown(db_path=DB_PATH):
    conn = sqlite3.connect(db_path)
    total = conn.execute('SELECT COUNT(*) FROM attack_logs').fetchone()[0]
    by_type = conn.execute(
        'SELECT attack_type, COUNT(*) FROM attack_logs GROUP BY attack_type ORDER BY 2 DESC').fetchall()
    conn.close()
    print(f'attack_logs 共 {total} 条')
    for t, n in by_type:
        print(f'  {t:<16} {n:>3} 条')


def main():
    if '--inc' in sys.argv:
        n = sync_incremental()
        print(f'增量同步完成：新增 {n} 条真实拦截')
        if n:
            _print_breakdown()
    else:
        total, rows = rebuild_all()
        print(f'全量重建完成：写入 {len(rows)} 条，attack_logs 共 {total} 条')
        _print_breakdown()


if __name__ == '__main__':
    main()
