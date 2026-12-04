"""Audit log dashboard Cegatan.

Setiap aksi tulis dicatat: siapa, kapan (WIB), dari IP mana, aksi apa,
nilai sebelum dan sesudah (JSON). Audit log TIDAK bisa dihapus dari
dashboard — tidak ada endpoint hapus; hanya peran operator/admin yang
boleh membacanya.
"""

import json

from .auth import now_iso


def write_audit(conn, username, ip, action, before=None, after=None):
    """Tulis satu baris audit. before/after berupa dict/list atau None."""
    conn.execute(
        "INSERT INTO audit_log (ts, username, ip, action, before_json, after_json)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (
            now_iso(),
            username or "",
            ip or "",
            action,
            json.dumps(before, ensure_ascii=False) if before is not None else None,
            json.dumps(after, ensure_ascii=False) if after is not None else None,
        ),
    )
    conn.commit()


def read_audit(conn, username=None, action=None, date_from=None, date_to=None,
               limit=100, offset=0):
    """Baca audit dengan filter opsional. date_* format YYYY-MM-DD (WIB)."""
    where = []
    params = []
    if username:
        where.append("username = ?")
        params.append(username)
    if action:
        where.append("action LIKE ?")
        params.append(action + "%")
    if date_from:
        where.append("date(ts) >= date(?)")
        params.append(date_from)
    if date_to:
        where.append("date(ts) <= date(?)")
        params.append(date_to)
    sql = "SELECT id, ts, username, ip, action, before_json, after_json FROM audit_log"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params.extend([int(limit), int(offset)])
    rows = conn.execute(sql, params).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        for key in ("before_json", "after_json"):
            raw = d.pop(key)
            d["before" if key == "before_json" else "after"] = (
                json.loads(raw) if raw else None
            )
        out.append(d)
    total = conn.execute(
        "SELECT COUNT(*) AS n FROM audit_log" +
        (" WHERE " + " AND ".join(where) if where else ""),
        params[:-2],
    ).fetchone()["n"]
    return {"items": out, "total": total, "limit": int(limit), "offset": int(offset)}
