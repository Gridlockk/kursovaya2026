import asyncio
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import asynccontextmanager, closing
from pathlib import Path
from typing import Annotated
from urllib.error import URLError
from urllib.request import Request, urlopen

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent
DB = ROOT / "metrics.sqlite3"
BOT = os.getenv("TELEGRAM_TOKEN")
CHAT = os.getenv("TELEGRAM_CHAT_ID")

CPU_LIMIT = 90
RAM_LIMIT = 90
RTT_LIMIT = 200
OFFLINE_AFTER = 45
SLA_WINDOW = 24 * 60 * 60
SLA_TARGET = 99.0


class Metrics(BaseModel):
    node: str = Field(min_length=1, max_length=80)
    cpu: float = Field(ge=0, le=100)
    ram: float = Field(ge=0, le=100)
    rtt: float | None = Field(ge=0, allow_inf_nan=False)
    ports: dict[Annotated[int, Field(ge=1, le=65535)], bool]


def connect():
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    return db


def snapshot(row):
    return {**dict(row), "ports": json.loads(row["ports"])}


def latest(db):
    return db.execute("""
        SELECT m.* FROM metrics m
        JOIN (SELECT max(id) AS id FROM metrics GROUP BY node) last USING (id)
        ORDER BY m.node
    """).fetchall()


def problems(row, now):
    if now - row["ts"] >= OFFLINE_AFTER:
        return ["Агент не выходит на связь"]
    issues = []
    if row["cpu"] > CPU_LIMIT:
        issues.append(f"CPU > {CPU_LIMIT}%")
    if row["ram"] > RAM_LIMIT:
        issues.append(f"RAM > {RAM_LIMIT}%")
    if row["rtt"] is None:
        issues.append("Узел не отвечает на ping")
    elif row["rtt"] > RTT_LIMIT:
        issues.append(f"RTT > {RTT_LIMIT} мс")
    for port, opened in json.loads(row["ports"]).items():
        if not opened:
            issues.append(f"TCP {port} недоступен")
    return issues


def notify(message):
    print(message, flush=True)
    if BOT:
        body = json.dumps({"chat_id": CHAT, "text": message}).encode()
        request = Request(f"https://api.telegram.org/bot{BOT}/sendMessage", body,
                          {"Content-Type": "application/json"})
        with urlopen(request, timeout=5) as response:
            if not json.load(response)["ok"]:
                raise URLError("Telegram rejected the message")


def check_alerts(previous):
    with closing(connect()) as db:
        rows = latest(db)
    now = time.time()
    for row in rows:
        node = row["node"]
        issues = problems(row, now)
        if issues != previous.get(node, []):
            try:
                notify(f"{node}: " + (", ".join(issues) or "состояние в норме"))
            except URLError:
                print("Telegram: ошибка отправки, повтор при следующей проверке", flush=True)
            else:
                previous[node] = issues


async def monitor():
    previous = {}
    while True:
        await asyncio.to_thread(check_alerts, previous)
        await asyncio.sleep(5)


@asynccontextmanager
async def lifespan(app):
    app.state.token = os.getenv("MONITOR_TOKEN")
    if not app.state.token:
        raise RuntimeError("Set MONITOR_TOKEN before starting the server")
    if bool(BOT) != bool(CHAT):
        raise RuntimeError("Set both TELEGRAM_TOKEN and TELEGRAM_CHAT_ID")
    with closing(connect()) as db, db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS metrics (
                id INTEGER PRIMARY KEY, node TEXT, ts REAL,
                cpu REAL, ram REAL, rtt REAL, ports TEXT
            );
            CREATE INDEX IF NOT EXISTS metrics_node_ts ON metrics(node, ts);
        """)
    task = asyncio.create_task(monitor())
    try:
        yield
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


app = FastAPI(title="Network Monitor", lifespan=lifespan)


@app.post("/api/metrics", status_code=201)
def save_metrics(metrics: Metrics, x_token: str = Header(default="")):
    if not hmac.compare_digest(x_token.encode(), app.state.token.encode()):
        raise HTTPException(401, "Invalid token")
    with closing(connect()) as db, db:
        db.execute(
            "INSERT INTO metrics(node, ts, cpu, ram, rtt, ports) VALUES (?, ?, ?, ?, ?, ?)",
            (metrics.node, time.time(), metrics.cpu, metrics.ram, metrics.rtt, json.dumps(metrics.ports)),
        )
    return {"saved": True}


@app.get("/api/nodes")
def nodes():
    now = time.time()
    with closing(connect()) as db:
        return [{**snapshot(row), "online": now - row["ts"] < OFFLINE_AFTER,
                 "problems": problems(row, now)} for row in latest(db)]


@app.get("/api/history")
def history(node: str, limit: int = Query(120, ge=1, le=500)):
    with closing(connect()) as db:
        rows = db.execute(
            "SELECT * FROM metrics WHERE node = ? ORDER BY ts DESC, id DESC LIMIT ?", (node, limit)
        ).fetchall()
    return {"offline_after": OFFLINE_AFTER, "samples": [snapshot(row) for row in reversed(rows)]}


@app.get("/api/sla")
def sla(node: str):
    with closing(connect()) as db, db:
        db.execute("BEGIN")
        last = db.execute("SELECT ports FROM metrics WHERE node = ? ORDER BY ts DESC, id DESC LIMIT 1",
                          (node,)).fetchone()
        if last is None:
            raise HTTPException(404, "Unknown node")
        now = time.time()
        first = db.execute("SELECT min(ts) FROM metrics WHERE node = ?", (node,)).fetchone()[0]
        start = max(first, now - SLA_WINDOW)
        rows = db.execute(
            "SELECT * FROM metrics WHERE node = ? AND ts >= ? ORDER BY ts, id", (node, start - OFFLINE_AFTER)
        ).fetchall()

    agent_up = ping_up = 0.0
    ports_up = dict.fromkeys(json.loads(last["ports"]), 0.0)
    for index, row in enumerate(rows):
        end = rows[index + 1]["ts"] if index + 1 < len(rows) else now
        duration = max(0, min(end, row["ts"] + OFFLINE_AFTER) - max(start, row["ts"]))
        agent_up += duration
        if row["rtt"] is not None:
            ping_up += duration
        ports = json.loads(row["ports"])
        for port in ports_up:
            if ports.get(port):
                ports_up[port] += duration

    def percent(up):
        return round(100 * up / (now - start), 2) if now > start else None

    return {"seconds": max(0, round(now - start, 1)), "target": SLA_TARGET,
            "agent": percent(agent_up), "ping": percent(ping_up),
            "ports": {port: percent(up) for port, up in ports_up.items()}}


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(ROOT / "index.html")


def main():
    import uvicorn
    from make_cert import create_cert

    cert = ROOT / "cert.pem"
    key = ROOT / "key.pem"
    if not cert.exists() and not key.exists():
        create_cert(ROOT)

    if not os.getenv("MONITOR_TOKEN"):
        token_file = ROOT / "monitor.token"
        if not token_file.exists():
            token_file.write_text(secrets.token_urlsafe(32), encoding="ascii")
        os.environ["MONITOR_TOKEN"] = token_file.read_text(encoding="ascii").strip()

    uvicorn.run(app, host="127.0.0.1", port=8443, ssl_certfile=str(cert), ssl_keyfile=str(key))


if __name__ == "__main__":
    main()
