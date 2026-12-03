"""
MY JOURNAL — Self-Hosted Crypto Trading Journal Backend
Ready for Render.com (Free Tier, Frankfurt EU) & Dedicated VPS Server
Supports: Multi-User Private Accounts + Binance, Bybit, OKX, Bitget, KuCoin
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import ccxt
from cryptography.fernet import Fernet
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

# ==============================================================================
# 1. CONFIGURATION & ENCRYPTION SETUP
# ==============================================================================
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("DB_PATH", str(BASE_DIR / "journal.db")))
SECRET_FILE = BASE_DIR / ".fernet_key"


def get_cipher() -> Fernet:
    env_key = os.getenv("APP_SECRET", "").strip()
    if env_key:
        try:
            return Fernet(env_key.encode("utf-8"))
        except Exception:
            derived = base64.urlsafe_b64encode(hashlib.sha256(env_key.encode("utf-8")).digest())
            return Fernet(derived)

    if SECRET_FILE.exists():
        return Fernet(SECRET_FILE.read_bytes().strip())

    key = Fernet.generate_key()
    SECRET_FILE.write_bytes(key)
    return Fernet(key)


cipher = get_cipher()

app = FastAPI(title="My Journal Self-Hosted Crypto API", version="1.3.1")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ==============================================================================
# 2. SQLITE DATABASE INITIALIZATION
# ==============================================================================
def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_db()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS api_keys (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL DEFAULT 'legacy',
                exchange TEXT NOT NULL,
                label TEXT NOT NULL,
                mask TEXT NOT NULL,
                api_key_enc TEXT NOT NULL,
                api_secret_enc TEXT NOT NULL,
                passphrase_enc TEXT DEFAULT '',
                has_pass INTEGER DEFAULT 0,
                balance REAL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS kv_store (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(api_keys)").fetchall()]
        if "user_id" not in cols:
            conn.execute("ALTER TABLE api_keys ADD COLUMN user_id TEXT NOT NULL DEFAULT 'legacy'")
        conn.commit()
    finally:
        conn.close()


init_db()


def hash_password(password: str, salt: str) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return base64.b64encode(dk).decode("utf-8")


def create_session(user_id: str) -> str:
    token = secrets.token_urlsafe(32)
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
            (token, user_id, datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()
    finally:
        conn.close()
    return token


def get_current_user(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Требуется авторизация")
    token = authorization.split(" ", 1)[1].strip()
    conn = get_db()
    try:
        row = conn.execute(
            """
            SELECT u.id, u.username, u.email, u.created_at
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token = ?
            """,
            (token,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=401, detail="Сессия недействительна или завершена")
        return {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
            "token": token,
        }
    finally:
        conn.close()


def user_kv_key(user_id: str, key: str) -> str:
    return f"u:{user_id}:{key}"


def kv_get(key: str, default: Any = None, user_id: Optional[str] = None) -> Any:
    full_key = user_kv_key(user_id, key) if user_id else key
    conn = get_db()
    try:
        row = conn.execute("SELECT v FROM kv_store WHERE k = ?", (full_key,)).fetchone()
        return json.loads(row["v"]) if row else default
    finally:
        conn.close()


def kv_set(key: str, value: Any, user_id: Optional[str] = None) -> None:
    full_key = user_kv_key(user_id, key) if user_id else key
    conn = get_db()
    try:
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "INSERT INTO kv_store (k, v, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at",
            (full_key, json.dumps(value, ensure_ascii=False), now),
        )
        conn.commit()
    finally:
        conn.close()


# ==============================================================================
# 3. PYDANTIC SCHEMAS
# ==============================================================================
class RegisterRequest(BaseModel):
    username: str
    email: str
    password: str


class LoginRequest(BaseModel):
    login: str
    password: str


class ApiKeyCreate(BaseModel):
    exchange: str
    label: str
    api_key: str
    api_secret: str
    passphrase: Optional[str] = ""


class ApiKeyUpdate(BaseModel):
    label: Optional[str] = None
    api_key: Optional[str] = None
    api_secret: Optional[str] = None
    passphrase: Optional[str] = None


class ProfileUpdateRequest(BaseModel):
    username: Optional[str] = None
    email: Optional[str] = None


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str


class SyncRequest(BaseModel):
    symbols: Optional[List[str]] = []
    limit: int = 100


class StatePayload(BaseModel):
    trades: Optional[List[Dict[str, Any]]] = None
    notesFeed: Optional[List[Dict[str, Any]]] = None
    journalNotes: Optional[Dict[str, str]] = None
    boards: Optional[List[Dict[str, Any]]] = None
    activeBoardId: Optional[str] = None
    appSettings: Optional[Dict[str, Any]] = None


# ==============================================================================
# 4. CCXT EXCHANGE FACTORY & HELPERS
# ==============================================================================
def build_exchange(
    exchange_id: str,
    api_key: Optional[str] = None,
    api_secret: Optional[str] = None,
    passphrase: Optional[str] = None,
) -> ccxt.Exchange:
    ex_id = exchange_id.lower().strip()
    config: Dict[str, Any] = {
        "enableRateLimit": True,
        "timeout": 20000,
    }
    if api_key and api_secret:
        config["apiKey"] = api_key
        config["secret"] = api_secret
        if passphrase:
            config["password"] = passphrase

    if ex_id == "binance":
        config["options"] = {
            "defaultType": "future",
            "fetchMarkets": ["linear"],
            "adjustForTimeDifference": True,
        }
        return ccxt.binance(config)
    if ex_id == "bybit":
        config["options"] = {"defaultType": "linear"}
        return ccxt.bybit(config)
    if ex_id == "okx":
        config["options"] = {"defaultType": "swap"}
        return ccxt.okx(config)
    if ex_id == "bitget":
        config["options"] = {"defaultType": "swap"}
        return ccxt.bitget(config)
    if ex_id == "kucoin":
        return ccxt.kucoinfutures(config)

    raise HTTPException(status_code=400, detail=f"Неподдерживаемая биржа: {exchange_id}")


def normalize_symbol(ticker: str) -> str:
    clean = ticker.upper().strip().replace("-", "").replace("_", "")
    if "/" in clean:
        return clean
    if clean.endswith("USDT"):
        base = clean[:-4]
        return f"{base}/USDT:USDT"
    return f"{clean}/USDT:USDT"


def format_duration_ms(ms: int) -> str:
    ms = max(1, int(ms))
    if ms < 1000:
        return f"{ms} мс"
    sec = ms // 1000
    if sec < 60:
        return f"{sec} с"
    mins, rem_sec = divmod(sec, 60)
    if mins < 60:
        return f"{mins} мин {rem_sec} с"
    hrs, rem_min = divmod(mins, 60)
    return f"{hrs} ч {rem_min} мин"


def format_volume_ru(usd_val: float) -> str:
    if usd_val >= 1_000_000_000:
        return f"{usd_val / 1_000_000_000:.1f} млрд $".replace(".", ",")
    if usd_val >= 1_000_000:
        return f"{round(usd_val / 1_000_000)} млн $"
    return f"{round(usd_val)} $"


def fetch_screener_metrics(ex: ccxt.Exchange, ccxt_symbol: str) -> Dict[str, str]:
    fallback = {"natr": "1,20%", "vol24": "250 млн $", "range24": "6,5%"}
    try:
        ticker = ex.fetch_ticker(ccxt_symbol)
        vol24 = float(ticker.get("quoteVolume") or 0)
        high24 = float(ticker.get("high") or 0)
        low24 = float(ticker.get("low") or 0)
        last = float(ticker.get("last") or 1)
        range_pct = ((high24 - low24) / low24 * 100) if low24 > 0 else 0

        ohlcv = ex.fetch_ohlcv(ccxt_symbol, timeframe="5m", limit=15)
        natr_val = 0.0
        if len(ohlcv) >= 2:
            trs = []
            for i in range(1, len(ohlcv)):
                h, l, prev_c = ohlcv[i][2], ohlcv[i][3], ohlcv[i - 1][4]
                trs.append(max(h - l, abs(h - prev_c), abs(l - prev_c)))
            atr = sum(trs) / len(trs)
            natr_val = (atr / last * 100) if last > 0 else 0

        return {
            "natr": f"{natr_val:.2f}%".replace(".", ","),
            "vol24": format_volume_ru(vol24),
            "range24": f"{range_pct:.2f}%".replace(".", ","),
        }
    except Exception:
        return fallback


def aggregate_fills_to_trades(
    raw_fills: List[Dict[str, Any]],
    exchange_id: str,
    screener_cache: Dict[str, Dict[str, str]],
    account_balance: float,
) -> List[Dict[str, Any]]:
    by_symbol: Dict[str, List[Dict[str, Any]]] = {}
    for f in raw_fills:
        sym = f.get("symbol") or "UNKNOWN"
        by_symbol.setdefault(sym, []).append(f)

    result_trades: List[Dict[str, Any]] = []
    dep_base = max(account_balance, 100.0)

    def flush_trade(
        clean_ticker: str,
        screener: Dict[str, str],
        open_side: str,
        open_ts: int,
        close_ts: int,
        entry_cost: float,
        entry_qty: float,
        exit_cost: float,
        exit_qty: float,
        total_fee: float,
        realized_pnl_sum: float,
        cur_orders: List[Dict[str, Any]],
    ) -> None:
        if not cur_orders or entry_qty <= 0:
            return
        avg_entry = entry_cost / entry_qty
        avg_exit = (exit_cost / exit_qty) if exit_qty > 0 else avg_entry

        if realized_pnl_sum != 0:
            net_pnl = realized_pnl_sum - total_fee
        else:
            raw_diff = (avg_exit - avg_entry) * min(entry_qty, exit_qty or entry_qty)
            gross_pnl = raw_diff if open_side == "LONG" else -raw_diff
            net_pnl = gross_pnl - total_fee

        pct = 0.0
        if avg_entry > 0:
            pct = ((avg_exit - avg_entry) / avg_entry * 100.0) * (1.0 if open_side == "LONG" else -1.0)

        dt_open = datetime.fromtimestamp(open_ts / 1000.0, tz=timezone.utc)
        dur_ms = max(1, close_ts - open_ts)
        volume = round(entry_cost, 2)

        open_side_label = "Покупка" if open_side == "LONG" else "Продажа"
        open_orders = [o for o in cur_orders if o.get("side") == open_side_label]
        open_types = {o.get("orderType", "market") for o in open_orders}
        if open_types == {"limit"}:
            entry_order_type = "limit"
        elif open_types == {"market"}:
            entry_order_type = "market"
        else:
            entry_order_type = open_orders[0].get("orderType", "market") if open_orders else "market"

        result_trades.append(
            {
                "id": f"ex_{exchange_id}_{clean_ticker}_{open_ts}",
                "ticker": clean_ticker,
                "category": "Скальпинг",
                "side": open_side,
                "entryOrderType": entry_order_type,
                "pct": round(pct, 2),
                "exchange": exchange_id,
                "reasons": [],
                "date": dt_open.strftime("%Y-%m-%d"),
                "time": dt_open.strftime("%H:%M:%S"),
                "duration": format_duration_ms(dur_ms),
                "depX": round(volume / dep_base, 1),
                "screener": screener,
                "entry": round(avg_entry, 6),
                "exit": round(avg_exit, 6),
                "pnl": round(net_pnl, 2),
                "volume": round(volume),
                "fee": round(total_fee, 4),
                "description": "",
                "conclusion": "",
                "videoUrl": "",
                "screenshotUrl": "",
                "drawings": [],
                "orders": cur_orders,
            }
        )

    for sym, fills in by_symbol.items():
        fills.sort(key=lambda x: x.get("timestamp") or 0)
        clean_ticker = sym.split(":")[0].replace("/", "")
        screener = screener_cache.get(sym, {"natr": "1,25%", "vol24": "180 млн $", "range24": "7,4%"})

        net_qty = 0.0
        cur_orders: List[Dict[str, Any]] = []
        open_side = ""
        open_ts = 0
        last_ts = 0
        entry_cost = 0.0
        entry_qty = 0.0
        exit_cost = 0.0
        exit_qty = 0.0
        total_fee = 0.0
        realized_pnl_sum = 0.0

        for fill in fills:
            ts = int(fill.get("timestamp") or int(time.time() * 1000))
            side = (fill.get("side") or "buy").lower()
            qty = float(fill.get("amount") or 0)
            price = float(fill.get("price") or 0)
            cost = float(fill.get("cost") or (qty * price))
            fee_cost = float((fill.get("fee") or {}).get("cost") or 0)

            info = fill.get("info") or {}
            rpnl = 0.0
            for pnl_key in ("realizedPnl", "closedPnl", "pnl", "fillPnl", "profit"):
                if pnl_key in info and info[pnl_key] not in (None, ""):
                    try:
                        rpnl = float(info[pnl_key])
                        break
                    except ValueError:
                        pass

            signed = qty if side == "buy" else -qty
            if not cur_orders:
                open_side = "LONG" if side == "buy" else "SHORT"
                open_ts = ts

            is_opening = (open_side == "LONG" and side == "buy") or (open_side == "SHORT" and side == "sell")
            if is_opening:
                entry_cost += cost
                entry_qty += qty
            else:
                exit_cost += cost
                exit_qty += qty

            total_fee += fee_cost
            realized_pnl_sum += rpnl
            net_qty += signed
            last_ts = ts

            taker_or_maker = str(fill.get("takerOrMaker") or "").lower()
            raw_type = str(fill.get("type") or "").lower()
            if taker_or_maker == "maker" or (not taker_or_maker and raw_type == "limit"):
                order_type = "limit"
            else:
                order_type = "market"

            dt_obj = datetime.fromtimestamp(ts / 1000.0, tz=timezone.utc)
            cur_orders.append(
                {
                    "side": "Покупка" if side == "buy" else "Продажа",
                    "orderType": order_type,
                    "time": dt_obj.strftime("%H:%M:%S"),
                    "ts": ts,
                    "qty": round(qty, 4),
                    "price": round(price, 6),
                    "sum": round(cost, 2),
                    "pnl": round(rpnl, 2),
                }
            )

            if abs(net_qty) < 1e-8 and exit_qty > 0:
                flush_trade(
                    clean_ticker, screener, open_side, open_ts, last_ts,
                    entry_cost, entry_qty, exit_cost, exit_qty,
                    total_fee, realized_pnl_sum, cur_orders,
                )
                net_qty = 0.0
                cur_orders = []
                open_side = ""
                open_ts = 0
                entry_cost = 0.0
                entry_qty = 0.0
                exit_cost = 0.0
                exit_qty = 0.0
                total_fee = 0.0
                realized_pnl_sum = 0.0

        if cur_orders:
            flush_trade(
                clean_ticker, screener, open_side, open_ts, last_ts or open_ts,
                entry_cost, entry_qty, exit_cost, exit_qty,
                total_fee, realized_pnl_sum, cur_orders,
            )

    result_trades.sort(key=lambda t: f"{t['date']} {t['time']}", reverse=True)
    return result_trades


def list_public_api_keys(user_id: str) -> List[Dict[str, Any]]:
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT id, exchange, label, mask, has_pass, balance FROM api_keys WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,),
        ).fetchall()
        return [
            {
                "id": r["id"],
                "exchange": r["exchange"],
                "label": r["label"],
                "mask": r["mask"],
                "hasPass": bool(r["has_pass"]),
                "balance": float(r["balance"] or 0),
            }
            for r in rows
        ]
    finally:
        conn.close()


# ==============================================================================
# 5. HTTP ROUTES (FRONTEND + AUTH + PRIVATE USER API)
# ==============================================================================
@app.get("/")
def serve_frontend():
    for candidate in ("tmm_crypto_journal.html", "tmm_style.html", "index.html"):
        html_file = BASE_DIR / candidate
        if html_file.exists():
            return FileResponse(str(html_file), media_type="text/html")
    raise HTTPException(
        status_code=404,
        detail="HTML-файл не найден. Загрузи tmm_crypto_journal.html рядом с app.py",
    )


@app.get("/api/health")
def health_check():
    return {"status": "ok", "auth": True, "exchanges": ["binance", "bybit", "okx", "bitget", "kucoin"]}


@app.post("/api/auth/register")
def auth_register(body: RegisterRequest):
    username = body.username.strip()
    email = body.email.strip().lower()
    password = body.password

    if len(username) < 2:
        raise HTTPException(status_code=400, detail="Имя пользователя должно содержать минимум 2 символа")
    if "@" not in email or "." not in email:
        raise HTTPException(status_code=400, detail="Введи корректный Email")
    if len(password) < 6:
        raise HTTPException(status_code=400, detail="Пароль должен быть не короче 6 символов")

    user_id = f"usr_{secrets.token_hex(8)}"
    salt = secrets.token_hex(16)
    pw_hash = hash_password(password, salt)

    conn = get_db()
    try:
        exists = conn.execute(
            "SELECT id FROM users WHERE lower(username) = lower(?) OR email = ?",
            (username, email),
        ).fetchone()
        if exists:
            raise HTTPException(status_code=400, detail="Пользователь с таким именем или Email уже существует")

        conn.execute(
            "INSERT INTO users (id, username, email, password_hash, salt, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, username, email, pw_hash, salt, datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()
    finally:
        conn.close()

    token = create_session(user_id)
    return {"ok": True, "token": token, "user": {"id": user_id, "username": username, "email": email}}


@app.post("/api/auth/login")
def auth_login(body: LoginRequest):
    login_val = body.login.strip().lower()
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT id, username, email, password_hash, salt FROM users WHERE lower(email) = ? OR lower(username) = ?",
            (login_val, login_val),
        ).fetchone()
    finally:
        conn.close()

    if not row:
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")

    check_hash = hash_password(body.password, row["salt"])
    if not hmac.compare_digest(check_hash, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")

    token = create_session(row["id"])
    return {
        "ok": True,
        "token": token,
        "user": {"id": row["id"], "username": row["username"], "email": row["email"]},
    }


@app.post("/api/auth/logout")
def auth_logout(user: Dict[str, Any] = Depends(get_current_user)):
    conn = get_db()
    try:
        conn.execute("DELETE FROM sessions WHERE token = ?", (user["token"],))
        conn.commit()
    finally:
        conn.close()
    return {"ok": True}


@app.get("/api/auth/me")
def auth_me(user: Dict[str, Any] = Depends(get_current_user)):
    return {"ok": True, "user": {"id": user["id"], "username": user["username"], "email": user["email"]}}


@app.put("/api/auth/profile")
def update_profile(body: ProfileUpdateRequest, user: Dict[str, Any] = Depends(get_current_user)):
    uid = user["id"]
    new_username = (body.username if body.username is not None else user["username"]).strip()
    new_email = (body.email if body.email is not None else user["email"]).strip().lower()

    if len(new_username) < 2:
        raise HTTPException(status_code=400, detail="Имя должно содержать минимум 2 символа")
    if "@" not in new_email or "." not in new_email:
        raise HTTPException(status_code=400, detail="Введи корректный Email")

    conn = get_db()
    try:
        conflict = conn.execute(
            "SELECT id FROM users WHERE (lower(username) = lower(?) OR email = ?) AND id != ?",
            (new_username, new_email, uid),
        ).fetchone()
        if conflict:
            raise HTTPException(status_code=400, detail="Имя или Email уже заняты другим аккаунтом")

        conn.execute(
            "UPDATE users SET username = ?, email = ? WHERE id = ?",
            (new_username, new_email, uid),
        )
        conn.commit()
    finally:
        conn.close()

    return {"ok": True, "user": {"id": uid, "username": new_username, "email": new_email}}


@app.post("/api/auth/change-password")
def change_password(body: PasswordChangeRequest, user: Dict[str, Any] = Depends(get_current_user)):
    if len(body.new_password) < 6:
        raise HTTPException(status_code=400, detail="Новый пароль должен быть не короче 6 символов")

    uid = user["id"]
    conn = get_db()
    try:
        row = conn.execute("SELECT password_hash, salt FROM users WHERE id = ?", (uid,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Пользователь не найден")

        if not hmac.compare_digest(hash_password(body.current_password, row["salt"]), row["password_hash"]):
            raise HTTPException(status_code=400, detail="Текущий пароль введён неверно")

        new_salt = secrets.token_hex(16)
        new_hash = hash_password(body.new_password, new_salt)
        conn.execute(
            "UPDATE users SET password_hash = ?, salt = ? WHERE id = ?",
            (new_hash, new_salt, uid),
        )
        conn.commit()
    finally:
        conn.close()

    return {"ok": True}


@app.get("/api/state")
def get_state(user: Dict[str, Any] = Depends(get_current_user)):
    uid = user["id"]
    return {
        "trades": kv_get("trades", [], user_id=uid),
        "apiKeys": list_public_api_keys(uid),
        "notesFeed": kv_get("notesFeed", [], user_id=uid),
        "journalNotes": kv_get("journalNotes", {}, user_id=uid),
        "boards": kv_get("boards", [], user_id=uid),
        "activeBoardId": kv_get("activeBoardId", "main", user_id=uid),
        "appSettings": kv_get(
            "appSettings",
            {
                "defaultTf": "1m",
                "deposit": 1000,
                "autoSyncSec": 30,
                "cashback": {"binance": 0, "bybit": 0, "okx": 0, "bitget": 0, "kucoin": 0},
                "customTags": [],
            },
            user_id=uid,
        ),
    }


@app.post("/api/state")
def save_state_endpoint(payload: StatePayload, user: Dict[str, Any] = Depends(get_current_user)):
    uid = user["id"]
    if payload.trades is not None:
        kv_set("trades", payload.trades, user_id=uid)
    if payload.notesFeed is not None:
        kv_set("notesFeed", payload.notesFeed, user_id=uid)
    if payload.journalNotes is not None:
        kv_set("journalNotes", payload.journalNotes, user_id=uid)
    if payload.boards is not None:
        kv_set("boards", payload.boards, user_id=uid)
    if payload.activeBoardId is not None:
        kv_set("activeBoardId", payload.activeBoardId, user_id=uid)
    if payload.appSettings is not None:
        kv_set("appSettings", payload.appSettings, user_id=uid)
    return {"ok": True}


@app.post("/api/keys")
def create_api_key(body: ApiKeyCreate, user: Dict[str, Any] = Depends(get_current_user)):
    uid = user["id"]
    ex_id = body.exchange.lower().strip()
    api_key = body.api_key.strip()
    api_secret = body.api_secret.strip()
    passphrase = (body.passphrase or "").strip()

    if not api_key or not api_secret:
        raise HTTPException(status_code=400, detail="Введи API Key и Secret Key")
    if ex_id in ("okx", "bitget", "kucoin") and not passphrase:
        raise HTTPException(status_code=400, detail=f"Для {ex_id.upper()} обязателен API Passphrase")

    balance_usdt = 0.0
    warning_msg = ""
    try:
        ex = build_exchange(ex_id, api_key, api_secret, passphrase)
        if ex_id == "binance":
            acc = ex.fapiPrivateV2GetAccount()
            balance_usdt = round(float(acc.get("totalWalletBalance") or acc.get("availableBalance") or 0), 2)
        else:
            bal = ex.fetch_balance()
            usdt_info = bal.get("USDT") or {}
            balance_usdt = round(float(usdt_info.get("total") or usdt_info.get("free") or 0), 2)
    except Exception as e:
        err_txt = str(e)
        if "418" in err_txt or "-1003" in err_txt or "429" in err_txt:
            warning_msg = "Ключ сохранён! Общий IP Render временно ограничен биржей (418/429) — нажми «Синхр.» через пару минут."
        else:
            raise HTTPException(status_code=400, detail=f"Ошибка проверки ключа {ex_id.upper()}: {err_txt[:180]}")

    key_id = f"k_{secrets.token_hex(6)}"
    mask = f"{api_key[:4]}...{api_key[-3:]}" if len(api_key) > 7 else "****"
    enc_key = cipher.encrypt(api_key.encode("utf-8")).decode("utf-8")
    enc_sec = cipher.encrypt(api_secret.encode("utf-8")).decode("utf-8")
    enc_pass = cipher.encrypt(passphrase.encode("utf-8")).decode("utf-8") if passphrase else ""

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO api_keys (id, user_id, exchange, label, mask, api_key_enc, api_secret_enc, passphrase_enc, has_pass, balance, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                key_id,
                uid,
                ex_id,
                body.label.strip() or ex_id.upper(),
                mask,
                enc_key,
                enc_sec,
                enc_pass,
                1 if enc_pass else 0,
                balance_usdt,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        conn.commit()
    finally:
        conn.close()

    return {"ok": True, "warning": warning_msg, "apiKeys": list_public_api_keys(uid)}


@app.put("/api/keys/{key_id}")
def update_api_key(key_id: str, body: ApiKeyUpdate, user: Dict[str, Any] = Depends(get_current_user)):
    uid = user["id"]
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT * FROM api_keys WHERE id = ? AND user_id = ?",
            (key_id, uid),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="API ключ не найден")

        ex_id = row["exchange"]
        new_label = (body.label.strip() if body.label is not None else row["label"]) or ex_id.upper()

        cur_key = cipher.decrypt(row["api_key_enc"].encode("utf-8")).decode("utf-8")
        cur_sec = cipher.decrypt(row["api_secret_enc"].encode("utf-8")).decode("utf-8")
        cur_pass = (
            cipher.decrypt(row["passphrase_enc"].encode("utf-8")).decode("utf-8")
            if row["passphrase_enc"]
            else ""
        )

        updated_key = body.api_key.strip() if (body.api_key and body.api_key.strip()) else cur_key
        updated_sec = body.api_secret.strip() if (body.api_secret and body.api_secret.strip()) else cur_sec
        updated_pass = (
            body.passphrase.strip()
            if (body.passphrase is not None and body.passphrase.strip())
            else cur_pass
        )

        balance_usdt = float(row["balance"] or 0)
        if (body.api_key and body.api_key.strip()) or (body.api_secret and body.api_secret.strip()) or (body.passphrase and body.passphrase.strip()):
            try:
                ex = build_exchange(ex_id, updated_key, updated_sec, updated_pass)
                bal = ex.fetch_balance()
                usdt_info = bal.get("USDT") or {}
                balance_usdt = round(float(usdt_info.get("total") or usdt_info.get("free") or 0), 2)
            except Exception as e:
                raise HTTPException(status_code=400, detail=f"Ошибка проверки обновлённого ключа: {str(e)[:180]}")

        mask = f"{updated_key[:4]}...{updated_key[-3:]}" if len(updated_key) > 7 else "****"
        enc_key = cipher.encrypt(updated_key.encode("utf-8")).decode("utf-8")
        enc_sec = cipher.encrypt(updated_sec.encode("utf-8")).decode("utf-8")
        enc_pass = cipher.encrypt(updated_pass.encode("utf-8")).decode("utf-8") if updated_pass else ""

        conn.execute(
            "UPDATE api_keys SET label = ?, mask = ?, api_key_enc = ?, api_secret_enc = ?, passphrase_enc = ?, has_pass = ?, balance = ? "
            "WHERE id = ? AND user_id = ?",
            (new_label, mask, enc_key, enc_sec, enc_pass, 1 if enc_pass else 0, balance_usdt, key_id, uid),
        )
        conn.commit()
    finally:
        conn.close()

    return {"ok": True, "apiKeys": list_public_api_keys(uid)}


@app.delete("/api/keys/{key_id}")
def remove_api_key(key_id: str, user: Dict[str, Any] = Depends(get_current_user)):
    conn = get_db()
    try:
        conn.execute("DELETE FROM api_keys WHERE id = ? AND user_id = ?", (key_id, user["id"]))
        conn.commit()
    finally:
        conn.close()
    return {"ok": True}


@app.post("/api/sync/{key_id}")
def sync_exchange_trades(key_id: str, req: SyncRequest, user: Dict[str, Any] = Depends(get_current_user)):
    uid = user["id"]
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT * FROM api_keys WHERE id = ? AND user_id = ?",
            (key_id, uid),
        ).fetchone()
    finally:
        conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="API ключ не найден")

    ex_id = row["exchange"]
    api_key = cipher.decrypt(row["api_key_enc"].encode("utf-8")).decode("utf-8")
    api_secret = cipher.decrypt(row["api_secret_enc"].encode("utf-8")).decode("utf-8")
    passphrase = (
        cipher.decrypt(row["passphrase_enc"].encode("utf-8")).decode("utf-8")
        if row["passphrase_enc"]
        else ""
    )

    try:
        ex = build_exchange(ex_id, api_key, api_secret, passphrase)

        balance_usdt = float(row["balance"] or 0)
        try:
            if ex_id == "binance":
                acc = ex.fapiPrivateV2GetAccount()
                balance_usdt = round(float(acc.get("totalWalletBalance") or acc.get("availableBalance") or balance_usdt), 2)
            else:
                bal = ex.fetch_balance()
                usdt_info = bal.get("USDT") or {}
                balance_usdt = round(float(usdt_info.get("total") or usdt_info.get("free") or balance_usdt), 2)
        except Exception:
            pass

        raw_fills: List[Dict[str, Any]] = []
        screener_cache: Dict[str, Dict[str, str]] = {}
        symbols_to_scan = [normalize_symbol(s) for s in (req.symbols or []) if s.strip()]

        if ex_id == "binance":
            discovered_raw_syms = set()
            now_ms = int(time.time() * 1000)
            seven_days_ms = 7 * 24 * 3600 * 1000

            if symbols_to_scan:
                for s in symbols_to_scan:
                    discovered_raw_syms.add(s.split(":")[0].replace("/", ""))
            else:
                # 1. Ищем все монеты за последние 60 дней через историю комиссий, PnL и фандинга (limit=1000)
                try:
                    income_rows = ex.fapiPrivateGetIncome({
                        "startTime": now_ms - 60 * 24 * 3600 * 1000,
                        "limit": 1000,
                    })
                    for inc in income_rows:
                        s_raw = str(inc.get("symbol") or "").strip().upper()
                        if s_raw and (s_raw.endswith("USDT") or s_raw.endswith("USDC")):
                            discovered_raw_syms.add(s_raw)
                except Exception:
                    pass
                # 2. Добавляем монеты из текущих/недавних позиций аккаунта
                try:
                    acc_info = ex.fapiPrivateV2GetAccount()
                    for pos in (acc_info.get("positions") or []):
                        s_raw = str(pos.get("symbol") or "").strip().upper()
                        if s_raw and (s_raw.endswith("USDT") or s_raw.endswith("USDC")) and (
                            float(pos.get("positionAmt") or 0) != 0
                            or float(pos.get("initialMargin") or 0) > 0
                            or int(pos.get("updateTime") or 0) > (now_ms - 60 * 24 * 3600 * 1000)
                        ):
                            discovered_raw_syms.add(s_raw)
                except Exception:
                    pass
                if not discovered_raw_syms:
                    discovered_raw_syms.update(["BTCUSDT", "ETHUSDT", "SOLUSDT"])

            # 3. Загружаем сделки по каждой найденной монете за последние 28 дней (окнами по 7 дней, т.к. Binance ограничивает 1 запрос 7 днями)
            for raw_sym in list(discovered_raw_syms)[:35]:
                sym = normalize_symbol(raw_sym)
                sym_fills_found = False
                for w in range(4):
                    win_end = now_ms - w * seven_days_ms
                    win_start = win_end - seven_days_ms + 1000
                    try:
                        raw_list = ex.fapiPrivateGetUserTrades({
                            "symbol": raw_sym,
                            "startTime": win_start,
                            "endTime": win_end,
                            "limit": 1000,
                        })
                        for item in raw_list:
                            qty = float(item.get("qty") or 0)
                            price = float(item.get("price") or 0)
                            raw_fills.append({
                                "symbol": sym,
                                "timestamp": int(item.get("time") or 0),
                                "side": str(item.get("side") or "BUY").lower(),
                                "amount": qty,
                                "price": price,
                                "cost": float(item.get("quoteQty") or (qty * price)),
                                "fee": {"cost": float(item.get("commission") or 0)},
                                "takerOrMaker": "maker" if item.get("maker") else "taker",
                                "info": item,
                            })
                        if raw_list:
                            sym_fills_found = True
                        if len(raw_list) < 1000 and w >= 1 and not raw_list:
                            # Если за последние 14 дней по монете сделок нет, дальше не тратим лимит запросов
                            break
                    except Exception as sym_err:
                        if "418" in str(sym_err) or "-1003" in str(sym_err):
                            raise HTTPException(
                                status_code=429,
                                detail="Общий IP Render временно в лимите Binance (418). Подожди 2 минуты и нажми «Синхр.» снова.",
                            )
                        break
                if sym_fills_found:
                    screener_cache[sym] = fetch_screener_metrics(ex, sym)
        else:
                try:
                    income_rows = ex.fapiPrivateGetIncome({"limit": 100})
                    for inc in income_rows:
                        s_raw = str(inc.get("symbol") or "").strip().upper()
                        if s_raw and s_raw.endswith("USDT"):
                            discovered_raw_syms.add(s_raw)
                except Exception:
                    pass
                try:
                    acc_info = ex.fapiPrivateV2GetAccount()
                    for pos in (acc_info.get("positions") or []):
                        s_raw = str(pos.get("symbol") or "").strip().upper()
                        if s_raw and s_raw.endswith("USDT") and (float(pos.get("positionAmt") or 0) != 0 or float(pos.get("initialMargin") or 0) > 0):
                            discovered_raw_syms.add(s_raw)
                except Exception:
                    pass
                if not discovered_raw_syms:
                    discovered_raw_syms.update(["BTCUSDT", "ETHUSDT", "SOLUSDT"])

            for raw_sym in list(discovered_raw_syms)[:20]:
                sym = normalize_symbol(raw_sym)
                try:
                    raw_list = ex.fapiPrivateGetUserTrades({"symbol": raw_sym, "limit": min(req.limit, 100)})
                    for item in raw_list:
                        qty = float(item.get("qty") or 0)
                        price = float(item.get("price") or 0)
                        raw_fills.append({
                            "symbol": sym,
                            "timestamp": int(item.get("time") or 0),
                            "side": str(item.get("side") or "BUY").lower(),
                            "amount": qty,
                            "price": price,
                            "cost": float(item.get("quoteQty") or (qty * price)),
                            "fee": {"cost": float(item.get("commission") or 0)},
                            "takerOrMaker": "maker" if item.get("maker") else "taker",
                            "info": item,
                        })
                    if raw_list:
                        screener_cache[sym] = fetch_screener_metrics(ex, sym)
                except Exception as sym_err:
                    if "418" in str(sym_err) or "-1003" in str(sym_err):
                        raise HTTPException(status_code=429, detail="Общий IP Render временно в лимите Binance (418). Попробуй синхронизировать через пару минут.")
                    continue
        else:
            try:
                fills = ex.fetch_my_trades(limit=req.limit)
                raw_fills.extend(fills)
            except Exception:
                ex.load_markets()
                for sym in (symbols_to_scan or ["BTC/USDT:USDT", "ETH/USDT:USDT", "SOL/USDT:USDT"])[:12]:
                    if sym in ex.markets:
                        try:
                            raw_fills.extend(ex.fetch_my_trades(sym, limit=req.limit))
                        except Exception:
                            continue

            seen_syms = {f.get("symbol") for f in raw_fills if f.get("symbol")}
            for sym in list(seen_syms)[:15]:
                screener_cache[sym] = fetch_screener_metrics(ex, sym)

        conn2 = get_db()
        try:
            conn2.execute("UPDATE api_keys SET balance = ? WHERE id = ? AND user_id = ?", (balance_usdt, key_id, uid))
            conn2.commit()
        finally:
            conn2.close()

        trades_out = aggregate_fills_to_trades(raw_fills, ex_id, screener_cache, balance_usdt)
        return {"ok": True, "balance": balance_usdt, "trades": trades_out}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Ошибка синхронизации {ex_id.upper()}: {str(e)[:200]}")


@app.get("/api/positions")
def get_open_positions(user: Dict[str, Any] = Depends(get_current_user)):
    uid = user["id"]
    conn = get_db()
    try:
        rows = conn.execute("SELECT * FROM api_keys WHERE user_id = ?", (uid,)).fetchall()
    finally:
        conn.close()

    positions: List[Dict[str, Any]] = []
    for row in rows:
        ex_id = row["exchange"]
        try:
            api_key = cipher.decrypt(row["api_key_enc"].encode("utf-8")).decode("utf-8")
            api_secret = cipher.decrypt(row["api_secret_enc"].encode("utf-8")).decode("utf-8")
            passphrase = (
                cipher.decrypt(row["passphrase_enc"].encode("utf-8")).decode("utf-8")
                if row["passphrase_enc"]
                else ""
            )
            ex = build_exchange(ex_id, api_key, api_secret, passphrase)
            if not ex.has.get("fetchPositions"):
                continue
            raw_pos = ex.fetch_positions()
            for p in raw_pos:
                contracts = float(p.get("contracts") or 0)
                if abs(contracts) <= 0:
                    continue
                sym = str(p.get("symbol") or "").split(":")[0].replace("/", "")
                side_raw = str(p.get("side") or "long").upper()
                entry_p = float(p.get("entryPrice") or 0)
                mark_p = float(p.get("markPrice") or entry_p)
                upnl = float(p.get("unrealizedPnl") or 0)
                notional = abs(float(p.get("notional") or (contracts * mark_p)))
                lev = float(p.get("leverage") or 1)
                positions.append(
                    {
                        "exchange": ex_id,
                        "ticker": sym,
                        "side": "LONG" if side_raw == "LONG" else "SHORT",
                        "entry": round(entry_p, 6),
                        "mark": round(mark_p, 6),
                        "volume": round(notional, 2),
                        "leverage": round(lev, 1),
                        "unrealizedPnl": round(upnl, 2),
                    }
                )
        except Exception:
            continue
    return {"ok": True, "positions": positions}


@app.get("/api/candles")
def get_historical_candles(exchange: str, ticker: str, tf: str = "1m", ts: int = 0):
    tf_map = {"1s": "1m", "1m": "1m", "5m": "5m", "1h": "1h", "4h": "4h", "D": "1d"}
    tf_ms_map = {"1m": 60_000, "5m": 300_000, "1h": 3_600_000, "4h": 14_400_000, "1d": 86_400_000}

    ccxt_tf = tf_map.get(tf, "1m")
    step_ms = tf_ms_map[ccxt_tf]
    limit = 65
    since = max(0, ts - int(step_ms * 28)) if ts > 0 else None

    try:
        ex = build_exchange(exchange)
        sym = normalize_symbol(ticker)
        ohlcv = ex.fetch_ohlcv(sym, timeframe=ccxt_tf, since=since, limit=limit)
        if not ohlcv:
            return {"candles": [], "entryIdx": 0, "exitIdx": 0}

        candles = [
            {"ts": c[0], "open": c[1], "high": c[2], "low": c[3], "close": c[4], "vol": c[5]}
            for c in ohlcv
        ]
        entry_idx = 0
        if ts > 0:
            entry_idx = min(range(len(candles)), key=lambda i: abs(candles[i]["ts"] - ts))
        exit_idx = min(len(candles) - 1, entry_idx + 2)
        return {"candles": candles, "entryIdx": entry_idx, "exitIdx": exit_idx}
    except Exception:
        return {"candles": [], "entryIdx": 0, "exitIdx": 0}


if __name__ == "__main__":
    import uvicorn

    port = int(os.getenv("PORT", "8000"))
    uvicorn.run("app:app", host="0.0.0.0", port=port, reload=False)
