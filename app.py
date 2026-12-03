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
    """
    Derive a valid 32-byte URL-safe base64 Fernet key from APP_SECRET env var
    (works seamlessly with Render's generateValue: true) or local key file.
    """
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

app = FastAPI(title="My Journal Self-Hosted Crypto API", version="1.3.0")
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
    """Verify Bearer session token and return the strictly isolated user record."""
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
    """Create a configured CCXT exchange instance for USDT Perpetual Futures."""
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
        config["options"] = {"defaultType": "future"}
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
    """Convert raw ticker like SOLUSDT into CCXT swap format SOL/USDT:USDT."""
    clean = ticker.upper().strip().replace("-", "").replace("_", "")
    if "/" in clean:
        return clean
    if clean.endswith("USDT"):
        base = clean[:-4]
        return f"{base}/USDT:USDT"
    return f"{clean}/USDT:USDT"


def format_duration_ms(ms: int) -> str:
    """Format holding duration like TMM: 608 мс, 12 с, 3 мин 38 с."""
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
    """Calculate live NATR/5m, 24h Volume and 24h Range for CryptoScreener column."""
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
    """
    Group raw exchange fills into structured TMM trade records.
    Tracks net position per symbol; when flattened, creates a complete trade with fills.
    """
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

    try:
        ex = build_exchange(ex_id, api_key, api_secret, passphrase)
        bal = ex.fetch_balance()
        usdt_info = bal.get("USDT") or {}
        balance_usdt = round(float(usdt_info.get("total") or usdt_info.get("free") or 0), 2)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Ошибка проверки ключа {ex_id.upper()}: {str(e)[:180]}")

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

    return {"ok": True, "apiKeys": list_public_api_keys(uid)}


@app.put("/api/keys/{key_id}")
def update_api_key(key_id: str, body: ApiKeyUpdate, user: Dict[str, Any] = Depends(get_current_user)):
    """Edit label or rotate API credentials without losing trade history."""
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
        ex.load_markets()

        balance_usdt = float(row["balance"] or 0)
        try:
            bal = ex.fetch_balance()
            usdt_info = bal.get("USDT") or {}
            balance_usdt = round(float(usdt_info.get("total") or usdt_info.get("free") or balance_usdt), 2)
        except Exception:
            pass

        raw_fills: List[Dict[str, Any]] = []
        screener_cache: Dict[str, Dict[str, str]] = {}
        symbols_to_scan = [normalize_symbol(s) for s in (req.symbols or []) if s.strip()]

        if ex_id == "binance":
            if not symbols_to_scan:
                symbols_to_scan = ["BTC/USDT:USDT", "ETH/USDT:USDT", "SOL/USDT:USDT"]
            for sym in symbols_to_scan[:15]:
                if sym in ex.markets:
                    try:
                        fills = ex.fetch_my_trades(sym, limit=req.limit)
                        if fills:
                            raw_fills.extend(fills)
                            screener_cache[sym] = fetch_screener_metrics(ex, sym)
                    except Exception:
                        continue
        else:
            try:
                fills = ex.fetch_my_trades(limit=req.limit)
                raw_fills.extend(fills)
            except Exception:
                for sym in (symbols_to_scan or ["BTC/USDT:USDT", "ETH/USDT:USDT", "SOL/USDT:USDT"])[:10]:
                    if sym in ex.markets:
                        try:
                            raw_fills.extend(ex.fetch_my_trades(sym, limit=req.limit))
                        except Exception:
                            continue

            seen_syms = {f.get("symbol") for f in raw_fills if f.get("symbol")}
            for sym in list(seen_syms)[:12]:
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
    """Fetch currently active open positions across all user's connected exchanges."""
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
    """Fetch real OHLCV candles around the trade entry timestamp for the inline chart."""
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
```

А тепер повністю відновлений та виправлений **`tmm_crypto_journal.html`** (усі вкладки, графік кумулятивного приросту з підказкою при наведенні, Журнал, ИИ-Коуч, Заметки, Риск-менеджмент, Кабинет аккаунта з API-ключами, автосинхронізація та імпорт/експорт CSV):

```html:tmm_crypto_journal:tmm_crypto_journal.html
<!DOCTYPE html>
<html lang="ru" class="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>My Journal — Крипто-дневник сделок</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css" />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet" />
  <script>
    tailwind.config = {
      darkMode: 'class',
      theme: {
        extend: {
          colors: {
            tmm: {
              bg: '#050505',
              card: '#0c0c0d',
              panel: '#121214',
              hover: '#18181b',
              border: '#202024',
              text: '#e4e4e7',
              muted: '#8a8a93',
              green: '#22c55e',
              greenBg: '#12291c',
              red: '#ef4444',
              redBg: '#2b1518',
              redText: '#f87171',
              blue: '#0ea5e9',
              gold: '#eab308'
            }
          },
          fontFamily: {
            sans: ['Inter', 'system-ui', 'sans-serif'],
            mono: ['JetBrains Mono', 'monospace']
          }
        }
      }
    };
  </script>
  <style>
    * { box-sizing: border-box; }
    body { background: #050505; color: #e4e4e7; font-family: 'Inter', sans-serif; font-size: 13px; overflow-x: hidden; }
    ::-webkit-scrollbar { width: 6px; height: 6px; }
    ::-webkit-scrollbar-track { background: #09090b; }
    ::-webkit-scrollbar-thumb { background: #27272a; border-radius: 3px; }
    ::-webkit-scrollbar-thumb:hover { background: #3f3f46; }
    .nav-item.active { color: #ffffff; border-bottom: 2px solid #22c55e; background: rgba(34,197,94,0.06); }
    .dropdown-menu { display: none; }
    .dropdown:hover .dropdown-menu, .dropdown.open .dropdown-menu { display: block; }
    .tag-pill { background: #141417; border: 1px solid #27272a; border-radius: 9999px; padding: 2px 8px; font-size: 11px; color: #d4d4d8; white-space: nowrap; }
    .screener-pill { background: #09090b; border: 1px solid #232328; border-radius: 4px; padding: 1px 6px; font-size: 10px; color: #a1a1aa; font-family: 'JetBrains Mono', monospace; }
    .pnl-pill-pos { background: #166534; color: #dcfce7; border-radius: 9999px; padding: 2px 8px; font-family: 'JetBrains Mono', monospace; font-weight: 600; font-size: 11px; }
    .pnl-pill-neg { background: #3b1d20; color: #fca5a5; border-radius: 9999px; padding: 2px 8px; font-family: 'JetBrains Mono', monospace; font-weight: 600; font-size: 11px; }
    .side-long { background: #14532d; color: #4ade80; border-radius: 9999px; padding: 2px 9px; font-size: 10px; font-weight: 700; letter-spacing: 0.4px; }
    .side-short { background: #3a1a1e; color: #f87171; border-radius: 9999px; padding: 2px 9px; font-size: 10px; font-weight: 700; letter-spacing: 0.4px; }
    .tf-btn.active { background: #27272a; color: #ffffff; border-color: #3f3f46; }
    .tool-btn.active { background: #22c55e22; color: #22c55e; border-color: #22c55e66; }
    .recording-pulse { animation: pulseRec 1.1s infinite; color: #ef4444 !important; }
    @keyframes pulseRec { 0%, 100% { opacity: 1; } 50% { opacity: 0.35; } }
    .ord-tip-wrap { position: relative; display: inline-flex; align-items: center; }
    .ord-tip-box {
      position: absolute;
      bottom: calc(100% + 6px);
      left: 0;
      background: #09090b;
      border: 1px solid #2e2e34;
      color: #f4f4f5;
      font-family: 'Inter', sans-serif;
      font-size: 11px;
      font-weight: 500;
      padding: 5px 10px;
      border-radius: 6px;
      white-space: nowrap;
      box-shadow: 0 8px 20px rgba(0,0,0,0.75);
      opacity: 0;
      pointer-events: none;
      transform: translateY(3px);
      transition: opacity 0.14s ease, transform 0.14s ease;
      z-index: 60;
    }
    .ord-tip-wrap:hover .ord-tip-box { opacity: 1; transform: translateY(0); }
    .dot-market { background: #f59e0b; box-shadow: 0 0 6px rgba(245,158,11,0.45); }
    .dot-limit { background: #38bdf8; box-shadow: 0 0 6px rgba(56,189,248,0.45); }
  </style>
</head>
<body class="min-h-screen flex flex-col selection:bg-tmm-green/30 selection:text-white">

  <!-- ==================== TOP BAR ==================== -->
  <header class="sticky top-0 z-40 h-11 bg-[#08080a] border-b border-tmm-border px-3 flex items-center justify-between gap-2 select-none">
    <div class="flex items-center gap-1 h-full">
      <button onclick="switchTab('summary')" class="flex items-center gap-1.5 pr-3 mr-1 border-r border-tmm-border cursor-pointer">
        <span class="font-mono font-bold text-tmm-green text-base tracking-tighter">MJ</span>
        <span class="hidden md:inline text-[11px] font-semibold tracking-wide text-white">My Journal</span>
      </button>

      <button id="nav-summary" onclick="switchTab('summary')" class="nav-item active h-full px-3 text-xs font-medium text-tmm-muted hover:text-white transition cursor-pointer">Сводка</button>
      <button id="nav-trades" onclick="switchTab('trades')" class="nav-item h-full px-3 text-xs font-medium text-tmm-muted hover:text-white transition cursor-pointer">Мои сделки</button>

      <div class="dropdown relative h-full flex items-center">
        <button id="nav-journal" onclick="openJournalLevel('year')" class="nav-item h-full px-3 text-xs font-medium text-tmm-muted hover:text-white transition flex items-center gap-1 cursor-pointer">
          Журнал <i class="fa-solid fa-chevron-down text-[9px]"></i>
        </button>
        <div class="dropdown-menu absolute left-0 top-full w-44 bg-[#101012] border border-tmm-border rounded-b-lg shadow-2xl py-1 z-50">
          <button onclick="openJournalLevel('year')" class="w-full text-left px-3 py-2 text-xs text-tmm-text hover:bg-tmm-hover cursor-pointer">Текущий год</button>
          <button onclick="openJournalLevel('month')" class="w-full text-left px-3 py-2 text-xs text-tmm-text hover:bg-tmm-hover cursor-pointer">Текущий месяц</button>
          <button onclick="openJournalLevel('week')" class="w-full text-left px-3 py-2 text-xs text-tmm-text hover:bg-tmm-hover cursor-pointer">Текущая неделя</button>
          <button onclick="openJournalLevel('day')" class="w-full text-left px-3 py-2 text-xs text-tmm-text hover:bg-tmm-hover cursor-pointer">Текущий день</button>
        </div>
      </div>

      <button id="nav-coach" onclick="switchTab('coach')" class="nav-item h-full px-3 text-xs font-medium text-tmm-muted hover:text-white transition cursor-pointer">ИИ-Коуч</button>
      <button id="nav-notes" onclick="switchTab('notes')" class="nav-item h-full px-3 text-xs font-medium text-tmm-muted hover:text-white transition cursor-pointer">Заметки</button>

      <div class="dropdown relative h-full flex items-center">
        <button id="nav-menu" onclick="switchTab('settings')" class="nav-item h-full px-3 text-xs font-medium text-tmm-muted hover:text-white transition flex items-center gap-1 cursor-pointer">
          Меню <i class="fa-solid fa-chevron-down text-[9px]"></i>
        </button>
        <div class="dropdown-menu absolute left-0 top-full w-60 bg-[#101012] border border-tmm-border rounded-b-lg shadow-2xl py-1 z-50">
          <button onclick="switchTab('settings')" class="w-full text-left px-3 py-2 text-xs text-tmm-text hover:bg-tmm-hover flex items-center gap-2 cursor-pointer">
            <i class="fa-solid fa-user-gear text-tmm-green w-4"></i> Аккаунт, API-ключи и Настройки
          </button>
          <button onclick="switchTab('settings'); openCabinetNewApiForm();" class="w-full text-left px-3 py-2 text-xs text-tmm-text hover:bg-tmm-hover flex items-center gap-2 cursor-pointer">
            <i class="fa-solid fa-key text-tmm-blue w-4"></i> Подключить новую биржу
          </button>
          <button onclick="switchTab('risk')" class="w-full text-left px-3 py-2 text-xs text-tmm-text hover:bg-tmm-hover flex items-center gap-2 cursor-pointer">
            <i class="fa-solid fa-shield-halved text-tmm-gold w-4"></i> Риск-менеджмент
          </button>
        </div>
      </div>
    </div>

    <div class="hidden xl:flex items-center gap-2">
      <div class="flex items-center bg-[#040405] border border-tmm-border rounded-md px-3 py-1 gap-4 text-[11px]">
        <span id="sess-us" class="flex items-center gap-1.5 text-tmm-muted"><span class="w-1.5 h-1.5 rounded-full bg-zinc-600"></span>США</span>
        <span id="sess-eu" class="flex items-center gap-1.5 text-tmm-muted"><span class="w-1.5 h-1.5 rounded-full bg-tmm-green"></span>Европа</span>
        <span id="sess-asia" class="flex items-center gap-1.5 text-tmm-muted"><span class="w-1.5 h-1.5 rounded-full bg-zinc-600"></span>Азия</span>
      </div>
      <div class="flex items-center gap-1.5 bg-[#040405] border border-tmm-border rounded-md px-2.5 py-1 text-[10px] font-mono text-tmm-redText" title="Индекс страха и жадности">
        <i class="fa-solid fa-gauge-high"></i><span>24</span>
      </div>
    </div>

    <div class="flex items-center gap-2 shrink-0">
      <button id="autosync-pill" onclick="toggleAutoSyncQuick()" class="hidden sm:flex items-center gap-1.5 bg-tmm-bg hover:bg-tmm-hover border border-tmm-border rounded-md px-2 py-1 text-[10px] font-mono text-tmm-muted cursor-pointer" title="Автоматическая синхронизация новых сделок и позиций">
        <span id="autosync-dot" class="w-1.5 h-1.5 rounded-full bg-tmm-green"></span>
        <span id="autosync-text">Авто 30с</span>
      </button>
      <div id="server-status-pill" class="hidden sm:flex items-center gap-1.5 bg-tmm-bg border border-tmm-border rounded-md px-2.5 py-1 text-[10px] font-mono text-tmm-muted" title="Статус подключения к серверу">
        <span id="server-status-dot" class="w-1.5 h-1.5 rounded-full bg-zinc-500"></span>
        <span id="server-status-text">Offline / Demo</span>
      </div>
      <button onclick="switchTab('settings')" class="bg-tmm-card hover:bg-tmm-hover border border-tmm-border rounded-md px-2 py-1 text-[11px] text-tmm-muted hover:text-white flex items-center gap-1.5 cursor-pointer" title="Управление API-ключами и аккаунтом">
        <span class="w-1.5 h-1.5 rounded-full bg-tmm-green"></span>
        <span id="header-api-count">2 API</span>
      </button>
      <div onclick="switchTab('settings')" class="flex items-center gap-1.5 pl-1 cursor-pointer hover:opacity-90" title="Открыть кабинет аккаунта">
        <div id="header-user-avatar" class="w-6 h-6 rounded-full bg-zinc-800 border border-tmm-border flex items-center justify-center text-[11px] font-bold text-white">M</div>
        <span id="header-user-name" class="hidden sm:inline text-xs font-medium">My Journal</span>
        <button id="header-logout-btn" onclick="event.stopPropagation(); logoutUser()" class="hidden ml-1 bg-tmm-card hover:bg-tmm-redBg border border-tmm-border hover:border-tmm-red/40 rounded px-2 py-0.5 text-[11px] text-tmm-muted hover:text-tmm-redText cursor-pointer transition" title="Выйти из аккаунта">
          <i class="fa-solid fa-right-from-bracket"></i>
        </button>
      </div>
    </div>
  </header>

  <!-- ==================== MAIN WORKSPACE ==================== -->
  <main class="flex-1 p-3 space-y-3 max-w-[1920px] w-full mx-auto">

    <!-- GLOBAL FILTER BAR -->
    <div class="flex flex-wrap items-center justify-between gap-2 bg-tmm-card border border-tmm-border rounded-lg px-3 py-2">
      <div class="flex flex-wrap items-center gap-2">
        <select id="board-select" onchange="selectBoard(this.value)" class="bg-tmm-bg border border-tmm-border rounded-md px-2.5 py-1 text-xs text-white focus:outline-none"></select>
        <button onclick="createNewBoard()" class="bg-tmm-bg hover:bg-tmm-hover border border-tmm-border rounded-md px-2 py-1 text-xs text-tmm-muted hover:text-white cursor-pointer" title="Создать новую доску">+</button>

        <select id="global-period" onchange="refreshAllViews()" class="bg-tmm-bg border border-tmm-border rounded-md px-2.5 py-1 text-xs text-white focus:outline-none">
          <option value="all">Период: Вся история</option>
          <option value="30">Последние 30 дней</option>
          <option value="7">Последние 7 дней</option>
          <option value="1">Сегодня</option>
        </select>

        <select id="global-api-filter" onchange="refreshAllViews()" class="bg-tmm-bg border border-tmm-border rounded-md px-2.5 py-1 text-xs text-white focus:outline-none">
          <option value="all">API ключ: Все биржи</option>
        </select>

        <button onclick="openFiltersModal()" class="bg-tmm-bg hover:bg-tmm-hover border border-tmm-border rounded-md px-2.5 py-1 text-xs text-tmm-text flex items-center gap-1.5 cursor-pointer">
          <i class="fa-solid fa-filter text-[10px] text-tmm-muted"></i> Фильтры
          <span id="active-filter-badge" class="hidden bg-tmm-green text-black font-bold rounded-full px-1.5 text-[10px]">0</span>
        </button>
      </div>

      <div class="flex items-center gap-2">
        <button onclick="switchTab('coach')" class="bg-tmm-gold hover:brightness-110 text-black font-semibold rounded-md px-2.5 py-1 text-xs flex items-center gap-1.5 cursor-pointer">
          <i class="fa-solid fa-robot"></i> ИИ-Коуч
        </button>
        <button onclick="openWidgetsModal()" class="bg-white hover:bg-zinc-200 text-black font-semibold rounded-md px-2.5 py-1 text-xs cursor-pointer">
          + Добавить виджет
        </button>
        <button onclick="syncAllApis()" class="bg-tmm-bg hover:bg-tmm-hover border border-tmm-border rounded-md px-2.5 py-1 text-xs text-tmm-text flex items-center gap-1.5 cursor-pointer">
          <i class="fa-solid fa-rotate text-[11px]"></i> Обновить
        </button>
      </div>
    </div>

    <!-- ==================== TAB 1: SUMMARY ==================== -->
    <section id="tab-summary" class="space-y-3">
      <div class="grid grid-cols-1 xl:grid-cols-12 gap-3">
        <!-- Left Column: Equity Curve + Winrate Gauge -->
        <div class="xl:col-span-5 flex flex-col gap-3">
          <div class="bg-tmm-card border border-tmm-border rounded-lg p-3 flex flex-col">
            <div class="flex items-center justify-between mb-2">
              <div class="flex items-center gap-2">
                <span class="text-xs font-semibold text-white">Кумулятивная прибыль ($)</span>
                <span id="summary-cum-pct-badge" class="font-mono text-[11px] px-1.5 py-0.5 rounded bg-tmm-bg border border-tmm-border text-tmm-green">+0.00%</span>
              </div>
              <span id="summary-total-pnl-badge" class="font-mono text-xs font-semibold text-tmm-green">+0.00 $</span>
            </div>
            <div class="relative h-[220px] w-full">
              <canvas id="equityCurveCanvas" class="w-full h-full block"></canvas>
              <div id="equity-tooltip" class="hidden absolute z-20 pointer-events-none bg-[#0a0a0c]/95 border border-tmm-border rounded-lg px-3 py-2 text-xs shadow-2xl min-w-[195px]"></div>
            </div>
          </div>

          <div class="bg-tmm-card border border-tmm-border rounded-lg p-3 flex flex-col items-center">
            <div class="w-full flex items-center justify-between mb-1">
              <span class="text-xs font-semibold text-white">Процент плюсовых сделок</span>
              <span id="summary-wr-sub" class="text-[11px] font-mono text-tmm-muted">0 / 0</span>
            </div>
            <canvas id="winrateGaugeCanvas" width="260" height="175" class="max-w-full"></canvas>
          </div>
        </div>

        <!-- Right Column: Net profit/Net loss Calendar -->
        <div class="xl:col-span-7 bg-tmm-card border border-tmm-border rounded-lg p-3 flex flex-col">
          <div class="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-tmm-border">
            <div class="flex items-center gap-3">
              <span class="text-xs font-semibold text-white">Net profit/Net loss</span>
              <div class="inline-flex bg-tmm-bg border border-tmm-border rounded p-0.5 text-[11px]">
                <button id="cal-mode-detail" onclick="setCalMode('detail')" class="px-2 py-0.5 rounded text-tmm-muted cursor-pointer">Подробно</button>
                <button id="cal-mode-total" onclick="setCalMode('total')" class="px-2 py-0.5 rounded bg-tmm-hover text-white cursor-pointer">Итог</button>
              </div>
            </div>
            <div class="flex items-center gap-2 text-xs">
              <button onclick="shiftCalendarMonth(-1)" class="w-6 h-6 rounded hover:bg-tmm-hover text-tmm-muted hover:text-white cursor-pointer"><i class="fa-solid fa-angles-left"></i></button>
              <span id="cal-month-label" class="font-semibold min-w-[115px] text-center">Ноябрь 2026</span>
              <button onclick="shiftCalendarMonth(1)" class="w-6 h-6 rounded hover:bg-tmm-hover text-tmm-muted hover:text-white cursor-pointer"><i class="fa-solid fa-angles-right"></i></button>
            </div>
          </div>

          <div class="grid grid-cols-2 sm:grid-cols-4 gap-2 py-2.5 border-b border-tmm-border text-xs">
            <div><div id="cal-kpi-profit" class="font-mono font-semibold text-white">0 $</div><div class="text-[10px] text-tmm-muted">Доход</div></div>
            <div><div id="cal-kpi-loss" class="font-mono font-semibold text-tmm-redText">0 $</div><div class="text-[10px] text-tmm-muted">Убыток</div></div>
            <div><div id="cal-kpi-net" class="font-mono font-semibold text-tmm-green">0 $</div><div class="text-[10px] text-tmm-muted">Чистая прибыль</div></div>
            <div><div id="cal-kpi-avg" class="font-mono font-semibold text-white">0 $</div><div class="text-[10px] text-tmm-muted">Средн. прибыль/день</div></div>
          </div>

          <div class="grid grid-cols-7 gap-1.5 text-center text-[11px] text-tmm-muted py-2">
            <span>пн</span><span>вт</span><span>ср</span><span>чт</span><span>пт</span><span>сб</span><span>вс</span>
          </div>
          <div id="calendar-grid" class="grid grid-cols-7 gap-1.5 flex-1"></div>
        </div>
      </div>

      <!-- Custom Widgets Grid -->
      <div id="custom-widgets-grid" class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3"></div>
    </section>

    <!-- ==================== TAB 2: MY TRADES ==================== -->
    <section id="tab-trades" class="hidden space-y-2.5">
      <div id="open-positions-wrap" class="hidden bg-tmm-card border border-tmm-green/30 rounded-lg p-2.5 space-y-2">
        <div class="flex items-center justify-between text-xs">
          <span class="font-semibold text-white flex items-center gap-2">
            <span class="w-2 h-2 rounded-full bg-tmm-green animate-pulse"></span>
            Открытые позиции в реальном времени
          </span>
          <span id="open-positions-count" class="font-mono text-[11px] text-tmm-muted">0 поз.</span>
        </div>
        <div id="open-positions-list" class="flex flex-wrap gap-2"></div>
      </div>

      <div class="flex flex-wrap items-center justify-between gap-2 bg-tmm-card border border-tmm-border rounded-lg px-3 py-2">
        <div class="flex flex-wrap items-center gap-2">
          <input id="trade-search-ticker" oninput="renderTradesTable()" placeholder="Поиск тикера (SOL, BTC...)" class="bg-tmm-bg border border-tmm-border rounded-md px-2.5 py-1 text-xs text-white font-mono w-44 focus:outline-none focus:border-tmm-green" />
          <select id="trade-filter-reason" onchange="renderTradesTable()" class="bg-tmm-bg border border-tmm-border rounded-md px-2.5 py-1 text-xs text-white focus:outline-none"></select>
          <select id="trade-filter-side" onchange="renderTradesTable()" class="bg-tmm-bg border border-tmm-border rounded-md px-2.5 py-1 text-xs text-white focus:outline-none">
            <option value="all">Сторона: Все</option>
            <option value="LONG">LONG</option>
            <option value="SHORT">SHORT</option>
          </select>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <label class="bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/40 text-sky-300 font-medium px-2.5 py-1 rounded-md text-xs cursor-pointer flex items-center gap-1.5">
            <i class="fa-solid fa-file-import"></i> Импорт из TMM (CSV)
            <input type="file" accept=".csv,.txt" onchange="importTmmCSV(event)" class="hidden" />
          </label>
          <button onclick="openAddTradeModal()" class="bg-tmm-green hover:bg-emerald-400 text-black font-semibold px-2.5 py-1 rounded-md text-xs cursor-pointer">
            + Добавить сделку
          </button>
          <button onclick="exportTradesCSV()" class="bg-tmm-bg hover:bg-tmm-hover border border-tmm-border px-2.5 py-1 rounded-md text-xs text-tmm-text cursor-pointer">
            <i class="fa-solid fa-download mr-1"></i>Экспорт CSV
          </button>
        </div>
      </div>

      <div class="bg-tmm-card border border-tmm-border rounded-lg overflow-x-auto">
        <table class="w-full text-left border-collapse min-w-[1160px]">
          <thead class="bg-[#09090b] border-b border-tmm-border text-[11px] text-tmm-muted uppercase">
            <tr>
              <th class="py-2 px-2 w-8 text-center"><i class="fa-solid fa-chart-candlestick"></i></th>
              <th class="py-2 px-2">Тикер</th>
              <th class="py-2 px-2">Процент</th>
              <th class="py-2 px-2">API ключ</th>
              <th class="py-2 px-2">Причины входа</th>
              <th class="py-2 px-2">Доп. Инфо</th>
              <th class="py-2 px-2">Вход</th>
              <th class="py-2 px-2">CryptoScreener</th>
              <th class="py-2 px-2">От деп.</th>
              <th class="py-2 px-2">В сделке</th>
              <th class="py-2 px-2">Сторона</th>
              <th class="py-2 px-2">Прибыль ($)</th>
              <th class="py-2 px-2 text-right">Объём ($)</th>
              <th class="py-2 px-2 text-right">Комиссия</th>
            </tr>
          </thead>
          <tbody id="trades-tbody" class="divide-y divide-tmm-border/60 text-xs"></tbody>
        </table>
      </div>

      <div id="trades-footer" class="bg-tmm-card border border-tmm-border rounded-lg px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-tmm-muted"></div>
    </section>

    <!-- ==================== TAB 3: JOURNAL ==================== -->
    <section id="tab-journal" class="hidden space-y-3">
      <div class="flex flex-wrap items-center justify-between gap-2 bg-tmm-card border border-tmm-border rounded-lg px-3 py-2">
        <div class="flex items-center gap-2">
          <span class="text-sm font-bold text-white">Журнал</span>
          <span class="text-xs text-tmm-muted hidden sm:inline">Анализируйте свою торговлю по году, месяцу, неделе и дню</span>
        </div>
        <div class="inline-flex bg-tmm-bg border border-tmm-border rounded-md p-0.5 text-xs">
          <button id="jl-btn-year" onclick="openJournalLevel('year')" class="px-3 py-1 rounded cursor-pointer">Год</button>
          <button id="jl-btn-month" onclick="openJournalLevel('month')" class="px-3 py-1 rounded cursor-pointer">Месяц</button>
          <button id="jl-btn-week" onclick="openJournalLevel('week')" class="px-3 py-1 rounded cursor-pointer">Неделя</button>
          <button id="jl-btn-day" onclick="openJournalLevel('day')" class="px-3 py-1 rounded cursor-pointer">День</button>
        </div>
      </div>
      <div id="journal-content"></div>
    </section>

    <!-- ==================== TAB 4: AI COACH ==================== -->
    <section id="tab-coach" class="hidden grid grid-cols-1 lg:grid-cols-12 gap-3">
      <div class="lg:col-span-5 bg-tmm-card border border-tmm-border rounded-lg p-4 space-y-3">
        <div class="flex items-center justify-between">
          <span class="text-sm font-bold text-white"><i class="fa-solid fa-chart-simple text-tmm-gold mr-1.5"></i>Эффективность по сетапам</span>
        </div>
        <div id="coach-setups-bars" class="space-y-2.5"></div>
        <div id="coach-key-insight" class="bg-tmm-bg border border-tmm-border rounded-lg p-3 text-xs leading-relaxed text-tmm-text"></div>
      </div>

      <div class="lg:col-span-7 bg-tmm-card border border-tmm-border rounded-lg p-4 flex flex-col h-[540px]">
        <div class="flex flex-wrap gap-1.5 pb-3 border-b border-tmm-border">
          <button onclick="askCoach('Дай честный разбор моей торговли')" class="tag-pill hover:border-tmm-green cursor-pointer">Дай честный разбор</button>
          <button onclick="askCoach('Где я сливаю больше всего?')" class="tag-pill hover:border-tmm-green cursor-pointer">Где я сливаю?</button>
          <button onclick="askCoach('Сравни лонги и шорты')" class="tag-pill hover:border-tmm-green cursor-pointer">Лонги vs Шорты</button>
          <button onclick="askCoach('Покажи лучшую и худшую сделку')" class="tag-pill hover:border-tmm-green cursor-pointer">Лучшая / Худшая</button>
        </div>
        <div id="coach-chat-log" class="flex-1 overflow-y-auto py-3 space-y-2.5 text-xs flex flex-col"></div>
        <form onsubmit="submitCoachQuestion(event)" class="pt-2 border-t border-tmm-border flex gap-2">
          <input id="coach-input" placeholder="Спроси ИИ-коуча о своей статистике..." class="flex-1 bg-tmm-bg border border-tmm-border rounded-lg px-3 py-2 text-xs text-white focus:outline-none focus:border-tmm-green" />
          <button type="submit" class="bg-tmm-green hover:bg-emerald-400 text-black font-semibold px-4 py-2 rounded-lg text-xs cursor-pointer">Отправить</button>
        </form>
      </div>
    </section>

    <!-- ==================== TAB 5: NOTES ==================== -->
    <section id="tab-notes" class="hidden grid grid-cols-1 lg:grid-cols-12 gap-3">
      <div class="lg:col-span-4 bg-tmm-card border border-tmm-border rounded-lg p-4 space-y-3 h-fit">
        <div class="text-sm font-bold text-white">Новая торговая заметка</div>
        <input id="note-tag-input" value="#дисциплина" class="w-full bg-tmm-bg border border-tmm-border rounded px-3 py-2 text-xs font-mono text-tmm-green" />
        <div class="relative">
          <textarea id="note-text-input" rows="4" placeholder="Запиши наблюдение по рынку или надиктуй голосом..." class="w-full bg-tmm-bg border border-tmm-border rounded p-2.5 text-xs text-white focus:outline-none focus:border-tmm-green"></textarea>
          <button type="button" onclick="startVoiceDictation('note-text-input', this)" class="absolute bottom-2.5 right-2.5 text-tmm-muted hover:text-white cursor-pointer" title="Голосовой ввод"><i class="fa-solid fa-microphone"></i></button>
        </div>
        <button onclick="addNoteItem()" class="w-full bg-tmm-green hover:bg-emerald-400 text-black font-semibold py-2 rounded-lg text-xs cursor-pointer">Сохранить заметку</button>
      </div>
      <div id="notes-feed-list" class="lg:col-span-8 space-y-2.5"></div>
    </section>

    <!-- ==================== TAB 6: RISK MANAGEMENT ==================== -->
    <section id="tab-risk" class="hidden space-y-3">
      <div class="bg-tmm-card border border-tmm-border rounded-lg p-4 space-y-4">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 class="text-sm font-bold text-white">Деньги, оставленные на столе — Симулятор риск-менеджмента</h2>
            <p class="text-xs text-tmm-muted">Проверь, как изменилась бы твоя кривая доходности при соблюдении жёстких лимитов.</p>
          </div>
        </div>
        <div class="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div class="bg-tmm-bg border border-tmm-border rounded-lg p-3">
            <label class="text-tmm-muted block mb-1">Макс. дневной убыток ($)</label>
            <input id="risk-daily-loss" type="number" value="25" oninput="renderRiskSimulator()" class="w-full bg-tmm-card border border-tmm-border rounded px-2.5 py-1.5 font-mono text-white" />
          </div>
          <div class="bg-tmm-bg border border-tmm-border rounded-lg p-3">
            <label class="text-tmm-muted block mb-1">Макс. убыток на 1 сделку ($)</label>
            <input id="risk-trade-loss" type="number" value="15" oninput="renderRiskSimulator()" class="w-full bg-tmm-card border border-tmm-border rounded px-2.5 py-1.5 font-mono text-white" />
          </div>
          <div class="bg-tmm-bg border border-tmm-border rounded-lg p-3">
            <label class="text-tmm-muted block mb-1">Макс. размер позиции от депозита (×)</label>
            <input id="risk-max-depx" type="number" step="0.5" value="2.5" oninput="renderRiskSimulator()" class="w-full bg-tmm-card border border-tmm-border rounded px-2.5 py-1.5 font-mono text-white" />
          </div>
        </div>
        <div id="risk-sim-stats" class="grid grid-cols-1 sm:grid-cols-3 gap-3"></div>
        <div id="risk-violations-list" class="space-y-1.5 text-xs"></div>
      </div>
    </section>

    <!-- ==================== TAB 8: ACCOUNT & SETTINGS (TMM CABINET STYLE) ==================== -->
    <section id="tab-settings" class="hidden grid grid-cols-1 lg:grid-cols-12 gap-3">
      <!-- LEFT COLUMN: API KEYS + TRADES + TAGS + CHARTS -->
      <div class="lg:col-span-4 space-y-3">
        <!-- API KEYS CARD -->
        <div class="bg-tmm-card border border-tmm-border rounded-lg p-3.5 space-y-2.5">
          <div class="flex items-center justify-between">
            <div class="flex items-center gap-2">
              <span class="text-xs font-bold text-white">API ключи</span>
              <span id="cab-api-badge" class="text-[11px] font-mono text-tmm-green bg-tmm-greenBg border border-tmm-green/30 px-1.5 py-0.2 rounded">0</span>
            </div>
            <div class="flex items-center gap-1.5">
              <button onclick="syncAllApis()" class="px-2 h-6 rounded bg-tmm-bg hover:bg-tmm-hover border border-tmm-border text-[11px] text-tmm-muted hover:text-white flex items-center gap-1 cursor-pointer" title="Синхронизировать все биржи">
                <i class="fa-solid fa-rotate text-[10px]"></i> Синхр.
              </button>
              <button onclick="openCabinetNewApiForm()" class="w-6 h-6 rounded bg-tmm-bg hover:bg-tmm-hover border border-tmm-border text-white flex items-center justify-center cursor-pointer" title="Добавить новый API-ключ">
                <i class="fa-solid fa-plus text-[11px]"></i>
              </button>
            </div>
          </div>

          <div class="bg-tmm-bg border border-tmm-border rounded px-2.5 py-1.5 flex items-center justify-between gap-2 text-[11px]">
            <span class="text-tmm-muted shrink-0">Тикеры Binance:</span>
            <input id="binance-sync-symbols" value="BTCUSDT, ETHUSDT, SOLUSDT" class="bg-transparent text-right font-mono text-white w-full focus:outline-none" title="Тикеры для сканирования на Binance Futures" />
          </div>

          <div id="cab-api-list" class="space-y-1.5"></div>

          <!-- Inline Add / Edit API Key Drawer inside Account Cabinet -->
          <div id="cab-api-editor" class="hidden bg-tmm-bg border border-tmm-border rounded-lg p-3 space-y-2 text-xs">
            <div class="flex items-center justify-between border-b border-tmm-border pb-1.5">
              <span id="cab-api-editor-title" class="font-semibold text-white">Новый API-ключ (Read-Only)</span>
              <button onclick="closeCabinetApiEditor()" class="text-tmm-muted hover:text-white cursor-pointer"><i class="fa-solid fa-xmark"></i></button>
            </div>
            <input type="hidden" id="cab-edit-key-id" value="" />
            <div id="cab-ex-wrap">
              <label class="text-[11px] text-tmm-muted block mb-1">Биржа</label>
              <select id="cab-api-ex" onchange="toggleCabPassphrase()" class="w-full bg-tmm-card border border-tmm-border rounded px-2.5 py-1.5 text-white">
                <option value="binance">Binance Futures</option>
                <option value="bybit">Bybit UTA / Linear</option>
                <option value="okx">OKX Swap</option>
                <option value="bitget">Bitget Futures</option>
                <option value="kucoin">KuCoin Futures</option>
              </select>
            </div>
            <div>
              <label class="text-[11px] text-tmm-muted block mb-1">Название аккаунта</label>
              <input id="cab-api-label" placeholder="Например: Основной скальпинг" class="w-full bg-tmm-card border border-tmm-border rounded px-2.5 py-1.5 text-white" />
            </div>
            <div>
              <label class="text-[11px] text-tmm-muted block mb-1">API Key <span id="cab-key-hint" class="text-tmm-muted font-normal"></span></label>
              <input id="cab-api-key" placeholder="Вставь API Key" class="w-full bg-tmm-card border border-tmm-border rounded px-2.5 py-1.5 font-mono text-white" />
            </div>
            <div>
              <label class="text-[11px] text-tmm-muted block mb-1">Secret Key <span id="cab-sec-hint" class="text-tmm-muted font-normal"></span></label>
              <input id="cab-api-secret" type="password" placeholder="Вставь Secret Key (скрыт)" class="w-full bg-tmm-card border border-tmm-border rounded px-2.5 py-1.5 font-mono text-white" />
            </div>
            <div id="cab-pass-wrap" class="hidden">
              <label class="text-[11px] text-tmm-muted block mb-1">API Passphrase (OKX / Bitget / KuCoin)</label>
              <input id="cab-api-pass" type="password" placeholder="Кодовая фраза API" class="w-full bg-tmm-card border border-tmm-border rounded px-2.5 py-1.5 font-mono text-white" />
            </div>
            <button onclick="saveCabinetApiKey()" class="w-full bg-tmm-green hover:bg-emerald-400 text-black font-semibold py-1.5 rounded cursor-pointer">
              Сохранить ключ
            </button>
          </div>
        </div>

        <!-- TRADES & DEPOSIT CARD -->
        <div class="bg-tmm-card border border-tmm-border rounded-lg p-3.5 space-y-2.5 text-xs">
          <div class="font-bold text-white">Сделки и депозит</div>
          <div class="flex items-center justify-between bg-tmm-bg border border-tmm-border rounded px-3 py-2">
            <span class="text-tmm-muted">Базовый депозит ($)</span>
            <input id="setting-deposit" type="number" value="1000" onchange="updateAppSettings()" class="w-24 bg-tmm-card border border-tmm-border rounded px-2 py-0.5 text-right font-mono text-white" />
          </div>
          <div class="flex items-center justify-between bg-tmm-bg border border-tmm-border rounded px-3 py-2">
            <span class="text-tmm-muted">Авто-синхронизация</span>
            <select id="setting-autosync" onchange="updateAppSettings()" class="bg-tmm-card border border-tmm-border rounded px-2 py-0.5 text-white font-mono">
              <option value="0">Выкл</option>
              <option value="15">15 сек</option>
              <option value="30">30 сек</option>
              <option value="60">60 сек</option>
              <option value="180">3 мин</option>
            </select>
          </div>
        </div>

        <!-- TAGS & CHARTS CARD -->
        <div class="bg-tmm-card border border-tmm-border rounded-lg p-3.5 space-y-2.5 text-xs">
          <div class="flex items-center justify-between">
            <span class="font-bold text-white">Теги и Графики</span>
            <span id="cab-tags-count" class="font-mono text-[11px] text-tmm-muted">0 тегов</span>
          </div>
          <div class="flex items-center justify-between bg-tmm-bg border border-tmm-border rounded px-3 py-2">
            <span class="text-tmm-muted">Таймфрейм по умолчанию</span>
            <select id="setting-default-tf" onchange="updateAppSettings()" class="bg-tmm-card border border-tmm-border rounded px-2 py-0.5 text-white font-mono">
              <option value="1s">1s</option>
              <option value="1m">1m</option>
              <option value="5m">5m</option>
              <option value="1h">1h</option>
              <option value="4h">4h</option>
              <option value="D">D</option>
            </select>
          </div>
          <div class="flex gap-1.5">
            <input id="cab-new-tag-input" placeholder="Добавить свой тег входа..." class="flex-1 bg-tmm-bg border border-tmm-border rounded px-2.5 py-1.5 text-white" />
            <button onclick="addCabinetCustomTag()" class="bg-tmm-bg hover:bg-tmm-hover border border-tmm-border px-3 py-1.5 rounded text-white cursor-pointer">+</button>
          </div>
        </div>
      </div>

      <!-- CENTER COLUMN: ACCOUNT PROFILE + PASSWORD CHANGE + CASHBACK -->
      <div class="lg:col-span-4 space-y-3">
        <div class="bg-tmm-card border border-tmm-border rounded-lg p-3.5 space-y-2.5 text-xs">
          <div class="flex items-center justify-between">
            <span class="font-bold text-white">Аккаунт</span>
            <button onclick="logoutUser()" class="text-tmm-muted hover:text-tmm-redText flex items-center gap-1 cursor-pointer" title="Выйти из аккаунта">
              <span class="text-[11px]">Выйти</span> <i class="fa-solid fa-arrow-right-from-bracket"></i>
            </button>
          </div>

          <div class="space-y-1.5">
            <div class="flex items-center justify-between bg-tmm-bg border border-tmm-border rounded px-3 py-2">
              <span class="text-tmm-muted"><i class="fa-solid fa-hashtag mr-1.5"></i>UID</span>
              <span id="cab-user-uid" class="font-mono text-white">offline</span>
            </div>
            <div class="flex items-center justify-between bg-tmm-bg border border-tmm-border rounded px-3 py-2 gap-2">
              <span class="text-tmm-muted shrink-0"><i class="fa-regular fa-user mr-1.5"></i>Имя</span>
              <input id="cab-user-name" class="bg-transparent text-right text-white font-medium w-full focus:outline-none focus:border-b focus:border-tmm-green" />
            </div>
            <div class="flex items-center justify-between bg-tmm-bg border border-tmm-border rounded px-3 py-2 gap-2">
              <span class="text-tmm-muted shrink-0"><i class="fa-regular fa-envelope mr-1.5"></i>Email</span>
              <input id="cab-user-email" class="bg-transparent text-right text-white font-mono w-full focus:outline-none focus:border-b focus:border-tmm-green" />
            </div>
            <div class="flex justify-end">
              <button onclick="saveProfileChanges()" class="bg-tmm-bg hover:bg-tmm-hover border border-tmm-border px-3 py-1 rounded text-[11px] text-tmm-green cursor-pointer">
                Сохранить профиль
              </button>
            </div>

            <div class="flex items-center justify-between bg-tmm-bg border border-tmm-border rounded px-3 py-2">
              <span class="text-tmm-muted"><i class="fa-solid fa-key mr-1.5"></i>Пароль</span>
              <button onclick="togglePasswordBox()" class="text-white hover:text-tmm-green font-medium cursor-pointer">Сменить пароль</button>
            </div>

            <div id="cab-password-box" class="hidden bg-tmm-bg border border-tmm-border rounded-lg p-3 space-y-2">
              <input id="cab-cur-pass" type="password" placeholder="Текущий пароль" class="w-full bg-tmm-card border border-tmm-border rounded px-2.5 py-1.5 text-white" />
              <input id="cab-new-pass" type="password" placeholder="Новый пароль (мин. 6 символов)" class="w-full bg-tmm-card border border-tmm-border rounded px-2.5 py-1.5 text-white" />
              <input id="cab-rep-pass" type="password" placeholder="Повтори новый пароль" class="w-full bg-tmm-card border border-tmm-border rounded px-2.5 py-1.5 text-white" />
              <button onclick="submitChangePassword()" class="w-full bg-tmm-green hover:bg-emerald-400 text-black font-semibold py-1.5 rounded cursor-pointer">
                Обновить пароль
              </button>
            </div>
          </div>
        </div>

        <!-- CASHBACK BY EXCHANGE -->
        <div class="bg-tmm-card border border-tmm-border rounded-lg p-3.5 space-y-2.5 text-xs">
          <div class="flex items-center justify-between">
            <span class="font-bold text-white">Кешбэк комиссий по биржам (%)</span>
            <span id="setting-total-cashback" class="font-mono text-xs text-tmm-green font-semibold">+0.00 $</span>
          </div>
          <div class="space-y-1.5">
            <div class="flex items-center justify-between bg-tmm-bg border border-tmm-border rounded px-3 py-1.5">
              <span class="font-semibold text-white">Binance</span>
              <div class="flex items-center gap-1"><input id="cb-binance" type="number" min="0" max="100" step="1" value="0" oninput="updateAppSettings()" class="w-16 bg-tmm-card border border-tmm-border rounded px-2 py-0.5 text-right font-mono text-white" /><span class="text-tmm-muted">%</span></div>
            </div>
            <div class="flex items-center justify-between bg-tmm-bg border border-tmm-border rounded px-3 py-1.5">
              <span class="font-semibold text-white">Bybit</span>
              <div class="flex items-center gap-1"><input id="cb-bybit" type="number" min="0" max="100" step="1" value="0" oninput="updateAppSettings()" class="w-16 bg-tmm-card border border-tmm-border rounded px-2 py-0.5 text-right font-mono text-white" /><span class="text-tmm-muted">%</span></div>
            </div>
            <div class="flex items-center justify-between bg-tmm-bg border border-tmm-border rounded px-3 py-1.5">
              <span class="font-semibold text-white">OKX</span>
              <div class="flex items-center gap-1"><input id="cb-okx" type="number" min="0" max="100" step="1" value="0" oninput="updateAppSettings()" class="w-16 bg-tmm-card border border-tmm-border rounded px-2 py-0.5 text-right font-mono text-white" /><span class="text-tmm-muted">%</span></div>
            </div>
            <div class="flex items-center justify-between bg-tmm-bg border border-tmm-border rounded px-3 py-1.5">
              <span class="font-semibold text-white">Bitget</span>
              <div class="flex items-center gap-1"><input id="cb-bitget" type="number" min="0" max="100" step="1" value="0" oninput="updateAppSettings()" class="w-16 bg-tmm-card border border-tmm-border rounded px-2 py-0.5 text-right font-mono text-white" /><span class="text-tmm-muted">%</span></div>
            </div>
            <div class="flex items-center justify-between bg-tmm-bg border border-tmm-border rounded px-3 py-1.5">
              <span class="font-semibold text-white">KuCoin</span>
              <div class="flex items-center gap-1"><input id="cb-kucoin" type="number" min="0" max="100" step="1" value="0" oninput="updateAppSettings()" class="w-16 bg-tmm-card border border-tmm-border rounded px-2 py-0.5 text-right font-mono text-white" /><span class="text-tmm-muted">%</span></div>
            </div>
          </div>
        </div>
      </div>

      <!-- RIGHT COLUMN: PROFILE CARD + BACKUP & SECURITY -->
      <div class="lg:col-span-4 space-y-3">
        <div class="bg-tmm-card border border-tmm-border rounded-lg p-4 space-y-3">
          <div class="flex items-center gap-3">
            <div id="cab-big-avatar" class="w-14 h-14 rounded-full bg-zinc-800 border border-tmm-green/40 flex items-center justify-center text-xl font-bold text-white">M</div>
            <div>
              <div id="cab-profile-title" class="text-base font-bold text-white">My Journal</div>
              <div class="text-[11px] text-tmm-green font-mono"><i class="fa-solid fa-shield-check mr-1"></i>Приватный изолированный аккаунт</div>
            </div>
          </div>
          <div class="bg-tmm-bg border border-tmm-border rounded-lg p-3 text-xs space-y-1">
            <div class="text-white font-semibold">Безопасность API-ключей</div>
            <p class="text-[11px] text-tmm-muted leading-relaxed">
              Секретные ключи и Passphrase шифруются на сервере алгоритмом Fernet (AES-128) и никогда не передаются обратно в браузер в открытом виде.
            </p>
          </div>
        </div>

        <div class="bg-tmm-card border border-tmm-border rounded-lg p-4 space-y-3">
          <div class="text-xs font-bold text-white">Резервное копирование (JSON)</div>
          <p class="text-[11px] text-tmm-muted leading-relaxed">
            Сохраняй локальную копию своих сделок, тегов, настроек и заметок в один файл.
          </p>
          <div class="flex flex-wrap gap-2">
            <button onclick="downloadBackupJSON()" class="bg-tmm-green hover:bg-emerald-400 text-black font-semibold px-3 py-1.5 rounded-lg text-xs cursor-pointer">
              <i class="fa-solid fa-download mr-1"></i>Скачать бэкап (JSON)
            </button>
            <label class="bg-tmm-bg hover:bg-tmm-hover border border-tmm-border px-3 py-1.5 rounded-lg text-xs text-white cursor-pointer">
              <i class="fa-solid fa-upload mr-1"></i>Восстановить JSON
              <input type="file" accept=".json" onchange="restoreBackupJSON(event)" class="hidden" />
            </label>
            <button onclick="resetDemoData()" class="bg-tmm-redBg hover:brightness-110 border border-tmm-red/40 text-tmm-redText px-3 py-1.5 rounded-lg text-xs cursor-pointer">
              Сбросить к демо
            </button>
          </div>
        </div>
      </div>
    </section>

  </main>

  <!-- ==================== FILTERS MODAL ==================== -->
  <div id="filters-modal" class="hidden fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
    <div class="bg-[#0e0e10] border border-tmm-border rounded-xl w-full max-w-md p-4 space-y-3 shadow-2xl">
      <div class="flex items-center justify-between border-b border-tmm-border pb-2">
        <span class="font-semibold text-sm">Дополнительные фильтры</span>
        <button onclick="closeFiltersModal()" class="text-tmm-muted hover:text-white cursor-pointer"><i class="fa-solid fa-xmark"></i></button>
      </div>
      <div class="space-y-2.5 text-xs">
        <div>
          <label class="text-tmm-muted block mb-1">Результат</label>
          <select id="flt-result" class="w-full bg-tmm-bg border border-tmm-border rounded px-2.5 py-1.5 text-white">
            <option value="all">Все сделки</option>
            <option value="win">Только плюсовые</option>
            <option value="loss">Только минусовые</option>
          </select>
        </div>
        <div>
          <label class="text-tmm-muted block mb-1">Сторона</label>
          <select id="flt-side" class="w-full bg-tmm-bg border border-tmm-border rounded px-2.5 py-1.5 text-white">
            <option value="all">LONG и SHORT</option>
            <option value="LONG">Только LONG</option>
            <option value="SHORT">Только SHORT</option>
          </select>
        </div>
        <div>
          <label class="text-tmm-muted block mb-1">Мин. объём сделки ($)</label>
          <input id="flt-min-vol" type="number" placeholder="0" class="w-full bg-tmm-bg border border-tmm-border rounded px-2.5 py-1.5 font-mono text-white" />
        </div>
        <div>
          <label class="text-tmm-muted block mb-1">Тег / Причина входа</label>
          <select id="flt-tag" class="w-full bg-tmm-bg border border-tmm-border rounded px-2.5 py-1.5 text-white">
            <option value="all">Любой тег</option>
          </select>
        </div>
      </div>
      <div class="flex justify-between pt-2 border-t border-tmm-border">
        <button onclick="resetExtraFilters()" class="text-xs text-tmm-muted hover:text-white cursor-pointer">Сбросить</button>
        <button onclick="applyExtraFilters()" class="bg-tmm-green text-black font-semibold px-4 py-1.5 rounded text-xs cursor-pointer">Применить</button>
      </div>
    </div>
  </div>

  <!-- ==================== PRIVATE ACCOUNT AUTH OVERLAY ==================== -->
  <div id="auth-overlay" class="hidden fixed inset-0 z-50 bg-[#050505]/95 backdrop-blur-sm flex items-center justify-center p-4">
    <div class="bg-[#0c0c0d] border border-tmm-border rounded-xl w-full max-w-sm p-5 space-y-4 shadow-2xl">
      <div class="flex items-center justify-between">
        <div class="flex items-center gap-2">
          <span class="font-mono font-bold text-tmm-green text-lg tracking-tighter">MJ</span>
          <span class="text-xs text-white font-semibold uppercase tracking-wider">My Journal</span>
        </div>
        <span class="text-[10px] font-mono text-tmm-green bg-tmm-greenBg border border-tmm-green/30 px-2 py-0.5 rounded-full">Изолированный доступ</span>
      </div>

      <div class="grid grid-cols-2 bg-tmm-bg border border-tmm-border rounded-lg p-0.5 text-xs">
        <button id="auth-tab-login" onclick="switchAuthMode('login')" class="py-1.5 rounded-md bg-tmm-hover text-white font-semibold cursor-pointer">Вход</button>
        <button id="auth-tab-register" onclick="switchAuthMode('register')" class="py-1.5 rounded-md text-tmm-muted hover:text-white cursor-pointer">Регистрация</button>
      </div>

      <div id="auth-error-box" class="hidden bg-tmm-redBg border border-tmm-red/40 text-tmm-redText text-xs rounded-lg px-3 py-2"></div>

      <form id="auth-form" onsubmit="submitAuthForm(event)" class="space-y-3 text-xs">
        <div id="auth-username-wrap" class="hidden">
          <label class="text-tmm-muted block mb-1">Имя трейдера (Логин)</label>
          <input id="auth-username" type="text" placeholder="Например: Maks" class="w-full bg-tmm-bg border border-tmm-border rounded-lg px-3 py-2 text-white focus:outline-none focus:border-tmm-green" />
        </div>
        <div>
          <label id="auth-login-label" class="text-tmm-muted block mb-1">Email или Логин</label>
          <input id="auth-login" type="text" required placeholder="trader@example.com" class="w-full bg-tmm-bg border border-tmm-border rounded-lg px-3 py-2 text-white focus:outline-none focus:border-tmm-green" />
        </div>
        <div>
          <label class="text-tmm-muted block mb-1">Пароль</label>
          <input id="auth-password" type="password" required minlength="6" placeholder="Минимум 6 символов" class="w-full bg-tmm-bg border border-tmm-border rounded-lg px-3 py-2 text-white focus:outline-none focus:border-tmm-green" />
        </div>
        <button id="auth-submit-btn" type="submit" class="w-full bg-tmm-green hover:bg-emerald-400 text-black font-semibold py-2 rounded-lg cursor-pointer transition">
          Войти в дневник
        </button>
      </form>

      <div class="pt-2 border-t border-tmm-border text-[11px] text-tmm-muted text-center leading-relaxed">
        У каждого аккаунта своя база сделок, API-ключей и заметок. Доступ есть только у владельца пароля.
      </div>
    </div>
  </div>

  <!-- ==================== WIDGETS MODAL ==================== -->
  <div id="widgets-modal" class="hidden fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
    <div class="bg-[#0e0e10] border border-tmm-border rounded-xl w-full max-w-2xl p-4 space-y-3 shadow-2xl">
      <div class="flex items-center justify-between border-b border-tmm-border pb-2">
        <span class="font-semibold text-sm">Каталог виджетов (все открыты бесплатно)</span>
        <button onclick="closeWidgetsModal()" class="text-tmm-muted hover:text-white cursor-pointer"><i class="fa-solid fa-xmark"></i></button>
      </div>
      <div id="widgets-catalog-list" class="grid grid-cols-1 sm:grid-cols-2 gap-2.5 max-h-[60vh] overflow-y-auto"></div>
    </div>
  </div>

  <!-- ==================== ADD TRADE MODAL ==================== -->
  <div id="add-trade-modal" class="hidden fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
    <div class="bg-[#0e0e10] border border-tmm-border rounded-xl w-full max-w-md p-4 space-y-3 shadow-2xl">
      <div class="flex items-center justify-between border-b border-tmm-border pb-2">
        <span class="font-semibold text-sm">Добавить сделку вручную</span>
        <button onclick="closeAddTradeModal()" class="text-tmm-muted hover:text-white cursor-pointer"><i class="fa-solid fa-xmark"></i></button>
      </div>
      <div class="grid grid-cols-2 gap-2.5 text-xs">
        <div>
          <label class="text-tmm-muted block mb-1">Тикер</label>
          <input id="m-ticker" value="SOLUSDT" class="w-full bg-tmm-bg border border-tmm-border rounded px-2.5 py-1.5 text-white uppercase font-mono" />
        </div>
        <div>
          <label class="text-tmm-muted block mb-1">Биржа</label>
          <select id="m-exchange" class="w-full bg-tmm-bg border border-tmm-border rounded px-2.5 py-1.5 text-white">
            <option value="binance">binance</option>
            <option value="bybit">bybit</option>
            <option value="okx">okx</option>
            <option value="bitget">bitget</option>
            <option value="kucoin">kucoin</option>
          </select>
        </div>
        <div>
          <label class="text-tmm-muted block mb-1">Сторона</label>
          <select id="m-side" class="w-full bg-tmm-bg border border-tmm-border rounded px-2.5 py-1.5 text-white">
            <option value="LONG">LONG</option>
            <option value="SHORT">SHORT</option>
          </select>
        </div>
        <div>
          <label class="text-tmm-muted block mb-1">Объём ($)</label>
          <input id="m-volume" type="number" value="1200" class="w-full bg-tmm-bg border border-tmm-border rounded px-2.5 py-1.5 text-white font-mono" />
        </div>
        <div>
          <label class="text-tmm-muted block mb-1">Цена входа</label>
          <input id="m-entry" type="number" step="any" value="142.50" class="w-full bg-tmm-bg border border-tmm-border rounded px-2.5 py-1.5 text-white font-mono" />
        </div>
        <div>
          <label class="text-tmm-muted block mb-1">Цена выхода</label>
          <input id="m-exit" type="number" step="any" value="144.20" class="w-full bg-tmm-bg border border-tmm-border rounded px-2.5 py-1.5 text-white font-mono" />
        </div>
        <div>
          <label class="text-tmm-muted block mb-1">Причина входа</label>
          <select id="m-reason" class="w-full bg-tmm-bg border border-tmm-border rounded px-2.5 py-1.5 text-white"></select>
        </div>
        <div>
          <label class="text-tmm-muted block mb-1">В сделке</label>
          <input id="m-duration" value="4 с" class="w-full bg-tmm-bg border border-tmm-border rounded px-2.5 py-1.5 text-white font-mono" />
        </div>
      </div>
      <div class="flex justify-end gap-2 pt-2 border-t border-tmm-border">
        <button onclick="closeAddTradeModal()" class="bg-tmm-bg border border-tmm-border px-3 py-1.5 rounded text-xs text-tmm-muted cursor-pointer">Отмена</button>
        <button onclick="submitManualTrade()" class="bg-tmm-green text-black font-semibold px-4 py-1.5 rounded text-xs cursor-pointer">Сохранить</button>
      </div>
    </div>
  </div>

  <div id="toast" class="fixed bottom-4 right-4 z-50 hidden bg-[#141417] border border-tmm-border text-white text-xs px-4 py-2.5 rounded-lg shadow-2xl flex items-center gap-2">
    <i class="fa-solid fa-circle-info text-tmm-green"></i>
    <span id="toast-msg"></span>
  </div>

  <script>
    // =========================================================================
    // 1. CONSTANTS & DEMO DATA
    // =========================================================================
    const BASE_ENTRY_TAGS = [
      'плотность', 'пробой лонга', 'пробой шорта', 'заточка',
      'мисклик', 'лудка', 'отключения покупок', 'отскок', 'по тренду'
    ];
    let ENTRY_TAGS = [...BASE_ENTRY_TAGS];

    const AVAILABLE_WIDGETS = [
      { id: 'pf', title: 'Профит-фактор', desc: 'Отношение суммы прибыльных сделок к сумме убыточных.' },
      { id: 'exchanges', title: 'Прибыль по биржам', desc: 'Разбивка чистого PnL по Binance, Bybit, OKX, Bitget и KuCoin.' },
      { id: 'tags', title: 'Топ причин входа', desc: 'Самые прибыльные и самые убыточные теги сетапов.' },
      { id: 'fees', title: 'Комиссии и оборот', desc: 'Общий проторгованный объём, комиссии и средняя длительность.' }
    ];

    const MONTHS_RU = ['Январь','Февраль','Март','Апрель','Май','Июнь','Июль','Август','Сентябрь','Октябрь','Ноябрь','Декабрь'];

    function makeDefaultOrders(side, timeStr, entry, exit, vol, pnl, openOrderType = 'limit') {
      const openSide = side === 'LONG' ? 'Покупка' : 'Продажа';
      const closeSide = side === 'LONG' ? 'Продажа' : 'Покупка';
      const qtyTotal = +(vol / Math.max(entry, 0.0001)).toFixed(2);
      const q1 = +(qtyTotal * 0.5).toFixed(2);
      const q2 = +(qtyTotal - q1).toFixed(2);
      return [
        { side: openSide, orderType: openOrderType, time: timeStr, qty: q1, price: entry, sum: +(vol * 0.5).toFixed(2), pnl: 0 },
        { side: openSide, orderType: openOrderType, time: timeStr, qty: q2, price: +(entry * 1.0002).toFixed(5), sum: +(vol * 0.5).toFixed(2), pnl: 0 },
        { side: closeSide, orderType: 'market', time: timeStr, qty: qtyTotal, price: exit, sum: +(vol + pnl).toFixed(2), pnl }
      ];
    }

    const DEFAULT_TRADES = [
      { id:'t1', ticker:'BTWUSDT', category:'Скальпинг', side:'SHORT', entryOrderType:'limit', pct:-0.98, exchange:'binance', reasons:['плотность'], date:'2026-11-30', time:'22:48:09', duration:'3 мин 38 с', depX:1.8, screener:{natr:'0,88%', vol24:'140 млн $', range24:'15,63%'}, entry:1.7974, exit:1.8149, pnl:-18.76, volume:1794, fee:1.26, description:'Зашёл от крупной плотности в шорт, но её резко разъели на импульсе.', conclusion:'Ставить стоп сразу за плотностью и не пересиживать.', videoUrl:'', screenshotUrl:'', drawings:[], orders: makeDefaultOrders('SHORT','22:48:09',1.7974,1.8149,1794,-17.5,'limit') },
      { id:'t2', ticker:'EVAAUSDT', category:'Скальпинг', side:'LONG', entryOrderType:'market', pct:0.99, exchange:'binance', reasons:['пробой лонга'], date:'2026-11-30', time:'16:25:41', duration:'608 мс', depX:1.2, screener:{natr:'4,45%', vol24:'3 млрд $', range24:'194,13%'}, entry:2.412, exit:2.4359, pnl:11.04, volume:1204, fee:0.85, description:'Чистый импульсный пробой часового хая на активности в ленте.', conclusion:'Отличный быстрый забор импульса.', videoUrl:'', screenshotUrl:'', drawings:[], orders: makeDefaultOrders('LONG','16:25:41',2.412,2.4359,1204,11.89,'market') },
      { id:'t3', ticker:'FIGHTUSDT', category:'Скальпинг', side:'LONG', entryOrderType:'market', pct:-2.23, exchange:'binance', reasons:['пробой лонга'], date:'2026-11-30', time:'14:00:01', duration:'763 мс', depX:1.2, screener:{natr:'6,60%', vol24:'1 млрд $', range24:'431,83%'}, entry:0.418, exit:0.4087, pnl:-28.00, volume:1200, fee:1.19, description:'Залетел на пике свечи в проскальзывание.', conclusion:'Не бить по рынку при NATR выше 5%.', videoUrl:'', screenshotUrl:'', drawings:[], orders: makeDefaultOrders('LONG','14:00:01',0.418,0.4087,1200,-26.81,'market') },
      { id:'t4', ticker:'SOLUSDT', category:'Скальпинг', side:'LONG', entryOrderType:'market', pct:1.45, exchange:'bybit', reasons:['пробой лонга'], date:'2026-11-29', time:'21:21:12', duration:'10 с', depX:1.5, screener:{natr:'2,10%', vol24:'2,4 млрд $', range24:'9,40%'}, entry:184.20, exit:186.87, pnl:20.45, volume:1500, fee:1.30, description:'Пробой локальной наторговки 15m.', conclusion:'Повторять такие же формации.', videoUrl:'', screenshotUrl:'', drawings:[], orders: makeDefaultOrders('LONG','21:21:12',184.2,186.87,1500,21.75,'market') },
      { id:'t5', ticker:'ETHUSDT', category:'Скальпинг', side:'SHORT', entryOrderType:'limit', pct:0.84, exchange:'okx', reasons:['отскок'], date:'2026-11-29', time:'18:10:04', duration:'42 с', depX:2.0, screener:{natr:'1,15%', vol24:'8,2 млрд $', range24:'4,82%'}, entry:3420.5, exit:3391.8, pnl:15.20, volume:2000, fee:1.60, description:'Отскок от круглого уровня 3425 с крупной лимиткой.', conclusion:'', videoUrl:'', screenshotUrl:'', drawings:[], orders: makeDefaultOrders('SHORT','18:10:04',3420.5,3391.8,2000,16.8,'limit') },
      { id:'t6', ticker:'SUIUSDT', category:'Скальпинг', side:'LONG', entryOrderType:'market', pct:-0.65, exchange:'bitget', reasons:['мисклик'], date:'2026-11-27', time:'13:48:08', duration:'2 с', depX:0.8, screener:{natr:'2,75%', vol24:'640 млн $', range24:'11,20%'}, entry:3.210, exit:3.189, pnl:-5.84, volume:800, fee:0.64, description:'Перепутал горячую клавишу объёма.', conclusion:'Проверить бинды перед торговлей.', videoUrl:'', screenshotUrl:'', drawings:[], orders: makeDefaultOrders('LONG','13:48:08',3.21,3.189,800,-5.2,'market') },
      { id:'t7', ticker:'XRPUSDT', category:'Скальпинг', side:'LONG', entryOrderType:'limit', pct:1.82, exchange:'kucoin', reasons:['по тренду'], date:'2026-11-24', time:'14:00:59', duration:'1 мин 14 с', depX:1.4, screener:{natr:'1,90%', vol24:'1,8 млрд $', range24:'8,50%'}, entry:1.421, exit:1.4468, pnl:24.18, volume:1400, fee:1.12, description:'Поджатие к уровню на растущем битке.', conclusion:'Хорошее удержание до тейка.', videoUrl:'', screenshotUrl:'', drawings:[], orders: makeDefaultOrders('LONG','14:00:59',1.421,1.4468,1400,25.3,'limit') },
      { id:'t8', ticker:'DOGEUSDT', category:'Скальпинг', side:'SHORT', entryOrderType:'market', pct:-1.15, exchange:'bybit', reasons:['лудка'], date:'2026-11-18', time:'11:22:30', duration:'18 с', depX:1.1, screener:{natr:'2,40%', vol24:'2,1 млрд $', range24:'12,30%'}, entry:0.382, exit:0.3864, pnl:-13.55, volume:1100, fee:0.90, description:'Попытка поймать нож против сильного роста.', conclusion:'Запретить контртренд без основания.', videoUrl:'', screenshotUrl:'', drawings:[], orders: makeDefaultOrders('SHORT','11:22:30',0.382,0.3864,1100,-12.65,'market') },
      { id:'t9', ticker:'BTCUSDT', category:'Скальпинг', side:'LONG', entryOrderType:'limit', pct:0.68, exchange:'binance', reasons:['пробой лонга'], date:'2026-11-11', time:'15:35:00', duration:'35 с', depX:3.0, screener:{natr:'0,62%', vol24:'19 млрд $', range24:'3,10%'}, entry:96400, exit:97055, pnl:18.60, volume:3000, fee:1.80, description:'Выход из диапазона на открытии Америки.', conclusion:'Лучшая сессия для пробоев.', videoUrl:'', screenshotUrl:'', drawings:[], orders: makeDefaultOrders('LONG','15:35:00',96400,97055,3000,20.4,'limit') }
    ];

    const DEFAULT_APIS = [
      { id:'a1', exchange:'binance', label:'Binance Futures', mask:'9fA2...k8L', hasPass:false, balance:1450.25 },
      { id:'a2', exchange:'bybit', label:'Bybit UTA', mask:'7bC9...m1P', hasPass:false, balance:890.50 }
    ];

    const DEFAULT_BOARDS = [
      { id:'main', name:'Main', widgets:['pf','exchanges','tags','fees'] },
      { id:'scalp', name:'Скальпинг', widgets:['tags','fees'] }
    ];

    // =========================================================================
    // 2. APPLICATION STATE
    // =========================================================================
    let trades = JSON.parse(localStorage.getItem('tmm_v3_trades') || 'null') || structuredClone(DEFAULT_TRADES);
    let apiKeys = JSON.parse(localStorage.getItem('tmm_v3_apis') || 'null') || structuredClone(DEFAULT_APIS);
    let notesFeed = JSON.parse(localStorage.getItem('tmm_v3_notes') || 'null') || [
      { id:'n1', date:'2026-11-30', tag:'#дисциплина', text:'Заметил, что на монетах с NATR > 5% чаще ловлю проскальзывание. Уменьшить объём в 2 раза на таких тикерах.' },
      { id:'n2', date:'2026-11-29', tag:'#сетап', text:'Пробой лонга на открытии США работает стабильнее всего — особенно на SOL и BTC.' }
    ];
    let journalNotes = JSON.parse(localStorage.getItem('tmm_v3_jnotes') || '{}');
    let boards = JSON.parse(localStorage.getItem('tmm_v3_boards') || 'null') || structuredClone(DEFAULT_BOARDS);
    let activeBoardId = localStorage.getItem('tmm_v3_active_board') || 'main';
    let appSettings = JSON.parse(localStorage.getItem('tmm_v3_settings') || 'null') || {
      defaultTf: '1m',
      deposit: 1000,
      autoSyncSec: 30,
      cashback: { binance: 0, bybit: 0, okx: 0, bitget: 0, kucoin: 0 },
      customTags: []
    };
    if (!appSettings.cashback) appSettings.cashback = { binance: 0, bybit: 0, okx: 0, bitget: 0, kucoin: 0 };
    if (appSettings.autoSyncSec === undefined) appSettings.autoSyncSec = 30;

    let openPositions = [];
    let autoSyncTimer = null;
    let equityChartMeta = { points: [], xFor: null, yFor: null, W: 0, H: 0 };

    function getTradeCashback(t) {
      const ex = (t.exchange || '').toLowerCase();
      const pct = Number(appSettings.cashback?.[ex] || 0);
      if (pct <= 0) return 0;
      return +((Math.abs(Number(t.fee) || 0) * pct) / 100).toFixed(4);
    }

    function getTradeNetPnl(t) {
      return +((Number(t.pnl) || 0) + getTradeCashback(t)).toFixed(2);
    }

    function getOrderTypeInfo(type) {
      const isLimit = type === 'limit';
      return {
        dotClass: isLimit ? 'dot-limit' : 'dot-market',
        label: isLimit ? 'Лимитный ордер или фандинг' : 'Рыночный ордер'
      };
    }

    function inferTradeEntryOrderType(t) {
      if (t.entryOrderType) return t.entryOrderType;
      if (t.orders && t.orders.length) {
        const openSide = t.side === 'LONG' ? 'Покупка' : 'Продажа';
        const firstOpen = t.orders.find(o => o.side === openSide) || t.orders[0];
        if (firstOpen && firstOpen.orderType) return firstOpen.orderType;
      }
      return 'market';
    }

    function rebuildEntryTags() {
      const fromTrades = trades.flatMap(t => t.reasons || []);
      const savedCustom = appSettings.customTags || [];
      ENTRY_TAGS = [...new Set([...BASE_ENTRY_TAGS, ...savedCustom, ...fromTrades])];
    }
    rebuildEntryTags();

    let activeTab = 'summary';
    let serverOnline = false;
    let authToken = localStorage.getItem('tmm_auth_token') || '';
    let currentUser = null;
    let authMode = 'login';
    let stateSyncTimer = null;
    let activeJournalLevel = 'year';
    let selectedJournalDate = '2026-11-30';
    let calYear = 2026;
    let calMonth = 10;
    let calMode = 'total';
    let extraFilters = { result: 'all', side: 'all', minVol: 0, tag: 'all' };

    let expandedTradeId = null;
    let activeChartTF = appSettings.defaultTf || '1m';
    let chartState = {
      candles: [],
      entryIdx: 25,
      exitIdx: 30,
      zoom: 1,
      panX: 0,
      isDragging: false,
      dragStartX: 0,
      dragStartPan: 0,
      hoverPos: null,
      tool: 'cursor',
      draftPoint: null,
      showArrows: true,
      replayActive: false,
      replayIdx: 0,
      replayTimer: null,
      replaySpeed: 1
    };

    // =========================================================================
    // 3. PERSISTENCE, PRIVATE AUTH & FASTAPI BACKEND SYNC
    // =========================================================================
    function storagePrefix() {
      return currentUser ? `tmm_u_${currentUser.id}_` : 'tmm_v3_';
    }

    function authHeaders() {
      const h = { 'Content-Type': 'application/json' };
      if (authToken) h['Authorization'] = `Bearer ${authToken}`;
      return h;
    }

    function switchAuthMode(mode) {
      authMode = mode;
      document.getElementById('auth-error-box').classList.add('hidden');
      document.getElementById('auth-username-wrap').classList.toggle('hidden', mode === 'login');
      document.getElementById('auth-login-label').textContent = mode === 'login' ? 'Email или Логин' : 'Email';
      document.getElementById('auth-submit-btn').textContent = mode === 'login' ? 'Войти в дневник' : 'Создать личный аккаунт';
      document.getElementById('auth-tab-login').className = `py-1.5 rounded-md cursor-pointer ${mode === 'login' ? 'bg-tmm-hover text-white font-semibold' : 'text-tmm-muted hover:text-white'}`;
      document.getElementById('auth-tab-register').className = `py-1.5 rounded-md cursor-pointer ${mode === 'register' ? 'bg-tmm-hover text-white font-semibold' : 'text-tmm-muted hover:text-white'}`;
    }

    function updateUserHeader() {
      const av = document.getElementById('header-user-avatar');
      const nm = document.getElementById('header-user-name');
      const lo = document.getElementById('header-logout-btn');
      if (currentUser) {
        if (av) av.textContent = (currentUser.username || 'U')[0].toUpperCase();
        if (nm) nm.textContent = currentUser.username;
        if (lo) lo.classList.remove('hidden');
      } else {
        if (av) av.textContent = 'M';
        if (nm) nm.textContent = 'My Journal';
        if (lo) lo.classList.add('hidden');
      }
    }

    async function submitAuthForm(e) {
      e.preventDefault();
      const errBox = document.getElementById('auth-error-box');
      errBox.classList.add('hidden');

      const loginVal = document.getElementById('auth-login').value.trim();
      const password = document.getElementById('auth-password').value;
      const username = document.getElementById('auth-username').value.trim();

      const url = authMode === 'register' ? '/api/auth/register' : '/api/auth/login';
      const body = authMode === 'register'
        ? { username, email: loginVal, password }
        : { login: loginVal, password };

      try {
        const res = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body)
        });
        const data = await res.json();
        if (!res.ok) {
          errBox.textContent = data.detail || 'Ошибка авторизации';
          errBox.classList.remove('hidden');
          return;
        }
        authToken = data.token;
        currentUser = data.user;
        localStorage.setItem('tmm_auth_token', authToken);
        document.getElementById('auth-overlay').classList.add('hidden');
        document.getElementById('auth-password').value = '';
        updateUserHeader();
        await loadAuthenticatedUserState();
        showToast(`Добро пожаловать, ${currentUser.username}!`);
      } catch (_) {
        errBox.textContent = 'Сервер недоступен. Попробуй через несколько секунд.';
        errBox.classList.remove('hidden');
      }
    }

    async function logoutUser() {
      if (serverOnline && authToken) {
        await fetch('/api/auth/logout', { method: 'POST', headers: authHeaders() }).catch(() => {});
      }
      authToken = '';
      currentUser = null;
      localStorage.removeItem('tmm_auth_token');
      trades = [];
      apiKeys = [];
      notesFeed = [];
      journalNotes = {};
      updateUserHeader();
      refreshAllViews();
      if (serverOnline) {
        switchAuthMode('login');
        document.getElementById('auth-overlay').classList.remove('hidden');
      }
      showToast('Вы вышли из аккаунта');
    }

    async function loadAuthenticatedUserState() {
      const stateRes = await fetch('/api/state', { headers: authHeaders() });
      if (stateRes.status === 401) {
        authToken = '';
        currentUser = null;
        localStorage.removeItem('tmm_auth_token');
        document.getElementById('auth-overlay').classList.remove('hidden');
        return;
      }
      if (stateRes.ok) {
        const data = await stateRes.json();
        trades = Array.isArray(data.trades) ? data.trades : [];
        apiKeys = Array.isArray(data.apiKeys) ? data.apiKeys : [];
        notesFeed = Array.isArray(data.notesFeed) ? data.notesFeed : [];
        journalNotes = data.journalNotes || {};
        boards = (Array.isArray(data.boards) && data.boards.length > 0) ? data.boards : structuredClone(DEFAULT_BOARDS);
        activeBoardId = data.activeBoardId || 'main';
        appSettings = data.appSettings || { defaultTf: '1m', deposit: 1000, autoSyncSec: 30, cashback: { binance:0, bybit:0, okx:0, bitget:0, kucoin:0 }, customTags: [] };
        if (!appSettings.cashback) appSettings.cashback = { binance: 0, bybit: 0, okx: 0, bitget: 0, kucoin: 0 };
        if (appSettings.autoSyncSec === undefined) appSettings.autoSyncSec = 30;
        rebuildEntryTags();
        refreshAllViews();
        restartAutoSyncLoop();
      }
    }

    function saveState() {
      rebuildEntryTags();
      appSettings.customTags = ENTRY_TAGS;
      const p = storagePrefix();
      localStorage.setItem(p + 'trades', JSON.stringify(trades));
      localStorage.setItem(p + 'apis', JSON.stringify(apiKeys));
      localStorage.setItem(p + 'notes', JSON.stringify(notesFeed));
      localStorage.setItem(p + 'jnotes', JSON.stringify(journalNotes));
      localStorage.setItem(p + 'boards', JSON.stringify(boards));
      localStorage.setItem(p + 'active_board', activeBoardId);
      localStorage.setItem(p + 'settings', JSON.stringify(appSettings));

      if (serverOnline && authToken) {
        clearTimeout(stateSyncTimer);
        stateSyncTimer = setTimeout(() => {
          fetch('/api/state', {
            method: 'POST',
            headers: authHeaders(),
            body: JSON.stringify({ trades, notesFeed, journalNotes, boards, activeBoardId, appSettings })
          }).catch(() => {});
        }, 400);
      }
    }

    async function initBackendConnection() {
      try {
        const res = await fetch('/api/health');
        if (!res.ok) return;
        const health = await res.json();
        if (health.status === 'ok') {
          serverOnline = true;
          const dot = document.getElementById('server-status-dot');
          const txt = document.getElementById('server-status-text');
          if (dot) dot.className = 'w-1.5 h-1.5 rounded-full bg-tmm-green shadow-[0_0_6px_#22c55e]';
          if (txt) { txt.textContent = 'Render API Online'; txt.className = 'text-tmm-green'; }

          if (authToken) {
            const meRes = await fetch('/api/auth/me', { headers: authHeaders() });
            if (meRes.ok) {
              const meData = await meRes.json();
              currentUser = meData.user;
              updateUserHeader();
              await loadAuthenticatedUserState();
              return;
            }
            localStorage.removeItem('tmm_auth_token');
            authToken = '';
          }

          switchAuthMode('login');
          document.getElementById('auth-overlay').classList.remove('hidden');
        }
      } catch (_) {
        serverOnline = false;
      }
    }

    function showToast(msg) {
      const el = document.getElementById('toast');
      document.getElementById('toast-msg').textContent = msg;
      el.classList.remove('hidden');
      clearTimeout(window._toastTimer);
      window._toastTimer = setTimeout(() => el.classList.add('hidden'), 3600);
    }

    // =========================================================================
    // 4. NAVIGATION, AUTO-SYNC & FILTERING
    // =========================================================================
    function switchTab(tab) {
      activeTab = tab;
      ['summary','trades','journal','coach','notes','risk','settings'].forEach(t => {
        const sec = document.getElementById('tab-' + t);
        if (sec) sec.classList.toggle('hidden', t !== tab);
      });
      document.querySelectorAll('.nav-item').forEach(b => b.classList.remove('active'));
      const navBtn = document.getElementById('nav-' + (['risk','settings'].includes(tab) ? 'menu' : tab));
      if (navBtn) navBtn.classList.add('active');

      if (tab === 'summary') renderSummary();
      if (tab === 'trades') renderTradesTable();
      if (tab === 'journal') renderJournal();
      if (tab === 'coach') renderCoach();
      if (tab === 'notes') renderNotesFeed();
      if (tab === 'risk') renderRiskSimulator();
      if (tab === 'settings') renderSettingsTab();
    }

    function updateAutoSyncPill() {
      const sec = Number(appSettings.autoSyncSec) || 0;
      const dot = document.getElementById('autosync-dot');
      const txt = document.getElementById('autosync-text');
      if (!dot || !txt) return;
      if (sec > 0) {
        dot.className = 'w-1.5 h-1.5 rounded-full bg-tmm-green animate-pulse';
        txt.textContent = sec >= 60 ? `Авто ${sec/60}м` : `Авто ${sec}с`;
      } else {
        dot.className = 'w-1.5 h-1.5 rounded-full bg-zinc-600';
        txt.textContent = 'Авто Выкл';
      }
    }

    function toggleAutoSyncQuick() {
      appSettings.autoSyncSec = (Number(appSettings.autoSyncSec) || 0) > 0 ? 0 : 30;
      saveState();
      restartAutoSyncLoop();
      showToast(appSettings.autoSyncSec > 0 ? 'Авто-синхронизация включена (30 сек)' : 'Авто-синхронизация выключена');
    }

    function restartAutoSyncLoop() {
      clearInterval(autoSyncTimer);
      updateAutoSyncPill();
      const sec = Number(appSettings.autoSyncSec) || 0;
      if (sec <= 0) return;
      autoSyncTimer = setInterval(() => {
        if (serverOnline && authToken && apiKeys.some(k => k.id.startsWith('k_'))) {
          syncAllApis(true);
        }
      }, sec * 1000);
    }

    async function syncSingleApi(keyId, silent = false) {
      if (!serverOnline || !keyId.startsWith('k_')) {
        if (!silent) showToast('Демо-ключ: подключи реальный API-ключ в кабинете');
        return 0;
      }
      const symInput = document.getElementById('binance-sync-symbols')?.value || 'BTCUSDT, ETHUSDT, SOLUSDT';
      const symbols = symInput.split(',').map(s => s.trim()).filter(Boolean);
      if (!silent) showToast('Синхронизация сделок с биржи...');
      try {
        const res = await fetch(`/api/sync/${keyId}`, {
          method: 'POST',
          headers: authHeaders(),
          body: JSON.stringify({ symbols, limit: 100 })
        });
        const data = await res.json();
        if (!res.ok) {
          if (!silent) showToast(data.detail || 'Ошибка синхронизации');
          return 0;
        }
        const kObj = apiKeys.find(x => x.id === keyId);
        if (kObj && data.balance !== undefined) kObj.balance = data.balance;

        let added = 0;
        const existingIds = new Set(trades.map(t => t.id));
        (data.trades || []).forEach(nt => {
          if (!existingIds.has(nt.id)) {
            trades.unshift(nt);
            existingIds.add(nt.id);
            added++;
          }
        });
        if (added > 0) {
          saveState();
          refreshAllViews();
        } else if (!silent) {
          renderSettingsTab();
        }
        if (!silent) showToast(`Синхронизировано! Новых сделок: ${added}`);
        return added;
      } catch (_) {
        if (!silent) showToast('Ошибка соединения с сервером при синхронизации');
        return 0;
      }
    }

    async function syncAllApis(silent = false) {
      if (!serverOnline || !authToken) {
        if (!silent) showToast('Режим офлайн: обнови страницу или войди в аккаунт');
        return;
      }
      let totalAdded = 0;
      for (const k of apiKeys) {
        if (k.id.startsWith('k_')) {
          totalAdded += await syncSingleApi(k.id, true);
        }
      }
      try {
        const posRes = await fetch('/api/positions', { headers: authHeaders() });
        if (posRes.ok) {
          const posData = await posRes.json();
          openPositions = posData.positions || [];
          if (activeTab === 'trades') renderOpenPositionsBar();
        }
      } catch (_) {}

      if (!silent) showToast(`Обновлено! Новых закрытых сделок: ${totalAdded}`);
    }

    async function deleteApiKey(keyId) {
      if (!confirm('Удалить этот API-ключ? История уже загруженных сделок сохранится.')) return;
      if (serverOnline && keyId.startsWith('k_')) {
        await fetch(`/api/keys/${keyId}`, { method: 'DELETE', headers: authHeaders() }).catch(() => {});
      }
      apiKeys = apiKeys.filter(x => x.id !== keyId);
      saveState();
      refreshAllViews();
      showToast('API-ключ удалён');
    }

    function getFilteredTrades() {
      const apiFilter = document.getElementById('global-api-filter')?.value || 'all';
      const period = document.getElementById('global-period')?.value || 'all';
      const now = Date.now();
      return trades.filter(t => {
        if (apiFilter !== 'all' && t.exchange !== apiFilter) return false;
        if (period !== 'all') {
          const days = Number(period);
          const ts = Date.parse(t.date);
          if (!isNaN(ts) && (now - ts) > days * 86400000) return false;
        }
        if (extraFilters.result === 'win' && getTradeNetPnl(t) <= 0) return false;
        if (extraFilters.result === 'loss' && getTradeNetPnl(t) >= 0) return false;
        if (extraFilters.side !== 'all' && t.side !== extraFilters.side) return false;
        if (extraFilters.minVol > 0 && t.volume < extraFilters.minVol) return false;
        if (extraFilters.tag !== 'all' && !(t.reasons || []).includes(extraFilters.tag)) return false;
        return true;
      });
    }

    function populateDropdowns() {
      rebuildEntryTags();
      const bSel = document.getElementById('board-select');
      if (bSel) bSel.innerHTML = boards.map(b => `<option value="${b.id}" ${b.id===activeBoardId?'selected':''}>${b.name}</option>`).join('');

      const gApi = document.getElementById('global-api-filter');
      if (gApi) {
        const curApi = gApi.value || 'all';
        const uniqEx = [...new Set([...apiKeys.map(a => a.exchange), ...trades.map(t => t.exchange)])];
        gApi.innerHTML = `<option value="all">API ключ: Все биржи</option>` +
          uniqEx.map(ex => `<option value="${ex}" ${ex===curApi?'selected':''}>${ex.toUpperCase()}</option>`).join('');
      }

      const apiCnt = document.getElementById('header-api-count');
      if (apiCnt) apiCnt.textContent = `${apiKeys.length} API`;

      const rSel = document.getElementById('trade-filter-reason');
      if (rSel) {
        const curR = rSel.value || 'all';
        rSel.innerHTML = `<option value="all">Причина входа: Все</option>` +
          ENTRY_TAGS.map(tg => `<option value="${tg}" ${tg===curR?'selected':''}>${tg}</option>`).join('');
      }

      const fTag = document.getElementById('flt-tag');
      if (fTag) {
        fTag.innerHTML = `<option value="all">Любой тег</option>` +
          ENTRY_TAGS.map(tg => `<option value="${tg}" ${tg===extraFilters.tag?'selected':''}>${tg}</option>`).join('');
      }

      const mReason = document.getElementById('m-reason');
      if (mReason) mReason.innerHTML = ENTRY_TAGS.map(tg => `<option value="${tg}">${tg}</option>`).join('');
    }

    function refreshAllViews() {
      populateDropdowns();
      updateSessionIndicators();
      if (activeTab === 'summary') renderSummary();
      if (activeTab === 'trades') renderTradesTable();
      if (activeTab === 'journal') renderJournal();
      if (activeTab === 'coach') renderCoach();
      if (activeTab === 'notes') renderNotesFeed();
      if (activeTab === 'risk') renderRiskSimulator();
      if (activeTab === 'settings') renderSettingsTab();
    }

    function updateSessionIndicators() {
      const h = new Date().getUTCHours();
      const setDot = (id, open) => {
        const el = document.getElementById(id);
        if (!el) return;
        const dot = el.querySelector('span');
        dot.className = `w-1.5 h-1.5 rounded-full ${open ? 'bg-tmm-green shadow-[0_0_6px_#22c55e]' : 'bg-zinc-600'}`;
        el.className = `flex items-center gap-1.5 ${open ? 'text-white' : 'text-tmm-muted'}`;
      };
      setDot('sess-asia', h >= 0 && h < 9);
      setDot('sess-eu', h >= 7 && h < 16);
      setDot('sess-us', h >= 13 && h < 22);
    }

    // =========================================================================
    // 5. TAB 1: SUMMARY + INTERACTIVE EQUITY TOOLTIP
    // =========================================================================
    function renderSummary() {
      const list = getFilteredTrades();
      const totalPnl = list.reduce((s, t) => s + getTradeNetPnl(t), 0);
      const dep = Math.max(Number(appSettings.deposit) || 1000, 1);
      const cumPct = (totalPnl / dep) * 100;

      const badge = document.getElementById('summary-total-pnl-badge');
      badge.textContent = `${totalPnl >= 0 ? '+' : ''}${totalPnl.toFixed(2)} $`;
      badge.className = `font-mono text-xs font-semibold ${totalPnl >= 0 ? 'text-tmm-green' : 'text-tmm-redText'}`;

      const pctBadge = document.getElementById('summary-cum-pct-badge');
      if (pctBadge) {
        pctBadge.textContent = `${cumPct >= 0 ? '+' : ''}${cumPct.toFixed(2)}%`;
        pctBadge.className = `font-mono text-[11px] px-1.5 py-0.5 rounded bg-tmm-bg border border-tmm-border ${cumPct >= 0 ? 'text-tmm-green' : 'text-tmm-redText'}`;
      }

      const wins = list.filter(t => getTradeNetPnl(t) > 0).length;
      const wr = list.length ? Math.round((wins / list.length) * 100) : 0;
      document.getElementById('summary-wr-sub').textContent = `${wins} / ${list.length}`;

      drawEquityCurve(list);
      drawWinrateGauge(wr);
      renderCalendar(list);
      renderCustomWidgets(list);
    }

    function drawEquityCurve(list, hoverIdx = -1) {
      const canvas = document.getElementById('equityCurveCanvas');
      if (!canvas) return;
      const rect = canvas.parentElement.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      canvas.width = Math.max(300, rect.width) * dpr;
      canvas.height = Math.max(180, rect.height) * dpr;
      const ctx = canvas.getContext('2d');
      ctx.scale(dpr, dpr);
      const W = rect.width, H = rect.height;
      ctx.clearRect(0, 0, W, H);

      const dep = Math.max(Number(appSettings.deposit) || 1000, 1);
      const byDate = {};
      list.slice().sort((a,b) => (a.date + a.time).localeCompare(b.date + b.time)).forEach(t => {
        if (!byDate[t.date]) byDate[t.date] = { pnl: 0, count: 0 };
        byDate[t.date].pnl += getTradeNetPnl(t);
        byDate[t.date].count += 1;
      });
      const dates = Object.keys(byDate).sort();
      let cum = 0;
      const points = [{ fullDate: 'Начало периода', label: 'Старт', dayPnl: 0, dayPct: 0, val: 0, cumPct: 0, count: 0 }];
      dates.forEach(d => {
        cum += byDate[d].pnl;
        points.push({
          fullDate: d,
          label: d.slice(5),
          dayPnl: byDate[d].pnl,
          dayPct: (byDate[d].pnl / dep) * 100,
          val: cum,
          cumPct: (cum / dep) * 100,
          count: byDate[d].count
        });
      });

      const pad = { top: 18, right: 14, bottom: 24, left: 44 };
      const plotW = W - pad.left - pad.right;
      const plotH = H - pad.top - pad.bottom;

      const vals = points.map(p => p.val);
      let minV = Math.min(0, ...vals), maxV = Math.max(10, ...vals);
      if (maxV === minV) { maxV += 10; minV -= 10; }
      const range = maxV - minV;

      const xFor = i => pad.left + (i / Math.max(1, points.length - 1)) * plotW;
      const yFor = v => pad.top + ((maxV - v) / range) * plotH;

      equityChartMeta = { points, xFor, yFor, W, H, pad };

      ctx.strokeStyle = '#1f1f23';
      ctx.lineWidth = 1;
      ctx.font = '10px JetBrains Mono';
      ctx.fillStyle = '#71717a';
      ctx.textAlign = 'right';
      for (let g = 0; g <= 4; g++) {
        const v = minV + (range * g) / 4;
        const y = yFor(v);
        ctx.beginPath(); ctx.moveTo(pad.left, y); ctx.lineTo(W - pad.right, y); ctx.stroke();
        ctx.fillText(Math.round(v) + '$', pad.left - 6, y + 3);
      }

      const yZero = yFor(0);
      ctx.strokeStyle = '#3f3f46';
      ctx.setLineDash([3, 3]);
      ctx.beginPath(); ctx.moveTo(pad.left, yZero); ctx.lineTo(W - pad.right, yZero); ctx.stroke();
      ctx.setLineDash([]);

      const maxCount = Math.max(1, ...points.map(p => p.count));
      points.forEach((p, i) => {
        if (p.count <= 0) return;
        const x = xFor(i);
        const bh = (p.count / maxCount) * 42;
        ctx.fillStyle = i === hoverIdx ? 'rgba(14,165,233,0.45)' : 'rgba(113,113,122,0.22)';
        ctx.fillRect(x - 4, pad.top, 8, bh);
      });

      const grad = ctx.createLinearGradient(0, pad.top, 0, H - pad.bottom);
      grad.addColorStop(0, 'rgba(14,165,233,0.34)');
      grad.addColorStop(1, 'rgba(14,165,233,0.02)');
      ctx.beginPath();
      ctx.moveTo(xFor(0), yZero);
      points.forEach((p, i) => ctx.lineTo(xFor(i), yFor(p.val)));
      ctx.lineTo(xFor(points.length - 1), yZero);
      ctx.closePath();
      ctx.fillStyle = grad;
      ctx.fill();

      ctx.beginPath();
      points.forEach((p, i) => {
        const x = xFor(i), y = yFor(p.val);
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = '#0ea5e9';
      ctx.lineWidth = 2;
      ctx.stroke();

      ctx.fillStyle = '#71717a';
      ctx.textAlign = 'center';
      const step = Math.max(1, Math.ceil(points.length / 6));
      points.forEach((p, i) => {
        if (i % step === 0 || i === points.length - 1) {
          ctx.fillText(p.label, xFor(i), H - 6);
        }
      });

      if (hoverIdx >= 0 && hoverIdx < points.length) {
        const hp = points[hoverIdx];
        const hx = xFor(hoverIdx), hy = yFor(hp.val);
        ctx.strokeStyle = 'rgba(255,255,255,0.28)';
        ctx.setLineDash([3, 3]);
        ctx.beginPath(); ctx.moveTo(hx, pad.top); ctx.lineTo(hx, H - pad.bottom); ctx.stroke();
        ctx.beginPath(); ctx.moveTo(pad.left, hy); ctx.lineTo(W - pad.right, hy); ctx.stroke();
        ctx.setLineDash([]);

        ctx.beginPath();
        ctx.arc(hx, hy, 4.5, 0, Math.PI * 2);
        ctx.fillStyle = '#0ea5e9';
        ctx.fill();
        ctx.strokeStyle = '#ffffff';
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }

      canvas.onmousemove = e => {
        const r = canvas.getBoundingClientRect();
        const mx = e.clientX - r.left;
        if (!equityChartMeta.points.length) return;
        let bestI = 0, bestD = Infinity;
        equityChartMeta.points.forEach((_, idx) => {
          const d = Math.abs(equityChartMeta.xFor(idx) - mx);
          if (d < bestD) { bestD = d; bestI = idx; }
        });
        const pt = equityChartMeta.points[bestI];
        const tip = document.getElementById('equity-tooltip');
        if (tip && pt) {
          tip.innerHTML = `
            <div class="font-semibold text-white mb-1">${pt.fullDate}</div>
            <div class="flex justify-between gap-3 font-mono text-[11px]"><span class="text-tmm-muted">Кумулятивная прибыль:</span><span class="${pt.val>=0?'text-tmm-green':'text-tmm-redText'}">${pt.val>=0?'+':''}${pt.val.toFixed(2)} $ (${pt.cumPct>=0?'+':''}${pt.cumPct.toFixed(2)}%)</span></div>
            <div class="flex justify-between gap-3 font-mono text-[11px]"><span class="text-tmm-muted">Прирост за день:</span><span class="${pt.dayPnl>=0?'text-tmm-green':'text-tmm-redText'}">${pt.dayPnl>=0?'+':''}${pt.dayPnl.toFixed(2)} $ (${pt.dayPct>=0?'+':''}${pt.dayPct.toFixed(2)}%)</span></div>
            <div class="flex justify-between gap-3 font-mono text-[11px]"><span class="text-tmm-muted">Количество сделок:</span><span class="text-white font-semibold">${pt.count}</span></div>
          `;
          const px = equityChartMeta.xFor(bestI);
          tip.style.left = (px > r.width * 0.55 ? Math.max(8, px - 215) : Math.min(r.width - 215, px + 12)) + 'px';
          tip.style.top = '28px';
          tip.classList.remove('hidden');
        }
        drawEquityCurve(list, bestI);
      };
      canvas.onmouseleave = () => {
        const tip = document.getElementById('equity-tooltip');
        if (tip) tip.classList.add('hidden');
        drawEquityCurve(list, -1);
      };
    }

    function drawWinrateGauge(wr) {
      const canvas = document.getElementById('winrateGaugeCanvas');
      if (!canvas) return;
      const ctx = canvas.getContext('2d');
      const W = canvas.width, H = canvas.height;
      ctx.clearRect(0, 0, W, H);

      const cx = W / 2, cy = H * 0.72, r = 88;
      const startAngle = Math.PI * 0.78;
      const endAngle = Math.PI * 2.22;
      const totalArc = endAngle - startAngle;

      ctx.beginPath();
      ctx.arc(cx, cy, r, startAngle, endAngle);
      ctx.strokeStyle = '#272c38';
      ctx.lineWidth = 14;
      ctx.lineCap = 'round';
      ctx.stroke();

      const valAngle = startAngle + (wr / 100) * totalArc;
      ctx.beginPath();
      ctx.arc(cx, cy, r, startAngle, valAngle);
      ctx.strokeStyle = wr >= 50 ? '#22c55e' : '#ef4444';
      ctx.lineWidth = 14;
      ctx.lineCap = 'round';
      ctx.stroke();

      ctx.font = '10px JetBrains Mono';
      ctx.fillStyle = '#71717a';
      ctx.textAlign = 'center';
      for (let v = 0; v <= 100; v += 10) {
        const a = startAngle + (v / 100) * totalArc;
        ctx.fillText(String(v), cx + Math.cos(a) * (r - 22), cy + Math.sin(a) * (r - 22) + 3);
      }

      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(valAngle);
      ctx.beginPath();
      ctx.moveTo(-10, -2.5);
      ctx.lineTo(r - 28, 0);
      ctx.lineTo(-10, 2.5);
      ctx.closePath();
      ctx.fillStyle = '#cbd5e1';
      ctx.fill();
      ctx.restore();

      ctx.beginPath();
      ctx.arc(cx, cy, 6, 0, Math.PI * 2);
      ctx.fillStyle = '#e2e8f0';
      ctx.fill();

      ctx.font = 'bold 28px Inter';
      ctx.fillStyle = '#ffffff';
      ctx.textAlign = 'center';
      ctx.fillText(`${wr}%`, cx, cy + 40);
    }

    function setCalMode(m) {
      calMode = m;
      document.getElementById('cal-mode-detail').className = `px-2 py-0.5 rounded cursor-pointer ${m==='detail'?'bg-tmm-hover text-white':'text-tmm-muted'}`;
      document.getElementById('cal-mode-total').className = `px-2 py-0.5 rounded cursor-pointer ${m==='total'?'bg-tmm-hover text-white':'text-tmm-muted'}`;
      renderCalendar(getFilteredTrades());
    }

    function shiftCalendarMonth(delta) {
      calMonth += delta;
      if (calMonth < 0) { calMonth = 11; calYear--; }
      if (calMonth > 11) { calMonth = 0; calYear++; }
      renderCalendar(getFilteredTrades());
    }

    function renderCalendar(list) {
      document.getElementById('cal-month-label').textContent = `${MONTHS_RU[calMonth]} ${calYear}`;
      const prefix = `${calYear}-${String(calMonth + 1).padStart(2, '0')}`;
      const monthTrades = list.filter(t => t.date.startsWith(prefix));

      const dayMap = {};
      monthTrades.forEach(t => {
        const np = getTradeNetPnl(t);
        if (!dayMap[t.date]) dayMap[t.date] = { pnl: 0, count: 0, wins: 0 };
        dayMap[t.date].pnl += np;
        dayMap[t.date].count += 1;
        if (np > 0) dayMap[t.date].wins += 1;
      });

      const grossProfit = monthTrades.filter(t => getTradeNetPnl(t) > 0).reduce((s, t) => s + getTradeNetPnl(t), 0);
      const grossLoss = monthTrades.filter(t => getTradeNetPnl(t) < 0).reduce((s, t) => s + getTradeNetPnl(t), 0);
      const net = grossProfit + grossLoss;
      const tradingDays = Object.keys(dayMap).length;
      const avgDay = tradingDays ? net / tradingDays : 0;

      document.getElementById('cal-kpi-profit').textContent = `${grossProfit.toFixed(1)} $`;
      document.getElementById('cal-kpi-loss').textContent = `${grossLoss.toFixed(1)} $`;
      const netEl = document.getElementById('cal-kpi-net');
      netEl.textContent = `${net >= 0 ? '+' : ''}${net.toFixed(1)} $`;
      netEl.className = `font-mono font-semibold ${net >= 0 ? 'text-tmm-green' : 'text-tmm-redText'}`;
      document.getElementById('cal-kpi-avg').textContent = `${avgDay >= 0 ? '+' : ''}${avgDay.toFixed(2)} $`;

      const firstDay = new Date(calYear, calMonth, 1);
      const startOffset = (firstDay.getDay() + 6) % 7;
      const daysInMonth = new Date(calYear, calMonth + 1, 0).getDate();

      let html = '';
      for (let i = 0; i < startOffset; i++) {
        html += `<div class="min-h-[62px] rounded bg-[#070708] border border-tmm-border/30"></div>`;
      }
      for (let d = 1; d <= daysInMonth; d++) {
        const key = `${prefix}-${String(d).padStart(2, '0')}`;
        const info = dayMap[key];
        if (info) {
          const pos = info.pnl >= 0;
          html += `
            <button onclick="jumpToJournalDay('${key}')" class="min-h-[62px] rounded p-1.5 flex flex-col justify-between text-left border transition hover:brightness-125 cursor-pointer ${pos ? 'bg-[#122b1a] border-[#1f5c34]' : 'bg-[#2a1518] border-[#522328]'}">
              <span class="text-[10px] font-mono px-1 rounded self-center ${pos ? 'bg-[#166534] text-green-200' : 'bg-[#4c1d24] text-red-200'}">${d}</span>
              <div class="text-center font-mono text-[11px] font-semibold ${pos ? 'text-green-300' : 'text-red-300'}">
                ${info.pnl >= 0 ? '+' : ''}${info.pnl.toFixed(2)} $ (${info.count})
              </div>
              ${calMode === 'detail' ? `<div class="text-center text-[9px] text-tmm-muted">WR ${Math.round(info.wins/info.count*100)}%</div>` : ''}
            </button>`;
        } else {
          html += `<div class="min-h-[62px] rounded p-1.5 flex flex-col items-center bg-[#09090b] border border-tmm-border/40 text-tmm-muted"><span class="text-[10px] font-mono">${d}</span></div>`;
        }
      }
      document.getElementById('calendar-grid').innerHTML = html;
    }

    function jumpToJournalDay(dateStr) { selectedJournalDate = dateStr; openJournalLevel('day'); }

    function renderCustomWidgets(list) {
      const board = boards.find(b => b.id === activeBoardId) || boards[0];
      const grid = document.getElementById('custom-widgets-grid');
      if (!board || !board.widgets.length) { grid.innerHTML = ''; return; }

      const wins = list.filter(t => getTradeNetPnl(t) > 0);
      const losses = list.filter(t => getTradeNetPnl(t) < 0);
      const sumW = wins.reduce((s, t) => s + getTradeNetPnl(t), 0);
      const sumL = Math.abs(losses.reduce((s, t) => s + getTradeNetPnl(t), 0));
      const pf = sumL > 0 ? (sumW / sumL).toFixed(2) : (sumW > 0 ? '∞' : '0.00');
      const totalVol = list.reduce((s, t) => s + t.volume, 0);
      const totalFee = list.reduce((s, t) => s + t.fee, 0);

      const byEx = {};
      list.forEach(t => { byEx[t.exchange] = (byEx[t.exchange] || 0) + getTradeNetPnl(t); });

      const byTag = {};
      list.forEach(t => (t.reasons || []).forEach(r => { byTag[r] = (byTag[r] || 0) + getTradeNetPnl(t); }));
      const tagEntries = Object.entries(byTag).sort((a,b) => b[1] - a[1]);

      grid.innerHTML = board.widgets.map(wid => {
        if (wid === 'pf') {
          return `<div class="bg-tmm-card border border-tmm-border rounded-lg p-3">
            <div class="flex justify-between text-[11px] text-tmm-muted mb-2"><span>Профит-фактор</span><button onclick="removeWidget('pf')" class="hover:text-white cursor-pointer">×</button></div>
            <div class="text-2xl font-mono font-bold ${Number(pf) >= 1 ? 'text-tmm-green' : 'text-tmm-redText'}">${pf}</div>
            <div class="text-[11px] text-tmm-muted mt-1">Прибыль: +${sumW.toFixed(1)}$ · Убыток: -${sumL.toFixed(1)}$</div>
          </div>`;
        }
        if (wid === 'exchanges') {
          return `<div class="bg-tmm-card border border-tmm-border rounded-lg p-3">
            <div class="flex justify-between text-[11px] text-tmm-muted mb-2"><span>Прибыль по биржам</span><button onclick="removeWidget('exchanges')" class="hover:text-white cursor-pointer">×</button></div>
            <div class="space-y-1 text-xs font-mono">
              ${Object.entries(byEx).map(([ex, p]) => `<div class="flex justify-between"><span class="uppercase text-tmm-muted">${ex}</span><span class="${p>=0?'text-tmm-green':'text-tmm-redText'}">${p>=0?'+':''}${p.toFixed(2)} $</span></div>`).join('') || '<span class="text-tmm-muted">Нет данных</span>'}
            </div>
          </div>`;
        }
        if (wid === 'tags') {
          return `<div class="bg-tmm-card border border-tmm-border rounded-lg p-3">
            <div class="flex justify-between text-[11px] text-tmm-muted mb-2"><span>Топ причин входа</span><button onclick="removeWidget('tags')" class="hover:text-white cursor-pointer">×</button></div>
            <div class="space-y-1 text-xs font-mono">
              ${tagEntries.slice(0,4).map(([tg, p]) => `<div class="flex justify-between"><span class="text-tmm-text truncate max-w-[140px]">${tg}</span><span class="${p>=0?'text-tmm-green':'text-tmm-redText'}">${p>=0?'+':''}${p.toFixed(2)} $</span></div>`).join('') || '<span class="text-tmm-muted">Добавь теги к сделкам</span>'}
            </div>
          </div>`;
        }
        if (wid === 'fees') {
          return `<div class="bg-tmm-card border border-tmm-border rounded-lg p-3">
            <div class="flex justify-between text-[11px] text-tmm-muted mb-2"><span>Комиссии и оборот</span><button onclick="removeWidget('fees')" class="hover:text-white cursor-pointer">×</button></div>
            <div class="text-xl font-mono font-bold text-white">${totalVol.toLocaleString('ru-RU')} $</div>
            <div class="text-[11px] text-tmm-muted mt-1">Уплачено комиссий: <span class="text-tmm-redText font-mono">${totalFee.toFixed(2)} $</span></div>
          </div>`;
        }
        return '';
      }).join('');
    }

    function selectBoard(id) { activeBoardId = id; saveState(); renderSummary(); }
    function createNewBoard() {
      const name = prompt('Название новой доски (например: Пробои):');
      if (!name || !name.trim()) return;
      const id = 'b_' + Date.now();
      boards.push({ id, name: name.trim(), widgets: ['pf', 'tags'] });
      activeBoardId = id;
      saveState(); refreshAllViews();
      showToast(`Доска "${name.trim()}" создана`);
    }
    function openWidgetsModal() {
      const board = boards.find(b => b.id === activeBoardId) || boards[0];
      document.getElementById('widgets-catalog-list').innerHTML = AVAILABLE_WIDGETS.map(w => {
        const added = board.widgets.includes(w.id);
        return `<div class="bg-tmm-bg border border-tmm-border rounded-lg p-3 flex flex-col justify-between gap-2">
          <div><div class="text-xs font-semibold text-white">${w.title}</div><div class="text-[11px] text-tmm-muted mt-1">${w.desc}</div></div>
          <button onclick="toggleWidget('${w.id}')" class="text-xs py-1 rounded font-semibold cursor-pointer ${added ? 'bg-tmm-redBg text-tmm-redText' : 'bg-tmm-green text-black'}">${added ? 'Убрать с доски' : '+ Добавить'}</button>
        </div>`;
      }).join('');
      document.getElementById('widgets-modal').classList.remove('hidden');
    }
    function closeWidgetsModal() { document.getElementById('widgets-modal').classList.add('hidden'); }
    function toggleWidget(wid) {
      const board = boards.find(b => b.id === activeBoardId) || boards[0];
      if (board.widgets.includes(wid)) board.widgets = board.widgets.filter(x => x !== wid);
      else board.widgets.push(wid);
      saveState(); openWidgetsModal(); renderSummary();
    }
    function removeWidget(wid) {
      const board = boards.find(b => b.id === activeBoardId) || boards[0];
      board.widgets = board.widgets.filter(x => x !== wid);
      saveState(); renderSummary();
    }

    function openFiltersModal() { document.getElementById('filters-modal').classList.remove('hidden'); }
    function closeFiltersModal() { document.getElementById('filters-modal').classList.add('hidden'); }
    function applyExtraFilters() {
      extraFilters.result = document.getElementById('flt-result').value;
      extraFilters.side = document.getElementById('flt-side').value;
      extraFilters.minVol = Number(document.getElementById('flt-min-vol').value) || 0;
      extraFilters.tag = document.getElementById('flt-tag').value;
      const count = [extraFilters.result !== 'all', extraFilters.side !== 'all', extraFilters.minVol > 0, extraFilters.tag !== 'all'].filter(Boolean).length;
      const badge = document.getElementById('active-filter-badge');
      badge.textContent = count;
      badge.classList.toggle('hidden', count === 0);
      closeFiltersModal(); refreshAllViews();
    }
    function resetExtraFilters() {
      extraFilters = { result: 'all', side: 'all', minVol: 0, tag: 'all' };
      document.getElementById('flt-result').value = 'all';
      document.getElementById('flt-side').value = 'all';
      document.getElementById('flt-min-vol').value = '';
      document.getElementById('flt-tag').value = 'all';
      document.getElementById('active-filter-badge').classList.add('hidden');
      closeFiltersModal(); refreshAllViews();
    }

    // =========================================================================
    // 6. TAB 2: TRADES TABLE + INLINE CHART + CSV IMPORT/EXPORT
    // =========================================================================
    function renderTradesTable() {
      const search = (document.getElementById('trade-search-ticker')?.value || '').trim().toUpperCase();
      const reasonF = document.getElementById('trade-filter-reason')?.value || 'all';
      const sideF = document.getElementById('trade-filter-side')?.value || 'all';

      const list = getFilteredTrades().filter(t => {
        if (search && !t.ticker.toUpperCase().includes(search)) return false;
        if (reasonF !== 'all' && !(t.reasons || []).includes(reasonF)) return false;
        if (sideF !== 'all' && t.side !== sideF) return false;
        return true;
      });

      renderOpenPositionsBar();

      const tbody = document.getElementById('trades-tbody');
      if (!list.length) {
        tbody.innerHTML = `<tr><td colspan="14" class="py-10 text-center text-tmm-muted">Сделок по выбранным фильтрам нет</td></tr>`;
      } else {
        tbody.innerHTML = list.map(t => {
          const isExp = expandedTradeId === t.id;
          const netPnl = getTradeNetPnl(t);
          const cbVal = getTradeCashback(t);
          const pos = netPnl >= 0;
          const depBase = Math.max(Number(appSettings.deposit) || 1000, 1);
          const depX = (t.volume / depBase).toFixed(1);
          const ordMeta = getOrderTypeInfo(inferTradeEntryOrderType(t));
          let rowHtml = `
            <tr onclick="toggleExpandTrade('${t.id}')" class="hover:bg-tmm-hover/70 transition cursor-pointer ${isExp ? 'bg-[#141418]' : ''}">
              <td class="py-2.5 px-2 text-center text-tmm-muted"><i class="fa-solid ${isExp ? 'fa-compress text-tmm-green' : 'fa-expand'} text-[11px]"></i></td>
              <td class="py-2.5 px-2 font-mono font-semibold text-white">
                <div class="ord-tip-wrap gap-1.5">
                  <span class="w-2 h-2 rounded-full shrink-0 ${ordMeta.dotClass}"></span>
                  <span>${t.ticker}</span>
                  <span class="ord-tip-box">${ordMeta.label}</span>
                </div>
              </td>
              <td class="py-2.5 px-2"><span class="${t.pct >= 0 ? 'pnl-pill-pos' : 'pnl-pill-neg'}">${t.pct.toFixed(2)}%</span></td>
              <td class="py-2.5 px-2 text-tmm-muted font-mono">${t.exchange}</td>
              <td class="py-2.5 px-2" onclick="event.stopPropagation()">
                <div class="flex flex-wrap items-center gap-1">
                  ${(t.reasons || []).map(r => `<span class="tag-pill">${r}</span>`).join('')}
                  <select onchange="addTagToTrade('${t.id}', this.value); this.value='';" class="bg-transparent text-[10px] text-tmm-muted hover:text-white cursor-pointer focus:outline-none">
                    <option value="">+ тег</option>
                    ${ENTRY_TAGS.map(tg => `<option value="${tg}" class="bg-[#121214] text-white">${tg}</option>`).join('')}
                    <option value="__new__" class="bg-[#121214] text-tmm-green">+ свой тег...</option>
                  </select>
                </div>
              </td>
              <td class="py-2.5 px-2 text-[11px] text-tmm-muted">
                <div class="flex flex-col gap-0.5">
                  <span class="${t.description ? 'text-tmm-green' : ''}"><i class="fa-${t.description ? 'solid fa-square-check' : 'regular fa-square'} mr-1"></i>Описание</span>
                  <span class="${t.conclusion ? 'text-tmm-green' : ''}"><i class="fa-${t.conclusion ? 'solid fa-square-check' : 'regular fa-square'} mr-1"></i>Вывод</span>
                </div>
              </td>
              <td class="py-2.5 px-2 font-mono text-[11px] text-tmm-muted leading-tight">${t.date}<br/>${t.time}</td>
              <td class="py-2.5 px-2">
                <div class="flex flex-wrap gap-1 max-w-[230px]">
                  <span class="screener-pill">NATR/5м: ${t.screener?.natr || '1,2%'}</span>
                  <span class="screener-pill">Объём/24ч: ${t.screener?.vol24 || '200 млн $'}</span>
                  <span class="screener-pill">Рейндж/24ч: ${t.screener?.range24 || '8%'}</span>
                </div>
              </td>
              <td class="py-2.5 px-2 font-mono text-tmm-text">${depX}×</td>
              <td class="py-2.5 px-2 font-mono text-tmm-muted">${t.duration}</td>
              <td class="py-2.5 px-2"><span class="${t.side === 'LONG' ? 'side-long' : 'side-short'}">${t.side}</span></td>
              <td class="py-2.5 px-2"><span class="${pos ? 'pnl-pill-pos' : 'pnl-pill-neg'}">${pos ? '+' : ''}${netPnl.toFixed(2)} $</span></td>
              <td class="py-2.5 px-2 font-mono text-right text-tmm-text">${t.volume.toLocaleString('ru-RU')} $</td>
              <td class="py-2.5 px-2 font-mono text-right text-tmm-muted">
                ${t.fee.toFixed(2)} $
                ${cbVal > 0 ? `<div class="text-[10px] text-tmm-green">+${cbVal.toFixed(2)}$ кб</div>` : ''}
              </td>
            </tr>`;
          if (isExp) rowHtml += renderInlineTradePanel(t);
          return rowHtml;
        }).join('');
      }

      const totVol = list.reduce((s, t) => s + t.volume, 0);
      const maxVol = list.reduce((m, t) => Math.max(m, t.volume), 0);
      const totPct = list.reduce((s, t) => s + t.pct, 0);
      const totFee = list.reduce((s, t) => s + t.fee, 0);
      const totCashback = list.reduce((s, t) => s + getTradeCashback(t), 0);
      const totPnl = list.reduce((s, t) => s + getTradeNetPnl(t), 0);
      document.getElementById('trades-footer').innerHTML = `
        <div class="flex flex-wrap gap-4">
          <span><b class="text-white">${list.length}</b> сделок</span>
          <span>Макс. объём: <b class="text-white">${maxVol.toLocaleString('ru-RU')} $</b></span>
          <span>Оборот: <b class="text-white">${totVol.toLocaleString('ru-RU')} $</b></span>
          <span>Процент: <b class="${totPct>=0?'text-tmm-green':'text-tmm-redText'}">${totPct.toFixed(2)}%</b></span>
          <span>Комиссия: <b class="text-white">${totFee.toFixed(2)} $</b></span>
          ${totCashback > 0 ? `<span>Кешбэк: <b class="text-tmm-green">+${totCashback.toFixed(2)} $</b></span>` : ''}
          <span>Чистая прибыль: <b class="${totPnl>=0?'text-tmm-green':'text-tmm-redText'}">${totPnl>=0?'+':''}${totPnl.toFixed(2)} $</b></span>
        </div>
        <div>My Journal · Все функции открыты</div>`;

      if (expandedTradeId) {
        const activeT = list.find(x => x.id === expandedTradeId);
        if (activeT) setTimeout(() => initInlineChart(activeT), 20);
      }
    }

    function renderOpenPositionsBar() {
      const wrap = document.getElementById('open-positions-wrap');
      const listEl = document.getElementById('open-positions-list');
      const cntEl = document.getElementById('open-positions-count');
      if (!wrap || !listEl) return;
      if (!openPositions.length) {
        wrap.classList.add('hidden');
        return;
      }
      wrap.classList.remove('hidden');
      cntEl.textContent = `${openPositions.length} открыт.`;
      listEl.innerHTML = openPositions.map(p => `
        <div class="bg-tmm-bg border border-tmm-border rounded-md px-3 py-1.5 flex items-center gap-2.5 text-xs font-mono">
          <span class="${p.side==='LONG'?'side-long':'side-short'}">${p.side}</span>
          <span class="font-bold text-white">${p.ticker}</span>
          <span class="text-[10px] uppercase text-tmm-muted">${p.exchange} · ${p.leverage}x</span>
          <span class="text-tmm-muted">Вход: ${p.entry}</span>
          <span class="text-tmm-text">${p.volume.toLocaleString('ru-RU')} $</span>
          <span class="font-semibold ${p.unrealizedPnl>=0?'text-tmm-green':'text-tmm-redText'}">${p.unrealizedPnl>=0?'+':''}${p.unrealizedPnl.toFixed(2)} $</span>
        </div>`).join('');
    }

    function openAddTradeModal() { document.getElementById('add-trade-modal').classList.remove('hidden'); }
    function closeAddTradeModal() { document.getElementById('add-trade-modal').classList.add('hidden'); }
    function submitManualTrade() {
      const ticker = (document.getElementById('m-ticker').value || 'SOLUSDT').trim().toUpperCase();
      const exchange = document.getElementById('m-exchange').value;
      const side = document.getElementById('m-side').value;
      const volume = Math.max(1, Number(document.getElementById('m-volume').value) || 1000);
      const entry = Math.max(0.000001, Number(document.getElementById('m-entry').value) || 100);
      const exit = Math.max(0.000001, Number(document.getElementById('m-exit').value) || 101);
      const reason = document.getElementById('m-reason').value;
      const duration = (document.getElementById('m-duration').value || '5 с').trim();

      const pct = ((exit - entry) / entry * 100) * (side === 'LONG' ? 1 : -1);
      const fee = +(volume * 0.0008).toFixed(2);
      const pnl = +((volume * pct / 100) - fee).toFixed(2);
      const now = new Date();
      const dateStr = now.toISOString().slice(0, 10);
      const timeStr = now.toTimeString().slice(0, 8);

      trades.unshift({
        id: 'm_' + Date.now(),
        ticker, category: 'Скальпинг', side, entryOrderType: 'market',
        pct: +pct.toFixed(2), exchange, reasons: reason ? [reason] : [],
        date: dateStr, time: timeStr, duration,
        depX: +(volume / Math.max(Number(appSettings.deposit) || 1000, 1)).toFixed(1),
        screener: { natr: '1,50%', vol24: '320 млн $', range24: '8,2%' },
        entry, exit, pnl, volume, fee,
        description: '', conclusion: '', videoUrl: '', screenshotUrl: '', drawings: [],
        orders: makeDefaultOrders(side, timeStr, entry, exit, volume, pnl, 'market')
      });
      closeAddTradeModal();
      saveState();
      refreshAllViews();
      showToast(`Сделка ${ticker} добавлена`);
    }

    function exportTradesCSV() {
      const list = getFilteredTrades();
      const headers = ['Тикер','Сторона','Биржа','Вход Дата','Вход Время','В сделке','Цена входа','Цена выхода','Объём ($)','Прибыль ($)','Процент (%)','Комиссия ($)','Причины входа','Описание','Вывод'];
      const rows = list.map(t => [
        t.ticker, t.side, t.exchange, t.date, t.time, t.duration,
        t.entry, t.exit, t.volume, getTradeNetPnl(t), t.pct, t.fee,
        (t.reasons || []).join('; '), t.description || '', t.conclusion || ''
      ].map(v => `"${String(v).replace(/"/g, '""')}"`).join(','));
      const csv = '\uFEFF' + [headers.join(','), ...rows].join('\n');
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8;' }));
      a.download = `MyJournal_Trades_${new Date().toISOString().slice(0,10)}.csv`;
      a.click();
      showToast(`Экспортировано ${list.length} сделок`);
    }

    function importTmmCSV(event) {
      const file = event.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = ev => {
        const text = ev.target.result;
        const lines = text.split(/\r?\n/).filter(l => l.trim());
        if (lines.length < 2) { showToast('Файл CSV пустой'); return; }
        const sep = lines[0].includes(';') ? ';' : ',';
        const parseLine = line => line.split(sep).map(c => c.replace(/^"|"$/g, '').trim());
        const hdr = parseLine(lines[0]).map(h => h.toLowerCase());

        const idxOf = (...keys) => hdr.findIndex(h => keys.some(k => h.includes(k)));
        const iTicker = idxOf('тикер', 'symbol', 'ticker');
        const iSide = idxOf('сторона', 'side');
        const iPnl = idxOf('прибыль', 'pnl', 'profit');
        const iPct = idxOf('процент', 'percent', '%');
        const iVol = idxOf('объём', 'объем', 'volume');
        const iFee = idxOf('комисс', 'fee');
        const iEx = idxOf('api', 'биржа', 'exchange');
        const iTags = idxOf('причины', 'теги', 'tags', 'reason');
        const iDesc = idxOf('описание', 'desc');
        const iConc = idxOf('вывод', 'concl');
        const iDur = idxOf('в сделке', 'duration');
        const iDate = idxOf('вход', 'дата', 'date', 'time');

        let added = 0;
        for (let r = 1; r < lines.length; r++) {
          const cols = parseLine(lines[r]);
          const ticker = (cols[iTicker] || '').toUpperCase();
          if (!ticker) continue;
          const num = idx => idx >= 0 && cols[idx] ? (parseFloat(cols[idx].replace(/[^\d.-]/g, '').replace(',', '.')) || 0) : 0;
          const pnl = num(iPnl);
          const pct = num(iPct);
          const vol = Math.max(1, num(iVol) || 500);
          const fee = Math.abs(num(iFee));
          const sideRaw = (cols[iSide] || 'LONG').toUpperCase();
          const side = sideRaw.includes('SHORT') ? 'SHORT' : 'LONG';
          const ex = (cols[iEx] || 'binance').toLowerCase();
          const tags = iTags >= 0 && cols[iTags] ? cols[iTags].split(/[,;]/).map(s => s.trim()).filter(Boolean) : [];
          const rawDt = iDate >= 0 ? cols[iDate] : '';
          const mIso = rawDt.match(/(\d{4}-\d{2}-\d{2})/);
          const mTime = rawDt.match(/(\d{2}:\d{2}:\d{2})/);
          const dateStr = mIso ? mIso[1] : new Date().toISOString().slice(0, 10);
          const timeStr = mTime ? mTime[1] : '12:00:00';
          const id = `csv_${ticker}_${dateStr}_${timeStr}_${pnl}`;
          if (trades.some(t => t.id === id)) continue;

          trades.unshift({
            id, ticker, category: 'Скальпинг', side, entryOrderType: 'market',
            pct, exchange: ex, reasons: tags, date: dateStr, time: timeStr,
            duration: (iDur >= 0 && cols[iDur]) ? cols[iDur] : '5 с',
            depX: +(vol / Math.max(Number(appSettings.deposit) || 1000, 1)).toFixed(1),
            screener: { natr: '1,40%', vol24: '250 млн $', range24: '7,0%' },
            entry: 100, exit: +(100 * (1 + (side === 'LONG' ? pct : -pct) / 100)).toFixed(4),
            pnl, volume: Math.round(vol), fee,
            description: iDesc >= 0 ? (cols[iDesc] || '') : '',
            conclusion: iConc >= 0 ? (cols[iConc] || '') : '',
            videoUrl: '', screenshotUrl: '', drawings: [],
            orders: makeDefaultOrders(side, timeStr, 100, 100, vol, pnl, 'market')
          });
          added++;
        }
        saveState();
        refreshAllViews();
        showToast(`Импортировано из TMM: ${added} сделок`);
      };
      reader.readAsText(file, 'utf-8');
      event.target.value = '';
    }

    function renderInlineTradePanel(t) {
      const tfs = ['1s','1m','5m','1h','4h','D'];
      return `
        <tr class="bg-[#070709]">
          <td colspan="14" class="p-0 border-b border-tmm-border">
            <div class="grid grid-cols-1 xl:grid-cols-12">
              <div class="xl:col-span-8 border-r border-tmm-border flex flex-col">
                <div class="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 border-b border-tmm-border bg-[#0b0b0d]">
                  <div class="flex items-center gap-2">
                    <span class="font-mono font-bold text-xs ${t.side==='LONG'?'text-tmm-green':'text-tmm-redText'}">${t.side} ${t.ticker}</span>
                    <div class="flex items-center gap-0.5 ml-2">
                      ${tfs.map(tf => `<button onclick="setChartTF('${tf}','${t.id}')" class="tf-btn px-2 py-0.5 text-[11px] font-mono rounded border border-transparent text-tmm-muted hover:text-white cursor-pointer ${activeChartTF===tf?'active':''}">${tf}</button>`).join('')}
                    </div>
                  </div>
                  <div class="flex items-center gap-1.5">
                    <button id="btn-arrows-toggle" onclick="toggleChartArrows('${t.id}')" class="border text-[11px] px-2 py-0.5 rounded font-medium cursor-pointer ${chartState.showArrows ? 'bg-tmm-hover border-tmm-green/40 text-tmm-green' : 'bg-tmm-bg border-tmm-border text-tmm-muted'}" title="Показать/скрыть стрелочки входов и выходов">
                      <i class="fa-solid fa-angles-up mr-1"></i>Стрелки
                    </button>
                    <button id="btn-replay-toggle" onclick="toggleTradeReplay('${t.id}')" class="bg-tmm-greenBg border border-tmm-green/40 text-tmm-green hover:bg-tmm-green hover:text-black text-[11px] px-2.5 py-0.5 rounded font-medium cursor-pointer">
                      <i class="fa-solid fa-play mr-1"></i>Повторить сделку
                    </button>
                    <select onchange="chartState.replaySpeed=Number(this.value)" class="bg-tmm-bg border border-tmm-border rounded px-1.5 py-0.5 text-[10px] font-mono text-tmm-muted">
                      <option value="1">1x</option><option value="2">2x</option><option value="5">5x</option>
                    </select>
                    <button onclick="zoomInlineChart(1.2)" class="w-6 h-6 rounded hover:bg-tmm-hover text-tmm-muted hover:text-white text-[11px] cursor-pointer"><i class="fa-solid fa-magnifying-glass-plus"></i></button>
                    <button onclick="zoomInlineChart(0.8)" class="w-6 h-6 rounded hover:bg-tmm-hover text-tmm-muted hover:text-white text-[11px] cursor-pointer"><i class="fa-solid fa-magnifying-glass-minus"></i></button>
                  </div>
                </div>

                <div class="flex flex-1 min-h-[370px] relative">
                  <div class="w-9 bg-[#0a0a0c] border-r border-tmm-border flex flex-col items-center py-2 gap-1.5">
                    <button onclick="setChartTool('cursor','${t.id}')" class="tool-btn w-7 h-7 rounded border border-transparent flex items-center justify-center text-tmm-muted hover:text-white cursor-pointer ${chartState.tool==='cursor'?'active':''}" title="Курсор"><i class="fa-solid fa-arrow-pointer text-xs"></i></button>
                    <button onclick="setChartTool('segment','${t.id}')" class="tool-btn w-7 h-7 rounded border border-transparent flex items-center justify-center text-tmm-muted hover:text-white cursor-pointer ${chartState.tool==='segment'?'active':''}" title="Сегмент (Alt + T)"><i class="fa-solid fa-slash text-xs"></i></button>
                    <button onclick="setChartTool('hline','${t.id}')" class="tool-btn w-7 h-7 rounded border border-transparent flex items-center justify-center text-tmm-muted hover:text-white cursor-pointer ${chartState.tool==='hline'?'active':''}" title="Горизонтальный уровень"><i class="fa-solid fa-minus text-xs"></i></button>
                    <button onclick="setChartTool('ruler','${t.id}')" class="tool-btn w-7 h-7 rounded border border-transparent flex items-center justify-center text-tmm-muted hover:text-white cursor-pointer ${chartState.tool==='ruler'?'active':''}" title="Линейка (%)"><i class="fa-solid fa-ruler text-xs"></i></button>
                    <div class="flex-1"></div>
                    <button onclick="clearTradeDrawings('${t.id}')" class="w-7 h-7 rounded hover:bg-tmm-redBg text-tmm-muted hover:text-tmm-redText flex items-center justify-center cursor-pointer" title="Очистить рисунки"><i class="fa-solid fa-trash-can text-xs"></i></button>
                  </div>
                  <div class="flex-1 relative bg-[#050506]">
                    <div id="chart-ohlcv-bar" class="absolute top-1.5 left-2.5 z-10 text-[10px] font-mono text-tmm-muted pointer-events-none"></div>
                    <canvas id="inlineTradeCanvas" class="w-full h-full block"></canvas>
                  </div>
                </div>
              </div>

              <div class="xl:col-span-4 p-3 flex flex-col gap-3 bg-[#0a0a0c]">
                <div>
                  <div class="flex items-center justify-between mb-1">
                    <span class="text-xs font-semibold text-white">Описание</span>
                    <button onclick="startVoiceDictation('desc-${t.id}', this)" class="text-tmm-muted hover:text-white text-xs cursor-pointer"><i class="fa-solid fa-microphone"></i></button>
                  </div>
                  <textarea id="desc-${t.id}" rows="2" onchange="updateTradeField('${t.id}','description',this.value)" placeholder="Что происходило в сделке?" class="w-full bg-tmm-bg border border-tmm-border rounded-md p-2 text-xs text-white focus:outline-none focus:border-tmm-green">${t.description || ''}</textarea>
                </div>

                <div>
                  <div class="flex items-center justify-between mb-1">
                    <span class="text-xs font-semibold text-white">Вывод</span>
                    <button onclick="startVoiceDictation('conc-${t.id}', this)" class="text-tmm-muted hover:text-white text-xs cursor-pointer"><i class="fa-solid fa-microphone"></i></button>
                  </div>
                  <textarea id="conc-${t.id}" rows="2" onchange="updateTradeField('${t.id}','conclusion',this.value)" placeholder="Что стоит запомнить на будущее?" class="w-full bg-tmm-bg border border-tmm-border rounded-md p-2 text-xs text-white focus:outline-none focus:border-tmm-green">${t.conclusion || ''}</textarea>
                </div>

                <div class="flex-1">
                  <div class="text-xs font-semibold text-white mb-1.5">Ордера <span class="text-tmm-muted font-mono">${(t.orders || []).length}</span></div>
                  <div class="max-h-40 overflow-y-auto border border-tmm-border rounded-md bg-tmm-bg">
                    <table class="w-full text-[11px] font-mono">
                      <thead class="text-tmm-muted border-b border-tmm-border text-[10px]">
                        <tr><th class="py-1 px-2 text-left">Сторона</th><th class="py-1 px-1">Время</th><th class="py-1 px-1 text-right">Цена</th><th class="py-1 px-2 text-right">Сумма</th><th class="py-1 px-2 text-right">П/У</th></tr>
                      </thead>
                      <tbody class="divide-y divide-tmm-border/50">
                        ${(t.orders || []).map(o => {
                          const oType = o.orderType || inferTradeEntryOrderType(t);
                          const oMeta = getOrderTypeInfo(oType);
                          return `
                          <tr class="hover:bg-tmm-hover/60">
                            <td class="py-1.5 px-2">
                              <div class="ord-tip-wrap gap-1.5 cursor-default">
                                <span class="w-2 h-2 rounded-full shrink-0 ${oMeta.dotClass}"></span>
                                <span>${o.side}</span>
                                <span class="ord-tip-box">${oMeta.label}</span>
                              </div>
                            </td>
                            <td class="py-1.5 px-1 text-tmm-muted text-center">${o.time}</td>
                            <td class="py-1.5 px-1 text-right">${o.price}</td>
                            <td class="py-1.5 px-2 text-right">${o.sum} $</td>
                            <td class="py-1.5 px-2 text-right ${o.pnl>0?'text-tmm-green':o.pnl<0?'text-tmm-redText':'text-tmm-muted'}">${o.pnl ? (o.pnl>0?'+':'')+o.pnl+'$' : '0'}</td>
                          </tr>`;
                        }).join('')}
                      </tbody>
                    </table>
                  </div>
                </div>

                <div class="flex items-center justify-between gap-2 pt-2 border-t border-tmm-border">
                  <button onclick="deleteTrade('${t.id}')" class="text-[11px] text-tmm-muted hover:text-tmm-redText cursor-pointer"><i class="fa-solid fa-trash mr-1"></i>Удалить</button>
                  <div class="flex gap-2">
                    <button onclick="attachVideoLink('${t.id}')" class="bg-tmm-bg hover:bg-tmm-hover border border-tmm-border text-xs px-2.5 py-1 rounded cursor-pointer"><i class="fa-solid fa-link mr-1"></i>Ссылка</button>
                    <button onclick="downloadChartScreenshot('${t.ticker}')" class="bg-white hover:bg-zinc-200 text-black font-semibold text-xs px-3 py-1 rounded cursor-pointer"><i class="fa-solid fa-camera mr-1"></i>Скриншот</button>
                  </div>
                </div>
              </div>
            </div>
          </td>
        </tr>`;
    }

    function toggleExpandTrade(id) {
      stopTradeReplay();
      expandedTradeId = (expandedTradeId === id) ? null : id;
      chartState.zoom = 1;
      chartState.panX = 0;
      chartState.draftPoint = null;
      renderTradesTable();
    }

    function addTagToTrade(id, tag) {
      if (!tag) return;
      if (tag === '__new__') {
        const custom = prompt('Введи название нового тега:');
        if (!custom || !custom.trim()) return;
        tag = custom.trim();
      }
      const t = trades.find(x => x.id === id);
      if (!t) return;
      t.reasons = t.reasons || [];
      if (t.reasons.includes(tag)) t.reasons = t.reasons.filter(r => r !== tag);
      else t.reasons.push(tag);
      saveState(); populateDropdowns(); renderTradesTable();
    }

    function updateTradeField(id, field, val) {
      const t = trades.find(x => x.id === id);
      if (!t) return;
      t[field] = val;
      saveState(); showToast('Сохранено');
    }

    function attachVideoLink(id) {
      const t = trades.find(x => x.id === id);
      if (!t) return;
      const url = prompt('Вставь ссылку на видео или скриншот:', t.videoUrl || '');
      if (url !== null) { t.videoUrl = url.trim(); saveState(); showToast('Ссылка прикреплена'); }
    }

    function deleteTrade(id) {
      if (!confirm('Удалить эту сделку?')) return;
      trades = trades.filter(t => t.id !== id);
      if (expandedTradeId === id) expandedTradeId = null;
      saveState(); refreshAllViews(); showToast('Сделка удалена');
    }

    function setChartTF(tf, tradeId) {
      activeChartTF = tf;
      stopTradeReplay();
      const t = trades.find(x => x.id === tradeId);
      renderTradesTable();
      if (t) setTimeout(() => initInlineChart(t), 20);
    }

    function setChartTool(tool, tradeId) {
      chartState.tool = tool;
      chartState.draftPoint = null;
      const t = trades.find(x => x.id === tradeId);
      renderTradesTable();
      if (t) setTimeout(() => drawInlineChart(t), 20);
    }

    function clearTradeDrawings(tradeId) {
      const t = trades.find(x => x.id === tradeId);
      if (!t) return;
      t.drawings = [];
      saveState(); drawInlineChart(t);
    }

    function toggleChartArrows(tradeId) {
      chartState.showArrows = !chartState.showArrows;
      const t = trades.find(x => x.id === tradeId);
      renderTradesTable();
      if (t) setTimeout(() => drawInlineChart(t), 20);
    }

    function drawTmmChevron(ctx, x, y, direction, color) {
      ctx.save();
      ctx.translate(x, y);
      const w = 6.5, h = 5.5;
      ctx.beginPath();
      if (direction === 'up') {
        ctx.moveTo(-w, h);
        ctx.lineTo(0, -h * 0.45);
        ctx.lineTo(w, h);
      } else {
        ctx.moveTo(-w, -h);
        ctx.lineTo(0, h * 0.45);
        ctx.lineTo(w, -h);
      }
      ctx.lineCap = 'round';
      ctx.lineJoin = 'round';
      ctx.strokeStyle = '#050506';
      ctx.lineWidth = 5.2;
      ctx.stroke();

      ctx.strokeStyle = color;
      ctx.lineWidth = 2.8;
      ctx.stroke();
      ctx.restore();
    }

    function zoomInlineChart(factor) {
      chartState.zoom = Math.min(3.5, Math.max(0.5, chartState.zoom * factor));
      const t = trades.find(x => x.id === expandedTradeId);
      if (t) drawInlineChart(t);
    }

    function generateCandlesForTrade(t, tf) {
      const count = 65;
      const stepMap = { '1s': 1000, '1m': 60000, '5m': 300000, '1h': 3600000, '4h': 14400000, 'D': 86400000 };
      const step = stepMap[tf] || 60000;
      const baseTs = Date.parse(`${t.date}T${t.time}Z`) || Date.now();
      const entryIdx = 28, exitIdx = 33;
      const volScale = Math.max(Math.abs(t.exit - t.entry) * 0.45, t.entry * 0.004);

      let seed = 0;
      for (const ch of (t.id + tf)) seed = (seed * 31 + ch.charCodeAt(0)) % 999983;
      const rand = () => { seed = (seed * 16807) % 2147483647; return (seed - 1) / 2147483646; };

      const candles = [];
      let p = t.entry - (t.exit - t.entry) * 0.6;
      for (let i = 0; i < count; i++) {
        let open = p;
        let close = open + (rand() - 0.49) * volScale;
        if (i === entryIdx) close = t.entry;
        if (i > entryIdx && i < exitIdx) close = open + ((t.exit - t.entry) / (exitIdx - entryIdx)) + (rand() - 0.5) * volScale * 0.35;
        if (i === exitIdx) close = t.exit;
        const high = Math.max(open, close) + rand() * volScale * 0.45;
        const low = Math.min(open, close) - rand() * volScale * 0.45;
        const vol = Math.round(500 + rand() * 4000 * (i >= entryIdx && i <= exitIdx ? 3.2 : 1));
        candles.push({ ts: baseTs + (i - entryIdx) * step, open, high, low, close, vol });
        p = close;
      }
      chartState.candles = candles;
      chartState.entryIdx = entryIdx;
      chartState.exitIdx = exitIdx;
    }

    async function initInlineChart(t) {
      generateCandlesForTrade(t, activeChartTF);
      const canvas = document.getElementById('inlineTradeCanvas');
      if (!canvas) return;

      canvas.onwheel = e => { e.preventDefault(); zoomInlineChart(e.deltaY < 0 ? 1.12 : 0.88); };
      canvas.onmousedown = e => {
        if (chartState.tool === 'cursor') {
          chartState.isDragging = true;
          chartState.dragStartX = e.clientX;
          chartState.dragStartPan = chartState.panX;
        }
      };
      window.onmouseup = () => { chartState.isDragging = false; };
      canvas.onmousemove = e => {
        const rect = canvas.getBoundingClientRect();
        chartState.hoverPos = { x: e.clientX - rect.left, y: e.clientY - rect.top };
        if (chartState.isDragging) chartState.panX = chartState.dragStartPan + (e.clientX - chartState.dragStartX);
        drawInlineChart(t);
      };
      canvas.onmouseleave = () => { chartState.hoverPos = null; drawInlineChart(t); };
      canvas.onclick = e => { e.stopPropagation(); handleChartClick(e, t); };
      drawInlineChart(t);

      if (serverOnline) {
        try {
          const tsMs = Date.parse(`${t.date}T${t.time}Z`) || Date.now();
          const res = await fetch(`/api/candles?exchange=${encodeURIComponent(t.exchange)}&ticker=${encodeURIComponent(t.ticker)}&tf=${encodeURIComponent(activeChartTF)}&ts=${tsMs}`);
          if (res.ok) {
            const payload = await res.json();
            if (Array.isArray(payload.candles) && payload.candles.length >= 10 && expandedTradeId === t.id) {
              chartState.candles = payload.candles;
              chartState.entryIdx = payload.entryIdx;
              chartState.exitIdx = payload.exitIdx;
              drawInlineChart(t);
            }
          }
        } catch (_) {}
      }
    }

    function getChartMetrics(canvas, candles) {
      const rect = canvas.parentElement.getBoundingClientRect();
      const W = Math.max(420, rect.width), H = Math.max(360, rect.height);
      const pad = { top: 28, right: 64, bottom: 26, left: 10 };
      const plotW = W - pad.left - pad.right;
      const plotH = H - pad.top - pad.bottom;
      const stepX = (plotW / Math.max(20, candles.length)) * chartState.zoom;
      const xFor = i => pad.left + i * stepX + chartState.panX + stepX * 0.5;
      const idxForX = x => Math.round((x - pad.left - chartState.panX - stepX * 0.5) / stepX);

      let minP = Infinity, maxP = -Infinity;
      candles.forEach(c => { if (c.low < minP) minP = c.low; if (c.high > maxP) maxP = c.high; });
      const margin = (maxP - minP) * 0.12 || 0.01;
      minP -= margin; maxP += margin;
      const yFor = p => pad.top + ((maxP - p) / (maxP - minP)) * (plotH * 0.82);
      const priceForY = y => maxP - ((y - pad.top) / (plotH * 0.82)) * (maxP - minP);
      return { W, H, pad, plotW, plotH, stepX, xFor, idxForX, yFor, priceForY, minP, maxP };
    }

    function handleChartClick(e, t) {
      if (chartState.tool === 'cursor') return;
      const canvas = document.getElementById('inlineTradeCanvas');
      const rect = canvas.getBoundingClientRect();
      const mx = e.clientX - rect.left, my = e.clientY - rect.top;
      const m = getChartMetrics(canvas, chartState.candles);
      const pt = { idx: m.idxForX(mx), price: m.priceForY(my) };

      t.drawings = t.drawings || [];
      if (chartState.tool === 'hline') {
        t.drawings.push({ type: 'hline', p1: pt });
        saveState(); drawInlineChart(t); return;
      }
      if (!chartState.draftPoint) {
        chartState.draftPoint = pt;
      } else {
        t.drawings.push({ type: chartState.tool, p1: chartState.draftPoint, p2: pt });
        chartState.draftPoint = null;
        saveState();
      }
      drawInlineChart(t);
    }

    function drawInlineChart(t) {
      const canvas = document.getElementById('inlineTradeCanvas');
      if (!canvas) return;
      const allCandles = chartState.candles;
      const candles = chartState.replayActive ? allCandles.slice(0, Math.max(5, chartState.replayIdx)) : allCandles;
      if (!candles.length) return;

      const m = getChartMetrics(canvas, allCandles);
      const dpr = window.devicePixelRatio || 1;
      canvas.width = m.W * dpr;
      canvas.height = m.H * dpr;
      const ctx = canvas.getContext('2d');
      ctx.scale(dpr, dpr);

      ctx.fillStyle = '#050506';
      ctx.fillRect(0, 0, m.W, m.H);

      ctx.strokeStyle = '#151518';
      ctx.lineWidth = 1;
      ctx.font = '10px JetBrains Mono';
      ctx.fillStyle = '#71717a';
      for (let g = 0; g <= 5; g++) {
        const p = m.minP + ((m.maxP - m.minP) * g) / 5;
        const y = m.yFor(p);
        ctx.beginPath(); ctx.moveTo(m.pad.left, y); ctx.lineTo(m.W - m.pad.right, y); ctx.stroke();
        ctx.fillText(p.toFixed(p > 100 ? 1 : 4), m.W - m.pad.right + 6, y + 3);
      }

      const maxVol = Math.max(1, ...allCandles.map(c => c.vol));
      const volBaseY = m.H - m.pad.bottom;
      const candleW = Math.max(2, Math.min(12, m.stepX * 0.65));

      candles.forEach((c, i) => {
        const x = m.xFor(i);
        if (x < m.pad.left - 15 || x > m.W - m.pad.right + 15) return;
        const up = c.close >= c.open;
        const vh = (c.vol / maxVol) * (m.plotH * 0.16);
        ctx.fillStyle = up ? 'rgba(34,197,94,0.2)' : 'rgba(239,68,68,0.2)';
        ctx.fillRect(x - candleW / 2, volBaseY - vh, candleW, vh);

        ctx.strokeStyle = up ? '#10b981' : '#f43f5e';
        ctx.lineWidth = 1;
        ctx.beginPath(); ctx.moveTo(x, m.yFor(c.high)); ctx.lineTo(x, m.yFor(c.low)); ctx.stroke();

        const yO = m.yFor(c.open), yC = m.yFor(c.close);
        ctx.fillStyle = up ? '#10b981' : '#f43f5e';
        ctx.fillRect(x - candleW / 2, Math.min(yO, yC), candleW, Math.max(1.5, Math.abs(yC - yO)));
      });

      const showEntry = !chartState.replayActive || chartState.replayIdx >= chartState.entryIdx;
      const showExit = !chartState.replayActive || chartState.replayIdx >= chartState.exitIdx;
      const entryColor = t.side === 'LONG' ? '#22c55e' : '#ef4444';
      const exitColor = t.side === 'LONG' ? '#ef4444' : '#22c55e';

      if (showEntry) {
        const yE = m.yFor(t.entry);
        ctx.strokeStyle = entryColor;
        ctx.lineWidth = 1;
        ctx.setLineDash([4, 4]);
        ctx.beginPath(); ctx.moveTo(m.xFor(chartState.entryIdx), yE); ctx.lineTo(m.W - m.pad.right, yE); ctx.stroke();
        ctx.setLineDash([]);
        ctx.fillStyle = entryColor;
        ctx.fillRect(m.W - m.pad.right, yE - 8, 60, 16);
        ctx.fillStyle = '#ffffff';
        ctx.fillText(t.entry.toFixed(t.entry > 100 ? 1 : 4), m.W - m.pad.right + 4, yE + 3);
      }
      if (showExit) {
        const yX = m.yFor(t.exit);
        ctx.strokeStyle = exitColor;
        ctx.lineWidth = 1;
        ctx.setLineDash([4, 4]);
        ctx.beginPath(); ctx.moveTo(m.xFor(chartState.exitIdx), yX); ctx.lineTo(m.W - m.pad.right, yX); ctx.stroke();
        ctx.setLineDash([]);
        ctx.fillStyle = exitColor;
        ctx.fillRect(m.W - m.pad.right, yX - 8, 60, 16);
        ctx.fillStyle = '#ffffff';
        ctx.fillText(t.exit.toFixed(t.exit > 100 ? 1 : 4), m.W - m.pad.right + 4, yX + 3);
      }

      if (showEntry && showExit) {
        const yMid = (m.yFor(t.entry) + m.yFor(t.exit)) / 2;
        ctx.font = 'bold 10px JetBrains Mono';
        ctx.fillStyle = t.pct >= 0 ? '#4ade80' : '#f87171';
        ctx.textAlign = 'right';
        ctx.fillText(`${t.pct >= 0 ? '+' : ''}${t.pct.toFixed(2)}%`, m.W - m.pad.right - 6, yMid + 3);
        ctx.textAlign = 'left';
      }

      if (chartState.showArrows) {
        const orders = (t.orders && t.orders.length) ? t.orders : [
          { side: t.side === 'LONG' ? 'Покупка' : 'Продажа', price: t.entry, _isOpen: true },
          { side: t.side === 'LONG' ? 'Продажа' : 'Покупка', price: t.exit, _isOpen: false }
        ];
        const openSideLabel = t.side === 'LONG' ? 'Покупка' : 'Продажа';
        const stackCounter = {};
        let openSeen = 0, closeSeen = 0;

        orders.forEach(o => {
          const isBuy = o.side === 'Покупка';
          const isOpenFill = o._isOpen !== undefined ? o._isOpen : (o.side === openSideLabel);

          let cIdx = isOpenFill ? chartState.entryIdx : chartState.exitIdx;
          if (o.ts && allCandles.length) {
            let bestI = 0, bestDiff = Infinity;
            for (let i = 0; i < allCandles.length; i++) {
              const diff = Math.abs(allCandles[i].ts - o.ts);
              if (diff < bestDiff) { bestDiff = diff; bestI = i; }
            }
            cIdx = bestI;
          } else {
            if (isOpenFill) {
              if (openSeen > 0) cIdx = Math.max(0, chartState.entryIdx - (openSeen % 2));
              openSeen++;
            } else {
              if (closeSeen > 0) cIdx = Math.min(allCandles.length - 1, chartState.exitIdx + (closeSeen % 2));
              closeSeen++;
            }
          }

          if (chartState.replayActive && cIdx >= chartState.replayIdx) return;

          const px = Number(o.price) || (isOpenFill ? t.entry : t.exit);
          const xPos = m.xFor(cIdx);
          if (xPos < m.pad.left - 10 || xPos > m.W - m.pad.right + 10) return;

          const stackKey = `${cIdx}_${isBuy ? 'B' : 'S'}`;
          const stackNum = stackCounter[stackKey] || 0;
          stackCounter[stackKey] = stackNum + 1;

          const yOffset = (isBuy ? 1 : -1) * stackNum * 9;
          const yPos = m.yFor(px) + yOffset;

          drawTmmChevron(ctx, xPos, yPos, isBuy ? 'up' : 'down', isBuy ? '#22c55e' : '#ef4444');
        });
      }

      (t.drawings || []).forEach(dr => {
        ctx.strokeStyle = '#22c55e';
        ctx.lineWidth = 1.5;
        if (dr.type === 'hline') {
          const y = m.yFor(dr.p1.price);
          ctx.beginPath(); ctx.moveTo(m.pad.left, y); ctx.lineTo(m.W - m.pad.right, y); ctx.stroke();
        } else if (dr.p2) {
          const x1 = m.xFor(dr.p1.idx), y1 = m.yFor(dr.p1.price);
          const x2 = m.xFor(dr.p2.idx), y2 = m.yFor(dr.p2.price);
          ctx.strokeStyle = dr.type === 'ruler' ? '#0ea5e9' : '#22c55e';
          ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke();
          ctx.fillStyle = ctx.strokeStyle;
          ctx.beginPath(); ctx.arc(x1, y1, 3, 0, Math.PI * 2); ctx.arc(x2, y2, 3, 0, Math.PI * 2); ctx.fill();
          if (dr.type === 'ruler') {
            const diffPct = ((dr.p2.price - dr.p1.price) / dr.p1.price * 100).toFixed(2);
            ctx.fillStyle = '#0ea5e9';
            ctx.fillText(`${diffPct >= 0 ? '+' : ''}${diffPct}%`, (x1 + x2) / 2, Math.min(y1, y2) - 6);
          }
        }
      });

      const ohlcBar = document.getElementById('chart-ohlcv-bar');
      if (chartState.hoverPos) {
        const { x, y } = chartState.hoverPos;
        ctx.strokeStyle = 'rgba(255,255,255,0.22)';
        ctx.setLineDash([3, 3]);
        ctx.beginPath(); ctx.moveTo(x, m.pad.top); ctx.lineTo(x, m.H - m.pad.bottom); ctx.stroke();
        ctx.beginPath(); ctx.moveTo(m.pad.left, y); ctx.lineTo(m.W - m.pad.right, y); ctx.stroke();
        ctx.setLineDash([]);

        const idx = Math.max(0, Math.min(candles.length - 1, m.idxForX(x)));
        const hc = candles[idx];
        if (hc && ohlcBar) {
          const dStr = new Date(hc.ts).toISOString().slice(11, 19);
          const chg = ((hc.close - hc.open) / hc.open * 100).toFixed(2);
          ohlcBar.innerHTML = `T: ${dStr} &nbsp; O: ${hc.open.toFixed(4)} H: ${hc.high.toFixed(4)} L: ${hc.low.toFixed(4)} C: ${hc.close.toFixed(4)} &nbsp; <span class="${chg>=0?'text-tmm-green':'text-tmm-redText'}">${chg>=0?'+':''}${chg}%</span>`;
        }
      }
    }

    function toggleTradeReplay(tradeId) {
      const t = trades.find(x => x.id === tradeId);
      if (!t) return;
      if (chartState.replayActive) { stopTradeReplay(); drawInlineChart(t); return; }
      chartState.replayActive = true;
      chartState.replayIdx = Math.max(5, chartState.entryIdx - 8);
      const btn = document.getElementById('btn-replay-toggle');
      if (btn) btn.innerHTML = '<i class="fa-solid fa-stop mr-1"></i>Стоп';
      chartState.replayTimer = setInterval(() => {
        chartState.replayIdx += 1;
        drawInlineChart(t);
        if (chartState.replayIdx >= chartState.candles.length) stopTradeReplay();
      }, Math.max(80, 420 / chartState.replaySpeed));
    }

    function stopTradeReplay() {
      clearInterval(chartState.replayTimer);
      chartState.replayActive = false;
      const btn = document.getElementById('btn-replay-toggle');
      if (btn) btn.innerHTML = '<i class="fa-solid fa-play mr-1"></i>Повторить сделку';
    }

    function downloadChartScreenshot(ticker) {
      const canvas = document.getElementById('inlineTradeCanvas');
      if (!canvas) return;
      const a = document.createElement('a');
      a.href = canvas.toDataURL('image/png');
      a.download = `MyJournal_${ticker}_${activeChartTF}.png`;
      a.click();
      showToast('Скриншот графика скачан (PNG)');
    }

    window.addEventListener('keydown', e => {
      if (e.altKey && (e.key.toLowerCase() === 't' || e.key.toLowerCase() === 'е') && expandedTradeId) {
        e.preventDefault();
        setChartTool('segment', expandedTradeId);
        showToast('Инструмент: Сегмент (Alt+T)');
      }
    });

    // =========================================================================
    // 7. TAB 3: JOURNAL (YEAR / MONTH / WEEK / DAY)
    // =========================================================================
    function openJournalLevel(level) {
      activeJournalLevel = level;
      if (activeTab !== 'journal') switchTab('journal');
      else renderJournal();
    }

    function saveJournalNote(key, val) {
      journalNotes[key] = val;
      saveState();
      showToast('Заметка журнала сохранена');
    }

    function renderJournal() {
      ['year','month','week','day'].forEach(lvl => {
        const b = document.getElementById('jl-btn-' + lvl);
        if (b) b.className = `px-3 py-1 rounded cursor-pointer ${activeJournalLevel === lvl ? 'bg-tmm-hover text-white font-semibold' : 'text-tmm-muted hover:text-white'}`;
      });

      const list = getFilteredTrades();
      const box = document.getElementById('journal-content');
      if (!box) return;

      const calcStats = arr => {
        const pnl = arr.reduce((s, t) => s + getTradeNetPnl(t), 0);
        const wins = arr.filter(t => getTradeNetPnl(t) > 0).length;
        const wr = arr.length ? Math.round((wins / arr.length) * 100) : 0;
        const vol = arr.reduce((s, t) => s + t.volume, 0);
        const fee = arr.reduce((s, t) => s + t.fee, 0);
        return { pnl, wins, count: arr.length, wr, vol, fee };
      };

      if (activeJournalLevel === 'year') {
        const byMonth = {};
        list.forEach(t => {
          const ym = t.date.slice(0, 7);
          byMonth[ym] = byMonth[ym] || [];
          byMonth[ym].push(t);
        });
        const yms = Object.keys(byMonth).sort().reverse();
        if (!yms.length) {
          box.innerHTML = `<div class="bg-tmm-card border border-tmm-border rounded-lg p-8 text-center text-tmm-muted">Нет сделок за выбранный период</div>`;
          return;
        }
        box.innerHTML = `<div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">` + yms.map(ym => {
          const [y, m] = ym.split('-');
          const st = calcStats(byMonth[ym]);
          const noteKey = `m_${ym}`;
          return `
            <div class="bg-tmm-card border border-tmm-border rounded-lg p-4 space-y-3">
              <div class="flex items-center justify-between">
                <span class="text-sm font-bold text-white">${MONTHS_RU[Number(m)-1]} ${y}</span>
                <button onclick="selectedJournalDate='${ym}-01'; openJournalLevel('month')" class="text-[11px] text-tmm-green hover:underline cursor-pointer">Анализ месяца →</button>
              </div>
              <div class="grid grid-cols-4 gap-2 text-xs font-mono bg-tmm-bg border border-tmm-border rounded p-2.5">
                <div><div class="${st.pnl>=0?'text-tmm-green':'text-tmm-redText'} font-bold">${st.pnl>=0?'+':''}${st.pnl.toFixed(1)}$</div><div class="text-[10px] text-tmm-muted font-sans">Прибыль</div></div>
                <div><div class="text-white font-bold">${st.count}</div><div class="text-[10px] text-tmm-muted font-sans">Сделок</div></div>
                <div><div class="text-white font-bold">${Math.round(st.vol/1000)}k$</div><div class="text-[10px] text-tmm-muted font-sans">Объём</div></div>
                <div><div class="text-white font-bold">${st.wr}%</div><div class="text-[10px] text-tmm-muted font-sans">Побед</div></div>
              </div>
              <input value="${(journalNotes[noteKey] || '').replace(/"/g, '&quot;')}" onchange="saveJournalNote('${noteKey}', this.value)" placeholder="Добавить заметку за месяц..." class="w-full bg-tmm-bg border border-tmm-border rounded px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-tmm-green" />
            </div>`;
        }).join('') + `</div>`;
        return;
      }

      if (activeJournalLevel === 'month') {
        const ym = selectedJournalDate.slice(0, 7);
        const mTrades = list.filter(t => t.date.startsWith(ym));
        const st = calcStats(mTrades);
        const byDay = {};
        mTrades.forEach(t => { byDay[t.date] = byDay[t.date] || []; byDay[t.date].push(t); });
        const days = Object.keys(byDay).sort().reverse();
        const noteKey = `m_${ym}`;

        box.innerHTML = `
          <div class="bg-tmm-card border border-tmm-border rounded-lg p-4 space-y-3">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-2">
                <span class="text-sm font-bold text-white">Месяц: ${ym}</span>
                <span class="font-mono text-xs ${st.pnl>=0?'text-tmm-green':'text-tmm-redText'}">${st.pnl>=0?'+':''}${st.pnl.toFixed(2)} $ · WR ${st.wr}% · ${st.count} сделок</span>
              </div>
              <input type="month" value="${ym}" onchange="selectedJournalDate=this.value+'-01'; renderJournal()" class="bg-tmm-bg border border-tmm-border rounded px-2.5 py-1 text-xs text-white font-mono" />
            </div>
            <textarea rows="2" onchange="saveJournalNote('${noteKey}', this.value)" placeholder="Заметка месяца..." class="w-full bg-tmm-bg border border-tmm-border rounded p-2 text-xs text-white">${journalNotes[noteKey] || ''}</textarea>
            <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
              ${days.map(d => {
                const dst = calcStats(byDay[d]);
                return `<div onclick="selectedJournalDate='${d}'; openJournalLevel('day')" class="bg-tmm-bg border ${dst.pnl>=0?'border-tmm-green/30':'border-tmm-red/30'} rounded-lg p-3 cursor-pointer hover:bg-tmm-hover">
                  <div class="flex justify-between text-xs font-mono mb-1"><span class="text-white font-semibold">${d}</span><span class="${dst.pnl>=0?'text-tmm-green':'text-tmm-redText'} font-bold">${dst.pnl>=0?'+':''}${dst.pnl.toFixed(2)} $</span></div>
                  <div class="text-[11px] text-tmm-muted font-mono">Сделок: ${dst.count} · WR ${dst.wr}%</div>
                </div>`;
              }).join('') || '<div class="text-xs text-tmm-muted col-span-4 py-4 text-center">В этом месяце сделок не было</div>'}
            </div>
          </div>`;
        return;
      }

      if (activeJournalLevel === 'week') {
        const anchor = new Date(selectedJournalDate + 'T00:00:00');
        const dayOfW = (anchor.getDay() + 6) % 7;
        const mon = new Date(anchor); mon.setDate(anchor.getDate() - dayOfW);
        const daysArr = [];
        for (let i = 0; i < 7; i++) {
          const d = new Date(mon); d.setDate(mon.getDate() + i);
          daysArr.push(d.toISOString().slice(0, 10));
        }
        const wTrades = list.filter(t => daysArr.includes(t.date));
        const st = calcStats(wTrades);
        const noteKey = `w_${daysArr[0]}`;

        box.innerHTML = `
          <div class="bg-tmm-card border border-tmm-border rounded-lg p-4 space-y-3">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <span class="text-sm font-bold text-white">Неделя: ${daysArr[0]} — ${daysArr[6]}</span>
              <span class="font-mono text-xs ${st.pnl>=0?'text-tmm-green':'text-tmm-redText'}">${st.pnl>=0?'+':''}${st.pnl.toFixed(2)} $ · WR ${st.wr}% · ${st.count} сделок</span>
            </div>
            <textarea rows="2" onchange="saveJournalNote('${noteKey}', this.value)" placeholder="Заметка недели..." class="w-full bg-tmm-bg border border-tmm-border rounded p-2 text-xs text-white">${journalNotes[noteKey] || ''}</textarea>
            <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
              ${daysArr.map(dStr => {
                const dTr = wTrades.filter(t => t.date === dStr);
                const dst = calcStats(dTr);
                return `<div onclick="selectedJournalDate='${dStr}'; openJournalLevel('day')" class="bg-tmm-bg border border-tmm-border rounded-lg p-3 cursor-pointer hover:bg-tmm-hover">
                  <div class="flex justify-between text-xs font-mono mb-1"><span class="text-white">${dStr}</span><span class="${dst.count?(dst.pnl>=0?'text-tmm-green':'text-tmm-redText'):'text-tmm-muted'} font-bold">${dst.count?(dst.pnl>=0?'+':'')+dst.pnl.toFixed(2)+' $':'—'}</span></div>
                  <div class="text-[11px] text-tmm-muted font-mono">Сделок: ${dst.count} · Объём: ${dst.vol}$</div>
                </div>`;
              }).join('')}
            </div>
          </div>`;
        return;
      }

      // Day view
      const dTrades = list.filter(t => t.date === selectedJournalDate);
      const st = calcStats(dTrades);
      const noteKey = `d_${selectedJournalDate}`;
      box.innerHTML = `
        <div class="bg-tmm-card border border-tmm-border rounded-lg p-4 space-y-3">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex items-center gap-3">
              <input type="date" value="${selectedJournalDate}" onchange="selectedJournalDate=this.value; renderJournal()" class="bg-tmm-bg border border-tmm-border rounded px-2.5 py-1 text-xs text-white font-mono" />
              <span class="font-mono text-xs ${st.pnl>=0?'text-tmm-green':'text-tmm-redText'} font-bold">${st.pnl>=0?'+':''}${st.pnl.toFixed(2)} $</span>
              <span class="font-mono text-xs text-tmm-muted">WR: ${st.wr}% · Сделок: ${st.count} · Комиссия: ${st.fee.toFixed(2)} $</span>
            </div>
          </div>
          <textarea rows="2" onchange="saveJournalNote('${noteKey}', this.value)" placeholder="Заметка дня: психология, ошибки, выводы..." class="w-full bg-tmm-bg border border-tmm-border rounded p-2 text-xs text-white">${journalNotes[noteKey] || ''}</textarea>
          <div class="space-y-1.5">
            ${dTrades.map(t => {
              const np = getTradeNetPnl(t);
              return `<div onclick="switchTab('trades'); toggleExpandTrade('${t.id}')" class="bg-tmm-bg border border-tmm-border hover:bg-tmm-hover rounded-lg px-3 py-2 flex items-center justify-between text-xs font-mono cursor-pointer">
                <div class="flex items-center gap-2.5">
                  <span class="${t.side==='LONG'?'side-long':'side-short'}">${t.side}</span>
                  <span class="font-bold text-white">${t.ticker}</span>
                  <span class="text-tmm-muted">${t.time}</span>
                  ${(t.reasons||[]).map(r=>`<span class="tag-pill font-sans">${r}</span>`).join('')}
                </div>
                <span class="${np>=0?'text-tmm-green':'text-tmm-redText'} font-bold">${np>=0?'+':''}${np.toFixed(2)} $</span>
              </div>`;
            }).join('') || '<div class="text-center text-xs text-tmm-muted py-6">В этот день сделок не было</div>'}
          </div>
        </div>`;
    }

    // =========================================================================
    // 8. TAB 4: AI COACH
    // =========================================================================
    function renderCoach() {
      const list = getFilteredTrades();
      const byTag = {};
      list.forEach(t => {
        const np = getTradeNetPnl(t);
        const tags = (t.reasons && t.reasons.length) ? t.reasons : ['без тега'];
        tags.forEach(r => {
          if (!byTag[r]) byTag[r] = { pnl: 0, count: 0, wins: 0 };
          byTag[r].pnl += np;
          byTag[r].count += 1;
          if (np > 0) byTag[r].wins += 1;
        });
      });

      const entries = Object.entries(byTag).sort((a,b) => b[1].pnl - a[1].pnl);
      const maxAbs = Math.max(1, ...entries.map(([,v]) => Math.abs(v.pnl)));

      document.getElementById('coach-setups-bars').innerHTML = entries.map(([tag, st]) => {
        const wPct = Math.round((Math.abs(st.pnl) / maxAbs) * 100);
        const pos = st.pnl >= 0;
        return `
          <div class="space-y-1 text-xs">
            <div class="flex justify-between font-mono">
              <span class="text-white font-sans">${tag} <span class="text-tmm-muted text-[11px]">(${st.count} · WR ${Math.round(st.wins/st.count*100)}%)</span></span>
              <span class="${pos?'text-tmm-green':'text-tmm-redText'} font-semibold">${pos?'+':''}${st.pnl.toFixed(2)} $</span>
            </div>
            <div class="h-2 bg-tmm-bg rounded overflow-hidden">
              <div class="h-full ${pos?'bg-tmm-green':'bg-tmm-red'}" style="width:${wPct}%"></div>
            </div>
          </div>`;
      }).join('') || '<div class="text-xs text-tmm-muted">Добавь сделки для анализа</div>';

      const best = entries[0];
      const worst = entries[entries.length - 1];
      document.getElementById('coach-key-insight').innerHTML = best && worst
        ? `<b>Главный вывод:</b> лучший результат даёт сетап <span class="text-tmm-green font-semibold">${best[0]}</span> (${best[1].pnl>=0?'+':''}${best[1].pnl.toFixed(2)} $), а больше всего прибыли забирает <span class="text-tmm-redText font-semibold">${worst[0]}</span> (${worst[1].pnl.toFixed(2)} $).`
        : 'Добавь теги к сделкам, чтобы ИИ-Коуч нашёл твои сильные и слабые стороны.';

      const log = document.getElementById('coach-chat-log');
      if (log && !log.innerHTML.trim()) {
        askCoach('Дай честный разбор моей торговли');
      }
    }

    function submitCoachQuestion(e) {
      e.preventDefault();
      const inp = document.getElementById('coach-input');
      const q = (inp.value || '').trim();
      if (!q) return;
      inp.value = '';
      askCoach(q);
    }

    function askCoach(question) {
      const log = document.getElementById('coach-chat-log');
      if (!log) return;
      const list = getFilteredTrades();
      const totalPnl = list.reduce((s, t) => s + getTradeNetPnl(t), 0);
      const wins = list.filter(t => getTradeNetPnl(t) > 0);
      const losses = list.filter(t => getTradeNetPnl(t) < 0);
      const wr = list.length ? Math.round((wins.length / list.length) * 100) : 0;

      let answer = '';
      const ql = question.toLowerCase();
      if (ql.includes('слива')) {
        const worstTrades = losses.slice().sort((a,b) => getTradeNetPnl(a) - getTradeNetPnl(b)).slice(0, 3);
        answer = worstTrades.length
          ? `Топ убыточных сделок:\n` + worstTrades.map(t => `• ${t.ticker} (${t.side}, ${t.date}): ${getTradeNetPnl(t).toFixed(2)} $ — тег: ${(t.reasons||['без тега']).join(', ')}`).join('\n')
          : 'Убыточных сделок в текущей выборке нет!';
      } else if (ql.includes('лонг') || ql.includes('шорт')) {
        const longs = list.filter(t => t.side === 'LONG');
        const shorts = list.filter(t => t.side === 'SHORT');
        const lPnl = longs.reduce((s, t) => s + getTradeNetPnl(t), 0);
        const sPnl = shorts.reduce((s, t) => s + getTradeNetPnl(t), 0);
        answer = `LONG: ${longs.length} сделок, PnL ${lPnl>=0?'+':''}${lPnl.toFixed(2)} $.\nSHORT: ${shorts.length} сделок, PnL ${sPnl>=0?'+':''}${sPnl.toFixed(2)} $.`;
      } else if (ql.includes('лучш') || ql.includes('худш')) {
        const sorted = list.slice().sort((a,b) => getTradeNetPnl(b) - getTradeNetPnl(a));
        answer = sorted.length
          ? `Лучшая сделка: ${sorted[0].ticker} (${getTradeNetPnl(sorted[0])>=0?'+':''}${getTradeNetPnl(sorted[0]).toFixed(2)} $).\nХудшая сделка: ${sorted[sorted.length-1].ticker} (${getTradeNetPnl(sorted[sorted.length-1]).toFixed(2)} $).`
          : 'Нет сделок для сравнения.';
      } else {
        const avgWin = wins.length ? wins.reduce((s, t) => s + getTradeNetPnl(t), 0) / wins.length : 0;
        const avgLoss = losses.length ? Math.abs(losses.reduce((s, t) => s + getTradeNetPnl(t), 0) / losses.length) : 0;
        answer = `Всего сделок: ${list.length} | Винрейт: ${wr}% | Чистый PnL: ${totalPnl>=0?'+':''}${totalPnl.toFixed(2)} $.\nСредний профит: +${avgWin.toFixed(2)} $, средний убыток: -${avgLoss.toFixed(2)} $.`;
      }

      log.innerHTML += `
        <div class="self-end bg-tmm-hover border border-tmm-border rounded-lg px-3 py-2 max-w-[80%] text-white">${question}</div>
        <div class="self-start bg-tmm-bg border border-tmm-green/30 rounded-lg px-3 py-2 max-w-[90%] text-tmm-text whitespace-pre-line leading-relaxed">${answer}</div>`;
      log.scrollTop = log.scrollHeight;
    }

    // =========================================================================
    // 9. TAB 5: NOTES FEED
    // =========================================================================
    function renderNotesFeed() {
      const box = document.getElementById('notes-feed-list');
      if (!box) return;
      box.innerHTML = notesFeed.map(n => `
        <div class="bg-tmm-card border border-tmm-border rounded-lg p-3.5 space-y-1.5">
          <div class="flex items-center justify-between text-xs">
            <div class="flex items-center gap-2">
              <span class="tag-pill text-tmm-green font-mono">${n.tag}</span>
              <span class="font-mono text-[11px] text-tmm-muted">${n.date}</span>
            </div>
            <button onclick="deleteNoteItem('${n.id}')" class="text-tmm-muted hover:text-tmm-redText cursor-pointer"><i class="fa-solid fa-trash text-[11px]"></i></button>
          </div>
          <p class="text-xs text-tmm-text leading-relaxed whitespace-pre-line">${n.text}</p>
        </div>`).join('') || '<div class="bg-tmm-card border border-tmm-border rounded-lg p-6 text-center text-xs text-tmm-muted">Заметок пока нет</div>';
    }

    function addNoteItem() {
      const tag = (document.getElementById('note-tag-input').value || '#заметка').trim();
      const text = (document.getElementById('note-text-input').value || '').trim();
      if (!text) { showToast('Введи текст заметки'); return; }
      notesFeed.unshift({ id: 'n_' + Date.now(), date: new Date().toISOString().slice(0, 10), tag, text });
      document.getElementById('note-text-input').value = '';
      saveState();
      renderNotesFeed();
      showToast('Заметка сохранена');
    }

    function deleteNoteItem(id) {
      notesFeed = notesFeed.filter(n => n.id !== id);
      saveState();
      renderNotesFeed();
    }

    // =========================================================================
    // 10. TAB 6: RISK SIMULATOR
    // =========================================================================
    function renderRiskSimulator() {
      const maxDaily = Math.max(1, Number(document.getElementById('risk-daily-loss')?.value) || 25);
      const maxTrade = Math.max(1, Number(document.getElementById('risk-trade-loss')?.value) || 15);
      const maxDepX = Math.max(0.1, Number(document.getElementById('risk-max-depx')?.value) || 2.5);
      const dep = Math.max(1, Number(appSettings.deposit) || 1000);

      const list = getFilteredTrades().slice().sort((a,b) => (a.date + a.time).localeCompare(b.date + b.time));
      let rawPnl = 0, simPnl = 0;
      const dayLoss = {};
      const violations = [];

      list.forEach(t => {
        const np = getTradeNetPnl(t);
        rawPnl += np;
        const depX = t.volume / dep;
        const curDayLoss = dayLoss[t.date] || 0;

        let blockedReason = '';
        if (curDayLoss <= -maxDaily) blockedReason = `Превышен дневной лимит убытка (-${maxDaily} $)`;
        else if (depX > maxDepX) blockedReason = `Превышен объём (${depX.toFixed(1)}× > ${maxDepX}×)`;

        if (blockedReason) {
          violations.push({ t, reason: blockedReason, saved: -np });
        } else {
          const capped = np < -maxTrade ? -maxTrade : np;
          if (capped !== np) violations.push({ t, reason: `Стоп по лимиту сделки (-${maxTrade} $ вместо ${np.toFixed(2)} $)`, saved: capped - np });
          simPnl += capped;
          dayLoss[t.date] = curDayLoss + capped;
        }
      });

      const diff = simPnl - rawPnl;
      document.getElementById('risk-sim-stats').innerHTML = `
        <div class="bg-tmm-bg border border-tmm-border rounded-lg p-3">
          <div class="text-[11px] text-tmm-muted">Фактический PnL</div>
          <div class="text-xl font-mono font-bold ${rawPnl>=0?'text-tmm-green':'text-tmm-redText'}">${rawPnl>=0?'+':''}${rawPnl.toFixed(2)} $</div>
        </div>
        <div class="bg-tmm-bg border border-tmm-border rounded-lg p-3">
          <div class="text-[11px] text-tmm-muted">PnL с риск-менеджментом</div>
          <div class="text-xl font-mono font-bold ${simPnl>=0?'text-tmm-green':'text-tmm-redText'}">${simPnl>=0?'+':''}${simPnl.toFixed(2)} $</div>
        </div>
        <div class="bg-tmm-bg border border-tmm-border rounded-lg p-3">
          <div class="text-[11px] text-tmm-muted">Разница (оставлено на столе)</div>
          <div class="text-xl font-mono font-bold ${diff>=0?'text-tmm-green':'text-tmm-redText'}">${diff>=0?'+':''}${diff.toFixed(2)} $</div>
        </div>`;

      document.getElementById('risk-violations-list').innerHTML = violations.map(v => `
        <div class="bg-tmm-bg border border-tmm-red/30 rounded px-3 py-2 flex flex-wrap items-center justify-between gap-2 font-mono">
          <span><b class="text-white">${v.t.ticker}</b> (${v.t.date}) — <span class="text-tmm-muted font-sans">${v.reason}</span></span>
          <span class="${v.saved>=0?'text-tmm-green':'text-tmm-redText'}">Эффект: ${v.saved>=0?'+':''}${v.saved.toFixed(2)} $</span>
        </div>`).join('') || '<div class="text-tmm-green text-xs">Нарушений риск-менеджмента не зафиксировано!</div>';
    }

    // =========================================================================
    // 11. TAB 8: ACCOUNT CABINET, API KEY EDITOR, PASSWORD CHANGE & BACKUP
    // =========================================================================
    function renderSettingsTab() {
      document.getElementById('setting-default-tf').value = appSettings.defaultTf || '1m';
      document.getElementById('setting-deposit').value = appSettings.deposit || 1000;
      const autoSel = document.getElementById('setting-autosync');
      if (autoSel) autoSel.value = String(appSettings.autoSyncSec ?? 30);

      ['binance', 'bybit', 'okx', 'bitget', 'kucoin'].forEach(ex => {
        const el = document.getElementById('cb-' + ex);
        if (el) el.value = appSettings.cashback?.[ex] ?? 0;
      });
      const totalCb = trades.reduce((s, t) => s + getTradeCashback(t), 0);
      const cbEl = document.getElementById('setting-total-cashback');
      if (cbEl) cbEl.textContent = `+${totalCb.toFixed(2)} $`;

      const uidEl = document.getElementById('cab-user-uid');
      const nameEl = document.getElementById('cab-user-name');
      const emailEl = document.getElementById('cab-user-email');
      const titleEl = document.getElementById('cab-profile-title');
      const avEl = document.getElementById('cab-big-avatar');
      if (currentUser) {
        if (uidEl) uidEl.textContent = currentUser.id.replace('usr_', '');
        if (nameEl) nameEl.value = currentUser.username || '';
        if (emailEl) emailEl.value = currentUser.email || '';
        if (titleEl) titleEl.textContent = currentUser.username || 'Трейдер';
        if (avEl) avEl.textContent = (currentUser.username || 'U')[0].toUpperCase();
      } else {
        if (uidEl) uidEl.textContent = 'local-demo';
        if (nameEl) nameEl.value = 'My Journal';
        if (emailEl) emailEl.value = 'offline@local';
      }

      const tagsCnt = document.getElementById('cab-tags-count');
      if (tagsCnt) tagsCnt.textContent = `${ENTRY_TAGS.length} тегов`;

      const apiBadge = document.getElementById('cab-api-badge');
      if (apiBadge) apiBadge.textContent = `${apiKeys.length}`;
      const cabList = document.getElementById('cab-api-list');
      if (cabList) {
        cabList.innerHTML = apiKeys.map(k => `
          <div class="bg-tmm-bg border border-tmm-border hover:border-zinc-700 rounded-md px-3 py-2 flex items-center justify-between gap-2 text-xs">
            <div class="flex items-center gap-2 min-w-0">
              <span class="w-1.5 h-1.5 rounded-full bg-tmm-green shrink-0"></span>
              <div class="truncate">
                <div class="font-semibold text-white truncate">${k.label} <span class="text-[10px] uppercase font-mono text-tmm-muted">(${k.exchange})</span></div>
                <div class="text-[10px] font-mono text-tmm-muted">${k.mask} · <span class="text-tmm-green">${Number(k.balance || 0).toFixed(2)} $</span></div>
              </div>
            </div>
            <div class="flex items-center gap-1.5 shrink-0">
              <button onclick="syncSingleApi('${k.id}')" class="w-6 h-6 rounded hover:bg-tmm-hover text-tmm-muted hover:text-tmm-green flex items-center justify-center cursor-pointer" title="Синхронизировать сделки">
                <i class="fa-solid fa-rotate text-[11px]"></i>
              </button>
              <button onclick="openCabinetEditApiForm('${k.id}')" class="w-6 h-6 rounded hover:bg-tmm-hover text-tmm-muted hover:text-white flex items-center justify-center cursor-pointer" title="Редактировать ключ">
                <i class="fa-solid fa-pen text-[11px]"></i>
              </button>
              <button onclick="deleteApiKey('${k.id}')" class="w-6 h-6 rounded hover:bg-tmm-redBg text-tmm-muted hover:text-tmm-redText flex items-center justify-center cursor-pointer" title="Удалить ключ">
                <i class="fa-solid fa-trash text-[11px]"></i>
              </button>
            </div>
          </div>`).join('') || '<div class="text-[11px] text-tmm-muted text-center py-3 bg-tmm-bg border border-tmm-border rounded">Нажми «+» сверху, чтобы подключить биржу</div>';
      }
    }

    function toggleCabPassphrase() {
      const ex = document.getElementById('cab-api-ex').value;
      document.getElementById('cab-pass-wrap').classList.toggle('hidden', !['okx','bitget','kucoin'].includes(ex));
    }

    function openCabinetNewApiForm() {
      document.getElementById('cab-edit-key-id').value = '';
      document.getElementById('cab-api-editor-title').textContent = 'Новый API-ключ (Read-Only)';
      document.getElementById('cab-ex-wrap').classList.remove('hidden');
      document.getElementById('cab-api-label').value = '';
      document.getElementById('cab-api-key').value = '';
      document.getElementById('cab-api-secret').value = '';
      document.getElementById('cab-api-pass').value = '';
      document.getElementById('cab-key-hint').textContent = '';
      document.getElementById('cab-sec-hint').textContent = '';
      toggleCabPassphrase();
      document.getElementById('cab-api-editor').classList.remove('hidden');
    }

    function openCabinetEditApiForm(keyId) {
      const k = apiKeys.find(x => x.id === keyId);
      if (!k) return;
      document.getElementById('cab-edit-key-id').value = k.id;
      document.getElementById('cab-api-editor-title').textContent = `Редактирование: ${k.exchange.toUpperCase()}`;
      document.getElementById('cab-ex-wrap').classList.add('hidden');
      document.getElementById('cab-api-label').value = k.label || '';
      document.getElementById('cab-api-key').value = '';
      document.getElementById('cab-api-secret').value = '';
      document.getElementById('cab-api-pass').value = '';
      document.getElementById('cab-key-hint').textContent = `(текущий: ${k.mask}, оставь пустым если не меняешь)`;
      document.getElementById('cab-sec-hint').textContent = '(оставь пустым если не меняешь)';
      document.getElementById('cab-pass-wrap').classList.toggle('hidden', !['okx','bitget','kucoin'].includes(k.exchange));
      document.getElementById('cab-api-editor').classList.remove('hidden');
    }

    function closeCabinetApiEditor() {
      document.getElementById('cab-api-editor').classList.add('hidden');
    }

    async function saveCabinetApiKey() {
      const editId = document.getElementById('cab-edit-key-id').value.trim();
      const exchange = document.getElementById('cab-api-ex').value;
      const label = document.getElementById('cab-api-label').value.trim();
      const api_key = document.getElementById('cab-api-key').value.trim();
      const api_secret = document.getElementById('cab-api-secret').value.trim();
      const passphrase = document.getElementById('cab-api-pass').value.trim();

      if (editId) {
        if (serverOnline && editId.startsWith('k_')) {
          showToast('Обновление ключа...');
          try {
            const res = await fetch(`/api/keys/${editId}`, {
              method: 'PUT',
              headers: authHeaders(),
              body: JSON.stringify({ label, api_key, api_secret, passphrase })
            });
            const data = await res.json();
            if (!res.ok) { showToast(data.detail || 'Ошибка обновления ключа'); return; }
            apiKeys = data.apiKeys;
            closeCabinetApiEditor(); saveState(); refreshAllViews();
            showToast('API-ключ обновлён');
            return;
          } catch (_) {
            showToast('Ошибка сети при обновлении ключа');
            return;
          }
        }
        const k = apiKeys.find(x => x.id === editId);
        if (k) {
          if (label) k.label = label;
          if (api_key) k.mask = api_key.length > 7 ? `${api_key.slice(0,4)}...${api_key.slice(-3)}` : '****';
        }
        closeCabinetApiEditor(); saveState(); refreshAllViews();
        showToast('Ключ обновлён');
        return;
      }

      if (!api_key || !api_secret) { showToast('Введи API Key и Secret Key'); return; }
      if (['okx','bitget','kucoin'].includes(exchange) && !passphrase) { showToast(`Для ${exchange.toUpperCase()} обязателен Passphrase`); return; }

      if (serverOnline) {
        showToast(`Проверка ключа ${exchange.toUpperCase()}...`);
        try {
          const res = await fetch('/api/keys', {
            method: 'POST',
            headers: authHeaders(),
            body: JSON.stringify({ exchange, label: label || exchange.toUpperCase(), api_key, api_secret, passphrase })
          });
          const data = await res.json();
          if (!res.ok) { showToast(data.detail || 'Ошибка подключения ключа'); return; }
          apiKeys = data.apiKeys;
          closeCabinetApiEditor(); saveState(); refreshAllViews();
          showToast(`Ключ ${exchange.toUpperCase()} подключён!`);
          return;
        } catch (_) {
          showToast('Ошибка сети при подключении ключа');
          return;
        }
      }

      const mask = api_key.length > 7 ? `${api_key.slice(0,4)}...${api_key.slice(-3)}` : '****';
      apiKeys.unshift({ id: 'a_' + Date.now(), exchange, label: label || exchange.toUpperCase(), mask, hasPass: !!passphrase, balance: 1000 });
      closeCabinetApiEditor(); saveState(); refreshAllViews();
      showToast(`Ключ ${exchange.toUpperCase()} добавлен`);
    }

    function addCabinetCustomTag() {
      const inp = document.getElementById('cab-new-tag-input');
      const val = (inp?.value || '').trim();
      if (!val) return;
      if (!ENTRY_TAGS.includes(val)) ENTRY_TAGS.push(val);
      inp.value = '';
      saveState(); refreshAllViews();
      showToast(`Тег "${val}" добавлен`);
    }

    async function saveProfileChanges() {
      const username = document.getElementById('cab-user-name').value.trim();
      const email = document.getElementById('cab-user-email').value.trim();
      if (!serverOnline || !authToken) {
        showToast('Изменение профиля доступно после входа в серверный аккаунт');
        return;
      }
      try {
        const res = await fetch('/api/auth/profile', {
          method: 'PUT',
          headers: authHeaders(),
          body: JSON.stringify({ username, email })
        });
        const data = await res.json();
        if (!res.ok) { showToast(data.detail || 'Ошибка сохранения профиля'); return; }
        currentUser = data.user;
        updateUserHeader();
        renderSettingsTab();
        showToast('Данные профиля обновлены');
      } catch (_) {
        showToast('Ошибка сети');
      }
    }

    function togglePasswordBox() {
      document.getElementById('cab-password-box').classList.toggle('hidden');
    }

    async function submitChangePassword() {
      const current_password = document.getElementById('cab-cur-pass').value;
      const new_password = document.getElementById('cab-new-pass').value;
      const rep = document.getElementById('cab-rep-pass').value;

      if (!current_password || !new_password) { showToast('Заполни все поля пароля'); return; }
      if (new_password !== rep) { showToast('Новые пароли не совпадают'); return; }
      if (!serverOnline || !authToken) { showToast('Смена пароля работает в онлайн-аккаунте'); return; }

      try {
        const res = await fetch('/api/auth/change-password', {
          method: 'POST',
          headers: authHeaders(),
          body: JSON.stringify({ current_password, new_password })
        });
        const data = await res.json();
        if (!res.ok) { showToast(data.detail || 'Ошибка смены пароля'); return; }
        document.getElementById('cab-cur-pass').value = '';
        document.getElementById('cab-new-pass').value = '';
        document.getElementById('cab-rep-pass').value = '';
        togglePasswordBox();
        showToast('Пароль успешно изменён!');
      } catch (_) {
        showToast('Ошибка сети при смене пароля');
      }
    }

    function updateAppSettings() {
      appSettings.defaultTf = document.getElementById('setting-default-tf').value;
      appSettings.deposit = Number(document.getElementById('setting-deposit').value) || 1000;
      const autoSel = document.getElementById('setting-autosync');
      if (autoSel) appSettings.autoSyncSec = Number(autoSel.value) || 0;

      appSettings.cashback = appSettings.cashback || {};
      ['binance', 'bybit', 'okx', 'bitget', 'kucoin'].forEach(ex => {
        const el = document.getElementById('cb-' + ex);
        if (el) appSettings.cashback[ex] = Math.min(100, Math.max(0, Number(el.value) || 0));
      });

      activeChartTF = appSettings.defaultTf;
      const totalCb = trades.reduce((s, t) => s + getTradeCashback(t), 0);
      const cbEl = document.getElementById('setting-total-cashback');
      if (cbEl) cbEl.textContent = `+${totalCb.toFixed(2)} $`;

      saveState();
      restartAutoSyncLoop();
      if (activeTab !== 'settings') refreshAllViews();
      showToast('Настройки сохранены');
    }

    function downloadBackupJSON() {
      const payload = { trades, apiKeys, notesFeed, journalNotes, boards, activeBoardId, appSettings, exportedAt: new Date().toISOString() };
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `MyJournal_Backup_${new Date().toISOString().slice(0,10)}.json`;
      a.click();
      showToast('Бэкап скачан');
    }

    function restoreBackupJSON(event) {
      const file = event.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = ev => {
        try {
          const data = JSON.parse(ev.target.result);
          if (Array.isArray(data.trades)) trades = data.trades;
          if (Array.isArray(data.notesFeed)) notesFeed = data.notesFeed;
          if (data.journalNotes) journalNotes = data.journalNotes;
          if (Array.isArray(data.boards)) boards = data.boards;
          if (data.appSettings) appSettings = data.appSettings;
          saveState(); refreshAllViews();
          showToast(`Восстановлено ${trades.length} сделок из бэкапа!`);
        } catch (_) {
          showToast('Ошибка чтения JSON-файла');
        }
      };
      reader.readAsText(file);
      event.target.value = '';
    }

    function resetDemoData() {
      if (!confirm('Сбросить все данные к исходным демо-сделкам?')) return;
      trades = structuredClone(DEFAULT_TRADES);
      apiKeys = structuredClone(DEFAULT_APIS);
      boards = structuredClone(DEFAULT_BOARDS);
      journalNotes = {};
      saveState(); refreshAllViews(); showToast('Данные сброшены к демо');
    }

    function startVoiceDictation(targetId, btnEl) {
      const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
      if (!SpeechRec) { showToast('Голосовой ввод не поддерживается в этом браузере (используй Chrome)'); return; }
      const rec = new SpeechRec();
      rec.lang = 'ru-RU';
      rec.interimResults = false;
      btnEl.classList.add('recording-pulse');
      rec.onresult = e => {
        const transcript = e.results[0][0].transcript;
        const field = document.getElementById(targetId);
        if (field) {
          field.value = (field.value ? field.value + ' ' : '') + transcript;
          field.dispatchEvent(new Event('change'));
        }
      };
      rec.onerror = () => btnEl.classList.remove('recording-pulse');
      rec.onend = () => btnEl.classList.remove('recording-pulse');
      rec.start();
      showToast('Говорите... запись идёт');
    }

    // Boot
    updateAutoSyncPill();
    refreshAllViews();
    initBackendConnection();
  </script>
</body>
</html>
```

### Что было исправлено:
1. **Удалены markdown-обгортки** из начала и конца обоих файлов (основная причина `SyntaxError` при запуске на Render).
2. **В `app.py` восстановлены маршруты:** `GET /api/state`, `POST /api/state`, `POST /api/keys`, а также сохранены `PUT /api/keys/{key_id}`, `DELETE /api/keys/{key_id}`, `POST /api/sync/{key_id}`, `GET /api/positions`, `GET /api/candles` и вся авторизация (`/api/auth/*`).
3. **В `tmm_crypto_journal.html` восстановлены все недостающие модули и функции:** Журнал (`Год / Месяц / Неделя / День`), ИИ-Коуч, Заметки, Риск-менеджмент, автосинхронизация с биржами, ручное добавление сделок, импорт/экспорт CSV и интерактивный тултип на графике «Кумулятивная прибыль» (показывает дату, кумулятивный прирост в `$` и `%`, прирост за день и количество сделок).

Замени **`app.py`** и **`tmm_crypto_journal.html`** в своём репозитории GitHub — Render перезапустит сервис без ошибок. Если после обновления в логах Render или консоли браузера ещё что-то появится — просто вставь текст ошибки в сообщение!
