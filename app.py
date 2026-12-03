"""
MY JOURNAL — Self-Hosted Crypto Trading Journal Backend
Ready for Termux, Dedicated VPS & Render.com
Supports: Multi-User Private Accounts + Binance Futures, Bybit, OKX, KuCoin Futures, Bitget
Local SQLite storage for executions, funding events & historical candlestick cache (including 1s aggTrades).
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
from typing import Any, Dict, List, Optional

import ccxt
import requests
from cryptography.fernet import Fernet
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.getenv("DB_PATH", os.path.join(BASE_DIR, "journal.db"))
APP_SECRET = os.getenv("APP_SECRET", "my_journal_default_secret_change_me")
HTML_PATH = os.path.join(BASE_DIR, "tmm_crypto_journal.html")

_FERNET_KEY = base64.urlsafe_b64encode(hashlib.sha256(APP_SECRET.encode("utf-8")).digest())
_FERNET = Fernet(_FERNET_KEY)

PUBLIC_EXCHANGE_CACHE: Dict[str, Any] = {}

app = FastAPI(title="My Journal Crypto Trading Backend", version="4.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =============================================================================
# DATABASE & SECURITY HELPERS
# =============================================================================
def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=20.0)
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
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS api_keys (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                exchange TEXT NOT NULL,
                label TEXT NOT NULL,
                mask TEXT NOT NULL,
                api_key_enc TEXT NOT NULL,
                api_secret_enc TEXT NOT NULL,
                passphrase_enc TEXT DEFAULT '',
                has_pass INTEGER DEFAULT 0,
                balance REAL DEFAULT 0,
                last_sync_ts INTEGER DEFAULT 0,
                last_sync_status TEXT DEFAULT 'ok',
                last_sync_error TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS user_state (
                user_id TEXT PRIMARY KEY,
                state_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS kv_store (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS executions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL,
                key_id TEXT NOT NULL,
                exchange TEXT NOT NULL,
                symbol TEXT NOT NULL,
                exec_id TEXT NOT NULL,
                ts INTEGER NOT NULL,
                side TEXT NOT NULL,
                qty REAL NOT NULL,
                price REAL NOT NULL,
                cost REAL NOT NULL,
                fee REAL DEFAULT 0,
                taker_or_maker TEXT DEFAULT '',
                order_type TEXT DEFAULT '',
                info_json TEXT DEFAULT '{}',
                UNIQUE(user_id, exchange, symbol, exec_id)
            );
            CREATE INDEX IF NOT EXISTS idx_exec_user_key_ts ON executions(user_id, key_id, ts);
            CREATE TABLE IF NOT EXISTS funding_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL,
                key_id TEXT NOT NULL,
                exchange TEXT NOT NULL,
                ticker TEXT NOT NULL,
                ts INTEGER NOT NULL,
                amount REAL NOT NULL,
                UNIQUE(user_id, exchange, ticker, ts, amount)
            );
            CREATE TABLE IF NOT EXISTS candle_cache (
                exchange TEXT NOT NULL,
                ticker TEXT NOT NULL,
                tf TEXT NOT NULL,
                ts INTEGER NOT NULL,
                open REAL NOT NULL,
                high REAL NOT NULL,
                low REAL NOT NULL,
                close REAL NOT NULL,
                vol REAL NOT NULL,
                PRIMARY KEY (exchange, ticker, tf, ts)
            );
            CREATE TABLE IF NOT EXISTS candle_ranges (
                exchange TEXT NOT NULL,
                ticker TEXT NOT NULL,
                tf TEXT NOT NULL,
                start_ms INTEGER NOT NULL,
                end_ms INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (exchange, ticker, tf, start_ms, end_ms)
            );
            """
        )
        # Safe migrations for existing databases
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(api_keys)").fetchall()]
        if "last_sync_ts" not in cols:
            conn.execute("ALTER TABLE api_keys ADD COLUMN last_sync_ts INTEGER DEFAULT 0")
        if "last_sync_status" not in cols:
            conn.execute("ALTER TABLE api_keys ADD COLUMN last_sync_status TEXT DEFAULT 'ok'")
        if "last_sync_error" not in cols:
            conn.execute("ALTER TABLE api_keys ADD COLUMN last_sync_error TEXT DEFAULT ''")
        conn.commit()
    finally:
        conn.close()


init_db()


def encrypt_str(plain: str) -> str:
    if not plain:
        return ""
    return _FERNET.encrypt(plain.encode("utf-8")).decode("utf-8")


def decrypt_str(token: str) -> str:
    if not token:
        return ""
    try:
        return _FERNET.decrypt(token.encode("utf-8")).decode("utf-8")
    except Exception:
        return ""


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, expected_hex = stored.split("$", 1)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def get_current_user(authorization: Optional[str] = Header(None)) -> Dict[str, Any]:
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
            raise HTTPException(status_code=401, detail="Сессия истекла или недействительна")
        return dict(row)
    finally:
        conn.close()


def list_public_api_keys(user_id: str) -> List[Dict[str, Any]]:
    conn = get_db()
    try:
        rows = conn.execute(
            """
            SELECT id, exchange, label, mask, has_pass, balance,
                   last_sync_ts, last_sync_status, last_sync_error
            FROM api_keys
            WHERE user_id = ?
            ORDER BY created_at DESC
            """,
            (user_id,),
        ).fetchall()
        return [
            {
                "id": r["id"],
                "exchange": r["exchange"],
                "label": r["label"],
                "mask": r["mask"],
                "hasPass": bool(r["has_pass"]),
                "balance": float(r["balance"] or 0.0),
                "lastSyncTs": int(r["last_sync_ts"] or 0),
                "lastSyncStatus": r["last_sync_status"] or "ok",
                "lastSyncError": r["last_sync_error"] or "",
            }
            for r in rows
        ]
    finally:
        conn.close()


# =============================================================================
# PYDANTIC SCHEMAS
# =============================================================================
class RegisterReq(BaseModel):
    username: str
    email: str
    password: str


class LoginReq(BaseModel):
    login: str
    password: str


class ProfileReq(BaseModel):
    username: str
    email: str


class ChangePasswordReq(BaseModel):
    current_password: str
    new_password: str


class StateSaveReq(BaseModel):
    trades: List[Dict[str, Any]] = []
    notesFeed: List[Dict[str, Any]] = []
    journalNotes: Dict[str, Any] = {}
    boards: List[Dict[str, Any]] = []
    activeBoardId: str = "main"
    appSettings: Dict[str, Any] = {}


class ApiKeyCreateReq(BaseModel):
    exchange: str
    label: str = ""
    api_key: str
    api_secret: str
    passphrase: str = ""


class ApiKeyUpdateReq(BaseModel):
    label: str = ""
    api_key: str = ""
    api_secret: str = ""
    passphrase: str = ""


class SyncReq(BaseModel):
    symbols: List[str] = []
    limit: int = 100
    full_sync: bool = False


# =============================================================================
# EXCHANGE HELPERS & TRADE RECONSTRUCTION
# =============================================================================
def normalize_symbol(raw: str) -> str:
    s = raw.upper().strip().replace("-", "").replace("_", "")
    if "/" in s:
        if ":" in s:
            return s
        base, quote = s.split("/", 1)
        return f"{base}/{quote}:{quote}"
    for q in ("USDT", "USDC", "USD"):
        if s.endswith(q) and len(s) > len(q):
            base = s[: -len(q)]
            return f"{base}/{q}:{q}"
    return s


def build_exchange(ex_id: str, api_key: str = "", api_secret: str = "", passphrase: str = ""):
    ex_id = ex_id.lower().strip()
    cfg: Dict[str, Any] = {
        "enableRateLimit": True,
        "timeout": 20000,
    }
    if api_key and api_secret:
        cfg["apiKey"] = api_key
        cfg["secret"] = api_secret
        if passphrase:
            cfg["password"] = passphrase

    if ex_id == "binance":
        cfg["options"] = {"defaultType": "future"}
        return ccxt.binance(cfg)
    if ex_id == "bybit":
        cfg["options"] = {"defaultType": "linear"}
        return ccxt.bybit(cfg)
    if ex_id == "okx":
        cfg["options"] = {"defaultType": "swap"}
        return ccxt.okx(cfg)
    if ex_id == "bitget":
        cfg["options"] = {"defaultType": "swap"}
        return ccxt.bitget(cfg)
    if ex_id == "kucoin":
        return ccxt.kucoinfutures(cfg)
    raise HTTPException(status_code=400, detail=f"Неподдерживаемая биржа: {ex_id}")


def format_duration(ms: int) -> str:
    if ms < 0:
        ms = 0
    if ms < 1000:
        return f"{ms} мс"
    sec = ms // 1000
    if sec < 60:
        return f"{sec} с"
    mins, rem_s = divmod(sec, 60)
    if mins < 60:
        return f"{mins} мин {rem_s} с" if rem_s else f"{mins} мин"
    hrs, rem_m = divmod(mins, 60)
    if hrs < 24:
        return f"{hrs} ч {rem_m} мин"
    days, rem_h = divmod(hrs, 24)
    return f"{days} д {rem_h} ч"


def fetch_screener_metrics(ex: Any, sym: str) -> Dict[str, str]:
    default = {"natr": "1,20%", "vol24": "—", "range24": "—"}
    try:
        ticker = ex.fetch_ticker(sym)
        qv = float(ticker.get("quoteVolume") or 0)
        high = float(ticker.get("high") or 0)
        low = float(ticker.get("low") or 0)
        if qv >= 1_000_000_000:
            vol_str = f"{qv / 1_000_000_000:.2f} млрд $".replace(".", ",")
        elif qv >= 1_000_000:
            vol_str = f"{qv / 1_000_000:.0f} млн $"
        elif qv > 0:
            vol_str = f"{qv:,.0f} $"
        else:
            vol_str = "—"
        rng = ((high - low) / low * 100) if (high > 0 and low > 0) else 0
        default["vol24"] = vol_str
        default["range24"] = f"{rng:.2f}%".replace(".", ",") if rng > 0 else "—"
    except Exception:
        pass
    return default


def _extract_position_bucket(fill: Dict[str, Any]) -> str:
    info = fill.get("info") or {}
    # Binance Hedge Mode: LONG / SHORT / BOTH
    ps = str(info.get("positionSide") or "").upper()
    if ps in ("LONG", "SHORT"):
        return ps
    # Bybit v5: positionIdx 1=LONG, 2=SHORT, 0=One-Way
    pidx = info.get("positionIdx")
    if str(pidx) == "1":
        return "LONG"
    if str(pidx) == "2":
        return "SHORT"
    # OKX: posSide long / short / net
    okx_ps = str(info.get("posSide") or "").upper()
    if okx_ps in ("LONG", "SHORT"):
        return okx_ps
    return "NET"


def _detect_sl_tp_action(fill: Dict[str, Any]) -> Optional[str]:
    info = fill.get("info") or {}
    stop_type = str(info.get("stopOrderType") or info.get("origType") or info.get("type") or "").upper()
    if "TAKE_PROFIT" in stop_type or stop_type == "TAKEPROFIT":
        return "tp"
    if "STOP" in stop_type or stop_type == "STOPLOSS":
        return "sl"
    return None


def aggregate_fills_to_trades(
    fills: List[Dict[str, Any]],
    ex_id: str,
    screener_cache: Dict[str, Dict[str, str]],
    balance_usdt: float,
    funding_events: Optional[List[Dict[str, Any]]] = None,
    account_label: str = "",
    sl_tp_map: Optional[Dict[str, List[Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """
    Reconstructs complete trades from raw exchange executions.
    Preserves every individual fill (entries, adds, partial exits, final exit, SL/TP),
    separates Hedge Mode LONG/SHORT buckets, handles One-Way position flips,
    and attaches trading fees + funding within the holding interval.
    """
    funding_by_ticker: Dict[str, List[Dict[str, Any]]] = {}
    for fe in (funding_events or []):
        t_raw = str(fe.get("ticker") or "").upper().strip()
        if t_raw:
            funding_by_ticker.setdefault(t_raw, []).append(fe)

    # Deduplicate fills and sort chronologically
    dedup: Dict[str, Dict[str, Any]] = {}
    for f in fills:
        sym = str(f.get("symbol") or "UNKNOWN")
        ts = int(f.get("timestamp") or 0)
        qty = float(f.get("amount") or 0)
        price = float(f.get("price") or 0)
        side = str(f.get("side") or "buy").lower()
        if qty <= 0 or price <= 0:
            continue
        fid = str(f.get("id") or f"{ts}_{side}_{price:.8f}_{qty:.8f}")
        dedup[f"{sym}_{fid}"] = f

    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for f in sorted(dedup.values(), key=lambda x: int(x.get("timestamp") or 0)):
        sym = str(f.get("symbol") or "UNKNOWN")
        bucket = _extract_position_bucket(f)
        grouped.setdefault(f"{sym}||{bucket}", []).append(f)

    reconstructed_trades: List[Dict[str, Any]] = []
    eps = 1e-8

    def _finalize_trade(
        sym: str,
        bucket: str,
        pos_side: str,
        pos_fills: List[Dict[str, Any]],
        total_entry_qty: float,
        total_entry_cost: float,
        total_exit_qty: float,
        total_exit_cost: float,
        total_fee: float,
        realized_pnl_exch: float,
        has_exchange_rpnl: bool,
        is_open: bool,
        issues: List[str],
    ) -> Dict[str, Any]:
        ticker = sym.split(":")[0].replace("/", "")
        open_ts = int(pos_fills[0]["ts"])
        close_ts = int(pos_fills[-1]["ts"])
        dt_open = datetime.fromtimestamp(open_ts / 1000.0, tz=timezone.utc)
        dt_close = datetime.fromtimestamp(close_ts / 1000.0, tz=timezone.utc)

        avg_entry = (total_entry_cost / total_entry_qty) if total_entry_qty > eps else pos_fills[0]["price"]
        avg_exit = (total_exit_cost / total_exit_qty) if total_exit_qty > eps else pos_fills[-1]["price"]

        # Calculate realized PnL accurately
        if has_exchange_rpnl:
            gross_pnl = realized_pnl_exch
        elif total_exit_qty > eps and total_entry_qty > eps:
            closed_qty = min(total_entry_qty, total_exit_qty)
            gross_pnl = (avg_exit - avg_entry) * closed_qty * (1.0 if pos_side == "LONG" else -1.0)
        else:
            gross_pnl = 0.0

        # Attach funding fees that occurred during holding period
        funding_sum = 0.0
        for fe in funding_by_ticker.get(ticker, []):
            fts = int(fe.get("ts") or 0)
            if open_ts <= fts <= close_ts + 5000:
                funding_sum += float(fe.get("amount") or 0.0)

        net_pnl = gross_pnl - total_fee + funding_sum
        pct = ((avg_exit - avg_entry) / avg_entry * 100.0 * (1.0 if pos_side == "LONG" else -1.0)) if avg_entry > eps else 0.0
        vol_usd = round(max(total_entry_cost, total_exit_cost), 2)
        dep_base = max(balance_usdt, 100.0)

        # Detect historical SL/TP orders attached near this trade
        sl_price = None
        tp_price = None
        for ho in (sl_tp_map or {}).get(ticker, []):
            hts = int(ho.get("ts") or 0)
            if open_ts - 60_000 <= hts <= close_ts + 120_000:
                if ho.get("kind") == "sl":
                    sl_price = float(ho["price"])
                elif ho.get("kind") == "tp":
                    tp_price = float(ho["price"])

        # Mark final exit clearly
        if not is_open:
            for pf in reversed(pos_fills):
                if pf["action"] in ("partial_exit", "sl", "tp"):
                    if pf["action"] == "partial_exit":
                        pf["action"] = "final_exit"
                    break

        first_order_type = pos_fills[0].get("orderType") or "market"
        return {
            "id": f"ex_{ex_id}_{ticker}_{pos_side}_{open_ts}",
            "ticker": ticker,
            "category": "Скальпинг",
            "side": pos_side,
            "entryOrderType": first_order_type,
            "pct": round(pct, 2),
            "exchange": ex_id,
            "accountLabel": account_label,
            "positionMode": "Hedge" if bucket in ("LONG", "SHORT") else "One-Way",
            "isOpen": is_open,
            "reasons": [],
            "date": dt_open.strftime("%Y-%m-%d"),
            "time": dt_open.strftime("%H:%M:%S"),
            "closeDate": dt_close.strftime("%Y-%m-%d"),
            "closeTime": dt_close.strftime("%H:%M:%S"),
            "openTs": open_ts,
            "closeTs": close_ts,
            "duration": format_duration(close_ts - open_ts),
            "depX": round(vol_usd / dep_base, 2),
            "screener": screener_cache.get(sym, {"natr": "—", "vol24": "—", "range24": "—"}),
            "entry": round(avg_entry, 6),
            "exit": round(avg_exit, 6),
            "slPrice": sl_price,
            "tpPrice": tp_price,
            "qty": round(max(total_entry_qty, total_exit_qty), 4),
            "pnl": round(net_pnl, 2),
            "realizedPnl": round(gross_pnl, 2),
            "funding": round(funding_sum, 4),
            "volume": vol_usd,
            "fee": round(total_fee, 4),
            "description": "",
            "conclusion": "",
            "videoUrl": "",
            "screenshotUrl": "",
            "drawings": [],
            "dataIssues": issues,
            "orders": pos_fills,
        }

    for key, sym_fills in grouped.items():
        sym, bucket = key.split("||", 1)
        pos_qty = 0.0
        pos_side: Optional[str] = None
        cur_fills: List[Dict[str, Any]] = []
        entry_qty = 0.0
        entry_cost = 0.0
        exit_qty = 0.0
        exit_cost = 0.0
        fee_acc = 0.0
        rpnl_acc = 0.0
        has_rpnl = False
        issues: List[str] = []

        for f in sym_fills:
            ts = int(f.get("timestamp") or 0)
            side = str(f.get("side") or "buy").lower()
            qty = float(f.get("amount") or 0)
            price = float(f.get("price") or 0)
            fee = abs(float((f.get("fee") or {}).get("cost") or 0))
            info = f.get("info") or {}
            is_maker = str(f.get("takerOrMaker") or "").lower() == "maker"
            order_type = "limit" if is_maker else "market"

            # Exchange-provided realized PnL if present
            ex_rpnl = 0.0
            for rk in ("realizedPnl", "closedPnl", "pnl", "realisedPnl"):
                if info.get(rk) not in (None, "", "0", 0):
                    try:
                        ex_rpnl = float(info[rk])
                        break
                    except Exception:
                        pass

            sl_tp_tag = _detect_sl_tp_action(f)
            dt_f = datetime.fromtimestamp(ts / 1000.0, tz=timezone.utc)
            signed_qty = qty if side == "buy" else -qty

            # Opening a new position
            if abs(pos_qty) <= eps:
                pos_side = bucket if bucket in ("LONG", "SHORT") else ("LONG" if side == "buy" else "SHORT")
                is_closing_orphan = (
                    (bucket == "LONG" and side == "sell") or (bucket == "SHORT" and side == "buy")
                )
                if is_closing_orphan:
                    issues.append("Начало позиции старше загруженного периода истории")
                    exit_qty = qty
                    exit_cost = qty * price
                    action = sl_tp_tag or "partial_exit"
                else:
                    pos_qty = signed_qty
                    entry_qty = qty
                    entry_cost = qty * price
                    action = "entry"
                fee_acc = fee
                rpnl_acc = ex_rpnl
                has_rpnl = abs(ex_rpnl) > eps
                cur_fills = [{
                    "side": "Покупка" if side == "buy" else "Продажа",
                    "action": action,
                    "orderType": order_type,
                    "date": dt_f.strftime("%Y-%m-%d"),
                    "time": dt_f.strftime("%H:%M:%S"),
                    "ts": ts,
                    "qty": round(qty, 4),
                    "price": price,
                    "sum": round(qty * price, 2),
                    "pnl": round(ex_rpnl, 2),
                    "fee": round(fee, 4),
                }]
                if is_closing_orphan:
                    reconstructed_trades.append(
                        _finalize_trade(
                            sym, bucket, pos_side, cur_fills,
                            entry_qty, entry_cost, exit_qty, exit_cost,
                            fee_acc, rpnl_acc, has_rpnl, False, issues,
                        )
                    )
                    pos_qty = 0.0
                    pos_side = None
                    cur_fills = []
                    entry_qty = entry_cost = exit_qty = exit_cost = fee_acc = rpnl_acc = 0.0
                    has_rpnl = False
                    issues = []
                continue

            # Same direction -> adding to position
            same_dir = (pos_qty > 0 and signed_qty > 0) or (pos_qty < 0 and signed_qty < 0)
            if same_dir:
                pos_qty += signed_qty
                entry_qty += qty
                entry_cost += qty * price
                fee_acc += fee
                cur_fills.append({
                    "side": "Покупка" if side == "buy" else "Продажа",
                    "action": "add",
                    "orderType": order_type,
                    "date": dt_f.strftime("%Y-%m-%d"),
                    "time": dt_f.strftime("%H:%M:%S"),
                    "ts": ts,
                    "qty": round(qty, 4),
                    "price": price,
                    "sum": round(qty * price, 2),
                    "pnl": 0.0,
                    "fee": round(fee, 4),
                })
                continue

            # Opposite direction -> partial close, full close, or position flip
            closing_part = min(abs(pos_qty), qty)
            rem_flip = qty - closing_part
            close_fee = fee * (closing_part / qty) if qty > eps else fee

            exit_qty += closing_part
            exit_cost += closing_part * price
            fee_acc += close_fee
            rpnl_acc += ex_rpnl
            if abs(ex_rpnl) > eps:
                has_rpnl = True

            new_pos_qty = pos_qty + (closing_part if side == "buy" else -closing_part)
            is_full_close = abs(new_pos_qty) <= eps or rem_flip > eps
            act_lbl = sl_tp_tag or ("final_exit" if is_full_close else "partial_exit")

            cur_fills.append({
                "side": "Покупка" if side == "buy" else "Продажа",
                "action": act_lbl,
                "orderType": order_type,
                "date": dt_f.strftime("%Y-%m-%d"),
                "time": dt_f.strftime("%H:%M:%S"),
                "ts": ts,
                "qty": round(closing_part, 4),
                "price": price,
                "sum": round(closing_part * price, 2),
                "pnl": round(ex_rpnl, 2),
                "fee": round(close_fee, 4),
            })

            if is_full_close:
                reconstructed_trades.append(
                    _finalize_trade(
                        sym, bucket, pos_side or "LONG", cur_fills,
                        entry_qty, entry_cost, exit_qty, exit_cost,
                        fee_acc, rpnl_acc, has_rpnl, False, issues,
                    )
                )
                # Reset or open flipped position
                if rem_flip > eps:
                    flip_fee = fee - close_fee
                    pos_side = "LONG" if side == "buy" else "SHORT"
                    pos_qty = rem_flip if side == "buy" else -rem_flip
                    entry_qty = rem_flip
                    entry_cost = rem_flip * price
                    exit_qty = exit_cost = rpnl_acc = 0.0
                    fee_acc = flip_fee
                    has_rpnl = False
                    issues = []
                    cur_fills = [{
                        "side": "Покупка" if side == "buy" else "Продажа",
                        "action": "entry",
                        "orderType": order_type,
                        "date": dt_f.strftime("%Y-%m-%d"),
                        "time": dt_f.strftime("%H:%M:%S"),
                        "ts": ts,
                        "qty": round(rem_flip, 4),
                        "price": price,
                        "sum": round(rem_flip * price, 2),
                        "pnl": 0.0,
                        "fee": round(flip_fee, 4),
                    }]
                else:
                    pos_qty = 0.0
                    pos_side = None
                    cur_fills = []
                    entry_qty = entry_cost = exit_qty = exit_cost = fee_acc = rpnl_acc = 0.0
                    has_rpnl = False
                    issues = []
            else:
                pos_qty = new_pos_qty

        # Still open position at the end of history
        if cur_fills and abs(pos_qty) > eps:
            issues.append("Позиция ещё открыта или не закрыта в истории")
            reconstructed_trades.append(
                _finalize_trade(
                    sym, bucket, pos_side or "LONG", cur_fills,
                    entry_qty, entry_cost, exit_qty, exit_cost,
                    fee_acc, rpnl_acc, has_rpnl, True, issues,
                )
            )

    reconstructed_trades.sort(key=lambda t: int(t.get("openTs") or 0), reverse=True)
    return {
        "trades": reconstructed_trades,
        "report": {
            "totalFillsProcessed": len(dedup),
            "reconstructedTrades": len(reconstructed_trades),
        },
    }


# =============================================================================
# STATIC & HEALTH ROUTES
# =============================================================================
@app.get("/")
def serve_frontend():
    if not os.path.exists(HTML_PATH):
        raise HTTPException(status_code=404, detail="tmm_crypto_journal.html не найден")
    return FileResponse(HTML_PATH, media_type="text/html; charset=utf-8")


@app.get("/api/health")
def api_health():
    return {"status": "ok", "ts": int(time.time() * 1000)}


# =============================================================================
# AUTH ROUTES
# =============================================================================
@app.post("/api/auth/register")
def auth_register(req: RegisterReq):
    username = req.username.strip()
    email = req.email.strip().lower()
    if len(username) < 2:
        raise HTTPException(status_code=400, detail="Имя пользователя минимум 2 символа")
    if "@" not in email:
        raise HTTPException(status_code=400, detail="Введи корректный Email")
    if len(req.password) < 6:
        raise HTTPException(status_code=400, detail="Пароль должен быть минимум 6 символов")

    uid = "usr_" + secrets.token_hex(6)
    token = secrets.token_urlsafe(32)
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db()
    try:
        exists = conn.execute(
            "SELECT 1 FROM users WHERE lower(email) = ? OR lower(username) = ?",
            (email, username.lower()),
        ).fetchone()
        if exists:
            raise HTTPException(status_code=400, detail="Пользователь с таким Email или именем уже существует")
        conn.execute(
            "INSERT INTO users (id, username, email, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
            (uid, username, email, hash_password(req.password), now_iso),
        )
        conn.execute("INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)", (token, uid, now_iso))
        conn.commit()
    finally:
        conn.close()
    return {"token": token, "user": {"id": uid, "username": username, "email": email}}


@app.post("/api/auth/login")
def auth_login(req: LoginReq):
    login_val = req.login.strip().lower()
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE lower(email) = ? OR lower(username) = ?",
            (login_val, login_val),
        ).fetchone()
        if not row or not verify_password(req.password, row["password_hash"]):
            raise HTTPException(status_code=401, detail="Неверный логин или пароль")
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
            (token, row["id"], datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()
        return {
            "token": token,
            "user": {"id": row["id"], "username": row["username"], "email": row["email"]},
        }
    finally:
        conn.close()


@app.get("/api/auth/me")
def auth_me(authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    return {"user": user}


@app.post("/api/auth/logout")
def auth_logout(authorization: Optional[str] = Header(None)):
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ", 1)[1].strip()
        conn = get_db()
        try:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
        finally:
            conn.close()
    return {"ok": True}


@app.put("/api/auth/profile")
def auth_update_profile(req: ProfileReq, authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    username = req.username.strip()
    email = req.email.strip().lower()
    if len(username) < 2 or "@" not in email:
        raise HTTPException(status_code=400, detail="Проверь имя и Email")
    conn = get_db()
    try:
        conn.execute(
            "UPDATE users SET username = ?, email = ? WHERE id = ?",
            (username, email, user["id"]),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Имя или Email уже заняты")
    finally:
        conn.close()
    return {"user": {"id": user["id"], "username": username, "email": email}}


@app.post("/api/auth/change-password")
def auth_change_password(req: ChangePasswordReq, authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    if len(req.new_password) < 6:
        raise HTTPException(status_code=400, detail="Новый пароль минимум 6 символов")
    conn = get_db()
    try:
        row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user["id"],)).fetchone()
        if not row or not verify_password(req.current_password, row["password_hash"]):
            raise HTTPException(status_code=400, detail="Текущий пароль неверный")
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (hash_password(req.new_password), user["id"]),
        )
        conn.commit()
    finally:
        conn.close()
    return {"ok": True}


# =============================================================================
# USER STATE & API KEYS ROUTES
# =============================================================================
@app.get("/api/state")
def get_user_state(authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    uid = user["id"]
    conn = get_db()
    try:
        row = conn.execute("SELECT state_json FROM user_state WHERE user_id = ?", (uid,)).fetchone()
    finally:
        conn.close()

    state: Dict[str, Any] = {}
    if row and row["state_json"]:
        try:
            state = json.loads(row["state_json"])
        except Exception:
            state = {}

    return {
        "trades": state.get("trades", []),
        "notesFeed": state.get("notesFeed", []),
        "journalNotes": state.get("journalNotes", {}),
        "boards": state.get("boards", []),
        "activeBoardId": state.get("activeBoardId", "main"),
        "appSettings": state.get("appSettings", {}),
        "apiKeys": list_public_api_keys(uid),
    }


@app.post("/api/state")
def save_user_state(req: StateSaveReq, authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    uid = user["id"]
    payload = req.model_dump()
    conn = get_db()
    try:
        conn.execute(
            """
            INSERT INTO user_state (user_id, state_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET state_json = excluded.state_json, updated_at = excluded.updated_at
            """,
            (uid, json.dumps(payload, ensure_ascii=False), datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()
    finally:
        conn.close()
    return {"ok": True}


@app.post("/api/keys")
def create_api_key(req: ApiKeyCreateReq, authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    uid = user["id"]
    ex_id = req.exchange.lower().strip()
    api_key = req.api_key.strip()
    api_secret = req.api_secret.strip()
    passphrase = req.passphrase.strip()
    if not api_key or not api_secret:
        raise HTTPException(status_code=400, detail="API Key и Secret Key обязательны")

    balance_usdt = 0.0
    warning_msg = ""
    try:
        ex = build_exchange(ex_id, api_key, api_secret, passphrase)
        bal = ex.fetch_balance()
        usdt = bal.get("USDT") or bal.get("USDC") or {}
        balance_usdt = float(usdt.get("total") or usdt.get("free") or 0.0)
    except Exception as e:
        warning_msg = f"Ключ сохранён, но баланс проверить не удалось ({str(e)[:90]})"

    key_id = "k_" + secrets.token_hex(6)
    mask = f"{api_key[:4]}...{api_key[-3:]}" if len(api_key) > 7 else "****"
    label = req.label.strip() or ex_id.upper()
    conn = get_db()
    try:
        conn.execute(
            """
            INSERT INTO api_keys
            (id, user_id, exchange, label, mask, api_key_enc, api_secret_enc, passphrase_enc, has_pass, balance, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                key_id,
                uid,
                ex_id,
                label,
                mask,
                encrypt_str(api_key),
                encrypt_str(api_secret),
                encrypt_str(passphrase),
                1 if passphrase else 0,
                balance_usdt,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        conn.commit()
    finally:
        conn.close()

    return {"ok": True, "apiKeys": list_public_api_keys(uid), "warning": warning_msg}


@app.put("/api/keys/{key_id}")
def update_api_key(key_id: str, req: ApiKeyUpdateReq, authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    uid = user["id"]
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT * FROM api_keys WHERE id = ? AND user_id = ?",
            (key_id, uid),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Ключ не найден")

        new_label = req.label.strip() or row["label"]
        new_mask = row["mask"]
        new_key_enc = row["api_key_enc"]
        new_sec_enc = row["api_secret_enc"]
        new_pass_enc = row["passphrase_enc"]
        new_has_pass = row["has_pass"]

        if req.api_key.strip():
            ak = req.api_key.strip()
            new_key_enc = encrypt_str(ak)
            new_mask = f"{ak[:4]}...{ak[-3:]}" if len(ak) > 7 else "****"
        if req.api_secret.strip():
            new_sec_enc = encrypt_str(req.api_secret.strip())
        if req.passphrase.strip():
            new_pass_enc = encrypt_str(req.passphrase.strip())
            new_has_pass = 1

        conn.execute(
            """
            UPDATE api_keys
            SET label = ?, mask = ?, api_key_enc = ?, api_secret_enc = ?, passphrase_enc = ?, has_pass = ?
            WHERE id = ? AND user_id = ?
            """,
            (new_label, new_mask, new_key_enc, new_sec_enc, new_pass_enc, new_has_pass, key_id, uid),
        )
        conn.commit()
    finally:
        conn.close()
    return {"ok": True, "apiKeys": list_public_api_keys(uid)}


@app.delete("/api/keys/{key_id}")
def delete_api_key(key_id: str, authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    uid = user["id"]
    conn = get_db()
    try:
        conn.execute("DELETE FROM api_keys WHERE id = ? AND user_id = ?", (key_id, uid))
        conn.commit()
    finally:
        conn.close()
    return {"ok": True, "apiKeys": list_public_api_keys(uid)}


# =============================================================================
# MANUAL / INCREMENTAL MULTI-EXCHANGE SYNC
# =============================================================================
@app.post("/api/sync/{key_id}")
def sync_exchange_trades(key_id: str, req: SyncReq, authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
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
        raise HTTPException(status_code=404, detail="API-ключ не найден")

    ex_id = row["exchange"].lower()
    account_label = row["label"] or ex_id.upper()
    api_key = decrypt_str(row["api_key_enc"])
    api_secret = decrypt_str(row["api_secret_enc"])
    passphrase = decrypt_str(row["passphrase_enc"])
    balance_usdt = float(row["balance"] or 0.0)

    def _save_sync_status(bal_val: float, status: str, err_text: str) -> None:
        c2 = get_db()
        try:
            c2.execute(
                """
                UPDATE api_keys
                SET balance = ?, last_sync_ts = ?, last_sync_status = ?, last_sync_error = ?
                WHERE id = ? AND user_id = ?
                """,
                (bal_val, int(time.time() * 1000), status, err_text[:200], key_id, uid),
            )
            c2.commit()
        finally:
            c2.close()

    try:
        ex = build_exchange(ex_id, api_key, api_secret, passphrase)
        try:
            bal = ex.fetch_balance()
            usdt = bal.get("USDT") or bal.get("USDC") or {}
            balance_usdt = float(usdt.get("total") or usdt.get("free") or balance_usdt)
        except Exception:
            pass

        raw_fills: List[Dict[str, Any]] = []
        funding_events: List[Dict[str, Any]] = []
        sl_tp_map: Dict[str, List[Dict[str, Any]]] = {}
        screener_cache: Dict[str, Dict[str, str]] = {}
        symbols_to_scan = [normalize_symbol(s) for s in (req.symbols or []) if s.strip()]
        now_ms = int(time.time() * 1000)
        seven_days_ms = 7 * 24 * 3600 * 1000
        last_sync_ts = int(row["last_sync_ts"] or 0)
        is_incremental = (not bool(getattr(req, "full_sync", False))) and (last_sync_ts > 0)
        inc_since_ms = (
            max(now_ms - 28 * 24 * 3600 * 1000, last_sync_ts - 2 * 3600 * 1000)
            if is_incremental
            else (now_ms - 28 * 24 * 3600 * 1000)
        )
        num_windows = 1 if (is_incremental and (now_ms - inc_since_ms) <= seven_days_ms) else 4

        if ex_id == "binance":
            discovered_raw_syms = set()
            if symbols_to_scan:
                for s in symbols_to_scan:
                    discovered_raw_syms.add(s.split(":")[0].replace("/", ""))
            else:
                try:
                    income_start = inc_since_ms if is_incremental else (now_ms - 60 * 24 * 3600 * 1000)
                    income_rows = ex.fapiPrivateGetIncome({"startTime": income_start, "limit": 1000})
                    for inc in income_rows:
                        s_raw = str(inc.get("symbol") or "").strip().upper()
                        if s_raw and (s_raw.endswith("USDT") or s_raw.endswith("USDC")):
                            discovered_raw_syms.add(s_raw)
                        if str(inc.get("incomeType") or "").upper() == "FUNDING_FEE" and s_raw:
                            funding_events.append({
                                "ticker": s_raw,
                                "ts": int(inc.get("time") or 0),
                                "amount": float(inc.get("income") or 0.0),
                            })
                except Exception:
                    pass
                try:
                    acc_info = ex.fapiPrivateV2GetAccount()
                    for pos in (acc_info.get("positions") or []):
                        s_raw = str(pos.get("symbol") or "").strip().upper()
                        if s_raw and (s_raw.endswith("USDT") or s_raw.endswith("USDC")) and (
                            float(pos.get("positionAmt") or 0) != 0
                            or float(pos.get("initialMargin") or 0) > 0
                            or int(pos.get("updateTime") or 0) > (inc_since_ms if is_incremental else (now_ms - 60 * 24 * 3600 * 1000))
                        ):
                            discovered_raw_syms.add(s_raw)
                except Exception:
                    pass
                if not discovered_raw_syms and not is_incremental:
                    discovered_raw_syms.update(["BTCUSDT", "ETHUSDT", "SOLUSDT"])

            for raw_sym in list(discovered_raw_syms)[:35]:
                sym = normalize_symbol(raw_sym)
                sym_fills_found = False
                for w in range(num_windows):
                    win_end = now_ms - w * seven_days_ms
                    win_start = max(inc_since_ms, win_end - seven_days_ms + 1000)
                    if win_start >= win_end:
                        break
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
                                "id": str(item.get("id") or ""),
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
                            break
                    except Exception as sym_err:
                        if "418" in str(sym_err) or "-1003" in str(sym_err):
                            _save_sync_status(balance_usdt, "error", "Лимит Binance (418/1003)")
                            raise HTTPException(
                                status_code=429,
                                detail="IP временно в лимите Binance (418). Подожди 2 минуты и нажми «Синхр.» снова.",
                            )
                        break

                if sym_fills_found:
                    try:
                        hist_orders = ex.fapiPrivateGetAllOrders({"symbol": raw_sym, "limit": 100})
                        for ho in hist_orders:
                            otype = str(ho.get("origType") or ho.get("type") or "").upper()
                            sp = float(ho.get("stopPrice") or ho.get("price") or 0)
                            if sp > 0 and ("STOP" in otype or "TAKE_PROFIT" in otype):
                                sl_tp_map.setdefault(raw_sym, []).append({
                                    "kind": "tp" if "TAKE_PROFIT" in otype else "sl",
                                    "price": sp,
                                    "ts": int(ho.get("updateTime") or ho.get("time") or 0),
                                })
                    except Exception:
                        pass
                    screener_cache[sym] = fetch_screener_metrics(ex, sym)

        elif ex_id == "bybit":
            for w in range(num_windows):
                win_end = now_ms - w * seven_days_ms
                win_start = max(inc_since_ms, win_end - seven_days_ms + 1000)
                if win_start >= win_end:
                    break
                cursor = ""
                for _ in range(6):
                    params: Dict[str, Any] = {
                        "category": "linear",
                        "startTime": win_start,
                        "endTime": win_end,
                        "limit": 100,
                    }
                    if cursor:
                        params["cursor"] = cursor
                    try:
                        resp = ex.privateGetV5ExecutionList(params)
                        res_obj = resp.get("result") or {}
                        rows_list = res_obj.get("list") or []
                        if not rows_list:
                            break
                        for item in rows_list:
                            raw_sym = str(item.get("symbol") or "").upper()
                            if not raw_sym:
                                continue
                            exec_type = str(item.get("execType") or "Trade")
                            exec_ts = int(item.get("execTime") or 0)
                            if exec_type == "Funding":
                                funding_events.append({
                                    "ticker": raw_sym,
                                    "ts": exec_ts,
                                    "amount": -float(item.get("execFee") or 0.0),
                                })
                                continue
                            qty = float(item.get("execQty") or 0)
                            price = float(item.get("execPrice") or 0)
                            if qty <= 0 or price <= 0:
                                continue
                            sym = normalize_symbol(raw_sym)
                            raw_fills.append({
                                "id": str(item.get("execId") or ""),
                                "symbol": sym,
                                "timestamp": exec_ts,
                                "side": str(item.get("side") or "Buy").lower(),
                                "amount": qty,
                                "price": price,
                                "cost": float(item.get("execValue") or (qty * price)),
                                "fee": {"cost": abs(float(item.get("execFee") or 0))},
                                "takerOrMaker": "maker" if item.get("isMaker") else "taker",
                                "type": str(item.get("orderType") or "").lower(),
                                "info": item,
                            })
                        cursor = str(res_obj.get("nextPageCursor") or "")
                        if not cursor or len(rows_list) < 100:
                            break
                    except Exception:
                        break

            seen_syms = {f.get("symbol") for f in raw_fills if f.get("symbol")}
            for sym in list(seen_syms)[:20]:
                screener_cache[sym] = fetch_screener_metrics(ex, sym)

        elif ex_id == "okx":
            since_ms = inc_since_ms if is_incremental else (now_ms - 30 * 24 * 3600 * 1000)
            after_id = ""
            for _ in range(10):
                params_okx: Dict[str, Any] = {"instType": "SWAP", "limit": "100"}
                if after_id:
                    params_okx["after"] = after_id
                try:
                    resp = ex.privateGetTradeFillsHistory(params_okx)
                    rows_list = resp.get("data") or []
                    if not rows_list:
                        break
                    oldest_ts = now_ms
                    for item in rows_list:
                        ts_val = int(item.get("ts") or 0)
                        oldest_ts = min(oldest_ts, ts_val)
                        if ts_val < since_ms:
                            continue
                        inst_id = str(item.get("instId") or "")
                        parts = inst_id.split("-")
                        raw_sym = f"{parts[0]}{parts[1]}" if len(parts) >= 2 else inst_id.replace("-", "")
                        sym = normalize_symbol(raw_sym)
                        qty = float(item.get("fillSz") or 0)
                        price = float(item.get("fillPx") or 0)
                        if qty <= 0 or price <= 0:
                            continue
                        raw_fills.append({
                            "id": str(item.get("tradeId") or item.get("billId") or ""),
                            "symbol": sym,
                            "timestamp": ts_val,
                            "side": str(item.get("side") or "buy").lower(),
                            "amount": qty,
                            "price": price,
                            "cost": qty * price,
                            "fee": {"cost": abs(float(item.get("fee") or 0))},
                            "takerOrMaker": "maker" if str(item.get("execType") or "").upper() == "M" else "taker",
                            "info": item,
                        })
                    after_id = str(rows_list[-1].get("billId") or "")
                    if not after_id or oldest_ts < since_ms or len(rows_list) < 100:
                        break
                except Exception:
                    break

            try:
                bills_resp = ex.privateGetAccountBills({"instType": "SWAP", "type": "8", "limit": "100"})
                for b in (bills_resp.get("data") or []):
                    inst_id = str(b.get("instId") or "")
                    parts = inst_id.split("-")
                    raw_sym = f"{parts[0]}{parts[1]}" if len(parts) >= 2 else inst_id.replace("-", "")
                    funding_events.append({
                        "ticker": raw_sym,
                        "ts": int(b.get("ts") or 0),
                        "amount": float(b.get("balChg") or b.get("pnl") or 0.0),
                    })
            except Exception:
                pass

            seen_syms = {f.get("symbol") for f in raw_fills if f.get("symbol")}
            for sym in list(seen_syms)[:20]:
                screener_cache[sym] = fetch_screener_metrics(ex, sym)

        else:
            since_ms = inc_since_ms if is_incremental else (now_ms - 30 * 24 * 3600 * 1000)
            try:
                cursor_since = since_ms
                for _ in range(10):
                    batch = ex.fetch_my_trades(since=cursor_since, limit=200)
                    if not batch:
                        break
                    raw_fills.extend(batch)
                    max_ts = max(int(b.get("timestamp") or 0) for b in batch)
                    if len(batch) < 200 or max_ts <= cursor_since:
                        break
                    cursor_since = max_ts + 1
            except Exception:
                ex.load_markets()
                for sym in (symbols_to_scan or ["BTC/USDT:USDT", "ETH/USDT:USDT", "SOL/USDT:USDT"])[:15]:
                    if sym in ex.markets:
                        try:
                            raw_fills.extend(ex.fetch_my_trades(sym, since=since_ms, limit=200))
                        except Exception:
                            continue

            seen_syms = {f.get("symbol") for f in raw_fills if f.get("symbol")}
            for sym in list(seen_syms)[:20]:
                screener_cache[sym] = fetch_screener_metrics(ex, sym)

        # Save executions & funding events locally (deduplicated)
        new_exec_inserted = 0
        conn_ex = get_db()
        try:
            for f in raw_fills:
                sym = str(f.get("symbol") or "UNKNOWN")
                info = f.get("info") or {}
                ts_val = int(f.get("timestamp") or 0)
                price_val = float(f.get("price") or 0)
                qty_val = float(f.get("amount") or 0)
                side_val = str(f.get("side") or "buy").lower()
                if qty_val <= 0 or price_val <= 0:
                    continue
                exec_id = str(
                    f.get("id")
                    or info.get("id")
                    or info.get("execId")
                    or info.get("tradeId")
                    or info.get("fillId")
                    or f"{ts_val}_{side_val}_{price_val:.8f}_{qty_val:.8f}"
                ).strip()
                cur = conn_ex.execute(
                    """
                    INSERT OR IGNORE INTO executions
                    (user_id, key_id, exchange, symbol, exec_id, ts, side, qty, price, cost, fee, taker_or_maker, order_type, info_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        uid,
                        key_id,
                        ex_id,
                        sym,
                        exec_id,
                        ts_val,
                        side_val,
                        qty_val,
                        price_val,
                        float(f.get("cost") or (qty_val * price_val)),
                        abs(float((f.get("fee") or {}).get("cost") or 0)),
                        str(f.get("takerOrMaker") or ""),
                        str(f.get("type") or ""),
                        json.dumps(info, ensure_ascii=False),
                    ),
                )
                if cur.rowcount > 0:
                    new_exec_inserted += 1

            for fe in funding_events:
                t_raw = str(fe.get("ticker") or "").upper().strip()
                if not t_raw:
                    continue
                conn_ex.execute(
                    """
                    INSERT OR IGNORE INTO funding_events (user_id, key_id, exchange, ticker, ts, amount)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (uid, key_id, ex_id, t_raw, int(fe.get("ts") or 0), float(fe.get("amount") or 0.0)),
                )
            conn_ex.commit()

            stored_exec_rows = conn_ex.execute(
                "SELECT * FROM executions WHERE user_id = ? AND key_id = ? ORDER BY ts ASC",
                (uid, key_id),
            ).fetchall()
            stored_fund_rows = conn_ex.execute(
                "SELECT ticker, ts, amount FROM funding_events WHERE user_id = ? AND key_id = ?",
                (uid, key_id),
            ).fetchall()
        finally:
            conn_ex.close()

        all_key_fills: List[Dict[str, Any]] = []
        for r in stored_exec_rows:
            try:
                info_obj = json.loads(r["info_json"] or "{}")
            except Exception:
                info_obj = {}
            all_key_fills.append({
                "id": r["exec_id"],
                "symbol": r["symbol"],
                "timestamp": int(r["ts"]),
                "side": r["side"],
                "amount": float(r["qty"]),
                "price": float(r["price"]),
                "cost": float(r["cost"]),
                "fee": {"cost": float(r["fee"])},
                "takerOrMaker": r["taker_or_maker"],
                "type": r["order_type"],
                "info": info_obj,
            })

        all_key_funding = [
            {"ticker": r["ticker"], "ts": int(r["ts"]), "amount": float(r["amount"])}
            for r in stored_fund_rows
        ]

        agg = aggregate_fills_to_trades(
            all_key_fills,
            ex_id,
            screener_cache,
            balance_usdt,
            funding_events=all_key_funding,
            account_label=account_label,
            sl_tp_map=sl_tp_map,
        )
        agg["report"]["newExecutionsSaved"] = new_exec_inserted
        agg["report"]["syncMode"] = "incremental" if is_incremental else "full"
        _save_sync_status(balance_usdt, "ok", "")
        return {
            "ok": True,
            "balance": balance_usdt,
            "trades": agg["trades"],
            "report": agg["report"],
            "apiKeys": list_public_api_keys(uid),
        }
    except HTTPException:
        raise
    except Exception as e:
        _save_sync_status(balance_usdt, "error", str(e)[:180])
        raise HTTPException(status_code=500, detail=f"Ошибка синхронизации {ex_id.upper()}: {str(e)[:180]}")


# =============================================================================
# HISTORICAL CANDLES (DIRECT EXCHANGE API + SQLITE CACHE + REAL 1S AGGTRADES)
# =============================================================================
def _fetch_binance_1s_from_aggtrades(raw_sym: str, start_ms: int, end_ms: int) -> List[Dict[str, Any]]:
    """Builds genuine 1-second OHLCV candles from Binance Futures historical aggTrades."""
    buckets: Dict[int, Dict[str, Any]] = {}
    cursor = int(start_ms)
    max_end = min(int(end_ms), cursor + 10 * 60 * 1000)
    for _ in range(25):
        if cursor >= max_end:
            break
        params = {"symbol": raw_sym, "startTime": cursor, "endTime": max_end, "limit": 1000}
        try:
            r = requests.get("https://fapi.binance.com/fapi/v1/aggTrades", params=params, timeout=10)
            if r.status_code != 200:
                break
            rows = r.json()
            if not isinstance(rows, list) or not rows:
                break
            last_t = cursor
            for tr in rows:
                t_ms = int(tr.get("T") or 0)
                px = float(tr.get("p") or 0)
                qty = float(tr.get("q") or 0)
                if t_ms <= 0 or px <= 0:
                    continue
                last_t = max(last_t, t_ms)
                sec_ms = (t_ms // 1000) * 1000
                b = buckets.get(sec_ms)
                if b is None:
                    buckets[sec_ms] = {"ts": sec_ms, "open": px, "high": px, "low": px, "close": px, "vol": qty}
                else:
                    b["high"] = max(b["high"], px)
                    b["low"] = min(b["low"], px)
                    b["close"] = px
                    b["vol"] += qty
            if len(rows) < 1000 or last_t <= cursor:
                break
            cursor = last_t + 1
        except Exception:
            break
    return [buckets[k] for k in sorted(buckets.keys())]


def _fetch_binance_klines_fast(ticker: str, tf: str, start_ms: int, end_ms: int, limit: int = 1000) -> List[Dict[str, Any]]:
    raw_sym = ticker.upper().strip().replace("/", "").replace("-", "").replace("_", "").split(":")[0]
    if tf == "1s":
        return _fetch_binance_1s_from_aggtrades(raw_sym, start_ms, end_ms)

    params: Dict[str, Any] = {"symbol": raw_sym, "interval": tf, "limit": min(1500, limit)}
    if start_ms > 0:
        params["startTime"] = int(start_ms)
    if end_ms > 0:
        params["endTime"] = int(end_ms)
    try:
        r = requests.get("https://fapi.binance.com/fapi/v1/klines", params=params, timeout=10)
        if r.status_code == 200:
            rows = r.json()
            if isinstance(rows, list) and rows:
                return [
                    {
                        "ts": int(c[0]),
                        "open": float(c[1]),
                        "high": float(c[2]),
                        "low": float(c[3]),
                        "close": float(c[4]),
                        "vol": float(c[5]),
                    }
                    for c in rows
                ]
    except Exception:
        pass
    return []


def _fetch_bybit_klines_fast(ticker: str, tf: str, start_ms: int, end_ms: int, limit: int = 500) -> List[Dict[str, Any]]:
    iv_map = {"1m": "1", "3m": "3", "5m": "5", "15m": "15", "30m": "30", "1h": "60", "4h": "240", "1d": "D"}
    interval = iv_map.get(tf)
    if not interval:
        return []
    raw_sym = ticker.upper().strip().replace("/", "").replace("-", "").replace("_", "").split(":")[0]
    params: Dict[str, Any] = {"category": "linear", "symbol": raw_sym, "interval": interval, "limit": min(1000, limit)}
    if start_ms > 0:
        params["start"] = int(start_ms)
    if end_ms > 0:
        params["end"] = int(end_ms)
    try:
        r = requests.get("https://api.bybit.com/v5/market/kline", params=params, timeout=10)
        if r.status_code == 200:
            rows = (r.json().get("result") or {}).get("list") or []
            candles = [
                {
                    "ts": int(c[0]),
                    "open": float(c[1]),
                    "high": float(c[2]),
                    "low": float(c[3]),
                    "close": float(c[4]),
                    "vol": float(c[5]),
                }
                for c in rows
            ]
            candles.sort(key=lambda x: x["ts"])
            return candles
    except Exception:
        pass
    return []


def _fetch_okx_klines_fast(ticker: str, tf: str, start_ms: int, end_ms: int, limit: int = 300) -> List[Dict[str, Any]]:
    bar_map = {"1m": "1m", "3m": "3m", "5m": "5m", "15m": "15m", "30m": "30m", "1h": "1H", "4h": "4H", "1d": "1D"}
    bar = bar_map.get(tf)
    if not bar:
        return []
    raw_sym = ticker.upper().strip().replace("/", "").replace("-", "").replace("_", "").split(":")[0]
    inst_id = raw_sym
    for q in ("USDT", "USDC"):
        if raw_sym.endswith(q):
            inst_id = f"{raw_sym[:-len(q)]}-{q}-SWAP"
            break
    candles: List[Dict[str, Any]] = []
    after_ts = str(int(end_ms)) if end_ms > 0 else ""
    for _ in range(4):
        params: Dict[str, Any] = {"instId": inst_id, "bar": bar, "limit": "100"}
        if after_ts:
            params["after"] = after_ts
        try:
            r = requests.get("https://www.okx.com/api/v5/market/history-candles", params=params, timeout=10)
            if r.status_code != 200:
                break
            rows = r.json().get("data") or []
            if not rows:
                break
            oldest = None
            for c in rows:
                cts = int(c[0])
                oldest = cts if oldest is None else min(oldest, cts)
                if start_ms > 0 and cts < start_ms:
                    continue
                candles.append({
                    "ts": cts,
                    "open": float(c[1]),
                    "high": float(c[2]),
                    "low": float(c[3]),
                    "close": float(c[4]),
                    "vol": float(c[5]),
                })
            if oldest is None or (start_ms > 0 and oldest <= start_ms) or len(rows) < 100 or len(candles) >= limit:
                break
            after_ts = str(oldest)
        except Exception:
            break
    candles.sort(key=lambda x: x["ts"])
    return candles


def _fetch_kucoin_klines_fast(ticker: str, tf: str, start_ms: int, end_ms: int) -> List[Dict[str, Any]]:
    gran_map = {"1m": 1, "5m": 5, "15m": 15, "30m": 30, "1h": 60, "4h": 240, "1d": 1440}
    gran = gran_map.get(tf)
    if not gran:
        return []
    raw_sym = ticker.upper().strip().replace("/", "").replace("-", "").replace("_", "").split(":")[0]
    kc_sym = raw_sym if raw_sym.endswith("M") else (f"XBTUSDTM" if raw_sym == "BTCUSDT" else f"{raw_sym}M")
    params: Dict[str, Any] = {"symbol": kc_sym, "granularity": gran}
    if start_ms > 0:
        params["from"] = int(start_ms)
    if end_ms > 0:
        params["to"] = int(end_ms)
    try:
        r = requests.get("https://api-futures.kucoin.com/api/v1/kline/query", params=params, timeout=10)
        if r.status_code == 200:
            rows = r.json().get("data") or []
            candles = [
                {
                    "ts": int(c[0]),
                    "open": float(c[1]),
                    "high": float(c[2]),
                    "low": float(c[3]),
                    "close": float(c[4]),
                    "vol": float(c[5]),
                }
                for c in rows
            ]
            candles.sort(key=lambda x: x["ts"])
            return candles
    except Exception:
        pass
    return []


def _load_candles_from_cache(ex_id: str, raw_ticker: str, tf: str, start_ms: int, end_ms: int) -> Optional[List[Dict[str, Any]]]:
    conn = get_db()
    try:
        covered = conn.execute(
            """
            SELECT 1 FROM candle_ranges
            WHERE exchange = ? AND ticker = ? AND tf = ? AND start_ms <= ? AND end_ms >= ?
            LIMIT 1
            """,
            (ex_id, raw_ticker, tf, start_ms + 60_000, end_ms - 60_000),
        ).fetchone()
        if not covered:
            return None
        rows = conn.execute(
            """
            SELECT ts, open, high, low, close, vol FROM candle_cache
            WHERE exchange = ? AND ticker = ? AND tf = ? AND ts >= ? AND ts <= ?
            ORDER BY ts ASC
            """,
            (ex_id, raw_ticker, tf, start_ms, end_ms),
        ).fetchall()
        if not rows:
            return None
        return [
            {
                "ts": int(r["ts"]),
                "open": float(r["open"]),
                "high": float(r["high"]),
                "low": float(r["low"]),
                "close": float(r["close"]),
                "vol": float(r["vol"]),
            }
            for r in rows
        ]
    finally:
        conn.close()


def _save_candles_to_cache(ex_id: str, raw_ticker: str, tf: str, start_ms: int, end_ms: int, candles: List[Dict[str, Any]]) -> None:
    if not candles:
        return
    conn = get_db()
    try:
        conn.executemany(
            """
            INSERT OR REPLACE INTO candle_cache (exchange, ticker, tf, ts, open, high, low, close, vol)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (ex_id, raw_ticker, tf, int(c["ts"]), float(c["open"]), float(c["high"]), float(c["low"]), float(c["close"]), float(c["vol"]))
                for c in candles
            ],
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO candle_ranges (exchange, ticker, tf, start_ms, end_ms, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (ex_id, raw_ticker, tf, int(start_ms), int(end_ms), int(time.time() * 1000)),
        )
        conn.commit()
    finally:
        conn.close()


def _find_containing_candle_idx(candles: List[Dict[str, Any]], target_ts: int) -> int:
    if not candles:
        return 0
    best_idx = 0
    for i, c in enumerate(candles):
        if c["ts"] <= target_ts:
            best_idx = i
        else:
            break
    return best_idx


@app.get("/api/candles")
def get_historical_candles(
    exchange: str,
    ticker: str,
    tf: str = "1m",
    ts: int = 0,
    close_ts: int = 0,
    before_ts: int = 0,
):
    tf_map = {
        "1s": "1s",
        "1m": "1m",
        "3m": "3m",
        "5m": "5m",
        "15m": "15m",
        "30m": "30m",
        "1h": "1h",
        "4h": "4h",
        "D": "1d",
    }
    step_map = {
        "1s": 1_000,
        "1m": 60_000,
        "3m": 180_000,
        "5m": 300_000,
        "15m": 900_000,
        "30m": 1_800_000,
        "1h": 3_600_000,
        "4h": 14_400_000,
        "1d": 86_400_000,
    }
    ex_id = exchange.lower().strip()
    raw_ticker = ticker.upper().strip().replace("/", "").replace("-", "").replace("_", "").split(":")[0]
    ccxt_tf = tf_map.get(tf, "1m")
    step_ms = step_map.get(ccxt_tf, 60_000)
    now_ms = int(time.time() * 1000)

    if before_ts > 0:
        limit = 300
        end_ms = before_ts - step_ms
        since = max(0, end_ms - step_ms * limit)
    elif ccxt_tf == "1s" and ts > 0:
        limit = 600
        since = max(0, ts - 45_000)
        end_ref = max(close_ts, ts)
        end_ms = min(now_ms, min(since + 10 * 60 * 1000, end_ref + 45_000))
    else:
        limit = 500
        if ts > 0:
            since = max(0, ts - step_ms * 250)
            end_ref = max(close_ts, ts)
            end_ms = min(now_ms, max(since + step_ms * 300, end_ref + step_ms * 150))
        else:
            end_ms = now_ms
            since = max(0, now_ms - step_ms * limit)

    # 1. Local SQLite cache first — zero exchange API calls on reopen
    cached = _load_candles_from_cache(ex_id, raw_ticker, ccxt_tf, since, end_ms)
    if cached:
        entry_idx = _find_containing_candle_idx(cached, ts) if ts > 0 else 0
        exit_idx = _find_containing_candle_idx(cached, close_ts) if close_ts > 0 else entry_idx
        return {
            "candles": cached,
            "entryIdx": entry_idx,
            "exitIdx": exit_idx,
            "source": "cache",
            "count": len(cached),
        }

    # 2. Honest warning if 1s history is not publicly available on the exchange
    if ccxt_tf == "1s" and ex_id != "binance":
        return {
            "candles": [],
            "entryIdx": 0,
            "exitIdx": 0,
            "source": "missing",
            "error": f"Исторические 1-секундные данные (trades/aggTrades) недоступны через публичный API {ex_id.upper()}. Выбери таймфрейм 1m или выше.",
        }

    candles: List[Dict[str, Any]] = []
    err_msg = ""

    if ex_id == "binance":
        candles = _fetch_binance_klines_fast(raw_ticker, ccxt_tf, since, end_ms, limit)
    elif ex_id == "bybit":
        candles = _fetch_bybit_klines_fast(raw_ticker, ccxt_tf, since, end_ms, limit)
    elif ex_id == "okx":
        candles = _fetch_okx_klines_fast(raw_ticker, ccxt_tf, since, end_ms, min(400, limit))
    elif ex_id == "kucoin":
        candles = _fetch_kucoin_klines_fast(raw_ticker, ccxt_tf, since, end_ms)

    if not candles and ccxt_tf != "1s":
        try:
            ex = PUBLIC_EXCHANGE_CACHE.get(ex_id)
            if ex is None:
                ex = build_exchange(ex_id)
                PUBLIC_EXCHANGE_CACHE[ex_id] = ex
            sym = normalize_symbol(raw_ticker)
            ohlcv = ex.fetch_ohlcv(sym, timeframe=ccxt_tf, since=since, limit=min(500, limit))
            if ohlcv:
                candles = [
                    {"ts": int(c[0]), "open": float(c[1]), "high": float(c[2]), "low": float(c[3]), "close": float(c[4]), "vol": float(c[5])}
                    for c in ohlcv
                ]
        except Exception as e:
            err_msg = str(e)[:160]

    if not candles:
        return {
            "candles": [],
            "entryIdx": 0,
            "exitIdx": 0,
            "source": "missing",
            "error": err_msg or (
                f"Секундные сделки (aggTrades) для {raw_ticker} за этот период не найдены на {ex_id.upper()}. Переключись на 1m."
                if ccxt_tf == "1s"
                else f"Исторические свечи {raw_ticker} ({ccxt_tf}) не найдены на бирже {ex_id.upper()}."
            ),
        }

    _save_candles_to_cache(ex_id, raw_ticker, ccxt_tf, since, end_ms, candles)

    entry_idx = _find_containing_candle_idx(candles, ts) if ts > 0 else 0
    exit_idx = _find_containing_candle_idx(candles, close_ts) if close_ts > 0 else entry_idx

    return {
        "candles": candles,
        "entryIdx": entry_idx,
        "exitIdx": exit_idx,
        "source": "exchange",
        "count": len(candles),
    }


if __name__ == "__main__":
    import uvicorn

    port = int(os.getenv("PORT", "8000"))
    uvicorn.run("app:app", host="0.0.0.0", port=port, reload=False)