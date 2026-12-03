"""
MY JOURNAL — Self-Hosted Crypto Trading Journal Backend
Ready for Render.com (Free Tier, Frankfurt EU), Termux & Dedicated VPS Server
Supports: Multi-User Private Accounts + Binance Futures, Bybit, OKX, KuCoin Futures, Bitget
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
import requests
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
                last_sync_ts INTEGER DEFAULT 0,
                last_sync_status TEXT DEFAULT '',
                last_sync_error TEXT DEFAULT '',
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
        if "last_sync_ts" not in cols:
            conn.execute("ALTER TABLE api_keys ADD COLUMN last_sync_ts INTEGER DEFAULT 0")
        if "last_sync_status" not in cols:
            conn.execute("ALTER TABLE api_keys ADD COLUMN last_sync_status TEXT DEFAULT ''")
        if "last_sync_error" not in cols:
            conn.execute("ALTER TABLE api_keys ADD COLUMN last_sync_error TEXT DEFAULT ''")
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
    full_sync: bool = False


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
    if clean.endswith("USDC"):
        base = clean[:-4]
        return f"{base}/USDC:USDC"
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
    funding_events: Optional[List[Dict[str, Any]]] = None,
    account_label: str = "",
    sl_tp_map: Optional[Dict[str, List[Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """
    Reconstructs complete trades from raw exchange executions.
    - Deduplicates fills by execution ID.
    - Supports Hedge Mode (LONG/SHORT buckets) and One-Way Mode (including position flips).
    - Preserves every individual execution (entry, add, partial_exit, final_exit, sl, tp).
    - Matches funding fee events within [open_ts, close_ts].
    - Computes Realized PnL, Fees, Funding, Net PnL, and flags reconstruction issues.
    """
    funding_events = funding_events or []
    sl_tp_map = sl_tp_map or {}

    # 1. Strict deduplication of raw fills
    unique_fills: List[Dict[str, Any]] = []
    seen_exec_keys = set()
    duplicates_skipped = 0
    for f in raw_fills:
        sym = f.get("symbol") or "UNKNOWN"
        info = f.get("info") or {}
        exec_id = str(
            f.get("id")
            or info.get("id")
            or info.get("execId")
            or info.get("tradeId")
            or info.get("fillId")
            or ""
        ).strip()
        ts_val = int(f.get("timestamp") or 0)
        price_val = float(f.get("price") or 0)
        qty_val = float(f.get("amount") or 0)
        side_val = str(f.get("side") or "").lower()
        dedup_key = (
            f"{exchange_id}|{sym}|{exec_id}"
            if exec_id
            else f"{exchange_id}|{sym}|{ts_val}|{side_val}|{price_val:.8f}|{qty_val:.8f}"
        )
        if dedup_key in seen_exec_keys:
            duplicates_skipped += 1
            continue
        seen_exec_keys.add(dedup_key)
        unique_fills.append(f)

    # Index funding events by normalized clean ticker
    funding_by_ticker: Dict[str, List[Dict[str, Any]]] = {}
    for fe in funding_events:
        t_clean = str(fe.get("ticker") or "").upper().replace("/", "").replace("-", "").split(":")[0]
        if t_clean:
            funding_by_ticker.setdefault(t_clean, []).append(fe)

    # Group fills by (symbol, positionSide bucket)
    by_bucket: Dict[str, List[Dict[str, Any]]] = {}
    for f in unique_fills:
        sym = f.get("symbol") or "UNKNOWN"
        info = f.get("info") or {}
        pos_side = str(info.get("positionSide") or info.get("posSide") or "").upper().strip()
        if not pos_side:
            # Bybit positionIdx: 0 = One-Way, 1 = Buy/Long Hedge, 2 = Sell/Short Hedge
            p_idx = str(info.get("positionIdx") or "0")
            if p_idx == "1":
                pos_side = "LONG"
            elif p_idx == "2":
                pos_side = "SHORT"
            else:
                pos_side = "BOTH"
        elif pos_side in ("NET", "0"):
            pos_side = "BOTH"
        bucket_key = f"{sym}||{pos_side}"
        by_bucket.setdefault(bucket_key, []).append(f)

    result_trades: List[Dict[str, Any]] = []
    dep_base = max(account_balance, 100.0)
    funding_matched_total = 0

    def flush_trade(
        clean_ticker: str,
        screener: Dict[str, str],
        pos_mode: str,
        open_side: str,
        open_ts: int,
        close_ts: int,
        entry_cost: float,
        entry_qty: float,
        exit_cost: float,
        exit_qty: float,
        total_fee: float,
        realized_pnl_sum: float,
        has_exchange_rpnl: bool,
        cur_orders: List[Dict[str, Any]],
        is_open: bool,
        issues: List[str],
        sl_price: Optional[float],
        tp_price: Optional[float],
    ) -> None:
        nonlocal funding_matched_total
        if not cur_orders:
            return
        if entry_qty <= 0 and exit_qty <= 0:
            return

        # Mark final exit action on last closing order if trade is closed
        if not is_open:
            open_side_label = "Покупка" if open_side == "LONG" else "Продажа"
            for o in reversed(cur_orders):
                if o.get("side") != open_side_label:
                    if o.get("action") == "partial_exit":
                        o["action"] = "final_exit"
                    break

        avg_entry = (entry_cost / entry_qty) if entry_qty > 0 else (exit_cost / max(exit_qty, 1e-12))
        avg_exit = (exit_cost / exit_qty) if exit_qty > 0 else avg_entry

        # Match funding events during [open_ts, close_ts]
        matched_funding = 0.0
        for fe in funding_by_ticker.get(clean_ticker, []):
            fts = int(fe.get("ts") or 0)
            if open_ts <= fts <= max(close_ts, open_ts) + 1000:
                matched_funding += float(fe.get("amount") or 0.0)
                funding_matched_total += 1

        # Match historical SL/TP orders if not already captured from fills
        if sl_price is None or tp_price is None:
            for ord_item in sl_tp_map.get(clean_ticker, []):
                ots = int(ord_item.get("ts") or 0)
                if open_ts - 60_000 <= ots <= max(close_ts, open_ts) + 60_000:
                    if ord_item.get("kind") == "sl" and sl_price is None:
                        sl_price = float(ord_item.get("price") or 0) or None
                    elif ord_item.get("kind") == "tp" and tp_price is None:
                        tp_price = float(ord_item.get("price") or 0) or None

        if has_exchange_rpnl:
            gross_pnl = realized_pnl_sum
        else:
            matched_qty = min(entry_qty, exit_qty) if exit_qty > 0 else 0.0
            raw_diff = (avg_exit - avg_entry) * matched_qty
            gross_pnl = raw_diff if open_side == "LONG" else -raw_diff

        net_pnl = gross_pnl - total_fee + matched_funding

        pct = 0.0
        if avg_entry > 0 and exit_qty > 0:
            pct = ((avg_exit - avg_entry) / avg_entry * 100.0) * (1.0 if open_side == "LONG" else -1.0)

        dt_open = datetime.fromtimestamp(open_ts / 1000.0, tz=timezone.utc)
        dt_close = datetime.fromtimestamp(max(close_ts, open_ts) / 1000.0, tz=timezone.utc)
        dur_ms = max(1, close_ts - open_ts)
        volume = round(max(entry_cost, exit_cost), 2)
        pos_qty = round(max(entry_qty, exit_qty), 6)

        open_side_label = "Покупка" if open_side == "LONG" else "Продажа"
        open_orders = [o for o in cur_orders if o.get("side") == open_side_label]
        open_types = {o.get("orderType", "market") for o in open_orders}
        if open_types == {"limit"}:
            entry_order_type = "limit"
        elif open_types == {"market"}:
            entry_order_type = "market"
        else:
            entry_order_type = open_orders[0].get("orderType", "market") if open_orders else "market"

        if is_open and "Позиция ещё открыта или не найдено финальное закрытие" not in issues:
            issues.append("Позиция ещё открыта или не найдено финальное закрытие")

        result_trades.append(
            {
                "id": f"ex_{exchange_id}_{clean_ticker}_{open_side}_{open_ts}",
                "ticker": clean_ticker,
                "category": "Скальпинг",
                "side": open_side,
                "positionMode": pos_mode,
                "isOpen": is_open,
                "accountLabel": account_label or exchange_id.upper(),
                "entryOrderType": entry_order_type,
                "pct": round(pct, 2),
                "exchange": exchange_id,
                "reasons": [],
                "date": dt_open.strftime("%Y-%m-%d"),
                "time": dt_open.strftime("%H:%M:%S"),
                "closeDate": dt_close.strftime("%Y-%m-%d"),
                "closeTime": dt_close.strftime("%H:%M:%S"),
                "openTs": open_ts,
                "closeTs": max(close_ts, open_ts),
                "duration": format_duration_ms(dur_ms),
                "depX": round(volume / dep_base, 1),
                "screener": screener,
                "entry": round(avg_entry, 6),
                "exit": round(avg_exit, 6),
                "slPrice": round(sl_price, 6) if sl_price else None,
                "tpPrice": round(tp_price, 6) if tp_price else None,
                "qty": pos_qty,
                "realizedPnl": round(gross_pnl, 4),
                "funding": round(matched_funding, 4),
                "pnl": round(net_pnl, 2),
                "volume": volume,
                "fee": round(total_fee, 4),
                "dataIssues": issues,
                "description": "",
                "conclusion": "",
                "videoUrl": "",
                "screenshotUrl": "",
                "drawings": [],
                "orders": cur_orders,
            }
        )

    for bucket_key, fills in by_bucket.items():
        sym, pos_side = bucket_key.split("||", 1)
        pos_mode = "HEDGE" if pos_side in ("LONG", "SHORT") else "ONE-WAY"
        fills.sort(key=lambda x: (int(x.get("timestamp") or 0), str(x.get("id") or "")))
        clean_ticker = sym.split(":")[0].replace("/", "").replace("-", "")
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
        has_exchange_rpnl = False
        issues: List[str] = []
        sl_price: Optional[float] = None
        tp_price: Optional[float] = None

        def reset_acc() -> None:
            nonlocal net_qty, cur_orders, open_side, open_ts, last_ts
            nonlocal entry_cost, entry_qty, exit_cost, exit_qty
            nonlocal total_fee, realized_pnl_sum, has_exchange_rpnl, issues, sl_price, tp_price
            net_qty = 0.0
            cur_orders = []
            open_side = ""
            open_ts = 0
            last_ts = 0
            entry_cost = 0.0
            entry_qty = 0.0
            exit_cost = 0.0
            exit_qty = 0.0
            total_fee = 0.0
            realized_pnl_sum = 0.0
            has_exchange_rpnl = False
            issues = []
            sl_price = None
            tp_price = None

        def process_single_chunk(
            ts: int,
            side: str,
            qty: float,
            price: float,
            cost: float,
            fee_cost: float,
            rpnl: float,
            rpnl_present: bool,
            order_type: str,
            exec_id: str,
            stop_kind: str,
        ) -> None:
            nonlocal net_qty, open_side, open_ts, last_ts
            nonlocal entry_cost, entry_qty, exit_cost, exit_qty
            nonlocal total_fee, realized_pnl_sum, has_exchange_rpnl, sl_price, tp_price

            signed = qty if side == "buy" else -qty
            is_first_fill = len(cur_orders) == 0

            if is_first_fill:
                if pos_side in ("LONG", "SHORT"):
                    open_side = pos_side
                else:
                    open_side = "LONG" if side == "buy" else "SHORT"
                open_ts = ts
                # Detect if first fill looks like closing an earlier position outside sync window
                if (pos_side == "LONG" and side == "sell") or (pos_side == "SHORT" and side == "buy"):
                    issues.append("Неполная история: отсутствует исходный вход в позицию")
                elif rpnl_present and abs(rpnl) > 1e-6:
                    issues.append("Первый ордер содержит реализованный PnL — возможно, вход был раньше периода синхронизации")

            is_opening = (open_side == "LONG" and side == "buy") or (open_side == "SHORT" and side == "sell")
            if is_opening:
                entry_cost += cost
                entry_qty += qty
                action = "entry" if is_first_fill else "add"
            else:
                exit_cost += cost
                exit_qty += qty
                if stop_kind == "sl":
                    action = "sl"
                    sl_price = price
                elif stop_kind == "tp":
                    action = "tp"
                    tp_price = price
                else:
                    action = "partial_exit"

            total_fee += abs(fee_cost)
            if rpnl_present:
                realized_pnl_sum += rpnl
                has_exchange_rpnl = True
            net_qty += signed
            last_ts = ts

            dt_obj = datetime.fromtimestamp(ts / 1000.0, tz=timezone.utc)
            cur_orders.append(
                {
                    "execId": exec_id,
                    "side": "Покупка" if side == "buy" else "Продажа",
                    "action": action,
                    "orderType": order_type,
                    "date": dt_obj.strftime("%Y-%m-%d"),
                    "time": dt_obj.strftime("%H:%M:%S"),
                    "ts": ts,
                    "qty": round(qty, 6),
                    "price": round(price, 6),
                    "sum": round(cost, 2),
                    "fee": round(abs(fee_cost), 4),
                    "pnl": round(rpnl, 4),
                    "posAfter": round(abs(net_qty), 6),
                }
            )

        for fill in fills:
            ts = int(fill.get("timestamp") or int(time.time() * 1000))
            side = (fill.get("side") or "buy").lower()
            qty = float(fill.get("amount") or 0)
            price = float(fill.get("price") or 0)
            if qty <= 0 or price <= 0:
                continue
            cost = float(fill.get("cost") or (qty * price))
            fee_cost = abs(float((fill.get("fee") or {}).get("cost") or 0))
            info = fill.get("info") or {}
            exec_id = str(
                fill.get("id")
                or info.get("id")
                or info.get("execId")
                or info.get("tradeId")
                or info.get("fillId")
                or ""
            )

            rpnl = 0.0
            rpnl_present = False
            for pnl_key in ("realizedPnl", "closedPnl", "pnl", "fillPnl", "profit"):
                if pnl_key in info and info[pnl_key] not in (None, ""):
                    try:
                        rpnl = float(info[pnl_key])
                        rpnl_present = True
                        break
                    except ValueError:
                        pass

            taker_or_maker = str(fill.get("takerOrMaker") or "").lower()
            raw_type = str(fill.get("type") or info.get("orderType") or "").lower()
            stop_type = str(info.get("stopOrderType") or info.get("origType") or "").lower()
            stop_kind = ""
            if "stoploss" in stop_type or "stop_loss" in stop_type or "stop_market" in stop_type or stop_type == "stop":
                stop_kind = "sl"
            elif "takeprofit" in stop_type or "take_profit" in stop_type:
                stop_kind = "tp"

            if stop_kind == "sl":
                order_type = "stop_loss"
            elif stop_kind == "tp":
                order_type = "take_profit"
            elif taker_or_maker == "maker" or (not taker_or_maker and raw_type == "limit"):
                order_type = "limit"
            else:
                order_type = "market"

            signed = qty if side == "buy" else -qty

            # One-Way mode position flip handling (e.g. LONG 10 -> SELL 15 => close 10 LONG, open 5 SHORT)
            if (
                pos_mode == "ONE-WAY"
                and cur_orders
                and abs(net_qty) > 1e-8
                and ((net_qty > 0 and signed < 0 and abs(signed) > net_qty + 1e-8) or (net_qty < 0 and signed > 0 and signed > abs(net_qty) + 1e-8))
            ):
                close_part = abs(net_qty)
                open_part = qty - close_part
                ratio_close = close_part / qty
                ratio_open = open_part / qty

                process_single_chunk(
                    ts, side, close_part, price, cost * ratio_close, fee_cost * ratio_close,
                    rpnl, rpnl_present, order_type, f"{exec_id}_c", stop_kind
                )
                flush_trade(
                    clean_ticker, screener, pos_mode, open_side, open_ts, last_ts,
                    entry_cost, entry_qty, exit_cost, exit_qty,
                    total_fee, realized_pnl_sum, has_exchange_rpnl, cur_orders, False, issues, sl_price, tp_price
                )
                reset_acc()

                process_single_chunk(
                    ts, side, open_part, price, cost * ratio_open, fee_cost * ratio_open,
                    0.0, False, order_type, f"{exec_id}_o", ""
                )
                continue

            process_single_chunk(
                ts, side, qty, price, cost, fee_cost, rpnl, rpnl_present, order_type, exec_id, stop_kind
            )

            if abs(net_qty) < 1e-8 and exit_qty > 0:
                flush_trade(
                    clean_ticker, screener, pos_mode, open_side, open_ts, last_ts,
                    entry_cost, entry_qty, exit_cost, exit_qty,
                    total_fee, realized_pnl_sum, has_exchange_rpnl, cur_orders, False, issues, sl_price, tp_price
                )
                reset_acc()

        if cur_orders:
            flush_trade(
                clean_ticker, screener, pos_mode, open_side, open_ts, last_ts or open_ts,
                entry_cost, entry_qty, exit_cost, exit_qty,
                total_fee, realized_pnl_sum, has_exchange_rpnl, cur_orders, True, issues, sl_price, tp_price
            )

    result_trades.sort(key=lambda t: t.get("openTs") or 0, reverse=True)
    return {
        "trades": result_trades,
        "report": {
            "rawFillsFetched": len(raw_fills),
            "uniqueFills": len(unique_fills),
            "duplicatesSkipped": duplicates_skipped,
            "reconstructedTrades": len(result_trades),
            "openTrades": sum(1 for t in result_trades if t.get("isOpen")),
            "tradesWithIssues": sum(1 for t in result_trades if t.get("dataIssues")),
            "fundingEventsMatched": funding_matched_total,
        },
    }


def list_public_api_keys(user_id: str) -> List[Dict[str, Any]]:
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT id, exchange, label, mask, has_pass, balance, last_sync_ts, last_sync_status, last_sync_error "
            "FROM api_keys WHERE user_id = ? ORDER BY created_at DESC",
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
                "lastSyncTs": int(r["last_sync_ts"] or 0),
                "lastSyncStatus": r["last_sync_status"] or "",
                "lastSyncError": r["last_sync_error"] or "",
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
    account_label = row["label"] or ex_id.upper()
    api_key = cipher.decrypt(row["api_key_enc"].encode("utf-8")).decode("utf-8")
    api_secret = cipher.decrypt(row["api_secret_enc"].encode("utf-8")).decode("utf-8")
    passphrase = (
        cipher.decrypt(row["passphrase_enc"].encode("utf-8")).decode("utf-8")
        if row["passphrase_enc"]
        else ""
    )

    def _save_sync_status(bal_val: float, status: str, err_text: str = "") -> None:
        conn_st = get_db()
        try:
            conn_st.execute(
                "UPDATE api_keys SET balance = ?, last_sync_ts = ?, last_sync_status = ?, last_sync_error = ? "
                "WHERE id = ? AND user_id = ?",
                (bal_val, int(time.time() * 1000), status, err_text[:300], key_id, uid),
            )
            conn_st.commit()
        finally:
            conn_st.close()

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
        funding_events: List[Dict[str, Any]] = []
        sl_tp_map: Dict[str, List[Dict[str, Any]]] = {}
        screener_cache: Dict[str, Dict[str, str]] = {}
        symbols_to_scan = [normalize_symbol(s) for s in (req.symbols or []) if s.strip()]
        now_ms = int(time.time() * 1000)
        seven_days_ms = 7 * 24 * 3600 * 1000

        if ex_id == "binance":
            discovered_raw_syms = set()
            if symbols_to_scan:
                for s in symbols_to_scan:
                    discovered_raw_syms.add(s.split(":")[0].replace("/", ""))
            else:
                # 1. Discover all symbols & collect funding fees via /fapi/v1/income (last 60 days)
                try:
                    income_rows = ex.fapiPrivateGetIncome({
                        "startTime": now_ms - 60 * 24 * 3600 * 1000,
                        "limit": 1000,
                    })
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
                # 2. Add symbols from current/recent account positions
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

            # 3. Fetch userTrades in 7-day windows (up to 28 days) + conditional SL/TP orders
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
                    # Best-effort SL/TP order lookup for this symbol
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
            # Bybit v5 linear executions (7-day windows, up to 28 days) including Funding & SL/TP metadata
            for w in range(4):
                win_end = now_ms - w * seven_days_ms
                win_start = win_end - seven_days_ms + 1000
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
            # OKX v5 fills-history (up to 30 days) + funding bills
            since_ms = now_ms - 30 * 24 * 3600 * 1000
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

            # OKX funding fee bills (type = 8)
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
            # KuCoin Futures, Bitget, and other ccxt exchanges (paginated 30-day history)
            since_ms = now_ms - 30 * 24 * 3600 * 1000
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

        agg = aggregate_fills_to_trades(
            raw_fills,
            ex_id,
            screener_cache,
            balance_usdt,
            funding_events=funding_events,
            account_label=account_label,
            sl_tp_map=sl_tp_map,
        )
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
        err_short = str(e)[:200]
        _save_sync_status(float(row["balance"] or 0), "error", err_short)
        raise HTTPException(status_code=400, detail=f"Ошибка синхронизации {ex_id.upper()}: {err_short}")


PUBLIC_EXCHANGE_CACHE: Dict[str, ccxt.Exchange] = {}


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
            raw_pos = ex.fetch_positions()
            for p in raw_pos:
                contracts = abs(float(p.get("contracts") or 0))
                if contracts <= 0:
                    continue
                entry_px = float(p.get("entryPrice") or 0)
                notional = abs(float(p.get("notional") or (contracts * entry_px)))
                side = str(p.get("side") or "long").upper()
                sym = str(p.get("symbol") or "").split(":")[0].replace("/", "").replace("-", "")
                positions.append(
                    {
                        "exchange": ex_id,
                        "ticker": sym,
                        "side": "LONG" if side == "LONG" else "SHORT",
                        "entry": round(entry_px, 6),
                        "volume": round(notional, 2),
                        "leverage": int(float(p.get("leverage") or 1)),
                        "unrealizedPnl": round(float(p.get("unrealizedPnl") or 0), 2),
                    }
                )
        except Exception:
            continue
    return {"ok": True, "positions": positions}


def _fetch_binance_1s_from_aggtrades(raw_sym: str, start_ms: int, end_ms: int) -> List[Dict[str, Any]]:
    buckets: Dict[int, Dict[str, Any]] = {}
    cursor = int(start_ms)
    for _ in range(6):
        if cursor >= end_ms:
            break
        params = {"symbol": raw_sym, "startTime": cursor, "endTime": int(end_ms), "limit": 1000}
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
        c_agg = _fetch_binance_1s_from_aggtrades(raw_sym, start_ms, end_ms)
        if c_agg:
            return c_agg
        tf = "1m"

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


def _fetch_bybit_klines_fast(ticker: str, tf: str, start_ms: int, end_ms: int, limit: int = 1000) -> List[Dict[str, Any]]:
    bybit_tf = {"1m": "1", "3m": "3", "5m": "5", "15m": "15", "30m": "30", "1h": "60", "4h": "240", "1d": "D"}.get(tf, "1")
    raw_sym = ticker.upper().strip().replace("/", "").replace("-", "").replace("_", "").split(":")[0]
    params: Dict[str, Any] = {"category": "linear", "symbol": raw_sym, "interval": bybit_tf, "limit": min(1000, limit)}
    if start_ms > 0:
        params["start"] = int(start_ms)
    if end_ms > 0:
        params["end"] = int(end_ms)
    try:
        r = requests.get("https://api.bybit.com/v5/market/kline", params=params, timeout=10)
        if r.status_code == 200:
            rows = ((r.json().get("result") or {}).get("list") or [])
            if rows:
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
    okx_tf = {"1m": "1m", "3m": "3m", "5m": "5m", "15m": "15m", "30m": "30m", "1h": "1H", "4h": "4H", "1d": "1D"}.get(tf, "1m")
    raw_sym = ticker.upper().strip().replace("/", "").replace("-", "").replace("_", "").split(":")[0]
    if raw_sym.endswith("USDT"):
        inst_id = f"{raw_sym[:-4]}-USDT-SWAP"
    elif raw_sym.endswith("USDC"):
        inst_id = f"{raw_sym[:-4]}-USDC-SWAP"
    else:
        inst_id = f"{raw_sym}-USDT-SWAP"

    collected: Dict[int, Dict[str, Any]] = {}
    after_cursor = int(end_ms) if end_ms > 0 else int(time.time() * 1000)
    for url in ("https://www.okx.com/api/v5/market/history-candles", "https://www.okx.com/api/v5/market/candles"):
        cursor = after_cursor
        for _ in range(4):
            params: Dict[str, Any] = {"instId": inst_id, "bar": okx_tf, "limit": "100", "after": str(cursor)}
            try:
                r = requests.get(url, params=params, timeout=10)
                if r.status_code != 200:
                    break
                rows = r.json().get("data") or []
                if not rows:
                    break
                oldest = cursor
                for c in rows:
                    cts = int(c[0])
                    oldest = min(oldest, cts)
                    if start_ms > 0 and cts < start_ms:
                        continue
                    collected[cts] = {
                        "ts": cts,
                        "open": float(c[1]),
                        "high": float(c[2]),
                        "low": float(c[3]),
                        "close": float(c[4]),
                        "vol": float(c[5]),
                    }
                if oldest <= start_ms or len(rows) < 100 or len(collected) >= limit:
                    break
                cursor = oldest
            except Exception:
                break
        if collected:
            break
    return [collected[k] for k in sorted(collected.keys())]


def _fetch_kucoin_klines_fast(ticker: str, tf: str, start_ms: int, end_ms: int) -> List[Dict[str, Any]]:
    gran_map = {"1m": 1, "5m": 5, "15m": 15, "30m": 30, "1h": 60, "4h": 240, "1d": 1440}
    gran = gran_map.get(tf, 1)
    raw_sym = ticker.upper().strip().replace("/", "").replace("-", "").replace("_", "").split(":")[0]
    if raw_sym.startswith("BTC") and not raw_sym.endswith("M"):
        kc_sym = "XBT" + raw_sym[3:] + "M"
    elif not raw_sym.endswith("M"):
        kc_sym = raw_sym + "M"
    else:
        kc_sym = raw_sym

    params: Dict[str, Any] = {"symbol": kc_sym, "granularity": gran}
    if start_ms > 0:
        params["from"] = int(start_ms)
    if end_ms > 0:
        params["to"] = int(end_ms)
    try:
        r = requests.get("https://api-futures.kucoin.com/api/v1/kline/query", params=params, timeout=10)
        if r.status_code == 200:
            rows = r.json().get("data") or []
            if rows:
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
    ccxt_tf = tf_map.get(tf, "1m")
    step_ms = step_map.get(ccxt_tf, 60_000)
    now_ms = int(time.time() * 1000)

    if before_ts > 0:
        limit = 500
        end_ms = before_ts - step_ms
        since = max(0, end_ms - step_ms * limit)
    elif ccxt_tf == "1s" and ts > 0:
        limit = 1000
        since = max(0, ts - 240_000)
        end_ref = max(close_ts, ts)
        end_ms = min(now_ms, end_ref + 240_000)
    else:
        limit = 1000
        if ts > 0:
            since = max(0, ts - step_ms * 600)
            end_ref = max(close_ts, ts)
            end_ms = min(now_ms, max(since + step_ms * limit, end_ref + step_ms * 250))
        else:
            end_ms = now_ms
            since = max(0, now_ms - step_ms * limit)

    candles: List[Dict[str, Any]] = []
    err_msg = ""

    # 1. Быстрый прямой REST-запрос к нужной бирже (без подмены на текущие цены)
    if ex_id == "binance":
        candles = _fetch_binance_klines_fast(ticker, ccxt_tf, since, end_ms, limit)
    elif ex_id == "bybit":
        candles = _fetch_bybit_klines_fast(ticker, "1m" if ccxt_tf == "1s" else ccxt_tf, since, end_ms, limit)
    elif ex_id == "okx":
        candles = _fetch_okx_klines_fast(ticker, "1m" if ccxt_tf == "1s" else ccxt_tf, since, end_ms, min(400, limit))
    elif ex_id == "kucoin":
        candles = _fetch_kucoin_klines_fast(ticker, "1m" if ccxt_tf == "1s" else ccxt_tf, since, end_ms)

    # 2. Фолбэк через кэшированный ccxt на той же бирже
    if not candles:
        try:
            ex = PUBLIC_EXCHANGE_CACHE.get(ex_id)
            if ex is None:
                ex = build_exchange(ex_id)
                PUBLIC_EXCHANGE_CACHE[ex_id] = ex
            sym = normalize_symbol(ticker)
            fallback_tf = "1m" if ccxt_tf == "1s" else ccxt_tf
            ohlcv = ex.fetch_ohlcv(sym, timeframe=fallback_tf, since=since, limit=min(500, limit))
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
            "error": err_msg or f"Исторические свечи {ticker} ({ccxt_tf}) не найдены на бирже {ex_id.upper()}",
        }

    entry_idx = 0
    exit_idx = 0
    if ts > 0:
        entry_idx = min(range(len(candles)), key=lambda i: abs(candles[i]["ts"] - ts))
    if close_ts > 0:
        exit_idx = min(range(len(candles)), key=lambda i: abs(candles[i]["ts"] - close_ts))
    else:
        exit_idx = min(len(candles) - 1, entry_idx + 2)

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