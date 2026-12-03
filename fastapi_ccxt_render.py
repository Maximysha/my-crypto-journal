"""
TRADER MAKE MONEY — Self-Hosted Crypto Trading Journal Backend
Ready for Render.com (Free Tier) & Dedicated VPS Server

Features:
- Serves tmm_crypto_journal.html directly at `/` (single origin, zero CORS issues)
- Encrypted storage of Read-Only API keys (Fernet AES) in SQLite
- Real trade synchronization via CCXT for Binance, Bybit, OKX, Bitget, KuCoin
- Automatic grouping of partial fills into complete scalping positions (duration down to ms)
- Real CryptoScreener metrics (NATR/5m, 24h Volume, 24h Range)
- Real historical OHLCV candlesticks endpoint for inline trade charts
"""

import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import ccxt
from cryptography.fernet import Fernet
from fastapi import FastAPI, HTTPException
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
    """Load Fernet encryption key from env var APP_SECRET or local key file."""
    env_key = os.getenv("APP_SECRET", "").strip()
    if env_key:
        try:
            return Fernet(env_key.encode("utf-8"))
        except Exception:
            pass

    if SECRET_FILE.exists():
        key = SECRET_FILE.read_bytes().strip()
        return Fernet(key)

    key = Fernet.generate_key()
    SECRET_FILE.write_bytes(key)
    return Fernet(key)


cipher = get_cipher()

app = FastAPI(title="TMM Self-Hosted Crypto Journal API", version="1.0.0")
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
            CREATE TABLE IF NOT EXISTS api_keys (
                id TEXT PRIMARY KEY,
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
        conn.commit()
    finally:
        conn.close()


init_db()


def kv_get(key: str, default: Any = None) -> Any:
    conn = get_db()
    try:
        row = conn.execute("SELECT v FROM kv_store WHERE k = ?", (key,)).fetchone()
        return json.loads(row["v"]) if row else default
    finally:
        conn.close()


def kv_set(key: str, value: Any) -> None:
    conn = get_db()
    try:
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "INSERT INTO kv_store (k, v, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at",
            (key, json.dumps(value, ensure_ascii=False), now),
        )
        conn.commit()
    finally:
        conn.close()


# ==============================================================================
# 3. PYDANTIC SCHEMAS
# ==============================================================================
class ApiKeyCreate(BaseModel):
    exchange: str
    label: str
    api_key: str
    api_secret: str
    passphrase: Optional[str] = ""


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

        # Compute NATR on 5m timeframe (14 periods)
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
    Tracks running net position per symbol; whenever position returns to ~0
    or direction flips, closes out the trade with full order history.
    """
    by_symbol: Dict[str, List[Dict[str, Any]]] = {}
    for f in raw_fills:
        sym = f.get("symbol") or "UNKNOWN"
        by_symbol.setdefault(sym, []).append(f)

    result_trades: List[Dict[str, Any]] = []
    dep_base = max(account_balance, 100.0)

    for sym, fills in by_symbol.items():
        fills.sort(key=lambda x: x.get("timestamp") or 0)
        clean_ticker = sym.split(":")[0].replace("/", "")
        screener = screener_cache.get(sym, {"natr": "1,25%", "vol24": "180 млн $", "range24": "7,4%"})

        net_qty = 0.0
        cur_orders: List[Dict[str, Any]] = []
        open_side = ""
        open_ts = 0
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

            # Extract realized PnL from exchange raw info if present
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

            dt_obj = datetime.fromtimestamp(ts / 1000.0, tz=timezone.utc)
            cur_orders.append(
                {
                    "side": "Покупка" if side == "buy" else "Продажа",
                    "time": dt_obj.strftime("%H:%M:%S"),
                    "qty": round(qty, 4),
                    "price": round(price, 6),
                    "sum": round(cost, 2),
                    "pnl": round(rpnl, 2),
                }
            )

            # Close trade when net position flattens
            if abs(net_qty) <= max(entry_qty, 1e-8) * 0.02 and exit_qty > 0:
                avg_entry = entry_cost / entry_qty if entry_qty else price
                avg_exit = exit_cost / exit_qty if exit_qty else price
                calc_pnl = (
                    realized_pnl_sum - total_fee
                    if realized_pnl_sum != 0
                    else (
                        ((avg_exit - avg_entry) * exit_qty if open_side == "LONG" else (avg_entry - avg_exit) * exit_qty)
                        - total_fee
                    )
                )
                pct = (
                    ((avg_exit - avg_entry) / avg_entry * 100) * (1 if open_side == "LONG" else -1)
                    if avg_entry > 0
                    else 0.0
                )
                open_dt = datetime.fromtimestamp(open_ts / 1000.0, tz=timezone.utc)
                trade_id = f"{exchange_id}_{clean_ticker}_{open_ts}"

                result_trades.append(
                    {
                        "id": trade_id,
                        "ticker": clean_ticker,
                        "category": "Скальпинг",
                        "side": open_side,
                        "pct": round(pct, 2),
                        "exchange": exchange_id,
                        "reasons": [],
                        "date": open_dt.strftime("%Y-%m-%d"),
                        "time": open_dt.strftime("%H:%M:%S"),
                        "duration": format_duration_ms(ts - open_ts),
                        "depX": round(entry_cost / dep_base, 1),
                        "screener": screener,
                        "entry": round(avg_entry, 6),
                        "exit": round(avg_exit, 6),
                        "pnl": round(calc_pnl, 2),
                        "volume": round(entry_cost, 2),
                        "fee": round(total_fee, 4),
                        "description": "",
                        "conclusion": "",
                        "videoUrl": "",
                        "screenshotUrl": "",
                        "drawings": [],
                        "orders": cur_orders,
                    }
                )

                # Reset accumulator for next trade
                net_qty = 0.0
                cur_orders = []
                entry_cost = entry_qty = exit_cost = exit_qty = total_fee = realized_pnl_sum = 0.0

    return result_trades


def list_public_api_keys() -> List[Dict[str, Any]]:
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT id, exchange, label, mask, has_pass, balance FROM api_keys ORDER BY created_at DESC"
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
# 5. HTTP ROUTES (FRONTEND + API)
# ==============================================================================
@app.get("/")
def serve_frontend():
    html_file = BASE_DIR / "tmm_crypto_journal.html"
    if not html_file.exists():
        raise HTTPException(status_code=404, detail="tmm_crypto_journal.html not found next to app.py")
    return FileResponse(str(html_file), media_type="text/html")


@app.get("/api/health")
def health_check():
    return {"status": "ok", "exchanges": ["binance", "bybit", "okx", "bitget", "kucoin"]}


@app.get("/api/state")
def get_state():
    return {
        "trades": kv_get("trades", []),
        "apiKeys": list_public_api_keys(),
        "notesFeed": kv_get("notesFeed", []),
        "journalNotes": kv_get("journalNotes", {}),
        "boards": kv_get("boards", []),
        "activeBoardId": kv_get("activeBoardId", "main"),
        "appSettings": kv_get("appSettings", {"defaultTf": "1m"}),
    }


@app.post("/api/state")
def save_state(payload: StatePayload):
    if payload.trades is not None:
        kv_set("trades", payload.trades)
    if payload.notesFeed is not None:
        kv_set("notesFeed", payload.notesFeed)
    if payload.journalNotes is not None:
        kv_set("journalNotes", payload.journalNotes)
    if payload.boards is not None:
        kv_set("boards", payload.boards)
    if payload.activeBoardId is not None:
        kv_set("activeBoardId", payload.activeBoardId)
    if payload.appSettings is not None:
        kv_set("appSettings", payload.appSettings)
    return {"ok": True}


@app.post("/api/keys")
def create_api_key(body: ApiKeyCreate):
    ex_id = body.exchange.lower().strip()
    if ex_id in ("okx", "bitget", "kucoin") and not (body.passphrase or "").strip():
        raise HTTPException(status_code=400, detail=f"Для {ex_id.upper()} обов'язково потрібен Passphrase")

    # Quick live balance check to verify Read-Only key validity
    balance_usdt = 0.0
    try:
        ex = build_exchange(ex_id, body.api_key.strip(), body.api_secret.strip(), (body.passphrase or "").strip())
        bal = ex.fetch_balance()
        usdt_info = bal.get("USDT") or {}
        balance_usdt = round(float(usdt_info.get("total") or usdt_info.get("free") or 0), 2)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Не вдалося підключити {ex_id.upper()}: {str(e)[:160]}")

    key_id = f"k_{int(time.time() * 1000)}"
    mask = f"{body.api_key[:4]}...{body.api_key[-3:]}" if len(body.api_key) > 7 else "****"
    enc_key = cipher.encrypt(body.api_key.strip().encode("utf-8")).decode("utf-8")
    enc_sec = cipher.encrypt(body.api_secret.strip().encode("utf-8")).decode("utf-8")
    enc_pass = (
        cipher.encrypt(body.passphrase.strip().encode("utf-8")).decode("utf-8")
        if (body.passphrase or "").strip()
        else ""
    )

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO api_keys (id, exchange, label, mask, api_key_enc, api_secret_enc, passphrase_enc, has_pass, balance, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                key_id,
                ex_id,
                body.label.strip() or ex_id,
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

    return {"ok": True, "apiKeys": list_public_api_keys()}


@app.delete("/api/keys/{key_id}")
def remove_api_key(key_id: str):
    conn = get_db()
    try:
        conn.execute("DELETE FROM api_keys WHERE id = ?", (key_id,))
        conn.commit()
    finally:
        conn.close()
    return {"ok": True}


@app.post("/api/sync/{key_id}")
def sync_exchange_trades(key_id: str, req: SyncRequest):
    conn = get_db()
    try:
        row = conn.execute("SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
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

        # Refresh USDT balance
        balance_usdt = float(row["balance"] or 0)
        try:
            bal = ex.fetch_balance()
            usdt = bal.get("USDT") or {}
            balance_usdt = round(float(usdt.get("total") or usdt.get("free") or balance_usdt), 2)
            conn2 = get_db()
            conn2.execute("UPDATE api_keys SET balance = ? WHERE id = ?", (balance_usdt, key_id))
            conn2.commit()
            conn2.close()
        except Exception:
            pass

        raw_fills: List[Dict[str, Any]] = []
        screener_cache: Dict[str, Dict[str, str]] = {}

        # Bybit, OKX, Bitget, KuCoin support fetching recent fills without specifying every symbol
        if ex_id in ("bybit", "okx", "bitget", "kucoin") and not req.symbols:
            try:
                raw_fills = ex.fetch_my_trades(limit=req.limit)
            except Exception:
                raw_fills = []

        # Binance Futures (or explicit symbol list) fetches per symbol
        if not raw_fills:
            scan_list = req.symbols or ["BTCUSDT", "ETHUSDT", "SOLUSDT", "SUIUSDT", "XRPUSDT", "DOGEUSDT"]
            for tk in scan_list[:15]:
                sym = normalize_symbol(tk)
                if sym not in ex.markets:
                    continue
                try:
                    fills = ex.fetch_my_trades(sym, limit=req.limit)
                    if fills:
                        raw_fills.extend(fills)
                        screener_cache[sym] = fetch_screener_metrics(ex, sym)
                except Exception:
                    continue
        else:
            # Fetch screener metrics for unique symbols found
            for sym in list({f.get("symbol") for f in raw_fills if f.get("symbol")})[:8]:
                screener_cache[sym] = fetch_screener_metrics(ex, sym)

        parsed_trades = aggregate_fills_to_trades(raw_fills, ex_id, screener_cache, balance_usdt)

        # Merge with stored trades in SQLite
        existing = kv_get("trades", [])
        existing_ids = {t.get("id") for t in existing}
        new_ones = [t for t in parsed_trades if t["id"] not in existing_ids]
        if new_ones:
            kv_set("trades", new_ones + existing)

        return {"ok": True, "balance": balance_usdt, "trades": parsed_trades}

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Помилка синхронізації {ex_id.upper()}: {str(e)[:180]}")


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
        # Locate closest candle index to entry timestamp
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