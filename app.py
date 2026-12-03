"""
MY JOURNAL — Self-Hosted Crypto Trading Journal Backend
Ready for Render.com (Free Tier, Frankfurt EU), Termux & Dedicated VPS Server
Supports: Multi-User Private Accounts + Binance Futures, Bybit, OKX, KuCoin Futures, Bitget
"""
# ... existing code ...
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
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(api_keys)").fetchall()]
# ... existing code ...
        raw_fills: List[Dict[str, Any]] = []
        funding_events: List[Dict[str, Any]] = []
        sl_tp_map: Dict[str, List[Dict[str, Any]]] = {}
        screener_cache: Dict[str, Dict[str, str]] = {}
        symbols_to_scan = [normalize_symbol(s) for s in (req.symbols or []) if s.strip()]
        now_ms = int(time.time() * 1000)
        seven_days_ms = 7 * 24 * 3600 * 1000
        last_sync_ts = int(row["last_sync_ts"] or 0)
        is_incremental = (not bool(getattr(req, "full_sync", False))) and (last_sync_ts > 0)
        # При инкрементальной синхронизации догружаем только период с последнего импорта (с запасом 2 часа)
        inc_since_ms = max(now_ms - 28 * 24 * 3600 * 1000, last_sync_ts - 2 * 3600 * 1000) if is_incremental else (now_ms - 28 * 24 * 3600 * 1000)
        num_windows = 1 if (is_incremental and (now_ms - inc_since_ms) <= seven_days_ms) else 4

        if ex_id == "binance":
            discovered_raw_syms = set()
            if symbols_to_scan:
                for s in symbols_to_scan:
                    discovered_raw_syms.add(s.split(":")[0].replace("/", ""))
            else:
                # 1. Discover all symbols & collect funding fees via /fapi/v1/income
                try:
                    income_start = inc_since_ms if is_incremental else (now_ms - 60 * 24 * 3600 * 1000)
                    income_rows = ex.fapiPrivateGetIncome({
                        "startTime": income_start,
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
                            or int(pos.get("updateTime") or 0) > (inc_since_ms if is_incremental else (now_ms - 60 * 24 * 3600 * 1000))
                        ):
                            discovered_raw_syms.add(s_raw)
                except Exception:
                    pass
                if not discovered_raw_syms and not is_incremental:
                    discovered_raw_syms.update(["BTCUSDT", "ETHUSDT", "SOLUSDT"])

            # 3. Fetch userTrades in 7-day windows + conditional SL/TP orders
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

        # Сохраняем все новые исполнения и фандинг в локальную БД (без дублей)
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

            # Загружаем всю сохранённую историю исполнений для этого ключа из локальной БД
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
# ... existing code ...
def _fetch_binance_1s_from_aggtrades(raw_sym: str, start_ms: int, end_ms: int) -> List[Dict[str, Any]]:
    """
    Собирает реальные 1-секундные OHLCV-свечи из исторических тиков aggTrades Binance Futures.
    Без искусственных свечей: каждая свеча строится строго по реальным сделкам биржи.
    """
    buckets: Dict[int, Dict[str, Any]] = {}
    cursor = int(start_ms)
    # Ограничиваем окно до 10 минут для 1s, чтобы гарантированно покрыть сделку целиком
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
        # Строго реальные 1s данные из aggTrades — никогда не подменяем на 1m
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
# ... existing code ...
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
    """Находит индекс свечи, содержащей target_ts (наибольший candle.ts <= target_ts)."""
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
        # Точный диапазон вокруг сделки: 45 сек до входа и 45 сек после выхода (макс 10 мин)
        limit = 600
        since = max(0, ts - 45_000)
        end_ref = max(close_ts, ts)
        end_ms = min(now_ms, min(since + 10 * 60 * 1000, end_ref + 45_000))
    else:
        # Загружаем оптимальный исторический диапазон вокруг сделки (250 свечей до входа, 150 после выхода)
        limit = 500
        if ts > 0:
            since = max(0, ts - step_ms * 250)
            end_ref = max(close_ts, ts)
            end_ms = min(now_ms, max(since + step_ms * 300, end_ref + step_ms * 150))
        else:
            end_ms = now_ms
            since = max(0, now_ms - step_ms * limit)

    # 1. Сначала проверяем локальный кэш SQLite — без запросов к бирже!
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

    # 2. Если запрошен 1s на бирже без публичного исторического API тиков — честно предупреждаем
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

    # 3. Прямой исторический запрос к нужной бирже
    if ex_id == "binance":
        candles = _fetch_binance_klines_fast(raw_ticker, ccxt_tf, since, end_ms, limit)
    elif ex_id == "bybit":
        candles = _fetch_bybit_klines_fast(raw_ticker, ccxt_tf, since, end_ms, limit)
    elif ex_id == "okx":
        candles = _fetch_okx_klines_fast(raw_ticker, ccxt_tf, since, end_ms, min(400, limit))
    elif ex_id == "kucoin":
        candles = _fetch_kucoin_klines_fast(raw_ticker, ccxt_tf, since, end_ms)

    # 4. Фолбэк через ccxt (только для таймфреймов >= 1m, никогда не подменяем 1s)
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

    # Сохраняем реальные свечи в локальный SQLite-кэш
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