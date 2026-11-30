"""
Real-time streaming REST, SSE, and WebSocket router for H-SOC.

Provides:
  - WebSocket bidirectional streaming endpoint (/stream/ws, /stream/ws/live)
  - Standards-compliant Server-Sent Events endpoint (/stream/live)
  - Connection multiplexing from in-memory EventBus
  - Automatic broadcast of ingested events, detection alerts, and correlated incidents
  - Ping-pong heartbeats and client disconnect/reconnect resilience
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import logging
import time
from typing import Any, AsyncGenerator

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from hsoc.simulate.stream_engine import engine
from hsoc.streaming.bus import StreamMessage, get_event_bus
from hsoc.streaming.stream_pipeline import get_pipeline_manager

logger = logging.getLogger(__name__)
router = APIRouter()


class SpeedRequest(BaseModel):
    speed: int


class InjectRequest(BaseModel):
    scenario_id: str | None = None


# ── Global WebSocket Connection Manager ───────────────────────────────────────

class WebSocketManager:
    """Manages active dashboard WebSocket clients and broadcasts events in real time."""

    def __init__(self) -> None:
        self.active_connections: set[WebSocket] = set()
        self._listener_tasks: list[asyncio.Task] = []
        self._lock = asyncio.Lock()
        self._running = False

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self.active_connections.add(websocket)
        logger.info("Dashboard WebSocket client connected (total active: %d)", len(self.active_connections))

        # Send initial handshake with current live engine state
        handshake = {
            "type": "connected",
            "status": "LIVE",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "active_clients": len(self.active_connections),
        }
        await websocket.send_json(handshake)

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            self.active_connections.discard(websocket)
        logger.info("Dashboard WebSocket client disconnected (remaining: %d)", len(self.active_connections))

    async def broadcast(self, message: dict[str, Any]) -> None:
        """Broadcast JSON message to all connected clients without blocking."""
        if not self.active_connections:
            return

        dead_sockets: list[WebSocket] = []
        async with self._lock:
            sockets = list(self.active_connections)

        for ws in sockets:
            try:
                await ws.send_json(message)
            except Exception:
                dead_sockets.append(ws)

        if dead_sockets:
            async with self._lock:
                for ws in dead_sockets:
                    self.active_connections.discard(ws)

    def start_broadcaster(self) -> None:
        """Start background subscriber tasks that pump EventBus messages to WebSockets."""
        if self._running:
            return
        self._running = True
        self._listener_tasks = [
            asyncio.create_task(self._listen_events(), name="ws_listen_events"),
            asyncio.create_task(self._listen_alerts(), name="ws_listen_alerts"),
            asyncio.create_task(self._listen_incidents(), name="ws_listen_incidents"),
            asyncio.create_task(self._heartbeat_and_telemetry_loop(), name="ws_telemetry_heartbeat"),
        ]
        logger.info("WebSocket broadcaster subscriber tasks started.")

    def stop_broadcaster(self) -> None:
        """Stop background subscriber tasks cleanly."""
        self._running = False
        for task in self._listener_tasks:
            if not task.done():
                task.cancel()
        self._listener_tasks.clear()
        logger.info("WebSocket broadcaster stopped.")

    async def _listen_events(self) -> None:
        """Continuously listen for ingested events and broadcast immediately."""
        bus = get_event_bus()
        while self._running:
            try:
                async for msg in bus.subscribe("events"):
                    if not self._running:
                        break
                    out = {
                        "type": "event_ingested",
                        "event_type": msg.event_type,
                        "payload": msg.payload,
                        "source": msg.payload.get("source", "system"),
                        "is_simulated": bool(msg.payload.get("is_simulated", False)),
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                    await self.broadcast(out)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.debug("Error in WebSocket events listener: %s", exc)
                await asyncio.sleep(0.5)

    async def _listen_alerts(self) -> None:
        """Continuously listen for created alerts and broadcast immediately."""
        bus = get_event_bus()
        while self._running:
            try:
                async for msg in bus.subscribe("alerts"):
                    if not self._running:
                        break
                    out = {
                        "type": "alert_created",
                        "event_type": msg.event_type,
                        "alert": msg.payload.get("alert", {}),
                        "entity_id": msg.payload.get("alert", {}).get("dst_host") or msg.payload.get("alert", {}).get("src_ip"),
                        "is_simulated": bool(msg.payload.get("is_simulated", False)),
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                    await self.broadcast(out)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.debug("Error in WebSocket alerts listener: %s", exc)
                await asyncio.sleep(0.5)

    async def _listen_incidents(self) -> None:
        """Continuously listen for incident updates and broadcast immediately."""
        bus = get_event_bus()
        while self._running:
            try:
                async for msg in bus.subscribe("incidents"):
                    if not self._running:
                        break
                    inc_data = msg.payload.get("incident", {})
                    out = {
                        "type": "incident_updated",
                        "event_type": msg.event_type,
                        "incident": inc_data,
                        "incident_id": inc_data.get("incident_id"),
                        "severity": inc_data.get("severity"),
                        "risk_score": inc_data.get("risk_score"),
                        "tactics": inc_data.get("tactics", []),
                        "techniques": inc_data.get("techniques", []),
                        "entity_keys": inc_data.get("entity_keys", []),
                        "updated_at": inc_data.get("updated_at"),
                        "status": inc_data.get("status", "open"),
                        "is_simulated": bool(msg.payload.get("is_simulated", False)),
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                    await self.broadcast(out)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.debug("Error in WebSocket incidents listener: %s", exc)
                await asyncio.sleep(0.5)

    async def _heartbeat_and_telemetry_loop(self) -> None:
        """Periodically broadcast telemetry status and heartbeat to all connected clients."""
        while self._running:
            try:
                await asyncio.sleep(3.0)
                if not self.active_connections:
                    continue

                from hsoc.api.routes.wazuh_router import get_wazuh_status
                from hsoc.ingest.windows_collector import get_windows_collector
                from hsoc.ingest.network_collector import get_network_collector

                win_status = get_windows_collector().get_status()
                net_status = get_network_collector().get_status()
                wazuh_status = get_wazuh_status()

                # Emit real-time telemetry update
                await self.broadcast({
                    "type": "telemetry_status",
                    "telemetry": {
                        "windows": win_status,
                        "network": net_status,
                        "wazuh": wazuh_status,
                    },
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.debug("Error in telemetry broadcast loop: %s", exc)


_ws_manager = WebSocketManager()


def get_ws_manager() -> WebSocketManager:
    return _ws_manager


# ── WebSocket Endpoints ───────────────────────────────────────────────────────

@router.websocket("/ws")
@router.websocket("/ws/live")
async def websocket_live_stream(websocket: WebSocket) -> None:
    """
    Real-time bidirectional WebSocket stream for dashboard clients.
    Broadcasts live host & network telemetry, detection alerts, and incidents.
    """
    pipeline_mgr = get_pipeline_manager()
    pipeline_mgr.start()
    _ws_manager.start_broadcaster()

    await _ws_manager.connect(websocket)
    try:
        while True:
            # Receive client ping or filter preferences
            data_text = await websocket.receive_text()
            try:
                data = json.loads(data_text)
                msg_type = data.get("type", "")
                if msg_type == "ping":
                    await websocket.send_json({"type": "pong", "timestamp": datetime.now(timezone.utc).isoformat()})
            except Exception:
                pass
    except (WebSocketDisconnect, ConnectionResetError):
        await _ws_manager.disconnect(websocket)
    except Exception as exc:
        logger.debug("WebSocket client error: %s", exc)
        await _ws_manager.disconnect(websocket)


# ── REST Stream Control Endpoints ─────────────────────────────────────────────

@router.get("/status", tags=["stream"])
def get_stream_status() -> dict[str, Any]:
    """Return real-time stream engine, pipeline, and active connection status."""
    bus = get_event_bus()
    engine_status = engine.get_status()
    engine_status["bus_metrics"] = bus.get_metrics()
    engine_status["active_ws_clients"] = len(_ws_manager.active_connections)
    return engine_status


@router.post("/start", tags=["stream"])
async def start_stream() -> dict[str, Any]:
    """Start or resume real-time data streaming."""
    engine.set_running(True)
    engine.start_background_task()
    return {"status": "started", "engine": engine.get_status()}


@router.post("/pause", tags=["stream"])
async def pause_stream() -> dict[str, Any]:
    """Pause real-time data streaming."""
    engine.set_running(False)
    return {"status": "paused", "engine": engine.get_status()}


@router.post("/speed", tags=["stream"])
async def set_stream_speed(req: SpeedRequest) -> dict[str, Any]:
    """Adjust real-time stream playback speed multiplier (1x, 5x, 10x)."""
    engine.set_speed(req.speed)
    return {"status": "speed_updated", "speed": engine.speed}


@router.post("/inject", tags=["stream"])
async def inject_attack_event(req: InjectRequest) -> dict[str, Any]:
    """Manually trigger immediate injection of an attack scenario stage."""
    res = await engine.inject_step(req.scenario_id)
    return {"status": "injected", "engine": res}


# ── SSE Stream Fallback ───────────────────────────────────────────────────────

async def _unified_stream_generator() -> AsyncGenerator[str, None]:
    """
    Multiplexes real-time telemetry from EventBus with simulation events,
    emitting standards-compliant SSE chunks with 15s heartbeats.
    """
    bus = get_event_bus()
    sim_subscriber = engine.subscribe()
    last_heartbeat = time.time()

    # Initial connection notice
    init_payload = {
        "event_type": "stream_connected",
        "timestamp": time.time(),
        "status": "LIVE",
    }
    yield f"event: connect\ndata: {json.dumps(init_payload)}\n\n"

    while True:
        try:
            # 1. Drain any pending real events from bus
            real_msg = await bus.consume("events", timeout=0.1)
            if real_msg:
                out = {
                    "event_type": real_msg.event_type,
                    "payload": real_msg.payload,
                    "is_simulated": bool(real_msg.payload.get("is_simulated", False)),
                    "timestamp": time.time(),
                }
                yield f"event: event_ingested\ndata: {json.dumps(out)}\n\n"

            # 2. Drain any pending real alerts from bus
            alert_msg = await bus.consume("alerts", timeout=0.05)
            if alert_msg:
                out = {
                    "event_type": alert_msg.event_type,
                    "payload": alert_msg.payload,
                    "is_simulated": bool(alert_msg.payload.get("is_simulated", False)),
                    "timestamp": time.time(),
                }
                yield f"event: alert_created\ndata: {json.dumps(out)}\n\n"

            # 3. Drain any pending real incidents from bus
            inc_msg = await bus.consume("incidents", timeout=0.05)
            if inc_msg:
                out = {
                    "event_type": inc_msg.event_type,
                    "payload": inc_msg.payload,
                    "is_simulated": bool(inc_msg.payload.get("is_simulated", False)),
                    "timestamp": time.time(),
                }
                yield f"event: incident_updated\ndata: {json.dumps(out)}\n\n"

            # 4. Check simulation engine if running
            if engine.is_running:
                try:
                    sim_chunk = await asyncio.wait_for(sim_subscriber.__anext__(), timeout=0.15)
                    if sim_chunk:
                        yield sim_chunk
                except (asyncio.TimeoutError, StopAsyncIteration):
                    pass

            # 5. Heartbeat every 15 seconds
            now = time.time()
            if now - last_heartbeat > 15.0:
                yield ": heartbeat\n\n"
                last_heartbeat = now

            await asyncio.sleep(0.05)

        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.debug("Error in unified live SSE stream: %s", exc)
            yield f"event: error\ndata: {json.dumps({'error': str(exc)})}\n\n"
            await asyncio.sleep(1.0)


@router.get("/live", tags=["stream"])
async def live_event_stream() -> StreamingResponse:
    """
    Server-Sent Events (SSE) streaming live Windows/Wazuh events, detection alerts,
    and correlated incident updates directly to the dashboard.
    """
    pipeline_mgr = get_pipeline_manager()
    pipeline_mgr.start()
    _ws_manager.start_broadcaster()

    return StreamingResponse(
        _unified_stream_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
