"""
Real-time Network Telemetry Ingestion, Inspection & Control Router for H-SOC.

Endpoints:
  GET  /api/v1/telemetry/network/status            Capture health, throughput, and anomaly stats
  GET  /api/v1/telemetry/network/interfaces        List discoverable network interfaces
  POST /api/v1/telemetry/network/select-interface  Select active monitoring interface
  POST /api/v1/telemetry/network/start             Start continuous background network monitor
  POST /api/v1/telemetry/network/stop              Stop continuous background network monitor
  POST /api/v1/telemetry/network/poll              Trigger immediate network poll
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field

from hsoc.ingest.network_collector import get_network_collector

logger = logging.getLogger(__name__)
router = APIRouter()


class SelectInterfaceRequest(BaseModel):
    interface_name: str = Field(description="Name of the interface to monitor")


@router.get("/status", tags=["network_telemetry"])
def get_network_status() -> dict[str, Any]:
    """Return operational health, packet rates, active interface, and anomaly counts."""
    collector = get_network_collector()
    return collector.get_status()


@router.get("/interfaces", tags=["network_telemetry"])
def list_network_interfaces() -> list[dict[str, Any]]:
    """List all discoverable network interfaces with IP, MAC, and speed details."""
    collector = get_network_collector()
    return collector.get_available_interfaces()


@router.post("/select-interface", tags=["network_telemetry"])
def select_network_interface(req: SelectInterfaceRequest) -> dict[str, Any]:
    """Set the active network monitoring interface."""
    collector = get_network_collector()
    success = collector.set_active_interface(req.interface_name)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Interface '{req.interface_name}' not found on host.",
        )
    return {"status": "success", "active_interface": req.interface_name}


@router.post("/start", tags=["network_telemetry"])
def start_network_monitor() -> dict[str, Any]:
    """Start continuous background network monitoring."""
    collector = get_network_collector()
    collector.start()
    return {"status": "started", "collector": collector.get_status()}


@router.post("/stop", tags=["network_telemetry"])
def stop_network_monitor() -> dict[str, Any]:
    """Stop continuous background network monitoring."""
    collector = get_network_collector()
    collector.stop()
    return {"status": "stopped", "collector": collector.get_status()}


@router.post("/poll", tags=["network_telemetry"])
def poll_network_telemetry() -> dict[str, Any]:
    """Execute an immediate network telemetry poll and anomaly inspection."""
    collector = get_network_collector()
    events = collector.poll_once()
    return {
        "status": "success",
        "events_generated": len(events),
        "collector": collector.get_status(),
    }
