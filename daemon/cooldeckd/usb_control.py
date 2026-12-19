"""Owner-gated USB recovery control over the fixed privileged helper socket."""
import asyncio
import json

from .bus import BackendError
from .ownership import json_object
from .usb_recovery import validate_result

SOCKET = "/run/cooldeck/usb-recovery.sock"
OPERATIONS = {"usb.enable", "usb.status", "usb.disable"}
ERRORS = {
    "usb_unavailable", "controller_not_found", "controller_busy", "configfs_unavailable",
    "ncm_unavailable", "network_helper_unavailable", "external_power_required", "operation_busy",
    "permission_denied", "setup_failed", "cleanup_failed", "outcome_unknown", "backend_rejected",
}


async def control(board_id, operation, parameters, *, guard, socket_path=SOCKET):
    writer = None
    if operation not in OPERATIONS:
        raise BackendError("backend_rejected")
    committed = False
    try:
        async with asyncio.timeout(20):
            guard()
            reader, writer = await asyncio.open_unix_connection(socket_path, limit=4096)
            guard()
            request = {"operation": operation.removeprefix("usb."), "board_id": board_id, **parameters}
            writer.write(json.dumps(request, separators=(",", ":"), allow_nan=False).encode() + b"\n")
            await writer.drain()
            for stage in range(2):
                line = await reader.readuntil(b"\n")
                if len(line) > 4096:
                    raise BackendError("backend_rejected")
                value = json_object(line)
                if value == {"ready": True} and stage == 0:
                    guard()
                    committed = True
                    writer.write(b'{"commit":true}\n')
                    await writer.drain()
                    continue
                guard()
                if set(value) == {"usb"}:
                    return validate_result(value["usb"])
                if (set(value) == {"error", "submitted"} and type(value["submitted"]) is bool
                        and type(value["error"]) is str and value["error"] in ERRORS):
                    committed = value["submitted"]
                    raise BackendError("outcome_unknown" if committed else value["error"])
                raise BackendError("backend_rejected")
            raise BackendError("backend_rejected")
    except asyncio.CancelledError:
        raise
    except (OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError,
            ValueError, TypeError, RecursionError) as error:
        guard()
        code = "outcome_unknown" if committed else "permission_denied" if isinstance(error, PermissionError) else "usb_unavailable"
        raise BackendError(code) from None
    except BackendError as error:
        guard()
        raise BackendError("outcome_unknown" if committed else error.code if error.code in ERRORS else "backend_rejected") from None
    finally:
        if writer is not None:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 1)
            except (OSError, TimeoutError):
                pass
