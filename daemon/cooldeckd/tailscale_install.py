"""Owner-gated Tailscale package installation over a fixed privileged helper."""
import asyncio

from .bus import BackendError
from .ownership import json_object
from .tailscale import install_result

SOCKET = "/run/cooldeck/tailscale-install.sock"
ERRORS = {
    "unsupported_os", "unsupported_package_manager", "repository_configuration_conflict",
    "repository_download_failed", "installation_timeout", "installation_failed",
    "service_unavailable", "permission_denied", "operation_busy", "backend_rejected",
    "outcome_unknown",
}


async def install(*, guard, socket_path=SOCKET):
    writer = None
    committed = False
    try:
        async with asyncio.timeout(90):
            guard()
            reader, writer = await asyncio.open_unix_connection(socket_path, limit=4096)
            guard()
            writer.write(b'{"operation":"install"}\n')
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
                if set(value) == {"install"}:
                    return install_result(**value["install"])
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
        code = "outcome_unknown" if committed else "permission_denied" if isinstance(error, PermissionError) else "service_unavailable"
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
