"""Owner-gated browser login over the fixed privileged helper socket."""
import asyncio
import re
from .bus import BackendError
from .ownership import json_object

SOCKET = "/run/cooldeck/tailscale-login.sock"
STATES = {"signed_out", "connected", "offline", "stopped", "needs_machine_auth", "starting", "in_use_other_user"}
ERRORS = {"service_unavailable", "permission_denied", "login_timeout", "operation_busy", "backend_rejected",
          "unsupported_login_url", "unsupported_control_server", "outcome_unknown"}


def valid_url(value):
    return type(value) is str and re.fullmatch(r"https://login\.tailscale\.com/a/[A-Za-z0-9-]{1,256}", value) is not None


def validate_login(value):
    if type(value) is not dict or set(value) != {"outcome", "state", "url"}:
        raise BackendError("backend_rejected")
    if type(value["state"]) is not str or value["state"] not in STATES:
        raise BackendError("backend_rejected")
    if value["outcome"] == "authorization_required":
        if value["state"] != "signed_out" or not valid_url(value["url"]):
            raise BackendError("unsupported_login_url")
    elif value["outcome"] != "unchanged" or value["state"] == "signed_out" or value["url"] is not None:
        raise BackendError("backend_rejected")
    return value


async def login(*, guard, socket_path=SOCKET):
    writer = None
    committed = False
    try:
        async with asyncio.timeout(20):
            guard()
            reader, writer = await asyncio.open_unix_connection(socket_path, limit=1024)
            guard()
            writer.write(b'{"operation":"login"}\n')
            await writer.drain()
            for stage in range(2):
                line = await reader.readuntil(b"\n")
                if len(line) > 1024:
                    raise BackendError("backend_rejected")
                value = json_object(line)
                if set(value) == {"ready"} and value["ready"] is True and stage == 0:
                    guard()
                    # Commit enqueue is the submission boundary, like D-Bus before_send.
                    committed = True
                    writer.write(b'{"commit":true}\n')
                    await writer.drain()
                    continue
                guard()
                if set(value) == {"login"}:
                    return validate_login(value["login"])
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
