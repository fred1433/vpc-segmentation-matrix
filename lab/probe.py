"""One TCP connection attempt. Prints one JSON object. Completes the handshake at most:
no payload, no authentication, no data read."""
import socket, sys, json, time, errno, datetime

host, port, timeout = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
started = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(timeout)
t0 = time.monotonic()
try:
    s.connect((host, port))
    local = s.getsockname()
    result, code = "handshake_completed", 0
except socket.timeout:
    local, result, code = None, "timeout", None
except OSError as e:
    local = None
    code = e.errno
    result = {errno.ECONNREFUSED: "refused", errno.EHOSTUNREACH: "host_unreachable",
              errno.ENETUNREACH: "net_unreachable"}.get(e.errno, "error")
finally:
    s.close()
print(json.dumps({"started_utc": started, "target": f"{host}:{port}", "timeout_s": timeout,
                  "result": result, "errno": code, "elapsed_ms": round((time.monotonic() - t0) * 1000),
                  "local_endpoint": f"{local[0]}:{local[1]}" if local else None}))
