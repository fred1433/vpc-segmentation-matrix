"""TCP listener for a lab node: accepts, logs the peer, closes. No data is read or sent."""
import socket, sys, threading, datetime

node = sys.argv[1]
ports = [int(p) for p in sys.argv[2:]]

def serve(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    while True:
        c, peer = s.accept()
        now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
        print(f"{now} {node} accepted {peer[0]}:{peer[1]} -> :{port}", flush=True)
        c.close()

for p in ports:
    threading.Thread(target=serve, args=(p,), daemon=True).start()
threading.Event().wait()
