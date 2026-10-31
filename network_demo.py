"""
Experiment 2: end-to-end exchange over a real TCP socket (loopback) 
    python network_demo.py [--n 500] [--out results]

the server is a seperate process, each handshake opens a new TCP conn:
    C -> S : client_msg 
    S -> C : server_msg 
    C -> S : HMAC(session_keym, transcript)
    S -> C : 0x01 / 0x00

"""

import argparse, hashlib , hmac, json, multiprocessing as mp , socket, statistics as st 
import struct, time 
from kex_schemes import main_schemes, derive_key 

HOST = "127.0.0.1" 
BASE_PORT = 45100 

def send(sock, data): sock.sendall(struct.pack(">I", len(data)) + data)

def recv_exact(sock, n): 
    buf = b"" 

    while len(buf) < n: 
        chunk = sock.recv(n - len(buf)) 
        if not chunk: raise ConnectionError 
        buf += chunk 
    return buf 

def recv(sock): return recv_exact(sock , struct.unpack(">I", recv_exact(sock, 4))[0])


def server_proc(idx, port, ready): 
    scheme = main_schemes()[idx] 
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1) 
    srv.bind((HOST, port)); srv.listen(16); ready.set() 

    while True: 
        conn, _ = srv.accept() 
        with conn: 
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1) 
            try: 
                cm = recv(conn) 
                sm , secret = scheme.server_respond(cm) 
                send(conn, sm) 
                key = derive_key(secret, cm , sm) 
                tag = recv(conn) 
                ok = hmac.compare_digest(tag, hmac.new(key, cm + sm , hashlib.sha256).digest()) 
                send(conn, b"\x01" if ok else b"\x00")
            except ConnectionError: 
                pass 

def client_once(scheme, port): 
    t0 = time.perf_counter_ns() 
    s = socket.create_connection((HOST, port)) 
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1) 

    with s: 
        state, cm = scheme.client_keygen() 
        send(s, cm) 
        sm = recv(s) 
        key = derive_key(scheme.client_finish(state, sm), cm, sm)
        send(s, hmac.new(key, cm + sm , hashlib.sha256).digest())
        ok = recv(s) 
    assert ok == b'\x01', "server reject key confirmation" 
    return (time.perf_counter_ns() - t0) / 1e3, len(cm) , len(sm) 



if __name__ == "__main__": 
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=500)
    ap.add_argument("--out", default="results")
    a = ap.parse_args()
    out, schemes = [], main_schemes()
    for i, sc in enumerate(schemes):
        port, ready = BASE_PORT + i, mp.Event()
        p = mp.Process(target=server_proc, args=(i, port, ready), daemon=True)
        p.start(); ready.wait()
        for _ in range(50): client_once(sc, port)          # warm-up
        times = []
        for _ in range(a.n):
            t, cm, sm = client_once(sc, port); times.append(t)
        p.terminate()
        mss = 1460                                          # typical TCP MSS
        out.append(dict(scheme=sc.label, n=a.n,
                        wall_us_mean=st.mean(times), wall_us_median=st.median(times),
                        wall_us_p95=sorted(times)[int(.95 * a.n)], wall_us_std=st.pstdev(times),
                        client_msg_B=cm, server_msg_B=sm,
                        app_bytes_total=cm + sm + 32 + 1 + 4 * 4,   # + confirm + 4 length prefixes
                        est_tcp_segments_client_msg=-(-(cm + 4) // mss),
                        est_tcp_segments_server_msg=-(-(sm + 4) // mss)))
        print(out[-1])
    json.dump(out, open(f"{a.out}/network.json", "w"), indent=1)