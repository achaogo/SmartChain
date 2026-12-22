"""可选的本机 CONNECT 预连接池。只中继字节，不终止应用 TLS。"""
import base64, contextlib, hmac, select, socket, socketserver, threading, time

def token(password):
    return b'Basic '+base64.b64encode(('local:'+password).encode())

def header(s):
    buf=bytearray()
    previous=s.gettimeout()
    deadline=time.monotonic()+8
    try:
        while len(buf)<8192:
            remaining=deadline-time.monotonic()
            if remaining<=0:
                raise TimeoutError()
            s.settimeout(remaining)
            # 只消耗头部，保留同批到达的 TLS 字节。
            data=s.recv(8192-len(buf),socket.MSG_PEEK)
            if not data:
                raise ConnectionError()
            prefix=bytes(buf[-3:])
            end=(prefix+data).find(b'\r\n\r\n')
            take=len(data) if end<0 else end+4-len(prefix)
            block=s.recv(take)
            if not block:
                raise ConnectionError()
            buf.extend(block)
            if buf.endswith(b'\r\n\r\n'):
                return bytes(buf).split(b'\r\n')
    finally:
        s.settimeout(previous)
    raise ValueError()

def tunnel(port,password,target):
    s=socket.create_connection(('127.0.0.1',port),timeout=8)
    try:
        s.sendall(b'CONNECT '+target+b' HTTP/1.1\r\nHost: '+target+
                  b'\r\nProxy-Authorization: '+token(password)+b'\r\n\r\n')
        if header(s)[0].split()[1]!=b'200':
            raise ConnectionError()
        return s
    except BaseException:
        s.close()
        raise

class Pool:
    def __init__(self,core,hosts,ttl=12):
        self.core=core
        self.targets={(host+':443').encode('ascii') for host in hosts}
        self.lock=threading.RLock()
        self.epoch=0
        self.enabled=False
        self.ready={}
        self.pending=set()
        self.ttl=ttl
        self.hits=0

    def reset(self,enable=False):
        with self.lock:
            self.epoch+=1
            self.enabled=enable
            for _,s in self.ready.values():
                s.close()
            self.ready.clear()

    def new(self,t):
        return tunnel(self.core.ports['BEST'],self.core.password,t)

    def expire(self,t,s):
        with self.lock:
            if t in self.ready and self.ready[t][1] is s:
                self.ready.pop(t)
                s.close()

    def fill(self,t,epoch):
        try:
            s=self.new(t)
            with self.lock:
                if self.epoch!=epoch or t in self.ready:
                    s.close()
                    return
                self.ready[t]=(time.monotonic(),s)
                timer=threading.Timer(self.ttl,self.expire,(t,s))
                timer.daemon=True
                timer.start()
        except (OSError,IndexError,ValueError):
            pass
        finally:
            with self.lock:
                self.pending.discard(t)

    def acquire(self,t):
        with self.lock:
            if not self.enabled or self.core.proc.poll() is not None:
                raise ConnectionError()
            gen=self.epoch
            item=self.ready.pop(t,None)
            if item:
                created,s=item
                readable,_,failed=select.select([s],[],[s],0)
                if time.monotonic()-created<self.ttl and not readable and not failed:
                    self.hits+=1
                    return s,gen
                s.close()
        s=self.new(t)
        with self.lock:
            if gen!=self.epoch:
                s.close()
                raise ConnectionError()
        return s,gen

    def replenish(self,t,gen):
        with self.lock:
            if (t in self.targets and gen==self.epoch and self.enabled
                    and t not in self.pending and t not in self.ready):
                self.pending.add(t)
                threading.Thread(target=self.fill,args=(t,gen),daemon=True).start()

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        c=self.request
        c.settimeout(8)
        try:
            lines=header(c)
            auth=[x.split(b':',1)[1].strip() for x in lines[1:] if x.lower().startswith(b'proxy-authorization:')]
            if len(auth)!=1 or not hmac.compare_digest(auth[0],self.server.auth):
                c.sendall(b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="Local"\r\nContent-Length: 0\r\n\r\n')
                return
            method,t,version=lines[0].split()
            import re
            if (method!=b'CONNECT' or version not in (b'HTTP/1.0',b'HTTP/1.1')
                    or not re.fullmatch(rb'[a-zA-Z0-9._-]{1,253}:443',t)):
                c.sendall(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
                return
            pool=self.server.pool
            s,gen=pool.acquire(t)
            with s:
                c.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
                s.settimeout(30)
                c.settimeout(30)
                filled=False
                while True:
                    readable,_,_=select.select([c,s],[],[],300)
                    if not readable:
                        break
                    for src in readable:
                        buf=src.recv(65536)
                        if not buf:
                            return
                        (s if src is c else c).sendall(buf)
                        if src is s and not filled:
                            pool.replenish(t,gen)
                            filled=True
        except (OSError,ValueError,IndexError):
            return

class LocalServer(socketserver.ThreadingTCPServer):
    daemon_threads=True
    request_queue_size=64

    def __init__(self,*args):
        self.slots=threading.BoundedSemaphore(128)
        super().__init__(*args)

    def process_request(self,request,client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request,client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self,request,client_address):
        try:
            super().process_request_thread(request,client_address)
        finally:
            self.slots.release()

@contextlib.contextmanager
def frontend(core,hosts,port,password):
    with LocalServer(('127.0.0.1',port),Handler) as srv:
        srv.auth=token(password)
        srv.pool=Pool(core,hosts)
        srv.pool.listen_port=srv.server_address[1]
        thread=threading.Thread(target=srv.serve_forever,daemon=True)
        thread.start()
        try:
            yield srv.pool
        finally:
            srv.pool.reset()
            srv.shutdown()
            thread.join()
