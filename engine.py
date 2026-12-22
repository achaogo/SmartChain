"""仅处理受信任的本地配置。节点名称不进入报告。"""
import base64, contextlib, http.client, ipaddress, json, os, re, secrets
import socket, ssl, subprocess, tempfile, time
from pathlib import Path
import yaml

def read(path):
    return yaml.safe_load(Path(path).read_text(encoding='utf-8-sig'))

def inputs(src, cache=None):
    d = read(src)
    p, = d['proxy-providers'].values()
    exit_node, = d['proxies']
    if exit_node['type'] != 'socks5' or not exit_node.get('dialer-proxy'):
        raise ValueError('exit')
    if set(exit_node) - set('name type server port username password udp dialer-proxy tls sni skip-cert-verify'.split()):
        raise ValueError('exit options')
    if exit_node.get('skip-cert-verify', False) is not False:
        raise ValueError('TLS')
    rows = read(cache)['proxies'] if cache else p['payload']
    entries = {}
    for x in rows:
        if re.search(p['exclude-filter'], x['name']):
            continue
        if (x.get('type') != 'anytls' or x.get('skip-cert-verify', False) is not False
                or set(x) - set('name type server port password client-fingerprint udp alpn sni skip-cert-verify'.split())
                or not x.get('password') or not x.get('sni')):
            raise ValueError('unsafe entry')
        entries[f'N{len(entries)+1:02d}'] = dict(x, **{'skip-cert-verify':False})
    if not entries or len(entries)>128:
        raise ValueError('node count')
    return d, entries, exit_node

def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]

def pair(n, row, out):
    return [dict(row, name='IN-'+n),dict(out, name=n, **{'dialer-proxy':'IN-'+n})]

def config(data, auth, ports, api, live=False):
    d, entries, out = data
    proxies = [x for n,row in entries.items() for x in pair(n,row,out)]
    proxies.append(dict(out, name='BASE', **{'dialer-proxy':'ENTRY'}))
    groups = [dict(name='ENTRY',type='url-test',proxies=['IN-'+n for n in entries],
                   url='https://www.gstatic.com/generate_204',interval=10,tolerance=0,lazy=False),
              dict(name='BEST',type='select',proxies=['REJECT',*entries])]
    listeners = [dict(name='probe-'+n, type='http', listen='127.0.0.1', port=k,
                      users=[dict(username='local',password=auth)]) for n,k in ports.items()]
    rules = ['IN-NAME,probe-'+n+','+n for n in ports]
    if live:
        # 服务实例只暴露经过选择的双跳，测速使用独立实例。
        proxies.pop()
        groups.pop(0)
        # 独立核验入口仅用内核随机密码，应用不可访问候选组。
        rules = []
        if 'AUDIT' in ports:
            groups.append(dict(name='AUDIT',type='select',proxies=['REJECT',*entries]))
            rules=['IN-NAME,probe-AUDIT,AUDIT']
    return {'mode':'rule','log-level':'error','ipv6':False,'unified-delay':True,
            'dns':d['dns'],'external-controller':f'127.0.0.1:{api}','secret':auth,
            'profile':{'store-selected':False},'proxies':proxies,'proxy-groups':groups,
            'listeners':listeners,'rules':rules+['MATCH,'+('BEST' if live else 'REJECT')]}

class Core:
    def __init__(self, exe, work, data, live_port=None, password=None, racing=False):
        self.exe, self.work, self.data = Path(exe).resolve(), Path(work).resolve(), data
        self.auth = secrets.token_hex(24)
        self.api = port()
        self.ports = {'BEST':live_port,'AUDIT':port()} if live_port else {n:port() for n in [*data[1],'BASE','BEST']}
        if len(set([self.api,*self.ports.values()])) != len(self.ports)+1:
            raise RuntimeError('port conflict')
        self.cfg = config(data,self.auth,self.ports,self.api,bool(live_port))
        if racing:
            self.cfg['proxies'].pop()
            self.cfg['proxy-groups'].pop(0)
            self.cfg['listeners']=[x for x in self.cfg['listeners'] if x['name']!='probe-BASE']
            self.cfg['rules']=[x for x in self.cfg['rules'] if 'probe-BASE' not in x]
            del self.ports['BASE']
        self.password = password or self.auth
        if live_port:
            self.cfg['listeners'][0]['users'][0]['password']=self.password

    def call(self,path, name=None, *, close=False):
        c=http.client.HTTPConnection('127.0.0.1',self.api,timeout=3)
        try:
            c.request('DELETE' if close else 'PUT' if name else 'GET',path,json.dumps({'name':name}) if name else None,
                      {'Authorization':'Bearer '+self.auth,'Content-Type':'application/json'})
            r=c.getresponse()
            if r.status not in (200,204):
                raise RuntimeError('controller')
            return json.loads(r.read() or b'{}')
        finally:
            c.close()

    def choose(self,n,group='BEST'):
        path='/proxies/'+group
        self.call(path,n)
        if self.call(path)['now']!=n:
            raise RuntimeError('selection')

    def verify(self,n,expected):
        self.choose(n,'AUDIT')
        try:
            return self.trace('AUDIT').get('ip')==expected
        finally:
            self.choose('REJECT','AUDIT')

    def block(self):
        self.choose('REJECT')
        self.call('/connections',close=True)

    @contextlib.contextmanager
    def running(self):
        self.work.mkdir(exist_ok=True,parents=True)
        with tempfile.TemporaryDirectory(dir=self.work) as folder:
            f=Path(folder)/'config.yaml'
            f.write_text(yaml.safe_dump(self.cfg,allow_unicode=True),encoding='utf8')
            args=[str(self.exe),'-d',folder,'-f',str(f)]
            opts=dict(cwd=folder,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                      creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
            subprocess.run(args+['-t'],check=True,timeout=20,**opts)
            proc=subprocess.Popen(args,**opts)
            try:
                for _ in range(100):
                    if proc.poll() is not None:
                        raise RuntimeError('core exited')
                    try:
                        if self.call('/proxies/BEST')['now']=='REJECT':
                            break
                    except OSError:
                        pass
                    time.sleep(.1)
                else:
                    raise RuntimeError('startup')
                f.unlink()
                self.proc=proc
                yield self
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=10)

    def probe(self,n,host='www.gstatic.com',path='/generate_204',timeout=7,trace=False):
        start=time.monotonic()
        result={'node':n,'ok':False}
        try:
            password=self.auth if n=='AUDIT' else self.password
            auth=base64.b64encode(('local:'+password).encode()).decode()
            with socket.create_connection(('127.0.0.1',self.ports[n]),timeout=timeout) as raw:
                raw.sendall(f'CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n'.encode())
                r=http.client.HTTPResponse(raw)
                r.begin()
                if r.status!=200:
                    raise ConnectionError('CONNECT')
                r.close()
                with TLS.wrap_socket(raw,server_hostname=host) as s:
                    result['tls_ms']=round((time.monotonic()-start)*1000)
                    s.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode())
                    if trace:
                        with http.client.HTTPResponse(s) as response:
                            response.begin()
                            if response.status!=200:
                                raise ValueError('trace status')
                            body=response.read(32769)
                        ips=[line[3:] for line in body.splitlines() if line.startswith(b'ip=')]
                        if len(body)>32768 or len(ips)!=1:
                            raise ValueError('trace body')
                        result['ip']=str(ipaddress.IPv4Address(ips[0].decode('ascii')))
                        result['ok']=True
                        return result
                    first=s.recv(1)
                    result['ms']=round((time.monotonic()-start)*1000)
                    buf=first
                    while b'\r\n\r\n' not in buf and len(buf)<16384:
                        chunk=s.recv(4096)
                        if not chunk: break
                        buf+=chunk
                    status=int(buf.split()[1])
                    if status!=204:
                        raise ValueError('status')
                    result['ok']=True
        except (OSError,http.client.HTTPException,ValueError,IndexError,TypeError) as exc:
            result['error']=type(exc).__name__
        return result

    def trace(self,n):
        return self.probe(n,'www.cloudflare.com','/cdn-cgi/trace',trace=True)

TLS=ssl.create_default_context()
