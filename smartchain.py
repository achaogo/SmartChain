"""SmartChain 命令行入口。"""
import argparse, concurrent.futures as cf, contextlib, ipaddress, json, re, secrets, sys, time
from pathlib import Path
import yaml
from engine import Core, inputs, pair, port
from scheduler import benchmark, pick, quick_start, save, score, warm_benchmark
from warm import frontend

def export(data,report):
    d,entries,out=data
    winner=report['winner']
    rows=report['qualification']
    candidates=[n for n in entries if sum(x['ok'] for x in rows if x['node']==n)>=2]
    candidates.sort(key=lambda n:score([x for x in rows if x['node']==n]))
    if not winner or winner not in candidates or not report.get('exit_after'):
        raise ValueError('unverified')
    if report['nodes']!=len(entries):
        raise ValueError('stale')
    candidates.remove(winner)
    candidates.insert(0,winner)
    rules=[r for r in d['rules'] if r.endswith(',GPT-链式')]
    if not rules or d['rules'][-1]!='MATCH,其余流量':
        raise ValueError('rules')
    other=[r for r in d['rules'] if r not in rules]
    if any(r not in ('GEOSITE,private,DIRECT','GEOSITE,cn,DIRECT','GEOIP,CN,DIRECT,no-resolve','MATCH,其余流量') for r in other):
        raise ValueError('rules')
    return {'mode':'rule','dns':d['dns'],'ipv6':False,'unified-delay':True,'log-level':'warning',
            'proxies':[x for n in candidates for x in pair(n,entries[n],out)],
            'proxy-groups':[{'name':'双跳优选','type':'url-test','proxies':candidates,
                            'url':'https://www.gstatic.com/generate_204','interval':60,'lazy':False,
                            'timeout':7000,'tolerance':40,'expected-status':204},
                            *[dict(name=k,type='select',proxies=['双跳优选']) for k in ['GPT-链式','其余流量']]],
            'rules':rules+other}

def switch(live,pool,n):
    if pool:
        pool.reset()
    if n is None:
        live.block()
        return
    live.choose(n)
    if pool:
        pool.reset(True)

def serve(args,data,expected):
    password=secrets.token_hex(16)
    history={}
    current=None
    local_port=port() if args.warm else args.port
    inner=secrets.token_hex(24) if args.warm else password
    with cf.ThreadPoolExecutor(1) as worker, \
         Core(args.core,args.work,data,racing=True).running() as probe, \
         Core(args.core,args.work,data,local_port,inner).running() as live, \
         (frontend(live,args.warm,args.port,password) if args.warm else contextlib.nullcontext()) as pool:
        print('本机 HTTP 代理 127.0.0.1',args.port,'用户名 local，临时密码',password,flush=True)
        print('等待核验，当前拒绝连接。Ctrl+C 停止。',flush=True)
        current=quick_start(probe,live,expected,args.work)
        if current:
            switch(live,pool,current)
            print('快速启动',current,'出口已核验，后台继续全量优选。',flush=True)
        next_scan=0
        pending=None
        last_guard=time.monotonic()
        while True:
            if any(x.proc.poll() is not None for x in (probe,live)):
                raise RuntimeError('core stopped')
            if pending is None and time.monotonic()>=next_scan:
                pending=worker.submit(pick,probe,expected,current,history)
            if pending and pending.done():
                n,_=pending.result()
                pending=None
                if n and live.verify(n,expected):
                    if n!=current:
                        switch(live,pool,n)
                    current=n
                    save(args.work,dict(nodes=len(data[1]),winner=n,exit_after=True),'recent.json')
                    print('全量优选',n,'出口已核验',flush=True)
                    last_guard=time.monotonic()
                elif current:
                    # 候选失败时立即复核当前路径，不放行未验证的新路径。
                    last_guard=float('-inf')
                next_scan=time.monotonic()+(args.period if current else 30)
            if current and time.monotonic()-last_guard>=args.guard:
                if live.trace('BEST').get('ip')!=expected:
                    switch(live,pool,None)
                    current=None
                    next_scan=0
                    print('出口校验失败，断开服务连接并重选。',flush=True)
                else:
                    if pool and not pool.enabled:
                        pool.reset(True)
                    print(time.strftime('%H:%M:%S'),current,'出口已核验',flush=True)
                last_guard=time.monotonic()
            time.sleep(.4)

def main():
    ap=argparse.ArgumentParser(description='固定 SOCKS5 出口的 AnyTLS 双跳优选')
    ap.add_argument('action',choices=['bench','warm-bench','serve','check'])
    ap.add_argument('--warm',action='append',default=[],help='为精确主机名启用 TCP 预连接，可重复')
    for key in ('source','core','work','cache'):
        ap.add_argument('--'+key,type=Path,required=key!='cache')
    ap.add_argument('--pairs',type=int,default=30)
    ap.add_argument('--port',type=int,default=18791)
    ap.add_argument('--period',type=int,default=300)
    ap.add_argument('--guard',type=int,default=30)
    ap.add_argument('--expected-ip')
    ap.add_argument('--export',action='store_true',help='基准完成后生成含密钥的独立配置')
    a=ap.parse_args()
    if len(a.warm)>16 or not all(re.fullmatch(r'[a-z0-9.-]{1,253}',x) for x in a.warm):
        ap.error('仅支持最多 16 个小写主机名')
    repo=Path(__file__).resolve().parent
    if any(p and p.resolve().is_relative_to(repo) for p in (a.source,a.cache,a.work)):
        ap.error('工作目录和私有配置必须位于仓库外')
    if a.period<60 or a.guard<10 or not 1<=a.pairs<=300 or not 1024<=a.port<=65535:
        ap.error('参数范围错误')
    data=inputs(a.source,a.cache)
    expected=str(ipaddress.IPv4Address(a.expected_ip or data[2]['server']))
    if a.action=='serve':
        serve(a,data,expected)
    else:
        with Core(a.core,a.work,data).running() as c:
            if a.action=='warm-bench':
                warm_benchmark(c,a.work,a.pairs,expected)
            elif a.action=='bench':
                benchmark(c,a.work,a.pairs,expected)
                if a.export:
                    report=json.loads((a.work/'benchmark.json').read_text(encoding='utf8'))
                    file=a.work/'private-smartchain.yaml'
                    file.write_text(yaml.safe_dump(export(data,report),allow_unicode=True,sort_keys=False),encoding='utf8')
                    print('已生成 private-smartchain.yaml，仅限本机')
            else:
                print(c.call('/version')['version'],len(data[1]),'候选，初始策略',c.call('/proxies/BEST')['now'])

if __name__=='__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('已停止')
    except Exception as e:
        print('运行失败',type(e).__name__,'请检查配置格式、内核、端口、出口及网络。',file=sys.stderr)
        sys.exit(1)
