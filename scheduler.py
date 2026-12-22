import concurrent.futures as cf
import json, random, statistics, time
from pathlib import Path

def summary(rows):
    times=sorted(x['ms'] for x in rows if x['ok'])
    return {'total':len(rows),'success':len(times),
            'median_ms':statistics.median(times) if times else None,
            'p95_ms':times[(95*len(times)-1)//100] if times else None}

def score(rows):
    a=summary(rows)
    if not a['success']:
        return float('inf')
    return a['median_ms']+.35*(a['p95_ms']-a['median_ms'])+7000*(1-a['success']/a['total'])

def measure(core,names,parallel=4):
    names=list(names)
    random.shuffle(names)
    with cf.ThreadPoolExecutor(parallel) as pool:
        return list(pool.map(core.probe,names))

def shortlist(work,entries):
    """旧报告只影响采样顺序，不能替代当前网络的验证。"""
    names=[]
    for filename in ('recent.json','warm.json','benchmark.json'):
        f=Path(work)/filename
        try:
            if not 0<=time.time()-f.stat().st_mtime<86400 or f.stat().st_size>1000000:
                continue
            d=json.loads(f.read_text(encoding='utf8'))
            if d['nodes']==len(entries) and d['exit_after'] is True and d['winner'] in entries:
                names.append(d['winner'])
        except (OSError,KeyError,ValueError,TypeError):
            continue
    keys=list(entries)
    return list(dict.fromkeys(names+keys[::max(1,len(keys)//3)]+keys))[:3]

def quick_start(probe,live,expected,work):
    candidates=shortlist(work,probe.data[1])
    batches=[measure(probe,candidates,3) for _ in range(2)]
    timings={n:[r for batch in batches for r in batch if r['node']==n] for n in candidates}
    for n in sorted(candidates,key=lambda k:score(timings[k])):
        if all(r['ok'] for r in timings[n]) and live.verify(n,expected):
            return n
    return None

def pick(core,expected,current=None,history=None):
    hist={} if history is None else history
    rows=measure(core,core.data[1])
    valid=[x['node'] for x in rows if x['ok']]
    print('第一轮成功',len(valid),'/',len(rows),flush=True)
    for x in rows:
        hist[x['node']]=(hist.get(x['node'],[])+[x])[-5:]
    best=sorted(valid,key=lambda n:score(hist[n]))[:6]
    if current in valid and current not in best:
        best.append(current)
    for _ in range(2):
        more=measure(core,best,3)
        rows.extend(more)
        for x in more:
            hist[x['node']]=(hist[x['node']]+[x])[-5:]
    ranked=sorted([n for n in best if hist[n][-1]['ok'] and sum(x['ok'] for x in hist[n][-3:])>=2],
                  key=lambda n:score(hist[n]))
    if current in ranked and score(hist[current])<=score(hist[ranked[0]])*1.08+20:
        ranked.remove(current)
        ranked.insert(0,current)
    for n in ranked:
        if core.trace(n).get('ip')==expected:
            return n,rows
    return None,rows

def save(work,report,filename='benchmark.json'):
    f=Path(work)/filename
    tmp=f.with_suffix('.tmp')
    tmp.write_text(json.dumps(report,indent=2),encoding='utf8')
    tmp.replace(f)

def benchmark(core,work,count,expected):
    report={'version':core.call('/version')['version'],'date':time.strftime('%Y-%m-%d %H:%M:%S %z'),
            'nodes':len(core.data[1]),'pairs_requested':count,'samples':[]}
    n,report['qualification']=pick(core,expected)
    report['winner']=n
    save(work,report)
    if not n:
        raise RuntimeError('no verified chain')
    core.choose(n)
    for key in ['BASE','BEST']:
        if core.trace(key).get('ip')!=expected:
            raise RuntimeError('exit not verified')
    report['exit_before']=True
    print('已验证出口，选中',n,flush=True)
    for i in range(count):
        for arm in (['BASE','BEST'] if i%2==0 else ['BEST','BASE']):
            entry=core.call('/proxies/ENTRY')['now'] if arm=='BASE' else 'IN-'+n
            x=core.probe(arm)
            x.update(pair=i+1,entry=entry)
            report['samples'].append(x)
            save(work,report)
        print(i+1,[(r['node'],r.get('ms',r.get('error'))) for r in report['samples'][-2:]],flush=True)
    report['exit_after']=all(core.trace(k).get('ip')==expected for k in ['BASE','BEST'])
    report['summary']={arm:summary([r for r in report['samples'] if r['node']==arm]) for arm in ['BASE','BEST']}
    save(work,report)
    print(report['summary'],report['exit_after'])

def warm_benchmark(core,work,count,expected):
    from warm import frontend
    from engine import port
    info={'date':time.strftime('%Y-%m-%d %H:%M:%S %z'),'samples':[],'pairs_requested':count,
          'version':core.call('/version')['version'],'nodes':len(core.data[1])}
    n,info['qualification']=pick(core,expected)
    if not n:
        raise RuntimeError('no verified chain')
    info['winner']=n
    core.choose(n)
    core.ports['WARM']=port()
    with frontend(core,['www.gstatic.com'],core.ports['WARM'],core.password) as pool:
        pool.reset(True)
        arms=['BASE','WARM']
        if not all(core.trace(k).get('ip')==expected for k in arms):
            raise RuntimeError('exit not verified')
        info['exit_before']=True
        info['cold']=core.probe('WARM')
        print('预热前',n,info['cold'],flush=True)
        for i in range(count):
            for arm in arms:
                entry=core.call('/proxies/ENTRY')['now'] if arm=='BASE' else 'IN-'+n
                hits=pool.hits
                row=core.probe(arm)
                row.update(entry=entry,pair=i+1,hit=pool.hits>hits)
                info['samples'].append(row)
            save(work,info,'warm.json')
            print(i+1,[r.get('ms') for r in info['samples'][-2:]],pool.hits,flush=True)
        info['exit_after']=all(core.trace(k).get('ip')==expected for k in arms)
        info['summary']={k:summary([x for x in info['samples'] if x['node']==k]) for k in arms}
        save(work,info,'warm.json')
        print(info['summary'],info['exit_after'])
