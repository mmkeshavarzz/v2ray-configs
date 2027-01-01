"""اجرا از ریشهٔ پروژه؛ تنظیمات را در settings.json تغییر بده."""
from pathlib import Path
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json,time,sys,shutil,os,subprocess,random,base64,re
import requests
from engine import parse,decode,probe,rename,digest

S=json.loads(Path('settings.json').read_text('utf8'))
OPS=S['operators']
ROOT=Path('.')
BASE='https://raw.githubusercontent.com/'+S['repo']+'/'+S['branch']+'/'

def read(p,default):
    try: return json.loads(Path(p).read_text('utf8'))
    except (ValueError,OSError): return default


def write(p,data):
    p=Path(p);p.parent.mkdir(exist_ok=True,parents=True)
    p.write_text(data if isinstance(data,str) else json.dumps(data,ensure_ascii=False,indent=1),'utf8')


def collect(stats):
    # خرابی یک منبع یا یک خط، پردازش بقیه را متوقف نمی‌کند
    pool={}
    for group in ['light','heavy']:
        for url in S[group]:
            try:
                if not url.startswith('https://'): raise ValueError()
                with requests.get(url,timeout=18,stream=True) as r:
                    r.raise_for_status();data=r.raw.read(6000001,decode_content=True)
                if len(data)>6000000: raise ValueError()
                text=data.decode('utf-8-sig')
                if '://' not in text: text=decode(text)
                stats['sources_ok']+=1
            except Exception:
                stats['source_errors']+=1;continue
            for line in text.splitlines():
                if not line.strip() or line.startswith('#'): continue
                try: n=parse(line)
                except Exception: stats['unsupported_or_invalid']+=1;continue
                if n['id'] in pool: stats['duplicates']+=1
                pool.setdefault(n['id'],n).setdefault('groups',set()).add(group)
    stats['unique']=len(pool)
    return pool


def select(pool,history):
    # سهمی برای کشف موارد تازه و سهمی برای تکرار تست سرورهای قبلی
    limit=max(1,min(500,int(S['max_tests'])))
    nodes=list(pool.values());random.shuffle(nodes)
    nodes.sort(key=lambda n:'light' not in n['groups'])
    old=sorted((n for n in nodes if history.get(n['id'],{}).get('streak')),key=lambda n:-history[n['id']]['streak'])[:limit//2]
    ids={n['id'] for n in old}
    return (old+[n for n in nodes if n['id'] not in ids])[:limit]


def update(prev,r,now):
    # یک شکست یا تغییر خروجی، زنجیرهٔ پایداری را از نو شروع می‌کند
    same=bool(r and r['exit'] and prev.get('exit')==r['exit'] and 0<now-prev.get('last',0)<=10800)
    return dict(last=now,checks=prev.get('checks',0)+1,success=prev.get('success',0)+int(bool(r)),
                exit=r['exit'] if r else '',since=prev['since'] if same else now,
                streak=prev['streak']+1 if same else int(bool(r and r['exit'])))


def recent(now):
    reports={}
    for op in OPS:
        data=read('reports/'+op+'.json',{})
        if not isinstance(data,dict) or not isinstance(data.get('at'),(int,float)) or not isinstance(data.get('results'),dict): continue
        if data.get('operator')==op and 0<=now-data.get('at',0)<7200:
            reports[op]={k:v for k,v in data['results'].items() if isinstance(v,int) and 0<v<60000}
    return reports


def publish(good,state,stats,now,reports):
    groups={k:[] for k in ['top10','top100','iran','fast','stable','secure','google','meta','verified','all','light','heavy',*OPS]}
    for n in good:
        i=n['id'];h=state[i];r=n['result']
        local={op:m[i] for op,m in reports.items() if i in m}
        n['local']=local
        n['stable']=h['streak']>=6 and now-h['since']>=86400
        n['delay']=min(local.values()) if local else r['ms']
        # اول ایران، بعد پایداری و سپس تأخیر
    good.sort(key=lambda n:(not n['local'],not n['stable'],n['delay']))
    seen=set();rows=[]
    for n in good:
        i=n['id'];r=n['result'];h=state[i];cc=r['country']
        flag='🌐' if cc=='XX' else ''.join(chr(ord(x)+127397) for x in cc)
        label=S['template'].format(flag=flag,country=cc,entry=r['entry'],ms=n['delay'],id=i[:8],brand=S['brand'],protocol=n['proto'],title=S['title'])
        uri=rename(n,label)
        keys={'all','verified',*n['groups'],*r['tags'],*n['local']}
        if n['local']: keys.add('iran')
        if n['stable']: keys.add('stable')
        if n['delay']<S['fast_ms']: keys.add('fast')
        if n['host'] not in seen:
            seen.add(n['host'])
            if len(seen)<=100: keys.add('top100')
            if len(seen)<=10: keys.add('top10')
        for k in keys: groups[k].append(uri)
        rows.append(dict(id=i,protocol=n['proto'],country=cc,entry=r['entry'],runner=r['ms'],iran=n['local'],streak=h['streak'],checks=h['checks'],success=h['success'],groups=sorted(keys)))
    paths={}
    for k,lines in groups.items():
        if not re.fullmatch('[a-z0-9_-]+',k): raise ValueError('group')
        raw=''.join(x+'\n' for x in lines)
        # متادیتای اشتراک در کلاینت‌های سازگار؛ فایل خام صرفا لینک است
        meta=f"#profile-title: {S['title']} · {k}\n#profile-update-interval: {S['interval']}\n#support-url: {S['support']}\n#profile-web-page-url: {S['website']}\n"
        b64=base64.b64encode((meta+raw).encode()).decode() if lines else ''
        write(k+'/configs.txt',raw);write(k+'/configs_base64.txt',b64)
        paths[k]=dict(count=len(lines),path=k+'/configs_base64.txt',raw=k+'/configs.txt')
        if k in ('top10','top100','all'): write(('sub' if k=='all' else k)+'.txt',b64)
    from exporters import export
    stats['converted']=export(good)
    write('state.json',{k:v for k,v in state.items() if now-v['last']<604800})
    write('index.json',dict(at=now,groups=paths,rows=rows,operators=list(reports)))
    status='empty' if not good else ('partial' if stats['source_errors'] else 'ok')
    write('health.json',dict(at=now,status=status,stats=dict(stats),verified=len(good),version='0.1.1'))
    print(status,dict(stats),'verified',len(good))
    return 0 if good else 2


def main(op=None):
    if op and op not in OPS: raise ValueError('operator')
    core=shutil.which('xray') or str(Path('xray.exe').resolve())
    subprocess.run([core,'version'],check=True,timeout=10)
    db=None
    if Path('Country.mmdb').exists():
        import geoip2.database
        try: db=geoip2.database.Reader('Country.mmdb')
        except Exception: print('GeoIP unavailable')
    stats=Counter();state=read('state.json',{})
    if op:
        # تست محلی همان لینک‌های منتشرشده؛ هیچ توکنی لازم نیست
        res=requests.get(BASE+'all/configs.txt',timeout=20);res.raise_for_status()
        nodes=[]
        for line in res.content.decode().splitlines():
            try: nodes.append(parse(line))
            except Exception: continue
    else:
        pool=collect(stats)
        # به موارد گزارش‌شده از ایران در تست مجدد اولویت بده
        ids={i for m in recent(int(time.time())).values() for i in m}
        preferred=[n for i,n in pool.items() if i in ids]
        nodes=(preferred+[n for n in select(pool,state) if n['id'] not in ids])[:max(1,min(S['max_tests'],500))]
    print('Testing:',len(nodes),flush=True)
    def check(n):
        try: return probe(n,core,S['services'] and not op,db),None
        except Exception as e: return None,type(e).__name__
    good=[]
    with ThreadPoolExecutor(max_workers=min(10,max(1,S['workers']))) as ex:
        for n,(r,error) in zip(nodes,ex.map(check,nodes)):
            stats['tested']+=1;i=n['id']
            if not error:
                try: rename(n,'تست').encode('utf8')
                except Exception: error='InvalidLabel';r=None
            state[i]=update(state.get(i,{}),r,int(time.time()))
            if error: stats[error]+=1;continue
            n['result']=r;good.append(n)
    now=int(time.time())
    if op:
        write('reports/'+op+'.json',dict(operator=op,at=now,results={n['id']:n['result']['ms'] for n in good}))
        print('reports/'+op+'.json',len(good),'passed');return 0
    return publish(good,state,stats,now,recent(now))

if __name__=='__main__': sys.exit(main(*sys.argv[1:]))
