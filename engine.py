"""MMK Pulse 0.1.1 • فقط ورودی‌های عمومی با مجوز بازنشر"""
import base64, hashlib, ipaddress, json, os, socket, subprocess, tempfile, time, uuid, ssl, re
from urllib.parse import urlsplit, parse_qsl, quote, unquote
from pathlib import Path
import requests


def decode(s):
    s=''.join(s.split())
    return base64.b64decode(s+'='*(-len(s)%4),altchars=b'-_',validate=True).decode('utf8')


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()[:24]


def public(ip):
    a=ipaddress.ip_address(ip)
    if not a.is_global or a.is_multicast or a.is_reserved or a.version!=4:
        raise ValueError('unsafe address')
    return str(a)


def parse(line):
    # هیچ JSON ورودی مستقیما به هسته تحویل داده نمی‌شود
    raw=line.strip().split('#')[0]
    if len(raw)>8192 or any(ord(x)<=32 for x in raw): raise ValueError()
    proto=raw.split('://')[0]
    vm=None
    if proto=='vmess':
        vm=json.loads(decode(raw[8:]))
        vm.pop('ps',None)
        host,port,user=vm['add'],int(vm['port']),vm['id']
        net,sec=vm.get('net','tcp'),vm.get('tls') or 'none'
        q={'host':vm.get('host',''),'path':vm.get('path',''),'sni':vm.get('sni',''),'fp':vm.get('fp',''),'alpn':vm.get('alpn',''),'serviceName':vm.get('path','')}
        if vm.get('type','none') not in ('none','gun',''): raise ValueError()
        canonical=json.dumps(vm,sort_keys=True)
    else:
        u=urlsplit(raw)
        if proto not in ('vless','trojan') or not u.username or u.password or u.path not in ('','/'): raise ValueError()
        host,port,user=u.hostname,u.port,unquote(u.username)
        items=parse_qsl(u.query,keep_blank_values=True)
        q=dict(items)
        if len(items)!=len(q): raise ValueError()
        net,sec=q.get('type','tcp'),q.get('security','tls' if proto=='trojan' else 'none')
        if q.get('headerType','none')!='none' or q.get('encryption','none')!='none' or q.get('mode','gun') not in ('gun',''): raise ValueError()
        canonical=json.dumps([proto,host,port,user,sorted(items)])
    if not re.fullmatch('[a-zA-Z0-9.-]{1,253}',host) or not 1<=port<=65535: raise ValueError()
    if any(str(q.get(k,'')).lower() in ('1','true') for k in ('insecure','allowInsecure')): raise ValueError()
    if net=='raw': net='tcp'
    stream={'network':net,'security':sec}
    if net=='ws': stream['wsSettings']={'path':q.get('path') or '/','headers':{'Host':q.get('host') or host}}
    elif net=='grpc': stream['grpcSettings']={'serviceName':q.get('serviceName',''),'authority':q.get('authority','')}
    elif net!='tcp': raise ValueError()
    sn=q.get('sni') or host
    if sec=='tls':
        tls={'serverName':sn,'allowInsecure':False,'minVersion':'1.3'}
        if q.get('fp'): tls['fingerprint']=q['fp']
        if q.get('alpn'): tls['alpn']=q['alpn'].split(',')
        stream['tlsSettings']=tls
    elif sec=='reality':
        stream['realitySettings']={'serverName':q['sni'],'publicKey':q['pbk'],'shortId':q.get('sid',''),'fingerprint':q.get('fp') or 'chrome','spiderX':q.get('spx','/')}
    elif sec!='none' or proto!='vmess': raise ValueError()
    if proto=='trojan': settings={'servers':[{'address':host,'port':port,'password':user}]}
    else:
        v={'id':str(uuid.UUID(user))}
        if vm: v.update(alterId=int(vm.get('aid',0)),security=vm.get('scy') or 'auto')
        else: v.update(encryption='none',flow=q.get('flow',''))
        settings={'vnext':[{'address':host,'port':port,'users':[v]}]}
    return dict(id=digest(canonical),host=host,port=port,proto=proto,raw=raw,vm=vm,out={'protocol':proto,'settings':settings,'streamSettings':stream})


def rename(n,title):
    if n['vm']:
        return 'vmess://'+base64.b64encode(json.dumps(dict(n['vm'],ps=title),ensure_ascii=False).encode()).decode()
    return n['raw']+'#'+quote(title,safe='')


# فقط مقصدهای ثابت عمومی؛ نتیجهٔ HTTP نشانهٔ ورود به حساب یا دسترسی منطقه‌ای نیست
SERVICES={'google':['www.gstatic.com/generate_204','www.youtube.com/','play.google.com/store','maven.google.com/','gemini.google.com/'],
          'meta':['www.meta.ai/','www.facebook.com/','www.instagram.com/','www.whatsapp.com/']}


def country(ip,db):
    if db:
        try: return db.country(ip).country.iso_code or 'XX'
        except Exception: pass
    return 'XX'


def probe(n,core,services,db):
    # آدرس عمومی را قبل از ساخت اتصال ثابت می‌کنیم؛ IPv6 فعلاً پشتیبانی نمی‌شود
    ips=[]
    for x in socket.getaddrinfo(n['host'],n['port'],socket.AF_INET,socket.SOCK_STREAM):
        ip=public(x[4][0])
        if ip not in ips: ips.append(ip)
    for ip in ips[:3]:
        try:
            with socket.create_connection((ip,n['port']),timeout=3): pass
            return run(n,ip,core,services,db)
        except OSError: continue
    raise TimeoutError()


def run(n,ip,core,services,db):
    import copy,statistics
    out=copy.deepcopy(n['out'])
    next(iter(out['settings'].values()))[0]['address']=ip
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
    cfg={'inbounds':[{'listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'auth':'noauth'}}],'outbounds':[out]}
    with tempfile.TemporaryDirectory() as folder,requests.Session() as s:
        p=Path(folder)/'config.json';p.write_text(json.dumps(cfg))
        proc=subprocess.Popen([core,'run','-c',str(p)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            s.trust_env=False
            s.proxies={'https':f'socks5h://127.0.0.1:{port}'}
            for _ in range(60):
                if proc.poll() is not None: raise RuntimeError('core')
                try:
                    with socket.create_connection(('127.0.0.1',port),timeout=.1): break
                except OSError: time.sleep(.05)
            else: raise RuntimeError('start')
            delays=[]; exits=[]; loc='XX'
            for _ in range(3):
                try:
                    start=time.monotonic()
                    with s.get('https://www.cloudflare.com/cdn-cgi/trace',timeout=5,headers={'Connection':'close'}) as r:
                        info=dict(x.split('=',1) for x in r.text.splitlines() if '=' in x)
                        if r.status_code!=200 or not info.get('ip'): continue
                        addr=ipaddress.ip_address(info['ip'])
                        if not addr.is_global: continue
                        loc=info.get('loc','XX');exits.append(str(addr));delays.append(round((time.monotonic()-start)*1000))
                except requests.RequestException: pass
                if len(exits)==0 and _==1: break
            if len(delays)<2: raise ConnectionError('trace')
            def ok(url):
                try:
                    with s.get('https://'+url,timeout=5,stream=True,allow_redirects=False) as r:
                        return 200<=r.status_code<300
                except requests.RequestException: return False
            if not ok('www.gstatic.com/generate_204') and not ok('captive.apple.com/hotspot-detect.html'): raise ConnectionError('second')
            tags=[k for k,urls in SERVICES.items() if services and all(ok(url) for url in urls)]
            cc=country(exits[-1],db)
            if cc=='XX' and re.fullmatch('[A-Z]{2}',loc): cc=loc
            if out['streamSettings']['security']=='tls' and not out['streamSettings']['tlsSettings'].get('fingerprint'): tags.append('secure')
            return dict(ms=int(statistics.median(delays)),exit=digest(exits[-1]) if len(set(exits))==1 else '',country=cc,entry=country(ip,db),tags=tags)
        finally:
            proc.kill();proc.wait()
