"""خروجی جانبی مخصوص مسیرهای قابل تبدیل. این فایل‌ها تست جداگانهٔ کلاینت ندارند."""
import json
from pathlib import Path


def convert(n):
    out=n['out']; st=out['streamSettings'];p=n['proto'];net=st['network']
    if p not in ('vless','trojan') or net not in ('ws','tcp') or st['security'] not in ('tls','reality'): return
    tag=n['id'][:12];shared=dict(type=p,server=n['host'])
    if p=='trojan': shared['password']=out['settings']['servers'][0]['password']
    else:
        user=out['settings']['vnext'][0]['users'][0];shared['uuid']=user['id']
        if user['flow']: shared['flow']=user['flow']
    a=dict(shared,name=tag,port=n['port'],network=net)
    b=dict(shared,tag=tag,server_port=n['port'])
    t=st[st['security']+'Settings'];sn=t['serverName']
    if p=='vless': a.update(tls=True,servername=sn)
    else: a['sni']=sn
    tls=b['tls']=dict(enabled=True,server_name=sn)
    if 'alpn' in t: a['alpn']=tls['alpn']=t['alpn']
    if t.get('fingerprint'):
        a['client-fingerprint']=t['fingerprint'];tls['utls']=dict(enabled=True,fingerprint=t['fingerprint'])
    if st['security']=='reality':
        if p!='vless': return
        a['reality-opts']={'public-key':t['publicKey'],'short-id':t['shortId']}
        tls['reality']=dict(enabled=True,public_key=t['publicKey'],short_id=t['shortId'])
    if net=='ws':
        a['ws-opts']=st['wsSettings'];b['transport']=dict(type='ws',**st['wsSettings'])
    return a,b


def export(good):
    # JSON زیرمجموعهٔ YAML است. خروجی Clash برای Mihomo است نه Clash قدیمی.
    proxies=[];out=[]
    for n in good:
        try:
            item=convert(n)
            if item:
                a,b=item;proxies.append(a);out.append(b)
        except (KeyError,TypeError,IndexError): continue
    tags=[x['tag'] for x in out]
    clash={'proxies':proxies,'proxy-groups':[dict(name='Pulse',type='select',proxies=tags)],'rules':['MATCH,Pulse']} if tags else {}
    sing={'outbounds':[dict(type='selector',tag='Pulse',outbounds=tags),*out],'route':{'final':'Pulse'}} if tags else {}
    for name,data in [('clash.yaml',clash),('singbox.json',sing)]:
        Path('verified',name).write_text(json.dumps(data,indent=2) if tags else '',encoding='utf8')
    return len(tags)
