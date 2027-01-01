# راه‌انداز تست اپراتور؛ در ویندوز ۶۴ بیتی هستهٔ رسمی را در اولین اجرا دریافت می‌کند.
import hashlib, io, os, platform, shutil, zipfile
from pathlib import Path
import requests
import build


def install():
    if shutil.which('xray') or (os.name=='nt' and Path('xray.exe').is_file()): return
    if os.name!='nt' or platform.machine().lower() not in ('amd64','x86_64'):
        raise SystemExit('Install the official Xray core in PATH first.')
    url='https://github.com/XTLS/Xray-core/releases/download/v25.3.6/Xray-windows-64.zip'
    print('Downloading Xray from github.com/XTLS ...')
    payload=requests.get(url,timeout=100);payload.raise_for_status()
    checksum=requests.get(url+'.dgst',timeout=35);checksum.raise_for_status()
    if hashlib.sha256(payload.content).hexdigest() not in checksum.text.lower():
        raise SystemExit('Invalid SHA256. Aborted.')
    with zipfile.ZipFile(io.BytesIO(payload.content)) as z:
        Path('xray.tmp').write_bytes(z.read('xray.exe'))
        Path('xray.tmp').replace('xray.exe')

if __name__=='__main__':
    print('Disconnect other VPNs. Select your actual network:')
    keys=list(build.OPS)
    for i,k in enumerate(keys,1): print(i,k,build.OPS[k])
    value=input('Network number (Enter to cancel): ').strip()
    if not value.isdigit() or not 1<=int(value)<=len(keys): raise SystemExit('Cancelled')
    install()
    build.main(keys[int(value)-1])
    if os.name=='nt': os.startfile(str(Path('reports').resolve()))
