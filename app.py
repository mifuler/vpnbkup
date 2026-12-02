import base64
import codecs
import hmac
import os
import re
import secrets
import struct
import threading
import time
from pathlib import Path

from charset_normalizer import from_bytes
from flask import Flask, jsonify, request, make_response
from py7zr import SevenZipFile
from py7zr.io import BytesIOFactory

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 4096
MAX_TEXT = 2 * 1024 * 1024
PASSWORD = os.environ['LOGIN_PASSWORD'].encode('utf-8')
if not PASSWORD:
    raise RuntimeError('LOGIN_PASSWORD must not be empty')


def decode_text(data):
    for bom, encoding in ((codecs.BOM_UTF32_LE, 'utf-32'),
                          (codecs.BOM_UTF32_BE, 'utf-32'),
                          (codecs.BOM_UTF8, 'utf-8-sig'),
                          (codecs.BOM_UTF16_LE, 'utf-16'),
                          (codecs.BOM_UTF16_BE, 'utf-16')):
        if data.startswith(bom):
            return data.decode(encoding)
    if b'\x00' not in data:
        try:
            return data.decode('utf-8')
        except UnicodeDecodeError:
            pass
    match = from_bytes(data).best()
    if match is None:
        raise ValueError('Cannot identify vault text encoding; use UTF-8')
    return data.decode(match.encoding)


def load_vault():
    password = os.environ['VAULT_PASSWORD']
    if not password:
        raise ValueError('VAULT_PASSWORD must not be empty')
    factory = BytesIOFactory(MAX_TEXT + 1)
    with SevenZipFile(Path(__file__).with_name('vault.7z'), password=password) as archive:
        selected = {}
        for entry in archive.list():
            if entry.is_directory:
                continue
            parts = entry.filename.replace('\\', '/').split('/')
            parts = [part for part in parts if part not in ('', '.')]
            if not parts or '..' in parts:
                continue
            name = parts[-1]
            if name not in ('vault.txt', 'totp.txt'):
                continue
            depth = len(parts) - 1
            if name not in selected or depth < selected[name][0]:
                selected[name] = (depth, entry)
        if len(selected) != 2:
            raise ValueError('Archive must contain vault.txt and totp.txt')
        entries = [entry for _, entry in selected.values()]
        if any(x.uncompressed is None or x.uncompressed > MAX_TEXT for x in entries):
            raise ValueError('Invalid archive member size')
        if not archive.needs_password():
            raise ValueError('Vault archive must be encrypted')
        archive.extract(targets=[x.filename for x in entries], factory=factory)
    def read(name):
        stream = factory.get(selected[name][1].filename)
        stream.seek(0)
        return stream.read()
    keys = []
    for line in decode_text(read('totp.txt')).splitlines():
        key = ''.join(line.split()).upper().rstrip('=')
        if key:
            keys.append(base64.b32decode(key + '=' * (-len(key) % 8)))
    if len(keys) != 2 or keys[0] == keys[1] or any(len(k) < 20 for k in keys):
        raise ValueError('totp.txt requires two distinct Base32 secrets, at least 160 bits each')
    return decode_text(read('vault.txt')), keys


VAULT, KEYS = load_vault()
LOCK = threading.Lock()
FAILS = 0
LOCK_UNTIL = 0.0
USED = [-1, -1]


def totp(key, step):
    digest = hmac.digest(key, struct.pack('>Q', step), 'sha1')
    offset = digest[-1] & 15
    value = struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7fffffff
    return f'{value % 1000000:06d}'


def verify_totp(value):
    value = re.sub(r'\s+', '', value)
    if not re.fullmatch(r'[0-9]{12}', value):
        return False
    a, b = value[:6], value[6:]
    step = int(time.time()) // 30
    matches = []
    for first, second in ((a, b), (b, a)):
        for i in range(step - 1, step + 2):
            for j in range(step - 1, step + 2):
                if (i > USED[0] and j > USED[1] and
                        hmac.compare_digest(first, totp(KEYS[0], i)) and
                        hmac.compare_digest(second, totp(KEYS[1], j))):
                    matches.append((i, j))
    if not matches:
        return False
    USED[:] = [max(pair[0] for pair in matches), max(pair[1] for pair in matches)]
    return True


@app.after_request
def headers(response):
    response.headers.update({
        'Cache-Control': 'no-store, max-age=0',
        'Pragma': 'no-cache',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'X-Robots-Tag': 'noindex, nofollow, noarchive',
        'Referrer-Policy': 'no-referrer',
    })
    return response


@app.post('/unlock')
def unlock():
    global FAILS, LOCK_UNTIL
    with LOCK:
        now = time.monotonic()
        if now < LOCK_UNTIL:
            return jsonify(error='暂时锁定，请稍后重试'), 429
        payload = request.get_json(silent=True)
        value = payload.get('value') if isinstance(payload, dict) else None
        if isinstance(value, str) and (hmac.compare_digest(value.encode('utf-8', errors='surrogatepass'), PASSWORD) or verify_totp(value)):
            FAILS = 0
            return jsonify(content=VAULT)
        FAILS += 1
        if FAILS >= 5:
            FAILS, LOCK_UNTIL = 0, now + 300
            return jsonify(error='暂时锁定，请稍后重试'), 429
        return jsonify(error='验证失败'), 401


PAGE = '''<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>vpnbkup</title>
<style nonce="NONCE">
*{box-sizing:border-box}body{margin:0;padding:16px;background:#fff;color:#222;font:16px system-ui,sans-serif}main{max-width:850px;margin:0 auto}form{max-width:460px;margin:15vh auto 0}input,textarea,button{font:inherit;border:1px solid #aaa;border-radius:5px;padding:10px;color:inherit;background:#fff}input,textarea{width:100%}textarea{display:block;resize:vertical;min-height:120px;height:34vh;font-family:monospace;white-space:pre-wrap;overflow-wrap:anywhere}button{cursor:pointer;background:#f2f2f2;min-height:42px;width:100%}button:active{background:#ddd}button:disabled{opacity:.55}.row{display:flex;gap:8px;margin:8px 0 16px}[hidden]{display:none!important}#err{color:#b00020;min-height:1.5em}
</style></head><body><main>
<form id="login" autocomplete="off"><input id="password" type="text" autocapitalize="off" spellcheck="false" autocomplete="off" aria-label="密码或双动态验证码" autofocus required><div class="row"><button id="submit" type="submit">解锁</button></div><div id="err" role="status"></div></form>
<section id="vault" hidden><textarea id="text" readonly aria-label="私人文本" spellcheck="false"></textarea><div class="row"><button id="copy">复制</button></div><textarea id="convert" aria-label="Base64转换文本" spellcheck="false" autocomplete="off"></textarea><div class="row"><button id="encode">编码BASE64</button><button id="decode">解码BASE64</button></div></section>
</main><script nonce="NONCE">
const $=id=>document.getElementById(id);let deadline=0,timer=0,epoch=0,rawText='';
function lock(){epoch++;clearTimeout(timer);deadline=0;rawText='';$('text').value='';$('convert').value='';$('password').value='';$('err').textContent='';$('vault').hidden=true;$('login').hidden=false;$('submit').disabled=false;}
$('login').addEventListener('submit',async e=>{e.preventDefault();const gen=++epoch;const value=$('password').value;$('password').value='';$('submit').disabled=true;$('err').textContent='';try{const r=await fetch('/unlock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({value}),cache:'no-store',credentials:'omit'});const data=await r.json();if(gen!==epoch)return;if(!r.ok)throw Error(data.error||'验证失败');rawText=data.content;$('text').value=rawText;$('convert').value='';$('login').hidden=true;$('vault').hidden=false;deadline=Date.now()+300000;timer=setTimeout(lock,300000);}catch(e){if(gen===epoch)$('err').textContent=e.message;}finally{if(gen===epoch)$('submit').disabled=false;}});
function check(){if(!deadline||Date.now()>=deadline){lock();return false}return true}
$('copy').onclick=async()=>{if(check()){try{await navigator.clipboard.writeText(rawText)}catch{alert('复制失败，请手动选择复制')}}};
$('encode').onclick=()=>{if(!check())return;const bytes=new TextEncoder().encode($('convert').value);let s='';for(let i=0;i<bytes.length;i+=8192)s+=String.fromCharCode(...bytes.subarray(i,i+8192));$('convert').value=btoa(s)};
$('decode').onclick=()=>{if(!check())return;try{let s=$('convert').value.replace(/\\s/g,'').replace(/-/g,'+').replace(/_/g,'/');if(!/^[A-Za-z0-9+/]*={0,2}$/.test(s))throw Error();s=s.replace(/=+$/,'');s+='='.repeat((4-s.length%4)%4);$('convert').value=new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(s),c=>c.charCodeAt(0)))}catch{alert('无效的 Base64 或 UTF-8 文本')}};
window.addEventListener('pagehide',lock);window.addEventListener('pageshow',e=>{if(e.persisted)lock()});document.addEventListener('visibilitychange',()=>{if(!document.hidden&&deadline&&Date.now()>=deadline)lock()});
</script></body></html>'''


@app.get('/')
def index():
    nonce = secrets.token_urlsafe(24)
    response = make_response(PAGE.replace('NONCE', nonce))
    response.headers['Content-Security-Policy'] = (
        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
        "connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
    )
    return response


@app.get('/base')
def base64_page():
    response = make_response(Path(__file__).with_name('bs64.html').read_text(encoding='utf-8'))
    response.headers['Content-Security-Policy'] = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    return response
