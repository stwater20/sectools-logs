"""Pin first-party scripts using SRI and restrict the published page to them."""
import base64,hashlib,re
from pathlib import Path
root=Path('_site')
page=root/'index.html'
text=page.read_text()
def version(name):
    return hashlib.sha256((root/name).read_bytes()).hexdigest()[:12]

def reference(src, asset):
    target=root/src
    code=target.read_text()
    needle="'./"+asset+"'"
    assert needle in code
    target.write_text(code.replace(needle, "'./"+asset+"?v="+version(asset)+"'"))

if (root/'engine.mjs').exists():
    reference('app.js','engine.mjs')
if (root/'processor.js').exists():
    reference('processor.js','parser.js')
    reference('app.js','processor.js')
text=text.replace('style.css"', 'style.css?v='+version('style.css')+'"')
allowed=[]
def secure(match):
    tag=match.group(0)
    path=re.search('src="(?:\\./)?([a-zA-Z0-9_.-]+)"',tag)
    if path is None:
        raise ValueError('Unexpected script source')
    content=(root/path.group(1)).read_bytes()
    pin='sha256-'+base64.b64encode(hashlib.sha256(content).digest()).decode()
    allowed.append("'"+pin+"'")
    name=path.group(1)
    tag=tag.replace(name+'"',name+'?v='+version(name)+'"')
    return tag.replace('<script ', '<script data-cfasync="false" integrity="'+pin+'" ',1)
text=re.sub(r'<script\b[^>]*>',secure,text)
if (root/'engine.mjs').exists():
    allowed.append('https://news.sectools.tw/engine.mjs')
assert allowed and "script-src 'self'" in text
text=text.replace("script-src 'self'","script-src "+' '.join(allowed))
page.write_text(text)
