"""Pin first-party scripts using SRI and restrict the published page to them."""
import base64,hashlib,re
from pathlib import Path
root=Path('_site')
page=root/'index.html'
text=page.read_text()
allowed=[]
def secure(match):
    tag=match.group(0)
    path=re.search('src="(?:\\./)?([a-zA-Z0-9_.-]+)"',tag)
    if path is None:
        raise ValueError('Unexpected script source')
    content=(root/path.group(1)).read_bytes()
    pin='sha256-'+base64.b64encode(hashlib.sha256(content).digest()).decode()
    allowed.append("'"+pin+"'")
    return tag.replace('<script ', '<script data-cfasync="false" integrity="'+pin+'" ',1)
text=re.sub(r'<script\b[^>]*>',secure,text)
if (root/'engine.mjs').exists():
    allowed.append('https://news.sectools.tw/engine.mjs')
assert allowed and "script-src 'self'" in text
text=text.replace("script-src 'self'","script-src "+' '.join(allowed))
page.write_text(text)
