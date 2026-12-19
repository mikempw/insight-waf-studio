"""Reuse the standalone verifier's WebAssembly ABI, without a CDN or blob workers."""
from pathlib import Path
import base64
top=Path(__file__).resolve().parents[1]
src=(top/'offline/web/index.html').read_text()
js=src.split('<script id="worker" type="text/plain">',1)[1].split('</script>',1)[0]
wasm=(top/'offline/target/wasm32-unknown-unknown/release/bigip_offline.wasm').read_bytes()
assert wasm.startswith(b'\x00asm') and js.count('%%WASM%%')==1
(top/'public/offline-worker.js').write_text(js.replace('%%WASM%%',base64.b64encode(wasm).decode()))
