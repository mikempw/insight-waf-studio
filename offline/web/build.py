"""Package a self-contained file. Only needed to rebuild the browser UI."""
from pathlib import Path
import json,base64
root=Path(__file__).resolve().parent.parent
html=(root/'web/index.html').read_text()
html=html.replace("%%TOOLS%%",(root/"web/tools.html").read_text()).replace("%%SCRIPT%%",(root/"web/tools.js").read_text())
html=html.replace("%%TRANSACTIONS%%",(root/"web/transactions.js").read_text())
html=html.replace("%%COVERAGE%%",(root/"web/coverage.js").read_text())
for key,extension in [('FLOW_HTML','html'),('FLOW_CSS','css'),('FLOW_JS','js')]:
    html=html.replace('%%'+key+'%%',(root/'web'/('flow.'+extension)).read_text())
for ext in ['html','js','css']:
    html=html.replace('%%SUITE_'+ext.upper()+'%%',(root/'web'/('suite.'+ext)).read_text())
for ext in ['js','css']:
    html=html.replace('%%MAP_'+ext.upper()+'%%',(root/'web'/('map.'+ext)).read_text())
for ext in ['js','css']:
    html=html.replace('%%REVIEW_'+ext.upper()+'%%',(root/'web'/('review.'+ext)).read_text())
for ext in ['html','css','js']:
    html=html.replace('%%LAB_'+ext.upper()+'%%',(root/'web'/('lab.'+ext)).read_text())
html=html.replace('%%ARCHIVE_JS%%',(root/'web/archive.js').read_text())
for key,source in [('LAB_MANIFEST','benchmark.json'),('LAB_RECORD','fixture-recording.json'),('ROUTES','routes.conf'),('HA_A','ha-a.conf'),('HA_B','ha-b.conf'),('VERSIONS','versions.conf'),('PARITY','parity.json'),('RISK_BASE','risk.conf'),('RISK_TX','risk.tmsh'),('RISK_BACK','risk-rollback.tmsh'),('RISK_CSV','risk.csv'),('MAP_BASE','map.conf'),('MAP_TX','map.tmsh'),('MAP_UNDO','map-rollback.tmsh'),('CASES_CSV','requests.csv'),('CASES_JSON','requests.json'),('REG_BASE','regression.conf'),('REG_TX','regression.tmsh'),('REG_UNDO','regression-rollback.tmsh'),('FLOW_BASE','flow.conf'),('FLOW_TX','flow.tmsh'),('FLOW_BACK','flow-rollback.tmsh'),('FLOW_REQ','request.json'),('TRAFFIC','traffic.tmsh'),('COLLISION','collision.tmsh'),('GATEWAY','gateway.tmsh'),('SNI','sni.tmsh'),('IMPACT','impact.tmsh'),('BATCH','switch.tmsh'),('BACK','rollback.tmsh'),('FAILURE','fail.tmsh'),('TLSCHAIN','tls/chain.pem'),('TLSCA','tls/root.pem'),('TLSPUB','tls/expected.pub'),('PREVIOUS','waf/baseline.json'),('PROPOSED','waf/proposed.json'),('RULE','shop.tcl'),('BASE' ,'bigip.conf'),('CHANGE','change.conf'),('NETWORK','bigip_base.conf'),('EXT','extended.conf'),('BAD','extended-errors.conf')]:
    html=html.replace("'%%"+key+"%%'",'%%'+key+'%%')
    html=html.replace('%%'+key+'%%',json.dumps((root/'examples'/source).read_text()).replace('<','\\u003c'))
wasm=root/'target/wasm32-unknown-unknown/release/bigip_offline.wasm'
(root/'BIG-IP-Offline-RC26.html').write_text(html.replace('%%WASM%%',base64.b64encode(wasm.read_bytes()).decode()))
