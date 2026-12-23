import os,urllib.request,ssl,base64,json
url=os.environ.get("INDEXER_URL","https://wazuh.indexer:9200"); user=os.environ.get("INDEXER_USERNAME","admin"); pw=os.environ["INDEXER_PASSWORD"]
body={"size":0,"query":{"term":{"data.switch.host":"192.168.90.1"}},"aggs":{"x":{"avg":{"script":{"lang":"painless","source":"if (doc.containsKey('data.switch.in_mbps.keyword') && doc['data.switch.in_mbps.keyword'].size()>0) { double v = Double.parseDouble(doc['data.switch.in_mbps.keyword'].value); return v; } if (doc.containsKey('data.switch.in_mbps') && doc['data.switch.in_mbps'].size()>0) return doc['data.switch.in_mbps'].value; return 0;"}}}}}
req=urllib.request.Request(url+"/wazuh-archives-4.x-*/_search",data=json.dumps(body).encode(),headers={"Content-Type":"application/json","Authorization":"Basic "+base64.b64encode(f"{user}:{pw}".encode()).decode()})
try: print(urllib.request.urlopen(req,context=ssl._create_unverified_context()).read().decode()[:2000])
except Exception as e: print(e, e.read().decode()[:2000] if hasattr(e,'read') else '')
