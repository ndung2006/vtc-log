import os,urllib.request,ssl,base64,json
url=os.environ.get("INDEXER_URL","https://wazuh.indexer:9200")
user=os.environ.get("INDEXER_USERNAME","admin"); pw=os.environ["INDEXER_PASSWORD"]
body={"index_patterns":["wazuh-archives-4.x-*","wazuh-alerts-4.x-*"],"priority":500,"template":{"mappings":{"properties":{"data":{"properties":{"switch":{"properties":{"in_mbps":{"type":"float"},"out_mbps":{"type":"float"}}},"metric":{"properties":{"cpu_pct":{"type":"float"},"mem_pct":{"type":"float"},"disk_pct":{"type":"float"},"load1":{"type":"float"}}}}}}}}}
req=urllib.request.Request(url+"/_index_template/vtc-netpoll",data=json.dumps(body).encode(),method="PUT",headers={"Content-Type":"application/json","Authorization":"Basic "+base64.b64encode(f"{user}:{pw}".encode()).decode()})
ctx=ssl._create_unverified_context()
print(urllib.request.urlopen(req,context=ctx).read().decode())
