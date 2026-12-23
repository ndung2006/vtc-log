import os,urllib.request,ssl,base64,json,datetime
url=os.environ.get("INDEXER_URL","https://wazuh.indexer:9200"); user=os.environ.get("INDEXER_USERNAME","admin"); pw=os.environ["INDEXER_PASSWORD"]
d=datetime.date.today()+datetime.timedelta(days=1); idx=f"wazuh-archives-4.x-{d:%Y.%m.%d}"
req=urllib.request.Request(url+f"/{idx}/_mapping/field/data.switch.in_mbps",headers={"Authorization":"Basic "+base64.b64encode(f"{user}:{pw}".encode()).decode()})
try:
 print(urllib.request.urlopen(req,context=ssl._create_unverified_context()).read().decode()[:1000])
except Exception as e: print("index chua co",idx,e)
